import Foundation
import NTFSCore

private let i30 = Array("$I30".utf16)

private func indexName(_ n: Int, longer: Bool = false) -> String {
    String(format: "%04d", n) + String(repeating: "x", count: longer ? 32 : 31)
}

let indexSafetyScenarios: [Scenario] = [
    // 26 leaf keys fit, so ascending insertion promotes every 14th key. The top
    // block holds 24 x 160 + 168 + 24 bytes with no space left. Both neighbours
    // of key 28 need 160 bytes in a leaf but 168 bytes when promoted.
    Scenario(name: "index_delete_promoted_child") {
        let path = try makeImage("idx_promote", size: 64 << 20)
        let v = try openWritable(path)
        let d = try v.create(in: MFTRef.root, name: "d", directory: true).record
        var names = (1...363).map { indexName($0, longer: [14, 27, 29].contains($0)) }
        for name in names { _ = try v.create(in: d, name: name, directory: false) }
        let dir = try v.file(d)
        guard let root = dir.attribute(.indexRoot, name: i30)?.value,
              let alloc = dir.attribute(.indexAllocation, name: i30) else { throw TestFailure(description: "missing index") }
        let entry = 16 + Int(root.le32(16))
        try expect(root.le16(entry + 12) == 3, "fixture: expected a single child")
        let top = try v.read(alloc, offset: root.le64(entry + 16) * 4096, count: 4096)
        try expect(top.count == 4096 && top.le32(0x1C) == 4096 - 0x18 && top[0x24] == 1, "fixture: branch not full")
        try v.remove(from: d, name: names.remove(at: 27))
        try v.finishWriting()
        try expect(try v.list(dirRecord: d).entries.map(\.name) == names, "neighbour lost during promotion")
        return [path]
    },

    // Four changes leave four blocks pending retirement. Making room for a
    // longer directory name forces a rebuild and flushes these pending frees.
    // The next split must be able to reuse a freed block without losing it again.
    Scenario(name: "index_rebuild_after_sync") {
        let path = try makeImage("idx_reuse", size: 64 << 20)
        let v = try openWritable(path)
        let parent = try v.create(in: MFTRef.root, name: "parent", directory: true).record
        let d = try v.create(in: parent, name: "d", directory: true).record
        var names = Set<String>()
        func add(_ n: Int) throws {
            let name = indexName(n)
            _ = try v.create(in: d, name: name, directory: false)
            names.insert(name)
        }
        for n in 1...55 { try add(n) }
        try v.finishWriting()
        for n in [14, 13, 12, 11] + Array(15...26) {
            try v.remove(from: d, name: indexName(n))
            names.remove(indexName(n))
        }
        try expect(try v.file(d).attribute(.bitmap, name: i30)?.value.first == 0xFF, "fixture: no pending frees")
        try v.rename(from: parent, name: "d", to: parent, newName: String(repeating: "z", count: 235), replace: false)
        for n in 56...115 { try add(n) }
        try v.finishWriting()
        try expect(try v.list(dirRecord: d).entries.map(\.name) == names.sorted(), "directory entries changed after sync")
        return [path]
    },

    Scenario(name: "index_entry_and_block_validation") {
        let base = try makeTreeImage("idx_validate")
        let dir = try record(of: "/d", in: base)
        let v = try openWritable(base)
        guard let alloc = try v.file(dir).attribute(.indexAllocation, name: i30) else {
            throw TestFailure(description: "fixture: no allocation")
        }
        let initial = try v.read(alloc, offset: 0, count: Int(alloc.size))
        for mode in ["unaligned", "missing_child_space", "larger_block", "block_header"] {
            let path = try copyImage(base, "idx_" + mode)
            let raw = try RawImage(path)
            if mode == "block_header" {
                // Change the allocated length of each block, leaving fixups intact.
                for run in alloc.runs {
                    guard let lcn = run.lcn else { throw TestFailure(description: "fixture: sparse allocation") }
                    for c in lcn..<(lcn + run.length) {
                        raw.write(UInt64(c) * UInt64(raw.clusterSize) + 0x20, leBytes(16384 - 0x18, 4))
                    }
                }
            } else {
                try raw.editRecord(dir) { b in
                    guard let a = RawImage.findAttribute(b, 0x90, named: true) else { throw TestFailure(description: "fixture: no root") }
                    let root = a + Int(b.le16(a + 0x14))
                    let h = root + 16
                    let p = h + Int(b.le32(h))
                    let len = b.le16(p + 8)
                    switch mode {
                    case "unaligned": b.setLE16(p + 8, len - 1)
                    case "missing_child_space": b.setLE16(p + 10, len - 16)
                    default: b.setLE32(root + 8, 16384)
                    }
                }
            }
            let w = try openWritable(path)
            try expect(errnoOf { _ = try w.list(dirRecord: dir) } == EIO, "\(mode): invalid index accepted")
            if mode == "larger_block" {
                try expect(errnoOf { _ = try w.create(in: dir, name: "new", directory: false) } == EIO, "write accepted")
                try w.finishWriting()
                try expect(try w.read(alloc, offset: 0, count: initial.count) == initial, "adjacent index blocks changed")
            }
        }
        return [base]
    },
]
