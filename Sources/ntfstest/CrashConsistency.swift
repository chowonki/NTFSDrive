import Foundation
import NTFSCore

// Crash consistency: what an interrupted session (the extension process killed, the disk
// unplugged, the power gone) leaves on the disk. A recording device keeps every write and every
// flush of a session; crash images are then built from the volume as it was before the session
// plus:
//  (a) every prefix of the write stream (the process died after write K);
//  (b) for cut points inside a flush window, random subsets of the writes issued since the last
//      flush (the drive may put the writes of one cache-flush interval on the medium in any
//      order; writes to the same sector keep their order);
//  (c) the last write of a prefix torn at sector granularity: tears on 4 KB boundaries (a whole
//      physical sector, never inside a record or an index block) must leave a clean volume;
//      tears inside a 4 KB unit are counted separately (a torn record or index block is caught
//      by its fixups and is a problem: see README).
// Each image must open, `checkReport().problems` must be empty, `restoreWriteAccess` must make
// it writable (or find nothing to do), and another session on it must check clean.
//
// Besides the check, no name may get lost: every name (path and record) a directory lists both
// before and after the session must be listed in every crash image (a B-tree split or merge
// interrupted halfway must not drop entries that were never meant to go).
//
//   NTFSTEST_CRASH=long      the long form (all prefixes, more subsets), then exit
//   NTFSTEST_CRASH_OPS=a,b   only these operations
//   NTFSTEST_CRASH_FUZZ=n    in the long form, n random mixed sessions (default 24)
//   NTFSTEST_CRASH_PERF=1    the timing benchmark on an image file in NTFSTEST_DIR, then exit

// MARK: - Devices

/// The bytes of a volume, shared by every image built from it.
final class CrashBase {
    let bytes: [UInt8]
    init(_ b: [UInt8]) { bytes = b }
}

/// A memory device: a shared base plus the sectors written to this copy.
final class OverlayDevice: BlockDevice {
    let base: CrashBase
    var overlay: [UInt64: [UInt8]]
    let sectorSize = 512
    var size: UInt64 { UInt64(base.bytes.count) }
    var isWritable: Bool { true }
    var onWrite: ((UInt64, [UInt8]) -> Void)?
    var onFlush: (() -> Void)?
    var failNextReadAt: UInt64?

    init(_ base: CrashBase, overlay: [UInt64: [UInt8]] = [:]) {
        self.base = base
        self.overlay = overlay
    }

    func readAligned(at offset: UInt64, into buffer: UnsafeMutableRawBufferPointer) throws {
        let n = buffer.count
        if let position = failNextReadAt, position >= offset, position - offset < UInt64(n) {
            failNextReadAt = nil
            throw NTFSError.io("injected rollback")
        }
        let total = base.bytes.count
        base.bytes.withUnsafeBytes { src in
            let start = Int(min(UInt64(total), offset))
            let end = min(total, start + n)
            if end > start { memcpy(buffer.baseAddress!, src.baseAddress! + start, end - start) }
            if end - start < n { memset(buffer.baseAddress! + (end - start), 0, n - (end - start)) }
        }
        guard !overlay.isEmpty else { return }
        var i = 0
        while i < n {
            if let s = overlay[(offset + UInt64(i)) / 512] {
                _ = s.withUnsafeBytes { memcpy(buffer.baseAddress! + i, $0.baseAddress!, 512) }
            }
            i += 512
        }
    }

    func writeAligned(at offset: UInt64, from buffer: UnsafeRawBufferPointer) throws {
        let bytes = Array(buffer)
        onWrite?(offset, bytes)
        apply(offset, bytes)
    }

    func apply(_ offset: UInt64, _ bytes: [UInt8]) {
        var i = 0
        while i < bytes.count {
            overlay[(offset + UInt64(i)) / 512] = Array(bytes[i..<i + 512])
            i += 512
        }
    }

    func flush() throws { onFlush?() }

    /// The whole volume as one array.
    func materialize() -> [UInt8] {
        var out = base.bytes
        for (k, s) in overlay { out.replaceSubrange(Int(k) * 512..<Int(k + 1) * 512, with: s) }
        return out
    }
}

struct CrashRNG {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
    mutating func below(_ n: Int) -> Int { n <= 1 ? 0 : Int(next() % UInt64(n)) }
}

// MARK: - Operations

struct CrashOp {
    let name: String
    var size: Int = 24 << 20
    var clusterSize: Int? = nil
    /// Prepares the volume before the recorded session (its writes are not recorded).
    var setup: (NTFSVolume) throws -> Void = { _ in }
    /// The recorded session (`finishWriting` follows).
    let run: (NTFSVolume) throws -> Void
}

private let pattern: [UInt8] = (0..<(1 << 20)).map { UInt8(truncatingIfNeeded: $0 &* 131 &+ ($0 >> 9)) }
private func bytes(_ n: Int, seed: Int = 0) -> [UInt8] {
    var out: [UInt8] = []
    out.reserveCapacity(n)
    var at = seed % 4096
    while out.count < n {
        let k = min(n - out.count, pattern.count - at)
        out += pattern[at..<at + k]
        at = 0
    }
    return out
}
private let text: [UInt8] = Array(String(repeating: "All work and no play makes a compressible file. ", count: 6000).utf8)

private func path(_ v: NTFSVolume, _ p: String) throws -> NTFSFile { try v.resolve(p) }
@discardableResult
private func mk(_ v: NTFSVolume, _ dir: String, _ name: String, dir isDir: Bool = false, data: Int = 0) throws -> NTFSFile {
    let f = try v.create(in: try v.resolve(dir).record, name: name, directory: isDir)
    if data > 0 { try v.write(record: f.record, offset: 0, bytes: bytes(data, seed: name.count)) }
    return f
}
private func rm(_ v: NTFSVolume, _ dir: String, _ name: String) throws {
    try v.remove(from: try v.resolve(dir).record, name: name)
}
private func longName(_ i: Int) -> String { "file-with-a-rather-long-name-for-index-pressure-\(String(format: "%05d", i)).txt" }

let crashOps: [CrashOp] = [
    CrashOp(name: "create_file") { v in try mk(v, "/", "a.txt") },
    CrashOp(name: "create_dir") { v in try mk(v, "/", "folder", dir: true) },
    CrashOp(name: "create_in_new_dir") { v in
        try mk(v, "/", "d", dir: true)
        try mk(v, "/d", "x.bin", data: 9000)
    },
    CrashOp(name: "write_resident", setup: { v in try mk(v, "/", "f") }) { v in
        try v.write(record: try path(v, "/f").record, offset: 0, bytes: bytes(120))
    },
    CrashOp(name: "write_resident_to_nonresident", setup: { v in try mk(v, "/", "f", data: 200) }) { v in
        try v.write(record: try path(v, "/f").record, offset: 200, bytes: bytes(5000))
    },
    CrashOp(name: "write_append", setup: { v in try mk(v, "/", "f", data: 70000) }) { v in
        let r = try path(v, "/f").record
        for i in 0..<4 { try v.write(record: r, offset: UInt64(70000 + i * 200_000), bytes: bytes(200_000, seed: i)) }
    },
    CrashOp(name: "truncate", setup: { v in try mk(v, "/", "f", data: 600_000); try mk(v, "/", "g", data: 3000) }) { v in
        try v.truncate(record: try path(v, "/f").record, size: 5000)
        try v.truncate(record: try path(v, "/g").record, size: 0)
        try v.truncate(record: try path(v, "/f").record, size: 900_000)
    },
    CrashOp(name: "remove_file", setup: { v in try mk(v, "/", "f", data: 300_000); try mk(v, "/", "small", data: 30) }) { v in
        try rm(v, "/", "f")
        try rm(v, "/", "small")
    },
    CrashOp(name: "rmdir", setup: { v in try mk(v, "/", "d", dir: true) }) { v in try rm(v, "/", "d") },
    CrashOp(name: "rename_same_dir", setup: { v in try mk(v, "/", "old.txt", data: 4000) }) { v in
        try v.rename(from: MFTRef.root, name: "old.txt", to: MFTRef.root, newName: "a-new-and-longer-name.txt", replace: false)
    },
    CrashOp(name: "rename_move", setup: { v in try mk(v, "/", "d", dir: true); try mk(v, "/", "f", data: 9000) }) { v in
        try v.rename(from: MFTRef.root, name: "f", to: try path(v, "/d").record, newName: "moved", replace: false)
    },
    CrashOp(name: "rename_replace", setup: { v in try mk(v, "/", "src", data: 9000); try mk(v, "/", "dst", data: 50_000) }) { v in
        try v.rename(from: MFTRef.root, name: "src", to: MFTRef.root, newName: "dst", replace: true)
    },
    CrashOp(name: "rename_dir", setup: { v in
        try mk(v, "/", "a", dir: true); try mk(v, "/", "b", dir: true)
        try mk(v, "/a", "sub", dir: true); try mk(v, "/a/sub", "inner", data: 100)
    }) { v in
        try v.rename(from: try path(v, "/a").record, name: "sub", to: try path(v, "/b").record, newName: "sub2", replace: false)
    },
    CrashOp(name: "hardlink", setup: { v in try mk(v, "/", "d", dir: true); try mk(v, "/", "f", data: 3000) }) { v in
        let f = try path(v, "/f")
        try v.link(record: f.record, to: try path(v, "/d").record, name: "link1")
        try v.link(record: f.record, to: MFTRef.root, name: "link2")
        try rm(v, "/", "f")
        try rm(v, "/d", "link1")
    },
    CrashOp(name: "index_first_blocks", setup: { v in
        try mk(v, "/", "d", dir: true)
        for i in 0..<5 { try mk(v, "/d", longName(i)) }
    }) { v in
        for i in 5..<12 { try mk(v, "/d", longName(i)) }
    },
    CrashOp(name: "index_split", setup: { v in
        try mk(v, "/", "d", dir: true)
        for i in stride(from: 0, to: 400, by: 2) { try mk(v, "/d", longName(i)) }
    }) { v in
        for i in stride(from: 1, to: 120, by: 2) { try mk(v, "/d", longName(i)) }
    },
    CrashOp(name: "index_merge", setup: { v in
        try mk(v, "/", "d", dir: true)
        for i in 0..<300 { try mk(v, "/d", longName(i)) }
    }) { v in
        for i in 0..<300 where i % 3 != 0 || i > 200 { try rm(v, "/d", longName(i)) }
    },
    CrashOp(name: "attribute_list", setup: { v in
        // Two files written in turns: both end up in many runs.
        try mk(v, "/", "a"); try mk(v, "/", "b")
        let a = try path(v, "/a").record, b = try path(v, "/b").record
        for i in 0..<60 {
            try v.write(record: a, offset: UInt64(i * 4096), bytes: bytes(4096, seed: i))
            try v.write(record: b, offset: UInt64(i * 4096), bytes: bytes(4096, seed: i + 1))
        }
    }) { v in
        let a = try path(v, "/a").record, b = try path(v, "/b").record
        for i in 60..<140 {
            try v.write(record: a, offset: UInt64(i * 4096), bytes: bytes(4096, seed: i))
            try v.write(record: b, offset: UInt64(i * 4096), bytes: bytes(4096, seed: i + 1))
        }
        try v.truncate(record: a, size: 20 * 4096)
        try rm(v, "/", "b")
    },
    CrashOp(name: "names_in_extension_records", setup: { v in
        try mk(v, "/", "f", data: 100)
        let f = try path(v, "/f").record
        for i in 0..<6 { try v.link(record: f, to: MFTRef.root, name: longName(i) + String(repeating: "x", count: 120)) }
    }) { v in
        let f = try path(v, "/f").record
        for i in 6..<9 { try v.link(record: f, to: MFTRef.root, name: longName(i) + String(repeating: "x", count: 120)) }
        for i in 0..<5 { try rm(v, "/", longName(i) + String(repeating: "x", count: 120)) }
    },
    CrashOp(name: "sparse", setup: { v in try mk(v, "/", "s", data: 400_000) }) { v in
        let r = try path(v, "/s").record
        try v.setSparse(record: r)
        try v.punchHole(record: r, offset: 65536, length: 200_000)
        try v.write(record: r, offset: 100_000, bytes: bytes(10_000))
        try v.truncate(record: r, size: 3_000_000)
    },
    CrashOp(name: "compressed", setup: { v in
        let f = try mk(v, "/", "c")
        try v.write(record: f.record, offset: 0, bytes: Array(text[0..<200_000]))
    }) { v in
        let r = try path(v, "/c").record
        try v.setCompressed(record: r)
        try v.write(record: r, offset: 70_000, bytes: bytes(40_000))
        try v.write(record: r, offset: 70_000, bytes: Array(text[0..<40_000]))
        try v.truncate(record: r, size: 90_000)
    },
    CrashOp(name: "xattr", setup: { v in try mk(v, "/", "f", data: 10) }) { v in
        let r = try path(v, "/f").record
        try v.setXattr(record: r, name: "com.example.small", value: bytes(40))
        try v.setXattr(record: r, name: "com.example.large", value: bytes(70_000))
        try v.setXattr(record: r, name: "com.example.large", value: bytes(300))
        try v.removeXattr(record: r, name: "com.example.small")
    },
    CrashOp(name: "symlink", setup: { v in try mk(v, "/", "target", data: 10) }) { v in
        _ = try v.createSymlink(in: MFTRef.root, name: "link", target: "target")
        _ = try v.createSymlink(in: MFTRef.root, name: "link2", target: "/some/where/else")
        try rm(v, "/", "link")
    },
    CrashOp(name: "volume_label") { v in _ = try v.setVolumeName("Crash Test") },
    CrashOp(name: "security_descriptor") { v in
        var sd = [UInt8](repeating: 0, count: 20)
        sd[0] = 1; sd[2] = 0x04; sd[3] = 0x80
        let everyone: [UInt8] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]
        sd[4] = 20
        _ = try v.addSecurityDescriptor(sd + everyone)
        try mk(v, "/", "after-sd")
    },
    CrashOp(name: "mft_growth") { v in
        for i in 0..<40 { try mk(v, "/", "g\(i)", data: i % 4 == 0 ? 2000 : 0) }
    },
    CrashOp(name: "near_full", size: 16 << 20, setup: { v in
        _ = try fillVolume(v, leaveClusters: 40)
        try mk(v, "/", "victim", data: 60_000)
    }) { v in
        let f = try mk(v, "/", "big")
        do { try v.write(record: f.record, offset: 0, bytes: bytes(400_000)) } catch NTFSError.noSpace {}
        try rm(v, "/", "victim")
        do { try v.write(record: f.record, offset: 0, bytes: bytes(200_000)) } catch NTFSError.noSpace {}
    },
    CrashOp(name: "mixed_with_syncs", setup: { v in
        try mk(v, "/", "d", dir: true)
        for i in 0..<30 { try mk(v, "/d", longName(i), data: i * 50) }
    }) { v in
        let d = try path(v, "/d").record
        try mk(v, "/d", "new1", data: 20_000)
        try v.dev.flush()
        try rm(v, "/d", longName(3))
        try v.rename(from: d, name: longName(4), to: MFTRef.root, newName: "moved-out", replace: false)
        try v.dev.flush()
        try mk(v, "/", "e", dir: true)
        try v.rename(from: MFTRef.root, name: "moved-out", to: try path(v, "/e").record, newName: "in-e", replace: false)
        try v.link(record: try path(v, "/e/in-e").record, to: d, name: "back-link")
        try rm(v, "/d", longName(5))
    },
    // Operations building on each other in one write-out (the extension gathers a second of
    // them): a split moves entries, then they are removed or renamed before the split is on
    // the disk; a directory's first block, then an entry of it removed.
    CrashOp(name: "split_then_remove", setup: { v in
        try mk(v, "/", "d", dir: true)
        for i in 0..<60 { try mk(v, "/d", longName(i)) }
    }) { v in
        for i in 1000..<1025 { try mk(v, "/d", longName(i)) }
        for i in stride(from: 59, through: 1, by: -2) { try rm(v, "/d", longName(i)) }
    },
    CrashOp(name: "split_then_rename", setup: { v in
        try mk(v, "/", "d", dir: true); try mk(v, "/", "e", dir: true)
        for i in 0..<60 { try mk(v, "/d", longName(i)) }
    }) { v in
        for i in 1000..<1025 { try mk(v, "/d", longName(i)) }
        let d = try path(v, "/d").record, e = try path(v, "/e").record
        for i in stride(from: 59, through: 1, by: -2) {
            try v.rename(from: d, name: longName(i), to: e, newName: "moved-\(i)", replace: false)
        }
    },
    CrashOp(name: "big_dir_create_remove", size: 32 << 20, setup: { v in
        try mk(v, "/", "big", dir: true)
        for i in 0..<300 { try mk(v, "/big", longName(i)) }
    }) { v in
        for i in 300..<700 { try mk(v, "/big", longName(i)) }
        for i in stride(from: 0, to: 700, by: 3) { try rm(v, "/big", longName(i)) }
    },
    CrashOp(name: "first_block_then_remove", setup: { v in
        for i in 0..<20 { try mk(v, "/", "pad\(i)") }
        try mk(v, "/", "d", dir: true)
        try mk(v, "/d", "f00")
    }) { v in
        let d = try path(v, "/d").record
        var i = 0
        while try v.file(d).attribute(.indexAllocation, name: Array("$I30".utf16)) == nil, i < 40 {
            try mk(v, "/d", String(format: "new-entry-with-a-long-name-%03d", i))
            i += 1
        }
        try rm(v, "/d", "f00")
    },
    CrashOp(name: "create_then_move", setup: { v in try mk(v, "/", "d", dir: true); try mk(v, "/", "e", dir: true) }) { v in
        try mk(v, "/d", "fresh", data: 3000)
        try v.rename(from: try path(v, "/d").record, name: "fresh", to: try path(v, "/e").record, newName: "moved", replace: false)
        try mk(v, "/d", "fresh2")
        try v.link(record: try path(v, "/d/fresh2").record, to: try path(v, "/e").record, name: "linked")
        try rm(v, "/d", "fresh2")
    },
    // A file with an attribute list whose base record is full: an extended attribute moves runs
    // between the fragments (they must never overlap or leave a gap on the disk).
    CrashOp(name: "xattr_full_base", setup: interleaved(400)) { v in
        try v.setXattr(record: try path(v, "/a").record, name: "com.apple.quarantine", value: bytes(60))
    },
    CrashOp(name: "xattr_many_full_base", size: 32 << 20, setup: interleaved(400)) { v in
        let a = try path(v, "/a").record
        for i in 0..<30 { try v.setXattr(record: a, name: "user.extra.\(i)", value: bytes(200, seed: i)) }
    },
    // A non-resident attribute list; the first $DATA fragment in an extension record; the
    // file cut short (fragments dropped, the first one's allocation shrinks).
    CrashOp(name: "attrlist_truncate", size: 32 << 20, setup: { v in
        try interleaved(400)(v)
        let a = try path(v, "/a").record
        for i in 0..<30 { try v.setXattr(record: a, name: "user.extra.\(i)", value: bytes(200, seed: i)) }
    }) { v in
        try v.truncate(record: try path(v, "/a").record, size: 50 * 4096)
    },
    // 2 KB clusters, free space in single clusters: index blocks and records must still be one
    // write each (contiguous, aligned).
    CrashOp(name: "small_clusters_fragmented", size: 16 << 20, clusterSize: 2048, setup: { v in
        _ = try fillVolume(v, leaveClusters: 300)
        for i in 0..<240 { try mk(v, "/", "one-\(i)", data: 2048) }
        for i in stride(from: 0, to: 240, by: 2) { try rm(v, "/", "one-\(i)") }
        try mk(v, "/", "d", dir: true)
        for i in 0..<20 { try mk(v, "/d", "entry-" + longName(i)) }
    }) { v in
        for i in 20..<60 { try mk(v, "/d", "entry-" + longName(i)) }
        for i in stride(from: 0, to: 30, by: 3) { try rm(v, "/d", "entry-" + longName(i)) }
    },
]

/// Two files written 4 KB at a time in turns: both end up in many runs, with attribute lists.
private func interleaved(_ n: Int) -> (NTFSVolume) throws -> Void {
    { v in
        try mk(v, "/", "a"); try mk(v, "/", "b")
        let a = try path(v, "/a").record, b = try path(v, "/b").record
        for i in 0..<n {
            try v.write(record: a, offset: UInt64(i * 4096), bytes: bytes(4096, seed: i))
            try v.write(record: b, offset: UInt64(i * 4096), bytes: bytes(4096, seed: i + 1))
        }
    }
}

// MARK: - Random mixed sessions

/// A session of random operations (create, write, truncate, remove, rename, link, extended
/// attributes, sparse and compressed files, symlinks, bulk creates and removes, syncs) after a
/// random setup, all from `seed`.
func fuzzCrashOp(seed: UInt64, setupOps: Int = 120, sessionOps: Int = 60, size: Int = 32 << 20) -> CrashOp {
    let state = FuzzState()
    return CrashOp(name: "fuzz\(seed)", size: size, setup: { v in
        state.rng = CrashRNG(state: seed &* 0x9E37_79B9)
        for _ in 0..<setupOps { state.step(v) }
    }) { v in
        state.rng = CrashRNG(state: seed &* 0x9E37_79B9 &+ 77)
        state.dirs = [MFTRef.root]
        for _ in 0..<sessionOps { state.step(v) }
    }
}

final class FuzzState {
    var rng = CrashRNG(state: 1)
    var dirs: [UInt64] = [MFTRef.root]

    func chance(_ p: Double) -> Bool { Double(rng.next() % 1000) / 1000 < p }
    func data(_ n: Int) -> [UInt8] {
        if chance(0.4) { return Array(text[0..<min(n, text.count)]) + [UInt8](repeating: 7, count: max(0, n - text.count)) }
        return bytes(n, seed: Int(rng.next() % 4096))
    }
    func entries(_ v: NTFSVolume, _ d: UInt64) -> [DirEntry] {
        (try? v.list(dirRecord: d).entries.filter { !$0.name.hasPrefix("$") && $0.name != "." && $0.name != ".." }) ?? []
    }
    func pickDir(_ v: NTFSVolume) -> UInt64 {
        dirs = dirs.filter { (try? v.list(dirRecord: $0)) != nil }
        if dirs.isEmpty { dirs = [MFTRef.root] }
        return dirs[rng.below(dirs.count)]
    }
    func pickFile(_ v: NTFSVolume) -> UInt64? {
        for _ in 0..<5 {
            let es = entries(v, pickDir(v)).filter { !$0.isDirectory }
            if !es.isEmpty { return es[rng.below(es.count)].record }
        }
        return nil
    }
    func name() -> String {
        let pool = ["a", "b", "c", "file", "Data", "x", "longer-name-for-index-pressure-and-splits-", "ü", "名前"]
        return pool[rng.below(pool.count)] + "\(rng.below(400))" + (chance(0.2) ? String(repeating: "q", count: 60) : "")
    }

    func step(_ v: NTFSVolume) {
        let roll = rng.below(100)
        do {
            if roll < 14 {
                let f = try v.create(in: pickDir(v), name: name(), directory: false)
                let sz = [0, 100, 700, 3000, 20000, 200_000][rng.below(6)]
                if sz > 0 { try v.write(record: f.record, offset: 0, bytes: data(sz)) }
            } else if roll < 20 {
                dirs.append(try v.create(in: pickDir(v), name: name(), directory: true).record)
            } else if roll < 24 {
                let d = pickDir(v)
                for _ in 0..<(10 + rng.below(40)) { _ = try? v.create(in: d, name: name() + "-bulk-entry-name-padding", directory: false) }
            } else if roll < 34 {
                guard let r = pickFile(v) else { return }
                try v.write(record: r, offset: UInt64(rng.below(300_000)), bytes: data(1 + rng.below(chance(0.5) ? 5000 : 150_000)))
            } else if roll < 40 {
                guard let r = pickFile(v) else { return }
                try v.truncate(record: r, size: UInt64([0, 10, 900, 5000, 70_000, 400_000][rng.below(6)]))
            } else if roll < 52 {
                let d = pickDir(v)
                let es = entries(v, d)
                guard !es.isEmpty else { return }
                try v.remove(from: d, name: es[rng.below(es.count)].name)
            } else if roll < 56 {
                let d = pickDir(v)
                for e in entries(v, d).filter({ !$0.isDirectory }).prefix(30) { try? v.remove(from: d, name: e.name) }
            } else if roll < 66 {
                let d = pickDir(v)
                let es = entries(v, d)
                guard !es.isEmpty else { return }
                let e = es[rng.below(es.count)]
                let t = pickDir(v)
                let ts = entries(v, t)
                let target = chance(0.3) && !ts.isEmpty ? ts[rng.below(ts.count)].name : name()
                try v.rename(from: d, name: e.name, to: t, newName: target, replace: chance(0.6))
            } else if roll < 72 {
                guard let r = pickFile(v) else { return }
                _ = try v.link(record: r, to: pickDir(v), name: name())
            } else if roll < 78 {
                guard let r = pickFile(v) else { return }
                let n = "com.x.attr\(rng.below(4))"
                if chance(0.7) { try v.setXattr(record: r, name: n, value: data([10, 300, 5000, 70_000][rng.below(4)])) }
                else { try v.removeXattr(record: r, name: n) }
            } else if roll < 86 {
                guard let r = pickFile(v) else { return }
                switch rng.below(3) {
                case 0: try v.setSparse(record: r)
                case 1: try v.setCompressed(record: r, recompress: chance(0.7))
                default: try v.punchHole(record: r, offset: UInt64(rng.below(200_000)), length: UInt64(1 + rng.below(150_000)))
                }
            } else if roll < 89 {
                let n = name()
                _ = try v.createSymlink(in: pickDir(v), name: n, target: chance(0.5) ? "x" : "/some/where/\(n)")
            } else if roll < 93 {
                try v.dev.flush()
            } else {
                let d = pickDir(v)
                guard d != MFTRef.root else { return }
                for e in entries(v, d) { try? v.remove(from: d, name: e.name) }
            }
        } catch {}
    }
}

/// Every name the directories list (path and record), from the root down.
func crashListing(_ v: NTFSVolume) -> Set<String> {
    var out = Set<String>()
    var queue: [(UInt64, String)] = [(MFTRef.root, "")]
    var seen = Set<UInt64>()
    while let (d, p) = queue.popLast() {
        guard seen.insert(d).inserted, let es = try? v.list(dirRecord: d).entries else { continue }
        for e in es where e.name != "." && e.name != ".." && !(d == MFTRef.root && e.name.hasPrefix("$")) {
            let q = p + "/" + e.name
            out.insert(q + "#\(e.record)")
            if e.isDirectory { queue.append((e.record, q)) }
        }
    }
    return out
}

// MARK: - Running

struct CrashStats {
    var images = 0
    var bad = 0
    var prefix = (0, 0), subset = (0, 0), torn = (0, 0), tornInside = (0, 0)
    var events = 0, writes = 0, flushes = 0
    var kinds: [String: Int] = [:]
    var examples: [String] = []
}

enum CrashEvent {
    case write(UInt64, [UInt8])
    case flush
}

/// Builds the volume an operation starts from.
func crashBaseImage(_ op: CrashOp) throws -> CrashBase {
    let dev = OverlayDevice(CrashBase([UInt8](repeating: 0, count: op.size)))
    try NTFSFormatter.format(dev, options: .init(label: "crash", clusterSize: op.clusterSize))
    let v = try NTFSVolume(device: dev)
    v.dev.flushDelay = 1e9
    try op.setup(v)
    try v.finishWriting()
    let problems = try NTFSVolume(device: dev).checkReport().problems
    try expect(problems.isEmpty, "\(op.name): setup leaves problems: \(problems.prefix(3))")
    return CrashBase(dev.materialize())
}

/// Records the session of an operation; also returns the names listed before and after it.
func recordCrashSession(_ op: CrashOp, base: CrashBase) throws -> ([CrashEvent], Set<String>) {
    let before = crashListing(try NTFSVolume(device: OverlayDevice(base)))
    let dev = OverlayDevice(base)
    var events: [CrashEvent] = []
    dev.onWrite = { events.append(.write($0, $1)) }
    dev.onFlush = { events.append(.flush) }
    let v = try NTFSVolume(device: dev)
    v.dev.flushDelay = 1e9
    try op.run(v)
    try v.finishWriting()
    dev.onWrite = nil; dev.onFlush = nil
    let after = try NTFSVolume(device: dev)
    let r = try after.checkReport()
    try expect(r.problems.isEmpty, "\(op.name): the complete session leaves problems: \(r.problems.prefix(3))")
    return (events, before.intersection(crashListing(after)))
}

/// What is wrong with a crash image (nil: nothing).
func verifyCrashImage(_ base: CrashBase, _ overlay: [UInt64: [UInt8]], followUp: Bool, keep: Set<String> = []) -> [String]? {
    let dev = OverlayDevice(base, overlay: overlay)
    let v: NTFSVolume
    do { v = try NTFSVolume(device: dev) } catch { return ["open: \(error)"] }
    v.dev.flushDelay = 1e9
    let report: CheckReport
    do { report = try v.checkReport() } catch { return ["check: \(error)"] }
    if !report.problems.isEmpty {
        if let dump = ProcessInfo.processInfo.environment["NTFSTEST_CRASH_DUMP"] {
            print("---- \(report.problems.prefix(4))")
            for n in dump.split(separator: ",").compactMap({ UInt64($0) }) { print(v.recordReport(n)) }
        }
        return report.problems
    }
    if !keep.isEmpty {
        let lost = keep.subtracting(crashListing(v))
        if !lost.isEmpty { return lost.sorted().prefix(3).map { "lost: \($0)" } + ["lost: \(lost.count) names"] }
    }
    let repair = v.restoreWriteAccess()
    switch repair.outcome {
    case .restored, .notNeeded: break
    default: return ["restoreWriteAccess: \(repair.outcome) \(repair.report?.problems.prefix(3) ?? [])"]
    }
    guard followUp else { return nil }
    do {
        let w = try NTFSVolume(device: dev)
        w.dev.flushDelay = 1e9
        guard w.readOnlyReason() == nil else { return ["after the repair: \(w.readOnlyReason()!)"] }
        let f = try w.create(in: MFTRef.root, name: "after-crash.bin", directory: false)
        try w.write(record: f.record, offset: 0, bytes: bytes(20_000))
        let d = try w.create(in: MFTRef.root, name: "after-crash-dir", directory: true)
        _ = try w.create(in: d.record, name: "inner", directory: false)
        try w.remove(from: d.record, name: "inner")
        try w.finishWriting()
        let again = try NTFSVolume(device: dev).checkReport().problems
        if !again.isEmpty { return ["after a further session: " + again.prefix(3).joined(separator: "; ")] }
    } catch {
        return ["further session: \(error)"]
    }
    return nil
}

/// Builds and verifies the crash images of one operation.
func runCrashOp(_ op: CrashOp, long: Bool, seed: UInt64 = 1) throws -> CrashStats {
    let base = try crashBaseImage(op)
    let (events, keep) = try recordCrashSession(op, base: base)
    var stats = CrashStats()
    stats.events = events.count
    var writes: [(UInt64, [UInt8])] = []
    var windowStart: [Int] = []   // per write: index of the first write of its flush window
    var start = 0
    for e in events {
        switch e {
        case .write(let o, let b): windowStart.append(start); writes.append((o, b))
        case .flush: start = writes.count
        }
    }
    stats.writes = writes.count
    stats.flushes = events.count - writes.count
    var rng = CrashRNG(state: seed &+ UInt64(op.name.hashValue & 0xFFFF))

    func record(_ kind: inout (Int, Int), _ result: [String]?, _ what: String) {
        stats.images += 1
        kind.0 += 1
        guard let problems = result else { return }
        kind.1 += 1
        stats.bad += 1
        for p in Set(problems.map(CheckReport.kind)) { stats.kinds[p, default: 0] += 1 }
        if stats.examples.count < 4 { stats.examples.append("\(what): " + problems.prefix(3).joined(separator: "; ")) }
    }
    // Overlay after each prefix.
    var prefixes: [[UInt64: [UInt8]]] = [[:]]
    var cur: [UInt64: [UInt8]] = [:]
    for (o, b) in writes {
        var i = 0
        while i < b.count { cur[(o + UInt64(i)) / 512] = Array(b[i..<i + 512]); i += 512 }
        prefixes.append(cur)
    }
    func apply(_ ov: inout [UInt64: [UInt8]], _ w: (UInt64, [UInt8]), sectors: Int? = nil) {
        let n = sectors.map { $0 * 512 } ?? w.1.count
        var i = 0
        while i < n { ov[(w.0 + UInt64(i)) / 512] = Array(w.1[i..<i + 512]); i += 512 }
    }
    let n = writes.count
    // Which cut points (number of writes issued) to look at.
    var cuts = Array(0...n)
    let maxPrefix = long ? Int.max : 160
    if cuts.count > maxPrefix {
        cuts = (0..<maxPrefix).map { $0 * n / (maxPrefix - 1) }
        cuts = Array(Set(cuts)).sorted()
    }
    // (a) prefixes.
    for k in cuts {
        let followUp = long || k == n || k % 7 == 0
        record(&stats.prefix, verifyCrashImage(base, prefixes[k], followUp: followUp, keep: keep), "prefix \(k)/\(n)")
    }
    // (b) subsets of a flush window.
    let subsetsPerCut = long ? 6 : 2
    var subsetBudget = long ? Int.max : 120
    for k in cuts where k > 0 {
        let ws = windowStart[k - 1]
        let m = k - ws
        guard m >= 2 else { continue }
        for _ in 0..<subsetsPerCut where subsetBudget > 0 {
            subsetBudget -= 1
            var ov = prefixes[ws]
            var mask: [Bool] = (0..<m).map { _ in rng.below(2) == 1 }
            if mask.allSatisfy({ $0 }) { mask[rng.below(m)] = false }
            for i in 0..<m where mask[i] { apply(&ov, writes[ws + i]) }
            record(&stats.subset, verifyCrashImage(base, ov, followUp: long, keep: keep), "subset of writes \(ws)..<\(k)")
        }
    }
    // (c) the last write torn.
    var tornBudget = long ? Int.max : 80
    for k in cuts where k > 0 && tornBudget > 0 {
        let w = writes[k - 1]
        let sectors = w.1.count / 512
        guard sectors > 1 else { continue }
        // Tears on 4 KB boundaries inside the write, and one inside a 4 KB unit.
        var boundaries: [Int] = []
        var s = 1
        while s < sectors {
            if (w.0 / 512 + UInt64(s)) % 8 == 0 { boundaries.append(s) }
            s += 1
        }
        if !long && boundaries.count > 3 { boundaries = [boundaries.first!, boundaries[boundaries.count / 2], boundaries.last!] }
        for j in boundaries {
            tornBudget -= 1
            var ov = prefixes[k - 1]
            apply(&ov, w, sectors: j)
            record(&stats.torn, verifyCrashImage(base, ov, followUp: false, keep: keep), "write \(k - 1) torn after sector \(j)")
        }
        let inside = (1..<sectors).filter { (w.0 / 512 + UInt64($0)) % 8 != 0 }
        if let j = inside.isEmpty ? nil : inside[rng.below(inside.count)] {
            var ov = prefixes[k - 1]
            apply(&ov, w, sectors: j)
            // A tear inside a record or an index block is caught by its fixups (a problem the
            // check reports, see README); it must never pass the check with names lost.
            let r = verifyCrashImage(base, ov, followUp: false, keep: keep)
            stats.tornInside.0 += 1
            if let r {
                stats.tornInside.1 += 1
                if r.allSatisfy({ $0.hasPrefix("lost: ") }) { record(&stats.torn, r, "write \(k - 1) torn after sector \(j) (inside a unit) passes the check") }
            }
        }
    }
    return stats
}

func describe(_ name: String, _ s: CrashStats) -> String {
    var line = String(format: "%-30@ events %5d (writes %5d, flushes %3d)  images %5d  with problems %5d", name as NSString,
                      s.events, s.writes, s.flushes, s.images, s.bad)
    line += "  [prefix \(s.prefix.1)/\(s.prefix.0), subset \(s.subset.1)/\(s.subset.0), torn@4K \(s.torn.1)/\(s.torn.0); torn inside a unit \(s.tornInside.1)/\(s.tornInside.0)]"
    return line
}

/// The long form: every operation, a table of results.
func crashConsistencyMain(long: Bool) -> Int32 {
    let only = ProcessInfo.processInfo.environment["NTFSTEST_CRASH_OPS"].map { Set($0.split(separator: ",").map(String.init)) }
    var failed = 0
    var total = 0
    let fuzzCount = long ? Int(ProcessInfo.processInfo.environment["NTFSTEST_CRASH_FUZZ"] ?? "") ?? 24 : 4
    let all = crashOps + (1...max(1, fuzzCount)).map { fuzzCrashOp(seed: UInt64($0)) }
    for op in all where only == nil || only!.contains(op.name) {
        let t0 = Date()
        do {
            let s = try runCrashOp(op, long: long)
            total += s.images
            if s.bad > 0 { failed += 1 }
            print(describe(op.name, s) + String(format: "  %.1fs", Date().timeIntervalSince(t0)))
            for (k, c) in s.kinds.sorted(by: { $0.value > $1.value }).prefix(6) { print("      \(c)× \(k)") }
            for e in s.examples.prefix(2) { print("      e.g. \(e.prefix(400))") }
        } catch {
            failed += 1
            print("\(op.name): \(error)")
        }
    }
    print("crash images checked: \(total); operations with problems: \(failed)")
    return failed == 0 ? 0 : 1
}

// MARK: - Timing

/// Creates and writes many small files and one big file on an image file (real flushes).
func crashPerfMain() -> Int32 {
    do {
        try? FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: workDir) }
        let count = Int(ProcessInfo.processInfo.environment["NTFSTEST_CRASH_PERF_FILES"] ?? "") ?? 2000
        for round in 0..<2 {
            let p = try makeImage("perf\(round)", size: 512 << 20)
            let v = try NTFSVolume(device: try FileDevice(path: p, writable: true))
            let t0 = Date()
            let d = try v.create(in: MFTRef.root, name: "many", directory: true)
            let small = bytes(3000)
            for i in 0..<count {
                let f = try v.create(in: d.record, name: "small-file-\(i).dat", directory: false)
                try v.write(record: f.record, offset: 0, bytes: small)
                try v.setTimes(record: f.record, modified: NTFSTime.now())
            }
            try v.finishWriting()
            let t1 = Date()
            let big = try v.create(in: MFTRef.root, name: "big.bin", directory: false)
            let chunk = bytes(1 << 20)
            for i in 0..<50 { try v.write(record: big.record, offset: UInt64(i) << 20, bytes: chunk) }
            try v.finishWriting()
            let t2 = Date()
            let problems = try NTFSVolume(device: try FileDevice(path: p, writable: false)).checkReport().problems
            print(String(format: "run %d: %d small files %.2fs (%.0f files/s), 50 MB %.2fs (%.1f MB/s)%@", round, count,
                         t1.timeIntervalSince(t0), Double(count) / t1.timeIntervalSince(t0),
                         t2.timeIntervalSince(t1), 50 / t2.timeIntervalSince(t1),
                         problems.isEmpty ? "" : "  PROBLEMS: \(problems.prefix(3))"))
            try? FileManager.default.removeItem(atPath: p)
        }
        return 0
    } catch {
        print("perf: \(error)")
        return 1
    }
}

let crashConsistencyScenarios: [Scenario] = [
    // Replace view-index trees repeatedly before the next sync. A slot available to the
    // newest tree may still be reachable through an older root on the actual medium.
    Scenario(name: "crash_view_index_ordering") {
        let reparse = CrashOp(name: "reparse_block_reuse", setup: { v in
            for i in 0..<140 { _ = try v.createSymlink(in: MFTRef.root, name: "s\(i)", target: "x") }
        }) { v in
            // The separators at and beside the first 4 KiB leaf boundary force rebuilds.
            for i in 124...129 { try rm(v, "/", "s\(i)") }
            _ = try v.createSymlink(in: MFTRef.root, name: "later", target: "x")
        }
        func descriptor(_ i: UInt32) -> [UInt8] {
            var sd = [UInt8](repeating: 0, count: 20)
            sd[0] = 1; sd[2] = 4; sd[3] = 0x80; sd[4] = 20
            return sd + [1, 1, 0, 0, 0, 0, 0, 5] + leBytes(Int64(i), 4)
        }
        let secure = CrashOp(name: "security_block_reuse", setup: { v in
            for i: UInt32 in 5000..<5020 {
                try expect(try v.addSecurityDescriptor(descriptor(i)) != nil, "setup $Secure \(i)")
            }
        }) { v in
            for i: UInt32 in 5020..<5024 {
                try expect(try v.addSecurityDescriptor(descriptor(i)) != nil, "$Secure \(i)")
            }
        }
        for op in [reparse, secure] {
            let stats = try runCrashOp(op, long: false)
            try expect(stats.bad == 0, "\(op.name): \(stats.bad)/\(stats.images): \(stats.examples.prefix(3))")
        }
        return []
    },
    // Appending to and removing from a non-full $R leaf should write that leaf only.
    Scenario(name: "reparse_leaf_writes") {
        let dev = OverlayDevice(CrashBase([UInt8](repeating: 0, count: 24 << 20)))
        try NTFSFormatter.format(dev)
        let v = try NTFSVolume(device: dev)
        v.dev.flushDelay = 1e9
        for i in 0..<300 { _ = try v.createSymlink(in: MFTRef.root, name: "s\(i)", target: "x") }
        try v.finishWriting()
        guard let allocation = try v.resolve("/$Extend/$Reparse").attribute(.indexAllocation, name: Array("$R".utf16))
        else { throw TestFailure(description: "fixture: $R has no allocation") }
        let spans = allocation.runs.compactMap { run -> Range<UInt64>? in
            guard let lcn = run.lcn else { return nil }
            return UInt64(lcn) * UInt64(v.clusterSize)..<UInt64(lcn + run.length) * UInt64(v.clusterSize)
        }
        var written = 0
        dev.onWrite = { offset, bytes in
            for span in spans {
                let start = max(offset, span.lowerBound)
                let end = min(offset + UInt64(bytes.count), span.upperBound)
                if start < end { written += Int(end - start) }
            }
        }
        _ = try v.createSymlink(in: MFTRef.root, name: "extra", target: "x")
        try v.finishWriting()
        try expect(written == v.boot.indexBlockSize, "insert wrote \(written) bytes of $R")
        written = 0
        try rm(v, "/", "extra")
        try v.finishWriting()
        try expect(written == v.boot.indexBlockSize, "remove wrote \(written) bytes of $R")
        try expect(try NTFSVolume(device: dev).check().isEmpty, "leaf edits changed the tree")
        return []
    },
    // One 4 KiB INDX block in two 2 KiB mapping pairs. Fail the removal after staging the
    // index change and the deleted file's record, then observe each device write of the undo.
    Scenario(name: "rollback_fragmented_index") {
        let image = try makeImage("undo_subblock", size: 24 << 20, options: .init(clusterSize: 2048))
        let initial = try openWritable(image)
        let d = try initial.create(in: MFTRef.root, name: "d", directory: true)
        for i in 0..<12 { _ = try initial.create(in: d.record, name: "item\(i)", directory: false) }
        try initial.finishWriting()
        guard let alloc = try initial.file(d.record).attribute(.indexAllocation, name: Array("$I30".utf16)),
              alloc.runs.count == 1, let first = alloc.runs.first, let lcn = first.lcn,
              first.length >= 2, first.length < 128,
              let bm = try initial.file(MFTRef.mft).attribute(.bitmap)?.runs.first?.lcn else {
            throw TestFailure(description: "fixture: index or MFT bitmap")
        }
        try RawImage(image).editRecord(d.record) { b in
            guard let p = RawImage.findAttribute(b, 0xA0, named: true) else { throw TestFailure(description: "fixture: index") }
            let pairs: [UInt8] = [0x41, 1] + leBytes(lcn, 4) + [0x11, UInt8(first.length - 1), 1, 0]
            try RawImage.setMappingPairs(&b, at: p, pairs)
        }
        try checkImage(image)
        let dev = OverlayDevice(CrashBase(Array(try Data(contentsOf: URL(fileURLWithPath: image)))))
        let v = try NTFSVolume(device: dev)
        v.dev.flushDelay = 1e9
        let start = UInt64(lcn) * 2048, end = start + 4096
        var complete = 0, partial = 0
        dev.onWrite = { offset, bytes in
            let stop = offset + UInt64(bytes.count)
            if offset < end && stop > start {
                if offset <= start && stop >= end { complete += 1 } else { partial += 1 }
            }
        }
        dev.failNextReadAt = UInt64(bm) * 2048
        do {
            try v.remove(from: d.record, name: "item1")
            throw TestFailure(description: "fixture: deletion succeeded")
        } catch NTFSError.io("injected rollback") {}
        try v.finishWriting()
        try expect(complete >= 1 && partial == 0, "INDX: \(complete) complete writes, \(partial) partial writes")
        let after = try NTFSVolume(device: dev)
        try expect(try after.resolve("/d/item1").record > 0 && after.check().isEmpty, "rollback lost the file")
        return []
    },
    // Every operation: crash images (prefixes, subsets of flush windows, torn writes) must
    // check clean and become writable again (a shorter form of NTFSTEST_CRASH=long).
    Scenario(name: "crash_consistency_ordering") {
        var bad: [String] = []
        for op in crashOps + (1...3).map({ fuzzCrashOp(seed: UInt64($0)) }) {
            let s = try runCrashOp(op, long: false)
            if ProcessInfo.processInfo.environment["NTFSTEST_VERBOSE"] != nil { print("  " + describe(op.name, s)) }
            if s.bad > 0 { bad.append("\(op.name): \(s.bad)/\(s.images) images: \(s.examples.first ?? "")") }
        }
        try expect(bad.isEmpty, bad.prefix(4).joined(separator: " | "))
        return []
    },
]
