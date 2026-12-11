import Foundation
import NTFSCore

// Regression scenarios for the third review round: index changes that fail for lack of space
// must change nothing (delete and rename on a full volume), a directory's first index blocks
// must not be refused when they fit, attributes of one type must be sorted by NTFS collation,
// attribute instances must stay unique, and extended attribute / link reads must not use a
// stale snapshot's clusters.

/// Names of the real entries in a directory's index root (the end entry left out).
private func rootNames(_ v: NTFSVolume, _ dir: UInt64) throws -> [String] {
    guard let root = try v.file(dir).attribute(.indexRoot, name: Array("$I30".utf16)) else {
        throw TestFailure(description: "no $INDEX_ROOT")
    }
    let b = root.value
    var p = 0x10 + Int(b.le32(0x10))
    var out: [String] = []
    while p + 16 <= b.count {
        let len = Int(b.le16(p + 8)), flags = b.le16(p + 12)
        if flags & 2 != 0 || len < 16 { break }
        let n = Int(b[p + 16 + 0x40])
        out.append(String(decoding: (0..<n).map { b.le16(p + 16 + 0x42 + 2 * $0) }, as: UTF16.self))
        p += len
    }
    return out
}

/// Fills every free cluster with a file in the root folder.
private func fillVolume(_ v: NTFSVolume) throws {
    let f = try v.create(in: MFTRef.root, name: "filler", directory: false)
    let cs = UInt64(v.clusterSize)
    var size: UInt64 = 0
    var step = try v.freeClusters() * cs
    while step >= cs {
        do {
            try v.truncate(record: f.record, size: size + step)
            size += step
        } catch NTFSError.noSpace {
            step /= 2
        }
    }
    let left = try v.freeClusters()
    try expect(left == 0, "volume not full: \(left) clusters free")
}

private func names(_ v: NTFSVolume, _ dir: UInt64) throws -> Set<String> {
    Set(try v.list(dirRecord: dir).entries.map(\.name))
}

private func problems(_ v: NTFSVolume) throws -> [String] {
    try v.finishWriting()
    return try v.check()
}

/// `count` names of 100 units sorting before "m" (a…) or after it (z…).
private func longNames(_ c: Character, _ count: Int) -> [String] {
    (1...count).map { String(repeating: c, count: 96) + String(format: "%04d", $0) }
}

/// Raw attribute headers of a record: (type, name, instance).
private func rawAttributes(_ image: String, _ record: UInt64) throws -> [(type: UInt32, name: String, instance: UInt16)] {
    var out: [(UInt32, String, UInt16)] = []
    try RawImage(image).editRecord(record) { b in
        var p = Int(b.le16(0x14))
        while p + 8 <= b.count, b.le32(p) != 0xFFFF_FFFF {
            let n = Int(b[p + 9]), o = Int(b.le16(p + 10))
            out.append((b.le32(p), String(decoding: (0..<n).map { b.le16(p + o + 2 * $0) }, as: UTF16.self), b.le16(p + 14)))
            p += Int(b.le32(p + 4))
        }
    }
    return out
}

let atomicityScenarios: [Scenario] = [
    // Deleting an entry of the index root whose neighbours (taking its place) have longer keys:
    // the root has to grow, but its record is full and a new block needs clusters the full
    // volume doesn't have. The delete fails with noSpace and changes nothing; before, the
    // neighbour had already left its leaf, so an unrelated file lost its directory entry.
    Scenario(name: "atomic_remove_inner_entry_full_volume") {
        let image = try makeImage("atomic_remove", size: 24 << 20)
        let v = try NTFSVolume(device: try FileDevice(path: image, writable: true))
        // A 130-unit name leaves the record room for one short separator in the root, not a long one.
        let d = try v.create(in: MFTRef.root, name: String(repeating: "d", count: 130), directory: true)
        let a = longNames("a", 7), z = longNames("z", 7)
        // The leaf overflows on the last name with 7 long names either side of "m": the split
        // puts "m" (the balanced middle) up into the root.
        _ = try v.create(in: d.record, name: "m", directory: false)
        for i in 0..<7 {
            _ = try v.create(in: d.record, name: a[i], directory: false)
            _ = try v.create(in: d.record, name: z[i], directory: false)
        }
        let inRoot = try rootNames(v, d.record)
        try expect(inRoot == ["m"], "setup: root holds \(inRoot)")
        try fillVolume(v)
        let before = try names(v, d.record)
        do {
            try v.remove(from: d.record, name: "m")
            // Fine too, as long as everything else is still there.
            try expect(try names(v, d.record) == before.subtracting(["m"]), "entries after the delete")
        } catch NTFSError.noSpace {
            let after = try names(v, d.record)
            try expect(after == before, "a failed delete changed the directory: lost \(before.subtracting(after).map { $0.prefix(8) })")
        }
        let p = try problems(v)
        try expect(p.isEmpty, "check after the delete: \(p.prefix(4))")
        // With room again the delete goes through.
        try v.remove(from: MFTRef.root, name: "filler")
        if (try? v.lookup(dirRecord: d.record, name: "m")) != nil { try v.remove(from: d.record, name: "m") }
        try expect(try names(v, d.record) == before.subtracting(["m"]), "entries after the delete with room")
        try v.finishWriting()
        return [image]
    },

    // A rename whose new entry doesn't fit (the leaf must split, the full volume has no
    // clusters for a block) after the old entry left an inner node: everything is put back,
    // so the file keeps its name. Before, putting the old entry back needed the same split,
    // failed silently, and the file was left in no directory.
    Scenario(name: "atomic_rename_rollback_full_volume") {
        let image = try makeImage("atomic_rename", size: 24 << 20)
        let v = try NTFSVolume(device: try FileDevice(path: image, writable: true))
        let d = try v.create(in: MFTRef.root, name: "dir", directory: true)
        let big = String(repeating: "m", count: 255), newBig = String(repeating: "n", count: 255)
        let a = longNames("a", 6), z = longNames("z", 12)
        // 6 names either side of the 255-unit one: the split makes it the separator (in a
        // block below the root, which can't hold it).
        _ = try v.create(in: d.record, name: big, directory: false)
        for i in 0..<6 {
            _ = try v.create(in: d.record, name: a[i], directory: false)
            _ = try v.create(in: d.record, name: z[i], directory: false)
        }
        // The right leaf filled up to just short of taking another 255-unit name.
        for i in 6..<12 { _ = try v.create(in: d.record, name: z[i], directory: false) }
        try fillVolume(v)
        let before = try names(v, d.record)
        do {
            try v.rename(from: d.record, name: big, to: d.record, newName: newBig, replace: false)
            try expect(try names(v, d.record) == before.subtracting([big]).union([newBig]), "entries after the rename")
        } catch NTFSError.noSpace {
            let after = try names(v, d.record)
            try expect(after == before, "a failed rename changed the directory: lost \(before.subtracting(after).map { $0.prefix(8) })")
            try expect(try v.lookup(dirRecord: d.record, name: big).file.fileNames.first?.name == Array(big.utf16),
                       "the file's own name changed")
        }
        let p = try problems(v)
        try expect(p.isEmpty, "check after the rename: \(p.prefix(4))")
        try v.remove(from: MFTRef.root, name: "filler")
        if (try? v.lookup(dirRecord: d.record, name: big)) != nil {
            try v.rename(from: d.record, name: big, to: d.record, newName: newBig, replace: false)
        }
        try expect(try names(v, d.record) == before.subtracting([big]).union([newBig]), "entries after the rename with room")
        try v.finishWriting()
        return [image]
    },

    // A directory with a long name, its attribute list in clusters and its streams in an
    // extension record has just room in its record for the first index blocks' attributes
    // (0x78 bytes): its first block must be made, not refused with ENOSPC on an empty volume.
    Scenario(name: "first_index_block_fits_exactly") {
        let image = try makeImage("first_block", size: 40 << 20)
        let v = try NTFSVolume(device: try FileDevice(path: image, writable: true))
        let d = try v.create(in: MFTRef.root, name: String(repeating: "L", count: 242), directory: true)
        // Extended attributes until the list no longer fits in the record (it moves to clusters).
        var i = 0
        while i < 40, try !(v.file(d.record).attribute(.attributeList)?.nonResident ?? false) {
            try v.setXattr(record: d.record, name: "user.attribute.\(i)", value: [UInt8](repeating: UInt8(i), count: 200))
            i += 1
        }
        try expect(try v.file(d.record).attribute(.attributeList)?.nonResident == true, "setup: list still resident")
        try v.finishWriting()
        let base = try rawAttributes(image, d.record).map(\.type)
        try expect(base == [0x10, 0x20, 0x30, 0x90], "setup: base record holds \(base.map { String($0, radix: 16) })")
        // One 10-unit entry fills the root; the record then has 0x20 bytes free.
        _ = try v.create(in: d.record, name: "first-name", directory: false)
        for k in 0..<30 { _ = try v.create(in: d.record, name: "entry \(k)", directory: false) }
        let count = try names(v, d.record).count
        try expect(count == 31, "entries: \(count)")
        try expect(try v.file(d.record).attribute(.indexAllocation, name: Array("$I30".utf16)) != nil, "no index blocks")
        try v.finishWriting()
        return [image]
    },

    // Named streams of one record are sorted the way NTFS collates names (case-insensitive
    // first): other drivers stop looking at the first attribute sorting after the wanted one,
    // so binary order hid "com.apple.quarantine" behind "Zone.Identifier" from them.
    Scenario(name: "streams_sorted_by_collation") {
        let image = try makeImage("stream_order", size: 32 << 20)
        let v = try NTFSVolume(device: try FileDevice(path: image, writable: true))
        let f = try v.create(in: MFTRef.root, name: "file.txt", directory: false)
        for n in ["com.apple.quarantine", "com.apple.TextEncoding", "Zone.Identifier", "user.B", "user.a", "Xy"] {
            try v.setXattr(record: f.record, name: n, value: [1, 2, 3])
        }
        try v.finishWriting()
        let streams = try rawAttributes(image, f.record).filter { $0.type == 0x80 && !$0.name.isEmpty }.map(\.name)
        let wanted = streams.sorted { x, y in
            let (ux, uy) = (x.uppercased(), y.uppercased())
            return ux != uy ? Array(ux.utf16).lexicographicallyPrecedes(Array(uy.utf16)) : Array(x.utf16).lexicographicallyPrecedes(Array(y.utf16))
        }
        try expect(streams == wanted, "record order \(streams)")
        return [image]
    },

    // Rewriting the same extended attribute over and over (macOS updates some on every open)
    // keeps its instance number; after the record's 16-bit counter wraps, no two attributes
    // share an instance.
    Scenario(name: "xattr_rewrite_keeps_instances_unique") {
        let image = try makeImage("instances", size: 32 << 20)
        let v = try NTFSVolume(device: try FileDevice(path: image, writable: true))
        let f = try v.create(in: MFTRef.root, name: "file.txt", directory: false)
        /// Instances in the record are unique, also for a new attribute added now.
        func checkInstances(_ k: Int) throws {
            try v.setXattr(record: f.record, name: "user.other", value: [7])
            try v.finishWriting()
            let inst = try rawAttributes(image, f.record).map(\.instance)
            try expect(Set(inst).count == inst.count, "after \(k) rewrites: instances \(inst)")
            try v.removeXattr(record: f.record, name: "user.other")
        }
        for k in 0..<65_545 {
            try v.setXattr(record: f.record, name: "com.apple.lastuseddate#PS", value: [UInt8](repeating: UInt8(k & 0xFF), count: 16))
            // Around the point where a counter advancing on every rewrite wraps to the
            // instances of $STANDARD_INFORMATION, $FILE_NAME and $DATA.
            if k >= 65_525 { try checkInstances(k) }
        }
        return [image]
    },

    // getxattr with a file snapshot taken before a setxattr that freed the old value's clusters
    // (and writes that reused them) reads the current value, not another file's bytes.
    Scenario(name: "xattr_read_ignores_stale_snapshot") {
        let image = try makeImage("stale_xattr", size: 64 << 20)
        let v = try NTFSVolume(device: try FileDevice(path: image, writable: true))
        let f = try v.create(in: MFTRef.root, name: "file.txt", directory: false)
        let name = "com.apple.metadata:kMDItemWhereFroms"
        try v.setXattr(record: f.record, name: name, value: [UInt8](repeating: 0xAA, count: 8192))
        let snapshot = try v.file(f.record)
        try v.setXattr(record: f.record, name: name, value: [UInt8](repeating: 0xBB, count: 8192))
        // Reuse the freed clusters.
        var k = 0
        while true {
            guard let g = try? v.create(in: MFTRef.root, name: "fill\(k)", directory: false) else { break }
            k += 1
            if (try? v.write(record: g.record, offset: 0, bytes: [UInt8](repeating: 0x49, count: 1 << 20))) == nil { break }
        }
        let got = try v.xattr(snapshot, name: name)
        try expect(got == [UInt8](repeating: 0xBB, count: 8192), "stale snapshot read \(got.map { String(format: "%02x", $0.first ?? 0) } ?? "nil")")
        try expect(try v.xattr(record: f.record, sequence: f.sequence, name: name) == [UInt8](repeating: 0xBB, count: 8192),
                   "read by record")
        try expect(try v.xattrNames(record: f.record, sequence: f.sequence) == [name], "names by record")
        // A link deleted since the snapshot: its target is not read from freed clusters.
        let target = String(repeating: "가", count: 341)   // 1023 bytes: reparse data in clusters
        for k in 0..<4 { try? v.remove(from: MFTRef.root, name: "fill\(k)") }
        let link = try v.createSymlink(in: MFTRef.root, name: "link", target: target)
        let linkSnapshot = try v.file(link.record)
        try expect(try v.linkTarget(record: link.record, sequence: link.sequence) == target, "link target by record")
        try v.remove(from: MFTRef.root, name: "link")
        do {
            let t = try v.linkTarget(linkSnapshot)
            try expect(t == nil, "deleted link's target read: \(t?.prefix(8) ?? "")")
        } catch NTFSError.notFound {}
        try v.finishWriting()
        return [image]
    },
]
