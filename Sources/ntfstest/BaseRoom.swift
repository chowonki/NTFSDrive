import Foundation
import NTFSCore

// Regression scenarios for a full base MFT record (`makeRoomInBase`): changes that grow a base
// record must make room there (streams to extension records, the attribute list to clusters,
// index root entries down into blocks, a descriptor to $Secure) instead of failing with ENOSPC
// or ENAMETOOLONG on a volume with plenty of free space.

private func layout(_ v: NTFSVolume, _ r: UInt64) -> String {
    guard let f = try? v.file(r) else { return "unreadable" }
    return "attrList=\(f.hasAttributeList) ext=\(f.extensionRecords.count) " +
        f.attributes.map { "0x\(String($0.type, radix: 16))\($0.nonResident ? "n" : "r"):\($0.size)" }.joined(separator: " ")
}

/// A raw resident attribute record with a name.
private func rawNamedResident(_ type: UInt32, name: [UInt16], _ value: [UInt8], instance: UInt16) -> [UInt8] {
    let valueOfs = (0x18 + 2 * name.count + 7) / 8 * 8
    var a = [UInt8](repeating: 0, count: (valueOfs + value.count + 7) / 8 * 8)
    a.setLE32(0, type); a.setLE32(4, UInt32(a.count)); a[9] = UInt8(name.count); a.setLE16(10, 0x18)
    a.setLE16(14, instance); a.setLE32(0x10, UInt32(value.count)); a.setLE16(0x14, UInt16(valueOfs))
    for (i, c) in name.enumerated() { a.setLE16(0x18 + 2 * i, c) }
    a.replaceSubrange(valueOfs..<valueOfs + value.count, with: value)
    return a
}

/// Gives directory `dir` the layout Windows (and earlier NTFS Drive versions) leave behind once
/// its named streams moved out: the base record keeps $STANDARD_INFORMATION, $FILE_NAME,
/// $INDEX_ROOT and a resident $ATTRIBUTE_LIST naming `streams`, which live (resident) in the
/// extension record `spare` (a free record).
private func moveStreamsToExtension(_ image: String, dir: UInt64, spare: UInt64, streams: [(String, [UInt8])]) throws {
    let v = try NTFSVolume(device: try FileDevice(path: image, writable: false))
    guard let bm = try v.file(MFTRef.mft).attribute(.bitmap), let bmRun = bm.runs.first, let bmLCN = bmRun.lcn,
          UInt64(bmRun.length) * UInt64(v.clusterSize) * 8 > spare else { throw TestFailure(description: "$MFT bitmap") }
    let raw = try RawImage(image)
    var baseSeq: UInt16 = 0
    var baseAttrs: [(type: UInt32, name: [UInt16], instance: UInt16)] = []
    try raw.editRecord(dir) { b in
        baseSeq = b.le16(0x10)
        var p = Int(b.le16(0x14))
        while b.le32(p) != 0xFFFF_FFFF {
            let n = Int(b[p + 9]), o = Int(b.le16(p + 10))
            baseAttrs.append((b.le32(p), (0..<n).map { b.le16(p + o + 2 * $0) }, b.le16(p + 14)))
            p += Int(b.le32(p + 4))
        }
    }
    var extSeq: UInt16 = 0
    let sorted = streams.map { (Array($0.0.utf16), $0.1) }.sorted { $0.0.lexicographicallyPrecedes($1.0) }
    try raw.editRecord(spare) { b in
        extSeq = b.le16(0x10)
        let attrs = Int(b.le16(0x14))
        var body: [UInt8] = []
        for (i, s) in sorted.enumerated() { body += rawNamedResident(0x80, name: s.0, s.1, instance: UInt16(i)) }
        body += [0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]
        b.replaceSubrange(attrs..<attrs + body.count, with: body)
        b.setLE16(0x12, 0)                       // link count
        b.setLE16(0x16, 1)                       // in use
        b.setLE32(0x18, UInt32(attrs + body.count))
        b.setLE64(0x20, dir | UInt64(baseSeq) << 48)
        b.setLE16(0x28, UInt16(sorted.count))
    }
    func entry(_ type: UInt32, _ name: [UInt16], _ rec: UInt64, _ seq: UInt16, _ instance: UInt16) -> [UInt8] {
        let len = (0x1A + 2 * name.count + 7) / 8 * 8
        var e = [UInt8](repeating: 0, count: len)
        e.setLE32(0, type); e.setLE16(4, UInt16(len)); e[6] = UInt8(name.count); e[7] = 0x1A
        e.setLE64(0x10, rec | UInt64(seq) << 48); e.setLE16(0x18, instance)
        for (i, c) in name.enumerated() { e.setLE16(0x1A + 2 * i, c) }
        return e
    }
    var list: [UInt8] = []
    for a in baseAttrs where a.type < 0x80 { list += entry(a.type, a.name, dir, baseSeq, a.instance) }
    for (i, s) in sorted.enumerated() { list += entry(0x80, s.0, spare, extSeq, UInt16(i)) }
    for a in baseAttrs where a.type > 0x80 { list += entry(a.type, a.name, dir, baseSeq, a.instance) }
    try raw.editRecord(dir) { b in try RawImage.insertResident(&b, type: 0x20, value: list) }
    let at = UInt64(bmLCN) * UInt64(v.clusterSize) + spare / 8
    var byte = raw.read(at, 1)
    byte[0] |= 1 << UInt8(spare % 8)
    raw.write(at, byte)
}

let baseRoomScenarios: [Scenario] = [
    // A: a folder holding ~6 files has an $INDEX_ROOT that nearly fills its record; Finder info
    // (a color tag), a resource fork or any extended attribute failed with ENOSPC. The root's
    // entries now move down into an index block.
    Scenario(name: "base_room_dir_xattr_full_index_root") {
        let path = try makeImage("base_room_a")
        let v = try openWritable(path)
        for files in 0..<12 {
            let dir = try v.create(in: MFTRef.root, name: "dir\(files)", directory: true)
            for k in 0..<files { _ = try v.create(in: dir.record, name: "file\(k).txt", directory: false) }
            var info = [UInt8](repeating: 0, count: 32); info[9] = 0x0C
            let big = (0..<1000).map { UInt8(truncatingIfNeeded: $0 &* 13) }
            var fork = [UInt8](repeating: 0, count: 100); fork[0] = 0x54
            for (name, value) in [(MacXattr.finderInfo, info), (MacXattr.resourceFork, fork), ("user.big", big), ("user.small", [1, 2, 3])] {
                do { try v.setXattr(record: dir.record, name: name, value: value) }
                catch { throw TestFailure(description: "\(files) files: setxattr \(name): \(error) [\(layout(v, dir.record))]") }
            }
            let f = try v.file(dir.record)
            try expect(try v.xattr(f, name: MacXattr.finderInfo) == info, "\(files) files: Finder info")
            try expect(try v.xattr(f, name: MacXattr.resourceFork) == fork, "\(files) files: resource fork")
            try expect(try v.xattr(f, name: "user.big") == big, "\(files) files: 1000-byte value")
            try expect(try v.xattr(f, name: "user.small") == [1, 2, 3], "\(files) files: small value")
            let names = Set(try v.list(dirRecord: dir.record).entries.map(\.name))
            try expect(names == Set((0..<files).map { "file\($0).txt" }), "\(files) files: entries \(names.sorted())")
        }
        try checkOpen(v, "after the extended attributes")
        return [path]
    },

    // B: rename turned any failure to insert the new $FILE_NAME into ENAMETOOLONG. A folder with
    // 4 extended attributes and 400 files (a resident attribute list nearly filling the record)
    // could not take a 100-character name. Now the list moves to clusters; only a name longer
    // than 255 UTF-16 units is ENAMETOOLONG.
    Scenario(name: "base_room_rename_dir_with_xattrs") {
        let path = try makeImage("base_room_b")
        let v = try openWritable(path)
        let dir = try v.create(in: MFTRef.root, name: "dir", directory: true)
        for i in 0..<4 {
            try v.setXattr(record: dir.record, name: "com.example." + String(repeating: "x", count: 20) + "\(i)",
                           value: [UInt8](repeating: 0x41, count: 30))
        }
        for k in 0..<400 { _ = try v.create(in: dir.record, name: "file\(k).txt", directory: false) }
        var current = "dir"
        for len in [100, 131, 160, 200, 250, 255] {
            let nn = String(repeating: "n", count: len - 3) + "\(len)"
            do { try v.rename(from: MFTRef.root, name: current, to: MFTRef.root, newName: nn, replace: false) }
            catch { throw TestFailure(description: "rename to a \(len)-char name: \(error) [\(layout(v, dir.record))]") }
            current = nn
            try expect(try v.lookup(dirRecord: MFTRef.root, name: nn).entry.record == dir.record, "lookup \(len)-char name")
        }
        do {
            try v.rename(from: MFTRef.root, name: current, to: MFTRef.root, newName: String(repeating: "m", count: 256), replace: false)
            throw TestFailure(description: "a 256-unit name was accepted")
        } catch NTFSError.nameTooLong {}
        try expect(try v.list(dirRecord: dir.record).entries.count == 400, "entries after the renames")
        for i in 0..<4 {
            let n = "com.example." + String(repeating: "x", count: 20) + "\(i)"
            try expect(try v.xattr(try v.file(dir.record), name: n) == [UInt8](repeating: 0x41, count: 30), "xattr \(i)")
        }
        try checkOpen(v, "after the renames")
        return [path]
    },

    // C: a downloaded file (long name, kMDItemWhereFroms and com.apple.quarantine) could not
    // get its first 14 KB: no room to turn resident $DATA into a non-resident one.
    Scenario(name: "base_room_write_long_name_with_xattrs") {
        let path = try makeImage("base_room_c")
        let v = try openWritable(path)
        for nameLen in [20, 100, 140, 158, 200, 240, 255] {
            let name = String(repeating: "가", count: nameLen - 4) + ".txt"
            let f = try v.create(in: MFTRef.root, name: name, directory: false)
            try v.setXattr(record: f.record, name: "com.apple.metadata:kMDItemWhereFroms", value: [UInt8](repeating: 0x62, count: 216))
            try v.setXattr(record: f.record, name: "com.apple.quarantine", value: [UInt8](repeating: 0x71, count: 238))
            let data = (0..<14202).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ nameLen) }
            do { try v.write(record: f.record, offset: 0, bytes: data) }
            catch { throw TestFailure(description: "\(nameLen)-char name: write: \(error) [\(layout(v, f.record))]") }
            try expect(try v.read(record: f.record, sequence: nil, offset: 0, count: data.count) == data, "\(nameLen)-char name: contents")
            let g = try v.file(f.record)
            try expect(try v.xattr(g, name: "com.apple.quarantine") == [UInt8](repeating: 0x71, count: 238), "\(nameLen): quarantine")
            try expect(try v.xattr(g, name: "com.apple.metadata:kMDItemWhereFroms") == [UInt8](repeating: 0x62, count: 216), "\(nameLen): where froms")
        }
        try checkOpen(v, "after the writes")
        return [path]
    },

    // D: a folder whose 3 long-named streams live in an extension record, with a resident
    // attribute list (528 bytes) and $INDEX_ROOT in the base record: create, mkdir, symlink and
    // rename into it all failed with ENOSPC. Now the list moves to clusters.
    Scenario(name: "base_room_dir_resident_list_new_entries") {
        let path = try makeImage("base_room_d")
        let streams: [(String, [UInt8])] = [
            ("com.test.long" + String(repeating: "z", count: 100), [UInt8](repeating: 2, count: 39)),
            ("com.apple.metadata.kMDItemWhereFroms", [UInt8](repeating: 3, count: 120)),
            ("com.example.abcd", [UInt8](repeating: 4, count: 64)),
        ]
        var dirRec: UInt64 = 0, spare: UInt64 = 0
        do {
            let v = try openWritable(path)
            let dir = try v.create(in: MFTRef.root, name: "dir", directory: true)
            dirRec = dir.record
            _ = try v.create(in: dir.record, name: "Doc6.txt", directory: false)
            _ = try v.create(in: MFTRef.root, name: "outside.txt", directory: false)
            spare = try v.create(in: MFTRef.root, name: "spare", directory: false).record
            try v.remove(from: MFTRef.root, name: "spare")
            try v.finishWriting()
        }
        try moveStreamsToExtension(path, dir: dirRec, spare: spare, streams: streams)
        try checkImage(path)
        let v = try openWritable(path)
        let f = try v.file(dirRec)
        try expect(f.hasAttributeList && f.extensionRecords == [spare], "fixture layout: \(layout(v, dirRec))")
        for (n, value) in streams { try expect(try v.xattr(f, name: n) == value, "fixture stream \(n.prefix(20))") }
        do { _ = try v.create(in: dirRec, name: "new file", directory: false) }
        catch { throw TestFailure(description: "create: \(error) [\(layout(v, dirRec))]") }
        do { _ = try v.create(in: dirRec, name: "new folder", directory: true) }
        catch { throw TestFailure(description: "mkdir: \(error) [\(layout(v, dirRec))]") }
        do { _ = try v.createSymlink(in: dirRec, name: "link", target: "../outside.txt") }
        catch { throw TestFailure(description: "symlink: \(error) [\(layout(v, dirRec))]") }
        do { try v.rename(from: MFTRef.root, name: "outside.txt", to: dirRec, newName: "moved in.txt", replace: false) }
        catch { throw TestFailure(description: "rename into: \(error) [\(layout(v, dirRec))]") }
        for k in 0..<40 { _ = try v.create(in: dirRec, name: "more-\(k)-" + String(repeating: "m", count: 30), directory: false) }
        let names = Set(try v.list(dirRecord: dirRec).entries.map(\.name))
        try expect(names.isSuperset(of: ["Doc6.txt", "new file", "new folder", "link", "moved in.txt"]) && names.count == 45,
                   "entries: \(names.count)")
        let g = try v.file(dirRec)
        for (n, value) in streams { try expect(try v.xattr(g, name: n) == value, "stream \(n.prefix(20)) after the changes") }
        try checkOpen(v, "after the new entries")
        return [path]
    },

    // A symbolic link keeps its reparse data in its record; renaming it to a long name failed
    // with ENAMETOOLONG. The reparse point now moves to an extension record.
    Scenario(name: "base_room_rename_symlink_long_name") {
        let path = try makeImage("base_room_e")
        let v = try openWritable(path)
        let target = "./" + String(repeating: "가", count: 140) + "x"
        let link = try v.createSymlink(in: MFTRef.root, name: "link", target: target)
        let nn = String(repeating: "나", count: 200)
        do { try v.rename(from: MFTRef.root, name: "link", to: MFTRef.root, newName: nn, replace: false) }
        catch { throw TestFailure(description: "rename: \(error) [\(layout(v, link.record))]") }
        try expect(try v.linkTarget(try v.file(link.record)) == target, "link target after the rename")
        try expect(try v.lookup(dirRecord: MFTRef.root, name: nn).entry.record == link.record, "lookup")
        try checkOpen(v, "after the rename")
        let r = try NTFSVolume(device: try FileDevice(path: path, writable: false))
        try expect(try r.linkTarget(try r.file(link.record)) == target, "link target after reopening")
        return [path]
    },
]
