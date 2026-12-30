import Foundation
import NTFSCore

// Scenarios for what the FSKit extension builds on: symbolic links as reparse points (and the
// $Reparse index), extended attributes as named streams, directory cookies, BSD flags, Mac time
// rules and the volume label.

private func open(_ path: String, writable: Bool = true) throws -> NTFSVolume {
    try NTFSVolume(device: try FileDevice(path: path, writable: writable))
}

private func checkNow(_ v: NTFSVolume, _ when: String) throws {
    let problems = try v.check()
    try expect(problems.isEmpty, "\(when): " + problems.prefix(8).joined(separator: "; "))
}

/// A Windows symbolic link / junction value (absolute when `flags` is 0).
private func windowsLinkValue(tag: UInt32, substitute: String, print: String, flags: UInt32?) -> [UInt8] {
    let sub = Array(substitute.utf16), pr = Array(print.utf16)
    let base = flags == nil ? 8 : 12
    var d = [UInt8](repeating: 0, count: base + 2 * (sub.count + pr.count))
    d.setLE16(0, 0); d.setLE16(2, UInt16(2 * sub.count))
    d.setLE16(4, UInt16(2 * sub.count)); d.setLE16(6, UInt16(2 * pr.count))
    if let f = flags { d.setLE32(8, f) }
    for (i, c) in (sub + pr).enumerated() { d.setLE16(base + 2 * i, c) }
    return reparseValue(tag, d)
}

let macSupportScenarios: [Scenario] = [
    // #27: symbolic links are IO_REPARSE_TAG_SYMLINK reparse points (relative flag, '\'), listed
    // in $Reparse:$R; targets round-trip; links can be removed and replaced.
    Scenario(name: "symlink_reparse_points") {
        let path = try makeImage("symlinks", size: 64 << 20)
        var v = try open(path)
        let sub = try v.create(in: MFTRef.root, name: "sub", directory: true)
        _ = try v.create(in: sub.record, name: "f", directory: false)
        let targets: [(String, String)] = [("l", "sub/f"), ("dl", "sub"), ("abs", "/usr/local/bin"), ("up", "../x"),
                                           ("odd", "a:b/c\\d/../e."), ("dotdl", "./sub/")]
        for (name, target) in targets { _ = try v.createSymlink(in: MFTRef.root, name: name, target: target) }
        try v.finishWriting()
        try checkNow(v, "after creating links")

        v = try open(path)
        let root = try v.file(MFTRef.root)
        let listed = Dictionary(uniqueKeysWithValues: try v.list(root).map { ($0.name, $0) })
        for (name, target) in targets {
            let f = try v.resolve("/" + name)
            try expect(f.reparseTag == 0xA000_000C, "\(name): tag \(String(f.reparseTag ?? 0, radix: 16))")
            let got = try v.linkTarget(f)
            try expect(got == target, "\(name): target \(got ?? "nil") != \(target)")
            try expect(listed[name]?.isLink == true, "\(name): directory entry doesn't carry the link tag")
            try expect(f.fileAttributes & FileAttr.reparsePoint != 0, "\(name): no FILE_ATTRIBUTE_REPARSE_POINT")
        }
        // Windows' layout: relative flag, '\' separators, the substitute name as the target.
        let raw = try v.resolve("/l").attribute(.reparsePoint)!.value
        try expect(raw.le32(8 + 8) & 1 == 1, "relative flag not set")
        let subOfs = Int(raw.le16(8)), subLen = Int(raw.le16(10))
        let subName = String(decoding: (0..<subLen / 2).map { raw.le16(8 + 12 + subOfs + 2 * $0) }, as: UTF16.self)
        try expect(subName == "sub\\f", "substitute name \(subName)")
        // A link to a directory is a directory record (mklink /D), to a file a file record.
        try expect(try v.resolve("/dl").isDirectory && (try v.resolve("/dotdl")).isDirectory, "directory link is not a directory record")
        try expect(!(try v.resolve("/l")).isDirectory && !(try v.resolve("/abs")).isDirectory, "file link is a directory record")
        // The ':' of a name is stored as its stand-in, as in file names.
        let odd = try v.resolve("/odd").attribute(.reparsePoint)!.value
        try expect((0..<(odd.count - 20) / 2).contains { odd.le16(20 + 2 * $0) == 0xF022 }, "':' not mapped in the stored target")

        // Removing links, and replacing one by rename.
        try v.remove(from: MFTRef.root, name: "l")
        // A file renamed over a link to a directory replaces the link (it is no directory).
        _ = try v.create(in: MFTRef.root, name: "over", directory: false)
        try v.rename(from: MFTRef.root, name: "over", to: MFTRef.root, newName: "dotdl", replace: true)
        try expect(try v.resolve("/dotdl").reparseTag == nil && !(try v.resolve("/dotdl")).isDirectory, "file over directory link")
        try v.remove(from: MFTRef.root, name: "dl")
        _ = try v.create(in: MFTRef.root, name: "t", directory: false)
        try v.rename(from: MFTRef.root, name: "t", to: MFTRef.root, newName: "abs", replace: true)
        try expect(try v.resolve("/abs").reparseTag == nil, "rename over a link kept the link")
        try expect(errnoOf { _ = try v.createSymlink(in: MFTRef.root, name: "up", target: "y") } == EEXIST, "existing name not refused")
        try v.finishWriting()
        try checkNow(v, "after removing links")

        // Enough links that $R needs index blocks, then few enough that it fits in the root again.
        let many = try v.create(in: MFTRef.root, name: "many", directory: true)
        for i in 0..<400 { _ = try v.createSymlink(in: many.record, name: "link\(i)", target: "../sub/f\(i)") }
        try v.finishWriting()
        try checkNow(v, "with 400 links")
        let reparse = try v.resolve("/$Extend/$Reparse")
        try expect(reparse.attribute(.indexAllocation, name: Array("$R".utf16)) != nil, "$R has no index blocks with 400 links")
        v = try open(path)
        // More, with the index blocks already there (the allocation grows).
        for i in 400..<1000 { _ = try v.createSymlink(in: try v.resolve("/many").record, name: "link\(i)", target: "x\(i)") }
        try v.finishWriting()
        try checkNow(v, "with 1000 links")
        for i in 400..<1000 { try v.remove(from: try v.resolve("/many").record, name: "link\(i)") }
        for i in 0..<400 where i % 3 != 0 { try v.remove(from: try v.resolve("/many").record, name: "link\(i)") }
        try v.finishWriting()
        try checkNow(v, "after removing most links")
        for i in stride(from: 0, to: 400, by: 3) { try v.remove(from: try v.resolve("/many").record, name: "link\(i)") }
        try v.finishWriting()
        try checkNow(v, "after removing all links")
        return [path]
    },

    // #27: Windows symbolic links (absolute), junctions and WSL links read as links; they can be
    // deleted, a placeholder still can't.
    Scenario(name: "windows_links_read") {
        let path = try makeImage("winlinks", size: 64 << 20)
        var v = try open(path)
        _ = try v.create(in: MFTRef.root, name: "abslink", directory: false)
        _ = try v.create(in: MFTRef.root, name: "junction", directory: true)
        _ = try v.create(in: MFTRef.root, name: "wsl", directory: false)
        _ = try v.create(in: MFTRef.root, name: "wof.dll", directory: false)
        try v.finishWriting()
        let values: [(String, [UInt8])] = [
            ("abslink", windowsLinkValue(tag: 0xA000_000C, substitute: "\\??\\C:\\Users\\x", print: "C:\\Users\\x", flags: 0)),
            ("junction", windowsLinkValue(tag: 0xA000_0003, substitute: "\\??\\D:\\Data", print: "", flags: nil)),
            ("wsl", reparseValue(0xA000_001D, [2, 0, 0, 0] + Array("/home/u/t".utf8))),
            ("wof.dll", reparseValue(0x8000_0017)),
        ]
        for (name, value) in values {
            let n = try record(of: "/" + name, in: path)
            try RawImage(path).editRecord(n) { try RawImage.insertResident(&$0, type: 0xC0, value: value) }
            let w = try open(path)
            try w.addToReparseIndex(record: n)
            try w.finishWriting()
        }
        v = try open(path)
        try expect(try v.linkTarget(try v.resolve("/abslink")) == "C:/Users/x", "absolute symlink")
        try expect(try v.linkTarget(try v.resolve("/junction")) == "D:/Data", "junction")
        try expect(try v.linkTarget(try v.resolve("/wsl")) == "/home/u/t", "WSL link")
        try expect(try v.resolve("/wof.dll").linkTag == nil, "placeholder shown as a link")
        try checkNow(v, "Windows links")
        try v.remove(from: MFTRef.root, name: "junction")
        try v.remove(from: MFTRef.root, name: "abslink")
        try expect(errnoOf { try v.remove(from: MFTRef.root, name: "wof.dll") } == ENOTSUP, "placeholder removal not refused")
        try v.finishWriting()
        return [path]
    },

    // #22: extended attributes are named streams (SFM names for Finder info / resource fork).
    Scenario(name: "xattr_named_streams") {
        let path = try makeImage("xattrs", size: 64 << 20)
        var v = try open(path)
        let f = try v.create(in: MFTRef.root, name: "doc.txt", directory: false)
        try v.write(record: f.record, offset: 0, bytes: Array("contents".utf8))
        let tags = Array("bplist00 tags".utf8)
        try v.setXattr(record: f.record, name: "com.apple.metadata:_kMDItemUserTags", value: tags)
        var finder = [UInt8](repeating: 0, count: 32); finder[0] = 0x54; finder[8] = 0x40
        try v.setXattr(record: f.record, name: "com.apple.FinderInfo", value: finder)
        let fork = (0..<100_000).map { UInt8(truncatingIfNeeded: $0 &* 13) }
        try v.setXattr(record: f.record, name: "com.apple.ResourceFork", value: fork)
        try v.setXattr(record: f.record, name: "com.apple.quarantine", value: Array("0081;quarantine".utf8))
        try v.setXattr(record: f.record, name: "empty", value: [])
        try expect(errnoOf { try v.setXattr(record: f.record, name: "empty", value: [1], policy: .create) } == EEXIST, "create over existing")
        try expect(errnoOf { try v.setXattr(record: f.record, name: "missing", value: [1], policy: .replace) } == ENOENT, "replace missing")
        try expect(errnoOf { try v.setXattr(record: f.record, name: "com.apple.FinderInfo", value: [1, 2]) } == EINVAL, "short Finder info")
        try expect(errnoOf { try v.setXattr(record: f.record, name: "AFP_AfpInfo", value: [1]) } == EINVAL, "reserved stream name")
        let d = try v.create(in: MFTRef.root, name: "folder", directory: true)
        try v.setXattr(record: d.record, name: "com.apple.FinderInfo", value: finder)
        try v.finishWriting()
        try checkNow(v, "after setting attributes")

        v = try open(path)
        var g = try v.resolve("/doc.txt")
        let names = Set(g.attributes.filter { $0.type == 0x80 && !$0.name.isEmpty }.map { String(decoding: $0.name, as: UTF16.self) })
        try expect(names.contains("AFP_AfpInfo") && names.contains("AFP_Resource") && names.contains("com.apple.metadata\u{F022}_kMDItemUserTags"),
                   "stream names \(names.sorted())")
        let afp = g.attributes.first { $0.name == Array("AFP_AfpInfo".utf16) }!
        let afpBytes = try v.read(afp, offset: 0, count: 60)
        try expect(afpBytes.count == 60 && Array(afpBytes[0..<4]) == [0x41, 0x46, 0x50, 0] && Array(afpBytes[16..<48]) == finder, "AfpInfo layout")
        try expect(Set(v.xattrNames(g)) == ["com.apple.metadata:_kMDItemUserTags", "com.apple.FinderInfo", "com.apple.ResourceFork",
                                            "com.apple.quarantine", "empty"], "listed \(v.xattrNames(g))")
        try expect(try v.xattr(g, name: "com.apple.metadata:_kMDItemUserTags") == tags, "tags value")
        try expect(try v.xattr(g, name: "com.apple.FinderInfo") == finder, "Finder info value")
        try expect(try v.xattr(g, name: "com.apple.ResourceFork") == fork, "resource fork value")
        try expect(try v.xattr(g, name: "empty") == [], "empty value")
        try expect(try v.xattr(g, name: "nothing") == nil, "missing attribute")
        try expect(try v.read(g.data!, offset: 0, count: 100) == Array("contents".utf8), "file data changed")
        try expect(try v.xattr(try v.resolve("/folder"), name: "com.apple.FinderInfo") == finder, "folder Finder info")

        // Replace (smaller and larger), remove, Finder info of zeros removes it.
        try v.setXattr(record: g.record, name: "com.apple.ResourceFork", value: [1, 2, 3], policy: .replace)
        try v.setXattr(record: g.record, name: "com.apple.quarantine", value: [UInt8](repeating: 7, count: 70_000))
        try v.setXattr(record: g.record, name: "com.apple.FinderInfo", value: [UInt8](repeating: 0, count: 32))
        try v.removeXattr(record: g.record, name: "empty")
        try expect(errnoOf { try v.removeXattr(record: g.record, name: "empty") } == ENOENT, "removing a missing attribute")
        // Many attributes: the record fills up and later ones go to clusters / extension records.
        for i in 0..<40 { try v.setXattr(record: g.record, name: "user.attr.\(i)", value: [UInt8](repeating: UInt8(i), count: 200)) }
        try v.finishWriting()
        try checkNow(v, "after changing attributes")
        v = try open(path)
        g = try v.resolve("/doc.txt")
        try expect(try v.xattr(g, name: "com.apple.ResourceFork") == [1, 2, 3], "replaced resource fork")
        try expect(try v.xattr(g, name: "com.apple.quarantine") == [UInt8](repeating: 7, count: 70_000), "grown attribute")
        try expect(try v.xattr(g, name: "com.apple.FinderInfo") == nil && g.attributes.first { $0.name == Array("AFP_AfpInfo".utf16) } == nil,
                   "zero Finder info kept")
        for i in 0..<40 { try expect(try v.xattr(g, name: "user.attr.\(i)") == [UInt8](repeating: UInt8(i), count: 200), "user.attr.\(i)") }
        try expect(try v.read(g.data!, offset: 0, count: 100) == Array("contents".utf8), "file data changed")
        // Deleting the file frees every stream.
        try v.remove(from: MFTRef.root, name: "doc.txt")
        try v.finishWriting()
        return [path]
    },

    // #14: cookies survive any amount of other listing, and deleting while listing.
    Scenario(name: "directory_cookies") {
        let names: [[UInt16]] = (0..<3000).map { Array(String(format: "file-%05d.txt", $0).utf16) }
        let cmp: ([UInt16], [UInt16]) -> Int = { $0.lexicographicallyPrecedes($1) ? -1 : ($0 == $1 ? 0 : 1) }
        let cookies = DirectoryCookies(limit: 1024)
        var got: [[UInt16]] = []
        var cookie: UInt64 = 0
        for i in 0..<10 { got.append(names[i]); cookie = cookies.cookie(after: i, name: names[i]) }
        // Another listing hands out 50 000 cookies meanwhile (the old table dropped the first ones).
        let other: [[UInt16]] = (0..<2000).map { Array("other-\($0)".utf16) }
        for _ in 0..<25 { for (i, n) in other.enumerated() { _ = cookies.cookie(after: i, name: n) } }
        var at = cookies.resumeIndex(cookie, entries: names, compare: cmp)
        while at < names.count {
            got.append(names[at]); cookie = cookies.cookie(after: at, name: names[at]); at += 1
            if at % 97 == 0 { at = cookies.resumeIndex(cookie, entries: names, compare: cmp) }
        }
        try expect(got == names, "listing with other listings in between: \(got.count) entries")
        // Deleting what was listed (rm -rf): batches of 37, each resumed from the last cookie.
        var left = names
        var seen = 0
        cookie = 0
        while true {
            let start = cookies.resumeIndex(cookie, entries: left, compare: cmp)
            guard start < left.count else { break }
            let batch = Array(start..<min(start + 37, left.count))
            cookie = cookies.cookie(after: batch.last!, name: left[batch.last!])
            seen += batch.count
            left.removeSubrange(batch.first!...batch.last!)
        }
        try expect(left.isEmpty && seen == names.count, "deleting listing left \(left.count), saw \(seen)")
        // A forgotten cookie whose entry was deleted continues at the same position.
        let fresh = DirectoryCookies(limit: 16)
        let c = fresh.cookie(after: 4, name: names[4])
        for i in 0..<64 { _ = fresh.cookie(after: i, name: other[i]) }
        var shorter = names; shorter.remove(at: 4)
        // A forgotten cookie whose entry was deleted never skips: it goes on at the first entry
        // with its sort key (all of these start with "f"), at worst repeating some.
        try expect(fresh.resumeIndex(c, entries: shorter, compare: cmp) == 0, "forgotten cookie after a deletion")
        // An entry added before the position: found by name.
        var longer = names; longer.insert(Array("a-new".utf16), at: 0)
        try expect(fresh.resumeIndex(c, entries: longer, compare: cmp) == 6, "cookie after an insertion")
        return []
    },

    // #19 / #31: Locked ↔ read-only, hidden ↔ hidden, unsupported protections refused; a
    // modification time set before the creation time moves the creation time back (cp -p, ditto).
    Scenario(name: "mac_flags_and_times") {
        let path = try makeImage("macflags", size: 64 << 20)
        let v = try open(path)
        let f = try v.create(in: MFTRef.root, name: "f.txt", directory: false)
        let d = try v.create(in: MFTRef.root, name: "d", directory: true)
        try v.setMacFlags(record: f.record, flags: MacFlags.immutable | MacFlags.hidden)
        var g = try v.file(f.record)
        try expect(g.fileAttributes & (FileAttr.readOnly | FileAttr.hidden) == FileAttr.readOnly | FileAttr.hidden, "uchg/hidden not stored")
        // Read-only is not reported as immutable (it shows as mode 0444; see MacFlags).
        try expect(MacFlags.flags(fileAttributes: g.fileAttributes, isDirectory: false) == MacFlags.hidden, "flags read back")
        try v.setMacFlags(record: f.record, flags: 0x0000_0001)   // UF_NODUMP only: advisory, accepted
        g = try v.file(f.record)
        try expect(g.fileAttributes & FileAttr.hidden == 0, "hidden not cleared")
        try expect(g.fileAttributes & FileAttr.readOnly != 0, "read-only cleared by flags that never showed it")
        try v.setMacMode(record: f.record, mode: 0o644)
        try expect(try v.file(f.record).fileAttributes & FileAttr.readOnly == 0, "chmod u+w kept read-only")
        // Execute permission is kept (an empty stream), and is no extended attribute.
        try expect(!v.isMacExecutable(try v.file(f.record)), "new file executable")
        try v.setXattr(record: f.record, name: "user.keep", value: [1, 2, 3])
        try v.setMacMode(record: f.record, mode: 0o755)
        try expect(v.isMacExecutable(try v.file(f.record)), "chmod +x not kept")
        try expect(try v.file(f.record).fileAttributes & FileAttr.readOnly == 0, "chmod 755 made read-only")
        try expect(v.xattrNames(try v.file(f.record)) == ["user.keep"], "marker listed as an attribute: \(v.xattrNames(try v.file(f.record)))")
        try expect(try v.xattr(record: f.record, sequence: nil, name: "MacExecutable") == nil, "marker readable as an attribute")
        try expect(try v.xattr(record: f.record, sequence: nil, name: "macexecutable") == nil, "marker readable in another case")
        // Set as an attribute (a copy from a file system that shows the stream as one), it
        // marks the file; a folder is left alone.
        try v.setMacMode(record: f.record, mode: 0o644)
        try v.setXattr(record: f.record, name: "macexecutable", value: [1])
        try expect(v.isMacExecutable(try v.file(f.record)), "attribute of the marker's name did not mark the file")
        try expect(v.namedStreams(try v.file(f.record)).first { $0.name == Array("MacExecutable".utf16) }?.size == 0, "marker not empty")
        try v.setXattr(record: d.record, name: "MacExecutable", value: [1])
        try expect(v.namedStreams(try v.file(d.record)).isEmpty, "folder marked through an attribute")
        try expect(errnoOf { try v.removeXattr(record: f.record, name: "MacExecutable") } == ENOENT, "marker removable as an attribute")
        try v.setMacMode(record: f.record, mode: 0o555)
        try expect(v.isMacExecutable(try v.file(f.record)) && (try v.file(f.record)).fileAttributes & FileAttr.readOnly != 0, "chmod 555")
        try v.setMacMode(record: f.record, mode: 0o755)
        try v.setMacMode(record: f.record, mode: 0o755)
        try v.write(record: f.record, offset: 0, bytes: [UInt8](repeating: 7, count: 200_000))
        try expect(v.isMacExecutable(try v.file(f.record)), "writing dropped execute permission")
        try v.setMacMode(record: f.record, mode: 0o644)
        try expect(!v.isMacExecutable(try v.file(f.record)), "chmod -x not kept")
        try expect(v.xattrNames(try v.file(f.record)) == ["user.keep"], "attribute lost with the marker")
        try v.setMacMode(record: d.record, mode: 0o700)
        try expect(!v.isMacExecutable(try v.file(d.record)) && v.namedStreams(try v.file(d.record)).isEmpty, "folder marked")
        try v.setMacMode(record: f.record, mode: 0o755)   // left set for the consistency check
        // The mark stays with the file through a rename.
        try v.rename(from: MFTRef.root, name: "f.txt", to: d.record, newName: "g.txt", replace: false)
        try expect(v.isMacExecutable(try v.file(f.record)), "rename dropped execute permission")
        try expect(errnoOf { try v.setMacFlags(record: f.record, flags: 0x0000_0004) } == ENOTSUP, "UF_APPEND accepted")
        try expect(errnoOf { try v.setMacFlags(record: f.record, flags: 0x0002_0000) } == ENOTSUP, "SF_IMMUTABLE accepted")
        try expect(errnoOf { try v.setMacFlags(record: d.record, flags: MacFlags.immutable) } == ENOTSUP, "locked folder accepted")
        try v.setMacFlags(record: d.record, flags: MacFlags.hidden)
        try expect(try v.file(d.record).fileAttributes & FileAttr.hidden != 0, "hidden folder")
        // A Windows read-only folder (customized) isn't shown as locked.
        try v.setFileAttributes(record: d.record, set: FileAttr.readOnly, clear: 0)
        try expect(MacFlags.flags(fileAttributes: try v.file(d.record).fileAttributes, isDirectory: true) == MacFlags.hidden, "folder read-only shown")
        // The root is hidden for Windows on every volume; shown hidden, the volume would be
        // missing from the Finder desktop. Its attribute stays whatever flags are set.
        let rootAttrs = try v.file(MFTRef.root).fileAttributes
        try expect(rootAttrs & FileAttr.hidden != 0, "formatted root not hidden for Windows")
        try expect(MacFlags.flags(fileAttributes: rootAttrs, isDirectory: true, isRoot: true) == 0, "root shown hidden")
        try v.setMacFlags(record: MFTRef.root, flags: 0)
        try expect(try v.file(MFTRef.root).fileAttributes == rootAttrs, "root attributes changed by clearing flags")
        try v.setMacFlags(record: MFTRef.root, flags: MacFlags.hidden)
        try expect(try v.file(MFTRef.root).fileAttributes == rootAttrs, "root attributes changed by hiding it")

        let t2010 = NTFSTime.from(timespec(tv_sec: 1_262_304_000, tv_nsec: 0))
        let t2020 = NTFSTime.from(timespec(tv_sec: 1_577_836_800, tv_nsec: 0))
        let t2005 = NTFSTime.from(timespec(tv_sec: 1_104_537_600, tv_nsec: 0))
        try v.setTimesFromMac(record: f.record, modified: t2010)
        try expect(try v.file(f.record).created == t2010 && (try v.file(f.record)).modified == t2010, "birth not moved back with mtime")
        try v.setTimesFromMac(record: f.record, modified: t2020)
        try expect(try v.file(f.record).created == t2010, "later mtime changed birth")
        try v.setTimesFromMac(record: f.record, created: t2005, modified: t2020)
        try expect(try v.file(f.record).created == t2005, "explicit birth time not kept")
        try v.finishWriting()
        return [path]
    },

    // #35 / #36: renaming the volume (NFC, 32 units, $MFTMirr too); the formatter stores NFC.
    Scenario(name: "volume_label") {
        let nfd = "한글볼륨".decomposedStringWithCanonicalMapping
        let path = try makeImage("label", size: 64 << 20, options: .init(label: nfd))
        var v = try open(path)
        try expect(v.volumeName == "한글볼륨" && Array(v.volumeName.utf16).count == 4, "formatter label not NFC: \(Array(v.volumeName.utf16))")
        let name = "새 볼륨 이름".decomposedStringWithCanonicalMapping
        try v.setVolumeName(name)
        try expect(errnoOf { try v.setVolumeName(String(repeating: "x", count: 33)) } == ENAMETOOLONG, "33 units accepted")
        try v.finishWriting()
        v = try open(path)
        try expect(Array(v.volumeName.utf16) == Array("새 볼륨 이름".precomposedStringWithCanonicalMapping.utf16), "label \(v.volumeName)")
        let rs = v.recordSize
        let mft = try v.read(try v.file(MFTRef.mft).data!, offset: UInt64(3 * rs), count: rs)
        let mirr = try v.read(try v.file(MFTRef.mftMirr).data!, offset: UInt64(3 * rs), count: rs)
        try expect(mft == mirr, "$MFTMirr copy of $Volume differs")
        try v.setVolumeName("")
        try v.setVolumeName(String(repeating: "가", count: 32))
        try v.finishWriting()
        try expect(try open(path).volumeName == String(repeating: "가", count: 32), "32-unit label")
        return [path]
    },
]
