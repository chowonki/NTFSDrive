import Foundation
import NTFSCore

// Names and security: Unicode normalization (NFC/NFD), names up to 255 UTF-16 units with
// $Secure security ids instead of per-file descriptors (also on volumes formatted by 1.0.x),
// characters Windows refuses (stored as Services for Macintosh stand-ins), Windows device names.

private extension String {
    var nfc: String { precomposedStringWithCanonicalMapping }
    var nfd: String { decomposedStringWithCanonicalMapping }
    var units: [UInt16] { Array(utf16) }
}

private func le32(_ b: [UInt8], _ o: Int) -> UInt32 {
    UInt32(b[o]) | UInt32(b[o + 1]) << 8 | UInt32(b[o + 2]) << 16 | UInt32(b[o + 3]) << 24
}

/// The security id in a file's $STANDARD_INFORMATION (0 when it has none).
private func securityID(_ f: NTFSFile) -> UInt32 {
    guard let si = f.standardInfo, si.count >= 0x38 else { return 0 }
    return le32(si, 0x34)
}

private func hasInlineDescriptor(_ f: NTFSFile) -> Bool { f.attribute(.securityDescriptor) != nil }

/// Runs `body` and expects it to fail with `code`.
private func expectErrno(_ code: Int32, _ what: String, _ body: () throws -> Void) throws {
    do {
        try body()
    } catch let e as NTFSError {
        try expect(e.errno == code, "\(what): \(e) (errno \(e.errno)), expected errno \(code)")
        return
    }
    throw TestFailure(description: "\(what): succeeded, expected errno \(code)")
}

/// Replaces each UTF-16LE occurrence of `from` with `to` (same length) in an image file, the
/// way another driver (or an older version) would have written the name. Returns the count.
private func patchImage(_ path: String, from: [UInt16], to: [UInt16]) throws -> Int {
    precondition(from.count == to.count)
    func bytes(_ u: [UInt16]) -> Data { Data(u.flatMap { [UInt8($0 & 0xFF), UInt8($0 >> 8)] }) }
    let needle = bytes(from), replacement = bytes(to)
    let data = try Data(contentsOf: URL(fileURLWithPath: path))
    guard let h = FileHandle(forUpdatingAtPath: path) else { throw TestFailure(description: "open \(path)") }
    defer { try? h.close() }
    var count = 0
    var start = data.startIndex
    while let r = data.range(of: needle, in: start..<data.endIndex) {
        try h.seek(toOffset: UInt64(r.lowerBound))
        try h.write(contentsOf: replacement)
        count += 1
        start = r.upperBound
    }
    return count
}

/// The entry of `dir` listed as `name` (compared by UTF-16 units, not by String equality).
private func listed(_ v: NTFSVolume, _ dir: UInt64, _ name: String) throws -> DirEntry? {
    try v.list(try v.file(dir)).first { $0.name.units == name.units }
}

let namesScenarios: [Scenario] = [
    // Names stored NFC are found from NFD paths (what Finder and Cocoa use) and the other way
    // round, after a remount too; creating the other form of an existing name is "exists";
    // rename and remove work from either form; listings show the stored name.
    Scenario(name: "names_nfc_nfd_lookup") {
        let path = try makeImage("names_nfd", size: 64 << 20)
        var v = try openWritable(path)
        let doc = "문서.txt", folder = "한글 폴더", resume = "Résumé.txt"
        let f = try v.create(in: MFTRef.root, name: doc.nfc, directory: false)
        try v.write(record: f.record, offset: 0, bytes: Array("hello".utf8))
        let d = try v.create(in: MFTRef.root, name: folder.nfd, directory: true)   // given NFD, stored NFC
        let r = try v.create(in: MFTRef.root, name: resume.nfd, directory: false)
        try expect(try listed(v, MFTRef.root, folder.nfc)?.fileName.name == folder.nfc.units, "folder not stored NFC")
        try expect(try listed(v, MFTRef.root, resume.nfc) != nil, "Résumé not stored NFC")
        try v.finishWriting()
        v = try openWritable(path)    // nothing cached from the creates
        let root = try v.file(MFTRef.root)
        for (name, rec) in [(doc.nfd, f.record), (doc.nfc, f.record), (folder.nfd, d.record), (folder.nfc, d.record),
                            (resume.nfd, r.record), ("RÉSUMÉ.TXT".nfd, r.record), ("résumé.txt".nfc, r.record)] {
            let e = try v.lookup(root, name: name)
            try expect(e.record == rec, "lookup \(name.units.count) units: record \(e.record), want \(rec)")
        }
        try expect(try v.resolve("/" + folder.nfd).record == d.record, "resolve NFD path")
        try expectErrno(EEXIST, "create the NFD twin of an NFC name") { _ = try v.create(in: MFTRef.root, name: doc.nfd, directory: false) }
        try expectErrno(EEXIST, "mkdir the NFC twin") { _ = try v.create(in: MFTRef.root, name: folder.nfc, directory: true) }
        // Rename and replace from NFD names.
        _ = try v.create(in: d.record, name: "사진.jpg".nfd, directory: false)
        try v.rename(from: MFTRef.root, name: doc.nfd, to: d.record, newName: "메모.txt".nfd, replace: false)
        try expect(try listed(v, d.record, "메모.txt".nfc)?.fileName.name == "메모.txt".nfc.units, "renamed name not NFC")
        _ = try v.create(in: d.record, name: "대상.txt".nfc, directory: false)
        try v.rename(from: d.record, name: "메모.txt".nfd, to: d.record, newName: "대상.txt".nfd, replace: true)
        let moved = try v.lookup(try v.file(d.record), name: "대상.txt".nfd)
        try expect(moved.record == f.record, "replace by NFD name kept the wrong file")
        try expect(try v.read(try v.file(f.record).data!, offset: 0, count: 5) == Array("hello".utf8), "data lost in rename")
        // Remove from NFD names.
        try v.remove(from: d.record, name: "대상.txt".nfd)
        try v.remove(from: d.record, name: "사진.jpg".nfd)
        try v.remove(from: MFTRef.root, name: folder.nfd)
        try v.remove(from: MFTRef.root, name: resume.nfd)
        try expect(try v.list(try v.file(MFTRef.root)).filter { $0.record >= MFTRef.firstUser }.isEmpty, "entries left")
        try checkOpen(v, "after NFD operations")
        return [path]
    },
    // A name another driver stored NFD stays reachable from NFC and NFD, lists as stored, and
    // blocks creating its NFC twin.
    Scenario(name: "names_nfd_stored_by_other_driver") {
        let path = try makeImage("names_nfd_other", size: 64 << 20)
        var v = try openWritable(path)
        let w = try v.create(in: MFTRef.root, name: "w", directory: true)
        let f = try v.create(in: w.record, name: "ZqZqZq.txt", directory: false)
        try v.finishWriting()
        let nfd = "ééé".nfd
        let n = try patchImage(path, from: "ZqZqZq".units, to: nfd.units)
        try expect(n == 2, "patched \(n) copies of the name, expected 2 (record and index)")
        v = try openWritable(path)
        let dir = try v.file(w.record)
        try expect(try v.list(dir).map { $0.fileName.name } == [(nfd + ".txt").units], "listing not the stored NFD name")
        try expect(try v.lookup(dir, name: "ééé.txt".nfc).record == f.record, "NFC lookup of an NFD name")
        try expect(try v.lookup(dir, name: "ÉÉÉ.TXT".nfd).record == f.record, "NFD case-insensitive lookup")
        try expectErrno(EEXIST, "create the NFC twin") { _ = try v.create(in: w.record, name: "ééé.txt".nfc, directory: false) }
        try v.rename(from: w.record, name: "ééé.txt".nfc, to: w.record, newName: "ééé.txt".nfc, replace: false)
        try expect(try v.list(try v.file(w.record)).map { $0.fileName.name } == ["ééé.txt".nfc.units], "rename to NFC")
        try v.remove(from: w.record, name: "ééé.txt".nfd)
        try checkOpen(v, "after NFD-stored name")
        return [path]
    },
    // Names up to 255 UTF-16 units on a fresh volume: the root refers to its descriptor in
    // $Secure and new files share that id, so nothing is copied into each record.
    Scenario(name: "names_255_units_new_volume") {
        let path = try makeImage("names_long", size: 64 << 20)
        let v = try openWritable(path)
        let root = try v.file(MFTRef.root)
        let rootID = securityID(root)
        try expect(rootID != 0 && !hasInlineDescriptor(root), "root: security id \(rootID), inline descriptor \(hasInlineDescriptor(root))")
        let long: [(String, Bool)] = [(String(repeating: "L", count: 255), false), (String(repeating: "한", count: 255), false),
                                      (String(repeating: "가", count: 255), true), (String(repeating: "d", count: 255), true)]
        var dirs: [UInt64] = []
        for (name, isDir) in long {
            let f = try v.create(in: MFTRef.root, name: name, directory: isDir)
            try expect(securityID(f) == rootID && !hasInlineDescriptor(f), "new file: id \(securityID(f)), inline \(hasInlineDescriptor(f))")
            if isDir { dirs.append(f.record) } else {
                try v.write(record: f.record, offset: 0, bytes: [1, 2])
                try v.write(record: f.record, offset: 2, bytes: [UInt8](repeating: 7, count: 100_000))
            }
        }
        // A folder with a 255-unit name takes children, enough of them for index blocks.
        for i in 0..<80 {
            let c = try v.create(in: dirs[0], name: "\(i)-" + String(repeating: "자", count: 200), directory: i % 3 == 0)
            try expect(securityID(c) == rootID, "child id \(securityID(c))")
        }
        let sub = try v.create(in: dirs[0], name: String(repeating: "깊", count: 255), directory: true)
        _ = try v.create(in: sub.record, name: String(repeating: "x", count: 255), directory: false)
        // Renames to 255 units, with resident data in the record.
        let s = try v.create(in: MFTRef.root, name: "s.txt", directory: false)
        try v.write(record: s.record, offset: 0, bytes: [UInt8](repeating: 9, count: 400))
        try v.rename(from: MFTRef.root, name: "s.txt", to: MFTRef.root, newName: String(repeating: "긴", count: 255), replace: false)
        try v.rename(from: MFTRef.root, name: String(repeating: "긴", count: 255), to: dirs[1],
                     newName: String(repeating: "옮", count: 255), replace: false)
        try expect(try v.read(try v.file(s.record).data!, offset: 0, count: 400) == [UInt8](repeating: 9, count: 400), "data after rename")
        try expectErrno(ENAMETOOLONG, "256 units") { _ = try v.create(in: MFTRef.root, name: String(repeating: "L", count: 256), directory: false) }
        try checkOpen(v, "after 255-unit names")
        return [path]
    },
    // Volumes formatted by NTFS Drive 1.0.x: the root keeps its descriptor in its own record and
    // 1.0.x copied it into every new record. New files get a $Secure id (the descriptor is
    // registered on first use); old files and folders move theirs to $Secure when they need the
    // room for a long name or more index entries.
    Scenario(name: "names_255_units_legacy_volume") {
        let path = try makeImage("names_legacy", size: 64 << 20, options: .init(legacyRootSecurity: true))
        let v = try openWritable(path)
        let root = try v.file(MFTRef.root)
        try expect(securityID(root) == 0 && hasInlineDescriptor(root), "not a 1.0.x-style root")
        // What 1.0.x made.
        v.legacyInlineSecurity = true
        let oldDir = try v.create(in: MFTRef.root, name: "옛 폴더", directory: true)
        let oldLongDir = try v.create(in: MFTRef.root, name: String(repeating: "x", count: 170), directory: true)
        let oldMid = try v.create(in: MFTRef.root, name: String(repeating: "m", count: 140), directory: true)
        let oldFile = try v.create(in: MFTRef.root, name: "s.txt", directory: false)
        try v.write(record: oldFile.record, offset: 0, bytes: [UInt8](repeating: 5, count: 400))
        v.legacyInlineSecurity = false
        try expect(hasInlineDescriptor(try v.file(oldDir.record)), "1.0.x-style folder has no inline descriptor")
        try checkOpen(v, "1.0.x-style volume")
        // New files on it.
        let f = try v.create(in: MFTRef.root, name: String(repeating: "L", count: 255), directory: false)
        let id = securityID(f)
        try expect(id != 0 && !hasInlineDescriptor(f), "new file: id \(id), inline \(hasInlineDescriptor(f))")
        let g = try v.create(in: MFTRef.root, name: String(repeating: "가", count: 255), directory: true)
        try expect(securityID(g) == id, "second new file got id \(securityID(g)), first \(id)")
        _ = try v.create(in: g.record, name: String(repeating: "나", count: 255), directory: false)
        let h = try v.create(in: oldDir.record, name: String(repeating: "한", count: 255), directory: true)
        try expect(securityID(h) == id && !hasInlineDescriptor(h), "file in a 1.0.x folder: id \(securityID(h))")
        // Old folders with long names take children.
        for i in 0..<30 { _ = try v.create(in: oldLongDir.record, name: "child-\(i)-" + String(repeating: "c", count: 60), directory: false) }
        _ = try v.create(in: oldMid.record, name: "x", directory: false)
        _ = try v.create(in: oldMid.record, name: String(repeating: "y", count: 60), directory: false)
        try expect(!hasInlineDescriptor(try v.file(oldLongDir.record)), "old folder kept its inline descriptor")
        // An old file renamed to 255 units.
        try v.rename(from: MFTRef.root, name: "s.txt", to: MFTRef.root, newName: String(repeating: "긴", count: 255), replace: false)
        let moved = try v.file(oldFile.record)
        try expect(securityID(moved) == id && !hasInlineDescriptor(moved), "renamed old file: id \(securityID(moved))")
        try expect(try v.read(moved.data!, offset: 0, count: 400) == [UInt8](repeating: 5, count: 400), "data after rename")
        try checkOpen(v, "after long names on a 1.0.x-style volume")
        return [path]
    },
    // The checker reports a security id that $Secure doesn't have.
    Scenario(name: "names_check_security_ids") {
        let path = try makeImage("names_check_sec", size: 64 << 20)
        try checkImage(path)
        // $Extend (record 11) refers to id 0x101: its $STANDARD_INFORMATION is the record's
        // first attribute (at 0x38, value at +0x18), the id at value offset 0x34.
        guard let h = FileHandle(forUpdatingAtPath: path) else { throw TestFailure(description: "open \(path)") }
        func read(_ at: UInt64, _ n: Int) throws -> [UInt8] { try h.seek(toOffset: at); return [UInt8](try h.read(upToCount: n) ?? Data()) }
        let boot = try read(0, 512)
        let cluster = Int(UInt16(boot[11]) | UInt16(boot[12]) << 8) * Int(boot[13])
        var mftLCN: UInt64 = 0
        for i in 0..<8 { mftLCN |= UInt64(boot[0x30 + i]) << (8 * UInt64(i)) }
        let at = mftLCN * UInt64(cluster) + 11 * 1024 + 0x38 + 0x18 + 0x34
        try expect(le32(try read(at, 4), 0) == 0x101, "unexpected $Extend layout")
        try h.seek(toOffset: at)
        try h.write(contentsOf: Data([0x77, 0x07, 0, 0]))
        try h.close()
        let problems = try NTFSVolume(device: try FileDevice(path: path, writable: false)).check()
        try expect(problems.contains { $0.contains("record 11") && $0.contains("security id") }, "not reported: \(problems)")
        return []
    },
    // Characters Windows refuses are stored as the SFM private-use stand-ins (Win32 namespace),
    // and Mac names round-trip through listing, lookup, rename and remove.
    Scenario(name: "names_windows_forbidden_characters") {
        let path = try makeImage("names_sfm", size: 64 << 20)
        let v = try openWritable(path)
        let map: [Character: UInt16] = ["\"": 0xF020, "*": 0xF021, ":": 0xF022, "<": 0xF023, ">": 0xF024,
                                        "?": 0xF025, "\\": 0xF026, "|": 0xF027]
        func stored(_ s: String) -> [UInt16] {
            var u: [UInt16] = []
            for c in s.nfc {
                if let m = map[c] { u.append(m) }
                else if let a = c.asciiValue, a >= 1, a <= 0x1F { u.append(0xF000 + UInt16(a)) }
                else { u += Array(String(c).utf16) }
            }
            if u.last == 0x20 { u[u.count - 1] = 0xF028 } else if u.last == 0x2E { u[u.count - 1] = 0xF029 }
            return u
        }
        let names = ["a:b", "q?.txt", "x*y", "trail.", "trail ", "l<g>", "p|q", "quo\"te", "back\\slash",
                     "ctl\u{01}x\u{1F}", "보고서 1:2.pdf", "...", "a. b .", "왜?.txt"]
        var records: [String: UInt64] = [:]
        for (i, n) in names.enumerated() {
            let f = try v.create(in: MFTRef.root, name: n, directory: i % 4 == 3)
            records[n] = f.record
            let fn = try v.file(f.record).fileNames.first!
            try expect(fn.name == stored(n), "\(n.debugDescription): stored \(fn.name.map { String($0, radix: 16) })")
            try expect(fn.namespace == 1, "\(n.debugDescription): namespace \(fn.namespace)")
        }
        let root = try v.file(MFTRef.root)
        for n in names {
            try expect(try listed(v, MFTRef.root, n)?.record == records[n], "\(n.debugDescription) not listed under its Mac name")
            try expect(try v.lookup(root, name: n).record == records[n], "lookup \(n.debugDescription)")
        }
        try expectErrno(EEXIST, "create a:b twice") { _ = try v.create(in: MFTRef.root, name: "a:b", directory: false) }
        try v.rename(from: MFTRef.root, name: "a:b", to: MFTRef.root, newName: "c:d?", replace: false)
        try expect(try v.lookup(try v.file(MFTRef.root), name: "c:d?").record == records["a:b"], "renamed c:d?")
        try expectErrno(ENOENT, "old name after rename") { _ = try v.lookup(try v.file(MFTRef.root), name: "a:b") }
        // Names Windows wrote with the private-use characters themselves.
        let w = try v.create(in: MFTRef.root, name: "w\u{F022}x", directory: false)
        try expect(try listed(v, MFTRef.root, "w:x")?.record == w.record, "w\\u{F022}x not listed as w:x")
        try expectErrno(EEXIST, "create w:x next to w\\u{F022}x") { _ = try v.create(in: MFTRef.root, name: "w:x", directory: false) }
        let mid = try v.create(in: MFTRef.root, name: "mid\u{F029}dle", directory: false)
        try expect(try listed(v, MFTRef.root, "mid\u{F029}dle")?.record == mid.record, "U+F029 inside a name changed")
        try expectErrno(EINVAL, "slash") { _ = try v.create(in: MFTRef.root, name: "a/b", directory: false) }
        for n in names where n != "a:b" { try v.remove(from: MFTRef.root, name: n) }
        try v.remove(from: MFTRef.root, name: "c:d?")
        try v.remove(from: MFTRef.root, name: "w:x")
        try v.remove(from: MFTRef.root, name: "mid\u{F029}dle")
        try expect(try v.list(try v.file(MFTRef.root)).filter { $0.record >= MFTRef.firstUser }.isEmpty, "entries left")
        try checkOpen(v, "after Windows-forbidden characters")
        return [path]
    },
    // Names older versions stored with the plain characters (POSIX namespace) stay reachable,
    // and renaming them stores the Windows-safe form.
    Scenario(name: "names_plain_forbidden_characters_from_older_versions") {
        let path = try makeImage("names_sfm_old", size: 64 << 20)
        var v = try openWritable(path)
        let d = try v.create(in: MFTRef.root, name: "old", directory: true)
        let a = try v.create(in: d.record, name: "colonQmark", directory: false)
        // (Each in its own folder: patched bytes must not straddle a sector's fixup bytes.)
        let d2 = try v.create(in: MFTRef.root, name: "old2", directory: true)
        let b = try v.create(in: d2.record, name: "dot-nameQ", directory: false)
        try v.finishWriting()
        try expect(try patchImage(path, from: "colonQmark".units, to: "colon:mark".units) == 2, "patch colon")
        let dots = try patchImage(path, from: "dot-nameQ".units, to: "dot-name.".units)
        try expect(dots == 2, "patched \(dots) copies of dot-nameQ")
        v = try openWritable(path)
        try expect(try listed(v, d.record, "colon:mark")?.record == a.record, "plain colon name not listed")
        try expect(try v.lookup(try v.file(d2.record), name: "dot-name.").record == b.record, "plain trailing dot lookup")
        try v.rename(from: d.record, name: "colon:mark", to: d.record, newName: "colon:mark2", replace: false)
        try expect(try v.file(a.record).fileNames.first!.name.contains(0xF022), "rename kept the plain colon")
        try v.remove(from: d2.record, name: "dot-name.")
        try v.remove(from: d.record, name: "colon:mark2")
        try checkOpen(v, "after names from older versions")
        return [path]
    },
    // Windows device names are refused (EINVAL): Win32 opens the device instead of such a file,
    // so it could not be opened, renamed or deleted there.
    Scenario(name: "names_windows_device_names") {
        let path = try makeImage("names_dev", size: 64 << 20)
        let v = try openWritable(path)
        let refused = ["CON", "con", "Prn", "aux", "NUL", "COM1", "com9", "LPT1", "lpt9", "con.txt", "NUL.tar.gz",
                       "COM\u{B9}", "lpt\u{B3}", "CON .txt", "Aux.H"]
        for (i, n) in refused.enumerated() {
            try expectErrno(EINVAL, "create \(n.debugDescription)") { _ = try v.create(in: MFTRef.root, name: n, directory: i % 2 == 0) }
        }
        let allowed = ["CONSOLE", "con_", "xcon", "COM0", "LPT10", "COM", "nul-file", "aux ", "aux.", "CONIN$"]
        for n in allowed { _ = try v.create(in: MFTRef.root, name: n, directory: false) }
        let ok = try v.create(in: MFTRef.root, name: "ok.txt", directory: false)
        try expectErrno(EINVAL, "rename to con.txt") {
            try v.rename(from: MFTRef.root, name: "ok.txt", to: MFTRef.root, newName: "con.txt", replace: false)
        }
        try expect(try v.lookup(try v.file(MFTRef.root), name: "ok.txt").record == ok.record, "ok.txt lost")
        try checkOpen(v, "after device names")
        return [path]
    },
]
