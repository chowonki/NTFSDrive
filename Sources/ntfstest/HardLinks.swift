import Foundation
import NTFSCore

// Regression scenarios for hard links: a file with several $FILE_NAMEs (in one directory or in
// several), each with its own index entry. Making one, deleting or renaming one name without
// touching the others, keeping every name's copy of the size and times current, names that no
// longer fit in the base record (extension records, a non-resident attribute list), and the
// cases that must be refused.

private func mkdir(_ v: NTFSVolume, _ name: String, in dir: UInt64 = MFTRef.root) throws -> UInt64 {
    try v.create(in: dir, name: name, directory: true).record
}

private func names(_ v: NTFSVolume, _ dir: UInt64) throws -> [String] {
    try v.list(dirRecord: dir).entries.map(\.name).sorted()
}

private func entry(_ v: NTFSVolume, _ dir: UInt64, _ name: String) throws -> DirEntry {
    try v.lookup(dirRecord: dir, name: name).entry
}

/// The file's real names (a DOS alias left out) as "parent/name", sorted.
private func links(_ v: NTFSVolume, _ record: UInt64) throws -> [String] {
    try v.file(record).fileNames.filter { $0.namespace != 2 }.map { "\($0.parentRecord)/\($0.nameString)" }.sorted()
}

private func contents(_ v: NTFSVolume, _ dir: UInt64, _ name: String) throws -> [UInt8] {
    let f = try v.lookup(dirRecord: dir, name: name).file
    return try v.read(record: f.record, sequence: f.sequence, offset: 0, count: Int(f.size))
}

/// The file must have `expected` links (names that are not DOS names), the link count in the
/// record header must be the number of all its $FILE_NAMEs (DOS names included, as Windows
/// keeps it), and the volume clean.
private func verify(_ v: NTFSVolume, _ record: UInt64, links expected: Int, _ what: String) throws {
    let f = try v.file(record)
    let n = f.fileNames.filter { $0.namespace != 2 }.count
    try expect(n == expected && f.links == expected && Int(f.linkCount) == f.fileNames.count,
               "\(what): \(n) links of \(f.fileNames.count) names, link count \(f.linkCount), expected \(expected) links")
    try checkOpen(v, what)
}

/// Every name's index entry must carry the file's current size and modification time.
private func expectEntriesCurrent(_ v: NTFSVolume, _ record: UInt64, _ what: String) throws {
    let f = try v.file(record)
    for fn in f.fileNames where fn.namespace != 2 {
        let e = try v.lookup(dirRecord: fn.parentRecord, name: NTFSNames.displayName(fn.name), record: record).entry
        try expect(e.record == record, "\(what): \(fn.nameString) resolves to record \(e.record)")
        try expect(e.fileName.dataSize == f.size, "\(what): entry \(fn.nameString) has size \(e.fileName.dataSize), file \(f.size)")
        try expect(e.fileName.modified == f.modified, "\(what): entry \(fn.nameString) has a stale modification time")
        try expect(fn.dataSize == f.size, "\(what): $FILE_NAME \(fn.nameString) has size \(fn.dataSize), file \(f.size)")
    }
}

private func expectErrno(_ code: Int32, _ what: String, _ body: () throws -> Void) throws {
    let got = errnoOf(body)
    try expect(got == code, "\(what): errno \(got.map(String.init) ?? "none"), expected \(code)")
}

/// Turns the name `alias` of `file` (a link in `dir`, whose index is still in its root) into
/// the DOS alias of the file's other name there, as Windows stores an 8.3 name: namespace 2 in
/// the $FILE_NAME and in the index entry. The link count in the record header stays as it is:
/// Windows counts every $FILE_NAME there, the DOS name too (a file with a Win32 name and a
/// DOS name has 2).
func makeDOSAlias(_ image: String, file: UInt64, dir: UInt64, alias: String) throws {
    try setNamespace(image, file: file, dir: dir, name: alias, namespace: 2)
}

/// Sets the namespace of the name `name` of `file` in `dir` (whose index is still in its
/// root): in the $FILE_NAME and in the index entry.
func setNamespace(_ image: String, file: UInt64, dir: UInt64, name: String, namespace: UInt8) throws {
    try patchNameHeader(image, record: file, name: name, namespace: namespace)
    try patchNameHeader(image, record: dir, name: name, namespace: namespace)
}

/// Patches just the file's $FILE_NAME or just its copy in the resident index.
private func patchNameHeader(_ image: String, record: UInt64, name: String, namespace: UInt8? = nil, length: UInt8? = nil) throws {
    let pattern = Array(name.utf16).flatMap { [UInt8($0 & 0xFF), UInt8($0 >> 8)] }
    try RawImage(image).editRecord(record) { b in
        var hits = 0
        var i = 0x43
        while i + pattern.count <= b.count {
            if Array(b[i..<i + pattern.count]) == pattern, Int(b[i - 2]) == name.utf16.count {
                if let length { b[i - 2] = length }
                if let namespace { b[i - 1] = namespace }
                hits += 1
            }
            i += 1
        }
        guard hits == 1 else { throw TestFailure(description: "namespace fixture: \(hits) matches for \(name)") }
    }
}

let hardLinkScenarios: [Scenario] = [
    // The index and file must agree on the DOS alias and its long name. Neither
    // deletion, rename nor replacement may free a record under a remaining alias.
    Scenario(name: "hardlink_dos_index_mismatch") {
        let base = try makeImage("hl_dos_index", size: 64 << 20)
        let v = try openWritable(base)
        let d = try mkdir(v, "d")
        let long = "Long File Name.txt", alias = "LONGFI~1.TXT"
        let f = try v.create(in: d, name: long, directory: false).record
        try v.link(record: f, to: d, name: alias)
        let replacement = try v.create(in: MFTRef.root, name: "other", directory: false).record
        try v.finishWriting()
        try makeDOSAlias(base, file: f, dir: d, alias: alias)
        for (i, changed) in [long, alias].enumerated() {
            let path = try copyImage(base, "hl_dos_bad_\(i)")
            try patchNameHeader(path, record: d, name: changed, namespace: 0)
            let w = try openWritable(path)
            let r = try w.checkReport()
            try expect(r.problems.contains { $0.contains("has namespace 0 in index") }, "missed \(changed): \(r.problems)")
            for name in [long, alias] {
                try expectErrno(EIO, "remove \(name)") { try w.remove(from: d, name: name) }
                try expectErrno(EIO, "rename \(name)") { try w.rename(from: d, name: name, to: d, newName: "new", replace: false) }
                try expectErrno(EIO, "replace \(name)") {
                    try w.rename(from: MFTRef.root, name: "other", to: d, newName: name, replace: true)
                }
            }
            try expect(try !w.isDirty && w.file(f).fileNames.count == 2 && entry(w, MFTRef.root, "other").record == replacement,
                       "refused removal changed the volume")
        }

        // If both copies fail to decode, comparing just the parsed names to the
        // parsed keys would still give one name, one key and a header count of two.
        let path = try copyImage(base, "hl_dos_bad_length")
        try patchNameHeader(path, record: f, name: alias, length: 255)
        try patchNameHeader(path, record: d, name: alias, length: 255)
        let w = try openWritable(path)
        let r = try w.checkReport()
        try expect(r.problems.contains("record \(f): malformed $FILE_NAME") &&
                   r.problems.contains("dir \(d): malformed $FILE_NAME in index for record \(f)"), "missing names: \(r.problems)")
        try expectErrno(EIO, "remove with missing alias") { try w.remove(from: d, name: long) }
        try expectErrno(EIO, "rename with missing alias") { try w.rename(from: d, name: long, to: d, newName: "new", replace: false) }

        // A valid lookup by the DOS alias still removes both names.
        let clean = try openWritable(base)
        try clean.remove(from: d, name: alias)
        try expect(try names(clean, d).isEmpty, "a name was left behind")
        try checkOpen(clean, "valid DOS alias removed")
        return [base]
    },

    // A stale DOS flag must never redirect a request to the first Win32 hard link.
    // Without a DOS alias, use the actual record namespace to remove a name.
    Scenario(name: "hardlink_index_namespace") {
        let path = try makeImage("hl_namespaces", size: 64 << 20)
        let v = try openWritable(path)
        let d = try mkdir(v, "d")
        let f = try v.create(in: d, name: "first", directory: false).record
        try v.link(record: f, to: d, name: "second")
        try v.finishWriting()
        try patchNameHeader(path, record: d, name: "second", namespace: 2)
        let bad = try openWritable(path)
        try expect(try !bad.checkReport().isClean, "stale DOS flag not reported")
        try expectErrno(EIO, "stale DOS flag") { try bad.remove(from: d, name: "second") }
        try patchNameHeader(path, record: d, name: "second", namespace: 0)
        let w = try openWritable(path)
        try expect(try w.checkReport().isClean, "ordinary link treated as an alias")
        try w.remove(from: d, name: "second")
        try expect(try names(w, d) == ["first"], "wrong link removed")
        try verify(w, f, links: 1, "non-DOS removal")
        return [path]
    },

    // A second name in the same directory and a third in another: one file (same record), link
    // count 3, every name lists, resolves and reads the same data.
    Scenario(name: "hardlink_same_and_other_directory") {
        let path = try makeImage("hardlink_basic", size: 64 << 20)
        let v = try openWritable(path)
        let a = try mkdir(v, "a"), b = try mkdir(v, "b")
        let f = try v.create(in: a, name: "one.txt", directory: false)
        let data = patternBytes(tag: 1, offset: 0, count: 300_000)
        try v.write(record: f.record, offset: 0, bytes: data)
        let linked = try v.link(record: f.record, sequence: f.sequence, to: a, name: "two.txt")
        try expect(linked.record == f.record && linked.linkCount == 2, "link returned record \(linked.record), count \(linked.linkCount)")
        try verify(v, f.record, links: 2, "same directory")
        try v.link(record: f.record, to: b, name: "three.txt")
        try verify(v, f.record, links: 3, "other directory")
        try expect(try names(v, a) == ["one.txt", "two.txt"] && names(v, b) == ["three.txt"], "listings: \(try names(v, a)) \(try names(v, b))")
        for (d, n) in [(a, "one.txt"), (a, "two.txt"), (b, "three.txt")] {
            try expect(try entry(v, d, n).reference == f.reference, "\(n) names another file")
            try expect(try contents(v, d, n) == data, "\(n): contents differ")
        }
        try expect(try links(v, f.record) == ["\(a)/one.txt", "\(a)/two.txt", "\(b)/three.txt"].sorted(), "names: \(try links(v, f.record))")
        // An existing name is not replaced; a name taken by the same file neither.
        try expectErrno(EEXIST, "link onto an existing name") { try v.link(record: f.record, to: b, name: "three.txt") }
        try expectErrno(EEXIST, "link onto a case variant") { try v.link(record: f.record, to: a, name: "ONE.TXT") }
        try expectErrno(EINVAL, "link named like a Windows device") { try v.link(record: f.record, to: a, name: "NUL") }
        try expectErrno(ENOTDIR, "link into a file") { try v.link(record: f.record, to: f.record, name: "x") }
        try expectErrno(ENOENT, "stale sequence") { try v.link(record: f.record, sequence: f.sequence &+ 1, to: b, name: "x") }
        try verify(v, f.record, links: 3, "after refused links")
        // Reopened: nothing was only in memory.
        let again = try openWritable(path)
        try expect(try contents(again, b, "three.txt") == data && again.file(f.record).linkCount == 3, "after reopening")
        return [path]
    },

    // Deleting the original name leaves the file alive under the other one; the record is freed
    // only with the last name.
    Scenario(name: "hardlink_delete_original_keeps_data") {
        let path = try makeImage("hardlink_delete", size: 64 << 20)
        let v = try openWritable(path)
        let a = try mkdir(v, "a"), b = try mkdir(v, "b")
        let f = try v.create(in: a, name: "original.bin", directory: false)
        let data = patternBytes(tag: 2, offset: 0, count: 1 << 20)
        try v.write(record: f.record, offset: 0, bytes: data)
        try v.link(record: f.record, to: b, name: "other.bin")
        try v.finishWriting()
        let freeBefore = try v.freeClusters()
        try v.remove(from: a, name: "original.bin", expect: f.reference)
        try verify(v, f.record, links: 1, "original removed")
        try expect(try names(v, a).isEmpty && names(v, b) == ["other.bin"], "listings after delete")
        try expect(try contents(v, b, "other.bin") == data, "data lost with the original name")
        try expect(try v.freeClusters() == freeBefore, "clusters freed while a name is left")
        try expect(errnoOf { _ = try v.lookup(dirRecord: a, name: "original.bin") } == ENOENT, "removed name still resolves")
        // The file can still be written through the name that is left.
        try v.write(record: f.record, offset: UInt64(data.count), bytes: [1, 2, 3])
        try expect(try contents(v, b, "other.bin") == data + [1, 2, 3], "append after delete")
        // The last name frees the record and the clusters.
        try v.remove(from: b, name: "other.bin", expect: f.reference)
        try expect(errnoOf { _ = try v.file(f.record) } != nil, "record still in use after the last name")
        try checkOpen(v, "last name removed")
        try expect(try v.freeClusters() > freeBefore, "clusters not freed with the last name")

        // Deleted while open (keepOpen): only the last name makes it an orphan.
        let g = try v.create(in: a, name: "open.bin", directory: false)
        try v.write(record: g.record, offset: 0, bytes: data)
        try v.link(record: g.record, to: b, name: "open2.bin")
        try v.remove(from: a, name: "open.bin", expect: g.reference, keepOpen: true)
        try verify(v, g.record, links: 1, "one of two names removed while open")
        try v.remove(from: b, name: "open2.bin", expect: g.reference, keepOpen: true)
        try expect(try v.read(record: g.record, sequence: g.sequence, offset: 0, count: data.count) == data, "open file unreadable after its last name")
        try expectErrno(ENOENT, "link to a deleted file") { try v.link(record: g.record, to: a, name: "back.bin") }
        try v.releaseOrphan(g.record, sequence: g.sequence)
        try checkOpen(v, "orphan released")
        return [path]
    },

    // Data written through one name is what the other reads, and every name's index entry (and
    // $FILE_NAME) gets the new size and times, in both directories.
    Scenario(name: "hardlink_write_visible_through_other_name") {
        let path = try makeImage("hardlink_write", size: 64 << 20)
        var v = try openWritable(path)
        let a = try mkdir(v, "a"), b = try mkdir(v, "b")
        let f = try v.create(in: a, name: "w.bin", directory: false)
        try v.link(record: f.record, to: b, name: "r.bin")
        try v.link(record: f.record, to: a, name: "w2.bin")
        let viaB = try v.lookup(dirRecord: b, name: "r.bin").file
        let data = patternBytes(tag: 3, offset: 0, count: 700_000)
        try v.write(record: viaB.record, sequence: viaB.sequence, offset: 0, bytes: data)
        try expect(try contents(v, a, "w.bin") == data && contents(v, a, "w2.bin") == data, "write not visible through the other names")
        try v.setTimes(record: f.record, modified: NTFSTime.now() - 10_000_000 * 3600)
        try v.finishWriting()
        try expectEntriesCurrent(v, f.record, "after write")
        try v.truncate(record: f.record, size: 1234)
        try v.finishWriting()
        try expectEntriesCurrent(v, f.record, "after truncate")
        try expect(try contents(v, b, "r.bin") == Array(data[0..<1234]), "truncate not visible through the other name")
        try verify(v, f.record, links: 3, "after writes")
        // The listing itself (what Finder shows without opening the file) has the size.
        v = try openWritable(path)
        for (d, n) in [(a, "w.bin"), (a, "w2.bin"), (b, "r.bin")] {
            let e = try v.list(dirRecord: d).entries.first { $0.name == n }
            try expect(e?.fileName.dataSize == 1234, "\(n) lists with size \(e?.fileName.dataSize ?? 0)")
        }
        // Extended attributes belong to the file, whichever name it is reached by.
        try v.setXattr(record: f.record, name: "user.note", value: Array("hello".utf8))
        let other = try v.lookup(dirRecord: b, name: "r.bin").file
        try expect(try v.xattr(record: other.record, sequence: other.sequence, name: "user.note") == Array("hello".utf8), "xattr through the other name")
        try verify(v, f.record, links: 3, "after xattr")
        return [path]
    },

    // Renaming one name (in place, case only, into another directory) moves that name only.
    Scenario(name: "hardlink_rename_one_link") {
        let path = try makeImage("hardlink_rename", size: 64 << 20)
        let v = try openWritable(path)
        let a = try mkdir(v, "a"), b = try mkdir(v, "b"), c = try mkdir(v, "c")
        let f = try v.create(in: a, name: "first", directory: false)
        let data = patternBytes(tag: 4, offset: 0, count: 50_000)
        try v.write(record: f.record, offset: 0, bytes: data)
        try v.link(record: f.record, to: a, name: "second")
        try v.link(record: f.record, to: b, name: "third")
        try v.rename(from: a, name: "second", to: a, newName: "second-renamed", replace: false, expect: f.reference)
        try expect(try links(v, f.record) == ["\(a)/first", "\(a)/second-renamed", "\(b)/third"].sorted(), "rename in place: \(try links(v, f.record))")
        try verify(v, f.record, links: 3, "rename in place")
        try v.rename(from: b, name: "third", to: c, newName: "moved", replace: false, expect: f.reference)
        try expect(try links(v, f.record) == ["\(a)/first", "\(a)/second-renamed", "\(c)/moved"].sorted(), "move: \(try links(v, f.record))")
        try expect(try names(v, b).isEmpty && names(v, c) == ["moved"], "directories after the move")
        try verify(v, f.record, links: 3, "moved")
        try v.rename(from: a, name: "first", to: a, newName: "FIRST", replace: false, expect: f.reference)
        try expect(try names(v, a) == ["FIRST", "second-renamed"], "case-only rename: \(try names(v, a))")
        try verify(v, f.record, links: 3, "case-only rename")
        // One name onto another name of the same file: nothing happens (POSIX).
        try v.rename(from: a, name: "FIRST", to: c, newName: "moved", replace: true, expect: f.reference)
        try expect(try links(v, f.record).count == 3 && names(v, a) == ["FIRST", "second-renamed"], "rename onto its own link changed something")
        // A long name beside the others.
        let long = String(repeating: "L", count: 255)
        try v.rename(from: c, name: "moved", to: b, newName: long, replace: false, expect: f.reference)
        try expect(try names(v, b) == [long] && names(v, c).isEmpty, "long rename")
        try verify(v, f.record, links: 3, "long rename")
        for (d, n) in [(a, "FIRST"), (a, "second-renamed"), (b, long)] {
            try expect(try contents(v, d, n) == data, "\(n.prefix(20)): contents differ")
        }
        return [path]
    },

    // Rename with replace onto a name of a file that has other names: that file loses the one
    // name and lives on; onto its last name it is freed.
    Scenario(name: "hardlink_replace_by_rename") {
        let path = try makeImage("hardlink_replace", size: 64 << 20)
        let v = try openWritable(path)
        let a = try mkdir(v, "a"), b = try mkdir(v, "b")
        let victim = try v.create(in: a, name: "victim", directory: false)
        let victimData = patternBytes(tag: 5, offset: 0, count: 200_000)
        try v.write(record: victim.record, offset: 0, bytes: victimData)
        try v.link(record: victim.record, to: b, name: "victim-link")
        let src = try v.create(in: a, name: "source", directory: false)
        let srcData = patternBytes(tag: 6, offset: 0, count: 90_000)
        try v.write(record: src.record, offset: 0, bytes: srcData)
        try v.link(record: src.record, to: b, name: "source-link")
        try expectErrno(EEXIST, "rename without replace") {
            try v.rename(from: a, name: "source", to: b, newName: "victim-link", replace: false)
        }
        try v.rename(from: a, name: "source", to: b, newName: "victim-link", replace: true, expect: src.reference)
        try expect(try entry(v, b, "victim-link").reference == src.reference, "replaced name names the wrong file")
        try expect(try contents(v, b, "victim-link") == srcData && contents(v, b, "source-link") == srcData, "source contents")
        try expect(try contents(v, a, "victim") == victimData, "replaced file lost its data with one of two names")
        try verify(v, victim.record, links: 1, "victim after losing one name")
        try verify(v, src.record, links: 2, "source after the rename")
        try expect(try names(v, a) == ["victim"] && names(v, b) == ["source-link", "victim-link"], "listings")
        // Onto the victim's last name: now it goes.
        try v.finishWriting()
        let free = try v.freeClusters()
        try v.rename(from: b, name: "source-link", to: a, newName: "victim", replace: true, expect: src.reference)
        try expect(errnoOf { _ = try v.file(victim.record) } != nil || (try v.file(victim.record)).sequence != victim.sequence, "victim not freed")
        try verify(v, src.record, links: 2, "source after the second rename")
        try expect(try v.freeClusters() > free, "victim's clusters not freed")
        try expect(try contents(v, a, "victim") == srcData, "final contents")
        return [path]
    },

    // A file whose $FILE_NAME and $DATA live in an extension record (as Windows may leave it),
    // and a file whose runlist needs an attribute list: both take links and lose them again.
    Scenario(name: "hardlink_file_with_attribute_list") {
        let path = try makeImage("hardlink_attrlist", size: 128 << 20)
        var v = try openWritable(path)
        let dir = try mkdir(v, "w"), other = try mkdir(v, "o")
        let files = try interleavedWriters(v, in: dir, names: ("win.bin", "other.bin"), chunk: 64 << 10, size: 2 << 20)
        let spare = try v.create(in: MFTRef.root, name: "spare", directory: false).record
        try v.remove(from: MFTRef.root, name: "spare")
        try v.finishWriting()
        let win = files[0]
        try makeWindowsStyleAttributeList(path, file: win.record, spare: spare)
        try checkImage(path)
        v = try openWritable(path)
        try expect(try v.file(win.record).hasAttributeList, "fixture has no attribute list")
        try v.link(record: win.record, to: other, name: "win-link.bin")
        try v.link(record: win.record, to: dir, name: "win-link2.bin")
        try verify(v, win.record, links: 3, "linked file with attribute list")
        try expect(try v.file(win.record).hasAttributeList, "attribute list lost")
        try verifyFile(v, win.record, size: win.size, "linked Windows-style file") { patternBytes(tag: win.tag, offset: $0, count: $1) }
        // Grows through one name; then the name in the extension record goes.
        let more = patternBytes(tag: win.tag, offset: win.size, count: 300_000)
        try v.write(record: win.record, offset: win.size, bytes: more)
        try v.finishWriting()
        try expectEntriesCurrent(v, win.record, "after append")
        try v.remove(from: dir, name: "win.bin", expect: try v.file(win.record).reference)
        try verify(v, win.record, links: 2, "original (extension record) name removed")
        try verifyFile(v, win.record, size: win.size + 300_000, "after removing the original name") { patternBytes(tag: win.tag, offset: $0, count: $1) }
        try v.rename(from: other, name: "win-link.bin", to: dir, newName: "win.bin", replace: false)
        try verify(v, win.record, links: 2, "link renamed back")
        try v.remove(from: dir, name: "win-link2.bin")
        try v.remove(from: dir, name: "win.bin")
        try checkOpen(v, "all names removed")
        try expect(errnoOf { _ = try v.file(spare) } != nil, "extension record not freed")
        return [path]
    },

    // 300 names can't fit in one record: they continue in extension records and the attribute
    // list moves to clusters. Every name resolves; removing them (first the oldest, then every
    // other one, then the rest) gives the records back.
    Scenario(name: "hardlink_many_links_extension_records") {
        let path = try makeImage("hardlink_many", size: 64 << 20)
        var v = try openWritable(path)
        let a = try mkdir(v, "a"), b = try mkdir(v, "b")
        let f = try v.create(in: a, name: "base.bin", directory: false)
        let data = patternBytes(tag: 7, offset: 0, count: 400)      // resident
        try v.write(record: f.record, offset: 0, bytes: data)
        try v.finishWriting()
        func name(_ i: Int) -> String { String(format: "link-%04d-", i) + String(repeating: "x", count: i % 40) }
        for i in 1..<300 { try v.link(record: f.record, to: i % 2 == 0 ? a : b, name: name(i)) }
        try verify(v, f.record, links: 300, "300 links")
        var g = try v.file(f.record)
        try expect(g.hasAttributeList && g.extensionRecords.count >= 10, "names not in extension records: \(g.extensionRecords.count)")
        try expect(g.attribute(.attributeList)?.nonResident == true, "attribute list still resident")
        try expect(try names(v, a).count == 150 && names(v, b).count == 150, "listings: \(try names(v, a).count) + \(try names(v, b).count)")
        v = try openWritable(path)
        for i in stride(from: 1, to: 300, by: 7) {
            let d = i % 2 == 0 ? a : b
            try expect(try entry(v, d, name(i)).reference == f.reference, "\(name(i)) names another file")
            try expect(try contents(v, d, name(i)) == data, "\(name(i)): contents differ")
        }
        // A write through one name reaches all 300 index entries.
        let big = patternBytes(tag: 8, offset: 0, count: 150_000)
        try v.write(record: f.record, offset: 0, bytes: big)
        try v.finishWriting()
        try expectEntriesCurrent(v, f.record, "300 links after write")
        try verify(v, f.record, links: 300, "300 links after write")
        // Rename a name that lives in an extension record; replace one.
        try v.rename(from: b, name: name(151), to: a, newName: "renamed-151", replace: false, expect: f.reference)
        try verify(v, f.record, links: 300, "renamed one of 300")
        // The original name (in the base record) goes first, then every other link.
        try v.remove(from: a, name: "base.bin", expect: f.reference)
        try verify(v, f.record, links: 299, "original of 300 removed")
        for i in stride(from: 1, to: 300, by: 2) where i != 151 { try v.remove(from: b, name: name(i), expect: f.reference) }
        try v.remove(from: a, name: "renamed-151", expect: f.reference)
        try verify(v, f.record, links: 149, "half removed")
        try expect(try contents(v, a, name(2)) == big, "contents after removing half")
        for i in stride(from: 4, to: 300, by: 2) { try v.remove(from: a, name: name(i), expect: f.reference) }
        try verify(v, f.record, links: 1, "one left")
        g = try v.file(f.record)
        try expect(!g.hasAttributeList && g.extensionRecords.isEmpty, "extension records left behind: \(describeAttributes(v, f.record))")
        try expect(try contents(v, a, name(2)) == big, "contents with one name left")
        try v.remove(from: a, name: name(2), expect: f.reference)
        try checkOpen(v, "all removed")
        try expect(try names(v, a).isEmpty && names(v, b).isEmpty, "entries left")
        return [path]
    },

    // The NTFS limit: 1024 names, the next one is EMLINK and changes nothing.
    Scenario(name: "hardlink_limit_1024") {
        let path = try makeImage("hardlink_limit", size: 64 << 20)
        let v = try openWritable(path)
        let a = try mkdir(v, "a")
        let f = try v.create(in: a, name: "n0", directory: false)
        for i in 1..<1024 { try v.link(record: f.record, to: a, name: "n\(i)") }
        try expectErrno(EMLINK, "link 1025") { try v.link(record: f.record, to: a, name: "n1024") }
        try verify(v, f.record, links: 1024, "1024 links")
        try v.remove(from: a, name: "n500", expect: f.reference)
        try v.link(record: f.record, to: a, name: "n1024")
        try verify(v, f.record, links: 1024, "1024 links again")
        return [path]
    },

    // Directories (and directory links) have one name; system files are not linked.
    Scenario(name: "hardlink_refused_cases") {
        let path = try makeImage("hardlink_refused", size: 64 << 20)
        let v = try openWritable(path)
        let a = try mkdir(v, "a"), b = try mkdir(v, "b")
        try expectErrno(EPERM, "link to a directory") { try v.link(record: b, to: a, name: "b-link") }
        let dirLink = try v.createSymlink(in: a, name: "to-b", target: "../b")
        try expect(dirLink.isDirectory, "fixture: not a directory link")
        try expectErrno(EPERM, "link to a directory symbolic link") { try v.link(record: dirLink.record, to: b, name: "to-b2") }
        try expectErrno(EROFS, "link to $MFT") { try v.link(record: MFTRef.mft, to: a, name: "mft") }
        try expect(try names(v, a) == ["to-b"] && names(v, b).isEmpty, "refused links left entries: \(try names(v, a)) \(try names(v, b))")
        // A file symbolic link is a file: its link is the same symbolic link.
        let f = try v.create(in: b, name: "target.txt", directory: false)
        let fileLink = try v.createSymlink(in: a, name: "to-file", target: "../b/target.txt")
        try v.link(record: fileLink.record, to: b, name: "to-file-2")
        let viaLink = try v.lookup(dirRecord: b, name: "to-file-2")
        try expect(viaLink.file.record == fileLink.record && viaLink.entry.isLink, "link to a symbolic link is not that link")
        try expect(try v.linkTarget(record: fileLink.record, sequence: fileLink.sequence) == "../b/target.txt", "link target")
        try verify(v, fileLink.record, links: 2, "symbolic link with two names")
        try v.remove(from: a, name: "to-file")
        try verify(v, fileLink.record, links: 1, "symbolic link with one name left")
        try expect(try v.linkTarget(record: fileLink.record, sequence: fileLink.sequence) == "../b/target.txt", "link target after delete")
        try v.remove(from: b, name: "to-file-2")
        try checkOpen(v, "symbolic link removed")
        // Into a Windows junction: refused like any new entry there.
        try v.finishWriting()
        let j = try mkdir(v, "junction")
        try v.finishWriting()
        try addReparsePoint(path, "junction", tag: 0xA000_0003)
        let w = try openWritable(path)
        try expectErrno(EPERM, "link into a junction") { try w.link(record: f.record, to: j, name: "x") }
        try verify(w, f.record, links: 1, "after refused links")
        return [path]
    },

    // A base record that is full (a 255-unit name, extended attributes, resident data): the
    // link's name makes room there or goes to an extension record; with a second long name
    // nothing can make room in the base record, and it still works.
    Scenario(name: "hardlink_full_base_record") {
        let path = try makeImage("hardlink_fullbase", size: 64 << 20)
        let v = try openWritable(path)
        let a = try mkdir(v, "a"), b = try mkdir(v, "b")
        let long = String(repeating: "N", count: 249)
        // Resident data and an extended attribute up to the brim: the most a record with this
        // name holds is found on a twin first.
        func make(_ dir: UInt64) throws -> NTFSFile {
            let f = try v.create(in: dir, name: long + "-base", directory: false)
            try v.setXattr(record: f.record, name: "user.a", value: [UInt8](repeating: 0x41, count: 60))
            return f
        }
        let probe = try make(b)
        var size = 0
        while size < 2000 {
            try v.truncate(record: probe.record, size: UInt64(size + 8))
            let g = try v.file(probe.record)
            guard g.data?.nonResident == false, !g.hasAttributeList else { break }
            size += 8
        }
        try v.remove(from: b, name: long + "-base")
        try expect(size >= 8, "fixture: no room for resident data")
        let f = try make(a)
        let data = patternBytes(tag: 9, offset: 0, count: size)
        try v.write(record: f.record, offset: 0, bytes: data)
        var g = try v.file(f.record)
        try expect(g.data?.nonResident == false && !g.hasAttributeList, "fixture: \(describeAttributes(v, f.record))")
        try v.link(record: f.record, to: b, name: long + "-link")
        try verify(v, f.record, links: 2, "link on a full base record")
        try expect(try contents(v, b, long + "-link") == data && contents(v, a, long + "-base") == data, "contents after the link")
        try expect(try v.xattr(record: f.record, sequence: nil, name: "user.a") == [UInt8](repeating: 0x41, count: 60), "xattr after the link")
        try v.link(record: f.record, to: a, name: long + "-three")
        try v.link(record: f.record, to: b, name: "short")
        try verify(v, f.record, links: 4, "four names, three of them long")
        g = try v.file(f.record)
        try expect(g.hasAttributeList, "three 255-unit names in one record?")
        // Still writable and growable.
        let big = patternBytes(tag: 10, offset: 0, count: 500_000)
        try v.write(record: f.record, offset: 0, bytes: big)
        try v.setXattr(record: f.record, name: "user.b", value: [UInt8](repeating: 0x42, count: 3000))
        try v.finishWriting()
        try expectEntriesCurrent(v, f.record, "full base record after write")
        try expect(try contents(v, b, "short") == big, "contents after growing")
        try verify(v, f.record, links: 4, "after growing")
        // Rename one long name to another long name, remove the base name.
        try v.rename(from: a, name: long + "-three", to: b, newName: long + "-four", replace: false)
        try verify(v, f.record, links: 4, "long rename on a full record")
        try v.remove(from: a, name: long + "-base")
        try v.remove(from: b, name: long + "-link")
        try v.remove(from: b, name: long + "-four")
        try verify(v, f.record, links: 1, "back to one name")
        try expect(try contents(v, b, "short") == big, "contents at the end")
        return [path]
    },

    // A link that can't be completed changes nothing: a directory that can't grow on a full
    // volume (the index entry fails after the record was written).
    Scenario(name: "hardlink_failure_rolls_back") {
        let path = try makeImage("hardlink_rollback", size: 24 << 20)
        let v = try openWritable(path)
        let a = try mkdir(v, "a"), b = try mkdir(v, "b")
        let f = try v.create(in: a, name: "file", directory: false)
        try v.write(record: f.record, offset: 0, bytes: patternBytes(tag: 11, offset: 0, count: 5000))
        // Fill b's index root, then the volume.
        var i = 0
        while try v.file(b).attribute(.indexAllocation, name: Array("$I30".utf16)) == nil {
            _ = try v.create(in: b, name: String(repeating: "e", count: 60) + "\(i)", directory: false)
            i += 1
            if i > 100 { break }
        }
        _ = try fillVolume(v)
        var free = try v.freeClusters()
        if free > 0 {
            let pad = try v.create(in: MFTRef.root, name: "pad", directory: false)
            try v.truncate(record: pad.record, size: free * UInt64(v.clusterSize))
            free = try v.freeClusters()
        }
        try expect(free == 0, "volume not full: \(free)")
        try v.finishWriting()
        let before = try v.file(f.record)
        let listing = try names(v, b)
        var failures = 0
        for k in 0..<200 {
            do { try v.link(record: f.record, to: b, name: String(repeating: "z", count: 200) + "\(k)") }
            catch NTFSError.noSpace { failures += 1; break }
        }
        try expect(failures == 1, "the full directory took 200 more long names")
        let after = try v.file(f.record)
        let made = try names(v, b).count - listing.count
        try expect(Int(after.linkCount) == 1 + made && after.fileNames.count == 1 + made,
                   "failed link left the record changed: count \(after.linkCount), \(after.fileNames.count) names, \(made) entries (was \(before.linkCount))")
        try checkOpen(v, "after the failed link")
        return [path]
    },

    // A file with a DOS (8.3) alias, as Windows makes them: a link beside it is a POSIX name,
    // deleting the long name takes the alias along and leaves the link, renaming the long name
    // drops the alias with it, and deleting the link leaves the pair alone.
    Scenario(name: "hardlink_dos_alias_pairs") {
        let path = try makeImage("hardlink_alias", size: 64 << 20)
        var v = try openWritable(path)
        let b = try mkdir(v, "b")
        let longs = ["Long File Name One.txt", "Long File Name Two.txt", "Long File Name Three.txt"]
        let aliases = ["LONGFI~1.TXT", "LONGFI~2.TXT", "LONGFI~3.TXT"]
        var records: [UInt64] = [], dirs: [UInt64] = []
        for (i, n) in longs.enumerated() {
            let d = try mkdir(v, "a\(i)")
            let f = try v.create(in: d, name: n, directory: false)
            try v.write(record: f.record, offset: 0, bytes: Array(n.utf8))
            try v.link(record: f.record, to: d, name: aliases[i])
            records.append(f.record); dirs.append(d)
        }
        try v.finishWriting()
        for i in 0..<3 { try makeDOSAlias(path, file: records[i], dir: dirs[i], alias: aliases[i]) }
        try checkImage(path)
        v = try openWritable(path)
        try expect(try names(v, dirs[1]) == [longs[1]], "aliases are listed: \(try names(v, dirs[1]))")
        try expect(try entry(v, dirs[1], "longfi~2.txt").name == longs[1], "alias does not resolve to the long name")
        // Links: one beside the pair, one elsewhere.
        for (r, d) in zip(records, dirs) {
            try v.link(record: r, to: d, name: "link-\(r)")
            try v.link(record: r, to: b, name: "elsewhere-\(r)")
            let f = try v.file(r)
            try expect(f.fileNames.filter { $0.namespace == 1 }.count == 1 && f.fileNames.filter { $0.namespace == 0 }.count == 2,
                       "namespaces: \(f.fileNames.map { "\($0.nameString):\($0.namespace)" })")
            try verify(v, r, links: 3, "links beside an alias")
            try expect(try entry(v, d, aliases[records.firstIndex(of: r)!]).name == longs[records.firstIndex(of: r)!], "alias resolves to a link")
        }
        // 1: the long name goes, the alias with it, the links stay.
        try v.remove(from: dirs[0], name: longs[0])
        try expect(try links(v, records[0]) == ["\(dirs[0])/link-\(records[0])", "\(b)/elsewhere-\(records[0])"].sorted(), "after delete: \(try links(v, records[0]))")
        try expect(try v.file(records[0]).fileNames.count == 2, "alias left behind")
        try expect(errnoOf { _ = try v.lookup(dirRecord: dirs[0], name: aliases[0]) } == ENOENT, "alias still resolves")
        try verify(v, records[0], links: 2, "long name deleted")
        try expect(try contents(v, b, "elsewhere-\(records[0])") == Array(longs[0].utf8), "contents through the link")
        // 2: the links go, the pair stays.
        try v.remove(from: dirs[1], name: "link-\(records[1])")
        try v.remove(from: b, name: "elsewhere-\(records[1])")
        try expect(try v.file(records[1]).fileNames.map(\.namespace).sorted() == [1, 2], "pair damaged by deleting links")
        try verify(v, records[1], links: 1, "links deleted")
        try expect(try entry(v, dirs[1], aliases[1]).record == records[1], "alias lost")
        // 3: renaming a link keeps the alias; renaming the long name drops it.
        try v.rename(from: dirs[2], name: "link-\(records[2])", to: b, newName: "moved-link", replace: false)
        try expect(try v.file(records[2]).fileNames.contains { $0.namespace == 2 }, "alias lost by renaming a link")
        try verify(v, records[2], links: 3, "link renamed")
        try v.rename(from: dirs[2], name: longs[2], to: dirs[2], newName: "Renamed Three.txt", replace: false)
        try expect(try !v.file(records[2]).fileNames.contains { $0.namespace == 2 }, "alias kept for a renamed long name")
        try verify(v, records[2], links: 3, "long name renamed")
        return [path]
    },

    // Names alone fill the base record (short ones, then long ones): the data must still be
    // able to leave the record, grow and take extended attributes, and further links must still
    // find room (names move to extension records). Each of these was "no space" while names
    // could not leave the base record; a link that failed halfway also left a record marked
    // used in $MFT's bitmap.
    Scenario(name: "hardlink_names_fill_base_record") {
        let path = try makeImage("hardlink_namesfull", size: 64 << 20)
        let v = try openWritable(path)
        let a = try mkdir(v, "a"), b = try mkdir(v, "b")
        var expectedData: [[UInt8]] = []
        var records: [UInt64] = []
        // Empty files whose base records fill up with names to within every possible remainder
        // (the first link's length shifts it by 8 bytes per file); then the data grows.
        for k in 0..<14 {
            let f = try v.create(in: a, name: "f\(k)", directory: false)
            try v.link(record: f.record, to: b, name: "f\(k)-" + String(repeating: "y", count: 1 + 4 * k))
            var n = 2
            while try !v.file(f.record).hasAttributeList, n < 40 {
                try v.link(record: f.record, to: n % 2 == 0 ? a : b, name: "f\(k)-\(n + 100)")
                n += 1
            }
            try expect(try v.file(f.record).hasAttributeList, "fixture: \(n) names still in one record")
            try verify(v, f.record, links: n, "file \(k): names past the base record")
            let data = patternBytes(tag: UInt64(100 + k), offset: 0, count: 90_000 + k)
            try v.truncate(record: f.record, size: UInt64(data.count))
            try v.write(record: f.record, offset: 0, bytes: data)
            try v.setXattr(record: f.record, name: "user.k", value: [UInt8](repeating: UInt8(k), count: 150))
            expectedData.append(data); records.append(f.record)
            try verify(v, f.record, links: n, "file \(k): grown")
        }
        // Long and short names mixed, with a growing write between the links.
        let g = try v.create(in: b, name: "mixed", directory: false)
        var size = 0
        for j in 1...60 {
            let n = String(repeating: "m", count: [3, 120, 250, 17, 64][j % 5]) + "\(j)"
            try v.link(record: g.record, to: j % 3 == 0 ? a : b, name: n)
            if j % 4 == 0 {
                try v.write(record: g.record, offset: UInt64(size), bytes: patternBytes(tag: 200, offset: UInt64(size), count: 7000))
                size += 7000
            }
            if j % 10 == 0 { try v.setXattr(record: g.record, name: "user.x\(j)", value: [UInt8](repeating: 7, count: 100 + j)) }
        }
        try verify(v, g.record, links: 61, "61 mixed names")
        try verifyFile(v, g.record, size: UInt64(size), "mixed names") { patternBytes(tag: 200, offset: $0, count: $1) }
        for (k, r) in records.enumerated() {
            try expect(try v.read(record: r, sequence: nil, offset: 0, count: expectedData[k].count) == expectedData[k], "file \(k): contents")
            try expect(try v.xattr(record: r, sequence: nil, name: "user.k")?.count == 150, "file \(k): xattr")
        }
        try v.finishWriting()
        try expectEntriesCurrent(v, g.record, "mixed names")
        // And back: all but one name each.
        for j in 1...60 {
            let n = String(repeating: "m", count: [3, 120, 250, 17, 64][j % 5]) + "\(j)"
            try v.remove(from: j % 3 == 0 ? a : b, name: n)
        }
        try verify(v, g.record, links: 1, "mixed names removed")
        try verifyFile(v, g.record, size: UInt64(size), "after removing the names") { patternBytes(tag: 200, offset: $0, count: $1) }
        return [path]
    },
]
