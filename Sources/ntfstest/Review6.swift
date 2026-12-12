import Foundation
import NTFSCore

// Regression scenarios for what the review of the link-count fix found: states NTFS Drive 1.0
// and 1.1 themselves left on a volume (a nameless record with link count 1, files past $MFT's
// initialized size) that the check refused or the engine no longer read, the links of a file
// deleted while open, and names addressed by an 8.3 alias that has two Win32 names beside it.

private func ro(_ path: String) throws -> NTFSVolume { try NTFSVolume(device: try FileDevice(path: path, writable: false)) }
private func rw(_ path: String) throws -> NTFSVolume { try NTFSVolume(device: try FileDevice(path: path, writable: true)) }
private func report(_ path: String) throws -> CheckReport { try ro(path).checkReport() }
private func bytes(_ path: String) throws -> Data { try Data(contentsOf: URL(fileURLWithPath: path)) }

private func nameSpaces(_ v: NTFSVolume, _ record: UInt64) throws -> [String] {
    try v.file(record).fileNames.map { "\($0.nameString):\($0.namespace)" }.sorted()
}

private func text(_ v: NTFSVolume, _ path: String) throws -> String {
    let f = try v.resolve(path)
    return String(decoding: try v.read(record: f.record, sequence: f.sequence, offset: 0, count: Int(f.size)), as: UTF8.self)
}

/// Byte offset on the image of byte `offset` of a non-resident attribute.
private func diskOffset(_ v: NTFSVolume, _ a: Attribute, _ offset: UInt64) throws -> UInt64 {
    let cs = UInt64(v.clusterSize)
    let vcn = Int64(offset / cs)
    guard a.nonResident, let r = a.runs.first(where: { $0.vcn <= vcn && vcn < $0.vcn + $0.length }), let lcn = r.lcn else {
        throw TestFailure(description: "offset \(offset) not mapped")
    }
    return UInt64(lcn + vcn - r.vcn) * cs + offset % cs
}

/// A file as Windows makes it where 8.3 names are on: a Win32 name, a DOS name beside it, and
/// 2 in the record header. (The volume must not be open for writing elsewhere.)
private func windowsFile(_ path: String, in dir: UInt64, long: String, alias: String) throws -> UInt64 {
    let v = try openWritable(path)
    let f = try v.create(in: dir, name: long, directory: false).record
    try v.write(record: f, offset: 0, bytes: Array("windows".utf8))
    try v.link(record: f, to: dir, name: alias)
    try v.finishWriting()
    try makeDOSAlias(path, file: f, dir: dir, alias: alias)
    let made = try ro(path).file(f)
    try expect(made.linkCount == 2 && made.fileNames.map(\.namespace).sorted() == [1, 2], "fixture: count \(made.linkCount), \(made.fileNames.map(\.namespace))")
    return f
}

/// $MFT's initialized size, in records.
private func initializedRecords(_ path: String) throws -> Int {
    let v = try ro(path)
    guard let d = try v.file(MFTRef.mft).data else { throw TestFailure(description: "$MFT data") }
    return Int(d.initializedSize) / v.recordSize
}

/// Sets $MFT's initialized size (in $MFT's record and in its mirror copy).
private func setInitializedRecords(_ path: String, _ records: Int) throws {
    let raw = try RawImage(path)
    try raw.editRecord(MFTRef.mft) { b in
        guard let p = RawImage.findAttribute(b, 0x80) else { throw TestFailure(description: "$MFT data") }
        b.setLE64(p + 0x38, UInt64(records * raw.recordSize))
    }
    guard let mirror = try ro(path).file(MFTRef.mftMirr).data else { throw TestFailure(description: "$MFTMirr") }
    raw.write(try diskOffset(try ro(path), mirror, 0), raw.read(try raw.recordOffset(0), raw.recordSize))
}

private func setRecordBit(_ path: String, _ n: UInt64, _ used: Bool) throws {
    let v = try ro(path)
    guard let bm = try v.file(MFTRef.mft).attribute(.bitmap) else { throw TestFailure(description: "$MFT bitmap") }
    let raw = try RawImage(path)
    let at = try diskOffset(v, bm, n / 8)
    var b = raw.read(at, 1)
    if used { b[0] |= 1 << UInt8(n % 8) } else { b[0] &= ~(1 << UInt8(n % 8)) }
    raw.write(at, b)
}

/// The state NTFS Drive 1.0/1.1 left on a volume whose $MFT Windows had extended ahead of use:
/// six files a0…a5 in consecutive records, $MFT's initialized size ending before a2. a3 was
/// never made: its slot holds what was on the disk before (here a stale copy of another
/// record) and is not marked used. `interrupted` leaves the session open (dirty flag set).
private func pastInitializedImage(_ name: String, interrupted: Bool) throws -> (path: String, records: [UInt64]) {
    let path = try makeImage(name, size: 64 << 20)
    let v = try rw(path)
    var records: [UInt64] = []
    for i in 0..<6 {
        let f = try v.create(in: MFTRef.root, name: "a\(i).txt", directory: false).record
        try v.write(record: f, offset: 0, bytes: Array("precious data \(i)".utf8))
        records.append(f)
    }
    try expect(records == (0..<6).map { records[0] + UInt64($0) }, "fixture: records \(records)")
    try v.remove(from: MFTRef.root, name: "a3.txt")
    if interrupted { try v.dev.flush() } else { try v.finishWriting() }
    let raw = try RawImage(path)
    raw.write(try raw.recordOffset(records[3]), raw.read(try raw.recordOffset(records[0]), raw.recordSize))
    try setInitializedRecords(path, Int(records[2]))
    try expect(try initializedRecords(path) == Int(records[2]), "fixture: initialized size")
    return (path, records)
}

let review6Scenarios: [Scenario] = [
    // A nameless record with link count 1: what NTFS Drive 1.0/1.1 left of a Windows file (a
    // Win32 name and a DOS name, count 2) deleted while open when the session was then
    // interrupted (they lowered the count by the names that are not DOS names), and what
    // ntfs-3g leaves when it deletes a file whose count was one too high. Nothing refers to
    // it: a leak like the nameless record with count 0, reported in one line, and it does not
    // refuse "쓰기 다시 허용". A higher count on a nameless record stays a problem.
    Scenario(name: "check_nameless_record_link_count_one") {
        let path = try makeImage("r6_nameless", size: 64 << 20)
        var v = try openWritable(path)
        let d = try v.create(in: MFTRef.root, name: "d", directory: true).record
        try v.finishWriting()
        let f = try windowsFile(path, in: d, long: "Long File Name One.txt", alias: "LONGFI~1.TXT")
        v = try rw(path)
        try v.remove(from: d, name: "Long File Name One.txt", keepOpen: true)
        // The session ends here (unplugged): the orphan is never released.
        try v.dev.flush()
        let now = try ro(path).file(f)
        try expect(now.fileNames.isEmpty && now.linkCount == 0, "deleted while open: \(now.fileNames.count) names, count \(now.linkCount)")
        var r = try report(path)
        try expect(r.problems.isEmpty && r.leaks == ["record \(f): in use but has no name (orphaned)"], "count 0: \(r.problems) \(r.leaks)")

        // As 1.0/1.1 left it: 2 - 1 = 1.
        let one = try copyImage(path, "r6_nameless_one")
        try RawImage(one).editRecord(f) { $0.setLE16(0x12, 1) }
        r = try report(one)
        try expect(r.problems.isEmpty && r.leaks == ["record \(f): in use but has no name (orphaned), link count 1"],
                   "count 1: \(r.problems) \(r.leaks)")
        let before = try bytes(one)
        let dry = try rw(one).restoreWriteAccess(dryRun: true)
        try expect(dry.outcome == .possible && dry.report?.problems.isEmpty == true && dry.report?.leaks.count == 1,
                   "dry run: \(dry.outcome) \(dry.report?.problems ?? [])")
        try expect(try bytes(one) == before, "the dry run changed the image")
        try expect(try rw(one).restoreWriteAccess().outcome == .restored, "a nameless record with count 1 refused the repair")
        let w = try rw(one)
        try expect(!w.isDirty && w.readOnlyReason() == nil, "still read-only: \(w.readOnlyReason() ?? "")")
        _ = try w.create(in: d, name: "after.txt", directory: false)
        try w.finishWriting()
        r = try report(one)
        try expect(r.problems.isEmpty && r.leaks.count == 1, "after writing: \(r.problems) \(r.leaks)")
        let kept = try ro(one).file(f)
        try expect(kept.fileNames.isEmpty && kept.data?.size == 7, "the leftover was touched")

        // A count nothing leaves on a nameless record: damage, one line, and refused.
        let two = try copyImage(path, "r6_nameless_two")
        try RawImage(two).editRecord(f) { $0.setLE16(0x12, 2) }
        r = try report(two)
        try expect(r.problems == ["record \(f): in use but has no name (orphaned), link count 2"] && r.leaks.isEmpty,
                   "count 2: \(r.problems) \(r.leaks)")
        guard case .refused(.problemsFound) = try rw(two).restoreWriteAccess(dryRun: true).outcome else {
            throw TestFailure(description: "a nameless record with count 2 did not refuse")
        }
        return []
    },

    // A file deleted while open has no link left: user space is told 0 (st_nlink), which is
    // how programs see that the file they hold open is gone. The extension reports the
    // file's links as they are, without raising 0 to 1.
    Scenario(name: "links_of_file_deleted_while_open") {
        let path = try makeImage("r6_links", size: 64 << 20)
        var v = try openWritable(path)
        let d = try v.create(in: MFTRef.root, name: "d", directory: true).record
        let e = try v.create(in: MFTRef.root, name: "e", directory: true).record
        try v.finishWriting()
        let f = try windowsFile(path, in: d, long: "Long File Name One.txt", alias: "LONGFI~1.TXT")
        v = try openWritable(path)
        try expect(try v.file(f).links == 1, "a Win32 name and its DOS name: \(try v.file(f).links) links")
        try v.link(record: f, to: e, name: "elsewhere")
        try expect(try v.file(f).links == 2, "with a hard link: \(try v.file(f).links) links")
        try v.remove(from: e, name: "elsewhere", keepOpen: true)
        try expect(try v.file(f).links == 1, "one link removed: \(try v.file(f).links) links")
        let seq = try v.file(f).sequence
        try v.remove(from: d, name: "Long File Name One.txt", keepOpen: true)
        let open = try v.file(f)
        try expect(open.links == 0 && open.linkCount == 0 && open.sequence == seq, "deleted while open: \(open.links) links, count \(open.linkCount)")
        try expect(try v.read(record: f, sequence: seq, offset: 0, count: 16) == Array("windows".utf8), "the open file no longer reads")
        try v.releaseOrphan(f, sequence: seq)
        try v.finishWriting()
        let source = try String(contentsOf: repoRoot.appendingPathComponent("FSExtension/Ext/NTFSFS.swift"), encoding: .utf8)
        try expect(source.contains("a.linkCount = dir ? 2 : UInt32(names.count)"), "the extension does not report a file's links as they are")
        return [path]
    },

    // Two Win32 names beside one DOS name in a directory (hard links as ntfs-3g makes them,
    // count 3). The name the 8.3 alias is used for goes together with the alias, so the 8.3
    // name can be replaced by a rename, taken by the file's own long name, removed, or renamed
    // away; before, the alias's index entry stayed in the way (EEXIST) or kept resolving.
    Scenario(name: "alias_beside_two_win32_names") {
        let base = try makeImage("r6_alias", size: 64 << 20)
        var v = try openWritable(base)
        let d = try v.create(in: MFTRef.root, name: "d", directory: true).record
        let e = try v.create(in: MFTRef.root, name: "e", directory: true).record
        let other = try v.create(in: e, name: "other.txt", directory: false).record
        try v.write(record: other, offset: 0, bytes: Array("other".utf8))
        try v.finishWriting()
        let long = "Long File Name One.txt", second = "Second Win32 Name.txt", alias = "LONGFI~1.TXT"
        let f = try windowsFile(base, in: d, long: long, alias: alias)
        v = try openWritable(base)
        try v.link(record: f, to: d, name: second)
        try v.finishWriting()
        try setNamespace(base, file: f, dir: d, name: second, namespace: 1)
        let fixture = try report(base)
        try expect(fixture.problems.isEmpty && fixture.leaks.isEmpty && fixture.notes.count == 1, "fixture: \(fixture.problems) \(fixture.leaks) \(fixture.notes)")
        try expect(try nameSpaces(try ro(base), f) == ["\(alias):2", "\(long):1", "\(second):1"] && (try ro(base).file(f).linkCount) == 3,
                   "fixture: \(try nameSpaces(try ro(base), f))")
        try expect(try ro(base).lookup(dirRecord: d, name: alias).entry.name == long, "fixture: the alias does not resolve to the first Win32 name")

        func clean(_ path: String, _ what: String) throws {
            let r = try report(path)
            try expect(r.problems.isEmpty && r.leaks.isEmpty && r.notes.isEmpty, "\(what): \(r.problems) \(r.leaks) \(r.notes)")
        }
        func counts(_ v: NTFSVolume, _ names: Int, _ what: String) throws {
            let x = try v.file(f)
            try expect(Int(x.linkCount) == names && x.fileNames.count == names, "\(what): count \(x.linkCount), \(x.fileNames.count) names")
        }

        // (a) Another file renamed onto the 8.3 name.
        var path = try copyImage(base, "r6_alias_a")
        v = try openWritable(path)
        try v.rename(from: e, name: "other.txt", to: d, newName: alias, replace: true)
        try expect(try v.lookup(dirRecord: d, name: alias).entry.record == other, "(a) the 8.3 name is not the renamed file")
        try expect(try nameSpaces(v, f) == ["\(second):1"], "(a) names left: \(try nameSpaces(v, f))")
        try counts(v, 1, "(a)")
        try expect(errnoOf { _ = try v.lookup(dirRecord: d, name: long) } == ENOENT, "(a) the replaced name is still there")
        try expect(try text(v, "/d/\(second)") == "windows" && (try text(v, "/d/\(alias)")) == "other", "(a) contents")
        try v.finishWriting()
        try clean(path, "(a)")

        // The exclusive form still refuses.
        path = try copyImage(base, "r6_alias_excl")
        v = try openWritable(path)
        try expect(errnoOf { try v.rename(from: e, name: "other.txt", to: d, newName: alias, replace: false) } == EEXIST, "exclusive rename onto the alias")
        try counts(v, 3, "exclusive rename refused")
        try v.finishWriting()

        // (b) The file's own long name renamed to its 8.3 name.
        path = try copyImage(base, "r6_alias_b")
        v = try openWritable(path)
        try v.rename(from: d, name: long, to: d, newName: alias, replace: true)
        try expect(try v.file(f).fileNames.map(\.nameString).sorted() == [alias, second], "(b) names: \(try nameSpaces(v, f))")
        try expect(try v.file(f).fileNames.allSatisfy { $0.namespace != 2 }, "(b) a DOS name is left: \(try nameSpaces(v, f))")
        try counts(v, 2, "(b)")
        try expect(try v.list(dirRecord: d).entries.map(\.name).sorted() == [alias, second], "(b) listing: \(try v.list(dirRecord: d).entries.map(\.name))")
        try v.finishWriting()
        try clean(path, "(b)")

        // (c) The 8.3 name removed: it is gone, with the name it stood for; the other stays.
        path = try copyImage(base, "r6_alias_c")
        v = try openWritable(path)
        try v.remove(from: d, name: alias)
        try expect(try nameSpaces(v, f) == ["\(second):1"], "(c) names left: \(try nameSpaces(v, f))")
        try counts(v, 1, "(c)")
        try expect(errnoOf { _ = try v.lookup(dirRecord: d, name: alias) } == ENOENT, "(c) the alias still resolves")
        try v.remove(from: d, name: second)
        try expect(errnoOf { _ = try v.file(f) } != nil, "(c) the record outlived its last name")
        try v.finishWriting()
        try clean(path, "(c)")

        // (d) Renamed away by its 8.3 name.
        path = try copyImage(base, "r6_alias_d")
        v = try openWritable(path)
        try v.rename(from: d, name: alias, to: e, newName: "moved.txt", replace: false)
        try expect(try v.file(f).fileNames.map(\.nameString).sorted() == [second, "moved.txt"].sorted(), "(d) names: \(try nameSpaces(v, f))")
        try counts(v, 2, "(d)")
        try expect(errnoOf { _ = try v.lookup(dirRecord: d, name: alias) } == ENOENT, "(d) the alias still resolves")
        try v.finishWriting()
        try clean(path, "(d)")

        // By a long name nothing changed: one of two Win32 names goes, the alias stays with
        // the other.
        path = try copyImage(base, "r6_alias_long")
        v = try openWritable(path)
        try v.remove(from: d, name: second)
        try expect(try nameSpaces(v, f) == ["\(alias):2", "\(long):1"], "by long name: \(try nameSpaces(v, f))")
        try counts(v, 2, "by long name")
        try v.finishWriting()
        try clean(path, "by long name")
        return [base]
    },

    // NTFS Drive 1.0/1.1 took the first free bit of $MFT's bitmap for a new file without
    // looking at $MFT's initialized size and without raising it: on a volume whose $MFT
    // Windows had extended ahead of use, their files sit past the initialized size. They are
    // intact and must stay readable (not "not found", no dangling directory entry, no refused
    // check); the first change, or "쓰기 다시 허용", raises the initialized size over them so
    // that Windows sees them too. A slot marked used there that is no such record is damage,
    // as before.
    Scenario(name: "mft_files_past_initialized_size") {
        // Mounted read-only: everything is there, the check has notes only, nothing is written.
        let (clean, rec) = try pastInitializedImage("r6_past_clean", interrupted: false)
        let strays = [rec[2], rec[4], rec[5]]
        let unchanged = try bytes(clean)
        var v = try ro(clean)
        try expect(try v.list(dirRecord: MFTRef.root).entries.map(\.name).filter { $0.hasPrefix("a") } == ["a0.txt", "a1.txt", "a2.txt", "a4.txt", "a5.txt"],
                   "listing: \(try v.list(dirRecord: MFTRef.root).entries.map(\.name))")
        for i in [0, 1, 2, 4, 5] { try expect(try text(v, "/a\(i).txt") == "precious data \(i)", "a\(i).txt reads \(try text(v, "/a\(i).txt"))") }
        try expect(errnoOf { _ = try v.file(rec[3]) } == ENOENT, "the stale record in the gap was read")
        var r = try v.checkReport()
        try expect(r.problems.isEmpty && r.leaks.isEmpty, "check: \(r.problems) \(r.leaks)")
        try expect(r.notes.count == 3 && strays.allSatisfy { n in r.notes.contains { $0.hasPrefix("record \(n): in use beyond the initialized part of $MFT") } },
                   "notes: \(r.notes)")
        try expect(try bytes(clean) == unchanged, "reading changed the image")

        // The first change of a session raises the initialized size; the gap becomes a free
        // record, which the next new file takes.
        var path = try copyImage(clean, "r6_past_write")
        v = try rw(path)
        let a4 = try v.resolve("/a4.txt")
        try v.write(record: a4.record, offset: 14, bytes: Array("!".utf8))
        try v.dev.flush()
        try expect(try initializedRecords(path) == Int(rec[5]) + 1, "after the first change: \(try initializedRecords(path)) records initialized")
        let made = try v.create(in: MFTRef.root, name: "new.txt", directory: false).record
        try v.write(record: made, offset: 0, bytes: Array("new".utf8))
        try expect(made == rec[3], "the new file took record \(made), not the gap \(rec[3])")
        try v.finishWriting()
        r = try report(path)
        try expect(r.problems.isEmpty && r.leaks.isEmpty && r.notes.isEmpty, "after writing: \(r.problems) \(r.leaks) \(r.notes)")
        v = try ro(path)
        try expect(try text(v, "/a4.txt") == "precious data !" && (try text(v, "/a5.txt")) == "precious data 5" && (try text(v, "/new.txt")) == "new", "contents after writing")
        try expect(try initializedRecords(path) == Int(rec[5]) + 1, "initialized size after writing")

        // Without a new file the gap is a free record: not in use, its own number.
        path = try copyImage(clean, "r6_past_gap")
        v = try rw(path)
        try v.remove(from: MFTRef.root, name: "a0.txt")
        try v.finishWriting()
        do {
            let raw = try RawImage(path)
            var gap: [UInt8] = []
            try raw.editRecord(rec[3]) { gap = $0 }
            try expect(Array(gap[0..<4]) == Array("FILE".utf8) && gap.le16(0x16) & 1 == 0 && gap.le32(0x2C) == UInt32(rec[3]),
                       "the gap was not written as a free record")
        }
        r = try report(path)
        try expect(r.problems.isEmpty && r.leaks.isEmpty && r.notes.isEmpty, "gap formatted: \(r.problems) \(r.leaks) \(r.notes)")

        // An interrupted session on such a volume: the dry run writes nothing and says it is
        // possible; the repair raises the initialized size before it clears the flag.
        let (dirty, drec) = try pastInitializedImage("r6_past_dirty", interrupted: true)
        try expect(drec == rec, "fixture: records \(drec)")
        let dirtyBefore = try bytes(dirty)
        let dry = try rw(dirty).restoreWriteAccess(dryRun: true)
        try expect(dry.outcome == .possible && dry.report?.problems.isEmpty == true && dry.report?.notes.count == 3,
                   "dry run: \(dry.outcome) \(dry.report?.problems ?? []) \(dry.report?.notes ?? [])")
        try expect(try bytes(dirty) == dirtyBefore && (try initializedRecords(dirty)) == Int(rec[2]), "the dry run changed the image")
        try expect(try rw(dirty).restoreWriteAccess().outcome == .restored, "files past the initialized size refused the repair")
        try expect(try initializedRecords(dirty) == Int(rec[5]) + 1, "after the repair: \(try initializedRecords(dirty)) records initialized")
        v = try ro(dirty)
        try expect(!v.isDirty, "still dirty")
        r = try v.checkReport()
        try expect(r.problems.isEmpty && r.leaks.isEmpty && r.notes.isEmpty, "after the repair: \(r.problems) \(r.leaks) \(r.notes)")
        for i in [0, 1, 2, 4, 5] { try expect(try text(v, "/a\(i).txt") == "precious data \(i)", "after the repair a\(i).txt reads \(try text(v, "/a\(i).txt"))") }

        // Damage beside it: a slot marked used that is no record of its own number (here the
        // stale copy in the gap). The check reports it, nothing formats over it, the
        // initialized size stays, and the files are still read.
        let bad = try copyImage(clean, "r6_past_bad")
        try setRecordBit(bad, rec[3], true)
        r = try report(bad)
        try expect(r.problems == ["record \(rec[3]): marked used but beyond the initialized part of $MFT"], "marked-used stale record: \(r.problems)")
        let stale = try RawImage(bad).read(try RawImage(bad).recordOffset(rec[3]), 1024)
        v = try rw(bad)
        do {
            _ = try v.create(in: MFTRef.root, name: "new.txt", directory: false)
            throw TestFailure(description: "a file was created over a damaged $MFT tail")
        } catch NTFSError.corrupt {}
        try v.finishWriting()
        try expect(try initializedRecords(bad) == Int(rec[2]), "the initialized size moved over damage")
        try expect(try RawImage(bad).read(try RawImage(bad).recordOffset(rec[3]), 1024) == stale, "the marked-used slot was overwritten")
        try expect(try text(try ro(bad), "/a5.txt") == "precious data 5", "a5.txt no longer reads")
        return [clean, path, dirty]
    },
]
