import Foundation
import HostLogic
import NTFSCore

// Regression scenarios for the link count of files with a DOS (8.3) name, and for the check's
// rules held against what Windows volumes contain.
//
// The link count in a record header is the number of the file's $FILE_NAME attributes, the DOS
// name included: a file Windows made with a long name and a short one has 2 there (and one
// link for user space). Versions 1.0 and 1.1 took the header for the number of names that are
// not DOS names, so their check reported every such file of a real Windows volume ("link count
// 2, 1 names") and refused to allow writing again.

private func mkdir(_ v: NTFSVolume, _ name: String, in dir: UInt64 = MFTRef.root) throws -> UInt64 {
    try v.create(in: dir, name: name, directory: true).record
}

private func nameSpaces(_ v: NTFSVolume, _ record: UInt64) throws -> [String] {
    try v.file(record).fileNames.map { "\($0.nameString):\($0.namespace)" }.sorted()
}

/// A file as Windows makes it where 8.3 names are on: a Win32 name, a DOS name beside it, and
/// 2 in the record header. (The volume must not be open for writing elsewhere.)
private func windowsFile(_ path: String, in dir: UInt64, long: String, alias: String, data: [UInt8] = Array("windows".utf8)) throws -> UInt64 {
    let v = try openWritable(path)
    let f = try v.create(in: dir, name: long, directory: false).record
    try v.write(record: f, offset: 0, bytes: data)
    try v.link(record: f, to: dir, name: alias)
    try v.finishWriting()
    try makeDOSAlias(path, file: f, dir: dir, alias: alias)
    let made = try NTFSVolume(device: try FileDevice(path: path, writable: false)).file(f)
    try expect(made.linkCount == 2 && made.fileNames.map(\.namespace).sorted() == [1, 2], "fixture: count \(made.linkCount), \(made.fileNames.map(\.namespace))")
    return f
}

/// The header count, the number of $FILE_NAMEs and the links, and a clean check.
private func expectCounts(_ v: NTFSVolume, _ record: UInt64, header: Int, links: Int, _ what: String) throws {
    let f = try v.file(record)
    try expect(Int(f.linkCount) == header && f.fileNames.count == header && f.links == links,
               "\(what): link count \(f.linkCount), \(f.fileNames.count) names, \(f.links) links; expected \(header)/\(header)/\(links)")
    try checkOpen(v, what)
}

private func expectFreed(_ v: NTFSVolume, _ record: UInt64, _ what: String) throws {
    try expect(errnoOf { _ = try v.file(record) } != nil, "\(what): the record is still in use")
    try checkOpen(v, what)
}

private func report(_ path: String) throws -> CheckReport {
    try NTFSVolume(device: try FileDevice(path: path, writable: false)).checkReport()
}

private func setHeaderCount(_ path: String, _ record: UInt64, _ count: UInt16) throws {
    try RawImage(path).editRecord(record) { $0.setLE16(0x12, count) }
}

private func permutations<T>(_ a: [T]) -> [[T]] {
    guard a.count > 1 else { return [a] }
    return a.indices.flatMap { i -> [[T]] in
        var rest = a
        let x = rest.remove(at: i)
        return permutations(rest).map { [x] + $0 }
    }
}

let linkCountScenarios: [Scenario] = [
    // The file of the field failure: a Win32 name and a DOS name, 2 in the header. The check
    // accepts it; deleting it frees the record, renaming it drops the alias (count 1),
    // deleting it while open leaves count 0, and replacing it by a rename frees it too.
    Scenario(name: "linkcount_windows_dos_name") {
        let path = try makeImage("lc_windows", size: 64 << 20)
        var v = try openWritable(path)
        // (One folder per file: the fixture needs each folder's index in its root.)
        let d = try mkdir(v, "d"), d2 = try mkdir(v, "d2"), d3 = try mkdir(v, "d3"), d4 = try mkdir(v, "d4"), d5 = try mkdir(v, "d5")
        let e = try mkdir(v, "e")
        try v.finishWriting()
        let f1 = try windowsFile(path, in: d, long: "Long File Name One.txt", alias: "LONGFI~1.TXT")
        let f2 = try windowsFile(path, in: d2, long: "Long File Name Two.txt", alias: "LONGFI~2.TXT")
        let f3 = try windowsFile(path, in: d3, long: "Long File Name Three.txt", alias: "LONGFI~3.TXT")
        let f4 = try windowsFile(path, in: d4, long: "Long File Name Four.txt", alias: "LONGFI~4.TXT")
        let f5 = try windowsFile(path, in: d5, long: "Long File Name Five.txt", alias: "LONGFI~5.TXT")
        try checkImage(path)
        let r = try report(path)
        try expect(r.problems.isEmpty && r.leaks.isEmpty && r.notes.isEmpty, "a Windows file is reported: \(r.problems) \(r.leaks) \(r.notes)")
        v = try openWritable(path)
        for f in [f1, f2, f3, f4, f5] { try expectCounts(v, f, header: 2, links: 1, "as Windows made it") }
        try expect(try v.list(dirRecord: d).entries.map(\.name) == ["Long File Name One.txt"], "the alias is listed")
        try expect(try v.lookup(dirRecord: d, name: "longfi~1.txt").entry.name == "Long File Name One.txt", "the alias does not resolve to the long name")

        // Removed: both names go, the record is freed.
        try v.remove(from: d, name: "Long File Name One.txt")
        try expectFreed(v, f1, "removed")
        try expect(errnoOf { _ = try v.lookup(dirRecord: d, name: "LONGFI~1.TXT") } == ENOENT, "the alias outlived the file")

        // Renamed: the alias goes with the old name, one name and count 1 are left.
        try v.rename(from: d2, name: "Long File Name Two.txt", to: e, newName: "Renamed Two.txt", replace: false)
        try expect(try nameSpaces(v, f2) == ["Renamed Two.txt:1"], "after the rename: \(try nameSpaces(v, f2))")
        try expectCounts(v, f2, header: 1, links: 1, "renamed")
        try expect(errnoOf { _ = try v.lookup(dirRecord: d2, name: "LONGFI~2.TXT") } == ENOENT, "the alias outlived the rename")

        // Removed while open: no name and count 0 (a leak if the session ends here, never a
        // problem), then released.
        let seq = try v.file(f3).sequence
        try v.remove(from: d3, name: "Long File Name Three.txt", keepOpen: true)
        let open = try v.file(f3)
        try expect(open.fileNames.isEmpty && open.linkCount == 0, "deleted while open: \(open.fileNames.count) names, count \(open.linkCount)")
        let during = try v.checkReport()
        try expect(during.problems.isEmpty && during.leaks.contains { $0.contains("record \(f3): in use but has no name") },
                   "deleted while open: \(during.problems) \(during.leaks)")
        try v.releaseOrphan(f3, sequence: seq)
        try expectFreed(v, f3, "released")

        // Replaced by a rename: freed like a removed file.
        _ = try v.create(in: e, name: "new four", directory: false)
        try v.rename(from: e, name: "new four", to: d4, newName: "Long File Name Four.txt", replace: true)
        try expectFreed(v, f4, "replaced")
        try expect(errnoOf { _ = try v.lookup(dirRecord: d4, name: "LONGFI~4.TXT") } == ENOENT, "the alias outlived the replaced file")

        // Replaced while another link of it stays: that link is its one name.
        try v.link(record: f5, to: e, name: "five elsewhere")
        try expectCounts(v, f5, header: 3, links: 2, "linked")
        _ = try v.create(in: e, name: "new five", directory: false)
        try v.rename(from: e, name: "new five", to: d5, newName: "Long File Name Five.txt", replace: true)
        try expect(try nameSpaces(v, f5) == ["five elsewhere:0"], "after its pair was replaced: \(try nameSpaces(v, f5))")
        try expectCounts(v, f5, header: 1, links: 1, "pair replaced")
        return [path]
    },

    // Links beside the pair: count 3 and 2 links with one, 4 and 3 with two; the names are
    // then removed in every order, the count following the $FILE_NAMEs that are left, and the
    // record goes with the last one.
    Scenario(name: "linkcount_links_removed_in_every_order") {
        let path = try makeImage("lc_orders", size: 64 << 20)
        var v = try openWritable(path)
        let other = try mkdir(v, "other")
        try v.finishWriting()
        for (k, order) in permutations(["long", "here", "there"]).enumerated() {
            v = try openWritable(path)
            let d = try mkdir(v, "p\(k)")
            try v.finishWriting()
            let long = "Long File Name \(k).txt"
            let f = try windowsFile(path, in: d, long: long, alias: "LONGFI~1.TXT")
            v = try openWritable(path)
            try v.link(record: f, to: d, name: "here-\(k)")
            try expectCounts(v, f, header: 3, links: 2, "one link")
            try v.link(record: f, to: other, name: "there-\(k)")
            try expectCounts(v, f, header: 4, links: 3, "two links")
            var header = 4, links = 3
            for (i, name) in order.enumerated() {
                switch name {
                case "long": try v.remove(from: d, name: long); header -= 2
                case "here": try v.remove(from: d, name: "here-\(k)"); header -= 1
                default: try v.remove(from: other, name: "there-\(k)"); header -= 1
                }
                links -= 1
                if i == order.count - 1 {
                    try expect(header == 0 && links == 0, "fixture arithmetic")
                    try expectFreed(v, f, "order \(order): last name removed")
                } else {
                    try expectCounts(v, f, header: header, links: links, "order \(order) after \(name)")
                    try expect(try v.read(record: f, sequence: nil, offset: 0, count: 7) == Array("windows".utf8), "order \(order): contents after \(name)")
                }
            }
        }
        return [path]
    },

    // The limit is on links (1024), not on the header count: a file with a DOS name takes
    // 1023 more names and then has 1025 in its header.
    Scenario(name: "linkcount_limit_beside_dos_name") {
        let path = try makeImage("lc_limit", size: 64 << 20)
        var v = try openWritable(path)
        let d = try mkdir(v, "d"), a = try mkdir(v, "a")
        try v.finishWriting()
        let f = try windowsFile(path, in: d, long: "Long File Name One.txt", alias: "LONGFI~1.TXT")
        v = try openWritable(path)
        for i in 1..<1024 { try v.link(record: f, to: a, name: "n\(i)") }
        try expect(errnoOf { try v.link(record: f, to: a, name: "n1024") } == EMLINK, "link 1025 was not refused")
        try expectCounts(v, f, header: 1025, links: 1024, "1024 links and a DOS name")
        try v.remove(from: d, name: "Long File Name One.txt")
        try expectCounts(v, f, header: 1023, links: 1023, "the pair removed")
        return [path]
    },

    // A header count that is wrong is still reported, whichever way: too low (also by the old
    // convention: the DOS name not counted) and too high by more than one are problems that
    // refuse "쓰기 다시 허용"; exactly one too high is a leak (what 1.0/1.1 left behind when a DOS
    // name went while another name stayed) and does not.
    Scenario(name: "linkcount_wrong_either_way_reported") {
        let base = try makeImage("lc_wrong", size: 64 << 20)
        var v = try openWritable(base)
        let d = try mkdir(v, "d")
        let plain = try v.create(in: d, name: "plain.txt", directory: false).record
        let two = try v.create(in: d, name: "two-a.txt", directory: false).record
        try v.link(record: two, to: d, name: "two-b.txt")
        try v.finishWriting()
        let wd = try windowsFile(base, in: d, long: "Long File Name One.txt", alias: "LONGFI~1.TXT")
        // An interrupted session: the dirty flag stays set.
        v = try openWritable(base)
        _ = try v.create(in: d, name: "session.txt", directory: false)
        try v.dev.flush()
        try expect(try openWritable(base).isDirty, "fixture: not dirty")
        try expect(try openWritable(base).restoreWriteAccess(dryRun: true).outcome == .possible,
                   "a Windows file with a DOS name keeps writing from being allowed again: \(try report(base).problems)")

        let cases: [(record: UInt64, count: UInt16, names: Int, problem: Bool)] = [
            (wd, 1, 2, true), (wd, 0, 2, true), (wd, 3, 2, false), (wd, 4, 2, true),
            (plain, 0, 1, true), (plain, 2, 1, false), (plain, 3, 1, true),
            (two, 1, 2, true), (two, 3, 2, false), (two, 5, 2, true),
        ]
        for (i, c) in cases.enumerated() {
            let path = try copyImage(base, "lc_wrong_\(i)")
            try setHeaderCount(path, c.record, c.count)
            let r = try report(path)
            let text = "record \(c.record): link count \(c.count), \(c.names) names"
            let outcome = try openWritable(path).restoreWriteAccess(dryRun: true).outcome
            if c.problem {
                try expect(r.problems.contains(text), "count \(c.count) with \(c.names) names not a problem: \(r.problems) \(r.leaks)")
                try expect(outcome == .refused(.problemsFound), "count \(c.count) with \(c.names) names: \(outcome)")
            } else {
                try expect(r.problems.isEmpty && r.leaks.contains { $0.hasPrefix(text) }, "count \(c.count) with \(c.names) names: \(r.problems) \(r.leaks)")
                try expect(outcome == .possible, "count \(c.count) with \(c.names) names: \(outcome)")
            }
            try FileManager.default.removeItem(atPath: path)
        }
        // And the repair goes through with the Windows file there.
        try expect(try openWritable(base).restoreWriteAccess().outcome == .restored, "not restored")
        return [base]
    },

    // What 1.0/1.1 left: a count one too high. Every change of the file's names writes the
    // number of names that are there, so the count is right again afterwards.
    Scenario(name: "linkcount_old_leftover_heals") {
        let base = try makeImage("lc_heal", size: 64 << 20)
        let v = try openWritable(base)
        let d = try mkdir(v, "d")
        let f = try v.create(in: d, name: "was renamed by 1.1.txt", directory: false).record
        let g = try v.create(in: d, name: "g1", directory: false).record
        try v.link(record: g, to: d, name: "g2")
        try v.finishWriting()
        try setHeaderCount(base, f, 2)
        try setHeaderCount(base, g, 3)
        let before = try report(base)
        try expect(before.problems.isEmpty && before.leaks.count == 2, "leftover: \(before.problems) \(before.leaks)")

        var path = try copyImage(base, "lc_heal_link")
        var w = try openWritable(path)
        try w.link(record: f, to: d, name: "second")
        try w.remove(from: d, name: "g1")
        try expectCounts(w, f, header: 2, links: 2, "linked")
        try expectCounts(w, g, header: 1, links: 1, "one name removed")

        path = try copyImage(base, "lc_heal_rename")
        w = try openWritable(path)
        try w.rename(from: d, name: "was renamed by 1.1.txt", to: d, newName: "again.txt", replace: false)
        try w.rename(from: d, name: "g2", to: MFTRef.root, newName: "g3", replace: false)
        try expectCounts(w, f, header: 1, links: 1, "renamed")
        try expectCounts(w, g, header: 2, links: 2, "one name renamed")

        path = try copyImage(base, "lc_heal_remove")
        w = try openWritable(path)
        try w.remove(from: d, name: "was renamed by 1.1.txt")
        try w.remove(from: d, name: "g2")
        try w.remove(from: d, name: "g1")
        try expectFreed(w, f, "removed")
        try expectFreed(w, g, "both names removed")
        return []
    },

    // The summary of a check: problems grouped by kind (numbers and names taken out), the most
    // frequent first; the host app still finds the verdict and what follows it.
    Scenario(name: "check_summary_by_kind") {
        try expect(CheckReport.kind(of: "record 33: link count 2, 1 names") == "record N: link count N, N names", "numbers")
        try expect(CheckReport.kind(of: "dir 5: \"Long Name 1.txt\" → free record 77") == "dir N: \"…\" → free record N", "names")
        try expect(CheckReport.kind(of: "record 40 attr 0x80: holes in an attribute that is not sparse")
                   == "record N attr 0x80: holes in an attribute that is not sparse", "hexadecimal values stay")
        try expect(CheckReport.kind(of: "record 9: reparse point (tag 0xa000000c) missing from $Reparse:$R")
                   == "record N: reparse point (tag 0xa000000c) missing from $Reparse:$R", "tags stay")
        let lines = ["cluster 7 used by 30 but free in $Bitmap"]
            + (0..<13_614).map { "record \($0 + 30): link count 2, 1 names" }
            + ["dir 5: \"a\" out of order", "dir 9: \"b 2\" out of order"]
        let kinds = CheckReport.kinds(lines)
        try expect(kinds.map(\.kind) == ["record N: link count N, N names", "dir N: \"…\" out of order", "cluster N used by N but free in $Bitmap"]
                   && kinds.map(\.count) == [13_614, 2, 1], "kinds: \(kinds)")

        // From a real report: three files whose header says less than their names.
        let path = try makeImage("lc_summary", size: 64 << 20)
        let v = try openWritable(path)
        let dirs = try (1...3).map { try mkdir(v, "d\($0)") }
        try v.finishWriting()
        var files: [UInt64] = []
        for i in 1...3 { files.append(try windowsFile(path, in: dirs[i - 1], long: "Long File Name \(i).txt", alias: "LONGFI~\(i).TXT")) }
        for f in files { try setHeaderCount(path, f, 1) }
        let r = try report(path)
        try expect(r.problemKinds.count == 1 && r.problemKinds[0].kind == "record N: link count N, N names" && r.problemKinds[0].count == 3,
                   "summary: \(r.problemKinds)")

        // The extension prints it before the details; the app reads the verdict as before.
        let ext = try String(contentsOf: repoRoot.appendingPathComponent("FSExtension/Ext/NTFSFS.swift"), encoding: .utf8)
        guard let summary = ext.range(of: "for line in Self.summaryLines(report)"), let details = ext.range(of: "for p in report.problems.prefix(200)"),
              let verdict = ext.range(of: "\"NTFS: 문제 없음\"") else { throw TestFailure(description: "the extension does not print the summary") }
        try expect(summary.lowerBound < details.lowerBound && details.lowerBound < verdict.lowerBound, "summary, details, verdict out of order")
        try expect(ext.contains("\"NTFS: \\(head): \\(oneLine($0.kind)) × \\($0.count)\""), "summary line format")
        let output = """
            NTFS: 자료 검사 (MFT 레코드, 클러스터 비트맵, 디렉터리 인덱스, 링크 수)
            NTFS: 요약: record N: link count N, N names × 13614
            NTFS: 요약: dir N: "…" out of order × 2
            NTFS: record 33: link count 2, 1 names
            NTFS: record 34: link count 2, 1 names
            NTFS: … 외 13414개
            NTFS: 문제 13616개 발견
            NTFS: 쓰기 다시 허용 안 함: 문제가 발견되었습니다.

            """
        let found = HostLogic.checkSummary(.failed(output, status: 1), extensionEnabled: true, fullDiskAccess: true, wasMounted: false)
        try expect(found.found && !found.ok && !found.canRestoreWrite, "found: \(found)")
        try expect(found.output.contains("요약: record N: link count N, N names × 13614") && !found.output.contains("NTFS: "), "output: \(found.output)")
        let repair = HostLogic.repairSummary(.failed(output, status: 1), extensionEnabled: true, fullDiskAccess: true, wasMounted: false)
        try expect(repair.found && !repair.restored && repair.summary.contains("chkdsk"), "repair: \(repair)")
        // A summary of harmless findings changes nothing about a clean verdict, and a line
        // that only looks like a verdict inside a summary is not one.
        let clean = """
            NTFS: 요약(참고, 안전함): record N: in-use false but MFT bitmap true × 80
            NTFS: 요약(참고, 안전함): 문제 없음 × 1
            NTFS: 참고(안전함, 공간만 차지): record 90: in-use false but MFT bitmap true
            NTFS: 문제 없음
            NTFS: 쓰기 다시 허용 가능: 표시만 남아 있습니다.

            """
        let ok = HostLogic.checkSummary(.ok(clean), extensionEnabled: true, fullDiskAccess: true, wasMounted: false)
        try expect(ok.ok && !ok.found, "clean: \(ok)")
        let noVerdict = HostLogic.checkSummary(.failed("NTFS: 요약: 문제 3개 발견 같은 이름 × 1\n", status: 1),
                                               extensionEnabled: true, fullDiskAccess: true, wasMounted: false)
        try expect(!noVerdict.found && !noVerdict.ok, "a summary line was taken for the verdict: \(noVerdict)")
        return []
    },
]
