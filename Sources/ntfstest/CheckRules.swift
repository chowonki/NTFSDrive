import Foundation
import NTFSCore

// Regression scenarios for the rules of the full check (Check.swift) held against what volumes
// formatted and long used by Windows (or written by ntfs-3g) legitimately contain: none of
// these states may refuse "쓰기 다시 허용", and the damage next to each of them still must.

private func report(_ path: String) throws -> CheckReport {
    try NTFSVolume(device: try FileDevice(path: path, writable: false)).checkReport()
}

private func ro(_ path: String) throws -> NTFSVolume { try NTFSVolume(device: try FileDevice(path: path, writable: false)) }

/// Byte offset on the image of byte `offset` of a non-resident attribute.
private func diskOffset(_ v: NTFSVolume, _ a: Attribute, _ offset: UInt64) throws -> UInt64 {
    let cs = UInt64(v.clusterSize)
    let vcn = Int64(offset / cs)
    guard let r = a.runs.first(where: { $0.vcn <= vcn && vcn < $0.vcn + $0.length }), let lcn = r.lcn else {
        throw TestFailure(description: "offset \(offset) not mapped")
    }
    return UInt64(lcn + vcn - r.vcn) * cs + offset % cs
}

/// A positive number as the bytes of a mapping-pairs field.
private func mpField(_ v: Int64) -> [UInt8] {
    var b: [UInt8] = []
    var x = v
    repeat { b.append(UInt8(x & 0xFF)); x >>= 8 } while x != 0
    if b.last! & 0x80 != 0 { b.append(0) }
    return b
}

/// Makes $BadClus:$Bad list `count` clusters from `lcn` (a hole before and after them).
private func setBad(_ path: String, lcn: Int64, count: Int64) throws {
    let raw = try RawImage(path)
    let total = Int64(raw.totalClusters)
    try raw.editRecord(MFTRef.badClus) { b in
        guard let p = RawImage.findAttribute(b, 0x80, named: true), b[p + 8] == 1 else { throw TestFailure(description: "fixture: $Bad") }
        let before = mpField(lcn), len = mpField(count), after = mpField(total - lcn - count)
        let mp = [UInt8(before.count)] + before + [UInt8(before.count << 4 | len.count)] + len + before + [UInt8(after.count)] + after + [0]
        try RawImage.setMappingPairs(&b, at: p, mp)
    }
}

/// Points the first run of `record`'s data at `lcn`.
private func pointFirstRun(_ path: String, record: UInt64, at lcn: Int64) throws {
    try RawImage(path).editRecord(record) { b in
        guard let p = RawImage.findAttribute(b, 0x80), b[p + 8] == 1 else { throw TestFailure(description: "fixture: data") }
        let mpOfs = p + Int(b.le16(p + 0x20))
        let lenBytes = Int(b[mpOfs] & 0x0F), ofsBytes = Int(b[mpOfs] >> 4)
        guard mpField(lcn).count <= ofsBytes else { throw TestFailure(description: "fixture: LCN field") }
        b.replaceSubrange((mpOfs + 1 + lenBytes)..<(mpOfs + 1 + lenBytes + ofsBytes), with: leBytes(lcn, ofsBytes))
    }
}

/// Two 100 KB files, f.bin and g.bin, each in one run.
private func twoFilesImage(_ name: String) throws -> (path: String, f: UInt64, g: UInt64, lcn: Int64, length: Int64) {
    let base = try makeImage(name, size: 64 << 20)
    let v = try openWritable(base)
    let f = try v.create(in: MFTRef.root, name: "f.bin", directory: false).record
    try v.write(record: f, offset: 0, bytes: [UInt8](repeating: 7, count: 100_000))
    let g = try v.create(in: MFTRef.root, name: "g.bin", directory: false).record
    try v.write(record: g, offset: 0, bytes: [UInt8](repeating: 8, count: 100_000))
    try v.finishWriting()
    guard let runs = try ro(base).file(f).data?.runs, runs.count == 1, let lcn = runs[0].lcn,
          try ro(base).file(g).data?.runs.count == 1 else {
        throw TestFailure(description: "fixture: data runs")
    }
    return (base, f, g, lcn, runs[0].length)
}

let checkRuleScenarios: [Scenario] = [
    // $MFT's records 16…23 are reserved for its own extension records: Windows keeps their
    // bitmap bits set while the records are free. That is no finding; a free user record
    // with its bit set still is one (a leak), and an in-use record without its bit a problem.
    Scenario(name: "check_mft_reserved_records") {
        let path = try makeImage("ck_reserved", size: 64 << 20)
        let v = try openWritable(path)
        let f = try v.create(in: MFTRef.root, name: "f", directory: false).record
        try v.finishWriting()
        guard let bm = try ro(path).file(MFTRef.mft).attribute(.bitmap), bm.nonResident else { throw TestFailure(description: "$MFT bitmap layout") }
        let raw = try RawImage(path)
        let at = try diskOffset(try ro(path), bm, 0)
        var bits = raw.read(at, 16)
        let reservedFree = (16..<24).allSatisfy { (try? ro(path).file(UInt64($0))) == nil }
        try expect(reservedFree, "fixture: a reserved record is in use")
        bits[2] = 0xFF
        raw.write(at, bits)
        var r = try report(path)
        try expect(r.problems.isEmpty && r.leaks.isEmpty, "reserved records reported: \(r.problems) \(r.leaks)")
        // A free user record with its bit set.
        let free = Int(f) + 20
        bits[free / 8] |= 1 << UInt8(free % 8)
        raw.write(at, bits)
        r = try report(path)
        try expect(r.problems.isEmpty && r.leaks == ["record \(free): in-use false but MFT bitmap true"], "free record with its bit: \(r.problems) \(r.leaks)")
        // An in-use record without its bit.
        bits[Int(f) / 8] &= ~(1 << UInt8(Int(f) % 8))
        raw.write(at, bits)
        r = try report(path)
        try expect(r.problems.contains("record \(f): in-use true but MFT bitmap false"), "in-use record without its bit: \(r.problems)")
        return []
    },

    // Windows extends $MFT ahead of use: records past its initialized size were never written
    // and hold whatever was on the disk before, even something that looks like a record in
    // use. They are not records; a bitmap bit set there is a problem.
    Scenario(name: "check_mft_initialized_size") {
        let path = try makeImage("ck_mftinit", size: 64 << 20)
        let v = try openWritable(path)
        let f = try v.create(in: MFTRef.root, name: "f", directory: false).record
        try v.write(record: f, offset: 0, bytes: [1, 2, 3])
        try v.finishWriting()
        let layout = try mftLayout(try ro(path))
        let keep = Int(f) + 4, ghost = Int(f) + 8
        try expect(layout.records > ghost + 1, "fixture: $MFT has \(layout.records) records")
        let raw = try RawImage(path)
        // The ghost: a copy of a record in use, where no record has been written yet.
        raw.write(try raw.recordOffset(UInt64(ghost)), raw.read(try raw.recordOffset(f), raw.recordSize))
        var r = try report(path)
        try expect(r.problems.contains("record \(ghost): in-use true but MFT bitmap false"), "fixture: the ghost is not seen: \(r.problems)")
        // $MFT's initialized size ends before it (in $MFT's record and in its mirror copy).
        try raw.editRecord(MFTRef.mft) { b in
            guard let p = RawImage.findAttribute(b, 0x80) else { throw TestFailure(description: "$MFT data") }
            b.setLE64(p + 0x38, UInt64(keep * raw.recordSize))
        }
        guard let mirror = try ro(path).file(MFTRef.mftMirr).data else { throw TestFailure(description: "$MFTMirr") }
        raw.write(try diskOffset(try ro(path), mirror, 0), raw.read(try raw.recordOffset(0), raw.recordSize))
        r = try report(path)
        try expect(r.problems.isEmpty && r.leaks.isEmpty, "records past the initialized size reported: \(r.problems) \(r.leaks)")
        do {
            _ = try ro(path).file(UInt64(ghost))
            throw TestFailure(description: "read a stale FILE beyond the initialized size")
        } catch NTFSError.notFound {}
        // Marked used there: a problem.
        guard let bm = try ro(path).file(MFTRef.mft).attribute(.bitmap), bm.nonResident else { throw TestFailure(description: "$MFT bitmap layout") }
        let at = try diskOffset(try ro(path), bm, UInt64(ghost / 8))
        var byte = raw.read(at, 1)
        byte[0] |= 1 << UInt8(ghost % 8)
        raw.write(at, byte)
        r = try report(path)
        try expect(r.problems == ["record \(ghost): marked used but beyond the initialized part of $MFT"], "bit past the initialized size: \(r.problems)")
        return []
    },

    // The writer must not format a record marked used past the initialized size, even when
    // every bit up to the end of $MFT is set and allocation would otherwise grow the table.
    Scenario(name: "mft_refuses_unsafe_initialization") {
        let base = try makeImage("ck_init_guard", size: 64 << 20)
        let v = try openWritable(base)
        let f = try v.create(in: MFTRef.root, name: "keep", directory: false).record
        try v.finishWriting()
        let first = Int(f) + 1
        let layout = try mftLayout(v)
        try expect(layout.records > first + 1, "fixture: $MFT too small")
        guard let bm = try v.file(MFTRef.mft).attribute(.bitmap), let mirror = try v.file(MFTRef.mftMirr).data else {
            throw TestFailure(description: "fixture: $MFT metadata")
        }
        for mode in ["one", "all", "partial"] {
            let path = try copyImage(base, "ck_init_guard_" + mode)
            let raw = try RawImage(path)
            let start = try raw.recordOffset(UInt64(first))
            let sentinel = [UInt8](repeating: 0xAE, count: raw.recordSize)
            raw.write(start, sentinel)
            let initialized = UInt64(first * raw.recordSize + (mode == "partial" ? 1 : 0))
            try raw.editRecord(MFTRef.mft) { b in
                guard let p = RawImage.findAttribute(b, 0x80) else { throw TestFailure(description: "$MFT data") }
                b.setLE64(p + 0x38, initialized)
            }
            raw.write(try diskOffset(v, mirror, 0), raw.read(try raw.recordOffset(0), raw.recordSize))
            if mode != "partial" {
                let end = mode == "one" ? first + 1 : layout.records
                for k in first..<end {
                    let at = try diskOffset(v, bm, UInt64(k / 8))
                    raw.write(at, [raw.read(at, 1)[0] | (1 << UInt8(k % 8))])
                }
            }
            try expect(try !report(path).problems.isEmpty, "\(mode): check missed inconsistent $MFT")
            let writer = try openWritable(path)
            do {
                _ = try writer.create(in: MFTRef.root, name: "new", directory: false)
                throw TestFailure(description: "\(mode): initialized an unsafe record")
            } catch NTFSError.corrupt {}
            try writer.finishWriting()
            let after = try ro(path).file(MFTRef.mft).data
            try expect(after?.initializedSize == initialized && after?.dataSize == UInt64(layout.records * raw.recordSize),
                       "\(mode): changed $MFT sizes")
            try expect(raw.read(start, raw.recordSize) == sentinel, "\(mode): overwrote the protected record")
        }
        return [base]
    },

    // $MFTMirr may differ from $MFT in a record's $LogFile sequence number; any other
    // difference in the used part of a record is still a problem.
    Scenario(name: "check_mirror_lsn") {
        let path = try makeImage("ck_mirror", size: 64 << 20)
        guard let mirror = try ro(path).file(MFTRef.mftMirr).data else { throw TestFailure(description: "$MFTMirr") }
        let raw = try RawImage(path)
        let at = try diskOffset(try ro(path), mirror, 0)
        for n in 0..<4 { raw.write(at + UInt64(n * raw.recordSize) + 8, [0x11, 0x22, 0x33, 0x44, 0x55, 0, 0, 0]) }
        var r = try report(path)
        try expect(r.problems.isEmpty, "a different LSN in $MFTMirr reported: \(r.problems)")
        // The flags of record 1's copy.
        var flags = raw.read(at + UInt64(raw.recordSize) + 0x16, 1)
        flags[0] ^= 2
        raw.write(at + UInt64(raw.recordSize) + 0x16, flags)
        r = try report(path)
        try expect(r.problems == ["record 1: $MFTMirr differs from $MFT"], "a real difference: \(r.problems)")
        return []
    },

    // A DOS name pairs with a Win32 name in its directory. More Win32 names beside the pair
    // (hard links as ntfs-3g with windows_names makes them) are legal and only noted; a DOS
    // name with no Win32 name beside it is a problem, as are two DOS names.
    Scenario(name: "check_dos_name_pairing") {
        let base = try makeImage("ck_dospair", size: 64 << 20)
        var v = try openWritable(base)
        let d = try v.create(in: MFTRef.root, name: "d", directory: true).record
        let long = "Long File Name One.txt", alias = "LONGFI~1.TXT"
        let f = try v.create(in: d, name: long, directory: false).record
        try v.link(record: f, to: d, name: alias)
        try v.finishWriting()
        try makeDOSAlias(base, file: f, dir: d, alias: alias)
        v = try openWritable(base)
        try v.link(record: f, to: d, name: "Second Name.txt")
        try v.finishWriting()
        try expect(try ro(base).file(f).fileNames.map(\.namespace).sorted() == [0, 1, 2], "fixture namespaces")
        try checkImage(base)

        var path = try copyImage(base, "ck_dospair_two")
        try setNamespace(path, file: f, dir: d, name: "Second Name.txt", namespace: 1)
        var r = try report(path)
        try expect(r.problems.isEmpty && r.leaks.isEmpty, "two Win32 names beside a DOS name: \(r.problems) \(r.leaks)")
        try expect(r.notes == ["record \(f): DOS name \"\(alias)\" beside 2 Win32 names"], "notes: \(r.notes)")
        // The engine handles it: one Win32 name goes alone, the last one takes the alias along.
        v = try openWritable(path)
        try v.remove(from: d, name: "Second Name.txt")
        try expect(try v.file(f).fileNames.map(\.namespace).sorted() == [1, 2] && v.file(f).linkCount == 2, "first Win32 name removed")
        try checkOpen(v, "one of two Win32 names removed")
        try v.remove(from: d, name: long)
        try expect(errnoOf { _ = try v.file(f) } != nil, "the record outlived its names")
        try checkOpen(v, "last Win32 name removed")

        path = try copyImage(base, "ck_dospair_none")
        try setNamespace(path, file: f, dir: d, name: long, namespace: 0)
        r = try report(path)
        try expect(r.problems == ["record \(f): DOS name \"\(alias)\" without a Win32 name beside it"], "no Win32 partner: \(r.problems)")

        path = try copyImage(base, "ck_dospair_twodos")
        try setNamespace(path, file: f, dir: d, name: "Second Name.txt", namespace: 2)
        r = try report(path)
        try expect(r.problems == ["record \(f): 2 DOS names"], "two DOS names: \(r.problems)")
        return []
    },

    // An attribute in one piece may carry 0 as its highest VCN (old NT versions); a highest
    // VCN that is set must still match the runs.
    Scenario(name: "check_single_fragment_highest_vcn") {
        let base = try makeImage("ck_hvcn", size: 64 << 20)
        let v = try openWritable(base)
        let f = try v.create(in: MFTRef.root, name: "f.bin", directory: false).record
        try v.write(record: f, offset: 0, bytes: [UInt8](repeating: 7, count: 200_000))
        try v.finishWriting()
        func setHighest(_ path: String, _ value: UInt64) throws {
            try RawImage(path).editRecord(f) { b in
                guard let p = RawImage.findAttribute(b, 0x80), b[p + 8] == 1 else { throw TestFailure(description: "fixture: data is resident") }
                guard b.le64(p + 0x18) > 3 else { throw TestFailure(description: "fixture: too few clusters") }
                b.setLE64(p + 0x18, value)
            }
        }
        var path = try copyImage(base, "ck_hvcn_zero")
        try setHighest(path, 0)
        var r = try report(path)
        try expect(r.problems.isEmpty, "highest VCN 0 on a single fragment: \(r.problems)")
        let w = try openWritable(path)
        try expect(try w.read(record: f, sequence: nil, offset: 199_990, count: 10) == [UInt8](repeating: 7, count: 10), "reading it")
        try w.write(record: f, offset: 200_000, bytes: [UInt8](repeating: 8, count: 300_000))
        try checkOpen(w, "grown")
        path = try copyImage(base, "ck_hvcn_wrong")
        try setHighest(path, 2)
        r = try report(path)
        try expect(r.problems.contains { $0.contains("fragment VCN 0-2 has runs for") }, "a wrong highest VCN: \(r.problems)")
        return []
    },

    // A bad cluster is listed in $BadClus:$Bad whoever else still maps it (Windows adds it
    // there when a read fails; the file keeps it until chkdsk moves the data). That is not a
    // cluster with two owners, whatever the order of the records; two files sharing a cluster
    // still are one.
    Scenario(name: "check_bad_cluster_with_owner") {
        let base = try makeImage("ck_badclus", size: 64 << 20)
        let v = try openWritable(base)
        let f = try v.create(in: MFTRef.root, name: "f.bin", directory: false).record
        try v.write(record: f, offset: 0, bytes: [UInt8](repeating: 7, count: 100_000))
        let g = try v.create(in: MFTRef.root, name: "g.bin", directory: false).record
        try v.write(record: g, offset: 0, bytes: [UInt8](repeating: 8, count: 100_000))
        try v.finishWriting()
        guard let lcn = try ro(base).file(f).data?.runs.first?.lcn else {
            throw TestFailure(description: "fixture: data runs")
        }
        func positive(_ v: Int64) -> [UInt8] {
            var b: [UInt8] = []
            var x = v
            repeat { b.append(UInt8(x & 0xFF)); x >>= 8 } while x != 0
            if b.last! & 0x80 != 0 { b.append(0) }
            return b
        }
        var path = try copyImage(base, "ck_badclus_bad")
        var raw = try RawImage(path)
        let total = Int64(raw.totalClusters)
        try raw.editRecord(MFTRef.badClus) { b in
            guard let p = RawImage.findAttribute(b, 0x80, named: true), b[p + 8] == 1 else { throw TestFailure(description: "fixture: $Bad") }
            let before = positive(lcn), one = positive(1), after = positive(total - lcn - 1)
            let mp = [UInt8(before.count)] + before + [UInt8(before.count << 4 | one.count)] + one + before + [UInt8(after.count)] + after + [0]
            try RawImage.setMappingPairs(&b, at: p, mp)
        }
        var r = try report(path)
        try expect(r.problems.isEmpty, "a bad cluster that a file still maps: \(r.problems)")
        // Two files with one cluster.
        path = try copyImage(base, "ck_badclus_shared")
        raw = try RawImage(path)
        try raw.editRecord(g) { b in
            guard let p = RawImage.findAttribute(b, 0x80), b[p + 8] == 1 else { throw TestFailure(description: "fixture: data") }
            let mpOfs = p + Int(b.le16(p + 0x20))
            // The first run's LCN field: point it at the other file's clusters.
            let lenBytes = Int(b[mpOfs] & 0x0F), ofsBytes = Int(b[mpOfs] >> 4)
            let field = leBytes(lcn, ofsBytes)
            guard positive(lcn).count <= ofsBytes else { throw TestFailure(description: "fixture: LCN field") }
            b.replaceSubrange((mpOfs + 1 + lenBytes)..<(mpOfs + 1 + lenBytes + ofsBytes), with: field)
        }
        r = try report(path)
        try expect(r.problems.contains { $0.hasPrefix("cluster \(lcn) used by records \(f) and \(g)") }, "a cluster with two owners: \(r.problems.prefix(4))")
        return []
    },

    // One directory that can't be read is a finding among the others, not the end of the
    // check: everything else is still checked and reported.
    Scenario(name: "check_goes_on_after_a_bad_directory") {
        let path = try makeTreeImage("ck_baddir")
        let v0 = try ro(path)
        let d = try v0.resolve("/d")
        guard let alloc = d.attribute(.indexAllocation, name: Array("$I30".utf16)) else { throw TestFailure(description: "fixture: no index blocks") }
        let big = try v0.resolve("/big.bin").record
        let raw = try RawImage(path)
        // A root sub-node's signature.
        let info = try diskOffset(v0, alloc, 0)
        var found = false
        for blk in 0..<Int(alloc.dataSize / 4096) {
            let at = info + UInt64(blk * 4096)
            if raw.read(at, 4) == Array("INDX".utf8) { raw.write(at, Array("XXXX".utf8)); found = true }
        }
        try expect(found, "fixture: no INDX block")
        try raw.editRecord(big) { $0.setLE16(0x12, 0) }
        let r = try report(path)
        try expect(r.problems.contains { $0.hasPrefix("dir \(d.record): ") && $0.contains("INDX") }, "the directory is not reported: \(r.problems.prefix(5))")
        try expect(r.problems.contains("record \(big): link count 0, 1 names"), "the check stopped at the directory: \(r.problems.prefix(5))")
        // A missing system record must not let the full check approve a volume without a root.
        raw.write(try raw.recordOffset(MFTRef.root), Array("BAAD".utf8))
        let noRoot = try report(path)
        try expect(noRoot.problems.contains("record \(MFTRef.root): missing or unreadable root directory") &&
                   noRoot.problems.contains("record \(big): link count 0, 1 names"), "missing root hid other problems")
        return []
    },

    // Attribute list entries equal in type, name and lowest VCN (a file's $FILE_NAMEs) stand in
    // any order; an entry out of order by type is still a problem.
    Scenario(name: "check_attribute_list_equal_entries") {
        let base = try makeImage("ck_alorder", size: 64 << 20)
        let v = try openWritable(base)
        let d = try v.create(in: MFTRef.root, name: "d", directory: true).record
        let f = try v.create(in: d, name: "f", directory: false).record
        var n = 0
        while try !v.file(f).hasAttributeList {
            n += 1
            try v.link(record: f, to: d, name: String(repeating: "n", count: 200) + "\(n)")
            try expect(n < 40, "fixture: no attribute list after \(n) links")
        }
        try v.finishWriting()
        try checkImage(base)
        /// Offsets of the list's entries in the base record (the list must be resident).
        func entries(_ b: [UInt8]) throws -> [Int] {
            guard let p = RawImage.findAttribute(b, 0x20), b[p + 8] == 0 else { throw TestFailure(description: "fixture: list not resident") }
            var at = p + Int(b.le16(p + 0x14))
            let end = at + Int(b.le32(p + 0x10))
            var out: [Int] = []
            while at < end { out.append(at); at += Int(b.le16(at + 4)) }
            return out
        }
        var path = try copyImage(base, "ck_alorder_names")
        try RawImage(path).editRecord(f) { b in
            let es = try entries(b)
            let names = es.filter { b.le32($0) == 0x30 }
            guard names.count >= 2, names[1] - names[0] == 0x20 else { throw TestFailure(description: "fixture: \(names.count) name entries") }
            let first = Array(b[names[0]..<names[0] + 0x20])
            b.replaceSubrange(names[0]..<names[0] + 0x20, with: Array(b[names[1]..<names[1] + 0x20]))
            b.replaceSubrange(names[1]..<names[1] + 0x20, with: first)
        }
        var r = try report(path)
        try expect(r.problems.isEmpty, "$FILE_NAME entries in another order: \(r.problems)")
        try expect(try ro(path).file(f).fileNames.count == n + 1, "names after the swap")
        path = try copyImage(base, "ck_alorder_types")
        try RawImage(path).editRecord(f) { b in
            let es = try entries(b)
            guard let i = es.indices.dropFirst().first(where: { b.le32(es[$0]) != b.le32(es[$0 - 1]) && es[$0] - es[$0 - 1] == 0x20 && b.le16(es[$0] + 4) == 0x20 }) else {
                throw TestFailure(description: "fixture: no two entries of different types")
            }
            let first = Array(b[es[i - 1]..<es[i - 1] + 0x20])
            b.replaceSubrange(es[i - 1]..<es[i - 1] + 0x20, with: Array(b[es[i]..<es[i] + 0x20]))
            b.replaceSubrange(es[i]..<es[i] + 0x20, with: first)
        }
        r = try report(path)
        try expect(r.problems.contains { $0.contains("attribute list not sorted") }, "types out of order: \(r.problems)")
        return []
    },
    // $BadClus and one other record on a cluster are a pair the check accepts; a second file
    // on that cluster is a cross-link all the same, however much of it $Bad lists.
    Scenario(name: "check_bad_cluster_cross_link") {
        let fx = try twoFilesImage("ck_badx")
        // $Bad lists every cluster of f.bin, and g.bin's run points at them too.
        var path = try copyImage(fx.path, "ck_badx_all")
        try setBad(path, lcn: fx.lcn, count: fx.length)
        var r = try report(path)
        try expect(r.problems.isEmpty, "fixture: $Bad over a whole file: \(r.problems)")
        try pointFirstRun(path, record: fx.g, at: fx.lcn)
        r = try report(path)
        try expect(r.problems.contains { $0.hasPrefix("cluster \(fx.lcn) used by records") && $0.contains("\(fx.f) and \(fx.g)") },
                   "two files on clusters $Bad lists: \(r.problems.prefix(4))")
        try expect(r.problems.contains("… \(fx.length) clusters used by more than one record"), "every shared cluster counts: \(r.problems.suffix(3))")
        // $Bad lists only the first of them: that one is reported with the others.
        path = try copyImage(fx.path, "ck_badx_one")
        try setBad(path, lcn: fx.lcn, count: 1)
        try pointFirstRun(path, record: fx.g, at: fx.lcn)
        r = try report(path)
        try expect(r.problems.contains { $0.hasPrefix("cluster \(fx.lcn) used by records") }, "the cluster $Bad lists: \(r.problems.prefix(4))")
        // A system file before record 8, $Bad and a user file on one cluster.
        path = try copyImage(fx.path, "ck_badx_sys")
        guard let sys = try ro(path).file(MFTRef.bitmap).data?.runs.first?.lcn else { throw TestFailure(description: "fixture: $Bitmap runs") }
        try setBad(path, lcn: sys, count: 1)
        r = try report(path)
        try expect(r.problems.isEmpty, "fixture: $Bad on a system file's cluster: \(r.problems)")
        try pointFirstRun(path, record: fx.g, at: sys)
        r = try report(path)
        try expect(r.problems.contains { $0.hasPrefix("cluster \(sys) used by records") }, "a file on a system file's bad cluster: \(r.problems.prefix(4))")
        return []
    },

    // A transient failure reading $BadClus must not be cached as an empty list. The first
    // operation must stop before changing the disk; a retry must still reserve the bad LCN.
    Scenario(name: "bad_cluster_read_error") {
        final class FailOnce: BlockDevice {
            let inner: FileDevice
            let target: UInt64
            var pending = true
            var writes = 0
            init(_ path: String, at target: UInt64) throws {
                inner = try FileDevice(path: path, writable: true)
                self.target = target
            }
            var size: UInt64 { inner.size }
            var sectorSize: Int { inner.sectorSize }
            var isWritable: Bool { true }
            func readAligned(at offset: UInt64, into buffer: UnsafeMutableRawBufferPointer) throws {
                if pending, offset <= target, target - offset < UInt64(buffer.count) {
                    pending = false
                    throw NTFSError.io("injected $BadClus read")
                }
                try inner.readAligned(at: offset, into: buffer)
            }
            func writeAligned(at offset: UInt64, from buffer: UnsafeRawBufferPointer) throws {
                writes += 1
                try inner.writeAligned(at: offset, from: buffer)
            }
            func flush() throws { try inner.flush() }
        }
        let fx = try twoFilesImage("ck_bad_read")
        try setBad(fx.path, lcn: fx.lcn, count: 1)
        let at = try RawImage(fx.path).recordOffset(MFTRef.badClus)
        let check = try FailOnce(fx.path, at: at)
        let result = try NTFSVolume(device: check).checkReport()
        try expect(!check.pending && result.problems.contains { $0.contains("$BadClus") }, "ignored $BadClus read error")
        let dev = try FailOnce(fx.path, at: at)
        let v = try NTFSVolume(device: dev)
        let before = try v.freeClusters()
        do {
            try v.remove(from: MFTRef.root, name: "f.bin")
            throw TestFailure(description: "removed file despite unreadable $BadClus")
        } catch NTFSError.io {}
        try expect(!dev.pending && dev.writes == 0, "changed the volume before checking $BadClus")
        try expect(try v.resolve("/f.bin").record == fx.f, "lost the original file")
        try v.remove(from: MFTRef.root, name: "f.bin")
        try v.finishWriting()
        try expect(try ro(fx.path).freeClusters() == before + UInt64(fx.length) - 1, "retry freed a bad cluster")
        return [fx.path]
    },

    // The writer leaves a cluster $Bad lists marked used when the file that mapped it gives
    // it up, and never hands one out, not even one that is free in $Bitmap.
    Scenario(name: "bad_cluster_never_reused") {
        let fx = try twoFilesImage("ck_badw")
        var path = try copyImage(fx.path, "ck_badw_del")
        try setBad(path, lcn: fx.lcn, count: 1)
        var r = try report(path)
        try expect(r.problems.isEmpty && r.leaks.isEmpty, "fixture: \(r.problems) \(r.leaks)")
        var v = try openWritable(path)
        let freeBefore = try v.freeClusters()
        try v.remove(from: MFTRef.root, name: "f.bin")
        try v.finishWriting()
        try expect(try v.freeClusters() == freeBefore + UInt64(fx.length) - 1, "freed \(try v.freeClusters() - freeBefore) of \(fx.length) clusters")
        r = try report(path)
        try expect(r.problems.isEmpty && r.leaks.isEmpty, "after the file with the bad cluster is removed: \(r.problems) \(r.leaks)")
        func holdsBad(_ vol: NTFSVolume, _ rec: UInt64, _ bad: Int64) throws -> Bool {
            try vol.file(rec).attributes.contains { a in
                a.nonResident && a.runs.contains { run in run.lcn.map { $0 <= bad && bad < $0 + run.length } ?? false }
            }
        }
        // New files fill the space around it.
        v = try openWritable(path)
        for i in 0..<6 {
            let h = try v.create(in: MFTRef.root, name: "h\(i).bin", directory: false).record
            try v.write(record: h, offset: 0, bytes: [UInt8](repeating: UInt8(i), count: 100_000))
            try expect(try !holdsBad(v, h, fx.lcn), "h\(i).bin was given the bad cluster")
        }
        try v.finishWriting()
        r = try report(path)
        try expect(r.problems.isEmpty && r.leaks.isEmpty, "after new files: \(r.problems) \(r.leaks)")
        // Truncating a file to nothing keeps its bad cluster used as well.
        path = try copyImage(fx.path, "ck_badw_cut")
        try setBad(path, lcn: fx.lcn + 3, count: 2)
        v = try openWritable(path)
        try v.truncate(record: fx.f, size: 0)
        try v.finishWriting()
        r = try report(path)
        try expect(r.problems.isEmpty && r.leaks.isEmpty, "after truncating: \(r.problems) \(r.leaks)")
        // A bad cluster that is free in $Bitmap (the next one an allocation would take).
        path = try copyImage(fx.path, "ck_badw_free")
        guard let gRun = try ro(path).file(fx.g).data?.runs.first, let gl = gRun.lcn else { throw TestFailure(description: "fixture: g.bin") }
        let free = gl + gRun.length
        try setBad(path, lcn: free, count: 1)
        r = try report(path)
        try expect(r.problems == ["cluster \(free) used by 8 but free in $Bitmap"], "fixture: a free bad cluster: \(r.problems)")
        v = try openWritable(path)
        for i in 0..<4 {
            let h = try v.create(in: MFTRef.root, name: "n\(i).bin", directory: false).record
            try v.write(record: h, offset: 0, bytes: [UInt8](repeating: 9, count: 100_000))
            try expect(try !holdsBad(v, h, free), "n\(i).bin was given the free bad cluster")
        }
        try v.finishWriting()
        r = try report(path)
        try expect(r.problems.isEmpty && r.leaks.isEmpty, "the bad cluster is marked used once the volume is written: \(r.problems) \(r.leaks)")
        return []
    },

    // A record past $MFT's initialized size is written (with every record before it) and the
    // initialized size raised before it is handed out: the check that takes such records as
    // not there accepts what the writer makes of them.
    Scenario(name: "mft_initialized_size_raised") {
        let path = try makeImage("ck_mftinit_w", size: 64 << 20)
        var v = try openWritable(path)
        let f = try v.create(in: MFTRef.root, name: "f", directory: false).record
        try v.write(record: f, offset: 0, bytes: [1, 2, 3])
        try v.finishWriting()
        let layout = try mftLayout(try ro(path))
        let keep = Int(f) + 1, ghost = Int(f) + 2
        try expect(layout.records > ghost + 8, "fixture: $MFT has \(layout.records) records")
        let raw = try RawImage(path)
        // What the disk held before: something that looks like a record in use, and junk.
        raw.write(try raw.recordOffset(UInt64(ghost)), raw.read(try raw.recordOffset(f), raw.recordSize))
        raw.write(try raw.recordOffset(UInt64(ghost + 1)), [UInt8](repeating: 0xA5, count: raw.recordSize))
        try raw.editRecord(MFTRef.mft) { b in
            guard let p = RawImage.findAttribute(b, 0x80) else { throw TestFailure(description: "$MFT data") }
            b.setLE64(p + 0x38, UInt64(keep * raw.recordSize))
        }
        guard let mirror = try ro(path).file(MFTRef.mftMirr).data else { throw TestFailure(description: "$MFTMirr") }
        raw.write(try diskOffset(try ro(path), mirror, 0), raw.read(try raw.recordOffset(0), raw.recordSize))
        var r = try report(path)
        try expect(r.problems.isEmpty && r.leaks.isEmpty, "fixture: \(r.problems) \(r.leaks)")
        func initialized() throws -> Int {
            guard let d = try ro(path).file(MFTRef.mft).data else { throw TestFailure(description: "$MFT data") }
            return Int(d.initializedSize) / raw.recordSize
        }
        try expect(try initialized() == keep, "fixture: initialized size")
        v = try openWritable(path)
        var made: [UInt64] = []
        for i in 0..<3 {
            let n = try v.create(in: MFTRef.root, name: "new\(i).txt", directory: false).record
            try v.write(record: n, offset: 0, bytes: Array("new \(i)".utf8))
            made.append(n)
        }
        try v.finishWriting()
        try expect(made == [UInt64(keep), UInt64(keep + 1), UInt64(keep + 2)], "new records \(made)")
        try expect(try initialized() == keep + 3, "initialized size is \(try initialized()) records, \(keep + 3) in use")
        r = try report(path)
        try expect(r.problems.isEmpty && r.leaks.isEmpty, "after files are created past the old initialized size: \(r.problems) \(r.leaks)")
        let again = try ro(path)
        for (i, n) in made.enumerated() {
            try expect(try again.read(record: n, sequence: nil, offset: 0, count: 16) == Array("new \(i)".utf8), "new\(i).txt reads back")
            try expect(try again.resolve("/new\(i).txt").record == n, "new\(i).txt resolves")
        }
        // A free record below the initialized size is taken without moving it.
        v = try openWritable(path)
        try v.remove(from: MFTRef.root, name: "new0.txt")
        let reused = try v.create(in: MFTRef.root, name: "again.txt", directory: false).record
        try v.finishWriting()
        try expect(reused == UInt64(keep) && (try initialized()) == keep + 3, "record \(reused), initialized \(try initialized())")
        // Growing $MFT itself from that state leaves no record unwritten either.
        try raw.editRecord(MFTRef.mft) { b in
            guard let p = RawImage.findAttribute(b, 0x80) else { throw TestFailure(description: "$MFT data") }
            b.setLE64(p + 0x38, UInt64((keep + 3) * raw.recordSize))
        }
        v = try openWritable(path)
        let d = try v.create(in: MFTRef.root, name: "many", directory: true).record
        for i in 0..<(layout.records + 40) { _ = try v.create(in: d, name: "m\(i)", directory: false) }
        try v.finishWriting()
        let after = try mftLayout(try ro(path))
        try expect(after.records > layout.records && (try initialized()) == after.records, "$MFT grew to \(after.records) records, \(try initialized()) initialized")
        return [path]
    },
]
