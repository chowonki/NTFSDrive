import Foundation
import NTFSCore

// Regression scenarios for the second review round: sparse attributes moved to extension
// records, resident streams moved out for long names, lone surrogates and NFC exclusions in
// names, $Secure with index blocks, damaged $Secure / index / fragment structures, non-resident
// reparse points, long symbolic links, extended attribute names stored by other systems,
// directory cookies while deleting, lock-held lookups, and the partition-map guard.

private extension String {
    var units: [UInt16] { Array(utf16) }
}

/// A record's bytes with the fixups undone (unchanged on disk).
private func rawRecord(_ raw: RawImage, _ n: UInt64) throws -> [UInt8] {
    var out: [UInt8] = []
    try raw.editRecord(n) { out = $0 }
    return out
}

/// Replaces each UTF-16LE occurrence of `from` with `to` (same length) in an image file.
private func patchUnits(_ path: String, from: [UInt16], to: [UInt16]) throws -> Int {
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

/// Mapping pairs for (length, lcn) runs; nil lcn is a hole.
private func mappingPairs(_ runs: [(Int64, Int64?)]) -> [UInt8] {
    func signed(_ v: Int64) -> [UInt8] {
        var out: [UInt8] = []
        var v = v
        while true {
            let b = UInt8(truncatingIfNeeded: v)
            out.append(b)
            v >>= 8
            if (v == 0 && b & 0x80 == 0) || (v == -1 && b & 0x80 != 0) { return out }
        }
    }
    var out: [UInt8] = []
    var prev: Int64 = 0
    for (length, lcn) in runs {
        let len = signed(length)
        if let l = lcn {
            let ofs = signed(l - prev)
            out.append(UInt8(ofs.count << 4 | len.count))
            out += len + ofs
            prev = l
        } else {
            out.append(UInt8(len.count))
            out += len
        }
    }
    return out + [0]
}

/// Sets or clears the $Bitmap bit of cluster `lcn`.
private func setClusterBit(_ raw: RawImage, _ v: NTFSVolume, _ lcn: Int64, _ used: Bool) throws {
    let runs = try v.file(6).data!.runs
    let byte = lcn / 8
    let vcn = byte / Int64(v.clusterSize)
    guard let r = runs.first(where: { $0.vcn <= vcn && vcn < $0.vcn + $0.length }), let l = r.lcn else {
        throw TestFailure(description: "$Bitmap not mapped at \(lcn)")
    }
    let at = UInt64(l + vcn - r.vcn) * UInt64(v.clusterSize) + UInt64(byte % Int64(v.clusterSize))
    var b = raw.read(at, 1)
    if used { b[0] |= 1 << UInt8(lcn % 8) } else { b[0] &= ~(1 << UInt8(lcn % 8)) }
    raw.write(at, b)
}

/// Inserts a raw attribute record into a record buffer, kept in type order.
private func insertRaw(_ b: inout [UInt8], _ a: [UInt8]) throws {
    let type = a.le32(0)
    var p = Int(b.le16(0x14))
    while b.le32(p) != 0xFFFF_FFFF && b.le32(p) <= type { p += Int(b.le32(p + 4)) }
    let inUse = Int(b.le32(0x18))
    guard inUse + a.count <= Int(b.le32(0x1C)) else { throw TestFailure(description: "record full") }
    let tail = Array(b[p..<inUse])
    b.replaceSubrange(p..<(p + tail.count + a.count), with: a + tail)
    b.setLE32(0x18, UInt32(inUse + a.count))
}

/// Runs `body` and expects an NTFSError with errno `code`.
private func expectErrno(_ code: Int32, _ what: String, _ body: () throws -> Void) throws {
    let e = errnoOf(body)
    try expect(e == code, "\(what): errno \(e.map(String.init) ?? "none"), expected \(code)")
}

/// A self-relative security descriptor like `sd` with its owner's last sub-authority set to `rid`.
private func descriptorVariant(_ sd: [UInt8], rid: UInt32) throws -> [UInt8] {
    var d = sd
    let owner = Int(d.le32(4))
    guard owner > 0, owner + 8 <= d.count else { throw TestFailure(description: "descriptor has no owner") }
    let count = Int(d[owner + 1])
    let last = owner + 8 + 4 * (count - 1)
    guard count > 0, last + 4 <= d.count else { throw TestFailure(description: "owner SID") }
    d.setLE32(last, rid)
    return d
}

/// The security id in a file's $STANDARD_INFORMATION (0 when it has none).
private func securityIDOf(_ f: NTFSFile) -> UInt32 {
    guard let si = f.standardInfo, si.count >= 0x38 else { return 0 }
    return si.le32(0x34)
}

/// Rewrites a directory's index into a chain: the root points at block 0, block k at block
/// k+1, block `depth` is an empty leaf. Every entry is dropped (the index is damage).
private func makeIndexChain(_ image: String, dir: UInt64, depth: Int) throws {
    let v = try NTFSVolume(device: try FileDevice(path: image, writable: false))
    let f = try v.file(dir)
    let i30 = "$I30".units
    guard let alloc = f.attribute(.indexAllocation, name: i30), let rootAttr = f.attribute(.indexRoot, name: i30) else {
        throw TestFailure(description: "no index allocation")
    }
    let blockSize = Int(rootAttr.value.le32(8))
    let cs = v.clusterSize
    guard blockSize >= cs else { throw TestFailure(description: "index block smaller than a cluster") }
    let perBlock = Int64(blockSize / cs)
    let blocks = Int(alloc.dataSize) / blockSize
    guard blocks > depth else { throw TestFailure(description: "only \(blocks) index blocks") }
    let raw = try RawImage(image)
    func offset(_ k: Int) throws -> UInt64 {
        let vcn = Int64(k) * perBlock
        guard let r = alloc.runs.first(where: { $0.vcn <= vcn && vcn < $0.vcn + $0.length }), let l = r.lcn else {
            throw TestFailure(description: "index block \(k) not mapped")
        }
        return UInt64(l + vcn - r.vcn) * UInt64(cs)
    }
    func endEntry(child: Int?) -> [UInt8] {
        var e = [UInt8](repeating: 0, count: child == nil ? 0x10 : 0x18)
        e.setLE16(8, UInt16(e.count))
        e.setLE16(12, child == nil ? 2 : 3)
        if let c = child { e.setLE64(0x10, UInt64(Int64(c) * perBlock)) }
        return e
    }
    for k in 0...depth {
        let at = try offset(k)
        var b = raw.read(at, blockSize)
        guard b[0..<4] == [0x49, 0x4E, 0x44, 0x58] else { throw TestFailure(description: "block \(k) is not INDX") }
        let usaOfs = Int(b.le16(4)), usaCount = Int(b.le16(6))
        let entriesOfs = Int(b.le32(0x18))
        let e = endEntry(child: k < depth ? k + 1 : nil)
        for i in (0x18 + entriesOfs)..<blockSize { b[i] = 0 }
        for i in 1..<usaCount { b.setLE16(usaOfs + 2 * i, 0) }
        b.replaceSubrange((0x18 + entriesOfs)..<(0x18 + entriesOfs + e.count), with: e)
        b.setLE32(0x1C, UInt32(entriesOfs + e.count))
        b.setLE32(0x24, k < depth ? 1 : 0)
        let usn = b.le16(usaOfs)
        for i in 1..<usaCount {
            b.setLE16(usaOfs + 2 * i, b.le16(i * 512 - 2))
            b.setLE16(i * 512 - 2, usn)
        }
        raw.write(at, b)
    }
    try raw.editRecord(dir) { b in
        guard let p = RawImage.findAttribute(b, 0x90, named: true) else { throw TestFailure(description: "$INDEX_ROOT") }
        let valueOfs = Int(b.le16(p + 0x14))
        let old = Array(b[(p + valueOfs)..<(p + valueOfs + 0x10)])
        let e = endEntry(child: 0)
        var header = [UInt8](repeating: 0, count: 0x10)
        header.setLE32(0, 0x10); header.setLE32(4, UInt32(0x10 + e.count)); header.setLE32(8, UInt32(0x10 + e.count))
        header[12] = 1
        let value = old + header + e
        var a = Array(b[p..<(p + valueOfs)]) + value
        a += [UInt8](repeating: 0, count: (a.count + 7) / 8 * 8 - a.count)
        a.setLE32(4, UInt32(a.count))
        a.setLE32(0x10, UInt32(value.count))
        try RawImage.replaceAttribute(&b, at: p, with: a)
    }
}

let fixesScenarios: [Scenario] = [
    // A Windows-style sparse $DATA (0x48-byte header, data runs between holes) moved to an
    // extension record when the base record needs room: every fragment keeps the long header
    // with the compressed size, and the data reads back.
    Scenario(name: "sparse_attribute_moved_keeps_long_header") {
        let path = try makeImage("sparse_move", size: 64 << 20)
        var v = try openWritable(path)
        let cs = v.clusterSize
        let f = try v.create(in: MFTRef.root, name: "sparse.bin", directory: false)
        let maxRuns = 200
        try v.write(record: f.record, offset: 0, bytes: patternBytes(tag: 5, offset: 0, count: (2 * maxRuns - 1) * cs))
        guard let d0 = try v.file(f.record).data, d0.runs.count == 1, let base = d0.runs[0].lcn else {
            throw TestFailure(description: "fixture file not contiguous")
        }
        // As many data runs as leave the record nearly full.
        try v.finishWriting()
        let rec0 = try rawRecord(try RawImage(path), f.record)
        let dataAt = RawImage.findAttribute(rec0, 0x80)!
        let inUseWithout = Int(rec0.le32(0x18)) - Int(rec0.le32(dataAt + 4))
        func runs(_ k: Int) -> [(Int64, Int64?)] {
            var out: [(Int64, Int64?)] = []
            for i in 0..<k {
                let lcn: Int64 = base + 2 * Int64(i)
                out.append((1, lcn))
                if i < k - 1 { out.append((1, nil)) }
            }
            return out
        }
        func attrLength(_ k: Int) -> Int { (0x48 + mappingPairs(runs(k)).count + 7) / 8 * 8 }
        var k = 20
        while k < maxRuns, v.recordSize - (inUseWithout + attrLength(k + 1)) >= 40 { k += 1 }
        try v.truncate(record: f.record, size: UInt64((2 * k - 1) * cs))
        try v.finishWriting()
        let raw = try RawImage(path)
        try raw.editRecord(f.record) { b in
            let p = RawImage.findAttribute(b, 0x80)!
            let mp = mappingPairs(runs(k))
            var a = [UInt8](repeating: 0, count: attrLength(k))
            a.setLE32(0, 0x80); a.setLE32(4, UInt32(a.count)); a[8] = 1; a.setLE16(10, 0x48)
            a.setLE16(12, 0x8000); a.setLE16(14, b.le16(p + 14))
            a.setLE64(0x18, UInt64(2 * k - 2)); a.setLE16(0x20, 0x48)
            let size = UInt64((2 * k - 1) * cs)
            a.setLE64(0x28, size); a.setLE64(0x30, size); a.setLE64(0x38, size); a.setLE64(0x40, UInt64(k * cs))
            a.replaceSubrange(0x48..<0x48 + mp.count, with: mp)
            try RawImage.replaceAttribute(&b, at: p, with: a)
        }
        for i in 0..<(k - 1) { try setClusterBit(raw, v, base + 2 * Int64(i) + 1, false) }
        try checkImage(path)
        v = try openWritable(path)
        // Room for an extended attribute: the sparse runlist moves to an extension record.
        let xv = [UInt8](repeating: 0x5A, count: 200)
        try v.setXattr(record: f.record, name: "com.apple.test", value: xv)
        try v.finishWriting()
        v = try openWritable(path)
        let g = try v.file(f.record)
        try expect(try v.xattr(g, name: "com.apple.test") == xv, "xattr not read back")
        try expect(!g.extensionRecords.isEmpty, "runlist did not move: \(describeAttributes(v, f.record))")
        var fragments = 0
        for n in [f.record] + g.extensionRecords {
            let b = try rawRecord(try RawImage(path), n)
            var p = Int(b.le16(0x14))
            while b.le32(p) != 0xFFFF_FFFF {
                if b.le32(p) == 0x80, b[p + 9] == 0, b[p + 8] == 1 {
                    fragments += 1
                    try expect(b.le16(p + 12) & 0x8000 != 0, "fragment in \(n) lost the sparse flag")
                    try expect(b.le16(p + 0x20) >= 0x48 && b.le16(p + 10) >= 0x48,
                               "fragment in \(n) has a short header (mapping pairs at 0x\(String(b.le16(p + 0x20), radix: 16)))")
                    if b.le64(p + 0x10) == 0 { try expect(b.le64(p + 0x40) == UInt64(k * cs), "compressed size \(b.le64(p + 0x40))") }
                }
                p += Int(b.le32(p + 4))
            }
        }
        try expect(fragments >= 1, "no $DATA fragment found")
        let data = try v.read(g.data!, offset: 0, count: (2 * k - 1) * cs)
        for i in 0..<(2 * k - 1) {
            let chunk = Array(data[(i * cs)..<((i + 1) * cs)])
            let want = i % 2 == 0 ? patternBytes(tag: 5, offset: UInt64(i * cs), count: cs) : [UInt8](repeating: 0, count: cs)
            try expect(chunk == want, "cluster \(i) reads wrong")
        }
        return [path]
    },

    // A Safari download (100 KB, six resident extended attributes) renamed to a 254-unit name:
    // the streams move to an extension record to make room.
    Scenario(name: "rename_long_name_with_resident_xattrs") {
        let path = try makeImage("rename_xattrs", size: 64 << 20)
        var v = try openWritable(path)
        let f = try v.create(in: MFTRef.root, name: "a.pdf", directory: false)
        let content = patternBytes(tag: 9, offset: 0, count: 100 << 10)
        try v.write(record: f.record, offset: 0, bytes: content)
        let xattrs: [(String, [UInt8])] = [
            ("com.apple.quarantine", Array("0081;6612a3b4;Safari;7A1B2C3D-0000-4000-8000-000000000001".utf8)),
            ("com.apple.metadata:kMDItemWhereFroms", [UInt8](repeating: 0x41, count: 230)),
            ("com.apple.lastuseddate#PS", [UInt8](repeating: 1, count: 16)),
            ("com.apple.macl", [UInt8](repeating: 2, count: 72)),
            ("com.apple.metadata:kMDItemDownloadedDate", [UInt8](repeating: 3, count: 52)),
            ("com.apple.FinderInfo", [0x50, 0x44, 0x46, 0x20] + [UInt8](repeating: 0, count: 28)),
        ]
        for (n, value) in xattrs { try v.setXattr(record: f.record, name: n, value: value) }
        let newName = String(repeating: "가", count: 250) + ".pdf"
        try v.rename(from: MFTRef.root, name: "a.pdf", to: MFTRef.root, newName: newName, replace: false)
        try v.finishWriting()
        v = try openWritable(path)
        let g = try v.lookup(try v.file(MFTRef.root), name: newName)
        let h = try v.file(g.record)
        try expect(h.record == f.record, "renamed file not found")
        for (n, value) in xattrs { try expect(try v.xattr(h, name: n) == value, "\(n) after rename") }
        try verifyFile(v, f.record, size: UInt64(content.count), "data after rename") { patternBytes(tag: 9, offset: $0, count: $1) }
        return [path]
    },

    // Names with lone surrogates (written by Windows) are listed with private-use stand-ins and
    // can be looked up, renamed and removed by that listed name.
    Scenario(name: "names_lone_surrogates") {
        let path = try makeImage("surrogates", size: 64 << 20)
        var v = try openWritable(path)
        let file = try v.create(in: MFTRef.root, name: "QQxQQ.txt", directory: false)
        let dir = try v.create(in: MFTRef.root, name: "QQyQQ", directory: true)
        try v.finishWriting()
        try expect(try patchUnits(path, from: "QQxQQ".units, to: [0x51, 0x51, 0xD800, 0x51, 0x51]) > 0, "file name not patched")
        try expect(try patchUnits(path, from: "QQyQQ".units, to: [0x51, 0x51, 0xDC00, 0x51, 0x51]) > 0, "folder name not patched")
        v = try openWritable(path)
        let root = try v.file(MFTRef.root)
        let names = try v.list(root).map(\.name)
        let fileName = "QQ\u{E800}QQ.txt", dirName = "QQ\u{EC00}QQ"
        try expect(names.contains(fileName) && names.contains(dirName), "listed as \(names.filter { $0.hasPrefix("QQ") })")
        try expect(try v.lookup(root, name: fileName).record == file.record, "file lookup")
        try expect(try v.lookup(root, name: dirName).record == dir.record, "folder lookup")
        try expect(try v.file(file.record).primaryName.map { NTFSNames.displayName($0.name) } == fileName, "file name")
        try v.rename(from: MFTRef.root, name: dirName, to: MFTRef.root, newName: "fixed", replace: false)
        try expect(try v.lookup(try v.file(MFTRef.root), name: "fixed").record == dir.record, "renamed folder")
        try v.remove(from: MFTRef.root, name: fileName)
        try expect(errnoOf { _ = try v.lookup(try v.file(MFTRef.root), name: fileName) } == ENOENT, "file not removed")
        try v.finishWriting()
        return [path]
    },

    // Characters that NFC replaces on their own (CJK compatibility ideographs, singletons) keep
    // the form they were typed in: U+F914 and U+6A02 are two names.
    Scenario(name: "names_nfc_exclusions_kept") {
        let path = try makeImage("nfc_exclusions", size: 64 << 20)
        let v = try openWritable(path)
        let compat = "\u{F914}.txt", unified = "\u{6A02}.txt", angstrom = "\u{212B}"
        let a = try v.create(in: MFTRef.root, name: compat, directory: false)
        let b = try v.create(in: MFTRef.root, name: unified, directory: false)
        let c = try v.create(in: MFTRef.root, name: angstrom, directory: false)
        try expect(a.record != b.record, "same record")
        let root = try v.file(MFTRef.root)
        let listed = try v.list(root).map { $0.name.units }
        for n in [compat, unified, angstrom] { try expect(listed.contains(n.units), "\(n.unicodeScalars.map { String($0.value, radix: 16) }) not listed as typed") }
        try expect(try v.lookup(root, name: compat).record == a.record, "U+F914 lookup")
        try expect(try v.lookup(root, name: unified).record == b.record, "U+6A02 lookup")
        try expect(try v.lookup(root, name: angstrom).record == c.record, "U+212B lookup")
        try expect(NTFSNames.normalized("e\u{301}") == "\u{E9}", "NFC still applies")
        try v.finishWriting()
        return [path]
    },

    // $Secure with index blocks ($SII/$SDH no longer fit their roots): registration still
    // works, so 255-unit names fit on a 1.0.x-style volume.
    Scenario(name: "security_index_with_blocks") {
        let path = try makeImage("secure_blocks", size: 64 << 20, options: .init(legacyRootSecurity: true))
        var v = try openWritable(path)
        guard let sd = try v.file(MFTRef.root).attribute(.securityDescriptor)?.value else {
            throw TestFailure(description: "no inline root descriptor")
        }
        var ids = Set<UInt32>()
        for i in 0..<300 {
            guard let id = try v.addSecurityDescriptor(try descriptorVariant(sd, rid: 5000 + UInt32(i))) else {
                throw TestFailure(description: "descriptor \(i) not registered")
            }
            ids.insert(id)
        }
        try expect(ids.count == 300, "\(ids.count) distinct ids")
        // The same descriptor again: the same id.
        try expect(try v.addSecurityDescriptor(try descriptorVariant(sd, rid: 5007)) != nil, "re-registration")
        v.legacyInlineSecurity = true
        let old = try v.create(in: MFTRef.root, name: "옛 폴더", directory: true)
        v.legacyInlineSecurity = false
        let f = try v.create(in: MFTRef.root, name: String(repeating: "L", count: 255), directory: false)
        let g = try v.create(in: old.record, name: String(repeating: "한", count: 255), directory: true)
        try expect(securityIDOf(f) != 0 && securityIDOf(g) != 0, "no security ids: \(securityIDOf(f)) \(securityIDOf(g))")
        try v.finishWriting()
        v = try openWritable(path)
        try checkOpen(v, "after 300 descriptors")
        return [path]
    },

    // A $SII entry whose $SDS offset is near 2^64: creating a file and the check give errors or
    // fall back, never trap.
    Scenario(name: "security_sii_offset_overflow") {
        let path = try makeImage("sii_overflow", size: 64 << 20, options: .init(legacyRootSecurity: true))
        let v = try openWritable(path)
        _ = try v.create(in: MFTRef.root, name: "a.txt", directory: false)
        try v.finishWriting()
        var patched = 0
        try RawImage(path).editRecord(9) { b in
            var p = Int(b.le16(0x14))
            while b.le32(p) != 0xFFFF_FFFF {
                let nameLen = Int(b[p + 9]), nameOfs = Int(b.le16(p + 10))
                let name = (0..<nameLen).map { b.le16(p + nameOfs + 2 * $0) }
                if b.le32(p) == 0x90, name == "$SII".units {
                    let val = p + Int(b.le16(p + 0x14))
                    var e = val + 0x10 + Int(b.le32(val + 0x10))
                    while b.le16(e + 12) & 2 == 0 {
                        if b.le16(e + 2) == 20 { b.setLE64(e + Int(b.le16(e)) + 8, 0xFFFF_FFFF_FFFF_FFF0); patched += 1 }
                        e += Int(b.le16(e + 8))
                    }
                }
                p += Int(b.le32(p + 4))
            }
        }
        try expect(patched > 0, "no $SII entry patched")
        try expectChild(["create", path, "/", "b.txt"], [ChildExit.ok, ChildExit.ntfsError], "create with a bad $SII offset")
        try expectChild(["checkreports", path], [ChildExit.ok], "check with a bad $SII offset")
        try expectChild(["walk", path], [ChildExit.ok], "walk with a bad $SII offset")
        return []
    },

    // Overlapping runlist fragments of one attribute are corruption (read and check report it).
    Scenario(name: "overlapping_fragments_reported") {
        let path = try makeImage("overlap", size: 64 << 20)
        let volume = try openWritable(path)
        let files = try interleavedWriters(volume, in: MFTRef.root, names: ("win.bin", "other.bin"), chunk: 64 << 10, size: 1 << 20)
        let spare = try volume.create(in: MFTRef.root, name: "spare", directory: false).record
        try volume.remove(from: MFTRef.root, name: "spare")
        try volume.finishWriting()
        try makeWindowsStyleAttributeList(path, file: files[0].record, spare: spare)
        try checkImage(path)
        try RawImage(path).editRecord(spare) { b in
            var p = Int(b.le16(0x14))
            var seen = 0
            while b.le32(p) != 0xFFFF_FFFF {
                if b.le32(p) == 0x80 { seen += 1; if seen == 2 { b.setLE64(p + 0x10, 1) } }
                p += Int(b.le32(p + 4))
            }
        }
        try expectChild(["read", path, "/win.bin"], [ChildExit.ntfsError], "read of overlapping fragments")
        try expectChild(["checkreports", path], [ChildExit.ok], "check of overlapping fragments")
        return []
    },

    // A folder's $INDEX_ALLOCATION claiming 2^62 bytes: errors, no giant allocation or trap.
    Scenario(name: "index_allocation_size_absurd") {
        let base = try makeTreeImage("idx_absurd")
        let dir = try record(of: "/d", in: base)
        try RawImage(base).editRecord(dir) { b in
            guard let p = RawImage.findAttribute(b, 0xA0, named: true) else { throw TestFailure(description: "$INDEX_ALLOCATION") }
            for o in [0x28, 0x30, 0x38] { b.setLE64(p + o, 1 << 62) }
        }
        try expectChild(["create", base, "/d", "new.txt"], [ChildExit.ntfsError], "create in a folder with a 2^62-byte index")
        try expectChild(["list", base, "/d"], [ChildExit.ntfsError], "list of a folder with a 2^62-byte index")
        try expectChild(["checkreports", base], [ChildExit.ok], "check of a 2^62-byte index")
        return []
    },

    // An index chain deeper than any real B-tree (65 levels): listing and the check report it
    // on a 512 KB thread stack instead of recursing without bound.
    Scenario(name: "index_chain_too_deep") {
        let path = try makeImage("idx_deep", size: 64 << 20)
        let v = try openWritable(path)
        let d = try v.create(in: MFTRef.root, name: "d", directory: true)
        for i in 0..<700 { _ = try v.create(in: d.record, name: String(format: "%04d-", i) + String(repeating: "n", count: 195), directory: false) }
        try v.finishWriting()
        try makeIndexChain(path, dir: d.record, depth: 65)
        try expectChild(["list512", path, "/d"], [ChildExit.ntfsError], "list of a 65-level index")
        try expectChild(["check512", path], [ChildExit.ok], "check of a 65-level index")
        return []
    },

    // A non-resident $REPARSE_POINT (WOF-compressed system file, cloud placeholder) is still
    // recognised: reading and changing such a file fail instead of returning zeros.
    Scenario(name: "reparse_point_non_resident") {
        for (name, tag) in [("wof", UInt32(0x8000_0017)), ("cloud", UInt32(0x9000_001A))] {
            let path = try makeImage("reparse_nr_\(name)", size: 64 << 20)
            let v = try openWritable(path)
            let f = try v.create(in: MFTRef.root, name: "f.dll", directory: false)
            try v.write(record: f.record, offset: 0, bytes: [UInt8](repeating: 0, count: 8192))
            let holder = try v.create(in: MFTRef.root, name: "holder.bin", directory: false)
            let value = reparseValue(tag, [UInt8](repeating: 7, count: 600))
            try v.write(record: holder.record, offset: 0, bytes: value)
            try v.finishWriting()
            guard let lcn = try v.file(holder.record).data?.runs.first?.lcn else { throw TestFailure(description: "holder not non-resident") }
            try RawImage(path).editRecord(f.record) { b in
                let mp = mappingPairs([(1, lcn)])
                var a = [UInt8](repeating: 0, count: (0x40 + mp.count + 7) / 8 * 8)
                a.setLE32(0, 0xC0); a.setLE32(4, UInt32(a.count)); a[8] = 1; a.setLE16(10, 0x40)
                let instance = b.le16(0x28); b.setLE16(0x28, instance &+ 1); a.setLE16(14, instance)
                a.setLE16(0x20, 0x40)
                a.setLE64(0x28, UInt64(v.clusterSize)); a.setLE64(0x30, UInt64(value.count)); a.setLE64(0x38, UInt64(value.count))
                a.replaceSubrange(0x40..<0x40 + mp.count, with: mp)
                try insertRaw(&b, a)
                let si = RawImage.findAttribute(b, 0x10)!
                let siv = si + Int(b.le16(si + 0x14))
                // REPARSE_POINT; a cloud file that is not downloaded is also RECALL_ON_DATA_ACCESS.
                b.setLE32(siv + 0x20, b.le32(siv + 0x20) | 0x400 | (name == "cloud" ? 0x40_0000 : 0))
            }
            let w = try openWritable(path)
            let g = try w.file(f.record)
            try expect(g.reparseTag == tag, "\(name): tag \(g.reparseTag.map { String($0, radix: 16) } ?? "nil")")
            try expect(errnoOf { _ = try w.read(record: f.record, sequence: nil, offset: 0, count: 4096) } != nil, "\(name): read returned data")
            try expect(errnoOf { try w.setXattr(record: f.record, name: "com.apple.test", value: [1]) } != nil, "\(name): xattr set")
        }
        return []
    },

    // Symbolic links with long targets (up to 1017 bytes) and long names: stored non-resident
    // when they don't fit the record, read back, and checked clean.
    Scenario(name: "symlink_long_targets") {
        let path = try makeImage("long_links", size: 64 << 20)
        var v = try openWritable(path)
        var made: [(String, String)] = []
        for (n, len) in [(5, 400), (100, 400), (255, 400), (5, 1017), (100, 1017), (255, 1017)] {
            let name = String(repeating: "l", count: n - 1) + String(made.count)
            let target = String(String(repeating: "dir/", count: len / 4 + 1).prefix(len))
            _ = try v.createSymlink(in: MFTRef.root, name: name, target: target)
            made.append((name, target))
        }
        try v.finishWriting()
        v = try openWritable(path)
        let root = try v.file(MFTRef.root)
        for (name, target) in made {
            let f = try v.file(try v.lookup(root, name: name).record)
            try expect(f.linkTag != nil, "\(name.count)-unit link not a link")
            try expect(try v.linkTarget(f) == target, "\(name.count)-unit link to \(target.utf8.count) bytes reads back wrong")
        }
        try v.remove(from: MFTRef.root, name: made[5].0)
        try v.finishWriting()
        return [path]
    },

    // Extended attributes whose stream names were written by Windows or another driver
    // (a control character, NFD, a trailing space) can be read, replaced and removed by the
    // listed name; values over the limit are E2BIG.
    Scenario(name: "xattr_foreign_stream_names") {
        let path = try makeImage("xattr_foreign", size: 64 << 20)
        var v = try openWritable(path)
        let f = try v.create(in: MFTRef.root, name: "doc.txt", directory: false)
        let stored: [(String, [UInt16], [UInt8])] = [
            ("XSummaryInformation", [0x05] + "SummaryInformation".units, [1, 2, 3]),
            ("cafeX", "cafe\u{301}".units, [4, 5]),
            ("trailX", "trail ".units, [6]),
        ]
        for (n, _, value) in stored { try v.setXattr(record: f.record, name: n, value: value) }
        try v.finishWriting()
        for (n, units, _) in stored { try expect(try patchUnits(path, from: n.units, to: units) == 1, "\(n) not patched") }
        v = try openWritable(path)
        var g = try v.file(f.record)
        let names = v.xattrNames(g)
        for (n, units, value) in stored {
            guard let listedName = names.first(where: { MacXattr.xattrName(units) == $0 }) else {
                throw TestFailure(description: "\(n) not listed: \(names)")
            }
            try expect(try v.xattr(g, name: listedName) == value, "\(listedName.unicodeScalars.map(\.value)) not readable")
            try v.setXattr(record: f.record, name: listedName, value: value + [9])
            g = try v.file(f.record)
            try expect(try v.xattr(g, name: listedName) == value + [9], "\(n) not replaced")
        }
        try expect(v.namedStreams(g).count == stored.count, "replacing made new streams: \(v.namedStreams(g).count)")
        for (_, units, _) in stored { try v.removeXattr(record: f.record, name: MacXattr.xattrName(units)) }
        g = try v.file(f.record)
        try expect(v.namedStreams(g).isEmpty, "streams left after removal")
        try expectErrno(E2BIG, "oversized xattr") {
            try v.setXattr(record: f.record, name: "big", value: [UInt8](repeating: 0, count: MacXattr.maxSize + 1))
        }
        try v.finishWriting()
        return [path]
    },

    // rm -rf of a big folder while another listing floods the cookie table: every batch's
    // cookie is forgotten and its entry deleted, and still no entry is skipped.
    Scenario(name: "directory_cookies_forgotten_while_deleting") {
        let names: [[UInt16]] = (0..<2000).map { Array(String(format: "file-%05d.txt", $0).utf16) }
        let cmp: ([UInt16], [UInt16]) -> Int = { $0.lexicographicallyPrecedes($1) ? -1 : ($0 == $1 ? 0 : 1) }
        let cookies = DirectoryCookies(limit: 64)
        let other: [[UInt16]] = (0..<200).map { Array("other-\($0)".utf16) }
        var left = names
        var cookie: UInt64 = 0
        var rounds = 0
        while rounds < 10_000 {
            rounds += 1
            let start = cookies.resumeIndex(cookie, entries: left, compare: cmp)
            guard start < left.count else { break }
            let batch = start..<min(start + 37, left.count)
            cookie = cookies.cookie(after: batch.last!, name: left[batch.last!])
            left.removeSubrange(batch)
            for (i, n) in other.enumerated() { _ = cookies.cookie(after: i, name: n) }
        }
        try expect(left.isEmpty, "deleting skipped \(left.count) entries")
        return []
    },

    // Lookups and listings that hold the volume lock see a consistent folder while another
    // thread creates files in it (splitting index blocks); reads by record race truncation.
    Scenario(name: "concurrent_lookup_list_read") {
        let path = try makeImage("concurrent", size: 128 << 20)
        let v = try openWritable(path)
        let d = try v.create(in: MFTRef.root, name: "d", directory: true)
        for i in 0..<50 { _ = try v.create(in: d.record, name: "pre-\(i)", directory: false) }
        let t = try v.create(in: MFTRef.root, name: "t.bin", directory: false)
        try v.write(record: t.record, offset: 0, bytes: patternBytes(tag: 3, offset: 0, count: 256 << 10))
        let errLock = NSLock()
        var errors: [String] = []
        func note(_ s: String) { errLock.lock(); if errors.count < 5 { errors.append(s) }; errLock.unlock() }
        let group = DispatchGroup()
        let stop = NSLock()
        var done = false
        func finished() -> Bool { stop.lock(); defer { stop.unlock() }; return done }
        DispatchQueue.global().async(group: group) {
            do {
                for i in 0..<1500 { _ = try v.create(in: d.record, name: String(format: "new-%05d-", i) + String(repeating: "x", count: 60), directory: false) }
                for i in 0..<40 {
                    try v.truncate(record: t.record, size: UInt64(i % 2 == 0 ? 4096 : 256 << 10))
                    try v.write(record: t.record, offset: 0, bytes: patternBytes(tag: 3, offset: 0, count: i % 2 == 0 ? 4096 : 256 << 10))
                }
            } catch { note("writer: \(error)") }
            stop.lock(); done = true; stop.unlock()
        }
        DispatchQueue.global().async(group: group) {
            var i = 0
            while !finished() {
                i += 1
                do {
                    let (_, entry) = try v.lookup(dirRecord: d.record, name: "pre-\(i % 50)")
                    if entry.record == 0 { note("lookup gave record 0") }
                    if i % 20 == 0 {
                        let (_, entries) = try v.list(dirRecord: d.record)
                        if entries.filter({ $0.name.hasPrefix("pre-") }).count != 50 { note("listing lost entries") }
                    }
                    // The first 4 KB is the same in every state the writer leaves the file in.
                    let b = try v.read(record: t.record, sequence: nil, offset: 0, count: 4096)
                    if b != patternBytes(tag: 3, offset: 0, count: 4096) { note("read returned wrong bytes (\(b.count))") }
                } catch { note("reader: \(error)") }
            }
        }
        group.wait()
        try expect(errors.isEmpty, errors.joined(separator: "; "))
        try v.finishWriting()
        return [path]
    },

    // The partition-map test shared by newfs_ntfsdrive and the FSKit format path.
    Scenario(name: "format_partition_map_detected") {
        let s = 512
        var gpt = [UInt8](repeating: 0, count: 2 * s)
        gpt.replaceSubrange(s..<s + 8, with: Array("EFI PART".utf8))
        var mbr = [UInt8](repeating: 0, count: 2 * s)
        mbr[510] = 0x55; mbr[511] = 0xAA
        mbr[446] = 0x80; mbr[446 + 4] = 0x07; mbr.setLE32(446 + 12, 2048)
        var boot = mbr
        boot[0] = 0xEB
        var emptyTable = [UInt8](repeating: 0, count: 2 * s)
        emptyTable[510] = 0x55; emptyTable[511] = 0xAA
        try expect(NTFSFormatter.partitionMap(firstSectors: gpt, sectorSize: s) == "GPT", "GPT not detected")
        try expect(NTFSFormatter.partitionMap(firstSectors: mbr, sectorSize: s) == "MBR", "MBR not detected")
        try expect(NTFSFormatter.partitionMap(firstSectors: boot, sectorSize: s) == nil, "boot sector taken for an MBR")
        try expect(NTFSFormatter.partitionMap(firstSectors: emptyTable, sectorSize: s) == nil, "empty table taken for an MBR")
        // A formatted NTFS volume is not a partition map.
        let path = try makeImage("partition_map", size: 16 << 20)
        let raw = try RawImage(path)
        try expect(NTFSFormatter.partitionMap(firstSectors: raw.read(0, 2 * s), sectorSize: s) == nil, "NTFS boot sector taken for an MBR")
        return [path]
    },
]
