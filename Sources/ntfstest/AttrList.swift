import Foundation
import NTFSCore

// $ATTRIBUTE_LIST scenarios: files, directories and $MFT whose attributes no longer fit in their
// base MFT record (fragmented runlists), and every change to such files.

/// Deterministic file contents: the byte at absolute offset `pos` of the file tagged `tag`.
func patternBytes(tag: UInt64, offset: UInt64, count: Int) -> [UInt8] {
    var out = [UInt8](repeating: 0, count: count)
    out.withUnsafeMutableBufferPointer { p in
        for i in 0..<count {
            let pos = offset &+ UInt64(i)
            let x = (pos &* 0x9E37_79B9_7F4A_7C15) ^ (tag &* 0xBF58_476D_1CE4_E5B9)
            p[i] = UInt8(truncatingIfNeeded: x >> 29)
        }
    }
    return out
}

/// Reads a whole file back and compares it with `expected(offset, count)`.
func verifyFile(_ volume: NTFSVolume, _ record: UInt64, size: UInt64, _ what: String,
                expected: (UInt64, Int) -> [UInt8]) throws {
    let f = try volume.file(record)
    guard let d = f.data else { throw TestFailure(description: "\(what): no $DATA") }
    try expect(d.size == size, "\(what): size \(d.size), expected \(size)")
    var off: UInt64 = 0
    let chunk = 4 << 20
    while off < size {
        let n = Int(min(UInt64(chunk), size - off))
        let got = try volume.read(d, offset: off, count: n)
        if got != expected(off, n) {
            let i = zip(got, expected(off, n)).enumerated().first { $0.element.0 != $0.element.1 }?.offset ?? -1
            throw TestFailure(description: "\(what): contents differ at \(off + UInt64(max(i, 0))) (read \(got.count) bytes)")
        }
        off += UInt64(n)
    }
}

/// Runs and extension records of a file's unnamed $DATA, for messages and assertions.
func dataLayout(_ volume: NTFSVolume, _ record: UInt64) throws -> (runs: Int, list: Bool, extensions: Int) {
    let f = try volume.file(record)
    return (f.data?.runs.count ?? 0, f.hasAttributeList, f.extensionRecords.count)
}

/// Fills the volume with `size`-byte files (allocated, not written) until it is full, then
/// deletes every other one, leaving free space in holes of `size` bytes. Returns the folder.
func fragmentFreeSpace(_ volume: NTFSVolume, fileSize: UInt64, name: String = "fill") throws -> UInt64 {
    let dir = try volume.create(in: MFTRef.root, name: name, directory: true).record
    var count = 0
    while true {
        let f: NTFSFile
        do { f = try volume.create(in: dir, name: "f\(count)", directory: false) } catch NTFSError.noSpace { break }
        do { try volume.truncate(record: f.record, size: fileSize) } catch NTFSError.noSpace {
            try volume.remove(from: dir, name: "f\(count)")
            break
        }
        count += 1
    }
    for i in stride(from: 0, to: count, by: 2) { try volume.remove(from: dir, name: "f\(i)") }
    return dir
}

/// Two files grown alternately by `chunk` bytes until each is `size` bytes (or the volume is
/// full when `size` is nil): every chunk becomes its own run. Returns both records and sizes.
func interleavedWriters(_ volume: NTFSVolume, in dir: UInt64, names: (String, String), chunk: Int,
                        size: UInt64?) throws -> [(record: UInt64, size: UInt64, tag: UInt64)] {
    var files = [(record: try volume.create(in: dir, name: names.0, directory: false).record, size: UInt64(0), tag: UInt64(11)),
                 (record: try volume.create(in: dir, name: names.1, directory: false).record, size: UInt64(0), tag: UInt64(12))]
    var full = false
    while !full {
        for k in 0..<2 {
            if let s = size, files[k].size >= s { full = files.allSatisfy { $0.size >= s }; continue }
            let bytes = patternBytes(tag: files[k].tag, offset: files[k].size, count: chunk)
            do {
                try volume.write(record: files[k].record, offset: files[k].size, bytes: bytes)
            } catch NTFSError.noSpace where size == nil {
                full = true
                break
            } catch {
                throw TestFailure(description: "write \(k) at \(files[k].size): \(error); layout \(try dataLayout(volume, files[k].record))")
            }
            files[k].size += UInt64(chunk)
        }
    }
    // A failed write may still have grown the file (allocation without data): read the size back.
    for k in 0..<2 { files[k].size = try volume.file(files[k].record).size }
    return files
}

/// Mapping pairs for `runs` (as NTFS encodes them: deltas from the previous LCN).
func encodeMappingPairs(_ runs: [Run]) -> [UInt8] {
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
    for r in runs {
        let len = signed(r.length), ofs = signed(r.lcn! - prev)
        out.append(UInt8(ofs.count << 4 | len.count))
        out += len + ofs
        prev = r.lcn!
    }
    return out + [0]
}

/// A raw resident attribute record.
func rawResident(_ type: UInt32, _ value: [UInt8], instance: UInt16, indexed: Bool = false) -> [UInt8] {
    var a = [UInt8](repeating: 0, count: (0x18 + value.count + 7) / 8 * 8)
    a.setLE32(0, type); a.setLE32(4, UInt32(a.count)); a.setLE16(10, 0x18); a.setLE16(14, instance)
    a.setLE32(0x10, UInt32(value.count)); a.setLE16(0x14, 0x18); a[0x16] = indexed ? 1 : 0
    a.replaceSubrange(0x18..<0x18 + value.count, with: value)
    return a
}

/// A raw non-resident (unnamed) attribute record holding `runs` (VCN `low` onwards).
func rawNonResident(_ type: UInt32, _ runs: [Run], low: Int64, sizes: (UInt64, UInt64, UInt64)?, instance: UInt16) -> [UInt8] {
    let mp = encodeMappingPairs(runs)
    var a = [UInt8](repeating: 0, count: (0x40 + mp.count + 7) / 8 * 8)
    a.setLE32(0, type); a.setLE32(4, UInt32(a.count)); a[8] = 1; a.setLE16(10, 0x40); a.setLE16(14, instance)
    a.setLE64(0x10, UInt64(bitPattern: low))
    a.setLE64(0x18, UInt64(bitPattern: low + runs.reduce(0) { $0 + $1.length } - 1))
    a.setLE16(0x20, 0x40)
    if let (alloc, data, initialized) = sizes { a.setLE64(0x28, alloc); a.setLE64(0x30, data); a.setLE64(0x38, initialized) }
    a.replaceSubrange(0x40..<0x40 + mp.count, with: mp)
    return a
}

/// Rewrites a file the way Windows may store it: the base record keeps $STANDARD_INFORMATION
/// (and its security descriptor) plus an $ATTRIBUTE_LIST; its $FILE_NAME and its $DATA, split
/// into two fragments, both live in one extension record (`spare`, a free record).
func makeWindowsStyleAttributeList(_ image: String, file: UInt64, spare: UInt64) throws {
    let v = try NTFSVolume(device: try FileDevice(path: image, writable: false))
    let f = try v.file(file)
    guard let d = f.data, d.runs.count >= 2, !f.hasAttributeList else { throw TestFailure(description: "fixture file layout") }
    guard let bm = try v.file(MFTRef.mft).attribute(.bitmap), let bmRun = bm.runs.first, let bmLCN = bmRun.lcn,
          UInt64(bmRun.length) * UInt64(v.clusterSize) * 8 > spare else { throw TestFailure(description: "$MFT bitmap") }
    let raw = try RawImage(image)
    let fnValue = f.attributes.first { $0.type == AttrType.fileName.rawValue }!.value
    let split = d.runs.count / 2
    let second = Array(d.runs[split...])
    var baseSeq: UInt16 = 0
    try raw.editRecord(file) { b in
        baseSeq = b.le16(0x10)
        // Remove $FILE_NAME and $DATA from the base record.
        for t: UInt32 in [0x30, 0x80] {
            guard let p = RawImage.findAttribute(b, t) else { throw TestFailure(description: "attribute 0x\(String(t, radix: 16))") }
            try RawImage.replaceAttribute(&b, at: p, with: [])
        }
    }
    var extSeq: UInt16 = 0
    try raw.editRecord(spare) { b in
        extSeq = b.le16(0x10)
        let attrs = Int(b.le16(0x14))
        let body = rawResident(0x30, fnValue, instance: 0, indexed: true)
            + rawNonResident(0x80, Array(d.runs[..<split]), low: 0, sizes: (d.allocatedSize, d.dataSize, d.initializedSize), instance: 1)
            + rawNonResident(0x80, second, low: second[0].vcn, sizes: nil, instance: 2)
            + [0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]
        b.replaceSubrange(attrs..<attrs + body.count, with: body)
        b.setLE16(0x12, 0)                       // link count
        b.setLE16(0x16, 1)                       // in use
        b.setLE32(0x18, UInt32(attrs + body.count))
        b.setLE64(0x20, file | UInt64(baseSeq) << 48)
        b.setLE16(0x28, 3)
    }
    // The list: every attribute of both records, sorted by type, then VCN.
    func entry(_ type: UInt32, _ vcn: Int64, _ rec: UInt64, _ seq: UInt16, _ instance: UInt16) -> [UInt8] {
        var e = [UInt8](repeating: 0, count: 0x20)
        e.setLE32(0, type); e.setLE16(4, 0x20); e[7] = 0x1A
        e.setLE64(8, UInt64(bitPattern: vcn)); e.setLE64(0x10, rec | UInt64(seq) << 48); e.setLE16(0x18, instance)
        return e
    }
    try raw.editRecord(file) { b in
        var list: [UInt8] = []
        var p = Int(b.le16(0x14))
        var base: [(UInt32, UInt16)] = []
        while b.le32(p) != 0xFFFF_FFFF { base.append((b.le32(p), b.le16(p + 14))); p += Int(b.le32(p + 4)) }
        for (t, i) in base where t < 0x30 { list += entry(t, 0, file, baseSeq, i) }
        list += entry(0x30, 0, spare, extSeq, 0)
        for (t, i) in base where t > 0x30 && t < 0x80 { list += entry(t, 0, file, baseSeq, i) }
        list += entry(0x80, 0, spare, extSeq, 1) + entry(0x80, second[0].vcn, spare, extSeq, 2)
        try RawImage.insertResident(&b, type: 0x20, value: list)
    }
    // Mark the extension record in $MFT:$BITMAP.
    let at = UInt64(bmLCN) * UInt64(v.clusterSize) + spare / 8
    var byte = raw.read(at, 1)
    byte[0] |= 1 << UInt8(spare % 8)
    raw.write(at, byte)
}

let attributeListScenarios: [Scenario] = [
    // Finding: a big file written in 1 MB chunks on a volume whose free space is in 1 MB holes
    // stopped with "file too fragmented for its MFT record" after ~90 runs. Now its runlist
    // continues in extension records, and truncate/extend/overwrite/rename/delete all work.
    Scenario(name: "attrlist_fragmented_300mb_write") {
        let path = try makeImage("attrlist_300mb", size: 1 << 30)
        let volume = try openWritable(path)
        let fill = try fragmentFreeSpace(volume, fileSize: 1 << 20)
        try checkOpen(volume, "after fragmenting free space")
        let docs = try volume.create(in: MFTRef.root, name: "docs", directory: true).record
        let big = try volume.create(in: MFTRef.root, name: "big.bin", directory: false).record
        let mb = 1 << 20
        let total: UInt64 = 300 << 20
        var off: UInt64 = 0
        while off < total {
            do { try volume.write(record: big, offset: off, bytes: patternBytes(tag: 1, offset: off, count: mb)) }
            catch { throw TestFailure(description: "write at MB \(off >> 20): \(error); layout \(try dataLayout(volume, big))") }
            off += UInt64(mb)
        }
        let layout = try dataLayout(volume, big)
        try expect(layout.runs > 150 && layout.list && layout.extensions >= 1,
                   "expected a fragmented file with an attribute list, got \(layout)")
        try verifyFile(volume, big, size: total, "300 MB file") { patternBytes(tag: 1, offset: $0, count: $1) }
        try checkOpen(volume, "after the 300 MB write")

        // Reopen (the layout must be read back from disk) and verify again.
        let v2 = try openWritable(path)
        try verifyFile(v2, big, size: total, "300 MB file after reopening") { patternBytes(tag: 1, offset: $0, count: $1) }

        // Overwrite a range crossing several runs in the middle.
        let ow: UInt64 = 123 << 20 + 4321
        let owBytes = patternBytes(tag: 2, offset: ow, count: 5 << 20)
        try v2.write(record: big, offset: ow, bytes: owBytes)
        func expected(_ o: UInt64, _ n: Int) -> [UInt8] {
            var b = patternBytes(tag: 1, offset: o, count: n)
            let s = max(o, ow), e = min(o + UInt64(n), ow + UInt64(owBytes.count))
            if s < e { b.replaceSubrange(Int(s - o)..<Int(e - o), with: owBytes[Int(s - ow)..<Int(e - ow)]) }
            return b
        }
        try verifyFile(v2, big, size: total, "after overwrite", expected: expected)
        try checkOpen(v2, "after overwrite")

        // Truncate to 100 MB + a bit: later extension records must be given back.
        let before = try dataLayout(v2, big)
        let cut: UInt64 = 100 << 20 + 777
        try v2.truncate(record: big, size: cut)
        let after = try dataLayout(v2, big)
        try expect(after.runs < before.runs && after.extensions <= before.extensions,
                   "truncate left \(after), was \(before)")
        try verifyFile(v2, big, size: cut, "after truncate", expected: expected)
        try checkOpen(v2, "after truncate")

        // Extend by truncate (zeros) and by appending past the end.
        let ext: UInt64 = 180 << 20
        try v2.truncate(record: big, size: ext)
        try v2.write(record: big, offset: ext, bytes: patternBytes(tag: 3, offset: ext, count: 3 << 20))
        let newSize = ext + (3 << 20)
        func expected2(_ o: UInt64, _ n: Int) -> [UInt8] {
            var b = expected(o, n)
            for i in 0..<n {
                let p = o + UInt64(i)
                if p >= cut && p < ext { b[i] = 0 }
            }
            if o + UInt64(n) > ext {
                let s = max(o, ext)
                b.replaceSubrange(Int(s - o)..<n, with: patternBytes(tag: 3, offset: s, count: Int(o + UInt64(n) - s)))
            }
            return b
        }
        try verifyFile(v2, big, size: newSize, "after extend", expected: expected2)
        try checkOpen(v2, "after extend")

        // Rename (longer name, other folder) and rename back over another file (replace).
        do {
            try v2.rename(from: MFTRef.root, name: "big.bin", to: docs,
                          newName: String(repeating: "아주-긴-이름-", count: 20) + ".bin", replace: false)
        } catch { throw TestFailure(description: "rename: \(error); \(describeAttributes(v2, big)) \(try dataLayout(v2, big))") }
        try checkOpen(v2, "after rename")
        let victim = try v2.create(in: MFTRef.root, name: "victim.bin", directory: false)
        try v2.write(record: victim.record, offset: 0, bytes: patternBytes(tag: 9, offset: 0, count: 100_000))
        try v2.rename(from: docs, name: String(repeating: "아주-긴-이름-", count: 20) + ".bin", to: MFTRef.root,
                      newName: "victim.bin", replace: true)
        try verifyFile(v2, big, size: newSize, "after rename over another file", expected: expected2)
        try checkOpen(v2, "after rename/replace")

        // Delete: every cluster and extension record comes back.
        let freeBefore = try v2.freeClusters()
        let clusters = UInt64(try v2.file(big).allocatedSize) / UInt64(v2.clusterSize)
        try v2.remove(from: MFTRef.root, name: "victim.bin")
        let freeAfter = try v2.freeClusters()
        try expect(freeAfter == freeBefore + clusters, "delete freed \(freeAfter - freeBefore) of \(clusters) clusters")
        _ = fill
        try checkOpen(v2, "after delete")
        return [path]
    },
    // Finding: two files written at the same time interleave their runs chunk by chunk, and
    // both writes failed with ENOTSUP once a runlist filled its record.
    Scenario(name: "attrlist_two_interleaved_writers") {
        let path = try makeImage("attrlist_interleaved", size: 256 << 20)
        let volume = try openWritable(path)
        let dir = try volume.create(in: MFTRef.root, name: "w", directory: true).record
        let files = try interleavedWriters(volume, in: dir, names: ("A.bin", "B.bin"), chunk: 64 << 10, size: 40 << 20)
        for (k, f) in files.enumerated() {
            let l = try dataLayout(volume, f.record)
            try expect(l.runs > 300 && l.list, "writer \(k): \(l)")
            try verifyFile(volume, f.record, size: f.size, "writer \(k)") { patternBytes(tag: f.tag, offset: $0, count: $1) }
        }
        try checkOpen(volume, "after interleaved writes")
        // Truncate one to zero (the attribute list goes away), delete the other.
        try volume.truncate(record: files[1].record, size: 0)
        try expect(try dataLayout(volume, files[1].record).extensions == 0, "truncate to 0 kept extension records")
        try volume.remove(from: dir, name: "A.bin")
        try checkOpen(volume, "after delete/truncate")
        return [path]
    },
    // Finding: free space in 1-cluster holes. One file's runlist needs dozens of extension
    // records, so its attribute list becomes non-resident; then $MFT itself must grow into
    // the holes and needs an attribute list too (its extension record within the first part
    // of the MFT, so the volume can still be opened).
    Scenario(name: "attrlist_one_cluster_holes_and_mft") {
        let path = try makeImage("attrlist_holes", size: 64 << 20)
        let volume = try openWritable(path)
        let dir = try volume.create(in: MFTRef.root, name: "h", directory: true).record
        // Fill the whole volume (MFT zone included) with two files grown 4 KB at a time.
        let files = try interleavedWriters(volume, in: dir, names: ("A.bin", "B.bin"), chunk: 4096, size: nil)
        for (k, f) in files.enumerated() {
            try verifyFile(volume, f.record, size: f.size, "filler \(k)") { patternBytes(tag: f.tag, offset: $0, count: $1) }
        }
        try checkOpen(volume, "after filling with interleaved 4 KB chunks")
        try volume.remove(from: dir, name: "B.bin")
        try checkOpen(volume, "after deleting one filler")
        // A new file taking the holes: 256 runs per megabyte.
        let c = try volume.create(in: dir, name: "C.bin", directory: false).record
        var size: UInt64 = 0
        let target = min(UInt64(16 << 20), try volume.freeClusters() * UInt64(volume.clusterSize) / 2)
        while size < target {
            try volume.write(record: c, offset: size, bytes: patternBytes(tag: 21, offset: size, count: 1 << 20))
            size += 1 << 20
        }
        let lc = try dataLayout(volume, c)
        try expect(lc.list && lc.runs >= 1000, "C.bin: \(lc)")
        // The base record shares its runs with the next fragment to keep the list resident;
        // some more attributes push the list out to clusters.
        var extra = 0
        while extra < 40, try !(volume.file(c).attribute(.attributeList)?.nonResident ?? false) {
            try volume.setXattr(record: c, name: "user.extra.\(extra)", value: [UInt8](repeating: UInt8(extra), count: 200))
            extra += 1
        }
        try expect(try volume.file(c).attribute(.attributeList)?.nonResident == true, "C.bin's attribute list is resident: \(lc)")
        try verifyFile(volume, c, size: size, "C.bin") { patternBytes(tag: 21, offset: $0, count: $1) }
        try checkOpen(volume, "after writing into 1-cluster holes")
        // Many new files: $MFT has to grow into 1-cluster holes.
        let mftBefore = try mftLayout(volume)
        var made = 0
        for i in 0..<4000 {
            do { _ = try volume.create(in: MFTRef.root, name: "n\(i)", directory: false) } catch NTFSError.noSpace { break }
            made += 1
        }
        let mftAfter = try mftLayout(volume)
        try expect(mftAfter.records > mftBefore.records, "$MFT did not grow (\(made) files)")
        let mft = try volume.file(MFTRef.mft)
        try expect(mft.hasAttributeList && !mft.extensionRecords.isEmpty && mft.extensionRecords.allSatisfy { (16..<24).contains($0) },
                   "$MFT (\(mftAfter.runs) runs): list \(mft.hasAttributeList), extension records \(mft.extensionRecords)")
        try checkOpen(volume, "after growing $MFT (\(mftAfter.runs) runs, \(made) files)")
        let v2 = try openWritable(path)
        try verifyFile(v2, c, size: size, "C.bin after reopening") { patternBytes(tag: 21, offset: $0, count: $1) }
        try expect(try v2.list(try v2.file(MFTRef.root)).count >= made, "files lost after reopening")
        _ = try v2.create(in: MFTRef.root, name: "after-reopen", directory: false)
        try checkOpen(v2, "after reopening")
        // Delete everything again.
        try v2.remove(from: dir, name: "C.bin")
        try v2.remove(from: dir, name: "A.bin")
        for i in 0..<made { try v2.remove(from: MFTRef.root, name: "n\(i)") }
        try checkOpen(v2, "after deleting everything")
        return [path]
    },
    // A directory whose $INDEX_ALLOCATION grows in 1-cluster pieces: the runlist moves to
    // extension records, and listing, lookups, deletes and renaming the folder keep working.
    Scenario(name: "attrlist_directory_index") {
        let path = try makeImage("attrlist_dir", size: 48 << 20)
        let volume = try openWritable(path)
        let h = try volume.create(in: MFTRef.root, name: "h", directory: true).record
        let files = try interleavedWriters(volume, in: h, names: ("A.bin", "B.bin"), chunk: 4096, size: nil)
        try volume.remove(from: h, name: "B.bin")
        _ = files
        let dir = try volume.create(in: MFTRef.root, name: "big folder", directory: true).record
        func name(_ i: Int) -> String { String(format: "%04d-", i) + String(repeating: "n", count: 200) }
        var made = 0
        for i in 0..<1500 {
            do { _ = try volume.create(in: dir, name: name(i), directory: false) }
            catch { throw TestFailure(description: "create \(i): \(error); \(describeAttributes(volume, dir))") }
            made += 1
        }
        let d = try volume.file(dir)
        try expect(d.hasAttributeList, "folder has no attribute list: \(describeAttributes(volume, dir))")
        try expect(try volume.list(d).count == made, "listing count")
        try checkOpen(volume, "after filling the folder")
        try volume.rename(from: MFTRef.root, name: "big folder", to: h, newName: String(repeating: "폴더", count: 60), replace: false)
        try checkOpen(volume, "after renaming the folder")
        for i in stride(from: 0, to: made, by: 3) { try volume.remove(from: dir, name: name(i)) }
        try checkOpen(volume, "after deleting a third")
        for i in 0..<made where i % 3 != 0 { _ = try volume.lookup(try volume.file(dir), name: name(i)) }
        return [path]
    },
    // Files Windows wrote with an attribute list: $FILE_NAME and the two $DATA fragments in one
    // extension record, nothing of them in the base record. Reading, appending, overwriting,
    // truncating, renaming, replacing and deleting must all work and leave the volume clean.
    Scenario(name: "attrlist_windows_layout_all_operations") {
        let path = try makeImage("attrlist_windows", size: 128 << 20)
        var volume = try openWritable(path)
        let dir = try volume.create(in: MFTRef.root, name: "w", directory: true).record
        var files = try interleavedWriters(volume, in: dir, names: ("win.bin", "other.bin"), chunk: 64 << 10, size: 2 << 20)
        let spare = try volume.create(in: MFTRef.root, name: "spare", directory: false).record
        try volume.remove(from: MFTRef.root, name: "spare")
        try volume.finishWriting()
        let win = files[0]
        try makeWindowsStyleAttributeList(path, file: win.record, spare: spare)
        try checkImage(path)
        volume = try openWritable(path)
        let f = try volume.file(win.record)
        try expect(f.hasAttributeList && f.extensionRecords == [spare] && f.primaryName?.nameString == "win.bin",
                   "fixture not read back: \(describeAttributes(volume, win.record))")
        try verifyFile(volume, win.record, size: win.size, "Windows-style file") { patternBytes(tag: win.tag, offset: $0, count: $1) }
        // Append past the end (the last fragment grows, then continues in new records).
        var size = win.size
        for _ in 0..<40 {
            try volume.write(record: win.record, offset: size, bytes: patternBytes(tag: win.tag, offset: size, count: 64 << 10))
            size += 64 << 10
            try volume.write(record: files[1].record, offset: files[1].size, bytes: patternBytes(tag: files[1].tag, offset: files[1].size, count: 64 << 10))
            files[1].size += 64 << 10
        }
        try verifyFile(volume, win.record, size: size, "after appending") { patternBytes(tag: win.tag, offset: $0, count: $1) }
        try checkOpen(volume, "after appending")
        // Overwrite across the fragment boundary.
        let ow = patternBytes(tag: 77, offset: 0, count: 1 << 20)
        try volume.write(record: win.record, offset: 512 << 10, bytes: ow)
        func expected(_ o: UInt64, _ n: Int) -> [UInt8] {
            var b = patternBytes(tag: win.tag, offset: o, count: n)
            let s = max(o, 512 << 10), e = min(o + UInt64(n), (512 << 10) + UInt64(ow.count))
            if s < e { b.replaceSubrange(Int(s - o)..<Int(e - o), with: ow[Int(s - (512 << 10))..<Int(e - (512 << 10))]) }
            return b
        }
        try verifyFile(volume, win.record, size: size, "after overwrite", expected: expected)
        // Truncate into the first fragment: the second fragment and later records go away.
        try volume.truncate(record: win.record, size: 300_000)
        try verifyFile(volume, win.record, size: 300_000, "after truncate", expected: expected)
        try checkOpen(volume, "after truncate")
        // Rename: its $FILE_NAME lives in the extension record.
        try volume.rename(from: dir, name: "win.bin", to: MFTRef.root, newName: "renamed from windows.bin", replace: false)
        try expect(try volume.file(win.record).fileNames.map(\.nameString) == ["renamed from windows.bin"], "rename result")
        try checkOpen(volume, "after rename")
        // Replace it by another file (the replaced file is released with its extension records).
        try volume.rename(from: dir, name: "other.bin", to: MFTRef.root, newName: "renamed from windows.bin", replace: true)
        try verifyFile(volume, files[1].record, size: files[1].size, "replacing file") { patternBytes(tag: files[1].tag, offset: $0, count: $1) }
        try checkOpen(volume, "after replace")
        try volume.remove(from: MFTRef.root, name: "renamed from windows.bin")
        try checkOpen(volume, "after delete")
        return [path]
    },
    // The checker finds broken attribute lists: an extension record pointing at another base
    // record, an orphaned extension record, a gap between runlist fragments.
    Scenario(name: "attrlist_check_reports_damage") {
        let path = try makeImage("attrlist_check", size: 64 << 20)
        var volume = try openWritable(path)
        let files = try interleavedWriters(volume, in: MFTRef.root, names: ("win.bin", "other.bin"), chunk: 64 << 10, size: 1 << 20)
        let spare = try volume.create(in: MFTRef.root, name: "spare", directory: false).record
        let spare2 = try volume.create(in: MFTRef.root, name: "spare2", directory: false).record
        try volume.remove(from: MFTRef.root, name: "spare")
        try volume.remove(from: MFTRef.root, name: "spare2")
        try volume.finishWriting()
        try makeWindowsStyleAttributeList(path, file: files[0].record, spare: spare)
        try checkImage(path)
        func problems(_ image: String) throws -> [String] {
            try NTFSVolume(device: try FileDevice(path: image, writable: false)).check()
        }
        // The extension record names the other file as its base.
        let wrongBase = try copyImage(path, "attrlist_check_base")
        try RawImage(wrongBase).editRecord(spare) { b in b.setLE64(0x20, files[1].record | 1 << 48) }
        let p1 = try problems(wrongBase)
        try expect(p1.contains { $0.contains("not its extension record") } && p1.contains { $0.contains("not in its attribute list") },
                   "wrong base reference: \(p1)")
        // An in-use extension record of the file that its list does not name.
        let orphan = try copyImage(path, "attrlist_check_orphan")
        let raw = try RawImage(orphan)
        try raw.editRecord(spare2) { b in
            b.setLE16(0x16, 1)
            b.setLE64(0x20, files[0].record | UInt64(try volume.file(files[0].record).sequence) << 48)
        }
        volume = try NTFSVolume(device: try FileDevice(path: orphan, writable: false))
        let bm = try volume.file(MFTRef.mft).attribute(.bitmap)!.runs[0].lcn!
        let at = UInt64(bm) * UInt64(volume.clusterSize) + spare2 / 8
        raw.write(at, [raw.read(at, 1)[0] | 1 << UInt8(spare2 % 8)])
        let p2 = try problems(orphan)
        try expect(p2.contains { $0.contains("record \(spare2): extension record of \(files[0].record) not in its attribute list") },
                   "orphan extension record: \(p2)")
        // A gap between the two $DATA fragments.
        let gap = try copyImage(path, "attrlist_check_gap")
        try RawImage(gap).editRecord(spare) { b in
            var p = Int(b.le16(0x14))
            var seen = 0
            while b.le32(p) != 0xFFFF_FFFF {
                if b.le32(p) == 0x80 { seen += 1; if seen == 2 { b.setLE64(p + 0x10, b.le64(p + 0x10) + 1) } }
                p += Int(b.le32(p + 4))
            }
        }
        let p3 = try problems(gap)
        try expect(p3.contains { $0.contains("does not follow") || $0.contains("has runs for") || $0.contains("fragment at VCN") }, "fragment gap: \(p3)")
        return [path]
    },
]
