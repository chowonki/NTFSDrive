import Foundation

/// A read-only consistency check (a small subset of chkdsk): cluster bitmap vs. runlists,
/// attribute lists vs. extension records and runlist fragments,
/// $MFT bitmap vs. in-use records, directory indexes vs. $FILE_NAME attributes, link counts,
/// security ids vs. $Secure.
extension NTFSVolume {
    /// Attributes in a record must be sorted by type, then name (NTFS collation; other drivers
    /// stop looking at the first attribute that sorts after the one they want), and their
    /// instance numbers must be unique within the record.
    func attributeOrderProblems(_ r: MFTRecord) -> [String] {
        var out: [String] = []
        let hs = RecordEditor(r).attributeHeaders()
        for (x, y) in zip(hs, hs.dropFirst()) {
            let wrong = x.type > y.type ||
                (x.type == y.type && compareNames(x.name, y.name) > 0 && AttrCollation.compare(x.name, y.name) > 0)
            if wrong {
                out.append("record \(r.number): attribute 0x\(String(y.type, radix: 16)) \"\(String(utf16Units: y.name))\" " +
                           "out of order after 0x\(String(x.type, radix: 16)) \"\(String(utf16Units: x.name))\"")
            }
        }
        var seen: Set<UInt16> = []
        for h in hs where !seen.insert(h.instance).inserted {
            out.append("record \(r.number): attribute instance \(h.instance) used twice")
        }
        return out
    }

    public func check() throws -> [String] {
        lock.lock(); defer { lock.unlock() }
        var problems: [String] = []
        let total = Int(boot.totalClusters)
        // One bit per cluster for "some record owns it" (128 MB for 4 TB of 4 KB clusters). Which
        // records own a cluster is looked up again only for the few clusters found wrong.
        var owned = ClusterBits(count: total)
        var doubled: [Int] = []          // clusters claimed twice (the first few)
        var doubledCount = 0
        // Records past what the runlist maps (a damaged size) would only read as zeros.
        let records = Int(min(mftData.dataSize, mappedBytes(mftData))) / recordSize
        guard let mftBm = try file(MFTRef.mft).attribute(.bitmap) else { return ["$MFT has no bitmap"] }
        let mftBits = try read(mftBm, offset: 0, count: Int(min(mftBm.size, UInt64((records + 7) / 8))))
        var names: [UInt64: [FileNameAttr]] = [:]
        var linkCounts: [UInt64: Int] = [:]
        var directories: [NTFSFile] = []
        var extensionOf: [UInt64: UInt64] = [:]      // in-use extension record → its base record
        var listed: [UInt64: UInt64] = [:]           // extension record → base whose list names it
        var securityIDs: [UInt64: UInt32] = [:]      // record → security id in its $STANDARD_INFORMATION
        var reparseTags: [UInt64: UInt32] = [:]      // file reference → its reparse tag

        for n in 0..<records {
            let bit = n / 8 < mftBits.count && mftBits[n / 8] & (1 << (n % 8)) != 0
            guard let r = try? readRecord(UInt64(n)) else {
                if bit && n >= MFTRef.firstUser { problems.append("record \(n) marked used but unreadable") }
                continue
            }
            if r.inUse != bit && n >= 16 { problems.append("record \(n): in-use \(r.inUse) but MFT bitmap \(bit)") }
            if r.inUse, r.isExtension { extensionOf[UInt64(n)] = r.baseRecord }
            if r.inUse { problems += attributeOrderProblems(r) }
            guard r.inUse, !r.isExtension else { continue }
            let f: NTFSFile
            do { f = try file(UInt64(n)) } catch { problems.append("record \(n): \(error)"); continue }
            if f.hasAttributeList {
                problems += attributeListProblems(UInt64(n))
                for e in f.extensionRecords { listed[e] = UInt64(n) }
            }
            for a in f.attributes where a.nonResident { problems += fragmentProblems(UInt64(n), a) }
            for a in f.attributes where a.nonResident {
                for run in a.runs {
                    // file() has checked that runs stay inside the volume.
                    guard let lcn = run.lcn else { continue }
                    owned.insert(Int(lcn), count: Int(run.length)) { c in
                        // $BadClus maps bad clusters on top of their former owners.
                        guard n != 8 else { return }
                        doubledCount += 1
                        if doubled.count < 20 { doubled.append(c) }
                    }
                }
                if a.dataSize > a.allocatedSize { problems.append("record \(n): data size > allocated") }
                if a.initializedSize > a.dataSize { problems.append("record \(n): initialized > data size") }
                // Overflow-checked: the run lengths come from disk.
                var clusters: Int64 = 0, overflow = false
                for r in a.runs {
                    let (sum, o) = clusters.addingReportingOverflow(r.length)
                    clusters = sum
                    overflow = overflow || o
                }
                let (bytes, o2) = UInt64(max(0, clusters)).multipliedReportingOverflow(by: UInt64(clusterSize))
                if overflow || o2 {
                    problems.append("record \(n) attr 0x\(String(a.type, radix: 16)): runs overflow")
                } else if bytes != a.allocatedSize && !a.isCompressed {
                    problems.append("record \(n) attr 0x\(String(a.type, radix: 16)): runs \(clusters) clusters, allocated \(a.allocatedSize)")
                }
                // Compressed and sparse attributes have the 0x48-byte header (with the allocated
                // size at 0x40) in their first fragment; a shorter one puts the runlist there.
                if a.flags & 0x80FF != 0, let first = a.fragments.first, first.lowestVCN == 0,
                   first.mappingPairsOffset < 0x48 || (!first.name.isEmpty && first.nameOffset < 0x48) {
                    problems.append("record \(n) attr 0x\(String(a.type, radix: 16)): compressed or sparse attribute with a short header")
                }
            }
            names[UInt64(n)] = f.fileNames
            if let si = f.standardInfo, si.count >= 0x38, si.u32(0x34) != 0 { securityIDs[UInt64(n)] = si.u32(0x34) }
            if let tag = reparseTagOf(f) { reparseTags[f.reference] = tag }
            linkCounts[UInt64(n)] = Int(f.linkCount)
            if f.isDirectory { directories.append(f) }
            let longNames = f.fileNames.filter { $0.namespace != 2 }.count
            if n >= MFTRef.firstUser && f.fileNames.isEmpty {
                problems.append("record \(n): in use but has no name (orphaned)")
            }
            if n >= MFTRef.firstUser && longNames != Int(f.linkCount) {
                problems.append("record \(n): link count \(f.linkCount), \(longNames) names")
            }
        }

        // Every extension record must be named by its base record's attribute list.
        for (e, b) in extensionOf.sorted(by: { $0.key < $1.key }) where listed[e] != b {
            problems.append("record \(e): extension record of \(b) not in its attribute list")
        }

        // Cluster bitmap, compared a chunk at a time (the cached copy is used if there is one).
        guard let bmData = try file(MFTRef.bitmap).data else { throw NTFSError.corrupt("$Bitmap") }
        let bmBytes = (total + 7) / 8
        guard bmData.size >= UInt64(bmBytes) else { throw NTFSError.corrupt("$Bitmap is \(bmData.size) bytes, needs \(bmBytes)") }
        var leaked = 0, missing = 0
        var missingFirst: [Int] = []
        let chunkBytes = 1 << 20
        var at = 0
        while at < bmBytes {
            let n = min(chunkBytes, bmBytes - at)
            let cached = bitmapCache.flatMap { $0.count >= bmBytes ? $0 : nil }
            let chunk = try cached.map { Array($0[at..<at + n]) } ?? read(bmData, offset: UInt64(at), count: n)
            guard chunk.count == n else { throw NTFSError.corrupt("$Bitmap") }
            for i in 0..<n {
                let byte = at + i
                // Bits past the last cluster don't count.
                let valid: UInt8 = byte == bmBytes - 1 && total % 8 != 0 ? UInt8((1 << (total % 8)) - 1) : 0xFF
                let used = chunk[i] & valid, own = owned.byte(byte) & valid
                if used == own { continue }
                leaked += (used & ~own).nonzeroBitCount
                let lost = own & ~used
                missing += lost.nonzeroBitCount
                for bit in 0..<8 where lost & (1 << bit) != 0 && missingFirst.count < 5 { missingFirst.append(byte * 8 + bit) }
            }
            at += n
        }
        // Owners of the clusters to report (a second pass, only when something is wrong).
        let owners = clusterOwners(Set(doubled + missingFirst), records: records)
        func ownerList(_ c: Int) -> String { (owners[c] ?? []).map(String.init).joined(separator: " and ") }
        for c in doubled { problems.append("cluster \(c) used by records \(ownerList(c))") }
        if doubledCount > doubled.count { problems.append("… \(doubledCount) clusters used by more than one record") }
        for c in missingFirst { problems.append("cluster \(c) used by \(ownerList(c)) but free in $Bitmap") }
        // The boot sector (cluster 0) belongs to $Boot; anything else unowned is a leak.
        if leaked > 0 { problems.append("\(leaked) clusters marked used but owned by nothing") }
        if missing > 5 { problems.append("… \(missing) clusters in use but free in $Bitmap") }

        // Every index entry must match a $FILE_NAME of the record it points to, and vice versa.
        var indexed: [UInt64: Int] = [:]
        for d in directories {
            let info = try indexInfo(d)
            var seen = Set<Int64>()
            var prev: [UInt16]?
            var tooDeep = false
            func walk(_ entries: [IndexEntry], depth: Int, leafDepth: inout Int?) throws {
                // Real trees are a few levels deep; a long chain of blocks is damage (and would
                // exhaust the stack).
                guard depth < Self.maxIndexDepth else {
                    if !tooDeep { problems.append("dir \(d.record): index too deep") }
                    tooDeep = true
                    return
                }
                for e in entries {
                    if let s = e.subnode {
                        guard seen.insert(s).inserted else { problems.append("dir \(d.record): index loop"); return }
                        try walk(try readIndexBlock(info, vcn: s).entries, depth: depth + 1, leafDepth: &leafDepth)
                    } else if e.isLast || true {
                        if !entries.contains(where: { $0.hasSubnode }) {
                            if let l = leafDepth, l != depth { problems.append("dir \(d.record): leaves at depths \(l) and \(depth)") }
                            leafDepth = depth
                        }
                    }
                    guard !e.isLast, let fn = FileNameAttr(e.key) else { continue }
                    if let p = prev, compareNames(p, fn.name) >= 0 {
                        problems.append("dir \(d.record): \"\(fn.nameString)\" out of order")
                    }
                    prev = fn.name
                    let rec = MFTRef.record(e.reference)
                    guard let ns = names[rec] else { problems.append("dir \(d.record): \"\(fn.nameString)\" → free record \(rec)"); continue }
                    if !ns.contains(where: { $0.name == fn.name && $0.parentRecord == d.record }) {
                        problems.append("dir \(d.record): \"\(fn.nameString)\" not a name of record \(rec)")
                    }
                    if fn.parentRecord != d.record { problems.append("dir \(d.record): \"\(fn.nameString)\" has parent \(fn.parentRecord)") }
                    indexed[rec, default: 0] += 1
                }
            }
            var leafDepth: Int?
            try walk(info.rootEntries, depth: 0, leafDepth: &leafDepth)
            if let bmAttr = info.bitmap, let alloc = info.allocation {
                let blocks = Int(min(alloc.dataSize, mappedBytes(alloc))) / info.blockSize
                let bits = try read(bmAttr, offset: 0, count: Int(min(bmAttr.size, UInt64((blocks + 7) / 8))))
                let per = Int64(max(1, info.blockSize / info.vcnSize))
                for i in 0..<blocks {
                    let marked = i >> 3 < bits.count && bits[i >> 3] & (1 << (i & 7)) != 0
                    if marked != seen.contains(Int64(i) * per) {
                        problems.append("dir \(d.record): index block \(i) bitmap \(marked), used \(!marked)")
                    }
                }
            }
        }
        // Security ids must name $Secure entries, and $Secure must be consistent.
        problems += securityProblems(usedIDs: securityIDs)
        // Reparse points must be listed in $Extend\$Reparse:$R, and only they.
        problems += reparseIndexProblems(files: reparseTags)

        for (rec, ns) in names where rec >= MFTRef.firstUser || rec == MFTRef.root {
            let expected = rec == MFTRef.root ? 1 : ns.count
            if indexed[rec, default: 0] != expected {
                problems.append("record \(rec): \(ns.count) names, \(indexed[rec, default: 0]) index entries")
            }
        }
        return problems
    }

    /// A base record's $ATTRIBUTE_LIST against the records it names: every entry points at an
    /// attribute of an extension record of this file (or of the base record), every attribute
    /// of those records has an entry, and the entries are sorted.
    private func attributeListProblems(_ n: UInt64) -> [String] {
        var out: [String] = []
        guard let base = try? readRecord(n) else { return ["record \(n): unreadable"] }
        let list: (entries: [AttrListEntry], complete: Bool)
        do {
            guard let l = try attributeList(of: RecordEditor(base)) else { return [] }
            list = l
        } catch { return ["record \(n): attribute list: \(error)"] }
        if !list.complete { out.append("record \(n): damaged attribute list entry") }
        let entries = list.entries
        for i in entries.indices.dropFirst() where attrListPrecedes(entries[i], entries[i - 1]) {
            out.append("record \(n): attribute list not sorted at entry \(i)")
            break
        }
        func key(_ type: UInt32, _ name: [UInt16], _ vcn: Int64, _ rec: UInt64, _ inst: UInt16) -> String {
            "\(type)/\(String(utf16Units: name))/\(vcn)/\(rec)/\(inst)"
        }
        var listedKeys = Set<String>()
        for e in entries { listedKeys.insert(key(e.type, e.name, e.lowestVCN, e.record, e.instance)) }
        var present = Set<String>()
        var records: [UInt64] = [n]
        for e in entries where !records.contains(e.record) { records.append(e.record) }
        for rec in records {
            guard let r = try? readRecord(rec) else { out.append("record \(n): attribute list names unreadable record \(rec)"); continue }
            if rec != n {
                guard r.inUse, r.isExtension, r.baseRecord == n else {
                    out.append("record \(n): attribute list names record \(rec), which is not its extension record")
                    continue
                }
                if let e = entries.first(where: { $0.record == rec }), MFTRef.sequence(e.reference) != r.sequence {
                    out.append("record \(n): attribute list has sequence \(MFTRef.sequence(e.reference)) for record \(rec) (\(r.sequence))")
                }
            }
            for h in RecordEditor(r).attributeHeaders() where h.type != AttrType.attributeList.rawValue {
                let k = key(h.type, h.name, h.lowestVCN, rec, h.instance)
                present.insert(k)
                if !listedKeys.contains(k) {
                    out.append("record \(n): attribute 0x\(String(h.type, radix: 16)) in record \(rec) missing from its attribute list")
                }
            }
        }
        for e in entries where !present.contains(key(e.type, e.name, e.lowestVCN, e.record, e.instance)) {
            out.append("record \(n): attribute list entry 0x\(String(e.type, radix: 16)) (VCN \(e.lowestVCN)) has no attribute in record \(e.record)")
        }
        return out
    }

    /// The fragments of a non-resident attribute must cover its VCNs once, in order: the first
    /// starts at 0, each starts where the previous one ended, each one's runs cover exactly its
    /// VCN range, and the last ends with the allocation.
    private func fragmentProblems(_ n: UInt64, _ a: Attribute) -> [String] {
        let what = "record \(n) attr 0x\(String(a.type, radix: 16))"
        let frags = a.fragments
        guard let first = frags.first else { return [] }
        if a.allocatedSize == 0 && a.runs.isEmpty { return [] }
        var out: [String] = []
        if first.lowestVCN != 0 { out.append("\(what): first fragment starts at VCN \(first.lowestVCN)") }
        for (i, f) in frags.enumerated() {
            let covered = f.runs.reduce(Int64(0)) { $0 + $1.length }
            // Wrapping arithmetic: the VCNs come from disk and may be anything.
            if covered != f.highestVCN &- f.lowestVCN &+ 1 {
                out.append("\(what): fragment VCN \(f.lowestVCN)-\(f.highestVCN) has runs for \(covered) clusters")
            }
            if i > 0, f.lowestVCN != frags[i - 1].highestVCN &+ 1 {
                out.append("\(what): fragment at VCN \(f.lowestVCN) does not follow VCN \(frags[i - 1].highestVCN)")
            }
        }
        let cs = UInt64(clusterSize)
        if !a.isCompressed, let last = frags.last,
           a.allocatedSize % cs != 0 || last.highestVCN &+ 1 != Int64(a.allocatedSize / cs) {
            out.append("\(what): fragments end at VCN \(last.highestVCN), allocated \(a.allocatedSize)")
        }
        return out
    }

    /// Bytes covered by a (validated) runlist.
    private func mappedBytes(_ a: Attribute) -> UInt64 {
        UInt64(a.runs.map { $0.vcn + $0.length }.max() ?? 0) * UInt64(clusterSize)
    }

    /// The records whose runlists include each of `clusters`.
    private func clusterOwners(_ clusters: Set<Int>, records: Int) -> [Int: [Int]] {
        guard !clusters.isEmpty else { return [:] }
        var out: [Int: [Int]] = [:]
        for n in 0..<records {
            guard let r = try? readRecord(UInt64(n)), r.inUse, !r.isExtension, let f = try? file(UInt64(n)) else { continue }
            for a in f.attributes where a.nonResident {
                for run in a.runs {
                    guard let lcn = run.lcn else { continue }
                    for c in clusters where c >= Int(lcn) && c < Int(lcn + run.length) { out[c, default: []].append(n) }
                }
            }
        }
        return out
    }
}

/// One bit per cluster.
struct ClusterBits {
    private var words: [UInt64]

    init(count: Int) { words = [UInt64](repeating: 0, count: (count + 63) / 64) }

    /// Sets clusters start..<start+count, calling `alreadySet` for each that was set before.
    mutating func insert(_ start: Int, count: Int, alreadySet: (Int) -> Void) {
        var c = start
        let end = start + count
        while c < end {
            let w = c >> 6, first = c & 63
            let n = min(64 - first, end - c)
            let mask = n == 64 ? UInt64.max : ((UInt64(1) << UInt64(n)) - 1) << UInt64(first)
            var dup = words[w] & mask
            while dup != 0 {
                alreadySet(w << 6 + dup.trailingZeroBitCount)
                dup &= dup - 1
            }
            words[w] |= mask
            c += n
        }
    }

    /// Byte `i` of the bit map (clusters 8i … 8i+7, least significant bit first).
    func byte(_ i: Int) -> UInt8 { UInt8(truncatingIfNeeded: words[i >> 3] >> UInt64((i & 7) * 8)) }
}
