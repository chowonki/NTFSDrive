import Foundation

/// A read-only consistency check (a small subset of chkdsk): cluster bitmap vs. runlists,
/// attribute lists vs. extension records and runlist fragments,
/// $MFT bitmap vs. in-use records, directory indexes vs. $FILE_NAME attributes, link counts,
/// security ids vs. $Secure.
///
/// Every rule here is one that volumes formatted and long used by Windows keep (a finding
/// refuses "쓰기 다시 허용"), so each is held against what Windows, ntfs-3g and Linux ntfs3
/// write and accept:
///  - the link count in a record header is the number of the file's $FILE_NAME attributes,
///    DOS (8.3) names included (ntfs3 compares exactly that; ntfs-3g counts per name);
///  - a directory index has one entry per $FILE_NAME, the DOS ones too;
///  - $MFT's records 16…23 are kept for its own extension records: their bitmap bits are
///    set while the records are free; records past $MFT's initialized size were never written;
///  - attribute list entries are sorted by type, name and lowest VCN only;
///  - a single-fragment attribute may carry 0 as its highest VCN (old NT versions);
///  - a DOS name pairs with a Win32 name in the same directory, and other Win32 names may
///    stand beside them (ntfs-3g with windows_names makes hard links that way);
///  - $MFTMirr may differ from $MFT in the $LogFile sequence number of a record;
///  - a cluster listed in $BadClus:$Bad may still be mapped by one other record (the writer
///    keeps such clusters marked used and never hands them out, see `freeClusters`).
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
        // file() opens one list, so a second list is visible only in the raw header walk.
        if hs.filter({ $0.type == AttrType.attributeList.rawValue }).count > 1 {
            out.append("record \(r.number): duplicate $ATTRIBUTE_LIST")
        }
        return out
    }

    /// Everything the check found: structural problems first, then the harmless leaks.
    public func check() throws -> [String] {
        let r = try checkReport()
        return r.problems + r.leaks
    }

    /// The check, with its findings split by what they mean for writing (see `CheckReport`).
    public func checkReport() throws -> CheckReport {
        lock.lock(); defer { lock.unlock() }
        var problems: [String] = []
        // Space or records that nothing uses but that are still marked used: see `CheckReport`.
        var leaks: [String] = []
        var notes: [String] = []
        let total = Int(boot.totalClusters)
        // One bit per cluster for "some record owns it" (128 MB for 4 TB of 4 KB clusters). Which
        // records own a cluster is looked up again only for the few clusters found wrong.
        var owned = ClusterBits(count: total)
        var doubled: [Int] = []          // clusters claimed twice (the first few)
        var doubledCount = 0
        // Records past what the runlist maps (a damaged size) would only read as zeros.
        let records = Int(min(mftData.dataSize, mappedBytes(mftData))) / recordSize
        // Windows extends $MFT ahead of use: the records past its initialized size have never
        // been written (whatever the clusters held before is still there) and are all free.
        let initialized = Int(min(mftData.dataSize, mftData.initializedSize, mappedBytes(mftData))) / recordSize
        if !mftSizesValid { problems.append("$MFT has invalid record boundaries") }
        guard let mftBm = try file(MFTRef.mft).attribute(.bitmap) else { return CheckReport(problems: ["$MFT has no bitmap"], leaks: []) }
        if !mftBitmapCoversInitialized(mftBm) { problems.append("$MFT bitmap too short for initialized records") }
        let volumeInfo = try file(MFTRef.volume).attribute(.volumeInformation)
        if volumeInfo?.nonResident != false || (volumeInfo?.value.count ?? 0) < 12 {
            problems.append("$Volume has missing or invalid $VOLUME_INFORMATION")
        }
        // Count ordinary owners first. $BadClus:$Bad reserves space and may overlap one
        // ordinary owner, but must never hide a collision between two ordinary owners.
        var badRuns: [Run]?
        // What a directory entry's copies should say: record → modification time, data size.
        var current: [UInt64: (modified: UInt64, size: UInt64?)] = [:]
        var stale = Set<UInt64>()
        let mftBits = try read(mftBm, offset: 0, count: Int(min(mftBm.size, UInt64((records + 7) / 8))))
        var names: [UInt64: [FileNameAttr]] = [:]
        var sequences: [UInt64: UInt16] = [:]
        var directories: [NTFSFile] = []
        var extensionOf: [UInt64: UInt64] = [:]      // in-use extension record → its base record
        var listed: [UInt64: UInt64] = [:]           // extension record → base whose list names it
        var securityIDs: [UInt64: UInt32] = [:]      // record → security id in its $STANDARD_INFORMATION
        var reparseTags: [UInt64: UInt32] = [:]      // file reference → its reparse tag

        for n in 0..<records {
            let bit = n / 8 < mftBits.count && mftBits[n / 8] & (1 << (n % 8)) != 0
            if n >= initialized {
                guard bit else { continue }
                // NTFS Drive 1.0 and 1.1 handed such records out without raising the
                // initialized size: a record of that kind (in use, carrying its own number) is
                // a file, read as one (`readRecord`) and checked like any other. Windows does
                // not see it until the initialized size covers it, which the first change and
                // `restoreWriteAccess` put right (`repairMFTInitializedSize`). Anything else
                // marked used there is damage.
                guard (try? readRecord(UInt64(n))) != nil else {
                    problems.append("record \(n): marked used but beyond the initialized part of $MFT")
                    continue
                }
                notes.append("record \(n): in use beyond the initialized part of $MFT (left by NTFS Drive 1.0/1.1; the initialized size is raised with the next change)")
            }
            guard let r = try? readRecord(UInt64(n)) else {
                if bit && n >= MFTRef.firstUser { problems.append("record \(n) marked used but unreadable") }
                continue
            }
            // Records 16…23 are reserved for $MFT's own extension records: Windows keeps their
            // bits set whether they are in use or not.
            if r.inUse != bit && n >= 16 && (r.inUse || n >= MFTRef.firstUser) {
                // A free record whose bit is set is only a record that can't be handed out; an
                // in-use record without its bit would be handed out again.
                let text = "record \(n): in-use \(r.inUse) but MFT bitmap \(bit)"
                if r.inUse { problems.append(text) } else { leaks.append(text) }
            }
            if r.inUse, r.isExtension { extensionOf[UInt64(n)] = r.baseRecord }
            if r.inUse { problems += attributeOrderProblems(r) }
            guard r.inUse, !r.isExtension else { continue }
            let f: NTFSFile
            do { f = try file(UInt64(n)) } catch { problems.append("record \(n): \(error)"); continue }
            if f.hasAttributeList {
                problems += attributeListProblems(UInt64(n), leaks: &leaks)
                for e in f.extensionRecords { listed[e] = UInt64(n) }
            }
            // Check logical attributes after merging their non-resident fragments and
            // excluding unlisted remnants. Hard links legitimately repeat $FILE_NAME.
            var seenAttributes: [UInt32: Set<[UInt16]>] = [:]
            for a in f.attributes where a.type != AttrType.fileName.rawValue {
                if !seenAttributes[a.type, default: []].insert(a.name).inserted {
                    problems.append("record \(n): duplicate attribute 0x\(String(a.type, radix: 16)) \"\(a.nameString)\"")
                }
            }
            for a in f.attributes where a.nonResident { problems += fragmentProblems(UInt64(n), a) }
            for a in f.attributes where a.nonResident {
                let badStream = a.isBadClusterStream
                if badStream { badRuns = a.runs }
                for run in a.runs where !badStream {
                    // file() has checked that runs stay inside the volume.
                    guard let lcn = run.lcn else { continue }
                    owned.insert(Int(lcn), count: Int(run.length)) { c in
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
                // A sparse attribute's total-allocated field counts exactly the clusters its
                // runs hold, and its holes need the sparse flag to be legal.
                if a.isSparse, !a.isCompressed, !overflow, !o2, let first = a.fragments.first, first.lowestVCN == 0,
                   let stored = first.compressedSize, stored != UInt64(a.allocatedClusters) * UInt64(clusterSize) {
                    problems.append("record \(n) attr 0x\(String(a.type, radix: 16)): sparse attribute holds \(a.allocatedClusters) clusters, total allocated says \(stored)")
                }
                // A compressed attribute: the same count in its total-allocated field, a
                // runlist that ends with the allocation (whole compression units, or a last
                // unit that stops short), and in every unit the clusters before the hole.
                if a.isCompressed, a.compressionUnit > 0, a.compressionUnit <= 8, !overflow, !o2 {
                    let what = "record \(n) attr 0x\(String(a.type, radix: 16))"
                    if let first = a.fragments.first, first.lowestVCN == 0, let stored = first.compressedSize,
                       stored != UInt64(a.allocatedClusters) * UInt64(clusterSize) {
                        problems.append("\(what): compressed attribute holds \(a.allocatedClusters) clusters, total allocated says \(stored)")
                    }
                    let unit = Int64(1) << Int64(a.compressionUnit)
                    let unitBytes = UInt64(unit) * UInt64(clusterSize)
                    if a.allocatedSize % UInt64(clusterSize) != 0 || (bytes + unitBytes - 1) / unitBytes != (a.allocatedSize + unitBytes - 1) / unitBytes {
                        problems.append("\(what): compressed runs \(clusters) clusters, allocated \(a.allocatedSize)")
                    }
                    var afterHole = false
                    for r in a.runs {
                        if r.lcn != nil, afterHole, r.vcn % unit != 0 {
                            problems.append("\(what): compression unit at VCN \(r.vcn / unit * unit) has clusters after a hole")
                            break
                        }
                        afterHole = r.lcn == nil
                    }
                }
                // ($BadClus:$Bad is one big hole without the flag, as Windows formats it.)
                if !badStream, a.flags & 0x80FF == 0, a.runs.contains(where: { $0.lcn == nil }) {
                    problems.append("record \(n) attr 0x\(String(a.type, radix: 16)): holes in an attribute that is not sparse")
                }
            }
            let parsed = f.fileNames
            names[UInt64(n)] = parsed
            if n >= MFTRef.firstUser, let si = f.standardInfo, si.count >= 0x10 {
                current[UInt64(n)] = (si.u64(8), f.isDirectory ? nil : f.data?.size)
            }
            if let si = f.standardInfo, si.count >= 0x38, si.u32(0x34) != 0 { securityIDs[UInt64(n)] = si.u32(0x34) }
            if let tag = reparseTagOf(f) { reparseTags[f.reference] = tag }
            sequences[UInt64(n)] = f.sequence
            if f.isDirectory { directories.append(f) }
            // Links as user space counts them; the header counts every $FILE_NAME.
            let longNames = parsed.filter { $0.namespace != 2 }.count
            let allNames = f.attributes.filter { $0.type == AttrType.fileName.rawValue }.count
            // fileNames skips values it cannot decode. Such names still count in the
            // header, but must not disappear from both sides of the index check.
            if allNames != parsed.count || parsed.contains(where: { $0.name.isEmpty || $0.namespace > 3 }) {
                problems.append("record \(n): malformed $FILE_NAME")
            }
            if n >= MFTRef.firstUser && allNames == 0 {
                // A file deleted while it was still open keeps its record and clusters without
                // a name (link count 0) until it is closed; when the session is interrupted it
                // stays like that. Nothing refers to it and its space stays marked used.
                // The same record with link count 1 is what is left of a file whose count was
                // one too high (see below) when its last name went: NTFS Drive 1.0 and 1.1
                // left it when a file with a DOS name was deleted (or replaced by a rename)
                // while open, and a driver that frees a record only at count 0 (ntfs-3g) leaves
                // it when it deletes a file those versions had renamed. A higher count on a
                // record without names is nothing any of them leaves.
                if f.linkCount <= 1 {
                    leaks.append("record \(n): in use but has no name (orphaned)" + (f.linkCount == 0 ? "" : ", link count \(f.linkCount)"))
                } else {
                    problems.append("record \(n): in use but has no name (orphaned), link count \(f.linkCount)")
                }
            } else if n >= MFTRef.firstUser && allNames != Int(f.linkCount) {
                // The header's link count is the number of $FILE_NAME attributes, the DOS (8.3)
                // names included: a file with a Win32 name and a separate DOS name has 2.
                let text = "record \(n): link count \(f.linkCount), \(allNames) names"
                // A count too low lets another driver free the record under names that are
                // left. A count one too high frees nothing early: at worst the record stays
                // behind, nameless, when another driver removes its last name (ntfs3 calls it a
                // minor error and corrects it when it reads the record). NTFS Drive 1.0 and
                // 1.1 left exactly that whenever a DOS name went with its Win32 name and the
                // file lived on: renamed or moved by its long name, or that name removed or
                // replaced while a hard link stayed. Only a count exactly one too high is
                // taken that way.
                if Int(f.linkCount) == allNames + 1 {
                    leaks.append(text + " (one too many; the record would only outlive its names)")
                } else {
                    problems.append(text)
                }
            }
            // Hard links: at most 1024, none for directories, at most one DOS (8.3) name, and
            // that one beside a Win32 name in the same directory.
            if n >= MFTRef.firstUser {
                if longNames > Self.maximumLinkCount { problems.append("record \(n): \(longNames) names (over the limit)") }
                if f.isDirectory && longNames > 1 { problems.append("record \(n): directory with \(longNames) names") }
                let aliases = parsed.filter { $0.namespace == 2 }
                if aliases.count > 1 { problems.append("record \(n): \(aliases.count) DOS names") }
                for alias in aliases {
                    let partners = parsed.filter({ $0.namespace == 1 && $0.parentRecord == alias.parentRecord }).count
                    if partners == 0 {
                        problems.append("record \(n): DOS name \"\(alias.nameString)\" without a Win32 name beside it")
                    } else if partners > 1 {
                        // Hard links in the Win32 namespace next to the pair (ntfs-3g makes
                        // them): legal, the alias then goes with the last Win32 name there.
                        notes.append("record \(n): DOS name \"\(alias.nameString)\" beside \(partners) Win32 names")
                    }
                }
            }
        }

        if !directories.contains(where: { $0.record == MFTRef.root }) {
            problems.append("record \(MFTRef.root): missing or unreadable root directory")
        }

        // Every extension record must be named by its base record's attribute list. One that
        // isn't is read by nobody (attributes are found through the list): a record that can't
        // be handed out, what an interrupted session leaves between writing a new extension
        // record and the list naming it, or between unlisting one and freeing it. Its clusters
        // count for nobody here; those it took are still marked used.
        for (e, b) in extensionOf.sorted(by: { $0.key < $1.key }) where listed[e] != b {
            leaks.append("record \(e): extension record of \(b) not in its attribute list")
        }

        if let badRuns {
            for run in badRuns {
                if let lcn = run.lcn { owned.insert(Int(lcn), count: Int(run.length)) { _ in } }
            }
        } else {
            problems.append("record 8: missing or unreadable $BadClus:$Bad")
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
        if leaked > 0 { leaks.append("\(leaked) clusters marked used but owned by nothing") }
        if missing > 5 { problems.append("… \(missing) clusters in use but free in $Bitmap") }

        // Every index entry must match a $FILE_NAME of the record it points to, and vice versa.
        var indexed: [UInt64: Int] = [:]
        for d in directories {
          // One directory that can't be read is a finding; the others are still checked.
          do {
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
                    } else {
                        if !entries.contains(where: { $0.hasSubnode }) {
                            if let l = leafDepth, l != depth { problems.append("dir \(d.record): leaves at depths \(l) and \(depth)") }
                            leafDepth = depth
                        }
                    }
                    guard !e.isLast else { continue }
                    guard let fn = FileNameAttr(e.key), !fn.name.isEmpty, fn.namespace <= 3 else {
                        problems.append("dir \(d.record): malformed $FILE_NAME in index for record \(MFTRef.record(e.reference))")
                        continue
                    }
                    if let p = prev, compareNames(p, fn.name) >= 0 {
                        problems.append("dir \(d.record): \"\(fn.nameString)\" out of order")
                    }
                    prev = fn.name
                    let rec = MFTRef.record(e.reference)
                    guard let ns = names[rec] else { problems.append("dir \(d.record): \"\(fn.nameString)\" → free record \(rec)"); continue }
                    if let stored = ns.first(where: { $0.name == fn.name && $0.parentRecord == d.record }) {
                        // An alias and its Win32 partner have different removal rules.
                        // Ordinary names without an alias use the namespace in the record.
                        if stored.namespace != fn.namespace &&
                            (fn.namespace == 2 || ns.contains(where: { $0.namespace == 2 && $0.parentRecord == d.record })) {
                            problems.append("dir \(d.record): \"\(fn.nameString)\" has namespace \(fn.namespace) in index, \(stored.namespace) in record \(rec)")
                        }
                    } else {
                        problems.append("dir \(d.record): \"\(fn.nameString)\" not a name of record \(rec)")
                    }
                    // A hard link's entry must name the file that is there now, not an earlier
                    // user of the record.
                    if let seq = sequences[rec], MFTRef.sequence(e.reference) != seq {
                        problems.append("dir \(d.record): \"\(fn.nameString)\" has sequence \(MFTRef.sequence(e.reference)) for record \(rec) (\(seq))")
                    }
                    if fn.parentRecord != d.record { problems.append("dir \(d.record): \"\(fn.nameString)\" has parent \(fn.parentRecord)") }
                    indexed[rec, default: 0] += 1
                    // The entry's copies of the size and the modification time (what Windows
                    // lists the directory from) against the record: not damage, see `CheckReport`.
                    if let now = current[rec], fn.modified != now.modified || (now.size != nil && fn.dataSize != now.size) {
                        stale.insert(rec)
                    }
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
                        let text = "dir \(d.record): index block \(i) bitmap \(marked), used \(!marked)"
                        // A block marked used that the tree doesn't reach is only a block that
                        // can't be handed out (the ordered write-back marks a new block before
                        // linking it, and unlinks one before giving it back); a block in use
                        // but free in the bitmap would be handed out again.
                        if marked { leaks.append(text) } else { problems.append(text) }
                    }
                }
            }
          } catch {
            problems.append("dir \(d.record): \(error)")
          }
        }
        // Security ids must name $Secure entries, and $Secure must be consistent.
        problems += securityProblems(usedIDs: securityIDs, leaks: &leaks)
        // Reparse points must be listed in $Extend\$Reparse:$R, and only they.
        problems += reparseIndexProblems(files: reparseTags, leaks: &leaks)

        for (rec, ns) in names where rec >= MFTRef.firstUser || rec == MFTRef.root {
            let expected = rec == MFTRef.root ? 1 : ns.count
            let found = indexed[rec, default: 0]
            if found != expected {
                let text = "record \(rec): \(ns.count) names, \(found) index entries"
                // Fewer entries than names (every entry that is there matching a name, which
                // the walk above holds as a problem otherwise): a name no directory lists. The
                // file is unreachable by that name but intact, its link count counts the name,
                // so the record is never freed while it is referenced. This is what an
                // interrupted session leaves between writing a record and the index entry
                // naming it (or between removing an entry and freeing its record); chkdsk puts
                // such a file back into the directory its name gives (or into found.000).
                if found < expected {
                    leaks.append(text + " (a name no directory lists)")
                } else {
                    problems.append(text)
                }
            }
        }
        let mirror = mirrorProblems()
        problems += mirror.problems
        leaks += mirror.stale.map { "record \($0): $MFTMirr copy is out of date" }
        return CheckReport(problems: problems, leaks: leaks, staleEntries: stale.sorted(), notes: notes, staleMirror: mirror.stale)
    }

    /// $MFTMirr holds a copy of the first records of $MFT (what a repair starts from when $MFT's
    /// own start is unreadable): the used part of each copy must equal the record.
    /// A copy that is a readable record but differs from $MFT's (`stale`) is what an
    /// interrupted session leaves between writing a record and its copy (the two can't be
    /// written as one): $MFT's record is the one that counts, and `restoreWriteAccess`
    /// rewrites the copy. A copy that can't be read is damage.
    private func mirrorProblems() -> (problems: [String], stale: [UInt64]) {
        guard let mirror = try? file(MFTRef.mftMirr), let d = mirror.data, d.nonResident else { return (["$MFTMirr has no data"], []) }
        var out: [String] = []
        var stale: [UInt64] = []
        for n in 0..<min(4, Int(d.dataSize) / recordSize) {
            let at = UInt64(n * recordSize)
            guard var a = try? readNonResident(mftData, offset: at, count: recordSize),
                  var b = try? readNonResident(d, offset: at, count: recordSize), a.count == recordSize, b.count == recordSize,
                  (try? Fixup.apply(&a)) != nil, (try? Fixup.apply(&b)) != nil else {
                out.append("record \(n): $MFT or its copy in $MFTMirr is unreadable")
                continue
            }
            // The update sequence number is rewritten on every write and may differ; so may
            // the $LogFile sequence number (a position in the journal, not structure).
            let usa = Int(a.u16(4))
            if usa + 2 <= recordSize, Int(b.u16(4)) == usa { a.put16(usa, 0); b.put16(usa, 0) }
            a.put64(8, 0); b.put64(8, 0)
            let used = min(recordSize, max(0x30, Int(a.u32(0x18))))
            if a[0..<used] == b[0..<used] { continue }
            // $Volume's two copies are written one after the other, so an interruption between
            // them leaves the dirty flag set in one and clear in the other. That is not damage:
            // $MFT's copy is the one that counts, and the next write of the flag (also the one
            // that clears it) brings them together again.
            if n == MFTRef.volume, Self.clearingDirtyFlag(a, used: used) == Self.clearingDirtyFlag(b, used: used) { continue }
            // An interruption between writing $MFT's copy and $MFTMirr's leaves an older state
            // of the record in the mirror; a write of NTFS Drive changes only some attributes
            // of these records (the mapping of $MFT's $DATA and $BITMAP, the volume
            // label), so the copies may differ there and nowhere else.
            if Self.olderStateOfSameRecord(n, a, b) {
                stale.append(UInt64(n))
            } else {
                out.append("record \(n): $MFTMirr differs from $MFT")
            }
        }
        return (out, stale)
    }

    /// Whether `b` ($MFTMirr's copy of record `n`) can be an earlier state of `a` ($MFT's)
    /// as an interrupted write of NTFS Drive leaves it: the same header (but for the bytes in
    /// use and the next attribute instance), every attribute readable, and differences only in
    /// the attributes such a write changes.
    private static func olderStateOfSameRecord(_ n: Int, _ a: [UInt8], _ b: [UInt8]) -> Bool {
        let ra = MFTRecord(number: UInt64(n), bytes: a), rb = MFTRecord(number: UInt64(n), bytes: b)
        guard ra.isValid, rb.isValid, ra.inUse, rb.inUse else { return false }
        for i in 0..<0x30 where !(0x18..<0x1C).contains(i) && !(0x28..<0x2A).contains(i) && a[i] != b[i] { return false }
        let changing: Set<UInt32> = n == MFTRef.mft ? [0x80, 0xB0]
            : n == MFTRef.volume ? [0x60] : []
        guard let xa = try? ra.attributes(), let xb = try? rb.attributes() else { return false }
        func fixed(_ r: [UInt8], _ x: [AttrRecord]) -> [[UInt8]] {
            x.filter { !changing.contains($0.type) }.map { Array(r[$0.offset..<$0.offset + $0.length]) }
        }
        return fixed(a, xa) == fixed(b, xb)
    }

    /// The used part of a $Volume record with the dirty flag of $VOLUME_INFORMATION cleared
    /// (as it is when the attribute can't be found).
    private static func clearingDirtyFlag(_ record: [UInt8], used: Int) -> [UInt8] {
        var r = Array(record[0..<used])
        guard Int(record.u32(0x18)) <= record.count else { return r }
        let ed = RecordEditor(MFTRecord(number: MFTRef.volume, bytes: record))
        if let p = ed.find(AttrType.volumeInformation.rawValue), p + 0x18 <= used, record[p + 8] == 0 {
            let at = p + Int(record.u16(p + 0x14)) + 10
            if Int(record.u32(p + 0x10)) >= 12, at + 2 <= used { r[at] &= ~0x01 }
        }
        return r
    }

    /// A base record's $ATTRIBUTE_LIST against the records it names: every entry points at an
    /// attribute of an extension record of this file (or of the base record), every attribute
    /// of those records has an entry, and the entries are sorted.
    private func attributeListProblems(_ n: UInt64, leaks: inout [String]) -> [String] {
        var out: [String] = []
        guard let base = try? readRecord(n) else { return ["record \(n): unreadable"] }
        let list: (entries: [AttrListEntry], complete: Bool)
        do {
            guard let l = try attributeList(of: RecordEditor(base)) else { return [] }
            list = l
        } catch { return ["record \(n): attribute list: \(error)"] }
        if !list.complete { out.append("record \(n): damaged attribute list entry") }
        let entries = list.entries
        // Sorted by type, name and lowest VCN (what lookups rely on). Entries equal in all three
        // (a file's $FILE_NAMEs) stand in any order: Windows keeps them as they were added.
        func precedes(_ x: AttrListEntry, _ y: AttrListEntry) -> Bool {
            if x.type != y.type { return x.type < y.type }
            if x.name != y.name { return compareNames(x.name, y.name) < 0 && AttrCollation.compare(x.name, y.name) < 0 }
            return x.lowestVCN < y.lowestVCN
        }
        for i in entries.indices.dropFirst() where precedes(entries[i], entries[i - 1]) {
            out.append("record \(n): attribute list not sorted at entry \(i)")
            break
        }
        func key(_ type: UInt32, _ name: [UInt16], _ vcn: Int64, _ rec: UInt64, _ inst: UInt16) -> String {
            "\(type)/\(String(utf16Units: name))/\(vcn)/\(rec)/\(inst)"
        }
        var listedKeys = Set<String>()
        for e in entries where !listedKeys.insert(key(e.type, e.name, e.lowestVCN, e.record, e.instance)).inserted {
            out.append("record \(n): duplicate attribute list entry for record \(e.record) instance \(e.instance)")
        }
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
                    let text = "record \(n): attribute 0x\(String(h.type, radix: 16)) in record \(rec) missing from its attribute list"
                    // In an extension record: an attribute nobody reads (attributes are found
                    // through the list), as an interrupted session leaves it between writing it
                    // there and listing it, or unlisting it and taking it out. Clusters it maps
                    // are not counted for the file, and stay marked used. In the base record,
                    // which carries the list, it is damage.
                    if rec != n { leaks.append(text) } else { out.append(text) }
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
        // An attribute in one piece may have 0 as its highest VCN whatever its length (old NT
        // versions left it unset; the Linux drivers read 0 as "a single fragment"). Its runs
        // are still held against the allocated size by the caller.
        if frags.count == 1, first.lowestVCN == 0, first.highestVCN == 0 { return out }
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

/// What `NTFSVolume.checkReport` found.
public struct CheckReport: Sendable {
    /// Structural damage: metadata that contradicts itself (a cluster with two owners or in use
    /// but free in $Bitmap, an index entry without its file, a wrong link count …). Writing to
    /// such a volume can destroy data.
    public var problems: [String]
    /// Harmless leftovers: clusters or MFT records marked used that nothing uses, files
    /// that were deleted while open and never released (no name, link count 0), files
    /// whose link count is one more than their names (the record would at worst stay behind
    /// when its last name goes) and what is left of those when it went (no name, link count 1). They only keep space from being used until chkdsk reclaims
    /// it; every structure still agrees with the others in the direction that matters (nothing
    /// in use is marked free or about to be freed), so they do not make writing unsafe.
    public var leaks: [String]
    /// Files (record numbers) with a directory entry whose copy of the size or modification
    /// time differs from the file's record. The record is what counts, and nothing is unsafe
    /// about such an entry; Windows lists directories from the copies, though, so the file
    /// shows there with its old size or time. An interrupted session leaves the files it
    /// changed after its last sync point like this (`finishWriting` refreshes the copies);
    /// Windows leaves the other names of a hard-linked file like this itself.
    /// `restoreWriteAccess` brings them up to date.
    public var staleEntries: [UInt64] = []
    /// Things worth knowing that are neither damage nor a leak: states the format allows and
    /// other drivers write, which Windows itself does not produce, and files NTFS Drive 1.0
    /// and 1.1 created past $MFT's initialized size (intact and read like any other;
    /// `restoreWriteAccess` and the first change raise the initialized size over them).
    public var notes: [String] = []
    /// Records (of the first four) whose copy in $MFTMirr is an older state of the record: what
    /// an interrupted session leaves between the two writes. `restoreWriteAccess` rewrites them.
    public var staleMirror: [UInt64] = []

    public var isClean: Bool { problems.isEmpty }

    /// What kind of finding a line is: the line without what differs from one file to the
    /// next. Decimal numbers become "N" and quoted names "…"; hexadecimal values (attribute
    /// types, reparse tags) stay, since they tell kinds apart.
    public static func kind(of line: String) -> String {
        var out = ""
        let c = Array(line)
        var i = 0
        func isHex(_ ch: Character) -> Bool { ch.isASCII && ch.isHexDigit }
        func isDigit(_ ch: Character) -> Bool { ch.isASCII && ch.isNumber }
        while i < c.count {
            if c[i] == "\"", let end = c[(i + 1)...].firstIndex(of: "\"") {
                out += "\"…\""
                i = end + 1
            } else if c[i] == "0", i + 2 < c.count, c[i + 1] == "x", isHex(c[i + 2]) {
                var j = i + 2
                while j < c.count, isHex(c[j]) { j += 1 }
                out += String(c[i..<j])
                i = j
            } else if isDigit(c[i]) {
                while i < c.count, isDigit(c[i]) { i += 1 }
                out += "N"
            } else {
                out.append(c[i])
                i += 1
            }
        }
        return out
    }

    /// Findings grouped by kind, the most frequent first (equally frequent ones in the order
    /// they were found).
    public static func kinds(_ lines: [String]) -> [(kind: String, count: Int)] {
        var counts: [String: Int] = [:]
        var order: [String] = []
        for l in lines {
            let k = kind(of: l)
            if counts[k] == nil { order.append(k) }
            counts[k, default: 0] += 1
        }
        let first = Dictionary(uniqueKeysWithValues: order.enumerated().map { ($1, $0) })
        return order.sorted { (counts[$0]!, -first[$0]!) > (counts[$1]!, -first[$1]!) }.map { ($0, counts[$0]!) }
    }

    /// The structural problems by kind.
    public var problemKinds: [(kind: String, count: Int)] { Self.kinds(problems) }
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
