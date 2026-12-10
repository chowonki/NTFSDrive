import Foundation

/// A read-only consistency check (a small subset of chkdsk): cluster bitmap vs. runlists,
/// $MFT bitmap vs. in-use records, directory indexes vs. $FILE_NAME attributes, link counts.
extension NTFSVolume {
    public func check() throws -> [String] {
        lock.lock(); defer { lock.unlock() }
        var problems: [String] = []
        let total = Int(boot.totalClusters)
        // Owning record + 1 per cluster (0 = none): 4 bytes a cluster keeps big disks affordable.
        var owner = [UInt32](repeating: 0, count: total)
        let records = Int(mftData.dataSize) / recordSize
        guard let mftBm = try file(MFTRef.mft).attribute(.bitmap) else { return ["$MFT has no bitmap"] }
        let mftBits = try read(mftBm, offset: 0, count: Int(mftBm.size))
        var names: [UInt64: [FileNameAttr]] = [:]
        var linkCounts: [UInt64: Int] = [:]
        var directories: [NTFSFile] = []

        for n in 0..<records {
            let bit = n / 8 < mftBits.count && mftBits[n / 8] & (1 << (n % 8)) != 0
            guard let r = try? readRecord(UInt64(n)) else {
                if bit && n >= MFTRef.firstUser { problems.append("record \(n) marked used but unreadable") }
                continue
            }
            if r.inUse != bit && n >= 16 { problems.append("record \(n): in-use \(r.inUse) but MFT bitmap \(bit)") }
            guard r.inUse, r.baseRecord == 0 else { continue }
            let f: NTFSFile
            do { f = try file(UInt64(n)) } catch { problems.append("record \(n): \(error)"); continue }
            for a in f.attributes where a.nonResident {
                for run in a.runs {
                    guard let lcn = run.lcn else { continue }
                    for c in Int(lcn)..<Int(lcn + run.length) {
                        guard c < total else { problems.append("record \(n): cluster \(c) beyond volume"); break }
                        if owner[c] != 0, n != 8 { problems.append("cluster \(c) used by records \(owner[c] - 1) and \(n)") }
                        owner[c] = UInt32(truncatingIfNeeded: n + 1)
                    }
                }
                if a.dataSize > a.allocatedSize { problems.append("record \(n): data size > allocated") }
                if a.initializedSize > a.dataSize { problems.append("record \(n): initialized > data size") }
                let clusters = a.runs.reduce(Int64(0)) { $0 + $1.length }
                if UInt64(clusters) * UInt64(clusterSize) != a.allocatedSize && !a.isCompressed {
                    problems.append("record \(n) attr 0x\(String(a.type, radix: 16)): runs \(clusters) clusters, allocated \(a.allocatedSize)")
                }
            }
            names[UInt64(n)] = f.fileNames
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

        // Cluster bitmap.
        let bm = try bitmap()
        var leaked = 0, missing = 0
        for c in 0..<total {
            let used = bm[c >> 3] & (1 << (c & 7)) != 0
            if used && owner[c] == 0 { leaked += 1 }
            if !used && owner[c] != 0 { missing += 1; if missing <= 5 { problems.append("cluster \(c) used by \(owner[c] - 1) but free in $Bitmap") } }
        }
        // The boot sector (cluster 0) belongs to $Boot; anything else unowned is a leak.
        if leaked > 0 { problems.append("\(leaked) clusters marked used but owned by nothing") }
        if missing > 5 { problems.append("… \(missing) clusters in use but free in $Bitmap") }

        // Every index entry must match a $FILE_NAME of the record it points to, and vice versa.
        var indexed: [UInt64: Int] = [:]
        for d in directories {
            let info = try indexInfo(d)
            var seen = Set<Int64>()
            var prev: [UInt16]?
            func walk(_ entries: [IndexEntry], depth: Int, leafDepth: inout Int?) throws {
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
                let bits = try read(bmAttr, offset: 0, count: Int(bmAttr.size))
                let blocks = Int(alloc.dataSize) / info.blockSize
                let per = Int64(max(1, info.blockSize / info.vcnSize))
                for i in 0..<blocks {
                    let marked = bits[i >> 3] & (1 << (i & 7)) != 0
                    if marked != seen.contains(Int64(i) * per) {
                        problems.append("dir \(d.record): index block \(i) bitmap \(marked), used \(!marked)")
                    }
                }
            }
        }
        for (rec, ns) in names where rec >= MFTRef.firstUser || rec == MFTRef.root {
            let expected = rec == MFTRef.root ? 1 : ns.count
            if indexed[rec, default: 0] != expected {
                problems.append("record \(rec): \(ns.count) names, \(indexed[rec, default: 0]) index entries")
            }
        }
        return problems
    }
}
