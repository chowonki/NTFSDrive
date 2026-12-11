import Foundation

/// NTFS-compressed files (LZNT1): a $DATA attribute with the compressed flag, cut into
/// compression units of 16 clusters. Each unit is stored on its own, in one of three ways:
/// - no clusters at all (a hole): the unit is all zeros;
/// - all 16 clusters: the unit's bytes as they are (it did not get at least a cluster smaller);
/// - N < 16 clusters followed by a hole for the other 16 - N: LZNT1 data that expands to the unit.
/// The header is the long (0x48-byte) form: the allocated size at 0x28 covers whole units, holes
/// included, and the field at 0x40 counts the clusters that really exist.
///
/// A change never touches a unit in place. The units it reaches are expanded, changed,
/// compressed again and written to new clusters; then the runlist is switched over and the old
/// clusters are freed, all in one undoable step. Without room for the new clusters (or for the
/// longer runlist) the file stays exactly as it was.
///
/// After every change made here the initialized size equals the data size (what lies between
/// the old initialized size and a later write becomes holes or zeros in a rewritten unit).
extension NTFSVolume {
    /// Whether this engine writes compressed data on the volume: Windows compresses only with
    /// clusters of 4096 bytes or less.
    var compressionSupported: Bool { clusterSize <= 4096 }

    /// Refuses compressed attributes this engine does not rewrite (anything but the 16-cluster
    /// units Windows makes).
    func checkCompressedWritable(_ d: Attribute) throws {
        guard d.isCompressed, d.nonResident else { return }
        guard d.compressionUnit == 4, compressionSupported else {
            throw NTFSError.unsupported("writing a compressed file with compression unit \(d.compressionUnit), cluster size \(clusterSize)")
        }
    }

    /// The part of `runs` (sorted by VCN) inside VCNs `lo..<hi`, cut at the borders.
    static func runsInside(_ runs: [Run], _ lo: Int64, _ hi: Int64) -> [Run] {
        var a = 0, b = runs.count
        while a < b {
            let m = (a + b) / 2
            if runs[m].vcn + runs[m].length <= lo { a = m + 1 } else { b = m }
        }
        var out: [Run] = []
        while a < runs.count, runs[a].vcn < hi {
            let r = runs[a]
            let s = max(r.vcn, lo), e = min(r.vcn + r.length, hi)
            if e > s { out.append(Run(vcn: s, length: e - s, lcn: r.lcn.map { $0 + (s - r.vcn) })) }
            a += 1
        }
        return out
    }

    /// The bytes of compression unit `unit` of `a`, expanded (whatever the sizes say: the
    /// caller cuts at the data and initialized sizes).
    func compressedUnitData(_ a: Attribute, unit: Int64) throws -> [UInt8] {
        let unitClusters = Int64(1) << Int64(a.compressionUnit)
        let cs = UInt64(clusterSize)
        let unitBytes = Int(unitClusters) * clusterSize
        let piece = Self.runsInside(a.runs, unit * unitClusters, (unit + 1) * unitClusters)
        let stored = piece.filter { $0.lcn != nil }
        guard !stored.isEmpty else { return [UInt8](repeating: 0, count: unitBytes) }
        var raw = [UInt8]()
        raw.reserveCapacity(unitBytes)
        for r in stored { raw += try dev.read(at: UInt64(r.lcn!) * cs, count: Int(r.length) * clusterSize) }
        // A hole inside the unit marks it compressed. Without one the clusters hold the bytes
        // themselves (the file's last unit may then stop short of 16 clusters).
        if piece.contains(where: { $0.lcn == nil }) { return LZNT1.decompress(raw, outputSize: unitBytes) }
        if raw.count < unitBytes { raw += [UInt8](repeating: 0, count: unitBytes - raw.count) }
        return raw
    }

    /// How one unit is stored: the bytes for its clusters (none for a hole).
    func encodeCompressionUnit(_ content: [UInt8], used: Int) -> [UInt8] {
        let cs = clusterSize
        if !content.contains(where: { $0 != 0 }) { return [] }
        // Whole chunks up to the end of the data; the rest of the unit expands to zeros.
        let chunked = min(content.count, (used + LZNT1.chunkSize - 1) / LZNT1.chunkSize * LZNT1.chunkSize)
        var packed = LZNT1.compress(chunked == content.count ? content : Array(content[0..<chunked]))
        let clusters = (packed.count + cs - 1) / cs
        // Not even one cluster saved: stored as it is.
        if clusters * cs >= content.count { return content }
        packed += [UInt8](repeating: 0, count: clusters * cs - packed.count)
        return packed
    }

    private static func span(_ runs: [Run]) -> Int64 { runs.last.map { $0.vcn + $0.length } ?? 0 }

    /// The one way a compressed attribute changes. Afterwards it is `newSize` bytes long, with
    /// - `write`: those bytes at that offset,
    /// - `zero`: that byte range reading as zeros (whole units in it become holes),
    /// - `units`: those units stored afresh (compressed again),
    /// and everything past the old initialized size that was not written reading as zeros.
    /// Clusters past the new end are freed.
    ///
    /// `tidyEnd: false` is for shrinking on a full volume: nothing is stored afresh, so no new
    /// clusters are needed; the unit holding the new end keeps its clusters and the initialized
    /// size marks where its real data stops.
    func rewriteCompressed(_ d: Attribute, size newSize: UInt64, write: (offset: UInt64, bytes: [UInt8])? = nil,
                           zero: Range<UInt64>? = nil, units forced: Range<Int64>? = nil, tidyEnd: Bool = true) throws {
        try checkCompressedWritable(d)
        let cs = UInt64(clusterSize)
        let unitClusters: Int64 = 16
        let unitBytes = UInt64(unitClusters) * cs
        guard newSize <= UInt64(0xFFFF_FFF0) * cs else { throw NTFSError.invalidArgument("file size") }
        var source = d
        source.runs = Self.tidyRuns(d.runs)
        let oldSpan = Self.span(source.runs)
        let oldValid = min(d.initializedSize, d.dataSize)
        let valid = min(oldValid, newSize)
        let unitCount = Int64((newSize + unitBytes - 1) / unitBytes)
        let newSpan = unitCount * unitClusters

        // Byte ranges that must read as zeros afterwards.
        var zeros: [Range<UInt64>] = []
        if tidyEnd, valid < newSize { zeros.append(valid..<newSize) }
        if let z = zero, z.lowerBound < min(z.upperBound, newSize) { zeros.append(z.lowerBound..<min(z.upperBound, newSize)) }
        let written: Range<UInt64>? = write.map { $0.offset..<$0.offset + UInt64($0.bytes.count) }
        let writtenUnits: Range<Int64> = written.map { Int64($0.lowerBound / unitBytes)..<Int64(($0.upperBound + unitBytes - 1) / unitBytes) } ?? 0..<0

        // Units to store afresh, and runs of whole units that simply become holes.
        var redo = Set<Int64>(writtenUnits)
        var holes: [Range<Int64>] = []
        for z in zeros {
            let lo = Int64((z.lowerBound + unitBytes - 1) / unitBytes)
            let hi = z.upperBound >= newSize ? unitCount : Int64(z.upperBound / unitBytes)
            if lo < hi { holes.append(lo..<hi) }
            if z.lowerBound % unitBytes != 0 { redo.insert(Int64(z.lowerBound / unitBytes)) }
            if z.upperBound % unitBytes != 0, z.upperBound < newSize { redo.insert(Int64(z.upperBound / unitBytes)) }
        }
        if let f = forced { for u in f.clamped(to: 0..<unitCount) { redo.insert(u) } }
        if tidyEnd {
            // Shorter: the unit with the new end drops what lies past it.
            if newSize < d.dataSize, newSize % unitBytes != 0 { redo.insert(Int64(newSize / unitBytes)) }
            // A last unit that stops short of 16 clusters without a hole (uncompressed, as
            // Windows may leave it) is stored afresh, so the runlist can end on a unit boundary.
            if oldSpan % unitClusters != 0 { redo.insert(oldSpan / unitClusters) }
        }
        redo = redo.filter { u in u < unitCount && (writtenUnits.contains(u) || !holes.contains { $0.contains(u) }) }

        /// Whether all of `r` lies inside one of the zero ranges.
        func isZeroed(_ r: Range<UInt64>) -> Bool { zeros.contains { $0.lowerBound <= r.lowerBound && r.upperBound <= $0.upperBound } }

        // The new contents of each unit stored afresh, already in its stored form.
        var stored: [(unit: Int64, bytes: [UInt8])] = []
        for u in redo.sorted() {
            let start = UInt64(u) * unitBytes
            let end = start + unitBytes
            let dataEnd = min(end, newSize)
            var content: [UInt8]
            if let w = written, w.lowerBound <= start, dataEnd <= w.upperBound {
                content = [UInt8](repeating: 0, count: Int(unitBytes))
            } else if start >= oldValid || isZeroed(start..<dataEnd) {
                content = [UInt8](repeating: 0, count: Int(unitBytes))
            } else {
                content = try compressedUnitData(source, unit: u)
                // Past the old initialized size and past the new end there is nothing.
                let keep = Int(min(oldValid, dataEnd) - start)
                if keep < content.count { for i in keep..<content.count { content[i] = 0 } }
                for z in zeros {
                    let s = max(z.lowerBound, start), e = min(z.upperBound, end)
                    if s < e { for i in Int(s - start)..<Int(e - start) { content[i] = 0 } }
                }
            }
            if let w = written, let bytes = write?.bytes {
                let s = max(w.lowerBound, start), e = min(w.upperBound, end)
                if s < e {
                    content.replaceSubrange(Int(s - start)..<Int(e - start), with: bytes[Int(s - w.lowerBound)..<Int(e - w.lowerBound)])
                }
            }
            stored.append((u, encodeCompressionUnit(content, used: Int(dataEnd - start))))
        }

        try undoable {
            var runs = source.runs
            var toFree: [Run] = []
            // 1. Cut at the new end; with a tidy end the runlist then reaches it in whole units.
            if oldSpan > newSpan {
                toFree += Self.runsInside(runs, newSpan, Int64.max).filter { $0.lcn != nil }
                runs = Self.runsInside(runs, 0, newSpan)
            }
            if tidyEnd, Self.span(runs) < newSpan { runs.append(Run(vcn: Self.span(runs), length: newSpan - Self.span(runs), lcn: nil)) }
            /// Puts `piece` in place of VCNs `lo..<hi`, noting the clusters that leave the file.
            func replace(_ lo: Int64, _ hi: Int64, with piece: [Run]) {
                toFree += Self.runsInside(runs, lo, hi).filter { $0.lcn != nil }
                runs = Self.runsInside(runs, 0, lo) + piece + Self.runsInside(runs, hi, Int64.max)
            }
            // 2. Whole units that read as zeros.
            for h in holes {
                let lo = h.lowerBound * unitClusters, hi = min(h.upperBound * unitClusters, Self.span(runs))
                if lo < hi, Self.runsInside(runs, lo, hi).contains(where: { $0.lcn != nil }) {
                    replace(lo, hi, with: [Run(vcn: lo, length: hi - lo, lcn: nil)])
                }
            }
            // 3. The units stored afresh: new clusters for all of them at once (next to the data
            // before the first, when that is free), filled before the file refers to them.
            let need = stored.reduce(0) { $0 + $1.bytes.count / clusterSize }
            if need > 0 {
                let firstVCN = stored[0].unit * unitClusters
                let before = Self.runsInside(runs, max(0, firstVCN - 4 * unitClusters), firstVCN).last { $0.lcn != nil }
                var fresh = try allocateClusters(need, hint: before.map { $0.lcn! + $0.length })
                fresh.reverse()
                for s in stored where !s.bytes.isEmpty {
                    var left = Int64(s.bytes.count / clusterSize)
                    var vcn = s.unit * unitClusters
                    var piece: [Run] = []
                    var p = 0
                    while left > 0 {
                        var r = fresh.removeLast()
                        if r.length > left {
                            fresh.append(Run(vcn: 0, length: r.length - left, lcn: r.lcn! + left))
                            r.length = left
                        }
                        let n = Int(r.length) * clusterSize
                        try dev.write(at: UInt64(r.lcn!) * cs, bytes: Array(s.bytes[p..<p + n]), undo: false)
                        p += n
                        piece.append(Run(vcn: vcn, length: r.length, lcn: r.lcn))
                        vcn += r.length
                        left -= r.length
                    }
                    let unitEnd = (s.unit + 1) * unitClusters
                    if vcn < unitEnd { piece.append(Run(vcn: vcn, length: unitEnd - vcn, lcn: nil)) }
                    replace(s.unit * unitClusters, unitEnd, with: piece)
                }
            }
            for s in stored where s.bytes.isEmpty {
                let lo = s.unit * unitClusters
                replace(lo, lo + unitClusters, with: [Run(vcn: lo, length: unitClusters, lcn: nil)])
            }

            var b = source
            b.runs = Self.tidyRuns(runs)
            b.allocatedSize = UInt64(Self.span(b.runs)) * cs
            b.dataSize = newSize
            b.initializedSize = tidyEnd ? newSize : valid
            try storeNonResident(b)
            // Last, inside the same change: until here the old clusters still hold the old data.
            try freeClusters(toFree)
        }
    }

    // MARK: Writing, sizing

    /// Writes `bytes` at `offset` of the compressed attribute `d`, a few megabytes at a time:
    /// each piece is one change of its own (it needs free room for its units only while it is
    /// made). A failure leaves the pieces before it written and the rest of the file as it was.
    func writeCompressed(record: UInt64, _ d: Attribute, offset: UInt64, bytes: [UInt8]) throws {
        let unitBytes = UInt64(16 * clusterSize)
        let step = 64 * unitBytes
        var a = d
        var p = 0
        while p < bytes.count {
            let at = offset + UInt64(p)
            // Pieces end on unit boundaries, so no unit is stored twice.
            let n = Int(min(UInt64(bytes.count - p), (at / step + 1) * step - at))
            let piece = p == 0 && n == bytes.count ? bytes : Array(bytes[p..<p + n])
            try rewriteCompressed(a, size: max(a.dataSize, at + UInt64(n)), write: (at, piece))
            p += n
            if p < bytes.count {
                guard let next = try file(record).data else { throw NTFSError.corrupt("file without $DATA") }
                a = next
            }
        }
    }

    /// Sets the size of the compressed attribute `d`. A longer file ends in a hole. A shorter one
    /// gives back the clusters past its new end, and the unit holding the new end is stored
    /// afresh without what was cut off; on a volume too full for that it keeps its clusters.
    func resizeCompressed(_ d: Attribute, size: UInt64) throws {
        do {
            try rewriteCompressed(d, size: size)
        } catch NTFSError.noSpace where size < d.dataSize {
            try rewriteCompressed(d, size: size, tidyEnd: false)
        }
    }

    // MARK: Making a file compressed

    /// Marks the file's data compressed (what FSCTL_SET_COMPRESSION does in Windows): its $DATA
    /// gets the compressed flag, and the file the compressed attribute bit. Data already in
    /// clusters is compressed unit by unit, unless `recompress` is false: then the clusters stay
    /// as they are (every unit uncompressed, the last one possibly short), which is a valid
    /// layout too. New data written later is compressed either way.
    public func setCompressed(record: UInt64, sequence: UInt16? = nil, recompress: Bool = true) throws {
        lock.lock(); defer { lock.unlock() }
        let f = try live(record, sequence)
        try beginWriting()
        guard compressionSupported else { throw NTFSError.unsupported("compression with clusters of \(clusterSize) bytes") }
        var d = try dataAttr(f)
        guard !d.isCompressed else { return }
        if d.nonResident {
            guard d.compressionUnit == 0 || d.compressionUnit == 4 else { throw NTFSError.unsupported("compression unit \(d.compressionUnit)") }
            // A sparse file's holes need not follow the 16-cluster units. With the flag set, a
            // unit holding clusters and a hole would be read as LZNT1 data, so such units get
            // all their clusters first.
            d = try fillPartialUnits(d)
        }
        try undoable {
            if d.nonResident {
                d.flags |= 0x0001
                d.compressionUnit = 4
                d.runs = Self.tidyRuns(d.runs)
                try storeNonResident(d)
            } else {
                let frag = d.fragments[0]
                var ed = RecordEditor(try readRecord(frag.record))
                var flags = [UInt8].zeros(2)
                flags.put16(0, d.flags | 0x0001)
                ed.b.replaceSubrange(frag.offset + 12..<frag.offset + 14, with: flags)
                try writeRecord(ed.record)
            }
            try patchStandardInfo(record) { v in v.put32(0x20, v.u32(0x20) | FileAttr.compressed) }
        }
        guard d.nonResident, recompress else { return }
        // Unit by unit, some megabytes per step. A step that fails leaves a valid file (the
        // units done compressed, the rest not). Units filled above shrink again here.
        let unitBytes = UInt64(16 * clusterSize)
        let units = Int64((d.dataSize + unitBytes - 1) / unitBytes)
        var u: Int64 = 0
        while u < units {
            guard let cur = try file(record).data else { throw NTFSError.corrupt("file without $DATA") }
            let to = min(units, u + 64)
            try rewriteCompressed(cur, size: cur.dataSize, units: u..<to)
            u = to
        }
    }

    /// Gives clusters (zeros) to every hole that shares a 16-cluster unit with data, so each
    /// unit of the sparse attribute `d0` is either all clusters or all hole: the one layout that
    /// reads the same with and without the compressed flag. The file's contents and sizes stay
    /// as they are. Done some megabytes per step; without room for a step (noSpace) the file is
    /// left valid, with the holes filled so far.
    private func fillPartialUnits(_ d0: Attribute) throws -> Attribute {
        let unit: Int64 = 16
        var d = d0
        d.runs = Self.tidyRuns(d0.runs)
        let end = Self.span(d.runs)
        // The parts of holes inside units that also hold data (tidy runs: a hole's neighbours
        // are data).
        var pieces: [(lo: Int64, hi: Int64)] = []
        for r in d.runs where r.lcn == nil {
            let s = r.vcn, e = r.vcn + r.length
            let headEnd = min(e, (s + unit - 1) / unit * unit)
            if s % unit != 0 { pieces.append((s, headEnd)) }
            let tailStart = max(e / unit * unit, s % unit != 0 ? headEnd : s)
            if e % unit != 0, e < end, tailStart < e { pieces.append((tailStart, e)) }
        }
        guard !pieces.isEmpty else { return d }
        let cs = UInt64(clusterSize)
        let zeros = [UInt8](repeating: 0, count: Int(unit) * clusterSize)
        var i = 0
        while i < pieces.count {
            var batch: [(lo: Int64, hi: Int64)] = []
            var clusters: Int64 = 0
            while i < pieces.count, clusters < 4096 {
                batch.append(pieces[i])
                clusters += pieces[i].hi - pieces[i].lo
                i += 1
            }
            d = try undoable { () throws -> Attribute in
                var runs: [Run] = []
                var pos: Int64 = 0
                for p in batch {
                    let before = Self.runsInside(d.runs, max(0, p.lo - unit), p.lo).last { $0.lcn != nil }
                    var fresh = try allocateClusters(Int(p.hi - p.lo), hint: before.map { $0.lcn! + $0.length })
                    var vcn = p.lo
                    for k in fresh.indices {
                        fresh[k].vcn = vcn
                        vcn += fresh[k].length
                        // Zeros, before the file refers to the clusters.
                        try dev.write(at: UInt64(fresh[k].lcn!) * cs, bytes: Array(zeros[0..<Int(fresh[k].length) * clusterSize]), undo: false)
                    }
                    runs += Self.runsInside(d.runs, pos, p.lo) + fresh
                    pos = p.hi
                }
                runs += Self.runsInside(d.runs, pos, Int64.max)
                var b = d
                b.runs = Self.tidyRuns(runs)
                var stored = try storeNonResident(b)
                stored.runs = Self.tidyRuns(stored.runs)
                return stored
            }
        }
        return d
    }
}
