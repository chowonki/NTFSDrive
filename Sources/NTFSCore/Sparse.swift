import Foundation

/// Sparse files: a $DATA attribute with the sparse flag, whose runlist has holes (runs without
/// clusters) that read as zeros. Its header is the long (0x48-byte) form: the allocated size at
/// 0x28 covers the whole runlist, holes included, and the field at 0x40 counts the clusters that
/// really exist (`storeNonResident` derives it from the runs each time it stores them).
///
/// Writing follows what Windows does with such a file:
/// - a write gives clusters to exactly the holes it touches (whole clusters; the parts of a new
///   cluster the write leaves out are zeros), and the rest of the file stays as it was;
/// - growing the file (a write past the end, or a longer size) adds a hole, not clusters;
/// - shrinking frees the clusters past the new end;
/// - bytes between the initialized size and a later write are zeroed only where clusters
///   exist (holes already read as zeros);
/// - writing zeros does not make holes. Holes come from `punchHole` only.
extension NTFSVolume {
    /// The most clusters a sparse attribute may span (NTFS counts a volume's clusters in 32 bits).
    private static let sparseSpanLimit: Int64 = 0xFFFF_FFFF

    /// The file's size on disk: a sparse file's holes don't count.
    func sizeOnDisk(_ d: Attribute) -> UInt64 {
        guard d.nonResident else { return UInt64(align8(d.value.count)) }
        if d.isSparse || d.isCompressed { return UInt64(d.allocatedClusters) * UInt64(clusterSize) }
        return d.allocatedSize
    }

    /// Clusters the runlist of sparse attribute `a` spans for `bytes` bytes of data: whole
    /// clusters, and whole compression units when the attribute carries a unit (the allocated
    /// size of such an attribute is kept on a unit boundary).
    private func sparseSpan(_ a: Attribute, bytes: UInt64) throws -> Int64 {
        let cs = UInt64(clusterSize)
        guard bytes <= UInt64(Self.sparseSpanLimit) * cs else { throw NTFSError.invalidArgument("file size") }
        var n = Int64((bytes + cs - 1) / cs)
        if a.compressionUnit > 0 {
            let unit = Int64(1) << Int64(a.compressionUnit)
            n = (n + unit - 1) / unit * unit
        }
        return n
    }

    /// Runs renumbered from VCN 0 with neighbours merged (hole with hole, data with the data
    /// that follows it on disk).
    static func tidyRuns(_ runs: [Run]) -> [Run] {
        var out: [Run] = []
        var vcn: Int64 = 0
        for r in runs where r.length > 0 {
            if let last = out.last {
                let joins: Bool
                switch (last.lcn, r.lcn) {
                case (nil, nil): joins = true
                case (let a?, let b?): joins = a + last.length == b
                default: joins = false
                }
                if joins { out[out.count - 1].length += r.length; vcn += r.length; continue }
            }
            out.append(Run(vcn: vcn, length: r.length, lcn: r.lcn))
            vcn += r.length
        }
        return out
    }

    /// The part of `runs` inside VCNs `lo..<hi` (runs cut at the borders).
    static func sliceRuns(_ runs: [Run], _ lo: Int64, _ hi: Int64) -> [Run] {
        var out: [Run] = []
        for r in runs {
            let s = max(r.vcn, lo), e = min(r.vcn + r.length, hi)
            if e > s { out.append(Run(vcn: s, length: e - s, lcn: r.lcn.map { $0 + (s - r.vcn) })) }
        }
        return out
    }

    private static func spanOf(_ runs: [Run]) -> Int64 { runs.last.map { $0.vcn + $0.length } ?? 0 }

    /// The attribute with `runs` as its runlist (tidied) and the allocated size that goes with it.
    private func withRuns(_ a: Attribute, _ runs: [Run]) -> Attribute {
        var b = a
        b.runs = Self.tidyRuns(runs)
        b.allocatedSize = UInt64(Self.spanOf(b.runs)) * UInt64(clusterSize)
        return b
    }

    // MARK: Writing

    /// Writes `bytes` at `offset` of the sparse attribute `d` (of the file `d.owner`), giving
    /// clusters to the holes written and growing the file with a hole when the write ends past
    /// its end. When there is no room for the new clusters (or for the longer runlist) nothing
    /// changes.
    func writeSparse(_ d: Attribute, offset: UInt64, bytes: [UInt8]) throws {
        let cs = UInt64(clusterSize)
        let end = offset + UInt64(bytes.count)
        let firstVCN = Int64(offset / cs), endVCN = Int64((end + cs - 1) / cs)
        guard endVCN <= Self.sparseSpanLimit else { throw NTFSError.invalidArgument("file offset") }
        var a = d
        a.runs = Self.tidyRuns(d.runs)
        let oldSpan = Self.spanOf(a.runs)
        let newSize = max(d.dataSize, end)
        let span = max(oldSpan, try sparseSpan(a, bytes: newSize))
        if span > oldSpan { a.runs.append(Run(vcn: oldSpan, length: span - oldSpan, lcn: nil)) }
        let holes = Self.sliceRuns(a.runs, firstVCN, endVCN).filter { $0.lcn == nil }

        if !holes.isEmpty || span != oldSpan || newSize != d.dataSize {
            a = try undoable { () throws -> Attribute in
                var runs = a.runs
                for hole in holes {
                    // Next to the data before the hole when that is free, so runs join up.
                    let before = runs.last { $0.vcn + $0.length <= hole.vcn && $0.lcn != nil }
                    var fresh = try allocateClusters(Int(hole.length), hint: before.map { $0.lcn! + $0.length })
                    var vcn = hole.vcn
                    for i in fresh.indices { fresh[i].vcn = vcn; vcn += fresh[i].length }
                    // The new clusters get their contents before the file refers to them: the
                    // written bytes, zeros around them.
                    for r in fresh {
                        let from = UInt64(r.vcn) * cs, to = UInt64(r.vcn + r.length) * cs
                        var buf = [UInt8](repeating: 0, count: Int(to - from))
                        let s = max(from, offset), e = min(to, end)
                        if e > s { buf.replaceSubrange(Int(s - from)..<Int(e - from), with: bytes[Int(s - offset)..<Int(e - offset)]) }
                        try dev.write(at: UInt64(r.lcn!) * cs, bytes: buf, undo: false)
                    }
                    runs = Self.sliceRuns(runs, 0, hole.vcn) + fresh + Self.sliceRuns(runs, hole.vcn + hole.length, Int64.max)
                }
                var b = withRuns(a, runs)
                b.dataSize = newSize
                return try storeNonResident(b)
            }
        }

        // Clusters the file already had: the bytes go straight in.
        var p = 0
        for e in extents(d, offset: offset, count: bytes.count) {
            if let disk = e.disk { try dev.write(at: disk, bytes: Array(bytes[p..<p + e.length])) }
            p += e.length
        }
        // Between the old initialized end and the write: zeros where there are clusters.
        if offset > d.initializedSize { try zeroAllocated(a, from: d.initializedSize, to: offset) }
        if end > a.initializedSize {
            a.initializedSize = end
            try storeNonResident(a)
        }
    }

    /// Writes zeros over the clusters `a` has in `from..<to` (holes are left alone).
    private func zeroAllocated(_ a: Attribute, from: UInt64, to: UInt64) throws {
        let step: UInt64 = 1 << 30
        let zeros = [UInt8](repeating: 0, count: 1 << 20)
        var pos = from
        while pos < to {
            // In pieces, so a huge hole doesn't need its length as an Int count of bytes at once.
            let n = min(step, to - pos)
            for e in extents(a, offset: pos, count: Int(n)) {
                guard var disk = e.disk else { continue }
                var left = e.length
                while left > 0 {
                    let k = min(left, zeros.count)
                    try dev.write(at: disk, bytes: k == zeros.count ? zeros : Array(zeros[0..<k]))
                    disk += UInt64(k)
                    left -= k
                }
            }
            pos += n
        }
    }

    // MARK: Size

    /// Sets the size of the sparse attribute `d`: a longer file ends in a hole, a shorter one
    /// gives back the clusters past its new end.
    func resizeSparse(_ d: Attribute, size: UInt64) throws {
        let cs = UInt64(clusterSize)
        var runs = Self.tidyRuns(d.runs)
        var toFree: [Run] = []
        if size < d.dataSize {
            let keep = Int64((size + cs - 1) / cs)
            toFree = Self.sliceRuns(runs, keep, Int64.max).filter { $0.lcn != nil }
            runs = Self.sliceRuns(runs, 0, keep)
        }
        let have = Self.spanOf(runs)
        let span = size < d.dataSize ? try sparseSpan(d, bytes: size) : max(have, try sparseSpan(d, bytes: size))
        if span > have { runs.append(Run(vcn: have, length: span - have, lcn: nil)) }
        var a = withRuns(d, runs)
        a.dataSize = size
        a.initializedSize = min(d.initializedSize, size)
        try undoable {
            _ = try storeNonResident(a)
            // Inside the same change: a failure to free puts the old runlist back too.
            try freeClusters(toFree)
        }
    }

    // MARK: Making a file sparse, making holes

    /// Marks the file's data sparse (what FSCTL_SET_SPARSE does in Windows): its $DATA gets the
    /// sparse flag and the long header, and the file the sparse attribute bit. Nothing is
    /// deallocated; holes come from `punchHole` or from growing the file.
    public func setSparse(record: UInt64, sequence: UInt16? = nil) throws {
        lock.lock(); defer { lock.unlock() }
        let f = try live(record, sequence)
        try beginWriting()
        var d = try dataAttr(f)
        try undoable {
            if !d.isSparse {
                if d.nonResident {
                    d.flags |= 0x8000
                    d.runs = Self.tidyRuns(d.runs)
                    try storeNonResident(d)
                } else {
                    let frag = d.fragments[0]
                    var ed = RecordEditor(try readRecord(frag.record))
                    var flags = [UInt8].zeros(2)
                    flags.put16(0, d.flags | 0x8000)
                    ed.b.replaceSubrange(frag.offset + 12..<frag.offset + 14, with: flags)
                    try writeRecord(ed.record)
                }
            }
            try patchStandardInfo(record) { v in v.put32(0x20, v.u32(0x20) | FileAttr.sparse) }
        }
    }

    /// Makes `offset ..< offset + length` of a sparse file read as zeros (FSCTL_SET_ZERO_DATA):
    /// whole clusters in the range are given back and become a hole, the partial clusters at
    /// its edges are zeroed. The file's size does not change; the range is cut at its end.
    public func punchHole(record: UInt64, sequence: UInt16? = nil, offset: UInt64, length: UInt64) throws {
        lock.lock(); defer { lock.unlock() }
        let f = try live(record, sequence)
        try beginWriting()
        let d = try dataAttr(f)
        if d.isCompressed, d.nonResident {
            // Whole compression units in the range become holes, the units at its edges are
            // stored afresh with zeros (Windows does this for compressed files, sparse or not).
            let (sum, overflow) = offset.addingReportingOverflow(length)
            let end = min(d.dataSize, overflow ? UInt64.max : sum)
            guard offset < end else { return }
            try rewriteCompressed(d, size: d.dataSize, zero: offset..<end)
            return try markModified(record)
        }
        guard d.isSparse || d.isCompressed else { throw NTFSError.unsupported("holes in a file that is neither sparse nor compressed") }
        guard d.nonResident else {
            // Resident data has no clusters to give back: plain zeros.
            let to = Int(min(UInt64(d.value.count), offset.addingReportingOverflow(length).overflow ? UInt64.max : offset + length))
            guard Int(min(offset, UInt64(d.value.count))) < to else { return }
            var v = d.value
            for i in Int(offset)..<to { v[i] = 0 }
            let frag = d.fragments[0]
            var ed = RecordEditor(try readRecord(frag.record))
            try ed.setResidentValue(at: frag.offset, v)
            try writeRecord(ed.record)
            return try markModified(record)
        }
        let cs = UInt64(clusterSize)
        let (sum, overflow) = offset.addingReportingOverflow(length)
        let end = min(d.dataSize, overflow ? UInt64.max : sum)
        guard offset < end else { return }
        var runs = Self.tidyRuns(d.runs)
        // Whole clusters inside the range; a range reaching the end of the data takes the
        // rest of the last cluster (and anything allocated beyond it) too.
        let lo = Int64((offset + cs - 1) / cs)
        let hi = end == d.dataSize ? max(Self.spanOf(runs), Int64((end + cs - 1) / cs)) : Int64(end / cs)
        // The edges, zeroed in place where they hold initialized data.
        let limit = min(end, d.initializedSize)
        if lo < hi {
            if offset < min(limit, UInt64(lo) * cs) { try zeroAllocated(d, from: offset, to: min(limit, UInt64(lo) * cs)) }
            if UInt64(hi) * cs < limit { try zeroAllocated(d, from: UInt64(hi) * cs, to: limit) }
            let toFree = Self.sliceRuns(runs, lo, hi).filter { $0.lcn != nil }
            if !toFree.isEmpty {
                runs = Self.sliceRuns(runs, 0, lo) + [Run(vcn: lo, length: hi - lo, lcn: nil)] + Self.sliceRuns(runs, hi, Int64.max)
                let a = withRuns(d, runs)
                try undoable {
                    _ = try storeNonResident(a)
                    try freeClusters(toFree)
                }
            }
        } else if offset < limit {
            try zeroAllocated(d, from: offset, to: limit)
        }
        try markModified(record)
    }
}
