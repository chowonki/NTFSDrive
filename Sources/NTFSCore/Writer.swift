import Foundation

extension NTFSVolume {
    // MARK: - Write safety

    /// Why the volume can only be mounted read-only (nil = writable).
    public func readOnlyReason() -> String? {
        if !dev.device.isWritable { return "device is read-only" }
        if isDirty { return "the volume was not cleanly unmounted (run chkdsk in Windows)" }
        if hibernated() { return "Windows is hibernated or used Fast Startup — shut Windows down fully" }
        if let r = logFileProblem() { return r }
        return nil
    }

    private func hibernated() -> Bool {
        guard let root = try? file(MFTRef.root), let e = try? lookup(root, name: "hiberfil.sys"),
              let f = try? file(e.record), let d = f.data, d.size >= 4,
              let head = try? read(d, offset: 0, count: 4) else { return false }
        let tag = String(decoding: head, as: UTF8.self).lowercased()
        return tag == "hibr" || tag == "wake"
    }

    /// $LogFile must be clean (all transactions committed) or already reset. There are two
    /// restart pages; the one with the newer current LSN is authoritative.
    private func logFileProblem() -> String? {
        guard let f = try? file(MFTRef.logFile), let d = f.data,
              let first = try? read(d, offset: 0, count: 4096) else { return "cannot read $LogFile" }
        if first.allSatisfy({ $0 == 0xFF }) { return nil }   // already reset (empty log)
        // System page size lives in the restart page header (0x10); default 4 KB.
        var pageSize = Int(first.u32(0x10))
        if pageSize < 512 || pageSize > 65536 || pageSize & (pageSize - 1) != 0 { pageSize = 4096 }
        var pages: [[UInt8]] = []
        for i in 0..<2 {
            guard let raw = try? read(d, offset: UInt64(i * pageSize), count: pageSize) else { continue }
            let magic = String(decoding: raw[0..<4], as: UTF8.self)
            if magic == "CHKD" { return "chkdsk left the Windows journal unfinished (open the disk in Windows first)" }
            if magic != "RSTR" { continue }
            var p = raw
            guard (try? Fixup.apply(&p)) != nil else { continue }
            pages.append(p)
        }
        guard !pages.isEmpty else { return "unknown or damaged $LogFile" }
        func restartArea(_ p: [UInt8]) -> (lsn: UInt64, inUse: UInt16, flags: UInt16)? {
            let ra = Int(p.u16(0x18))
            guard ra + 0x10 <= p.count else { return nil }
            return (p.u64(ra), p.u16(ra + 0x0C), p.u16(ra + 0x0E))
        }
        guard let newest = pages.compactMap(restartArea).max(by: { $0.lsn < $1.lsn }) else {
            return "damaged $LogFile"
        }
        if newest.inUse != 0xFFFF && newest.flags & 0x0002 == 0 {
            return "the Windows journal has unfinished changes (shut Windows down cleanly)"
        }
        return nil
    }

    /// Called before the first change: empties $LogFile (so Windows won't replay an old journal over
    /// our changes) and marks the volume dirty until it is cleanly unmounted.
    func beginWriting() throws {
        lock.lock(); defer { lock.unlock() }
        if writing { return }
        if !logReset, let r = readOnlyReason() { throw NTFSError.readOnly(r) }
        let log = try file(MFTRef.logFile)
        if !logReset, let d = log.data, d.nonResident {
            let chunk = [UInt8](repeating: 0xFF, count: 1 << 20)
            var off: UInt64 = 0
            while off < d.dataSize {
                let n = Int(min(UInt64(chunk.count), d.dataSize - off))
                try writeNonResident(d, offset: off, bytes: Array(chunk[0..<n]), deferred: false)
                off += UInt64(n)
            }
        }
        logReset = true
        try dev.flush()
        try setVolumeFlags(volumeFlags | 0x0001)
        // The dirty flag must be on disk before any metadata changes.
        try dev.flush()
        writing = true
    }

    /// Clears the dirty flag (clean unmount / sync point).
    public func finishWriting() throws {
        lock.lock(); defer { lock.unlock() }
        guard writing else { return }
        try flushDirectoryEntries()
        // Everything else must be on disk before the volume is marked clean.
        try dev.flush()
        // Files deleted while still open keep their records until released; leave the volume
        // dirty meanwhile so a crash gets them reclaimed by chkdsk.
        guard orphans.isEmpty else { return }
        writing = false
        do {
            try setVolumeFlags(volumeFlags & ~0x0001)
            try dev.flush()
        } catch {
            // Whatever reached the disk, the next change must set the dirty flag again.
            volumeFlags |= 0x0001
            throw error
        }
    }

    private func setVolumeFlags(_ flags: UInt16) throws {
        var ed = RecordEditor(try readRecord(MFTRef.volume))
        guard let p = ed.find(AttrType.volumeInformation.rawValue) else { throw NTFSError.corrupt("$VOLUME_INFORMATION") }
        var v = [UInt8].zeros(2)
        v.put16(0, flags)
        ed.patchResident(at: p, valueOffset: 10, v)
        try writeRecord(ed.record)
        volumeFlags = flags
    }

    // MARK: - Records

    var mftMirrorCount: Int {
        guard let f = try? file(MFTRef.mftMirr), let d = f.data else { return 0 }
        return Int(d.size) / recordSize
    }

    /// Writes a record (fixups applied on the way out), mirrors records 0…3 to $MFTMirr.
    func writeRecord(_ r: MFTRecord) throws {
        var out = r.bytes
        if Array(out[0..<4]) == Array("FILE".utf8) { out.put32(0x2C, UInt32(truncatingIfNeeded: r.number)) }
        Fixup.protect(&out)
        let ofs = r.number * UInt64(recordSize)
        try writeNonResident(mftData, offset: ofs, bytes: out)
        if r.number < UInt64(mirrorCountCached) {
            let mirr = try file(MFTRef.mftMirr)
            if let d = mirr.data { try writeNonResident(d, offset: ofs, bytes: out) }
        }
        var back = out
        try Fixup.apply(&back)
        cacheRecord(MFTRecord(number: r.number, bytes: back))
    }

    var mirrorCountCached: Int {
        if let m = mirrorCountStore { return m }
        let m = min(4, mftMirrorCount)
        mirrorCountStore = m
        return m
    }

    /// Writes bytes into the allocated clusters of a non-resident attribute (no size changes).
    /// Metadata (the default) is deferred and written out in batches; file data (`deferred:
    /// false`) goes straight to the device.
    func writeNonResident(_ a: Attribute, offset: UInt64, bytes: [UInt8], deferred: Bool = true) throws {
        var p = 0
        for e in extents(a, offset: offset, count: bytes.count) {
            guard let d = e.disk else { throw NTFSError.corrupt("write into unallocated range") }
            let chunk = Array(bytes[p..<p + e.length])
            if deferred { try dev.writeDeferred(at: d, bytes: chunk) } else { try dev.write(at: d, bytes: chunk) }
            p += e.length
        }
    }

    // MARK: - Cluster bitmap

    private func bitmapAttr() throws -> Attribute {
        guard let d = try file(MFTRef.bitmap).data else { throw NTFSError.corrupt("$Bitmap") }
        return d
    }

    private func isClusterUsed(_ bm: [UInt8], _ c: Int) -> Bool { bm[c >> 3] & (1 << (c & 7)) != 0 }

    /// Allocates `count` clusters, preferring one contiguous range after `hint`.
    func allocateClusters(_ count: Int, hint: Int64? = nil) throws -> [Run] {
        guard count > 0 else { return [] }
        var bm = try bitmap()
        let total = Int(boot.totalClusters)
        let start = Int(hint ?? allocHint) % max(total, 1)
        // 1) First contiguous range big enough, scanning from the hint and wrapping.
        func findContiguous(from: Int, to: Int) -> Int? {
            var c = from
            while c + count <= to {
                if bm[c >> 3] == 0xFF { c = (c | 7) + 1; continue }
                if isClusterUsed(bm, c) { c += 1; continue }
                var n = 1
                while n < count, !isClusterUsed(bm, c + n) { n += 1 }
                if n == count { return c }
                c += n + 1
            }
            return nil
        }
        var runs: [Run] = []
        if let c = findContiguous(from: start, to: total) ?? findContiguous(from: 0, to: min(total, start + count)) {
            runs = [Run(vcn: 0, length: Int64(count), lcn: Int64(c))]
        } else {
            // 2) Gather free fragments.
            var need = count
            var c = start
            var scanned = 0
            while need > 0, scanned < total {
                if !isClusterUsed(bm, c) {
                    var n = 1
                    while n < need, c + n < total, !isClusterUsed(bm, c + n) { n += 1 }
                    runs.append(Run(vcn: 0, length: Int64(n), lcn: Int64(c)))
                    // Mark now so a wrapped scan can't hand out the same clusters twice.
                    for k in c..<(c + n) { bm[k >> 3] |= 1 << (k & 7) }
                    need -= n
                    c += n; scanned += n
                } else { c += 1; scanned += 1 }
                if c >= total { c = 0 }
            }
            guard need == 0 else { throw NTFSError.noSpace }
        }
        for r in runs {
            for c in Int(r.lcn!)..<Int(r.lcn! + r.length) { bm[c >> 3] |= 1 << (c & 7) }
        }
        try storeBitmap(bm, changed: runs)
        if let last = runs.last { allocHint = last.lcn! + last.length }
        return runs
    }

    func freeClusters(_ runs: [Run]) throws {
        var bm = try bitmap()
        let allocated = runs.filter { $0.lcn != nil }
        guard !allocated.isEmpty else { return }
        for r in allocated {
            for c in Int(r.lcn!)..<Int(r.lcn! + r.length) { bm[c >> 3] &= ~(1 << (c & 7)) }
        }
        try storeBitmap(bm, changed: allocated)
        dev.noteFreed()
    }

    private func storeBitmap(_ bm: [UInt8], changed: [Run]) throws {
        bitmapCache = bm
        let attr = try bitmapAttr()
        let ss = sectorSize
        for r in changed {
            let first = Int(r.lcn!) >> 3, last = Int(r.lcn! + r.length - 1) >> 3
            let from = first / ss * ss
            let to = min(bm.count, (last / ss + 1) * ss)
            try writeNonResident(attr, offset: UInt64(from), bytes: Array(bm[from..<to]))
        }
    }

    var sectorSize: Int { dev.sectorSize }

    // MARK: - MFT records

    private func mftBitmapAttr() throws -> Attribute {
        guard let b = try file(MFTRef.mft).attribute(.bitmap) else { throw NTFSError.corrupt("$MFT bitmap") }
        return b
    }

    /// Reserves a free MFT record and returns its number and the sequence number to use.
    func allocateRecord() throws -> (UInt64, UInt16) {
        var bmAttr = try mftBitmapAttr()
        var bits = try read(bmAttr, offset: 0, count: Int(bmAttr.size))
        let recordsInMFT = Int(mftData.dataSize) / recordSize
        var n = Int(MFTRef.firstUser)
        while n < bits.count * 8, bits[n >> 3] & (1 << (n & 7)) != 0 { n += 1 }
        if n >= recordsInMFT {
            try extendMFT(minRecords: n + 1)
            bmAttr = try mftBitmapAttr()
            bits = try read(bmAttr, offset: 0, count: Int(bmAttr.size))
        }
        if n >= bits.count * 8 {
            try growMFTBitmap(toBytes: n / 8 + 8)
            bmAttr = try mftBitmapAttr()
            bits = try read(bmAttr, offset: 0, count: Int(bmAttr.size))
        }
        bits[n >> 3] |= 1 << (n & 7)
        try writeAttrValueRange(MFTRef.mft, type: .bitmap, name: [], offset: n >> 3, bytes: [bits[n >> 3]])
        // Sequence number: keep the one the freed record left behind.
        var seq: UInt16 = 1
        if let old = try? rawRecord(UInt64(n)), Array(old[0..<4]) == Array("FILE".utf8) {
            seq = old.u16(0x10)
            if seq == 0 { seq = 1 }
        }
        return (UInt64(n), seq)
    }

    func freeRecordBit(_ n: UInt64) throws {
        let bmAttr = try mftBitmapAttr()
        var b = try read(bmAttr, offset: n >> 3, count: 1)
        b[0] &= ~(1 << UInt8(n & 7))
        try writeAttrValueRange(MFTRef.mft, type: .bitmap, name: [], offset: Int(n >> 3), bytes: b)
    }

    /// Record bytes without requiring a valid/in-use record (for reuse).
    func rawRecord(_ n: UInt64) throws -> [UInt8] {
        var b = try readNonResident(mftData, offset: n * UInt64(recordSize), count: recordSize)
        if Array(b[0..<4]) == Array("FILE".utf8) { try? Fixup.apply(&b) }
        return b
    }

    /// Writes bytes into an attribute's existing value (resident or non-resident; size unchanged).
    func writeAttrValueRange(_ record: UInt64, type: AttrType, name: [UInt16], offset: Int, bytes: [UInt8]) throws {
        let f = try file(record)
        guard let a = f.attribute(type, name: name) else { throw NTFSError.corrupt("attribute 0x\(String(type.rawValue, radix: 16))") }
        if a.nonResident {
            try writeNonResident(a, offset: UInt64(offset), bytes: bytes)
        } else {
            let frag = a.fragments[0]
            var ed = RecordEditor(try readRecord(frag.record))
            ed.patchResident(at: frag.offset, valueOffset: offset, bytes)
            try writeRecord(ed.record)
        }
    }

    /// Grows $MFT's data by whole clusters so that it holds at least `minRecords` records.
    private func extendMFT(minRecords: Int) throws {
        let f = try file(MFTRef.mft)
        guard var d = f.data else { throw NTFSError.corrupt("$MFT data") }
        // Grow by at least 64 records at a time.
        let wantBytes = UInt64(max(minRecords, Int(d.dataSize) / recordSize + 64)) * UInt64(recordSize)
        try resizeNonResident(f, &d, newSize: wantBytes, zeroNew: true)
        mftData = d
        // Format the new records as free FILE records.
        let firstNew = Int(f.data!.dataSize) / recordSize
        for n in firstNew..<Int(wantBytes / UInt64(recordSize)) {
            try writeRecord(MFTRecord(number: UInt64(n), bytes: emptyRecord(UInt64(n), sequence: 1, inUse: false)))
        }
    }

    private func growMFTBitmap(toBytes: Int) throws {
        let f = try file(MFTRef.mft)
        guard let a = f.attribute(.bitmap) else { throw NTFSError.corrupt("$MFT bitmap") }
        let newSize = UInt64(align8(toBytes))
        if a.nonResident {
            var aa = a
            try resizeNonResident(f, &aa, newSize: newSize, zeroNew: true)
        } else {
            let frag = a.fragments[0]
            var ed = RecordEditor(try readRecord(frag.record))
            try ed.setResidentValue(at: frag.offset, a.value + [UInt8](repeating: 0, count: Int(newSize) - a.value.count))
            try writeRecord(ed.record)
        }
    }

    /// A blank FILE record.
    func emptyRecord(_ n: UInt64, sequence: UInt16, inUse: Bool, directory: Bool = false) -> [UInt8] {
        var b = [UInt8].zeros(recordSize)
        b.replaceSubrange(0..<4, with: Array("FILE".utf8))
        let usaCount = recordSize / 512 + 1
        b.put16(4, 0x30)
        b.put16(6, UInt16(usaCount))
        b.put16(0x30, 1)            // update sequence number
        b.put16(0x10, sequence)
        b.put16(0x12, 0)
        let attrs = align8(0x30 + 2 * usaCount)
        b.put16(0x14, UInt16(attrs))
        b.put16(0x16, (inUse ? 1 : 0) | (directory ? 2 : 0))
        b.put32(attrs, AttrType.end.rawValue)
        b.put32(attrs + 4, 0)
        b.put32(0x18, UInt32(attrs + 8))
        b.put32(0x1C, UInt32(recordSize))
        b.put64(0x20, 0)
        b.put16(0x28, 0)
        b.put32(0x2C, UInt32(truncatingIfNeeded: n))
        return b
    }

    // MARK: - Non-resident sizing

    /// Changes the size of a single-fragment non-resident attribute, allocating or freeing clusters.
    /// With `zeroNew`, newly allocated clusters are zero-filled (needed for metadata like bitmaps);
    /// otherwise the initialized size protects the new space.
    func resizeNonResident(_ f: NTFSFile, _ a: inout Attribute, newSize: UInt64, zeroNew: Bool,
                           keepInitialized: Bool = false) throws {
        guard a.fragments.count == 1 else { throw NTFSError.unsupported("attribute spans several MFT records") }
        guard !a.isCompressed, !a.isEncrypted else { throw NTFSError.unsupported("compressed or encrypted file") }
        guard !a.isSparse else { throw NTFSError.unsupported("sparse file") }
        let before = a
        let cs = UInt64(clusterSize)
        let haveClusters = Int64(a.allocatedSize / cs)
        let needClusters = Int64((newSize + cs - 1) / cs)
        var runs = a.runs
        var added: [Run] = []
        var toFree: [Run] = []
        if needClusters > haveClusters {
            let hint = runs.last(where: { $0.lcn != nil }).map { $0.lcn! + $0.length }
            var newRuns = try allocateClusters(Int(needClusters - haveClusters), hint: hint)
            added = newRuns
            var vcn = haveClusters
            for i in newRuns.indices { newRuns[i].vcn = vcn; vcn += newRuns[i].length }
            if zeroNew {
                do {
                    for r in newRuns {
                        let zeros = [UInt8](repeating: 0, count: Int(r.length) * clusterSize)
                        try dev.write(at: UInt64(r.lcn!) * cs, bytes: zeros)
                    }
                } catch {
                    try? freeClusters(added)
                    throw error
                }
            }
            // Merge with the previous run when contiguous.
            for r in newRuns {
                if let last = runs.last, let l = last.lcn, let rl = r.lcn, l + last.length == rl {
                    runs[runs.count - 1].length += r.length
                } else {
                    runs.append(r)
                }
            }
            a.allocatedSize = UInt64(needClusters) * cs
        } else if needClusters < haveClusters {
            var keep: [Run] = []
            for r in runs {
                if r.vcn + r.length <= needClusters { keep.append(r) }
                else if r.vcn >= needClusters { toFree.append(r) }
                else {
                    let k = needClusters - r.vcn
                    keep.append(Run(vcn: r.vcn, length: k, lcn: r.lcn))
                    toFree.append(Run(vcn: r.vcn + k, length: r.length - k, lcn: r.lcn.map { $0 + k }))
                }
            }
            runs = keep
            a.allocatedSize = UInt64(needClusters) * cs
        }
        a.runs = runs
        a.dataSize = newSize
        if zeroNew { a.initializedSize = newSize }
        else if !keepInitialized { a.initializedSize = min(a.initializedSize, newSize) }
        do {
            try storeNonResidentHeader(a)
        } catch {
            // The header didn't fit: give back what was allocated and leave the attribute as it was.
            try? freeClusters(added)
            a = before
            throw error
        }
        // Freed only once nothing refers to them any more. The resize itself is committed, so a
        // failure here only leaks clusters (chkdsk reclaims them); don't report it as failed.
        try? freeClusters(toFree)
    }

    /// Rewrites the attribute record of a single-fragment non-resident attribute from `a`.
    func storeNonResidentHeader(_ a: Attribute) throws {
        let frag = a.fragments[0]
        var ed = RecordEditor(try readRecord(frag.record))
        guard let p = ed.find(a.type, name: a.name) else { throw NTFSError.corrupt("attribute vanished") }
        let oldLen = Int(ed.b.u32(p + 4))
        let highest = Int64(a.allocatedSize / UInt64(clusterSize)) - 1
        let bytes = AttrEncode.nonResident(type: a.type, name: a.name, runs: a.runs, lowestVCN: 0,
                                           highestVCN: highest, allocatedSize: a.allocatedSize,
                                           dataSize: a.dataSize, initializedSize: a.initializedSize,
                                           instance: ed.b.u16(p + 14), flags: a.flags)
        do {
            try ed.replace(at: p, oldLength: oldLen, with: bytes)
        } catch NTFSError.noSpace {
            throw NTFSError.unsupported("file too fragmented for its MFT record")
        }
        try writeRecord(ed.record)
        if frag.record == MFTRef.mft && a.type == AttrType.data.rawValue && a.name.isEmpty {
            mftData = try file(MFTRef.mft).data
        }
    }
}

