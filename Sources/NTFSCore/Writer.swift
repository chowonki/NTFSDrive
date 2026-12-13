import Foundation

/// Why a volume can only be mounted read-only.
public enum WriteBlocker: Equatable, Sendable, CustomStringConvertible {
    /// The device was opened read-only.
    case deviceReadOnly
    /// The dirty flag is set: the volume was not cleanly unmounted.
    case notCleanlyUnmounted
    /// Windows is hibernated or was shut down with Fast Startup.
    case hibernated
    /// $LogFile is not in a state that is safe to discard.
    case journal(JournalProblem)

    public var description: String {
        switch self {
        case .deviceReadOnly: return "device is read-only"
        case .notCleanlyUnmounted: return "the volume was not cleanly unmounted (run chkdsk in Windows)"
        case .hibernated: return "Windows is hibernated or used Fast Startup — shut Windows down fully"
        case .journal(let p): return p.description
        }
    }
}

/// What is wrong with $LogFile (the Windows journal).
public enum JournalProblem: Equatable, Sendable, CustomStringConvertible {
    /// $LogFile could not be read.
    case unreadable
    /// chkdsk left its marker in the journal.
    case chkdskMarker
    /// Neither restart page is valid.
    case unknownFormat
    /// The restart area is damaged.
    case damaged
    /// Windows did not close the journal: changes may be waiting in it.
    case unfinished

    public var description: String {
        switch self {
        case .unreadable: return "cannot read $LogFile"
        case .chkdskMarker: return "chkdsk left the Windows journal unfinished (open the disk in Windows first)"
        case .unknownFormat: return "unknown or damaged $LogFile"
        case .damaged: return "damaged $LogFile"
        case .unfinished: return "the Windows journal has unfinished changes (shut Windows down cleanly)"
        }
    }
}

/// Result of `NTFSVolume.restoreWriteAccess`.
public struct WriteAccessRepair: Sendable {
    public enum Refusal: Equatable, Sendable {
        /// The device was opened read-only.
        case deviceReadOnly
        /// This volume object is in the middle of its own writing session.
        case sessionOpen
        /// Windows is hibernated or was shut down with Fast Startup.
        case hibernated
        /// $LogFile has unfinished Windows changes, a chkdsk marker, or is unreadable.
        case windowsJournal(JournalProblem)
        /// The journal was written by Windows after the flag was set: the volume has been in
        /// Windows' hands since, and the dirty flag is Windows' business.
        case markedByWindows
        /// The full check could not be completed (damaged structures or an I/O error).
        case checkFailed(String)
        /// The full check found structural problems (`report.problems`).
        case problemsFound
        /// Writing failed. The dirty flag is set on the device as before (when clearing it
        /// failed halfway, the original $Volume record was written back and flushed).
        case writeFailed(String)
    }
    public enum Outcome: Equatable, Sendable {
        /// The dirty flag is not set: nothing to do, nothing written.
        case notNeeded
        /// Dry run: every condition holds; the flag would be cleared. Nothing written.
        case possible
        /// The dirty flag was cleared: the volume mounts writable again.
        case restored
        /// The dirty flag was not cleared. Nothing was changed (after `.writeFailed`, at most
        /// stale size and time copies in directory entries were brought up to date).
        case refused(Refusal)
        /// Clearing the flag failed halfway and the original could not be put back (or made
        /// durable) either: the flag may or may not be set on the device now.
        case uncertain(String)
    }
    public let outcome: Outcome
    /// The full check's findings, when it got as far as running it to the end.
    public let report: CheckReport?
    /// Whether the dirty flag carries the mark of a session of this driver (`beginWriting`
    /// leaves it; versions before this feature did not). Without it the flag may come from an interrupted
    /// session of an earlier version, or from Windows or another driver before some driver
    /// emptied the journal: that cannot be told apart, and the check is then the only evidence.
    public let markedByThisDriver: Bool

    init(outcome: Outcome, report: CheckReport? = nil, markedByThisDriver: Bool = false) {
        self.outcome = outcome
        self.report = report
        self.markedByThisDriver = markedByThisDriver
    }
}

extension NTFSVolume {
    // MARK: - Write safety

    /// Why the volume can only be mounted read-only (nil = writable).
    public func readOnlyReason() -> String? { writeBlocker()?.description }

    /// Why the volume can only be mounted read-only (nil = writable). Meant for a volume no
    /// session of this object has written to yet (a session of its own sets the dirty flag).
    /// `ignoringDevice` leaves out whether the device itself was opened for writing (a
    /// read-only check opens it read-only).
    public func writeBlocker(ignoringDevice: Bool = false) -> WriteBlocker? {
        if !ignoringDevice && !dev.device.isWritable { return .deviceReadOnly }
        if isDirty { return .notCleanlyUnmounted }
        if hibernated() { return .hibernated }
        if let p = logFileProblem() { return .journal(p) }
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
    private func logFileProblem() -> JournalProblem? {
        guard let f = try? file(MFTRef.logFile), let d = f.data,
              let first = try? read(d, offset: 0, count: 4096), first.count >= 0x14 else { return .unreadable }
        if first.allSatisfy({ $0 == 0xFF }) { return nil }   // already reset (empty log)
        // System page size lives in the restart page header (0x10); default 4 KB.
        var pageSize = Int(first.u32(0x10))
        if pageSize < 512 || pageSize > 65536 || pageSize & (pageSize - 1) != 0 { pageSize = 4096 }
        var pages: [[UInt8]] = []
        for i in 0..<2 {
            guard let raw = try? read(d, offset: UInt64(i * pageSize), count: pageSize), raw.count == pageSize else { continue }
            let magic = String(decoding: raw[0..<4], as: UTF8.self)
            if magic == "CHKD" { return .chkdskMarker }
            if magic != "RSTR" { continue }
            var p = raw
            guard (try? Fixup.apply(&p)) != nil else { continue }
            pages.append(p)
        }
        guard !pages.isEmpty else { return .unknownFormat }
        func restartArea(_ p: [UInt8]) -> (lsn: UInt64, inUse: UInt16, flags: UInt16)? {
            guard p.count >= 0x1A else { return nil }
            let ra = Int(p.u16(0x18))
            guard ra + 0x10 <= p.count else { return nil }
            return (p.u64(ra), p.u16(ra + 0x0C), p.u16(ra + 0x0E))
        }
        guard let newest = pages.compactMap(restartArea).max(by: { $0.lsn < $1.lsn }) else { return .damaged }
        if newest.inUse != 0xFFFF && newest.flags & 0x0002 == 0 { return .unfinished }
        return nil
    }

    /// Called before the first change: empties $LogFile (so Windows won't replay an old journal over
    /// our changes) and marks the volume dirty until it is cleanly unmounted.
    func beginWriting() throws {
        lock.lock(); defer { lock.unlock() }
        if writing { return }
        if !logReset, let r = readOnlyReason() { throw NTFSError.readOnly(r) }
        // Load the reservation list before touching the journal, dirty bit or user data.
        // Some cleanup paths intentionally tolerate a failure to free space.
        _ = try badClusters()
        guard mftSizesValid else { throw NTFSError.corrupt("$MFT record boundaries") }
        guard try mftBitmapCoversInitialized(mftBitmapAttr()) else {
            throw NTFSError.corrupt("$MFT bitmap too short for initialized records")
        }
        _ = try volumeFlagsEditor()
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
        // The session mark goes out in the same record write as the dirty flag.
        sessionMark = true
        try setVolumeFlags(volumeFlags | 0x0001)
        // The dirty flag must be on disk before any metadata changes.
        try dev.flush()
        writing = true
        // Files of NTFS Drive 1.0/1.1 past $MFT's initialized size become visible to Windows.
        try repairMFTInitializedSize()
    }

    /// Clears the dirty flag (clean unmount / sync point).
    public func finishWriting() throws {
        lock.lock(); defer { lock.unlock() }
        guard writing else { return }
        try flushIndexFrees()
        try flushDirectoryEntries()
        // Everything else must be on disk before the volume is marked clean.
        try dev.flush()
        // Files deleted while still open keep their records until released; leave the volume
        // dirty meanwhile so a crash gets them reclaimed by chkdsk.
        guard orphans.isEmpty else { return }
        writing = false
        do {
            sessionMark = false
            try setVolumeFlags(volumeFlags & ~0x0001)
            try dev.flush()
        } catch {
            // Whatever reached the disk, the next change must set the dirty flag again.
            volumeFlags |= 0x0001
            sessionMark = true
            throw error
        }
    }

    // MARK: - The session mark

    /// Sixteen bytes `beginWriting` leaves in the unused tail of $Volume's record together with
    /// the dirty flag, and `finishWriting` takes away with it: proof that the flag was set by a
    /// session of this driver. The bytes past a record's "bytes in use" mean nothing to NTFS;
    /// Windows, chkdsk and other drivers ignore them, and a driver that rebuilds the record
    /// can at worst lose the mark (which is then read as "not ours").
    static let sessionMarkBytes: [UInt8] = Array("NTFSDrive\u{0}active".utf8)   // 16 bytes

    /// Where the mark sits in $Volume's record: clear of the fixup words at the sector ends.
    private var sessionMarkRange: Range<Int> { (recordSize - 24)..<(recordSize - 8) }

    /// Puts the mark into (or takes it out of) $Volume's record on its way to the device. Every
    /// write of that record passes here (`writeRecord`), so changing the label during a session
    /// keeps the mark. A record too full to hold it goes without.
    func stampSessionMark(_ record: inout [UInt8]) {
        let r = sessionMarkRange
        guard record.count == recordSize, r.lowerBound >= 0x30, Int(record.u32(0x18)) <= r.lowerBound,
              Self.sessionMarkBytes.count == r.count else { return }
        record.replaceSubrange(r, with: sessionMark ? Self.sessionMarkBytes : [UInt8].zeros(r.count))
    }

    /// Whether $Volume's record carries the mark of a session of this driver.
    func hasSessionMark() -> Bool {
        guard let r = try? readRecord(MFTRef.volume), r.bytes.count == recordSize, sessionMarkRange.lowerBound >= 0x30,
              Int(r.bytes.u32(0x18)) <= sessionMarkRange.lowerBound else { return false }
        return Array(r.bytes[sessionMarkRange]) == Self.sessionMarkBytes
    }

    // MARK: - Writing again after an interrupted session

    /// Whether $LogFile is in the state `beginWriting` leaves it in (filled with 0xFF). Windows
    /// never leaves it like that: it writes new restart pages as soon as it mounts the volume.
    /// (Other drivers do: ntfs-3g and Linux's ntfs3 empty the journal the same way.)
    private func logFileIsReset() -> Bool {
        guard let f = try? file(MFTRef.logFile), let d = f.data, d.size >= 4096,
              let first = try? read(d, offset: 0, count: 4096), first.count == 4096 else { return false }
        return first.allSatisfy { $0 == 0xFF }
    }

    /// Makes a volume writable again whose only write blocker is the dirty flag left behind by
    /// an interrupted session (the process was killed, the disk unplugged or the power lost
    /// while the volume was mounted and had been written to).
    ///
    /// This driver keeps no journal: `beginWriting` empties $LogFile (fills it with 0xFF) and
    /// then sets the dirty flag, and `finishWriting` clears the flag. After an interruption
    /// there is therefore nothing to replay; what matters is whether the metadata that reached
    /// the disk is consistent. The flag is cleared only when ALL of these hold:
    ///  1. the dirty flag is set (otherwise nothing is done: `.notNeeded`);
    ///  2. the device is writable, and this volume object has no session of its own running;
    ///  3. Windows is not hibernated (no active hiberfil.sys);
    ///  4. $LogFile is acceptable to `writeBlocker` (no unfinished Windows journal, no chkdsk
    ///     marker) AND is in the emptied state this driver leaves. A dirty flag next to a
    ///     Windows-written journal means Windows has had the volume since: that is left to
    ///     chkdsk;
    ///  5. the full check (`checkReport`) completes and reports no structural problem.
    ///
    /// Whose flag it is: `beginWriting` leaves a mark with the flag
    /// (`sessionMarkBytes`), and the result says whether it is there (`markedByThisDriver`).
    /// Its absence does not refuse: sessions of earlier versions left none, and those volumes
    /// must stay recoverable. So "dirty + emptied journal" without the mark can also be a flag
    /// Windows set (it sets it when it finds damage) on a volume another driver mounted
    /// afterwards, emptying the journal. Then condition 5 is the only evidence, and the check
    /// is a subset of chkdsk: callers must say so instead of claiming the flag is ours.
    ///
    /// Leaks (`CheckReport.leaks`: clusters or records marked used that nothing uses, files
    /// deleted while open and never released) do not block: they are consistent in the safe
    /// direction and only keep some space unusable until chkdsk reclaims it. They are returned
    /// so they can be shown.
    ///
    /// The copies of sizes and times in directory entries, which `finishWriting` would have
    /// refreshed, are stale for the files the session changed after its last sync point
    /// (`CheckReport.staleEntries`). File contents are never read by them, but Windows lists
    /// directories from them (a file would show with its old size and time), and nothing would
    /// correct them once the flag is gone. They are brought up to date from the records (the
    /// same in-place update `finishWriting` does) before the flag is cleared.
    ///
    /// Files NTFS Drive 1.0/1.1 left past $MFT's initialized size (`repairMFTInitializedSize`)
    /// are intact but invisible to Windows; the initialized size is raised over them, also
    /// before the flag is cleared.
    ///
    /// The flag is cleared last (flushed, then read back from the device). When that fails
    /// halfway the original record is written back; the result tells which state the device
    /// is in, or that it is not known (`.uncertain`). With `dryRun` nothing is ever written:
    /// the result says whether the flag would be cleared (`.possible`); the device need not
    /// be writable for that.
    public func restoreWriteAccess(dryRun: Bool = false) -> WriteAccessRepair {
        lock.lock(); defer { lock.unlock() }
        func refused(_ why: WriteAccessRepair.Refusal, _ report: CheckReport? = nil, ours: Bool = false) -> WriteAccessRepair {
            WriteAccessRepair(outcome: .refused(why), report: report, markedByThisDriver: ours)
        }
        guard isDirty else { return WriteAccessRepair(outcome: .notNeeded) }
        if !dryRun && !dev.device.isWritable { return refused(.deviceReadOnly) }
        // A session of this object is still open: `finishWriting` is what ends it.
        if writing || !orphans.isEmpty { return refused(.sessionOpen) }
        if hibernated() { return refused(.hibernated) }
        if let why = logFileProblem() { return refused(.windowsJournal(why)) }
        guard logFileIsReset() else { return refused(.markedByWindows) }
        let ours = hasSessionMark()
        let report: CheckReport
        do { report = try checkReport() } catch { return refused(.checkFailed("\(error)"), ours: ours) }
        guard report.problems.isEmpty else { return refused(.problemsFound, report, ours: ours) }
        if dryRun { return WriteAccessRepair(outcome: .possible, report: report, markedByThisDriver: ours) }

        let before = volumeFlags
        let original: MFTRecord
        do {
            original = try readRecord(MFTRef.volume)
            // The flag is still set while these go out: interrupted here, the volume is as it
            // was (dirty, journal emptied), only with some copies already current.
            // Files past $MFT's initialized size (`CheckReport.notes`) first: once the flag is
            // gone Windows must find every record its directories name.
            if try repairMFTInitializedSize() { try dev.flush() }
            if !report.staleEntries.isEmpty {
                pendingDirUpdates.formUnion(report.staleEntries)
                try flushDirectoryEntries()
                try dev.flush()
            }
            // Copies in $MFTMirr one write behind their record: written again from $MFT.
            if !report.staleMirror.isEmpty {
                sessionMark = ours
                defer { sessionMark = false }
                for n in report.staleMirror { try writeRecord(try readRecord(n)) }
                try dev.flush()
            }
        } catch {
            pendingDirUpdates.removeAll()
            dev.discardDeferred()
            clearRecordCache()
            return refused(.writeFailed("\(error)"), report, ours: ours)
        }
        do {
            sessionMark = false
            try setVolumeFlags(before & ~0x0001)
            try dev.flush()
            // What counts is what the device holds now.
            clearRecordCache()
            guard deviceVolumeFlags().map({ $0 & 0x0001 == 0 }) == true else {
                throw NTFSError.io("the dirty flag is still set after writing")
            }
        } catch {
            // Part of it may have reached the device ($MFT's copy is written before
            // $MFTMirr's). Nothing of it may be left waiting to be written later, and the
            // record goes back as it was.
            dev.discardDeferred()
            clearRecordCache()
            var putBack = false
            do {
                sessionMark = ours
                try writeRecord(original)
                try dev.flush()
                putBack = true
            } catch {
                dev.discardDeferred()
            }
            sessionMark = false
            clearRecordCache()
            let now = deviceVolumeFlags()
            volumeFlags = now ?? before
            if putBack, let now, now & 0x0001 != 0 { return refused(.writeFailed("\(error)"), report, ours: ours) }
            return WriteAccessRepair(outcome: .uncertain("\(error)"), report: report, markedByThisDriver: ours)
        }
        return WriteAccessRepair(outcome: .restored, report: report, markedByThisDriver: ours)
    }

    /// The volume flags as $Volume's record on the device has them now.
    private func deviceVolumeFlags() -> UInt16? {
        guard let info = try? file(MFTRef.volume).attribute(.volumeInformation), info.value.count >= 12 else { return nil }
        return info.value.u16(10)
    }

    private func volumeFlagsEditor() throws -> (RecordEditor, Int) {
        let ed = RecordEditor(try readRecord(MFTRef.volume))
        guard let p = ed.find(AttrType.volumeInformation.rawValue),
              try ed.residentValue(at: p).count >= 12 else { throw NTFSError.corrupt("$VOLUME_INFORMATION") }
        return (ed, p)
    }

    private func setVolumeFlags(_ flags: UInt16) throws {
        var (ed, p) = try volumeFlagsEditor()
        var v = [UInt8].zeros(2)
        v.put16(0, flags)
        try ed.patchResident(at: p, valueOffset: 10, v)
        try writeRecord(ed.record)
        volumeFlags = flags
    }

    // MARK: - Undo

    /// Runs `body` as one change: when it throws, everything it wrote (records, index blocks,
    /// bitmaps, new clusters' metadata) is put back as it was before, so a multi-step change that
    /// fails halfway (typically for lack of space) leaves the volume exactly as it found it.
    /// Nested calls undo only their own part.
    func undoable<T>(_ body: () throws -> T) throws -> T {
        lock.lock(); defer { lock.unlock() }
        dev.beginUndo()
        let indexFrees = pendingIndexFrees
        do {
            let r = try body()
            dev.commitUndo()
            return r
        } catch {
            pendingIndexFrees = indexFrees
            dev.rollbackUndo()
            try reloadAfterUndo()
            throw error
        }
    }

    /// Drops what the volume keeps in memory about the metadata an undo just put back.
    private func reloadAfterUndo() throws {
        clearRecordCache()
        bitmapCache = nil
        badClustersReserved = false
        mirrorCountStore = nil
        // $MFT may have grown (or moved runs to an extension record) and been put back.
        var mftBytes = try dev.read(at: boot.mftLCN * UInt64(clusterSize), count: recordSize)
        try Fixup.apply(&mftBytes)
        let rec0 = MFTRecord(number: 0, bytes: mftBytes)
        let frags = try rec0.attributes().filter { $0.type == AttrType.data.rawValue && $0.name.isEmpty }
        guard !frags.isEmpty, frags.allSatisfy(\.nonResident) else { throw NTFSError.corrupt("$MFT has no data") }
        mftData = Self.merge(frags)
        if let d = try file(0).data { mftData = d }
    }

    // MARK: - Records

    var mftMirrorCount: Int {
        guard let f = try? file(MFTRef.mftMirr), let d = f.data else { return 0 }
        return Int(d.size) / recordSize
    }

    /// Writes a record (fixups applied on the way out), mirrors records 0…3 to $MFTMirr.
    /// `unordered`: the change only refreshes copied values (see `AlignedDevice.writeDeferred`).
    func writeRecord(_ r: MFTRecord, unordered: Bool = false) throws {
        var out = r.bytes
        if Array(out[0..<4]) == Array("FILE".utf8) { out.put32(0x2C, UInt32(truncatingIfNeeded: r.number)) }
        if r.number == MFTRef.volume { stampSessionMark(&out) }
        // A record built new in a slot used before continues that slot's update sequence
        // numbers, so a write torn inside the record fails its fixups.
        if let old = reusedRecordUSN.removeValue(forKey: r.number), Array(out[0..<4]) == Array("FILE".utf8) {
            let usa = Int(out.u16(4))
            if usa + 2 <= out.count, out.u16(usa) == 1 { out.put16(usa, old) }
        }
        Fixup.protect(&out)
        let ofs = r.number * UInt64(recordSize)
        // Tagged with the file it belongs to (see `AlignedDevice.awaitGroups`).
        let group = r.isExtension ? r.baseRecord : r.number
        try writeNonResident(mftData, offset: ofs, bytes: out, unordered: unordered, group: group)
        if r.number < UInt64(mirrorCountCached) {
            let mirr = try file(MFTRef.mftMirr)
            if let d = mirr.data { try writeNonResident(d, offset: ofs, bytes: out, group: group) }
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
    /// Deferred metadata is one staged write even when its clusters are not contiguous (a record
    /// or an index block must never go out in pieces with a barrier between them), tagged with
    /// `group` (the file it belongs to, see `AlignedDevice.awaitGroups`).
    func writeNonResident(_ a: Attribute, offset: UInt64, bytes: [UInt8], deferred: Bool = true, unordered: Bool = false,
                          group: UInt64? = nil) throws {
        var p = 0
        var parts: [(UInt64, [UInt8])] = []
        for e in extents(a, offset: offset, count: bytes.count) {
            guard let d = e.disk else { throw NTFSError.corrupt("write into unallocated range") }
            let chunk = Array(bytes[p..<p + e.length])
            if deferred { parts.append((d, chunk)) } else { try dev.write(at: d, bytes: chunk) }
            p += e.length
        }
        if !parts.isEmpty { try dev.writeDeferredUnit(parts, unordered: unordered, group: group ?? a.owner) }
    }

    // MARK: - Cluster bitmap

    private func bitmapAttr() throws -> Attribute {
        guard let d = try file(MFTRef.bitmap).data else { throw NTFSError.corrupt("$Bitmap") }
        return d
    }

    /// The MFT zone: clusters kept free for $MFT to grow into, as Windows keeps one. It starts
    /// where $MFT's last run ends and reaches 1/8 of the volume past $MFT's start (the formatter
    /// leaves exactly that free), and at least one more growth step past $MFT's end, so the zone
    /// moves on once $MFT has filled it. It is derived from the current $MFT layout, so volumes
    /// formatted by Windows get the same treatment.
    func mftZone() -> Range<Int> {
        let total = Int(boot.totalClusters)
        guard let d = mftData, let first = d.runs.first(where: { $0.lcn != nil })?.lcn,
              let last = d.runs.last(where: { $0.lcn != nil }), let lastLCN = last.lcn else { return 0..<0 }
        let end = Int(lastLCN + last.length)
        let records = Int(d.dataSize) / recordSize
        let stepClusters = (mftGrowthRecords(records) * recordSize + clusterSize - 1) / clusterSize
        let zoneEnd = min(total, max(Int(first) + total / 8, end + stepClusters))
        return end < zoneEnd ? end..<zoneEnd : 0..<0
    }

    /// How many records $MFT grows by at a time: 1/8 of its size, at least 1 MB worth and 64.
    func mftGrowthRecords(_ current: Int) -> Int {
        max(64, current / 8, (1 << 20) / max(recordSize, 1))
    }

    /// Allocates `count` clusters, preferring one contiguous range after `hint`.
    /// Ordinary allocations stay out of the MFT zone while there is room elsewhere; `forMFT`
    /// (growth of $MFT itself) may use it.
    /// `unit` > 1: in pieces of `unit` contiguous clusters, each starting at a cluster number
    /// that is a multiple of `unit` (index blocks or records larger than a cluster: each one
    /// in one place on the disk, aligned like the block, so it is always one device write).
    func allocateClusters(_ count: Int, hint: Int64? = nil, forMFT: Bool = false, unit: Int = 1) throws -> [Run] {
        guard count > 0 else { return [] }
        if unit > 1 { return try allocateClusterUnits(count, unit: unit, hint: hint, forMFT: forMFT) }
        let total = Int(boot.totalClusters)
        guard total > 0 else { throw NTFSError.noSpace }
        try reserveBadClusters()
        let bm = try bitmap()
        let zone = forMFT ? 0..<0 : mftZone()

        /// Finds `count` clusters outside `avoid`, scanning from `start` and wrapping. Returns the
        /// runs without touching the bitmap. Only a complete allocation reserves space.
        func search(avoid: Range<Int>) -> [Run]? {
            var start = Int(hint ?? allocHint) % total
            if avoid.contains(start) { start = avoid.upperBound % total }
            func used(_ c: Int) -> Bool { bm[c >> 3] & (1 << (c & 7)) != 0 || avoid.contains(c) }
            // 1) First contiguous range big enough, scanning from the start and wrapping.
            func findContiguous(from: Int, to: Int) -> Int? {
                var c = from
                while c + count <= to {
                    if avoid.contains(c) { c = avoid.upperBound; continue }
                    if bm[c >> 3] == 0xFF { c = (c | 7) + 1; continue }
                    if used(c) { c += 1; continue }
                    var n = 1
                    while n < count, !used(c + n) { n += 1 }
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
                    if avoid.contains(c) {
                        let skip = avoid.upperBound - c
                        scanned += skip; c = avoid.upperBound
                    } else if !used(c) {
                        var n = 1
                        while n < need, n < total - scanned, c + n < total, !used(c + n) { n += 1 }
                        runs.append(Run(vcn: 0, length: Int64(n), lcn: Int64(c)))
                        need -= n
                        c += n; scanned += n
                    } else { c += 1; scanned += 1 }
                    if c >= total { c = 0 }
                }
                guard need == 0 else { return nil }
            }
            return runs
        }

        guard let runs = search(avoid: zone) ?? (zone.isEmpty ? nil : search(avoid: 0..<0)) else {
            throw NTFSError.noSpace
        }
        try updateBitmap(bm, changed: runs, used: true)
        if !forMFT, let last = runs.last { allocHint = last.lcn! + last.length }
        return runs
    }

    /// `allocateClusters` in aligned pieces of `unit` clusters.
    private func allocateClusterUnits(_ count: Int, unit: Int, hint: Int64?, forMFT: Bool) throws -> [Run] {
        let total = Int(boot.totalClusters)
        let units = (count + unit - 1) / unit
        let totalUnits = total / unit
        guard totalUnits > 0 else { throw NTFSError.noSpace }
        try reserveBadClusters()
        let bm = try bitmap()
        let zone = forMFT ? 0..<0 : mftZone()
        func search(avoid: Range<Int>) -> [Run]? {
            func free(_ u: Int) -> Bool {
                let c = u * unit
                for k in c..<(c + unit) where bm[k >> 3] & (1 << (k & 7)) != 0 || avoid.contains(k) { return false }
                return true
            }
            let start = (Int(hint ?? allocHint) % total) / unit
            var runs: [Run] = []
            // One contiguous range first, then whatever free units there are.
            var u = start, scanned = 0
            var best: Int?
            while scanned < totalUnits, best == nil {
                if u + units <= totalUnits, free(u) {
                    var n = 1
                    while n < units, free(u + n) { n += 1 }
                    if n == units { best = u; break }
                    scanned += n; u += n
                } else { u += 1; scanned += 1 }
                if u >= totalUnits { u = 0 }
            }
            if let b = best {
                runs = [Run(vcn: 0, length: Int64(units * unit), lcn: Int64(b * unit))]
            } else {
                var need = units
                u = start; scanned = 0
                while need > 0, scanned < totalUnits {
                    if free(u) {
                        if let last = runs.last, last.lcn! + last.length == Int64(u * unit) {
                            runs[runs.count - 1].length += Int64(unit)
                        } else {
                            runs.append(Run(vcn: 0, length: Int64(unit), lcn: Int64(u * unit)))
                        }
                        need -= 1
                    }
                    u += 1; scanned += 1
                    if u >= totalUnits { u = 0 }
                }
                guard need == 0 else { return nil }
            }
            return runs
        }
        guard let runs = search(avoid: zone) ?? (zone.isEmpty ? nil : search(avoid: 0..<0)) else {
            throw NTFSError.noSpace
        }
        try updateBitmap(bm, changed: runs, used: true)
        if !forMFT, let last = runs.last { allocHint = last.lcn! + last.length }
        return runs
    }

    /// Clusters per index block or per record, when one is larger than a cluster: allocations
    /// of $INDEX_ALLOCATION and $MFT go in aligned pieces of that many (`allocateClusters`).
    func allocationUnit(_ f: NTFSFile, _ a: Attribute) -> Int {
        let cs = clusterSize
        if f.record == MFTRef.mft && a.type == AttrType.data.rawValue && a.name.isEmpty { return max(1, recordSize / cs) }
        if a.type == AttrType.indexAllocation.rawValue, let info = try? indexInfo(f) { return max(1, info.blockSize / cs) }
        return 1
    }

    /// Frees the clusters of `runs`, except those $BadClus lists: a bad cluster stays marked
    /// used when the file that still mapped it lets go of it (it belongs to $BadClus:$Bad then,
    /// and must never be handed out again).
    func freeClusters(_ runs: [Run]) throws {
        let bm = try bitmap()
        let bad = try badClusters()
        var allocated: [Run] = []
        for r in runs {
            guard let lcn = r.lcn, r.length > 0 else { continue }
            if bad.isEmpty { allocated.append(r); continue }
            // The parts of the run between the bad clusters.
            var c = Int(lcn)
            let end = Int(lcn + r.length)
            while c < end {
                if let b = Self.range(holding: c, in: bad) { c = b.upperBound; continue }
                var stop = end
                if let next = bad.first(where: { $0.lowerBound > c }) { stop = min(end, next.lowerBound) }
                allocated.append(Run(vcn: r.vcn + Int64(c) - lcn, length: Int64(stop - c), lcn: Int64(c)))
                c = stop
            }
        }
        guard !allocated.isEmpty else { return }
        try updateBitmap(bm, changed: allocated, used: false)
        dev.noteFreed()
    }

    /// Makes sure the clusters $BadClus lists are marked used in $Bitmap before anything is
    /// allocated (once per session): a bad cluster that is free there would be handed out.
    private func reserveBadClusters() throws {
        guard !badClustersReserved else { return }
        let bad = try badClusters()
        if !bad.isEmpty {
            let bm = try bitmap()
            var changed: [Run] = []
            for r in bad {
                var c = r.lowerBound
                while c < r.upperBound {
                    // Whole bytes already set are skipped (a damaged $Bad may map a lot).
                    if c & 7 == 0, c + 8 <= r.upperBound, bm[c >> 3] == 0xFF { c += 8; continue }
                    if bm[c >> 3] & (1 << (c & 7)) == 0 {
                        if let last = changed.last, last.lcn! + last.length == Int64(c) {
                            changed[changed.count - 1].length += 1
                        } else {
                            changed.append(Run(vcn: 0, length: 1, lcn: Int64(c)))
                        }
                    }
                    c += 1
                }
            }
            if !changed.isEmpty { try updateBitmap(bm, changed: changed, used: true) }
        }
        badClustersReserved = true
    }

    /// Mutate the shared map only once the selection succeeds. Each touched sector is
    /// queued once, even when many small extents fall in that sector.
    private func updateBitmap(_ bm: ClusterBitmap, changed: [Run], used: Bool) throws {
        let attr = try bitmapAttr()
        let ss = sectorSize
        var sectors: [Range<Int>] = []
        for r in changed {
            guard let lcn = r.lcn, lcn >= 0, r.length > 0, lcn <= Int64(boot.totalClusters) - r.length else {
                throw NTFSError.corrupt("$Bitmap cluster range")
            }
            let first = Int(lcn) >> 3, last = Int(lcn + r.length - 1) >> 3
            sectors.append((first / ss * ss)..<min(bm.count, (last / ss + 1) * ss))
        }
        for r in changed {
            for c in Int(r.lcn!)..<Int(r.lcn! + r.length) {
                let mask = UInt8(1) << (c & 7)
                if used { bm[c >> 3] |= mask } else { bm[c >> 3] &= ~mask }
            }
        }
        do {
            var through = 0
            for range in sectors.sorted(by: { $0.lowerBound < $1.lowerBound }) where range.upperBound > through {
                let from = max(through, range.lowerBound)
                try writeNonResident(attr, offset: UInt64(from), bytes: Array(bm[from..<range.upperBound]))
                through = range.upperBound
            }
        } catch {
            // The device's deferred state or the enclosing undo now owns the truth.
            bitmapCache = nil
            badClustersReserved = false
            throw error
        }
    }

    var sectorSize: Int { dev.sectorSize }

    // MARK: - MFT records

    var mftSizesValid: Bool {
        mftData.initializedSize <= mftData.dataSize &&
            mftData.initializedSize % UInt64(recordSize) == 0 && mftData.dataSize % UInt64(recordSize) == 0
    }

    private func mftBitmapAttr() throws -> Attribute {
        guard let b = try file(MFTRef.mft).attribute(.bitmap) else { throw NTFSError.corrupt("$MFT bitmap") }
        return b
    }

    func mftBitmapCoversInitialized(_ bitmap: Attribute) -> Bool {
        let needed = (mftData.initializedSize / UInt64(recordSize) + 7) / 8
        return bitmap.size >= needed && (!bitmap.nonResident || bitmap.initializedSize >= needed)
    }

    /// Reserves a free MFT record and returns its number and the sequence number to use.
    /// `mftExtensionBelow` asks for an extension record of $MFT itself: one of the records
    /// reserved for that (16…23) or else a free record below that number, never growing $MFT
    /// (which is what is being stored), so it can be read through $MFT's first runs.
    func allocateRecord(mftExtensionBelow: Int? = nil) throws -> (UInt64, UInt16) {
        var bmAttr = try mftBitmapAttr()
        // 2^32 records at most: a bigger $MFT bitmap is damage (and must not be read whole).
        guard bmAttr.size <= 1 << 29, mftBitmapCoversInitialized(bmAttr) else { throw NTFSError.corrupt("$MFT bitmap size") }
        var bits = try read(bmAttr, offset: 0, count: Int(bmAttr.size))
        let recordsInMFT = Int(mftData.dataSize) / recordSize
        var n = Int(MFTRef.firstUser)
        if let limit = mftExtensionBelow {
            // Only records $MFT already holds: raising its initialized size would store $MFT's
            // data again, which is what is going on.
            let end = min(limit, recordsInMFT, bits.count * 8, Int(mftData.initializedSize) / recordSize)
            func free(_ k: Int) throws -> Bool {
                guard bits[k >> 3] & (1 << (k & 7)) == 0 else { return false }
                // A reserved record is only taken when it is not in use (Windows may use them).
                let r = try rawRecord(UInt64(k))
                return r.allSatisfy({ $0 == 0 }) || (r.starts(with: "FILE".utf8) && r.u16(0x16) & 1 == 0)
            }
            guard let k = try (16..<max(16, end)).first(where: free) else { throw NTFSError.noSpace }
            n = k
        } else {
            while n < bits.count * 8, bits[n >> 3] & (1 << (n & 7)) != 0 { n += 1 }
            // Since n is the first free slot, skipping even one uninitialized slot means
            // its bit is set. Neither initialization nor growth may format over that slot.
            guard n <= Int(mftData.initializedSize) / recordSize else {
                throw NTFSError.corrupt("used record beyond the initialized part of $MFT")
            }
        }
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
        try initializeMFT(through: n)
        // An unset bit alone is not proof that a slot is safe to reuse. Check the
        // current record (including pending writes) before reserving it or changing its USN.
        guard n >> 3 < bits.count, bits[n >> 3] & (1 << (n & 7)) == 0 else {
            throw NTFSError.corrupt("$MFT bitmap does not have a free bit for record \(n)")
        }
        let old = try rawRecord(UInt64(n))
        let isFile = old.starts(with: "FILE".utf8)
        guard isFile ? old.u16(0x16) & 1 == 0 : old.allSatisfy({ $0 == 0 }) else {
            throw NTFSError.corrupt("record \(n) is not free despite its $MFT bitmap bit")
        }
        bits[n >> 3] |= 1 << (n & 7)
        try writeAttrValueRange(MFTRef.mft, type: .bitmap, name: [], offset: n >> 3, bytes: [bits[n >> 3]])
        // Sequence number: keep the one the freed record left behind.
        var seq: UInt16 = 1
        if isFile {
            seq = old.u16(0x10)
            if seq == 0 { seq = 1 }
            let usa = Int(old.u16(4))
            if usa >= 0x2A, usa + 2 <= old.count { reusedRecordUSN[UInt64(n)] = old.u16(usa) }
        }
        return (UInt64(n), seq)
    }

    /// Windows extends $MFT ahead of use: the records past its initialized size have never
    /// been written and hold whatever was on the disk before (other drivers read them as
    /// zeros, the check takes them as not there). Before record `n` in that part is used,
    /// every record from the initialized size up to it is written as a free record and the
    /// initialized size is raised past it (in $MFT's record and its mirror copy).
    private func initializeMFT(through n: Int) throws {
        let need = UInt64(n + 1) * UInt64(recordSize)
        guard mftData.initializedSize < need else { return }
        guard var d = try file(MFTRef.mft).data, d.nonResident, need <= d.dataSize, need <= d.allocatedSize else {
            throw NTFSError.corrupt("$MFT data")
        }
        try formatFreeRecords(d, from: Int(d.initializedSize) / recordSize, to: n + 1)
        d.initializedSize = need
        mftData = try storeNonResidentHeader(d)
    }

    /// Ends the state NTFS Drive 1.0 and 1.1 could leave on a volume whose $MFT Windows had
    /// extended ahead of use: files in records past $MFT's initialized size (see
    /// `isRecordPastInitialized`). This driver reads them, Windows and other drivers do not
    /// (to them the directory entries of those files lead nowhere). The slots between the
    /// initialized size and the last such record that are not marked used are written as free
    /// records, then the initialized size is raised past that record (in $MFT's record and its
    /// mirror copy); the files' own records are not touched. Interrupted between the two
    /// steps, the volume is as it was. Nothing is done when a slot marked used there is not
    /// such a record (damage: the check reports it, and `allocateRecord` refuses to format
    /// over it). Returns whether the initialized size was raised.
    @discardableResult
    func repairMFTInitializedSize() throws -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard mftSizesValid, mftData.initializedSize < mftData.dataSize else { return false }
        let bmAttr = try mftBitmapAttr()
        guard bmAttr.size <= 1 << 29 else { return false }
        let first = Int(mftData.initializedSize) / recordSize
        let bits = try read(bmAttr, offset: 0, count: Int(bmAttr.size))
        let end = min(Int(mftData.dataSize) / recordSize, bits.count * 8)
        func used(_ k: Int) -> Bool { bits[k >> 3] & (1 << (k & 7)) != 0 }
        guard first >= Int(MFTRef.firstUser), first < end,
              let last = (first..<end).reversed().first(where: used) else { return false }
        for k in first...last where used(k) {
            guard try isRecordPastInitialized(UInt64(k)) else { return false }
        }
        guard var d = try file(MFTRef.mft).data, d.nonResident else { throw NTFSError.corrupt("$MFT data") }
        let need = UInt64(last + 1) * UInt64(recordSize)
        guard need <= d.dataSize, need <= d.allocatedSize else { return false }
        var k = first
        while k <= last {
            guard !used(k) else { k += 1; continue }
            var upTo = k
            while upTo <= last, !used(upTo) { upTo += 1 }
            try formatFreeRecords(d, from: k, to: upTo)
            k = upTo
        }
        // The free records are on disk before the size that makes them records.
        try dev.flush()
        d.initializedSize = need
        mftData = try storeNonResidentHeader(d)
        for n in first...last { invalidateRecord(UInt64(n)) }
        return true
    }

    /// Writes records `from..<to` of $MFT as free FILE records, in batches.
    private func formatFreeRecords(_ d: Attribute, from: Int, to: Int) throws {
        let perBatch = max(1, (1 << 20) / recordSize)
        var n = from
        while n < to {
            let upTo = min(to, n + perBatch)
            var batch: [UInt8] = []
            batch.reserveCapacity((upTo - n) * recordSize)
            for k in n..<upTo {
                var r = emptyRecord(UInt64(k), sequence: 1, inUse: false)
                Fixup.protect(&r)
                batch += r
            }
            try writeNonResident(d, offset: UInt64(n) * UInt64(recordSize), bytes: batch)
            for k in n..<upTo { invalidateRecord(UInt64(k)) }
            n = upTo
        }
    }

    func freeRecordBit(_ n: UInt64) throws {
        let bmAttr = try mftBitmapAttr()
        guard n >> 3 < bmAttr.size else { throw NTFSError.corrupt("record \(n) beyond $MFT bitmap") }
        var b = try read(bmAttr, offset: n >> 3, count: 1)
        guard b.count == 1 else { throw NTFSError.corrupt("short $MFT bitmap read for record \(n)") }
        b[0] &= ~(1 << UInt8(n & 7))
        try writeAttrValueRange(MFTRef.mft, type: .bitmap, name: [], offset: Int(n >> 3), bytes: b)
    }

    /// Record bytes without requiring a valid/in-use record (for reuse).
    func rawRecord(_ n: UInt64) throws -> [UInt8] {
        var b = try readNonResident(mftData, offset: n * UInt64(recordSize), count: recordSize)
        guard b.count == recordSize else { throw NTFSError.corrupt("short $MFT record \(n)") }
        if b.starts(with: "FILE".utf8) { try Fixup.apply(&b) }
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
            try ed.patchResident(at: frag.offset, valueOffset: offset, bytes)
            try writeRecord(ed.record)
        }
    }

    /// Grows $MFT's data by whole clusters so that it holds at least `minRecords` records.
    /// It grows in big steps (see `mftGrowthRecords`) into the MFT zone, so it stays in few runs
    /// (its runlist has to fit in record 0), and $MFT:$BITMAP grows with it.
    private func extendMFT(minRecords: Int) throws {
        let current = Int(mftData.dataSize) / recordSize
        let initializedBefore = Int(mftData.initializedSize) / recordSize
        /// Record count rounded up to whole clusters.
        func rounded(_ records: Int) -> Int {
            let bytes = (records * recordSize + clusterSize - 1) / clusterSize * clusterSize
            return max(records, bytes / recordSize)
        }
        let step = rounded(max(minRecords, current + mftGrowthRecords(current)))
        let least = rounded(max(minRecords, current + 1))
        // Publish new zero bitmap bytes first. A crash may leave spare bits but must
        // never expose initialized records that have no corresponding allocation bit.
        // Reload record 0 after growing its bitmap because its attributes may move.
        func grow(to records: Int) throws -> Attribute {
            try growMFTBitmap(toBytes: (records + 7) / 8)
            let f = try file(MFTRef.mft)
            guard var data = f.data else { throw NTFSError.corrupt("$MFT data") }
            try resizeNonResident(f, &data, newSize: UInt64(records) * UInt64(recordSize), zeroNew: true)
            return data
        }
        let d: Attribute
        do {
            d = try grow(to: step)
        } catch NTFSError.noSpace where step > least {
            // Nearly full volume: take what is needed now.
            d = try grow(to: least)
        }
        mftData = d
        // Format the new records as free FILE records (they were never cached), and with them
        // the ones the old size held past its initialized size: all of it is initialized now.
        try formatFreeRecords(d, from: min(current, initializedBefore), to: Int(d.dataSize) / recordSize)
    }

    private func growMFTBitmap(toBytes: Int) throws {
        let f = try file(MFTRef.mft)
        guard let a = f.attribute(.bitmap) else { throw NTFSError.corrupt("$MFT bitmap") }
        let newSize = UInt64(align8(toBytes))
        guard newSize > a.size else { return }
        if a.nonResident {
            var aa = a
            // Allocate ahead (doubling), so the bitmap stays in few runs as $MFT grows.
            let ahead = newSize > a.allocatedSize ? max(newSize, a.allocatedSize * 2) : a.allocatedSize
            try resizeNonResident(f, &aa, newSize: newSize, zeroNew: true, allocation: ahead)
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

    /// Changes the size of a non-resident attribute, allocating or freeing clusters (its runlist
    /// may continue in extension records, see `storeNonResident`).
    /// With `zeroNew`, newly allocated clusters are zero-filled (needed for metadata like bitmaps);
    /// otherwise the initialized size protects the new space.
    /// `allocation` (≥ `newSize`) asks for that many bytes of clusters instead of just enough
    /// for `newSize` (room to grow without new runs).
    func resizeNonResident(_ f: NTFSFile, _ a: inout Attribute, newSize: UInt64, zeroNew: Bool,
                           keepInitialized: Bool = false, allocation: UInt64? = nil) throws {
        guard !a.isCompressed, !a.isEncrypted else { throw NTFSError.unsupported("compressed or encrypted file") }
        guard !a.isSparse else { throw NTFSError.unsupported("sparse file") }
        let before = a
        let cs = UInt64(clusterSize)
        let haveClusters = Int64(a.allocatedSize / cs)
        let needClusters = Int64((max(newSize, allocation ?? 0) + cs - 1) / cs)
        // $MFT's own data grows into the MFT zone.
        let isMFTData = f.record == MFTRef.mft && a.type == AttrType.data.rawValue && a.name.isEmpty
        var runs = a.runs
        var added: [Run] = []
        var toFree: [Run] = []
        if needClusters > haveClusters {
            let hint = runs.last(where: { $0.lcn != nil }).map { $0.lcn! + $0.length }
            var newRuns = try allocateClusters(Int(needClusters - haveClusters), hint: hint, forMFT: isMFTData,
                                               unit: allocationUnit(f, a))
            added = newRuns
            var vcn = haveClusters
            for i in newRuns.indices { newRuns[i].vcn = vcn; vcn += newRuns[i].length }
            if zeroNew {
                do {
                    for r in newRuns {
                        let zeros = [UInt8](repeating: 0, count: Int(r.length) * clusterSize)
                        try dev.write(at: UInt64(r.lcn!) * cs, bytes: zeros, undo: false)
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
        // Metadata growing inside clusters it already had: the bytes past the old initialized
        // size may hold anything, so zero them before they become part of the value.
        if zeroNew, newSize > before.initializedSize, before.allocatedSize > before.initializedSize {
            let to = min(newSize, before.allocatedSize)
            do {
                try writeNonResident(before, offset: before.initializedSize,
                                     bytes: [UInt8](repeating: 0, count: Int(to - before.initializedSize)))
            } catch {
                try? freeClusters(added)
                a = before
                throw error
            }
        }
        a.dataSize = newSize
        if zeroNew { a.initializedSize = newSize }
        else if !keepInitialized { a.initializedSize = min(a.initializedSize, newSize) }
        do {
            a = try storeNonResidentHeader(a)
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

    /// Rewrites the attribute records of a non-resident attribute from `a` (runlist and sizes),
    /// splitting it over extension records when it no longer fits (see `storeNonResident`).
    /// Returns the attribute as stored. A runlist that can't be stored at all (no MFT record
    /// left for it) is "no space".
    @discardableResult
    func storeNonResidentHeader(_ a: Attribute) throws -> Attribute {
        try storeNonResident(a)
    }
}
