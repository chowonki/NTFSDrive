import Foundation
import HostLogic
import NTFSCore

// Regression scenarios for `NTFSVolume.restoreWriteAccess`: clearing the dirty flag that an
// interrupted session of this driver leaves (the extension was killed while a written volume
// was mounted), only when the full check finds no structural problem, and never otherwise.

/// A volume written to by a session that never ended: everything is flushed (as after the last
/// sync before the process was killed) but `finishWriting` never ran, so the dirty flag stays
/// set and $LogFile stays emptied. `body` adds to the session.
private func interruptedImage(_ name: String, _ body: (NTFSVolume) throws -> Void = { _ in }) throws -> String {
    let path = try makeImage(name, size: 64 << 20)
    let v = try NTFSVolume(device: try FileDevice(path: path, writable: true))
    let dir = try v.create(in: MFTRef.root, name: "docs", directory: true)
    let f = try v.create(in: dir.record, name: "a.txt", directory: false)
    try v.write(record: f.record, offset: 0, bytes: [UInt8](repeating: 0x41, count: 100_000))
    let g = try v.create(in: MFTRef.root, name: "b.bin", directory: false)
    try v.write(record: g.record, offset: 0, bytes: [UInt8](repeating: 0x42, count: 300_000))
    try body(v)
    try v.dev.flush()
    return path
}

private func open(_ path: String, writable: Bool = true) throws -> NTFSVolume {
    try NTFSVolume(device: try FileDevice(path: path, writable: writable))
}

private func contents(_ path: String) throws -> Data { try Data(contentsOf: URL(fileURLWithPath: path)) }

/// The volume refuses changes (as the extension then mounts it read-only).
private func expectReadOnly(_ path: String, _ what: String) throws {
    let v = try open(path)
    try expect(v.isDirty, "\(what): not dirty")
    try expect(v.readOnlyReason() != nil, "\(what): no read-only reason")
    do {
        _ = try v.create(in: MFTRef.root, name: "must-not-exist", directory: false)
        throw TestFailure(description: "\(what): a dirty volume accepted a change")
    } catch NTFSError.readOnly {}
}

/// The repair must refuse with `why` and leave every byte of the image as it was.
private func expectRefused(_ path: String, _ why: (WriteAccessRepair.Refusal) -> Bool, _ what: String) throws {
    let before = try contents(path)
    for dryRun in [true, false] {
        let r = try open(path).restoreWriteAccess(dryRun: dryRun)
        guard case .refused(let reason) = r.outcome, why(reason) else {
            throw TestFailure(description: "\(what) (dryRun \(dryRun)): \(r.outcome), problems \(r.report?.problems.prefix(5) ?? [])")
        }
    }
    try expect(try contents(path) == before, "\(what): the image was changed by a refused repair")
    try expectReadOnly(path, what)
}

/// Byte offset of `cluster`'s bit in $Bitmap, and its mask.
private func bitmapBit(_ v: NTFSVolume, _ cluster: Int64) throws -> (UInt64, UInt8) {
    guard let bm = try v.file(MFTRef.bitmap).data, let run = bm.runs.first, let lcn = run.lcn,
          cluster / 8 < run.length * Int64(v.clusterSize) else { throw TestFailure(description: "$Bitmap layout") }
    return (UInt64(lcn) * UInt64(v.clusterSize) + UInt64(cluster / 8), UInt8(1 << UInt8(cluster % 8)))
}

private func logFileOffset(_ v: NTFSVolume) throws -> UInt64 {
    guard let d = try v.file(MFTRef.logFile).data, let lcn = d.runs.first?.lcn else { throw TestFailure(description: "$LogFile layout") }
    return UInt64(lcn) * UInt64(v.clusterSize)
}

/// A $LogFile restart page as Windows writes it (4 KB pages), with the client list `inUse`
/// (0xFFFF: no client has the log open) and the restart flags (2: cleanly closed).
private func restartPage(inUse: UInt16, flags: UInt16) -> [UInt8] {
    var p = [UInt8](repeating: 0, count: 4096)
    p.replaceSubrange(0..<4, with: Array("RSTR".utf8))
    p.setLE16(4, 0x1E); p.setLE16(6, 9)          // update sequence array: 8 sectors
    p.setLE32(0x10, 4096); p.setLE32(0x14, 4096) // system and log page size
    p.setLE16(0x18, 0x30)                        // restart area
    p.setLE16(0x1A, 1); p.setLE16(0x1C, 1)       // version 1.1
    p.setLE64(0x30, 0x1234)                      // current LSN
    p.setLE16(0x30 + 0x0C, inUse); p.setLE16(0x30 + 0x0E, flags)
    p.setLE16(0x1E, 1)
    for i in 1..<9 {
        p.setLE16(0x1E + 2 * i, p.le16(i * 512 - 2))
        p.setLE16(i * 512 - 2, 1)
    }
    return p
}

let writeAccessScenarios: [Scenario] = [
    // The case it is for: our own interrupted session, nothing damaged. A dry run says it is
    // possible without writing; the repair clears the flag and the volume is writable again.
    Scenario(name: "write_access_restored_after_interrupted_session") {
        let path = try interruptedImage("wa_restored")
        try expectReadOnly(path, "interrupted")
        let before = try contents(path)
        let dry = try open(path).restoreWriteAccess(dryRun: true)
        try expect(dry.outcome == .possible, "dry run: \(dry.outcome) \(dry.report?.problems ?? [])")
        try expect(dry.markedByThisDriver, "the session's mark was not found")
        try expect(try contents(path) == before, "the dry run changed the image")
        try expect(try open(path).isDirty, "the dry run cleared the flag")

        let v = try open(path)
        let r = v.restoreWriteAccess()
        try expect(r.outcome == .restored, "repair: \(r.outcome) \(r.report?.problems ?? [])")
        try expect(r.report?.problems.isEmpty == true && r.report?.leaks.isEmpty == true, "report: \(String(describing: r.report))")
        try expect(r.markedByThisDriver, "repair: the session's mark was not found")
        try expect(!v.isDirty && v.readOnlyReason() == nil, "still read-only in memory: \(v.readOnlyReason() ?? "")")
        // (What may change: write_access_flag_without_session_mark, write_access_refreshes_stale_entries.)
        try expect(try contents(path).count == before.count, "image size changed")

        let again = try open(path)
        try expect(!again.isDirty && again.readOnlyReason() == nil, "after reopen: \(again.readOnlyReason() ?? "")")
        try expect(again.restoreWriteAccess().outcome == .notNeeded, "second repair is not a no-op")
        let f = try again.create(in: MFTRef.root, name: "after.txt", directory: false)
        try again.write(record: f.record, offset: 0, bytes: Array("written again".utf8))
        let docs = try again.lookup(try again.file(MFTRef.root), name: "docs")
        let old = try again.lookup(try again.file(docs.record), name: "a.txt")
        let data = try again.file(old.record).data!
        try expect(try again.read(data, offset: 0, count: 100_000) == [UInt8](repeating: 0x41, count: 100_000), "old file content")
        try again.finishWriting()
        try expect(!(try open(path, writable: false)).isDirty, "dirty after a clean session")
        return [path]
    },

    // Structural damage: refused, and not one byte changes. (Each kind on its own image.)
    Scenario(name: "write_access_refused_on_structural_problem") {
        // A cluster of a file that $Bitmap calls free: the next allocation would overwrite it.
        var path = try interruptedImage("wa_bad_bitmap")
        do {
            let v = try open(path, writable: false)
            let e = try v.lookup(try v.file(MFTRef.root), name: "b.bin")
            guard let lcn = try v.file(e.record).data?.runs.first?.lcn else { throw TestFailure(description: "b.bin is resident") }
            let (at, mask) = try bitmapBit(v, lcn)
            let raw = try RawImage(path)
            var b = raw.read(at, 1)
            try expect(b[0] & mask != 0, "cluster \(lcn) not marked used")
            b[0] &= ~mask
            raw.write(at, b)
        }
        try expectRefused(path, { $0 == .problemsFound }, "cluster free in $Bitmap")
        let report = try open(path).restoreWriteAccess(dryRun: true).report
        try expect(report?.problems.contains { $0.contains("free in $Bitmap") } == true, "problem not named: \(String(describing: report))")

        // A wrong link count.
        path = try interruptedImage("wa_bad_links")
        do {
            let v = try open(path, writable: false)
            let e = try v.lookup(try v.file(MFTRef.root), name: "b.bin")
            try RawImage(path).editRecord(e.record) { $0.setLE16(0x12, 3) }
        }
        try expectRefused(path, { $0 == .problemsFound }, "link count")

        // An index entry whose file is gone (the record marked free, its bitmap bit too).
        path = try interruptedImage("wa_dangling_entry")
        do {
            let v = try open(path, writable: false)
            let e = try v.lookup(try v.file(MFTRef.root), name: "b.bin")
            try RawImage(path).editRecord(e.record) { $0.setLE16(0x16, 0) }
        }
        try expectRefused(path, { $0 == .problemsFound }, "dangling index entry")

        // $MFTMirr no longer matching $MFT.
        path = try interruptedImage("wa_mirror")
        do {
            let v = try open(path, writable: false)
            guard let lcn = try v.file(MFTRef.mftMirr).data?.runs.first?.lcn else { throw TestFailure(description: "$MFTMirr layout") }
            let raw = try RawImage(path)
            let at = UInt64(lcn) * UInt64(v.clusterSize) + UInt64(3 * v.recordSize) + 0x40
            var b = raw.read(at, 1)
            b[0] ^= 0xFF
            raw.write(at, b)
        }
        try expectRefused(path, { $0 == .problemsFound }, "$MFTMirr differs")

        // A check that can't even finish (a directory's index root destroyed).
        path = try interruptedImage("wa_unreadable")
        do {
            let v = try open(path, writable: false)
            let e = try v.lookup(try v.file(MFTRef.root), name: "docs")
            try RawImage(path).editRecord(e.record) { b in
                guard let p = RawImage.findAttribute(b, 0x90, named: true) else { throw TestFailure(description: "no index root") }
                let value = p + Int(b.le16(p + 0x14))
                b.setLE32(value + 0x10, 0x7FFF_0000)   // first entry far outside the attribute
            }
        }
        try expectRefused(path, { reason in
            if case .checkFailed = reason { return true }
            return reason == .problemsFound
        }, "damaged index root")
        return []
    },

    // A dangling .Trashes entry and an unindexed neighbour can give the same three findings
    // even when the neighbour belongs to a different name. Never relink by proximity.
    Scenario(name: "write_access_dangling_trash_and_unindexed_record") {
        let path = try interruptedImage("wa_trash") { v in
            _ = try v.create(in: MFTRef.root, name: ".Trashes", directory: true)
        }
        let v = try open(path, writable: false)
        let old = try v.resolve("/.Trashes").record
        let other = old + 1
        let raw = try RawImage(path)
        guard let bm = try v.file(MFTRef.mft).attribute(.bitmap), let run = bm.runs.first,
              let lcn = run.lcn, other / 8 < UInt64(run.length) * UInt64(v.clusterSize),
              other < UInt64(try mftLayout(v).records) else { throw TestFailure(description: "fixture: $MFT bitmap") }
        let start = UInt64(lcn) * UInt64(v.clusterSize)
        let byte = start + old / 8
        try expect(raw.read(start + other / 8, 1)[0] & (1 << UInt8(other % 8)) == 0, "fixture: neighbour already allocated")
        raw.write(try raw.recordOffset(other), raw.read(try raw.recordOffset(old), raw.recordSize))
        try raw.editRecord(old) { $0.setLE16(0x16, 0) }
        raw.write(byte, [raw.read(byte, 1)[0] & ~(1 << UInt8(old % 8))])
        for name in [".Trashes", ".Another"] {
            try raw.editRecord(other) { b in
                b.setLE32(0x2C, UInt32(other))
                guard let p = RawImage.findAttribute(b, 0x30) else { throw TestFailure(description: "fixture: $FILE_NAME") }
                let value = p + Int(b.le16(p + 0x14))
                try expect(Int(b[value + 0x40]) == name.utf16.count, "fixture: name length")
                for (i, u) in name.utf16.enumerated() { b.setLE16(value + 0x42 + i * 2, u) }
            }
            let report = try open(path, writable: false).checkReport()
            // (A name no directory lists is what an interrupted create, rename or delete
            // leaves: harmless, a leak. The other two are damage.)
            let expected = ["record \(other): in-use true but MFT bitmap false",
                            "dir \(MFTRef.root): \".Trashes\" → free record \(old)"]
            try expect(report.problems.sorted() == expected.sorted()
                       && report.leaks == ["record \(other): 1 names, 0 index entries (a name no directory lists)"],
                       "\(name): \(report.problems) \(report.leaks)")
            try expectRefused(path, { $0 == .problemsFound }, "dangling .Trashes beside \(name)")
        }
        return []
    },

    // Windows hibernated / Fast Startup: its memory image holds file system state. Refused with
    // that reason, whatever the check says.
    Scenario(name: "write_access_refused_when_hibernated") {
        for tag in ["hibr", "HIBR"] {
            let path = try interruptedImage("wa_hiber_\(tag)") { v in
                let h = try v.create(in: MFTRef.root, name: "hiberfil.sys", directory: false)
                try v.write(record: h.record, offset: 0, bytes: Array(tag.utf8) + [UInt8](repeating: 0, count: 8188))
            }
            try expectRefused(path, { $0 == .hibernated }, "hiberfil.sys \(tag)")
        }
        // A hiberfil.sys that is not active (zeroed header) does not block.
        let path = try interruptedImage("wa_hiber_idle") { v in
            let h = try v.create(in: MFTRef.root, name: "hiberfil.sys", directory: false)
            try v.write(record: h.record, offset: 0, bytes: [UInt8](repeating: 0, count: 8192))
        }
        try expect(try open(path).restoreWriteAccess().outcome == .restored, "inactive hiberfil.sys blocked the repair")
        // "wake": an image Windows already resumed from (left after a normal resume and a full
        // shutdown). Not hibernated, as in ntfs-3g; an unfinished resume shows in $LogFile.
        let woken = try interruptedImage("wa_hiber_wake") { v in
            let h = try v.create(in: MFTRef.root, name: "hiberfil.sys", directory: false)
            try v.write(record: h.record, offset: 0, bytes: Array("wake".utf8) + [UInt8](repeating: 0, count: 8188))
        }
        try expect(try open(woken).restoreWriteAccess().outcome == .restored, "a resumed-from (wake) hiberfil.sys blocked the repair")
        return [path, woken]
    },

    // $LogFile: a chkdsk marker or unfinished Windows changes are refused as such; a journal
    // Windows closed cleanly means the dirty flag is Windows' own (it found damage), not ours.
    Scenario(name: "write_access_refused_by_logfile_state") {
        func withLog(_ name: String, _ page: [UInt8]) throws -> String {
            let path = try interruptedImage(name)
            let at = try logFileOffset(try open(path, writable: false))
            let raw = try RawImage(path)
            raw.write(at, page)
            raw.write(at + 4096, page)
            return path
        }
        var chkd = restartPage(inUse: 0xFFFF, flags: 2)
        chkd.replaceSubrange(0..<4, with: Array("CHKD".utf8))
        try expectRefused(try withLog("wa_log_chkd", chkd), { reason in
            if case .windowsJournal(let why) = reason { return why == .chkdskMarker && why.description.contains("chkdsk") }
            return false
        }, "CHKD journal")
        try expectRefused(try withLog("wa_log_unfinished", restartPage(inUse: 0, flags: 0)), { reason in
            if case .windowsJournal(let why) = reason { return why == .unfinished }
            return false
        }, "unfinished journal")
        try expectRefused(try withLog("wa_log_garbage", [UInt8](repeating: 0x5A, count: 4096)), { reason in
            if case .windowsJournal = reason { return true }
            return false
        }, "damaged journal")
        try expectRefused(try withLog("wa_log_windows_clean", restartPage(inUse: 0xFFFF, flags: 2)),
                          { $0 == .markedByWindows }, "dirty flag beside a clean Windows journal")
        return []
    },

    // A volume without the flag: nothing to do and nothing written, also in the middle of a
    // session of the same volume object (which `finishWriting` ends, not the repair).
    Scenario(name: "write_access_clean_volume_is_noop") {
        let path = try makeImage("wa_clean", size: 64 << 20)
        do {
            let v = try open(path)
            _ = try v.create(in: MFTRef.root, name: "x", directory: true)
            try v.finishWriting()
        }
        let before = try contents(path)
        for dryRun in [true, false] {
            let r = try open(path).restoreWriteAccess(dryRun: dryRun)
            try expect(r.outcome == .notNeeded && r.report == nil, "clean volume (dryRun \(dryRun)): \(r.outcome)")
        }
        try expect(try contents(path) == before, "a clean volume was written to")

        let v = try open(path)
        _ = try v.create(in: MFTRef.root, name: "y", directory: true)
        try expect(v.isDirty, "no dirty flag during a session")
        try expect(v.restoreWriteAccess().outcome == .refused(.sessionOpen), "repair inside a running session")
        try expect(v.isDirty, "the flag was cleared under a running session")
        try v.finishWriting()
        return [path]
    },

    // The "-n" path (dry run) never writes: it works on a device opened read-only, where any
    // write would fail, and leaves the image as it is; the repair itself needs a writable device.
    Scenario(name: "write_access_dry_run_never_writes") {
        let path = try interruptedImage("wa_dry")
        let before = try contents(path)
        final class CountingDevice: BlockDevice {
            let inner: FileDevice
            var writes = 0, flushes = 0
            init(_ d: FileDevice) { inner = d }
            var sectorSize: Int { inner.sectorSize }
            var size: UInt64 { inner.size }
            var isWritable: Bool { true }
            func readAligned(at offset: UInt64, into buffer: UnsafeMutableRawBufferPointer) throws { try inner.readAligned(at: offset, into: buffer) }
            func writeAligned(at offset: UInt64, from buffer: UnsafeRawBufferPointer) throws { writes += 1; try inner.writeAligned(at: offset, from: buffer) }
            func flush() throws { flushes += 1; try inner.flush() }
        }
        // Read-only device: the dry run still answers; the repair refuses.
        try expect(try open(path, writable: false).restoreWriteAccess(dryRun: true).outcome == .possible, "dry run on a read-only device")
        try expect(try open(path, writable: false).restoreWriteAccess().outcome == .refused(.deviceReadOnly), "repair on a read-only device")
        // Writable device: the dry run issues no write at all; so does a full check.
        let counting = CountingDevice(try FileDevice(path: path, writable: true))
        let v = try NTFSVolume(device: counting)
        try expect(v.restoreWriteAccess(dryRun: true).outcome == .possible, "dry run")
        _ = try v.checkReport()
        _ = v.readOnlyReason()
        try expect(counting.writes == 0, "\(counting.writes) writes during a dry run")
        try expect(try contents(path) == before, "the image changed")
        try expect(v.restoreWriteAccess().outcome == .restored, "repair")
        try expect(counting.writes >= 1 && counting.flushes >= 1, "repair: \(counting.writes) writes, \(counting.flushes) flushes")
        return [path]
    },

    // Leaks do not block: a file deleted while open and never released, clusters and an MFT
    // record marked used that nothing uses. They are reported, and writing works afterwards.
    Scenario(name: "write_access_leaks_do_not_block") {
        var orphan: UInt64 = 0
        let path = try interruptedImage("wa_leaks") { v in
            let f = try v.create(in: MFTRef.root, name: "open-and-deleted.bin", directory: false)
            try v.write(record: f.record, offset: 0, bytes: [UInt8](repeating: 0x43, count: 200_000))
            try v.remove(from: MFTRef.root, name: "open-and-deleted.bin", keepOpen: true)
            orphan = f.record
            // What unmount does while the file is still open: the volume stays dirty.
            try v.finishWriting()
            try expect(v.isDirty, "finishWriting cleared the flag with an orphan left")
        }
        do {
            let v = try open(path, writable: false)
            let raw = try RawImage(path)
            // Three clusters at the end of the volume, owned by nothing.
            for c in Int64(v.boot.totalClusters) - 10..<Int64(v.boot.totalClusters) - 7 {
                let (at, mask) = try bitmapBit(v, c)
                var b = raw.read(at, 1)
                try expect(b[0] & mask == 0, "cluster \(c) is in use")
                b[0] |= mask
                raw.write(at, b)
            }
            // A free record with its $MFT bitmap bit set.
            guard let bm = try v.file(MFTRef.mft).attribute(.bitmap), let lcn = bm.runs.first?.lcn else { throw TestFailure(description: "$MFT bitmap") }
            let spare: UInt64 = 60
            let at = UInt64(lcn) * UInt64(v.clusterSize) + spare / 8
            var b = raw.read(at, 1)
            try expect(b[0] & (1 << UInt8(spare % 8)) == 0, "record \(spare) is in use")
            b[0] |= 1 << UInt8(spare % 8)
            raw.write(at, b)
        }
        let all = try open(path, writable: false).check()
        try expect(all.count == 3, "check: \(all)")
        let dry = try open(path).restoreWriteAccess(dryRun: true)
        try expect(dry.outcome == .possible && dry.report?.problems.isEmpty == true, "dry run: \(dry.outcome) \(dry.report?.problems ?? [])")
        let leaks = dry.report?.leaks ?? []
        try expect(leaks.count == 3 && leaks.contains { $0.contains("record \(orphan):") && $0.contains("orphaned") }
                   && leaks.contains { $0.hasPrefix("3 clusters marked used") } && leaks.contains { $0.contains("record 60:") },
                   "leaks: \(leaks)")
        try expect(try open(path).restoreWriteAccess().outcome == .restored, "leaks blocked the repair")
        let v = try open(path)
        try expect(v.readOnlyReason() == nil, "read-only: \(v.readOnlyReason() ?? "")")
        // Writing leaves the leaked record, clusters and orphan alone.
        for i in 0..<40 {
            let f = try v.create(in: MFTRef.root, name: "new-\(i).bin", directory: false)
            try v.write(record: f.record, offset: 0, bytes: [UInt8](repeating: UInt8(i), count: 50_000))
        }
        try v.finishWriting()
        let after = try open(path, writable: false).checkReport()
        try expect(after.problems.isEmpty, "problems after writing: \(after.problems)")
        try expect(Set(after.leaks) == Set(leaks), "leaks changed: \(after.leaks)")
        let o = try open(path, writable: false).file(orphan)
        try expect(o.fileNames.isEmpty && o.data?.size == 200_000, "the orphan was touched")

        // A nameless record that claims more than one link is damage, not a leak (count 1 is
        // what 1.0/1.1 left: Review6.swift).
        let bad = try interruptedImage("wa_nameless") { v in
            let f = try v.create(in: MFTRef.root, name: "gone.bin", directory: false)
            try v.remove(from: MFTRef.root, name: "gone.bin", keepOpen: true)
            orphan = f.record
        }
        try RawImage(bad).editRecord(orphan) { $0.setLE16(0x12, 2) }
        try expectRefused(bad, { $0 == .problemsFound }, "nameless record with a link count")
        return []
    },

    // Whose flag it is. A session of this driver leaves its mark in $Volume's record with the
    // flag (also across a label change) and takes it away with the flag; a flag set by anything
    // else has no mark. The repair does not refuse such a flag (earlier versions left none), but
    // says that it is not proven to be ours, so nobody is told "only our own mark is cleared".
    Scenario(name: "write_access_flag_without_session_mark") {
        func markBytes(_ path: String) throws -> [UInt8] {
            let raw = try RawImage(path)
            let at = try raw.recordOffset(3)
            return raw.read(at + UInt64(raw.recordSize - 24), 16)
        }
        let path = try makeImage("wa_foreign_flag", size: 64 << 20)
        do {
            let v = try open(path)
            let f = try v.create(in: MFTRef.root, name: "kept.txt", directory: false)
            try v.write(record: f.record, offset: 0, bytes: Array("kept".utf8))
            try expect(try markBytes(path) != [UInt8](repeating: 0, count: 16), "no mark during a session")
            _ = try v.setVolumeName("Renamed")
            try v.dev.flush()
            try expect(try markBytes(path) != [UInt8](repeating: 0, count: 16), "the mark was lost when the label changed")
            try expect(try open(path, writable: false).restoreWriteAccess(dryRun: true).markedByThisDriver, "mark not recognised mid-session")
            try v.finishWriting()
        }
        try expect(try markBytes(path) == [UInt8](repeating: 0, count: 16), "the mark outlived a clean session")
        try expect(!(try open(path, writable: false)).isDirty, "dirty after a clean session")
        // Not our session: the flag alone is set in both copies of $Volume (as Windows sets it
        // when it finds damage; the journal is empty as another driver leaves it).
        let raw = try RawImage(path)
        func setDirty(_ at: UInt64) throws {
            var b = raw.read(at, raw.recordSize)
            guard let p = RawImage.findAttribute(b, 0x70, named: false) else { throw TestFailure(description: "no $VOLUME_INFORMATION") }
            let flags = p + Int(b.le16(p + 0x14)) + 10
            b[flags] |= 1
            raw.write(at, b)
        }
        let v0 = try open(path, writable: false)
        guard let mirror = try v0.file(MFTRef.mftMirr).data?.runs.first?.lcn else { throw TestFailure(description: "$MFTMirr layout") }
        try setDirty(try raw.recordOffset(3))
        try setDirty(UInt64(mirror) * UInt64(v0.clusterSize) + UInt64(3 * v0.recordSize))
        try expectReadOnly(path, "foreign flag")
        let before = try contents(path)
        let dry = try open(path).restoreWriteAccess(dryRun: true)
        try expect(dry.outcome == .possible && !dry.markedByThisDriver, "dry run: \(dry.outcome), ours \(dry.markedByThisDriver)")
        let r = try open(path).restoreWriteAccess()
        try expect(r.outcome == .restored && !r.markedByThisDriver, "repair: \(r.outcome), ours \(r.markedByThisDriver)")
        // Nothing but the flag changed here (no stale entries): a few bytes of two records.
        let after = try contents(path)
        var changed = 0
        before.withUnsafeBytes { (a: UnsafeRawBufferPointer) in after.withUnsafeBytes { (b: UnsafeRawBufferPointer) in
            for i in 0..<a.count where a[i] != b[i] { changed += 1 }
        } }
        try expect(changed > 0 && changed <= 16, "\(changed) bytes changed by clearing one flag")
        // An interrupted session of ours is recognised as such, also when it is refused.
        let ours = try interruptedImage("wa_own_flag")
        try expect(try open(ours).restoreWriteAccess(dryRun: true).markedByThisDriver, "own session not recognised")
        let e = try open(ours, writable: false).lookup(try open(ours, writable: false).file(MFTRef.root), name: "b.bin")
        try RawImage(ours).editRecord(e.record) { $0.setLE16(0x12, 3) }
        let refused = try open(ours).restoreWriteAccess()
        try expect(refused.outcome == .refused(.problemsFound) && refused.markedByThisDriver, "refused: \(refused.outcome), ours \(refused.markedByThisDriver)")
        // The extension and the app say so instead of claiming the mark is ours.
        let ext = try String(contentsOf: repoRoot.appendingPathComponent("FSExtension/Ext/NTFSFS.swift"), encoding: .utf8)
        try expect(ext.contains("ours: repair?.markedByThisDriver") && ext.contains("남겼다는 기록은 없습니다"), "the extension does not tell an unproven mark")
        try expect(HostLogic.restoreWriteConfirmation(volume: "x").message.contains("다른 NTFS 드라이버"), "the confirmation does not mention other origins")
        return [path]
    },

    // The copies of size and time in directory entries (what Windows lists a directory from)
    // are stale for the files an interrupted session changed after its last sync point. The
    // check counts them without calling them problems; the repair brings them up to date
    // before it clears the flag; a dry run leaves them.
    Scenario(name: "write_access_refreshes_stale_entries") {
        var linked: UInt64 = 0
        let path = try interruptedImage("wa_stale") { v in
            // A file with two names, synced, then grown: both entries go stale.
            let f = try v.create(in: MFTRef.root, name: "two-names.bin", directory: false)
            let docs = try v.lookup(try v.file(MFTRef.root), name: "docs")
            _ = try v.link(record: f.record, to: docs.record, name: "second-name.bin")
            try v.finishWriting()   // the last sync point: every entry is current
            try v.write(record: f.record, offset: 0, bytes: [UInt8](repeating: 0x44, count: 70_000))
            linked = f.record
            let a = try v.lookup(try v.file(docs.record), name: "a.txt")
            try v.write(record: a.record, offset: 100_000, bytes: [UInt8](repeating: 0x41, count: 20_000))
        }
        func entry(_ v: NTFSVolume, _ dir: String?, _ name: String) throws -> DirEntry {
            var d = try v.file(MFTRef.root)
            if let dir { d = try v.file(try v.lookup(d, name: dir).record) }
            return try v.lookup(d, name: name)
        }
        do {
            let v = try open(path, writable: false)
            try expect(try entry(v, "docs", "a.txt").fileName.dataSize == 100_000 && entry(v, nil, "two-names.bin").fileName.dataSize == 0,
                       "the entries are not stale: the scenario tests nothing")
            let report = try v.checkReport()
            try expect(report.problems.isEmpty && report.leaks.isEmpty, "stale entries reported as damage: \(report)")
            let a = try entry(v, "docs", "a.txt").record, b = try entry(v, nil, "b.bin").record
            try expect(Set([a, linked]).isSubset(of: Set(report.staleEntries)) && !report.staleEntries.contains(b),
                       "stale entries: \(report.staleEntries) (a.txt \(a), two-names.bin \(linked), b.bin \(b) is current)")
            try expect(try v.check().isEmpty, "check() lists stale entries as findings")
        }
        let before = try contents(path)
        let dry = try open(path).restoreWriteAccess(dryRun: true)
        try expect(dry.outcome == .possible && (dry.report?.staleEntries.count ?? 0) >= 2, "dry run: \(dry.outcome)")
        try expect(try contents(path) == before, "the dry run refreshed entries")
        try expect(try open(path).restoreWriteAccess().outcome == .restored, "repair")
        let v = try open(path, writable: false)
        try expect(!v.isDirty, "still dirty")
        for (dir, name, size) in [("docs" as String?, "a.txt", 120_000), (nil, "b.bin", 300_000), (nil, "two-names.bin", 70_000),
                                  ("docs", "second-name.bin", 70_000)] {
            let e = try entry(v, dir, name)
            let f = try v.file(e.record)
            try expect(e.fileName.dataSize == UInt64(size) && f.data?.size == UInt64(size), "\(name): entry says \(e.fileName.dataSize) bytes")
            try expect(e.fileName.allocatedSize >= UInt64(size), "\(name): entry says \(e.fileName.allocatedSize) bytes allocated")
            guard let si = f.standardInfo else { throw TestFailure(description: "\(name): no $STANDARD_INFORMATION") }
            try expect(e.fileName.modified == si.le64(8), "\(name): entry's time is stale")
            let data = try v.read(f.data!, offset: 0, count: size)
            try expect(data.count == size && Set(data).count == 1, "\(name): content changed")
        }
        let report = try v.checkReport()
        try expect(report.problems.isEmpty && report.staleEntries.isEmpty, "after the repair: \(report)")
        return [path]
    },

    // The dirty flag goes to $MFT's copy of $Volume first and to $MFTMirr's second. Interrupted
    // between the two, an untouched volume has the flag in one copy only. That is not damage:
    // the repair clears it (bringing the copies together), and the other way round the volume
    // is simply clean.
    Scenario(name: "write_access_flag_in_one_copy_only") {
        func setDirty(_ raw: RawImage, _ at: UInt64) throws {
            var b = raw.read(at, raw.recordSize)
            guard let p = RawImage.findAttribute(b, 0x70, named: false) else { throw TestFailure(description: "no $VOLUME_INFORMATION") }
            b[p + Int(b.le16(p + 0x14)) + 10] |= 1
            raw.write(at, b)
        }
        func mirrorOffset(_ path: String) throws -> UInt64 {
            let v = try open(path, writable: false)
            guard let lcn = try v.file(MFTRef.mftMirr).data?.runs.first?.lcn else { throw TestFailure(description: "$MFTMirr layout") }
            return UInt64(lcn) * UInt64(v.clusterSize) + UInt64(3 * v.recordSize)
        }
        func cleanImage(_ name: String) throws -> String {
            let path = try makeImage(name, size: 64 << 20)
            let v = try open(path)
            _ = try v.create(in: MFTRef.root, name: "dir", directory: true)
            try v.finishWriting()
            return path
        }
        // The real thing: the device dies right after the first write of the flag.
        final class DyingDevice: BlockDevice {
            let inner: FileDevice
            var writesLeft: Int
            var offsets: [UInt64] = []
            init(_ d: FileDevice, writesLeft: Int) { inner = d; self.writesLeft = writesLeft }
            var sectorSize: Int { inner.sectorSize }
            var size: UInt64 { inner.size }
            var isWritable: Bool { true }
            func readAligned(at offset: UInt64, into buffer: UnsafeMutableRawBufferPointer) throws { try inner.readAligned(at: offset, into: buffer) }
            func writeAligned(at offset: UInt64, from buffer: UnsafeRawBufferPointer) throws {
                // (Emptying $LogFile comes first, in 1 MB pieces: not counted.)
                if buffer.count > 65536 { return try inner.writeAligned(at: offset, from: buffer) }
                guard writesLeft > 0 else { throw NTFSError.io("the device is gone") }
                writesLeft -= 1
                offsets.append(offset)
                try inner.writeAligned(at: offset, from: buffer)
            }
            func flush() throws { try inner.flush() }
        }
        let path = try cleanImage("wa_split")
        do {
            let dying = DyingDevice(try FileDevice(path: path, writable: true), writesLeft: 1)
            let v = try NTFSVolume(device: dying)
            do {
                _ = try v.create(in: MFTRef.root, name: "never", directory: true)
                throw TestFailure(description: "a change went through on a dead device")
            } catch let e as NTFSError { _ = e }
            v.dev.discardDeferred()
            let raw = try RawImage(path)
            try expect(dying.offsets == [try raw.recordOffset(3)], "the first write was not $MFT's copy of $Volume: \(dying.offsets)")
        }
        try expectReadOnly(path, "flag in $MFT only")
        try expect(try open(path, writable: false).check().isEmpty, "check: \(try open(path, writable: false).check())")
        let dry = try open(path).restoreWriteAccess(dryRun: true)
        try expect(dry.outcome == .possible && dry.markedByThisDriver, "dry run: \(dry.outcome) \(dry.report?.problems ?? [])")
        try expect(try open(path).restoreWriteAccess().outcome == .restored, "repair")
        do {
            let v = try open(path)
            try expect(!v.isDirty && v.readOnlyReason() == nil, "after the repair: \(v.readOnlyReason() ?? "")")
            let raw = try RawImage(path)
            // The copies agree again, byte for byte (but for the fixup counters).
            var a = raw.read(try raw.recordOffset(3), raw.recordSize), b = raw.read(try mirrorOffset(path), raw.recordSize)
            for i in stride(from: 510, to: raw.recordSize, by: 512) { a[i] = 0; a[i + 1] = 0; b[i] = 0; b[i + 1] = 0 }
            let usa = Int(a.le16(4))
            a.setLE16(usa, 0); b.setLE16(usa, 0)
            try expect(a == b, "$Volume's copies still differ after the repair")
            _ = try v.create(in: MFTRef.root, name: "after", directory: true)
            try v.finishWriting()
        }
        // The other way round (the flag was being cleared): the volume is clean and writable.
        let other = try cleanImage("wa_split_mirror")
        try setDirty(try RawImage(other), try mirrorOffset(other))
        do {
            let v = try open(other)
            try expect(!v.isDirty && v.readOnlyReason() == nil, "flag in $MFTMirr only: \(v.readOnlyReason() ?? "")")
            try expect(try v.check().isEmpty, "check: \(try v.check())")
            try expect(v.restoreWriteAccess().outcome == .notNeeded, "repair of a clean volume")
            _ = try v.create(in: MFTRef.root, name: "after", directory: true)
            try v.finishWriting()
        }
        // Any other difference between the copies is still damage.
        let bad = try cleanImage("wa_split_bad")
        do {
            let raw = try RawImage(bad)
            try setDirty(raw, try raw.recordOffset(3))
            let at = try mirrorOffset(bad)
            var b = raw.read(at, raw.recordSize)
            guard let p = RawImage.findAttribute(b, 0x70, named: false) else { throw TestFailure(description: "no $VOLUME_INFORMATION") }
            b[p + Int(b.le16(p + 0x14)) + 10] |= 0x08   // another volume flag
            raw.write(at, b)
        }
        try expectRefused(bad, { $0 == .problemsFound }, "copies of $Volume differing beyond the dirty flag")
        return [path, other]
    },

    // A write that fails while the flag is being cleared: the result must say what the device
    // holds. Either the original record is back (refused, still dirty), or the state is told
    // to be unknown; never "refused, nothing changed" over a device that mounts writable, and
    // nothing is left behind to be written later.
    Scenario(name: "write_access_failed_write_is_reported_truthfully") {
        final class FailingDevice: BlockDevice {
            let inner: FileDevice
            /// Writes (1-based) that fail; flushes fail when `failFlush`.
            var failing: (Int) -> Bool = { _ in false }
            var failFlush = false
            var writes = 0
            init(_ d: FileDevice) { inner = d }
            var sectorSize: Int { inner.sectorSize }
            var size: UInt64 { inner.size }
            var isWritable: Bool { true }
            func readAligned(at offset: UInt64, into buffer: UnsafeMutableRawBufferPointer) throws { try inner.readAligned(at: offset, into: buffer) }
            func writeAligned(at offset: UInt64, from buffer: UnsafeRawBufferPointer) throws {
                writes += 1
                if failing(writes) { throw NTFSError.io("injected write") }
                try inner.writeAligned(at: offset, from: buffer)
            }
            func flush() throws {
                if failFlush { throw NTFSError.io("injected flush") }
                try inner.flush()
            }
        }
        /// An interrupted volume without stale entries: the repair writes $Volume's two copies only.
        func image(_ name: String) throws -> String {
            let path = try makeImage(name, size: 64 << 20)
            let v = try open(path)
            _ = try v.create(in: MFTRef.root, name: "dir", directory: true)
            try v.finishWriting()
            _ = try v.create(in: MFTRef.root, name: "dir2", directory: true)
            try v.finishWriting()   // (entries current)
            let f = try v.create(in: MFTRef.root, name: "open.bin", directory: false)
            try v.remove(from: MFTRef.root, name: "open.bin", keepOpen: true)   // keeps the session open
            _ = f
            try v.finishWriting()
            try v.dev.flush()
            try expect(v.isDirty, "\(name): the session ended")
            return path
        }
        func attempt(_ name: String, _ arrange: (FailingDevice) -> Void) throws -> (String, WriteAccessRepair, NTFSVolume, FailingDevice) {
            let path = try image(name)
            let dev = FailingDevice(try FileDevice(path: path, writable: true))
            let v = try NTFSVolume(device: dev)
            try expect(v.restoreWriteAccess(dryRun: true).report?.staleEntries.isEmpty == true, "\(name): stale entries in the test image")
            arrange(dev)
            return (path, v.restoreWriteAccess(), v, dev)
        }
        /// The result agrees with the device, now and after the deferred-write timer could have run.
        func verify(_ what: String, _ path: String, _ r: WriteAccessRepair, _ v: NTFSVolume) throws {
            let now = try contents(path)
            let dirty = try open(path, writable: false).isDirty
            switch r.outcome {
            case .refused(.writeFailed):
                try expect(dirty, "\(what): reported as refused, but the device is clean")
                try expect(v.isDirty && v.readOnlyReason() != nil, "\(what): refused, but the volume object thinks it is writable")
                try expectReadOnly(path, what)
            case .uncertain:
                try expect(v.isDirty == dirty, "\(what): the volume object says dirty \(v.isDirty), the device \(dirty)")
            default:
                throw TestFailure(description: "\(what): \(r.outcome)")
            }
            Thread.sleep(forTimeInterval: 1.2)
            try expect(try contents(path) == now, "\(what): the image changed after the repair returned")
            try expect(try open(path, writable: false).check().filter { !$0.contains("orphaned") }.isEmpty, "\(what): check")
        }
        // (a) The second write ($MFTMirr's copy) fails once: the original goes back.
        var (path, r, v, dev) = try attempt("wa_fail_second") { d in d.failing = { $0 == 2 } }
        try expect(r.outcome == .refused(.writeFailed("I/O error: injected write")), "second write fails once: \(r.outcome)")
        try expect(dev.writes >= 4, "the original record was not written back (\(dev.writes) writes)")
        try verify("second write fails once", path, r, v)
        dev.failing = { _ in false }
        try expect(try open(path).restoreWriteAccess().outcome == .restored, "a later attempt")
        // (b) Every write from the second on fails: the device has the flag cleared in $MFT, and
        // the result does not claim otherwise.
        (path, r, v, dev) = try attempt("wa_fail_from_second") { d in d.failing = { $0 >= 2 } }
        guard case .uncertain = r.outcome else { throw TestFailure(description: "writes fail from the second on: \(r.outcome)") }
        try verify("writes fail from the second on", path, r, v)
        // (c) The first write fails: nothing reached the device.
        (path, r, v, dev) = try attempt("wa_fail_first") { d in d.failing = { $0 == 1 } }
        try verify("first write fails", path, r, v)
        try expect(try open(path, writable: false).isDirty, "first write fails: the flag is gone")
        // (d) Only the flush fails (both copies were written): not reported as unchanged.
        (path, r, v, dev) = try attempt("wa_fail_flush") { d in d.failFlush = true }
        guard case .uncertain = r.outcome else { throw TestFailure(description: "flush fails: \(r.outcome)") }
        try verify("flush fails", path, r, v)
        // (e) Refreshing stale entries fails before the flag is touched: refused, still dirty.
        let stale = try interruptedImage("wa_fail_refresh")
        let sdev = FailingDevice(try FileDevice(path: stale, writable: true))
        let sv = try NTFSVolume(device: sdev)
        sdev.failing = { _ in true }
        let sr = sv.restoreWriteAccess()
        try expect(sr.outcome == .refused(.writeFailed("I/O error: injected write")), "refresh fails: \(sr.outcome)")
        try verify("refresh fails", stale, sr, sv)
        return []
    },

    // The app's side: what it reads from the extension's check output, and that the phrases it
    // looks for are the ones the extension prints.
    Scenario(name: "host_write_access_summaries") {
        func repair(_ r: ScriptResult, mounted: Bool = true) -> HostLogic.RepairSummary {
            HostLogic.repairSummary(r, extensionEnabled: true, fullDiskAccess: true, wasMounted: mounted)
        }
        let done = repair(.ok("NTFS: 자료 검사 (MFT 레코드)\nNTFS: 문제 없음\nNTFS: 쓰기 다시 허용: 완료 — ‘안전하게 꺼내지 않음’ 표시를 지웠습니다. 다시 연결하면 쓸 수 있습니다.\n"))
        try expect(done.restored && !done.found && done.summary.contains("지웠습니다") && done.summary.contains("다시 연결합니다"), "done: \(done)")
        try expect(repair(.ok("NTFS: 문제 없음\nNTFS: 쓰기 다시 허용: 완료 — x\n"), mounted: false).summary.contains("‘연결’"), "done, unmounted")
        let hib = repair(.ok("NTFS: 문제 없음\nNTFS: 쓰기 다시 허용 안 함: Windows가 최대 절전 또는 ‘빠른 시작’ 상태입니다. 아무것도 바꾸지 않았습니다.\n"))
        try expect(!hib.restored && !hib.found && hib.summary.contains("허용하지 않았습니다") && hib.summary.contains("빠른 시작"), "hibernated: \(hib)")
        let found = repair(.failed("NTFS: cluster 9 used by 30 but free in $Bitmap\nNTFS: 문제 1개 발견\nNTFS: 쓰기 다시 허용 안 함: 구조 문제가 있습니다. Windows에서 chkdsk /f로 고치세요. 아무것도 바꾸지 않았습니다.\n", status: 1))
        try expect(!found.restored && found.found && found.summary.contains("chkdsk") && found.summary.contains("바꾸지 않았습니다")
                   && found.summary.contains("다시 연결하지 않았습니다"), "found: \(found)")
        // "완료" next to problems or a refusal is never taken as done.
        try expect(!repair(.failed("NTFS: 문제 1개 발견\nNTFS: 쓰기 다시 허용: 완료 — x\n", status: 1)).restored, "done despite problems")
        try expect(!repair(.ok("NTFS: 문제 없음\nNTFS: 쓰기 다시 허용: 완료 — x\nNTFS: 쓰기 다시 허용 안 함: y\n")).restored, "done despite a refusal")
        let none = repair(.ok("NTFS: 문제 없음\nNTFS: 쓰기 다시 허용: 필요 없음 — 표시가 없습니다.\nNTFS: 읽기 전용: 디스크가 쓰기 금지 상태입니다.\n"))
        try expect(!none.restored && !none.ok && none.summary.contains("바꿀 것이 없습니다") && none.summary.contains("쓰기 금지"), "not needed: \(none)")
        let writable = repair(.ok("NTFS: 문제 없음\nNTFS: 쓰기 다시 허용: 필요 없음 — 표시가 없습니다.\n"))
        try expect(!writable.restored && writable.ok && writable.summary.contains("지금도 쓸 수 있습니다"), "not needed, writable: \(writable)")
        let unsure = repair(.ok("NTFS: 문제 없음\nNTFS: 쓰기 다시 허용 확인 필요: 표시를 지우다 오류가 났고 되돌리지도 못했습니다 (입출력 오류: x). 표시가 지워졌는지 알 수 없습니다.\n"))
        try expect(!unsure.restored && !unsure.ok && unsure.summary.contains("확인하지 못했습니다") && unsure.summary.contains("알 수 없습니다")
                   && !unsure.summary.contains("허용하지 않았습니다"), "uncertain: \(unsure)")
        let unproven = repair(.ok("NTFS: 문제 없음\nNTFS: 쓰기 다시 허용: 완료 — 표시를 지웠습니다. (이 표시를 NTFS Drive가 남겼다는 기록은 없습니다.)\n"))
        try expect(unproven.restored && unproven.summary.contains("기록은 없습니다"), "unproven mark: \(unproven)")
        let cancelled = repair(.cancelled)
        try expect(!cancelled.restored && cancelled.summary.contains("취소") && cancelled.summary.contains("바꾸지 않았습니다"), "cancelled: \(cancelled)")
        let auth = repair(.authFailed("관리자 인증에 실패했습니다."))
        try expect(!auth.restored && auth.summary.contains("관리자 인증") && auth.summary.contains("허용하지 못했습니다"), "auth: \(auth)")
        let old = repair(.ok("NTFS: 문제 없음\n"))
        try expect(!old.restored && old.summary.contains("허용하지 못했습니다"), "extension without the repair: \(old)")
        let gone = repair(.failed("선택한 디스크가 바뀌어 작업하지 않았습니다 (Size).\n", status: HostLogic.guardExitStatus))
        try expect(!gone.restored && gone.summary.contains("바뀌어"), "guard: \(gone)")

        // The read-only check offers the action only for a sound volume that says so.
        func check(_ r: ScriptResult) -> HostLogic.CheckSummary {
            HostLogic.checkSummary(r, extensionEnabled: true, fullDiskAccess: true, wasMounted: true)
        }
        let offer = check(.ok("NTFS: 문제 없음\nNTFS: 쓰기 다시 허용 가능: ‘안전하게 꺼내지 않음’ 표시만 남아 있습니다.\n"))
        try expect(offer.ok && offer.canRestoreWrite && offer.summary.contains("쓰기 다시 허용"), "offer: \(offer)")
        try expect(!check(.ok("NTFS: 문제 없음\n")).canRestoreWrite, "offered without the extension saying so")
        try expect(!check(.failed("NTFS: 문제 2개 발견\nNTFS: 쓰기 다시 허용 가능: x\n", status: 1)).canRestoreWrite, "offered despite problems")

        // Text from the disk never decides: the volume's label is in the first line, file names
        // are in the findings, all before the verdict. Only lines after the verdict count, by
        // their beginnings.
        let label = repair(.ok("NTFS: 쓰기 다시 허용: 완료 검사 (MFT 레코드)\nNTFS: 문제 없음\nNTFS: 쓰기 다시 허용: 필요 없음 — 표시가 없습니다.\nNTFS: 읽기 전용: Windows가 최대 절전 또는 ‘빠른 시작’ 상태입니다.\n"))
        try expect(!label.restored && !label.ok && label.summary.contains("빠른 시작"), "a label was taken for the result: \(label)")
        try expect(!repair(.ok("NTFS: x\nNTFS: 쓰기 다시 허용: 완료 — y\nNTFS: z 검사 (MFT 레코드)\nNTFS: 문제 없음\n")).restored, "a label with a line break")
        try expect(!repair(.failed("NTFS: 문제 없음\nNTFS: 쓰기 다시 허용: 완료 검사 (MFT)\nNTFS: 입출력 오류: x\n", status: 1)).restored, "a label faking the verdict")
        try expect(!check(.ok("NTFS: 쓰기 다시 허용 가능 검사 (MFT 레코드)\nNTFS: 문제 없음\n")).canRestoreWrite, "offered because of a label")
        try expect(!check(.ok("NTFS: 문제 없음 검사 (MFT 레코드)\n")).ok, "a label taken for the verdict")
        let named = check(.failed("NTFS: dir 5: \"문제 없음\" out of order\nNTFS: 문제 1개 발견\n", status: 1))
        try expect(!named.ok && named.found, "a file name taken for the verdict: \(named)")
        try expect(!check(.ok("NTFS: 문제 여러개 발견\n")).found, "a line that only looks like the verdict")

        // A read-only check of a sound volume that can't be written to says so, and why, in
        // Korean (the extension's words): Fast Startup, the journal, a mark that can't be cleared.
        let fast = check(.ok("NTFS: Win 검사 (MFT 레코드)\nNTFS: 문제 없음\nNTFS: 읽기 전용: Windows가 최대 절전 또는 ‘빠른 시작’ 상태입니다. Windows에서 ‘시스템 종료’로 완전히 끈 뒤 다시 연결하세요.\n"))
        try expect(fast.ok && !fast.canRestoreWrite && fast.readOnlyReason?.contains("빠른 시작") == true
                   && fast.summary.contains("쓸 수 없습니다") && fast.summary.contains("시스템 종료"), "fast startup: \(fast)")
        let both = check(.ok("NTFS: 문제 없음\nNTFS: 쓰기 다시 허용 불가: Windows 저널($LogFile)에 끝나지 않은 변경이 남아 있습니다.\nNTFS: 읽기 전용: ‘안전하게 꺼내지 않음’ 표시가 남아 있습니다.\n"))
        try expect(both.ok && !both.canRestoreWrite && both.summary.contains("표시가 남아") && both.summary.contains("할 수 없습니다")
                   && both.summary.contains("끝나지 않은 변경"), "dirty and journal: \(both)")
        try expect(check(.ok("NTFS: 문제 없음\n")).readOnlyReason == nil, "a writable volume called read-only")
        let offered = check(.ok("NTFS: 문제 없음\nNTFS: 쓰기 다시 허용 가능: x\nNTFS: 읽기 전용: ‘안전하게 꺼내지 않음’ 표시가 남아 있습니다.\n"))
        try expect(offered.canRestoreWrite && offered.readOnlyReason != nil && offered.summary.contains("쓰기 다시 허용"), "offer with reason: \(offered)")

        // The disk row: the extension's own reason decides (a volume that refuses changes is
        // mounted read-write as far as statfs goes), and only the mark gets the button.
        try expect(HostLogic.writeBlock(code: "dirty") == .dirty && HostLogic.writeBlock(code: "hibernated\n") == .hibernated
                   && HostLogic.writeBlock(code: "none") == nil && HostLogic.writeBlock(code: nil) == nil
                   && HostLogic.writeBlock(code: "journal") == .journal && HostLogic.writeBlock(code: "device") == .device, "write block codes")
        let dirtyRow = HostLogic.writeState(mountedReadOnly: false, block: .dirty)
        try expect(dirtyRow.readOnly && dirtyRow.offerRestore && dirtyRow.note?.contains("쓰기 다시 허용") == true, "dirty row: \(dirtyRow)")
        for (block, word) in [(HostLogic.WriteBlock.hibernated, "빠른 시작"), (.journal, "저널"), (.device, "쓰기 금지")] {
            let row = HostLogic.writeState(mountedReadOnly: false, block: block)
            try expect(row.readOnly && !row.offerRestore && row.note?.contains(word) == true, "\(block) row: \(row)")
        }
        let plain = HostLogic.writeState(mountedReadOnly: true, block: nil)
        try expect(plain.readOnly && !plain.offerRestore && plain.note != nil, "read-only mount: \(plain)")
        let rw = HostLogic.writeState(mountedReadOnly: false, block: nil)
        try expect(!rw.readOnly && !rw.offerRestore && rw.note == nil, "writable: \(rw)")
        // (No such attribute on a volume of another file system: no reason, no failure.)
        try expect(HostLogic.volumeInfo(URL(fileURLWithPath: workDir.path)).writeBlock == nil, "write block of a folder")

        let text = HostLogic.restoreWriteConfirmation(volume: "자료")
        try expect(text.title.contains("‘자료’") && text.message.contains("전체 검사") && text.message.contains("chkdsk")
                   && text.message.contains("바꾸지 않"), "confirmation: \(text)")

        // The extension prints exactly the phrases the app parses, and passes them only as
        // described: "-y" repairs, "-n" and "-q" never do.
        let ext = try String(contentsOf: repoRoot.appendingPathComponent("FSExtension/Ext/NTFSFS.swift"), encoding: .utf8)
        for mark in [HostLogic.restorePossibleMark, HostLogic.restoreDoneMark, HostLogic.restoreNotNeededMark, HostLogic.restoreRefusedMark,
                     HostLogic.restoreImpossibleMark, HostLogic.restoreUncertainMark, HostLogic.readOnlyMark] {
            try expect(ext.contains("\"NTFS: " + mark), "the extension does not print \"\(mark)\"")
        }
        try expect(ext.contains("\"NTFS: 문제 없음\"") && ext.contains("\"NTFS: 문제 \\(report.problems.count)개 발견\""), "the extension's verdict lines changed")
        try expect(ext.contains("static let writeBlockAttribute = \"\(HostLogic.writeBlockAttribute)\""), "the write-block attribute's name differs")
        for code in ["dirty", "hibernated", "journal", "device", "none"] {
            try expect(ext.contains("return \"\(code)\""), "the extension does not answer \"\(code)\"")
        }
        // What the user reads is Korean: the engine's English reasons are not passed on.
        try expect(!ext.contains("readOnlyReason()"), "the extension prints the engine's English reason")
        let store = try String(contentsOf: repoRoot.appendingPathComponent("FSExtension/Host/DiskStore.swift"), encoding: .utf8)
        try expect(store.contains("\\(repair ? \"-y\" : \"-n\") /dev/"), "the app's fsck options changed")
        return []
    },
]
