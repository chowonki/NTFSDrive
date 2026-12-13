import Foundation
import FSKit
import IOKit
import IOKit.pwr_mgt
import IOKit.storage
import os

let log = Logger(subsystem: "com.chowonki.NTFSDrive.ntfs", category: "fs")

@main
struct NTFSExtension: UnaryFileSystemExtension {
    let fileSystem = NTFSFileSystem()
}

/// The disk as NTFSCore sees it: sector reads/writes through FSKit's block device resource.
final class FSKitDevice: BlockDevice {
    let resource: FSBlockDeviceResource
    let sectorSize: Int
    let size: UInt64
    let isWritable: Bool
    /// Outside a mount (format), FSKit has no metadata cache to flush: resource writes go
    /// straight to the device and `metadataFlush` fails with EIO.
    let maintenance: Bool

    /// Set once the device answers "no such device" (the disk went away: unplugged, or the
    /// USB bridge reset during sleep). From then on every read and write fails at once instead
    /// of going to the dead resource again, so unmount and force-eject answer promptly.
    private let goneLock = NSLock()
    private var gone = false

    private func failIfGone() throws {
        if goneLock.withLock({ gone }) { throw POSIXError(.ENXIO) }
    }

    private func note(_ error: any Error) {
        let e = error as NSError
        if e.domain == NSPOSIXErrorDomain, e.code == Int(ENXIO) || e.code == Int(ENODEV) {
            goneLock.withLock { gone = true }
            log.error("device is gone; failing further I/O")
        }
    }

    init(_ r: FSBlockDeviceResource, maintenance: Bool = false) {
        resource = r
        self.maintenance = maintenance
        sectorSize = Int(max(r.blockSize, 512))
        size = r.blockSize * r.blockCount
        isWritable = r.isWritable
    }

    func readAligned(at offset: UInt64, into buffer: UnsafeMutableRawBufferPointer) throws {
        try failIfGone()
        var done = 0
        while done < buffer.count {
            let n: Int
            do {
                n = try resource.read(into: UnsafeMutableRawBufferPointer(rebasing: buffer[done...]),
                                      startingAt: off_t(offset) + off_t(done), length: buffer.count - done)
            } catch {
                log.error("read \(offset + UInt64(done)) +\(buffer.count - done) failed: \(String(describing: error), privacy: .public)")
                note(error)
                throw error
            }
            if n <= 0 { throw NTFSError.io("short read at \(offset)") }
            done += n
        }
    }

    func writeAligned(at offset: UInt64, from buffer: UnsafeRawBufferPointer) throws {
        try failIfGone()
        var done = 0
        while done < buffer.count {
            let n: Int
            do {
                n = try resource.write(from: UnsafeRawBufferPointer(rebasing: buffer[done...]),
                                       startingAt: off_t(offset) + off_t(done), length: buffer.count - done)
            } catch {
                log.error("write \(offset + UInt64(done)) +\(buffer.count - done) failed: \(String(describing: error), privacy: .public)")
                note(error)
                throw error
            }
            if n <= 0 { throw NTFSError.io("short write at \(offset)") }
            done += n
        }
    }

    /// Pushes everything written so far to the device (FSKit's resource cache flush).
    func flush() throws {
        if maintenance { return }
        try failIfGone()
        do { try resource.metadataFlush() } catch {
            note(error)
            log.error("metadataFlush failed: \(String(describing: error), privacy: .public)")
            throw error
        }
    }
}

final class NTFSFileSystem: FSUnaryFileSystem, FSUnaryFileSystemOperations, FSManageableResourceMaintenanceOperations {
    /// The device handed to loadResource; a check (fsck) runs against it.
    private var resource: FSBlockDeviceResource?

    func probeResource(resource: FSResource, replyHandler: @escaping (FSProbeResult?, (any Error)?) -> Void) {
        guard let r = resource as? FSBlockDeviceResource else { return replyHandler(.notRecognized, nil) }
        do {
            let vol = try NTFSVolume(device: FSKitDevice(r))
            let id = FSContainerIdentifier(uuid: UUID.ntfs(serial: vol.boot.serial))
            let name = vol.volumeName.isEmpty ? "NTFS" : vol.volumeName
            replyHandler(.usable(name: name, containerID: id), nil)
        } catch {
            replyHandler(.notRecognized, nil)
        }
    }

    func loadResource(resource: FSResource, options: FSTaskOptions, replyHandler: @escaping (FSVolume?, (any Error)?) -> Void) {
        guard let r = resource as? FSBlockDeviceResource else { return replyHandler(nil, POSIXError(.EINVAL)) }
        self.resource = r
        // newfs_fskit loads the resource with "-f" before startFormat: the disk may hold anything
        // (or nothing), so don't try to read it. The volume is only a handle for the format task.
        if options.taskOptions.contains("-f") {
            containerStatus = .ready
            let name = FSFileName(string: "NTFS")
            return replyHandler(FSVolume(volumeID: FSVolume.Identifier(uuid: UUID()), volumeName: name), nil)
        }
        do {
            let vol = try NTFSVolume(device: FSKitDevice(r))
            log.info("load \(r.bsdName, privacy: .public): \(vol.volumeName, privacy: .public) writable=\(r.isWritable)")
            containerStatus = .ready
            replyHandler(NTFSFSVolume(ntfs: vol, serial: vol.boot.serial), nil)
        } catch {
            log.error("load failed: \(String(describing: error), privacy: .public)")
            replyHandler(nil, POSIXError(.EIO))
        }
    }

    func unloadResource(resource: FSResource, options: FSTaskOptions, replyHandler: @escaping ((any Error)?) -> Void) {
        self.resource = nil
        replyHandler(nil)
    }

    // MARK: Maintenance

    /// Disk Arbitration runs a check before every mount. This one is read-only: it confirms the
    /// volume's core structures load and the root directory reads. A volume that isn't safe to
    /// write (dirty, hibernated) still mounts, read-only, via the volume's own safety checks.
    ///
    /// Options (the ones Info.plist's FSCheckOptionSyntax lets fsck_fskit pass on: n, q, y):
    ///  - "-q": the quick check before mounting. Never writes.
    ///  - "-n": the full check, read-only (the app's "검사", Disk Utility's verification). Never
    ///    writes; it says why the volume can't be written to, if it can't, and whether writing
    ///    could be allowed again.
    ///  - "-y" without "-n" and without "-q": the full check, and then the one repair there is:
    ///    the "not cleanly unmounted" mark an interrupted session left is cleared when the
    ///    check finds no structural problem (`restoreWriteAccess`, which decides and refuses
    ///    on its own). Only the app's "쓰기 다시 허용" passes it.
    /// No option at all gets the read-only full check.
    ///
    /// The app reads the lines after the verdict ("문제 없음" / "문제 N개 발견") by their
    /// beginnings (HostLogic.swift), so names from the disk are logged on one line each and
    /// never after the verdict.
    func startCheck(task: FSTask, options: FSTaskOptions) throws -> Progress {
        guard let r = resource else { throw POSIXError(.ENODEV) }
        let progress = Progress(totalUnitCount: 1)
        let args = options.taskOptions
        let mode = CheckMode(options: args)
        DispatchQueue.global(qos: .userInitiated).async {
            var failure: (any Error)?
            do {
                // Outside a mount there is no FSKit metadata cache to flush (see FSKitDevice).
                let vol = try NTFSVolume(device: FSKitDevice(r, maintenance: true))
                switch mode {
                case .quick:
                    // The full check walks the root itself and can also report problems in
                    // other directories when this index is damaged.
                    _ = try vol.list(try vol.file(MFTRef.root))
                    if !args.contains("-n"), let why = vol.writeBlocker() { task.logMessage("NTFS: 읽기 전용: \(Self.korean(why))") }
                case .full, .repair:
                    task.logMessage("NTFS: \(Self.oneLine(vol.volumeName.isEmpty ? r.bsdName : vol.volumeName)) 검사 (MFT 레코드, 클러스터 비트맵, 디렉터리 인덱스, 링크 수)")
                    // On a dirty volume the engine runs the check itself, as part of deciding.
                    // (Never on a volume that is mounted: its own session keeps the mark set.)
                    let mounted = Self.isMounted(r.bsdName)
                    let repair = vol.isDirty && !mounted ? vol.restoreWriteAccess(dryRun: mode != .repair) : nil
                    let report = try repair?.report ?? vol.checkReport()
                    // First what kinds of findings there are and how many of each (one run on
                    // a large disk must tell everything; the details below are capped).
                    for line in Self.summaryLines(report) { task.logMessage(line) }
                    for p in report.problems.prefix(200) { task.logMessage("NTFS: \(Self.oneLine(p))") }
                    if report.problems.count > 200 { task.logMessage("NTFS: … 외 \(report.problems.count - 200)개") }
                    for p in report.leaks.prefix(50) { task.logMessage("NTFS: 참고(안전함, 공간만 차지): \(Self.oneLine(p))") }
                    if report.leaks.count > 50 { task.logMessage("NTFS: 참고(안전함, 공간만 차지): … 외 \(report.leaks.count - 50)개") }
                    for p in report.notes.prefix(20) { task.logMessage("NTFS: 참고(안전함): \(Self.oneLine(p))") }
                    if report.notes.count > 20 { task.logMessage("NTFS: 참고(안전함): … 외 \(report.notes.count - 20)개") }
                    // Only where it matters: Windows leaves such entries itself (hard links).
                    if repair != nil, !report.staleEntries.isEmpty {
                        task.logMessage("NTFS: 참고(안전함): 폴더 목록에 적힌 크기·수정 시각이 실제와 다른 파일 \(report.staleEntries.count)개 (내용은 정상이고, \(repair?.outcome == .restored ? "바로잡았습니다" : "‘쓰기 다시 허용’ 때 바로잡습니다"))")
                    }
                    task.logMessage(report.problems.isEmpty ? "NTFS: 문제 없음" : "NTFS: 문제 \(report.problems.count)개 발견")
                    log.info("full check \(r.bsdName, privacy: .public): \(report.problems.count) problems, \(report.leaks.count) leaks")
                    if !report.problems.isEmpty { failure = POSIXError(.EFTYPE) }
                    let outcome = mounted && mode == .repair ? WriteAccessRepair.Outcome.refused(.sessionOpen) : repair?.outcome
                    for line in Self.writeAccessMessages(outcome, repairing: mode == .repair, ours: repair?.markedByThisDriver ?? false) {
                        task.logMessage(line)
                    }
                    if let o = repair?.outcome { log.info("write access \(r.bsdName, privacy: .public): \(String(describing: o), privacy: .public) ours=\(repair?.markedByThisDriver ?? false)") }
                    // Why the volume can't be written to (as it is now, after a repair). A
                    // read-only check opens the device read-only: that is not a reason. A
                    // mounted volume's flag is its own running session's.
                    if !mounted, let why = vol.writeBlocker(ignoringDevice: mode != .repair) {
                        task.logMessage("NTFS: 읽기 전용: \(Self.korean(why))")
                    }
                }
                log.info("check \(r.bsdName, privacy: .public) \(args, privacy: .public): ok")
            } catch {
                log.error("check \(r.bsdName, privacy: .public) failed: \(String(describing: error), privacy: .public)")
                task.logMessage("NTFS: \(Self.oneLine(Self.korean(detail: "\(error)")))")
                if case NTFSError.corrupt = error {
                    // Damaged structures are a finding, not a failure to run the check.
                    task.logMessage("NTFS: 문제 1개 발견")
                    failure = POSIXError(.EFTYPE)
                } else {
                    failure = POSIXError(.EIO)
                }
                // (No verdict line when the check could not run: the app then shows the error.)
                if mode == .repair { task.logMessage("NTFS: 쓰기 다시 허용 안 함: 검사를 끝내지 못했습니다. 아무것도 바꾸지 않았습니다.") }
            }
            progress.completedUnitCount = 1
            task.didComplete(error: failure)
        }
        return progress
    }

    /// The summary lines of a check: each kind of problem with its count ("요약: … × N"), the
    /// most frequent first, and the same for the harmless findings when there are more of them
    /// than are listed. They come before the details and before the verdict.
    static func summaryLines(_ report: CheckReport) -> [String] {
        func lines(_ kinds: [(kind: String, count: Int)], _ head: String) -> [String] {
            var out = kinds.prefix(60).map { "NTFS: \(head): \(oneLine($0.kind)) × \($0.count)" }
            if kinds.count > 60 { out.append("NTFS: \(head): … 외 \(kinds.count - 60)종류") }
            return out
        }
        var out = lines(report.problemKinds, "요약")
        if report.leaks.count > 50 { out += lines(CheckReport.kinds(report.leaks), "요약(참고, 안전함)") }
        if report.notes.count > 20 { out += lines(CheckReport.kinds(report.notes), "요약(참고, 안전함)") }
        return out
    }

    /// What a check may do, from fsck's options. Anything that asks for a read-only or quick
    /// check wins over "-y".
    enum CheckMode: Equatable {
        case quick, full, repair

        init(options: [String]) {
            if options.contains("-q") { self = .quick }
            else if options.contains("-y") && !options.contains("-n") { self = .repair }
            else { self = .full }
        }
    }

    /// Whether a volume of the device is mounted now (by its name in the mount table).
    static func isMounted(_ bsdName: String) -> Bool {
        var list: UnsafeMutablePointer<statfs>?
        let n = getmntinfo_r_np(&list, MNT_NOWAIT)
        guard n > 0, let list else { return false }
        defer { free(list) }
        for i in 0..<Int(n) {
            let from = withUnsafeBytes(of: list[i].f_mntfromname) { raw in
                String(decoding: raw.prefix(while: { $0 != 0 }), as: UTF8.self)
            }
            if from == bsdName || from.hasSuffix("/" + bsdName) || from.contains("/" + bsdName + "/") { return true }
        }
        return false
    }

    /// Text from the disk (labels, file names in findings) on one line: the app reads the
    /// output line by line.
    static func oneLine(_ s: String) -> String {
        String(String.UnicodeScalarView(s.unicodeScalars.map { $0.properties.generalCategory == .control
            || $0.properties.generalCategory == .lineSeparator || $0.properties.generalCategory == .paragraphSeparator ? " " : $0 }))
    }

    /// Why a volume is read-only, for the user.
    static func korean(_ why: WriteBlocker) -> String {
        switch why {
        case .deviceReadOnly: return "디스크가 쓰기 금지 상태입니다."
        case .notCleanlyUnmounted: return "‘안전하게 꺼내지 않음’ 표시가 남아 있습니다."
        case .hibernated: return "Windows가 최대 절전 또는 ‘빠른 시작’ 상태입니다. Windows에서 ‘시스템 종료’로 완전히 끈 뒤 다시 연결하세요."
        case .journal(let p): return korean(p)
        }
    }

    static func korean(_ p: JournalProblem) -> String {
        switch p {
        case .unreadable: return "Windows 저널($LogFile)을 읽을 수 없습니다."
        case .chkdskMarker: return "chkdsk가 Windows 저널($LogFile)에 끝내지 않은 표시를 남겼습니다. Windows에서 디스크를 먼저 열어 주세요."
        case .unknownFormat, .damaged: return "Windows 저널($LogFile)이 손상됐거나 알 수 없는 형식입니다. Windows에서 디스크를 열고 안전하게 꺼내세요."
        case .unfinished: return "Windows 저널($LogFile)에 끝나지 않은 변경이 남아 있습니다. Windows에서 디스크를 열고 안전하게 꺼내세요(또는 ‘시스템 종료’)."
        }
    }

    /// An engine error text (`NTFSError.description`) with its leading words in Korean; what
    /// follows names the structure and stays as it is.
    static func korean(detail: String) -> String {
        for (en, ko) in [("I/O error: ", "입출력 오류: "), ("corrupt volume: ", "손상된 구조: "), ("read-only: ", "읽기 전용: "),
                         ("unsupported: ", "지원하지 않는 형식: ")] where detail.hasPrefix(en) {
            return ko + detail.dropFirst(en.count)
        }
        switch detail {
        case "not an NTFS volume": return "NTFS 볼륨이 아닙니다"
        case "no space left": return "남은 공간이 없습니다"
        case "the dirty flag is still set after writing": return "쓴 뒤에도 표시가 남아 있습니다"
        default: return detail
        }
    }

    /// The lines telling what became of the dirty mark, each beginning with one of the phrases
    /// the app looks for (HostLogic.swift): "쓰기 다시 허용: 완료", "쓰기 다시 허용 가능",
    /// "쓰기 다시 허용: 필요 없음", "쓰기 다시 허용 안 함: " (a repair that was refused),
    /// "쓰기 다시 허용 불가: " (a read-only check telling why it would be refused) and
    /// "쓰기 다시 허용 확인 필요: " (the outcome is not known).
    /// `ours`: the mark is proven to be this driver's (`WriteAccessRepair.markedByThisDriver`).
    static func writeAccessMessages(_ outcome: WriteAccessRepair.Outcome?, repairing: Bool, ours: Bool = false) -> [String] {
        guard let outcome else {
            return repairing ? ["NTFS: 쓰기 다시 허용: 필요 없음 — ‘안전하게 꺼내지 않음’ 표시가 없습니다. 아무것도 바꾸지 않았습니다."] : []
        }
        // Without this driver's own mark nobody can tell who set the flag.
        let origin = ours ? "" : " (이 표시를 NTFS Drive가 남겼다는 기록은 없습니다. 이전 버전의 NTFS Drive나 다른 NTFS 드라이버를 쓰다 남았을 수 있고, Windows가 검사를 요청해 둔 표시였을 수도 있습니다.)"
        switch outcome {
        case .notNeeded:
            return repairing ? ["NTFS: 쓰기 다시 허용: 필요 없음 — ‘안전하게 꺼내지 않음’ 표시가 없습니다. 아무것도 바꾸지 않았습니다."] : []
        case .possible:
            return ["NTFS: 쓰기 다시 허용 가능: ‘안전하게 꺼내지 않음’ 표시가 남아 있고 구조 문제는 찾지 못했습니다. NTFS Drive 앱의 ‘쓰기 다시 허용’으로 지울 수 있습니다." + origin]
        case .restored:
            return ["NTFS: 쓰기 다시 허용: 완료 — ‘안전하게 꺼내지 않음’ 표시를 지웠습니다. 다시 연결하면 쓸 수 있습니다." + origin]
        case .uncertain(let detail):
            return ["NTFS: 쓰기 다시 허용 확인 필요: 표시를 지우다 오류가 났고 되돌리지도 못했습니다 (\(oneLine(korean(detail: detail)))). 표시가 지워졌는지 알 수 없습니다. 디스크 연결 상태를 확인한 뒤 다시 연결해 보세요."]
        case .refused(let why):
            let no = repairing ? "NTFS: 쓰기 다시 허용 안 함: " : "NTFS: 쓰기 다시 허용 불가: "
            let unchanged = repairing ? " 아무것도 바꾸지 않았습니다." : ""
            switch why {
            case .deviceReadOnly: return [no + "디스크가 쓰기 금지 상태로 열렸습니다." + unchanged]
            case .sessionOpen: return [no + "볼륨이 연결되어 있습니다. 연결 해제한 뒤 다시 시도하세요." + unchanged]
            case .hibernated: return [no + korean(WriteBlocker.hibernated) + unchanged]
            case .windowsJournal(let p): return [no + korean(p) + unchanged]
            case .markedByWindows:
                return [no + "‘안전하게 꺼내지 않음’ 표시가 남은 뒤 Windows가 이 디스크를 연 흔적(Windows 저널)이 있습니다. Windows에서 chkdsk /f로 고치세요." + unchanged]
            case .checkFailed(let detail):
                return [no + "검사를 끝내지 못했습니다 (\(oneLine(korean(detail: detail)))). Windows에서 chkdsk /f로 고치세요." + unchanged]
            case .problemsFound:
                return [no + "구조 문제가 있습니다. Windows에서 chkdsk /f로 고치세요." + unchanged]
            case .writeFailed(let detail):
                return [no + "디스크에 쓰지 못했습니다 (\(oneLine(korean(detail: detail)))). ‘안전하게 꺼내지 않음’ 표시는 그대로 남아 있습니다. 디스크 연결 상태를 확인하세요."]
            }
        }
    }

    /// `newfs_fskit -t ntfsdrive [-v label] device`: writes a new, empty NTFS volume.
    func startFormat(task: FSTask, options: FSTaskOptions) throws -> Progress {
        guard let r = resource else { throw POSIXError(.ENODEV) }
        guard r.isWritable else { throw POSIXError(.EROFS) }
        let args = options.taskOptions
        var label = ""
        // Stored precomposed (NFC), as Windows writes names; the limit counts that form.
        if let i = args.firstIndex(of: "-v"), i + 1 < args.count { label = args[i + 1].precomposedStringWithCanonicalMapping }
        guard label.utf16.count <= NTFSFormatter.maxLabelLength else { throw POSIXError(.ENAMETOOLONG) }
        // Never a whole disk with a partition map: formatting it would wipe every partition on
        // it (`newfs_fskit -t ntfsdrive /dev/diskN`). Same checks as newfs_ntfsdrive.
        try Self.refusePartitionedDisk(r, task: task)
        // The partition's start goes into the boot sector's "hidden sectors", as newfs_ntfsdrive
        // and Windows write it.
        let hiddenSectors = Self.partitionStart(bsdName: r.bsdName, sectorSize: r.blockSize)
        let progress = Progress(totalUnitCount: 100)
        log.info("format \(r.bsdName, privacy: .public) label=\(label, privacy: .public) block=\(r.blockSize) count=\(r.blockCount) phys=\(r.physicalBlockSize)")
        DispatchQueue.global(qos: .userInitiated).async {
            var failure: (any Error)?
            do {
                task.logMessage("NTFS: \(r.bsdName) 포맷 중…")
                try NTFSFormatter.format(FSKitDevice(r, maintenance: true), options: .init(label: label, hiddenSectors: hiddenSectors)) { f in
                    progress.completedUnitCount = Int64(f * 100)
                }
                task.logMessage("NTFS: 포맷 완료")
                log.info("format \(r.bsdName, privacy: .public): ok")
            } catch {
                log.error("format \(r.bsdName, privacy: .public) failed: \(String(describing: error), privacy: .public)")
                task.logMessage("NTFS: 포맷 실패: \(error)")
                failure = (error as? NTFSError).map { _ in POSIXError(.EIO) } ?? error
            }
            progress.completedUnitCount = 100
            task.didComplete(error: failure)
        }
        return progress
    }
}

extension NTFSFileSystem {
    /// Refuses (EBUSY) a whole disk that carries partitions: IOKit shows child media (or a
    /// whole disk that isn't a leaf), or its first sectors hold a GPT header or an MBR
    /// partition table (IOKit may not have recognised the scheme, or tore it down when the
    /// disk was opened for formatting).
    static func refusePartitionedDisk(_ r: FSBlockDeviceResource, task: FSTask) throws {
        func refuse(_ why: String) throws -> Never {
            task.logMessage("NTFS: \(r.bsdName)에 파티션이 있습니다(\(why)). 디스크 전체가 아니라 파티션 하나를 포맷하세요.")
            log.error("format \(r.bsdName, privacy: .public) refused: \(why, privacy: .public)")
            throw POSIXError(.EBUSY)
        }
        var whole = false
        if let match = IOBSDNameMatching(kIOMainPortDefault, 0, r.bsdName) {
            let media = IOServiceGetMatchingService(kIOMainPortDefault, match)
            if media != 0 {
                defer { IOObjectRelease(media) }
                func flag(_ key: String) -> Bool? {
                    IORegistryEntryCreateCFProperty(media, key as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? Bool
                }
                whole = flag(kIOMediaWholeKey) == true
                var childMedia = false
                var iterator: io_iterator_t = 0
                if IORegistryEntryCreateIterator(media, kIOServicePlane, IOOptionBits(kIORegistryIterateRecursively), &iterator) == KERN_SUCCESS {
                    defer { IOObjectRelease(iterator) }
                    while case let child = IOIteratorNext(iterator), child != 0 {
                        if IOObjectConformsTo(child, kIOMediaClass) != 0 { childMedia = true }
                        IOObjectRelease(child)
                        if childMedia { break }
                    }
                }
                if childMedia || (whole && flag(kIOMediaLeafKey) != true) { try refuse("IOKit") }
            }
        }
        // A whole disk (or one IOKit can't describe): look at the first sectors themselves.
        guard whole || r.bsdName.range(of: "s[0-9]+$", options: .regularExpression) == nil else { return }
        let sector = Int(max(r.blockSize, 512))
        var first = [UInt8](repeating: 0, count: 2 * sector)
        try first.withUnsafeMutableBytes { try FSKitDevice(r, maintenance: true).readAligned(at: 0, into: $0) }
        if let kind = NTFSFormatter.partitionMap(firstSectors: first, sectorSize: sector) { try refuse(kind) }
    }

    /// The start of a partition in sectors, from its IOMedia "Base" (as newfs_ntfsdrive reads
    /// it); 0 for a whole disk, or when it can't be read or doesn't fit the 32-bit field.
    static func partitionStart(bsdName: String, sectorSize: UInt64) -> UInt32 {
        guard sectorSize > 0, let match = IOBSDNameMatching(kIOMainPortDefault, 0, bsdName) else { return 0 }
        let media = IOServiceGetMatchingService(kIOMainPortDefault, match)
        guard media != 0 else { return 0 }
        defer { IOObjectRelease(media) }
        guard let base = IORegistryEntryCreateCFProperty(media, kIOMediaBaseKey as CFString, kCFAllocatorDefault, 0)?
            .takeRetainedValue() as? UInt64, base % sectorSize == 0 else { return 0 }
        let start = base / sectorSize
        return start > UInt64(UInt32.max) ? 0 : UInt32(start)
    }
}

extension UUID {
    /// Stable UUID from the NTFS volume serial number.
    static func ntfs(serial: UInt64) -> UUID {
        var b = [UInt8](repeating: 0, count: 16)
        for i in 0..<8 { b[i] = UInt8((serial >> (8 * UInt64(i))) & 0xFF) }
        for (i, c) in "NTFSDRIV".utf8.enumerated() { b[8 + i] = c }
        b[6] = (b[6] & 0x0F) | 0x40
        b[8] = (b[8] & 0x3F) | 0x80
        return UUID(uuid: (b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]))
    }
}

extension NTFSError {
    var posix: POSIXError { POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
}

func posix(_ e: any Error) -> any Error {
    if let n = e as? NTFSError { return n.posix }
    return e
}

// MARK: - Items

final class NTFSItem: FSItem, @unchecked Sendable {
    let record: UInt64
    var sequence: UInt16
    /// A real directory (a directory symbolic link is a directory record, but a link here).
    var isDirectory: Bool
    var isSymlink: Bool
    var parent: UInt64

    init(record: UInt64, sequence: UInt16, isDirectory: Bool, isSymlink: Bool = false, parent: UInt64) {
        self.record = record
        self.sequence = sequence
        self.isDirectory = isDirectory && !isSymlink
        self.isSymlink = isSymlink
        self.parent = parent
        super.init()
    }

    /// FSKit item IDs: the root must be 2 and 0/1 are reserved, so records are offset by 16.
    static func fileID(_ record: UInt64) -> UInt64 { record == MFTRef.root ? FSItem.Identifier.rootDirectory.rawValue : record + 16 }
    var fileID: UInt64 { Self.fileID(record) }
}

// MARK: - Volume

final class NTFSFSVolume: FSVolume, FSVolume.Operations, FSVolume.ReadWriteOperations, FSVolume.OpenCloseOperations,
                          FSVolume.XattrOperations, FSVolume.RenameOperations, @unchecked Sendable {
    let ntfs: NTFSVolume
    private let lock = NSRecursiveLock()
    /// The items the kernel holds (handed out by lookup/create, dropped at reclaim), so a file
    /// has one item at a time. Listings don't add to it: the kernel never sees their objects
    /// and would never reclaim them. Bounded by the kernel's vnode cache.
    private var items: [UInt64: NTFSItem] = [:]
    /// Records currently open (FSKit open/close); an open file that loses its last name is kept
    /// as an orphan until the kernel reclaims its item.
    private var openRecords: Set<UInt64> = []
    private var orphaned: Set<UInt64> = []
    /// Directory cookies carry their own position (see `DirectoryCookies`): a listing can always
    /// be resumed, however many other listings run meanwhile.
    private let cookies: DirectoryCookies
    private let root: NTFSItem
    /// Why this mount refuses changes (nil: it takes them), as it was when the volume was
    /// loaded: once a session of this mount writes, the dirty flag is its own.
    let writeBlocker: WriteBlocker?
    /// The app asks for this extended attribute of the root directory to learn `writeBlocker`
    /// (HostLogic.writeBlockAttribute): a volume that only fails each change with EROFS looks
    /// read-write in the mount table. It is not stored and not listed.
    static let writeBlockAttribute = "com.chowonki.NTFSDrive.write-block"

    /// The attribute's value.
    static func writeBlockCode(_ why: WriteBlocker?) -> String {
        switch why {
        case nil: return "none"
        case .deviceReadOnly: return "device"
        case .notCleanlyUnmounted: return "dirty"
        case .hibernated: return "hibernated"
        case .journal: return "journal"
        }
    }

    init(ntfs: NTFSVolume, serial: UInt64) {
        self.ntfs = ntfs
        writeBlocker = ntfs.writeBlocker()
        cookies = DirectoryCookies(sortKey: { [unowned ntfs] in ntfs.collationKey($0) })
        root = NTFSItem(record: MFTRef.root, sequence: 0, isDirectory: true, parent: MFTRef.root)
        let name = ntfs.volumeName.isEmpty ? "NTFS" : ntfs.volumeName
        super.init(volumeID: FSVolume.Identifier(uuid: UUID.ntfs(serial: serial)), volumeName: FSFileName(string: name))
        items[MFTRef.root] = root
        SleepWatcher.shared.add(self)
    }

    /// Before the Mac sleeps: everything written so far goes to the disk and the volume is
    /// marked clean again, as at unmount (files deleted while open keep it marked). A USB disk
    /// that loses power or is reset during sleep then mounts writable afterwards instead of
    /// "not cleanly unmounted"; the next change marks it again.
    func prepareForSleep() {
        do { try ntfs.finishWriting() } catch { log.error("before sleep: \(String(describing: error), privacy: .public)") }
    }

    private func locked<T>(_ body: () throws -> T) rethrows -> T { lock.lock(); defer { lock.unlock() }; return try body() }

    /// The file behind an item, refusing a record that was freed and reused by another file.
    private func liveFile(_ it: NTFSItem) throws -> NTFSFile {
        let f = try ntfs.file(it.record)
        guard f.sequence == it.sequence else { throw POSIXError(.ENOENT) }
        return f
    }

    /// The item for a file the kernel is about to hold (lookup, create).
    private func item(for f: NTFSFile, parent: UInt64) -> NTFSItem {
        locked {
            let link = f.linkTag != nil
            if let it = items[f.record], it.sequence == f.sequence { it.parent = parent; return it }
            let it = NTFSItem(record: f.record, sequence: f.sequence, isDirectory: f.isDirectory, isSymlink: link, parent: parent)
            items[f.record] = it
            return it
        }
    }

    /// Metafiles in the root ($MFT, $Bitmap, …) are not shown.
    private static func hidden(_ e: DirEntry, in dir: UInt64) -> Bool {
        e.record == dir || (dir == MFTRef.root && e.record < MFTRef.firstUser && e.name.hasPrefix("$"))
    }

    /// A file's attributes; `parent` is the directory it was reached through.
    private func attributes(of f: NTFSFile, parent: UInt64) -> FSItem.Attributes {
        let a = FSItem.Attributes()
        let link = f.linkTag != nil
        let dir = f.isDirectory && !link
        // Read-only files show without write permission (not as immutable, see MacFlags);
        // other permissions aren't stored.
        let ro = !dir && f.fileAttributes & FileAttr.readOnly != 0
        a.type = link ? .symlink : dir ? .directory : .file
        a.mode = link ? UInt32(S_IFLNK | 0o755) : dir ? UInt32(S_IFDIR | 0o755) : UInt32(S_IFREG | (ro ? 0o444 : 0o644))
        // Hard links: the file's names (a Win32 name and its DOS alias count once). A file
        // deleted while open has none left: 0, which is how programs tell.
        let names = f.fileNames.filter { $0.namespace != 2 }
        a.linkCount = dir ? 2 : UInt32(names.count)
        // A file reached through a name that is gone meanwhile (another link was removed or
        // renamed) reports a directory it still has a name in.
        let parent = names.isEmpty || names.contains { $0.parentRecord == parent } ? parent : names[0].parentRecord
        a.uid = getuid()
        a.gid = getgid()
        if link {
            // A link's size is the length of its target, as lstat reports it.
            a.size = UInt64(((try? ntfs.linkTarget(f)) ?? nil)?.utf8.count ?? 0)
            a.allocSize = 0
        } else {
            a.size = f.size
            a.allocSize = f.allocatedSize
        }
        a.fileID = FSItem.Identifier(rawValue: NTFSItem.fileID(f.record)) ?? .invalid
        a.parentID = FSItem.Identifier(rawValue: f.record == MFTRef.root ? FSItem.Identifier.parentOfRoot.rawValue
                                                                         : NTFSItem.fileID(parent)) ?? .invalid
        a.birthTime = NTFSTime.toTimespec(f.created)
        a.modifyTime = NTFSTime.toTimespec(f.modified)
        a.changeTime = NTFSTime.toTimespec(f.changed)
        a.accessTime = NTFSTime.toTimespec(f.accessed)
        a.flags = MacFlags.flags(fileAttributes: f.fileAttributes, isDirectory: f.isDirectory)
        return a
    }

    // MARK: Volume properties

    var supportedVolumeCapabilities: FSVolume.SupportedCapabilities {
        let c = FSVolume.SupportedCapabilities()
        c.supportsPersistentObjectIDs = true
        c.supports64BitObjectIDs = true
        c.supportsSymbolicLinks = true
        c.supportsHardLinks = true
        c.supportsHiddenFiles = true
        c.supports2TBFiles = true
        c.supportsSparseFiles = true
        c.supportsFastStatFS = true
        // Locking (UF_IMMUTABLE) sets the read-only attribute (files only, see MacFlags).
        c.doesNotSupportImmutableFiles = false
        c.doesNotSupportSettingFilePermissions = true
        c.caseFormat = .insensitiveCasePreserving
        return c
    }

    private var freeCache: (Date, UInt64)?

    var volumeStatistics: FSStatFSResult {
        let r = FSStatFSResult(fileSystemTypeName: "ntfs")
        let cs = UInt64(ntfs.clusterSize)
        let total = ntfs.boot.totalClusters
        let free: UInt64 = locked {
            if let c = freeCache, Date().timeIntervalSince(c.0) < 2 { return c.1 }
            // A read error (the disk going away) keeps the last value rather than reporting a
            // full disk.
            guard let f = try? ntfs.freeClusters() else { return freeCache?.1 ?? 0 }
            freeCache = (Date(), f)
            return f
        }
        r.blockSize = Int(cs)
        r.ioSize = 1 << 20
        r.totalBlocks = total
        r.availableBlocks = free
        r.freeBlocks = free
        r.usedBlocks = total - free
        r.totalBytes = total * cs
        r.availableBytes = free * cs
        r.freeBytes = free * cs
        r.usedBytes = (total - free) * cs
        return r
    }

    /// Hard links: a file holds up to 1024 names (the NTFS limit).
    var maximumLinkCount: Int { NTFSVolume.maximumLinkCount }
    /// NTFS sizes are 64-bit. Without this, pathconf(_PC_FILESIZEBITS) is 0 and Finder refuses
    /// to copy files over 4 GB onto the volume.
    var maximumFileSizeInBits: Int { 64 }
    var maximumNameLength: Int { 255 }
    var restrictsOwnershipChanges: Bool { true }
    var truncatesLongNames: Bool { false }
    var maximumXattrSize: Int { MacXattr.maxSize }

    // MARK: Lifecycle

    func mount(options: FSTaskOptions, replyHandler: @escaping ((any Error)?) -> Void) { replyHandler(nil) }
    func unmount(replyHandler: @escaping () -> Void) {
        ntfs.releaseAllOrphans()
        do { try ntfs.finishWriting() } catch { log.error("unmount: \(String(describing: error), privacy: .public)") }
        replyHandler()
    }

    func synchronize(flags: FSSyncFlags, replyHandler: @escaping ((any Error)?) -> Void) {
        do { try ntfs.finishWriting(); replyHandler(nil) } catch { replyHandler(posix(error)) }
    }

    func activate(options: FSTaskOptions, replyHandler: @escaping (FSItem?, (any Error)?) -> Void) {
        do {
            let f = try ntfs.file(MFTRef.root)
            root.sequence = f.sequence
            replyHandler(root, nil)
        } catch {
            replyHandler(nil, posix(error))
        }
    }

    func deactivate(options: FSDeactivateOptions = [], replyHandler: @escaping ((any Error)?) -> Void) {
        ntfs.releaseAllOrphans()
        try? ntfs.finishWriting()
        replyHandler(nil)
    }

    // MARK: Volume name

    /// Finder / `diskutil rename`: the NTFS label ($VOLUME_NAME), NFC, at most 32 UTF-16 units.
    func setVolumeName(_ name: FSFileName, replyHandler: @escaping (FSFileName?, (any Error)?) -> Void) {
        guard let s = name.string else { return replyHandler(nil, POSIXError(.EINVAL)) }
        do {
            let stored = try ntfs.setVolumeName(s)
            let n = FSFileName(string: stored.isEmpty ? "NTFS" : stored)
            self.name = n
            replyHandler(n, nil)
        } catch {
            replyHandler(nil, posix(error))
        }
    }

    // MARK: Open / close

    func openItem(_ item: FSItem, modes: FSVolume.OpenModes, replyHandler: @escaping ((any Error)?) -> Void) {
        if let it = item as? NTFSItem, !it.isDirectory { _ = locked { openRecords.insert(MFTRef.make(it.record, it.sequence)) } }
        replyHandler(nil)
    }

    func closeItem(_ item: FSItem, modes: FSVolume.OpenModes, replyHandler: @escaping ((any Error)?) -> Void) {
        // `modes` are the ones still held; empty means fully closed. The orphan (if any) is still
        // released at reclaim, after the kernel's last write-back.
        if let it = item as? NTFSItem, modes.isEmpty { _ = locked { openRecords.remove(MFTRef.make(it.record, it.sequence)) } }
        replyHandler(nil)
    }

    /// Whether removing this item must keep its record (it is open).
    private func keepOpen(_ it: NTFSItem) -> Bool {
        let ref = MFTRef.make(it.record, it.sequence)
        return locked {
            guard openRecords.contains(ref) else { return false }
            orphaned.insert(ref)
            return true
        }
    }

    // MARK: Lookup / attributes

    func lookupItem(named name: FSFileName, inDirectory directory: FSItem,
                    replyHandler: @escaping (FSItem?, FSFileName?, (any Error)?) -> Void) {
        guard let dir = directory as? NTFSItem, let s = name.string else { return replyHandler(nil, nil, POSIXError(.ENOENT)) }
        do {
            // The directory is read and searched under one engine lock (a concurrent create
            // could otherwise split the blocks a stale root points at).
            let (e, f) = try ntfs.lookup(dirRecord: dir.record, name: s)
            if Self.hidden(e, in: dir.record) { return replyHandler(nil, nil, POSIXError(.ENOENT)) }
            replyHandler(item(for: f, parent: dir.record), FSFileName(string: e.name), nil)
        } catch {
            replyHandler(nil, nil, posix(error))
        }
    }

    func reclaimItem(_ item: FSItem, replyHandler: @escaping ((any Error)?) -> Void) {
        if let it = item as? NTFSItem, it.record != MFTRef.root {
            let orphan = locked { () -> Bool in
                if items[it.record] === it { items[it.record] = nil }
                let ref = MFTRef.make(it.record, it.sequence)
                openRecords.remove(ref)
                return orphaned.remove(ref) != nil
            }
            if orphan {
                do { try ntfs.releaseOrphan(it.record, sequence: it.sequence) }
                catch { log.error("release orphan \(it.record): \(String(describing: error), privacy: .public)") }
            }
        }
        replyHandler(nil)
    }

    func getAttributes(_ desiredAttributes: FSItem.GetAttributesRequest, of item: FSItem,
                       replyHandler: @escaping (FSItem.Attributes?, (any Error)?) -> Void) {
        guard let it = item as? NTFSItem else { return replyHandler(nil, POSIXError(.ENOENT)) }
        do {
            let f = try liveFile(it)
            replyHandler(attributes(of: f, parent: it.parent), nil)
        } catch {
            replyHandler(nil, posix(error))
        }
    }

    /// Applies what a request asks for and returns what was used. Stored: size (files), the
    /// four times (a modification time earlier than the creation time moves that back, as on
    /// APFS), a file's write permission as the read-only attribute (chmod a-w / u+w), flags
    /// (UF_HIDDEN; UF_IMMUTABLE sets read-only; see `MacFlags`). Ownership, the other mode bits
    /// and backup/added times are accepted without being stored, as before.
    private func apply(_ req: FSItem.SetAttributesRequest, record r: UInt64, sequence seq: UInt16,
                       isDirectory: Bool, isSymlink: Bool) throws -> FSItem.Attribute {
        var consumed: FSItem.Attribute = []
        // Setting the size of a directory or link is ignored (FSKit's contract).
        if req.isValid(.size), !isDirectory, !isSymlink {
            // An unchanged size changes nothing (not even the times, as POSIX has it).
            if try ntfs.file(r).size != req.size { try ntfs.truncate(record: r, sequence: seq, size: req.size) }
            consumed.insert(.size)
        }
        let times: [FSItem.Attribute] = [.birthTime, .modifyTime, .accessTime, .changeTime]
        if times.contains(where: { req.isValid($0) }) {
            // Times NTFS can't hold (before 1601, past 30828) are refused with EINVAL.
            func t(_ a: FSItem.Attribute, _ ts: timespec) throws -> UInt64? { req.isValid(a) ? try NTFSTime.validated(ts) : nil }
            try ntfs.setTimesFromMac(record: r, sequence: seq, created: try t(.birthTime, req.birthTime),
                                     modified: try t(.modifyTime, req.modifyTime),
                                     accessed: try t(.accessTime, req.accessTime),
                                     changed: try t(.changeTime, req.changeTime))
            for a in times where req.isValid(a) { consumed.insert(a) }
        }
        if req.isValid(.mode) {
            if !isDirectory && !isSymlink { try ntfs.setMacMode(record: r, sequence: seq, mode: req.mode) }
            consumed.insert(.mode)
        }
        if req.isValid(.flags) {
            // After the mode, so UF_IMMUTABLE in the same request wins. Unsupported protections
            // (append-only, a locked folder …) fail with ENOTSUP.
            try ntfs.setMacFlags(record: r, sequence: seq, flags: req.flags)
            consumed.insert(.flags)
        }
        for a: FSItem.Attribute in [.uid, .gid, .backupTime, .addedTime, .inhibitKernelOffloadedIO] where req.isValid(a) {
            consumed.insert(a)
        }
        return consumed
    }

    func setAttributes(_ newAttributes: FSItem.SetAttributesRequest, on item: FSItem,
                       replyHandler: @escaping (FSItem.Attributes?, (any Error)?) -> Void) {
        guard let it = item as? NTFSItem else { return replyHandler(nil, POSIXError(.ENOENT)) }
        do {
            _ = try liveFile(it)
            newAttributes.consumedAttributes = try apply(newAttributes, record: it.record, sequence: it.sequence,
                                                         isDirectory: it.isDirectory, isSymlink: it.isSymlink)
            replyHandler(attributes(of: try liveFile(it), parent: it.parent), nil)
        } catch {
            replyHandler(nil, posix(error))
        }
    }

    func enumerateDirectory(_ directory: FSItem, startingAt cookie: FSDirectoryCookie, verifier: FSDirectoryVerifier,
                            attributes: FSItem.GetAttributesRequest?, packer: FSDirectoryEntryPacker,
                            replyHandler: @escaping (FSDirectoryVerifier, (any Error)?) -> Void) {
        guard let dir = directory as? NTFSItem, dir.isDirectory else { return replyHandler(verifier, POSIXError(.ENOTDIR)) }
        do {
            // Read and listed under one engine lock (see `NTFSVolume.list(dirRecord:)`).
            let (d, listed) = try ntfs.list(dirRecord: dir.record)
            // The verifier follows the directory's change time (set by every entry added or
            // removed). Cookies stay valid across changes, so a different one is no error.
            let current = FSDirectoryVerifier(rawValue: max(1, d.changed))
            // Without attributes, "." and ".." come first (FSKit's contract); the root is its
            // own parent.
            if attributes == nil, cookie.rawValue < DirectoryCookies.afterDotDot {
                if cookie.rawValue == 0 {
                    guard packer.packEntry(name: FSFileName(string: "."), itemType: .directory,
                                           itemID: FSItem.Identifier(rawValue: NTFSItem.fileID(dir.record)) ?? .invalid,
                                           nextCookie: FSDirectoryCookie(rawValue: DirectoryCookies.afterDot), attributes: nil)
                    else { return replyHandler(current, nil) }
                }
                let parent = dir.record == MFTRef.root ? MFTRef.root
                    : (d.fileNames.first { $0.namespace != 2 }?.parentRecord ?? dir.parent)
                guard packer.packEntry(name: FSFileName(string: ".."), itemType: .directory,
                                       itemID: FSItem.Identifier(rawValue: NTFSItem.fileID(parent)) ?? .invalid,
                                       nextCookie: FSDirectoryCookie(rawValue: DirectoryCookies.afterDotDot), attributes: nil)
                else { return replyHandler(current, nil) }
            }
            let entries = listed.filter { !Self.hidden($0, in: dir.record) }
            var index = cookie.rawValue <= DirectoryCookies.afterDotDot ? 0
                : cookies.resumeIndex(cookie.rawValue, entries: entries.map(\.fileName.name), compare: ntfs.collate)
            while index < entries.count {
                let e = entries[index]
                var attrs: FSItem.Attributes?
                let itemID = FSItem.Identifier(rawValue: NTFSItem.fileID(e.record)) ?? .invalid
                var type: FSItem.ItemType = e.isLink ? .symlink : e.isDirectory ? .directory : .file
                if attributes != nil, let f = try? ntfs.file(e.record) {
                    // Built from the record without adding an item to `items`.
                    let a = self.attributes(of: f, parent: dir.record)
                    attrs = a
                    type = a.type
                }
                let next = cookies.cookie(after: index, name: e.fileName.name)
                guard packer.packEntry(name: FSFileName(string: e.name), itemType: type, itemID: itemID,
                                       nextCookie: FSDirectoryCookie(rawValue: next), attributes: attrs) else { break }
                index += 1
            }
            replyHandler(current, nil)
        } catch {
            replyHandler(verifier, posix(error))
        }
    }

    // MARK: Data

    func read(from item: FSItem, at offset: off_t, length: Int, into buffer: FSMutableFileDataBuffer,
              replyHandler: @escaping (Int, (any Error)?) -> Void) {
        guard let it = item as? NTFSItem, !it.isDirectory, !it.isSymlink else { return replyHandler(0, POSIXError(.EISDIR)) }
        guard offset >= 0, length >= 0 else { return replyHandler(0, POSIXError(.EINVAL)) }
        do {
            // The runlist is read and used under one engine lock (a concurrent truncate could
            // otherwise free the clusters being read).
            let data = try ntfs.read(record: it.record, sequence: it.sequence, offset: UInt64(offset),
                                     count: min(length, buffer.length))
            buffer.withUnsafeMutableBytes { dst in
                data.withUnsafeBytes { src in if !data.isEmpty { dst.baseAddress!.copyMemory(from: src.baseAddress!, byteCount: data.count) } }
            }
            replyHandler(data.count, nil)
        } catch {
            replyHandler(0, posix(error))
        }
    }

    func write(contents: Data, to item: FSItem, at offset: off_t, replyHandler: @escaping (Int, (any Error)?) -> Void) {
        guard let it = item as? NTFSItem, !it.isDirectory, !it.isSymlink else { return replyHandler(0, POSIXError(.EISDIR)) }
        guard offset >= 0 else { return replyHandler(0, POSIXError(.EINVAL)) }
        do {
            try ntfs.write(record: it.record, sequence: it.sequence, offset: UInt64(offset), bytes: [UInt8](contents))
            replyHandler(contents.count, nil)
        } catch {
            replyHandler(0, posix(error))
        }
    }

    // MARK: Changes

    /// Applies the attributes a new item was created with. If that fails, the item is removed
    /// again, so a create either happens with its attributes or not at all.
    private func applyNew(_ req: FSItem.SetAttributesRequest, to f: NTFSFile, named name: String, in dir: NTFSItem,
                          isSymlink: Bool) throws -> FSItem.Attribute {
        do {
            return try apply(req, record: f.record, sequence: f.sequence, isDirectory: f.isDirectory && !isSymlink,
                             isSymlink: isSymlink)
        } catch {
            try? ntfs.remove(from: dir.record, name: name, expect: f.reference)
            throw error
        }
    }

    func createItem(named name: FSFileName, type: FSItem.ItemType, inDirectory directory: FSItem,
                    attributes newAttributes: FSItem.SetAttributesRequest,
                    replyHandler: @escaping (FSItem?, FSFileName?, (any Error)?) -> Void) {
        guard let dir = directory as? NTFSItem else { return replyHandler(nil, nil, POSIXError(.ENOENT)) }
        guard type == .file || type == .directory else { return replyHandler(nil, nil, POSIXError(.ENOTSUP)) }
        do {
            let s = try Self.name(name)
            let f = try ntfs.create(in: dir.record, name: s, directory: type == .directory)
            newAttributes.consumedAttributes = try applyNew(newAttributes, to: f, named: s, in: dir, isSymlink: false)
            replyHandler(item(for: try ntfs.file(f.record), parent: dir.record), FSFileName(string: s), nil)
        } catch {
            replyHandler(nil, nil, posix(error))
        }
    }

    /// File names are stored precomposed (NFC, keeping singletons and CJK compatibility
    /// ideographs as typed, see `NTFSNames.normalized`), as Windows expects; the engine also
    /// maps characters Windows refuses (see `NTFSNames`) and refuses Windows device names
    /// (EINVAL).
    private static func name(_ n: FSFileName) throws -> String {
        guard let s = n.string, !s.isEmpty, s != ".", s != ".." else { throw POSIXError(.EINVAL) }
        return NTFSNames.normalized(s)
    }

    /// A symbolic link: a Windows symbolic link reparse point (see `SymlinkCodec`).
    func createSymbolicLink(named name: FSFileName, inDirectory directory: FSItem,
                            attributes newAttributes: FSItem.SetAttributesRequest, linkContents contents: FSFileName,
                            replyHandler: @escaping (FSItem?, FSFileName?, (any Error)?) -> Void) {
        guard let dir = directory as? NTFSItem else { return replyHandler(nil, nil, POSIXError(.ENOENT)) }
        guard let target = contents.string else { return replyHandler(nil, nil, POSIXError(.EINVAL)) }
        do {
            let s = try Self.name(name)
            let f = try ntfs.createSymlink(in: dir.record, name: s, target: target)
            newAttributes.consumedAttributes = try applyNew(newAttributes, to: f, named: s, in: dir, isSymlink: true)
            replyHandler(item(for: try ntfs.file(f.record), parent: dir.record), FSFileName(string: s), nil)
        } catch {
            replyHandler(nil, nil, posix(error))
        }
    }

    func createLink(to item: FSItem, named name: FSFileName, inDirectory directory: FSItem,
                    replyHandler: @escaping (FSFileName?, (any Error)?) -> Void) {
        guard let dir = directory as? NTFSItem, let it = item as? NTFSItem else { return replyHandler(nil, POSIXError(.ENOENT)) }
        // Files only (and file symbolic links, which are files here): a directory has one name.
        guard !it.isDirectory else { return replyHandler(nil, POSIXError(.EPERM)) }
        do {
            let s = try Self.name(name)
            try ntfs.link(record: it.record, sequence: it.sequence, to: dir.record, name: s)
            replyHandler(FSFileName(string: s), nil)
        } catch {
            replyHandler(nil, posix(error))
        }
    }

    func readSymbolicLink(_ item: FSItem, replyHandler: @escaping (FSFileName?, (any Error)?) -> Void) {
        guard let it = item as? NTFSItem, it.isSymlink else { return replyHandler(nil, POSIXError(.EINVAL)) }
        do {
            guard let target = try ntfs.linkTarget(record: it.record, sequence: it.sequence) else { throw POSIXError(.EINVAL) }
            replyHandler(FSFileName(string: target), nil)
        } catch {
            replyHandler(nil, posix(error))
        }
    }

    func removeItem(_ item: FSItem, named name: FSFileName, fromDirectory directory: FSItem,
                    replyHandler: @escaping ((any Error)?) -> Void) {
        guard let dir = directory as? NTFSItem, let it = item as? NTFSItem, let s = name.string else {
            return replyHandler(POSIXError(.ENOENT))
        }
        do {
            // Act on exactly the item the kernel resolved (by stored name and reference).
            let keep = keepOpen(it)
            do {
                try ntfs.withLock {
                    let e = try ntfs.lookup(dirRecord: dir.record, name: s, record: it.record).entry
                    try ntfs.remove(from: dir.record, name: e.name, expect: MFTRef.make(it.record, it.sequence), keepOpen: keep)
                }
            } catch {
                if keep { _ = locked { orphaned.remove(MFTRef.make(it.record, it.sequence)) } }
                throw error
            }
            replyHandler(nil)
        } catch {
            replyHandler(posix(error))
        }
    }

    func renameItem(_ item: FSItem, inDirectory sourceDirectory: FSItem, named sourceName: FSFileName,
                    to destinationName: FSFileName, inDirectory destinationDirectory: FSItem, overItem: FSItem?,
                    replyHandler: @escaping (FSFileName?, (any Error)?) -> Void) {
        guard let src = sourceDirectory as? NTFSItem, let dst = destinationDirectory as? NTFSItem,
              let it = item as? NTFSItem else { return replyHandler(nil, POSIXError(.ENOENT)) }
        do {
            let newName = try Self.name(destinationName)
            guard let s = sourceName.string else { throw POSIXError(.EINVAL) }
            let over = overItem as? NTFSItem
            let keepTarget = over.map { keepOpen($0) } ?? false
            do {
                // Resolved and renamed under one engine lock.
                try ntfs.withLock {
                    let e = try ntfs.lookup(dirRecord: src.record, name: s, record: it.record).entry
                    // The entry being replaced, exactly as stored (it may differ in normalization).
                    var targetName: String?
                    var targetExpect: UInt64?
                    if let over, let d = destinationName.string {
                        targetName = try ntfs.lookup(dirRecord: dst.record, name: d, record: over.record).entry.name
                        targetExpect = MFTRef.make(over.record, over.sequence)
                    }
                    try ntfs.rename(from: src.record, name: e.name, to: dst.record, newName: newName,
                                    replace: overItem != nil, expect: MFTRef.make(it.record, it.sequence),
                                    targetName: targetName, targetExpect: targetExpect, keepTargetOpen: keepTarget)
                }
            } catch {
                if keepTarget, let o = over { _ = locked { orphaned.remove(MFTRef.make(o.record, o.sequence)) } }
                throw error
            }
            it.parent = dst.record
            replyHandler(FSFileName(string: newName), nil)
        } catch {
            replyHandler(nil, posix(error))
        }
    }

    // MARK: Extended attributes

    /// Extended attributes live in named streams (see `MacXattr`), so macOS doesn't write
    /// "._name" files. A missing attribute is ENOATTR. ENOTSUP is never returned: the kernel
    /// takes it as "no native extended attributes" and falls back to a "._name" file that the
    /// volume's getxattr/listxattr never read; anything unsupported is EINVAL instead (a value
    /// too large is E2BIG, a full record ENOSPC).
    private func xattrError(_ e: any Error, missing: POSIXError.Code = .ENOATTR) -> any Error {
        if case NTFSError.notFound = e { return POSIXError(missing) }
        let p = posix(e)
        if let x = p as? POSIXError, x.code == .ENOTSUP { return POSIXError(.EINVAL) }
        return p
    }

    func getXattr(named name: FSFileName, of item: FSItem, replyHandler: @escaping (Data?, (any Error)?) -> Void) {
        guard let it = item as? NTFSItem, let n = name.string else { return replyHandler(nil, POSIXError(.EINVAL)) }
        if it.record == MFTRef.root, n == Self.writeBlockAttribute {
            return replyHandler(Data(Self.writeBlockCode(writeBlocker).utf8), nil)
        }
        do {
            // Read under the engine lock by record: a snapshot taken first could name clusters
            // a concurrent setxattr freed and another write reused.
            guard let v = try ntfs.xattr(record: it.record, sequence: it.sequence, name: n) else { throw POSIXError(.ENOATTR) }
            replyHandler(Data(v), nil)
        } catch NTFSError.notFound {
            replyHandler(nil, POSIXError(.ENOENT))   // the file itself is gone
        } catch {
            replyHandler(nil, xattrError(error))
        }
    }

    func setXattr(named name: FSFileName, to value: Data?, on item: FSItem, policy: FSVolume.SetXattrPolicy,
                  replyHandler: @escaping ((any Error)?) -> Void) {
        guard let it = item as? NTFSItem, let n = name.string else { return replyHandler(POSIXError(.EINVAL)) }
        // The app's read-only question (see `writeBlockAttribute`) is never stored.
        if n == Self.writeBlockAttribute { return replyHandler(POSIXError(.EPERM)) }
        do {
            switch policy {
            case .delete:
                try ntfs.removeXattr(record: it.record, sequence: it.sequence, name: n)
            default:
                guard let value else { throw POSIXError(.EINVAL) }
                let p: MacXattr.Policy = policy == .mustCreate ? .create : policy == .mustReplace ? .replace : .any
                try ntfs.setXattr(record: it.record, sequence: it.sequence, name: n, value: [UInt8](value), policy: p)
            }
            replyHandler(nil)
        } catch {
            replyHandler(xattrError(error))
        }
    }

    func listXattrs(of item: FSItem, replyHandler: @escaping ([FSFileName]?, (any Error)?) -> Void) {
        guard let it = item as? NTFSItem else { return replyHandler(nil, POSIXError(.EINVAL)) }
        do {
            replyHandler(try ntfs.xattrNames(record: it.record, sequence: it.sequence).map { FSFileName(string: $0) }, nil)
        } catch {
            replyHandler(nil, xattrError(error, missing: .ENOENT))
        }
    }
}

// MARK: - Sleep

/// Tells every loaded volume when the Mac is about to sleep (IOKit system power
/// notifications), and lets the sleep go on once they have finished writing, or after 20
/// seconds at most. If the registration isn't allowed, volumes simply aren't told.
final class SleepWatcher: @unchecked Sendable {
    static let shared = SleepWatcher()

    private let queue = DispatchQueue(label: "com.chowonki.NTFSDrive.sleep")
    private let lock = NSLock()
    private let volumes = NSHashTable<NTFSFSVolume>.weakObjects()
    private var rootPort: io_connect_t = 0
    private var notifyPort: IONotificationPortRef?
    private var notifier: io_object_t = 0

    // iokit_common_msg(...) values; the C macros aren't imported into Swift.
    private static let canSystemSleep: UInt32 = 0xE000_0270
    private static let systemWillSleep: UInt32 = 0xE000_0280

    func add(_ v: NTFSFSVolume) {
        lock.withLock {
            volumes.add(v)
            if rootPort == 0 { register() }
        }
    }

    private func register() {
        let me = Unmanaged.passUnretained(self).toOpaque()
        rootPort = IORegisterForSystemPower(me, &notifyPort, { refcon, _, type, arg in
            guard let refcon else { return }
            Unmanaged<SleepWatcher>.fromOpaque(refcon).takeUnretainedValue().handle(type, arg)
        }, &notifier)
        guard rootPort != 0, let notifyPort else {
            rootPort = 0
            log.error("IORegisterForSystemPower failed: volumes won't be flushed before sleep")
            return
        }
        IONotificationPortSetDispatchQueue(notifyPort, queue)
    }

    private func handle(_ type: UInt32, _ arg: UnsafeMutableRawPointer?) {
        let id = Int(bitPattern: arg)
        switch type {
        case Self.canSystemSleep:
            IOAllowPowerChange(rootPort, id)
        case Self.systemWillSleep:
            let all = lock.withLock { volumes.allObjects }
            let group = DispatchGroup()
            for v in all {
                DispatchQueue.global(qos: .userInitiated).async(group: group) { v.prepareForSleep() }
            }
            if group.wait(timeout: .now() + 20) == .timedOut { log.error("before sleep: volumes still writing after 20 s") }
            IOAllowPowerChange(rootPort, id)
        default:
            break
        }
    }
}
