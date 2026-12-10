import AppKit
import DiskArbitration
import Foundation

/// One NTFS partition as Disk Arbitration describes it.
struct NTFSDisk: Identifiable, Equatable {
    enum Driver: Equatable {
        case ours          // mounted or recognized by NTFS Drive
        case other(String) // recognized by another file system (e.g. Apple's read-only NTFS)
        case unknown       // NTFS partition type, but nothing recognized the contents
    }

    var id: String { bsdName }
    let bsdName: String
    let wholeBSDName: String?
    let name: String
    let size: Int64
    let driver: Driver
    let mountURL: URL?
    let isInternal: Bool
    let protocolName: String?
    let model: String?
    var isReadOnly = false
    var freeBytes: Int64?

    var isMounted: Bool { mountURL != nil }
    var displayName: String { name.isEmpty ? "이름 없는 NTFS" : name }
}

/// Watches Disk Arbitration for NTFS partitions and performs mount/unmount/eject/check.
@MainActor
final class DiskStore: ObservableObject {
    nonisolated static let extensionID = "com.chowonki.NTFSDrive.ntfs"
    nonisolated static let fsShortName = "ntfsdrive"

    enum ExtensionState: Equatable { case unknown, enabled, disabled, missing }

    static let shared = DiskStore()

    @Published private(set) var disks: [NTFSDisk] = []
    @Published private(set) var extensionState: ExtensionState = .unknown
    @Published var busy: Set<String> = []
    @Published var alert: String?

    private let session: DASession
    private var raw: [String: DADisk] = [:]

    init() {
        session = DASessionCreate(kCFAllocatorDefault)!
        DASessionSetDispatchQueue(session, .main)
        let ctx = Unmanaged.passUnretained(self).toOpaque()
        DARegisterDiskAppearedCallback(session, nil, { disk, ctx in
            let me = Unmanaged<DiskStore>.fromOpaque(ctx!).takeUnretainedValue()
            MainActor.assumeIsolated { me.update(disk) }
        }, ctx)
        DARegisterDiskDisappearedCallback(session, nil, { disk, ctx in
            let me = Unmanaged<DiskStore>.fromOpaque(ctx!).takeUnretainedValue()
            MainActor.assumeIsolated { me.remove(disk) }
        }, ctx)
        DARegisterDiskDescriptionChangedCallback(session, nil, nil, { disk, _, ctx in
            let me = Unmanaged<DiskStore>.fromOpaque(ctx!).takeUnretainedValue()
            MainActor.assumeIsolated { me.update(disk) }
        }, ctx)
        refreshExtensionState()
    }

    // MARK: Disk list

    private func update(_ disk: DADisk) {
        guard let bsd = DADiskGetBSDName(disk).map({ String(cString: $0) }) else { return }
        guard var d = Self.describe(disk, bsd: bsd) else {
            if raw.removeValue(forKey: bsd) != nil { disks.removeAll { $0.bsdName == bsd } }
            return
        }
        raw[bsd] = disk
        if let i = disks.firstIndex(where: { $0.bsdName == bsd }) {
            if disks[i].mountURL == d.mountURL { d.isReadOnly = disks[i].isReadOnly; d.freeBytes = disks[i].freeBytes }
            disks[i] = d
        } else {
            disks.append(d)
        }
        if let u = d.mountURL { refreshVolumeInfo(bsd, u) }
        disks.sort { a, b in
            if a.isInternal != b.isInternal { return !a.isInternal }
            return a.bsdName.compare(b.bsdName, options: .numeric) == .orderedAscending
        }
    }

    private func remove(_ disk: DADisk) {
        guard let bsd = DADiskGetBSDName(disk).map({ String(cString: $0) }) else { return }
        raw[bsd] = nil
        disks.removeAll { $0.bsdName == bsd }
        busy.remove(bsd)
    }

    private static let ntfsContent: Set<String> = ["Windows_NTFS", "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"]

    private static func describe(_ disk: DADisk, bsd: String) -> NTFSDisk? {
        guard let desc = DADiskCopyDescription(disk) as? [String: Any] else { return nil }
        func s(_ k: CFString) -> String? { desc[k as String] as? String }
        func b(_ k: CFString) -> Bool { (desc[k as String] as? Bool) ?? false }
        guard b(kDADiskDescriptionMediaLeafKey) else { return nil }
        let kind = s(kDADiskDescriptionVolumeKindKey)
        let content = s(kDADiskDescriptionMediaContentKey) ?? ""
        let driver: NTFSDisk.Driver
        switch kind {
        case fsShortName?: driver = .ours
        case "ntfs"?: driver = .other("macOS 기본 NTFS(읽기 전용)")
        case nil where ntfsContent.contains(content): driver = .unknown
        default: return nil
        }
        var whole: String?
        if let w = DADiskCopyWholeDisk(disk), let n = DADiskGetBSDName(w) { whole = String(cString: n) }
        let url = desc[kDADiskDescriptionVolumePathKey as String] as? URL
        let d = NTFSDisk(
            bsdName: bsd, wholeBSDName: whole,
            name: s(kDADiskDescriptionVolumeNameKey) ?? "",
            size: (desc[kDADiskDescriptionMediaSizeKey as String] as? NSNumber)?.int64Value ?? 0,
            driver: driver, mountURL: url,
            isInternal: b(kDADiskDescriptionDeviceInternalKey),
            protocolName: s(kDADiskDescriptionDeviceProtocolKey),
            model: s(kDADiskDescriptionDeviceModelKey)?.trimmingCharacters(in: .whitespaces))
        return d
    }

    /// Free space and the read-only state come from statfs, which for an FSKit volume is a call
    /// into the extension: done off the main thread so a busy volume can't freeze the window.
    private func refreshVolumeInfo(_ bsd: String, _ url: URL) {
        Task.detached {
            let v = try? url.resourceValues(forKeys: [.volumeIsReadOnlyKey, .volumeAvailableCapacityKey])
            let readOnly = v?.volumeIsReadOnly ?? false
            let free = v?.volumeAvailableCapacity.map(Int64.init)
            await MainActor.run {
                guard let i = self.disks.firstIndex(where: { $0.bsdName == bsd }), self.disks[i].mountURL == url else { return }
                self.disks[i].isReadOnly = readOnly
                self.disks[i].freeBytes = free
            }
        }
    }

    /// Re-reads free space and the read-only state (Disk Arbitration doesn't report those changes).
    func refreshVolumes() {
        for d in disks { if let u = d.mountURL { refreshVolumeInfo(d.bsdName, u) } }
    }

    // MARK: Work in progress

    /// Whether this partition, or another one on the same device, is being mounted, unmounted,
    /// ejected or checked.
    func isWorking(_ d: NTFSDisk) -> Bool {
        let related = disks.filter { $0.bsdName == d.bsdName || ($0.wholeBSDName != nil && $0.wholeBSDName == d.wholeBSDName) }
            .map(\.bsdName)
        return related.contains { busy.contains($0) || checking == $0 }
    }

    /// Something is in flight that leaves a disk unmounted if the app quits now.
    var hasActiveWork: Bool { checking != nil || !busy.isEmpty }

    // MARK: Extension state

    func refreshExtensionState() {
        Task.detached {
            let out = (try? Self.run("/usr/bin/pluginkit", ["-m", "-A", "-i", Self.extensionID]).output) ?? ""
            let line = out.split(separator: "\n").first { $0.contains(Self.extensionID) }
            let state: ExtensionState
            if let line { state = line.hasPrefix("+") ? .enabled : .disabled } else { state = .missing }
            await MainActor.run { self.extensionState = state }
        }
    }

    static func openExtensionSettings() {
        if let u = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension") { NSWorkspace.shared.open(u) }
    }

    // MARK: Actions

    func open(_ d: NTFSDisk) {
        if let u = d.mountURL { NSWorkspace.shared.open(u) }
    }

    func mount(_ d: NTFSDisk) {
        guard !isWorking(d), let disk = raw[d.bsdName] else { return }
        busy.insert(d.bsdName)
        Self.mount(disk) { [weak self] err in
            self?.busy.remove(d.bsdName)
            if let err { self?.alert = "\(d.displayName)을(를) 연결하지 못했습니다.\n\(err)" }
        }
    }

    func unmount(_ d: NTFSDisk, completion: ((Bool) -> Void)? = nil) {
        guard let disk = raw[d.bsdName], !busy.contains(d.bsdName) else { completion?(false); return }
        busy.insert(d.bsdName)
        Self.unmount(disk, whole: false) { [weak self] err in
            self?.busy.remove(d.bsdName)
            if let err { self?.alert = "\(d.displayName)을(를) 연결 해제하지 못했습니다.\n\(err)" }
            completion?(err == nil)
        }
    }

    /// Unmounts every volume on the device, then ejects it.
    func eject(_ d: NTFSDisk) {
        guard !isWorking(d), let disk = raw[d.bsdName], let whole = DADiskCopyWholeDisk(disk) else { return }
        busy.insert(d.bsdName)
        Self.unmount(whole, whole: true) { [weak self] err in
            if let err {
                self?.busy.remove(d.bsdName)
                self?.alert = "\(d.displayName)을(를) 꺼내지 못했습니다.\n\(err)"
                return
            }
            Self.eject(whole) { err in
                self?.busy.remove(d.bsdName)
                if let err { self?.alert = "디스크를 꺼내지 못했습니다.\n\(err)" }
            }
        }
    }

    /// Mounted again through NTFS Drive (for volumes another driver mounted read-only).
    func remount(_ d: NTFSDisk) {
        guard !isWorking(d) else { return }
        unmount(d) { [weak self] ok in if ok { self?.mount(d) } }
    }

    struct CheckResult: Identifiable {
        let id = UUID()
        let disk: String
        let ok: Bool
        let summary: String
        let output: String
    }

    @Published var checking: String?
    @Published var checkResult: CheckResult?

    /// Read-only check through the extension (`fsck_fskit -n`). The volume is unmounted for the
    /// check and mounted again afterwards.
    func check(_ d: NTFSDisk) {
        guard checking == nil, !isWorking(d) else { return }
        checking = d.bsdName
        let wasMounted = d.isMounted
        let finish: (Bool) -> Void = { [weak self] proceed in
            guard let self else { return }
            guard proceed else { self.checking = nil; return }
            Task.detached {
                let r = try? Self.run("/sbin/fsck_fskit", ["-t", Self.fsShortName, "-n", "/dev/\(d.bsdName)"])
                let output = (r?.output ?? "fsck_fskit을 실행하지 못했습니다.")
                    .split(separator: "\n")
                    .filter { !$0.hasPrefix("fsck_fskit:") && !$0.hasPrefix("NSPOSIXErrorDomain") && !$0.hasPrefix("completed.") }
                    .map { $0.hasPrefix("NTFS: ") ? String($0.dropFirst(6)) : String($0) }
                    .joined(separator: "\n")
                // The extension ends a completed check with "문제 없음" or "문제 N개 발견"; anything
                // else means the check itself could not run (no problems were established).
                let found = output.contains("개 발견")
                let ok = r?.status == 0 && output.contains("문제 없음")
                await MainActor.run {
                    var summary: String
                    if ok { summary = "문제를 찾지 못했습니다." }
                    else if found { summary = "문제가 있습니다. Windows에서 chkdsk /f로 고치는 것을 권합니다." }
                    else { summary = "검사를 실행하지 못했습니다. NTFS Drive 확장이 켜져 있는지 확인하세요." }
                    if found && wasMounted { summary += " 손상이 커지지 않도록 다시 연결하지 않았습니다." }
                    self.checkResult = CheckResult(disk: d.displayName, ok: ok, summary: summary, output: output)
                    self.checking = nil
                    if wasMounted, !found, let disk = self.raw[d.bsdName] {
                        Self.mount(disk) { err in
                            if let err { self.alert = "검사 뒤 다시 연결하지 못했습니다.\n\(err)" }
                        }
                    }
                }
            }
        }
        if wasMounted { unmount(d, completion: finish) } else { finish(true) }
    }

    // MARK: Disk Arbitration helpers

    private final class Box { let done: (String?) -> Void; init(_ d: @escaping (String?) -> Void) { done = d } }

    private static func message(_ dissenter: DADissenter?) -> String? {
        guard let dissenter else { return nil }
        let status = DADissenterGetStatus(dissenter)
        if let s = DADissenterGetStatusString(dissenter) as String?, !s.isEmpty { return s }
        switch status {
        case DAReturn(kDAReturnBusy): return "디스크를 사용 중인 앱이 있습니다. 파일을 닫고 다시 시도하세요."
        case DAReturn(kDAReturnNotPermitted), DAReturn(kDAReturnNotPrivileged): return "권한이 없습니다."
        default: return String(format: "오류 0x%08X", UInt32(bitPattern: status))
        }
    }

    private static func callback(_ done: @escaping (String?) -> Void) -> UnsafeMutableRawPointer {
        Unmanaged.passRetained(Box(done)).toOpaque()
    }

    private static let daDone: DADiskMountCallback = { _, dissenter, ctx in
        let box = Unmanaged<Box>.fromOpaque(ctx!).takeRetainedValue()
        box.done(message(dissenter))
    }

    static func mount(_ disk: DADisk, done: @escaping (String?) -> Void) {
        DADiskMount(disk, nil, DADiskMountOptions(kDADiskMountOptionDefault), daDone, callback(done))
    }

    static func unmount(_ disk: DADisk, whole: Bool, done: @escaping (String?) -> Void) {
        let opts = DADiskUnmountOptions(whole ? kDADiskUnmountOptionWhole : kDADiskUnmountOptionDefault)
        DADiskUnmount(disk, opts, daDone, callback(done))
    }

    static func eject(_ disk: DADisk, done: @escaping (String?) -> Void) {
        DADiskEject(disk, DADiskEjectOptions(kDADiskEjectOptionDefault), daDone, callback(done))
    }

    // MARK: Processes

    nonisolated static func run(_ path: String, _ args: [String]) throws -> (status: Int32, output: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        try p.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: data, as: UTF8.self))
    }
}
