import AppKit
import DiskArbitration
import Foundation
import FSKit
import Security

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
    /// Why the extension refuses changes on this mount (nil: it doesn't, or didn't say).
    var writeBlock: HostLogic.WriteBlock?
    var freeBytes: Int64?

    var isMounted: Bool { mountURL != nil }
    /// Recognized by another vendor's NTFS file system rather than macOS's own.
    var isThirdParty: Bool { if case .other(let n) = driver { return n.hasPrefix("다른 NTFS 앱") }; return false }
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
    /// Set when checking a physical disk needs Full Disk Access first.
    @Published var needsFullDiskAccess = false
    /// Whether the app has Full Disk Access now (re-read when the app becomes active).
    @Published private(set) var fullDiskAccess = DiskStore.hasFullDiskAccess

    func refreshFullDiskAccess() { fullDiskAccess = Self.hasFullDiskAccess }

    nonisolated static func openFullDiskAccessSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
            NSWorkspace.shared.open(url)
        }
    }

    /// Even as root, a command can open a physical disk's device only if the app it runs for
    /// has Full Disk Access (privacy protection follows the responsible app). The TCC database
    /// is readable only with that access, which makes it the usual way to test for it.
    nonisolated static var hasFullDiskAccess: Bool {
        let fd = Darwin.open("/Library/Application Support/com.apple.TCC/TCC.db", O_RDONLY)
        if fd >= 0 { close(fd); return true }
        return errno != EPERM && errno != EACCES
    }

    /// False (and asks for Full Disk Access) when `device` needs it and the app lacks it.
    private func canAccessDevice(_ device: String) -> Bool {
        refreshFullDiskAccess()
        if access("/dev/\(device)", W_OK) == 0 || fullDiskAccess { return true }
        needsFullDiskAccess = true
        return false
    }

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
        refreshFormatSupport()
        // After sleep (or switching back to this user) a USB disk may have been reset under its
        // mount: the mount stays, but nothing answers for it, so Finder shows an empty
        // "Untitled" disk that only force-eject removes. Each NTFS Drive mount is checked then.
        let nc = NSWorkspace.shared.notificationCenter
        for name in [NSWorkspace.didWakeNotification, NSWorkspace.sessionDidBecomeActiveNotification] {
            nc.addObserver(forName: name, object: nil, queue: .main) { _ in
                MainActor.assumeIsolated { DiskStore.shared.checkMountsSoon() }
            }
        }
    }

    // MARK: Mounts that stopped answering

    /// Whether the extension answers for the volume mounted at `path`: it always has a value
    /// for the write-block attribute of the root. A mount it doesn't serve any more gives an
    /// error (or none at all, which the caller times out).
    nonisolated static func mountAnswers(_ path: String) -> Bool {
        var sfs = statfs()
        guard statfs(path, &sfs) == 0 else { return false }
        var buffer = [UInt8](repeating: 0, count: 64)
        return getxattr(path, HostLogic.writeBlockAttribute, &buffer, buffer.count, 0, 0) > 0
    }

    /// `mountAnswers` on a thread of its own: true/false, or nil when it gave no answer within
    /// `timeout` seconds (the call stays blocked; its thread is left to finish on its own).
    nonisolated static func probeMount(_ path: String, timeout: Double) async -> Bool? {
        await withCheckedContinuation { (cont: CheckedContinuation<Bool?, Never>) in
            let once = OnceFlag()
            Thread.detachNewThread {
                let ok = mountAnswers(path)
                if once.claim() { cont.resume(returning: ok) }
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
                if once.claim() { cont.resume(returning: nil) }
            }
        }
    }

    private final class OnceFlag: @unchecked Sendable {
        private let lock = NSLock()
        private var done = false
        func claim() -> Bool { lock.withLock { if done { return false }; done = true; return true } }
    }

    private var checkingMounts = false

    /// Checks every NTFS Drive mount a few seconds from now (the disk needs a moment to come
    /// back after wake). A mount that fails twice is unmounted by force and mounted again; one
    /// that doesn't answer at all may still be busy writing, so the user is asked first.
    func checkMountsSoon() {
        guard !checkingMounts else { return }
        checkingMounts = true
        Task { @MainActor in
            defer { checkingMounts = false }
            try? await Task.sleep(for: .seconds(5))
            for d in disks where d.driver == .ours {
                guard let path = d.mountURL?.path, !isWorking(d) else { continue }
                var answer = await Self.probeMount(path, timeout: 10)
                if answer == false {
                    try? await Task.sleep(for: .seconds(3))
                    answer = await Self.probeMount(path, timeout: 10)
                }
                switch answer {
                case true?: continue
                case false?: forceRemount(d)
                case nil:
                    let a = NSAlert()
                    a.messageText = "\(d.displayName)이(가) 응답하지 않습니다"
                    a.informativeText = "잠자기에서 깨어난 뒤 디스크 연결이 끊긴 것 같습니다. 강제로 연결 해제한 뒤 다시 연결할까요? 아직 쓰는 중인 파일이 있었다면 그 내용은 잃을 수 있습니다."
                    a.addButton(withTitle: "다시 연결")
                    a.addButton(withTitle: "그대로 두기")
                    if a.runModal() == .alertFirstButtonReturn { forceRemount(d) }
                }
            }
        }
    }

    /// Unmounts by force (nothing answers for the mount, so a normal unmount would fail) and
    /// mounts again.
    func forceRemount(_ d: NTFSDisk) {
        guard let disk = raw[d.bsdName], !busy.contains(d.bsdName) else { return }
        busy.insert(d.bsdName)
        DADiskUnmount(disk, DADiskUnmountOptions(kDADiskUnmountOptionForce), Self.daDone, Self.callback({ [weak self] err in
            if let err {
                self?.busy.remove(d.bsdName)
                self?.alert = "\(d.displayName)을(를) 다시 연결하지 못했습니다.\n\(err)"
                return
            }
            Self.mount(disk, volume: d.displayName) { err in
                self?.busy.remove(d.bsdName)
                if let err { self?.alert = "\(d.displayName)을(를) 다시 연결하지 못했습니다.\n\(err)" }
            }
        }, d.displayName, .unmount))
    }

    /// Asks whether to try again by force after a normal unmount or eject was refused.
    private func askForce(_ d: NTFSDisk, _ err: String, eject: Bool) -> Bool {
        let a = NSAlert()
        a.messageText = eject ? "\(d.displayName)을(를) 꺼내지 못했습니다" : "\(d.displayName)을(를) 연결 해제하지 못했습니다"
        a.informativeText = err + "\n\n강제로 \(eject ? "꺼낼" : "연결 해제할")까요? 디스크를 쓰고 있는 앱이 있으면 저장하지 않은 내용을 잃을 수 있습니다."
        a.addButton(withTitle: eject ? "강제로 꺼내기" : "강제로 연결 해제")
        a.addButton(withTitle: "취소")
        return a.runModal() == .alertFirstButtonReturn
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
            if disks[i].mountURL == d.mountURL { d.isReadOnly = disks[i].isReadOnly; d.writeBlock = disks[i].writeBlock; d.freeBytes = disks[i].freeBytes }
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
        // Another NTFS file system (NTFS for Mac apps such as NTFS4Mac) recognized it.
        case let k? where k.lowercased().contains("ntfs"): driver = .other("다른 NTFS 앱(\(k))")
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

    /// Free space and the read-only state come from statfs (and the extension's reason for
    /// refusing changes from an extended attribute it answers), which for an FSKit volume is a call
    /// into the extension: done off the main thread so a busy volume can't freeze the window.
    private func refreshVolumeInfo(_ bsd: String, _ url: URL) {
        Task.detached {
            // Read through a fresh URL: the stored one would return its cached first values.
            let (readOnly, free, block) = HostLogic.volumeInfo(url)
            await MainActor.run {
                guard let i = self.disks.firstIndex(where: { $0.bsdName == bsd }), self.disks[i].mountURL == url else { return }
                self.disks[i].isReadOnly = readOnly
                self.disks[i].writeBlock = block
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

    /// FSKit keeps its own on/off state per module (System Settings › Extensions › File System
    /// Extensions); pluginkit's "+" can say enabled while FSKit refuses to mount ("Module … is
    /// disabled"), e.g. after reinstalling. So FSKit is asked, and pluginkit only tells whether
    /// the extension is registered at all.
    func refreshExtensionState() {
        Task.detached {
            let enabled: Bool? = await withCheckedContinuation { cont in
                FSClient.shared.fetchInstalledExtensions { ids, error in
                    guard error == nil, let ids else { return cont.resume(returning: nil) }
                    cont.resume(returning: ids.first { $0.bundleIdentifier == Self.extensionID }?.isEnabled ?? false)
                }
            }
            let out = (try? Self.run("/usr/bin/pluginkit", ["-m", "-A", "-i", Self.extensionID]).output) ?? ""
            let registered = out.split(separator: "\n").first { $0.contains(Self.extensionID) }
            let state: ExtensionState
            if registered == nil { state = .missing }
            else if let enabled { state = enabled ? .enabled : .disabled }
            else { state = registered!.hasPrefix("+") ? .enabled : .disabled }
            await MainActor.run { self.extensionState = state }
        }
    }

    static func openExtensionSettings() {
        // Opens the "File System Extensions" list itself; the general Extensions page is the fallback.
        let direct = URL(string: "x-apple.systempreferences:com.apple.ExtensionsPreferences?extensionPointIdentifier=com.apple.fskit.fsmodule")
        let fallback = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension")
        if let u = direct, NSWorkspace.shared.open(u) { return }
        if let u = fallback { NSWorkspace.shared.open(u) }
    }

    // MARK: Actions

    func open(_ d: NTFSDisk) {
        if let u = d.mountURL { NSWorkspace.shared.open(u) }
    }

    func mount(_ d: NTFSDisk) {
        guard !isWorking(d), let disk = raw[d.bsdName] else { return }
        busy.insert(d.bsdName)
        Self.mount(disk, volume: d.displayName) { [weak self] err in
            self?.busy.remove(d.bsdName)
            if let err { self?.alert = "\(d.displayName)을(를) 연결하지 못했습니다.\n\(err)" }
        }
    }

    func unmount(_ d: NTFSDisk, completion: ((Bool) -> Void)? = nil) {
        guard let disk = raw[d.bsdName], !busy.contains(d.bsdName) else { completion?(false); return }
        busy.insert(d.bsdName)
        Self.unmount(disk, whole: false, volume: d.displayName) { [weak self] err in
            guard let self else { return }
            guard let err else { self.busy.remove(d.bsdName); completion?(true); return }
            guard self.askForce(d, err, eject: false) else {
                self.busy.remove(d.bsdName)
                completion?(false)
                return
            }
            Self.unmount(disk, whole: false, force: true, volume: d.displayName) { err in
                self.busy.remove(d.bsdName)
                if let err { self.alert = "\(d.displayName)을(를) 연결 해제하지 못했습니다.\n\(err)" }
                completion?(err == nil)
            }
        }
    }

    /// Unmounts every volume on the device, then ejects it.
    func eject(_ d: NTFSDisk) {
        guard !isWorking(d), let disk = raw[d.bsdName], let whole = DADiskCopyWholeDisk(disk) else { return }
        busy.insert(d.bsdName)
        func ejectNow() {
            Self.eject(whole, volume: d.displayName) { [weak self] err in
                self?.busy.remove(d.bsdName)
                if let err { self?.alert = "디스크를 꺼내지 못했습니다.\n\(err)" }
            }
        }
        Self.unmount(whole, whole: true, volume: d.displayName) { [weak self] err in
            guard let self else { return }
            guard let err else { return ejectNow() }
            guard self.askForce(d, err, eject: true) else { self.busy.remove(d.bsdName); return }
            Self.unmount(whole, whole: true, force: true, volume: d.displayName) { err in
                if let err {
                    self.busy.remove(d.bsdName)
                    self.alert = "\(d.displayName)을(를) 꺼내지 못했습니다.\n\(err)"
                    return
                }
                ejectNow()
            }
        }
    }

    /// Mounted again through NTFS Drive (for volumes another driver mounted read-only).
    func remount(_ d: NTFSDisk) {
        guard !isWorking(d) else { return }
        guard d.isMounted else { return mount(d) }
        unmount(d) { [weak self] ok in if ok { self?.mount(d) } }
    }

    struct CheckResult: Identifiable {
        let id = UUID()
        let disk: String
        var title = "검사 결과"
        let ok: Bool
        let summary: String
        let output: String
        /// Set when the check found the volume sound but marked "not cleanly unmounted":
        /// the disk "쓰기 다시 허용" can be run for.
        var restorable: NTFSDisk?
    }

    @Published var checking: String?
    @Published var checkResult: CheckResult?

    /// Read-only check through the extension (`fsck_fskit -n`). The volume is unmounted for the
    /// check and mounted again afterwards.
    func check(_ d: NTFSDisk) { runCheck(d, repair: false) }

    /// "쓰기 다시 허용": the same full check, asked (`fsck_fskit -y`) to clear the "not cleanly
    /// unmounted" mark when it finds no problem. The extension decides; a refusal changes
    /// nothing on the disk. Asked for only after the user confirmed
    /// (`HostLogic.restoreWriteConfirmation`).
    func restoreWriteAccess(_ d: NTFSDisk) { runCheck(d, repair: true) }

    private func runCheck(_ d: NTFSDisk, repair: Bool) {
        guard checking == nil, !isWorking(d), canAccessDevice(d.bsdName) else { return }
        checking = d.bsdName
        let wasMounted = d.isMounted
        let finish: (Bool) -> Void = { [weak self] proceed in
            guard let self else { return }
            guard proceed else { self.checking = nil; return }
            Task.detached {
                let script = """
                    \(Self.guardFunction)
                    same \(d.bsdName) Size \(d.size)
                    asuser \(d.bsdName) /sbin/fsck_fskit -t \(Self.fsShortName) \(repair ? "-y" : "-n") /dev/\(d.bsdName)
                    """
                let sr = Self.runDeviceScript(script, device: d.bsdName,
                                              prompt: repair ? "NTFS Drive가 디스크를 검사하고 쓰기를 다시 허용하려고 합니다."
                                                             : "NTFS Drive가 디스크를 검사하려고 합니다.")
                await MainActor.run {
                    self.checking = nil
                    if case .cancelled = sr {
                        // Nothing ran: the volume goes back as it was (or the user is told it didn't).
                        if wasMounted {
                            self.remountAfterCheck(d, cancelled: true) { msg in
                                if let msg { self.mountOffer = MountOffer(id: d.bsdName, message: msg) }
                            }
                        }
                        return
                    }
                    self.refreshFullDiskAccess()
                    let enabled = self.extensionState != .disabled && self.extensionState != .missing
                    let r: (ok: Bool, found: Bool, summary: String, output: String, canRestore: Bool)
                    if repair {
                        let x = HostLogic.repairSummary(sr, extensionEnabled: enabled, fullDiskAccess: self.fullDiskAccess,
                                                        wasMounted: wasMounted)
                        r = (x.ok, x.found, x.summary, x.output, false)
                    } else {
                        let x = HostLogic.checkSummary(sr, extensionEnabled: enabled, fullDiskAccess: self.fullDiskAccess,
                                                       wasMounted: wasMounted)
                        // Sound but not writable: not the green seal.
                        r = (x.ok && x.readOnlyReason == nil, x.found, x.summary, x.output, x.canRestoreWrite)
                    }
                    let show: (String?) -> Void = { note in
                        self.checkResult = CheckResult(disk: d.displayName, title: repair ? "쓰기 다시 허용 결과" : "검사 결과",
                                                       ok: r.ok, summary: r.summary + (note.map { "\n\n" + $0 } ?? ""),
                                                       output: r.output,
                                                       restorable: r.canRestore ? self.disks.first { $0.bsdName == d.bsdName } ?? d : nil)
                    }
                    // Mounted again before the result sheet opens: an alert can't be shown over
                    // the sheet, so a failed mount is told in the sheet itself.
                    if wasMounted, !r.found {
                        self.remountAfterCheck(d, cancelled: false) { msg in
                            show(msg.map { $0 + "\n디스크 목록에서 ‘연결’을 눌러 다시 연결할 수 있습니다." })
                        }
                    } else {
                        show(nil)
                    }
                }
            }
        }
        if wasMounted { unmount(d, completion: finish) } else { finish(true) }
    }

    /// A volume a check unmounted and could not mount again: offered to be mounted from the alert.
    struct MountOffer: Identifiable {
        let id: String   // BSD name
        let message: String
    }
    @Published var mountOffer: MountOffer?

    /// Mounts `d` again after a check unmounted it; `done` gets nil once it is mounted, or the
    /// message telling that it stays unmounted.
    private func remountAfterCheck(_ d: NTFSDisk, cancelled: Bool, done: @escaping (String?) -> Void) {
        let bsd = d.bsdName
        let disk = raw[bsd]
        if disk != nil { busy.insert(bsd) }
        HostLogic.remountAfterCheck(
            volume: d.displayName, cancelled: cancelled,
            mount: disk.map { disk in { finished in Self.mount(disk, volume: d.displayName, done: finished) } },
            done: { [weak self] msg in
                if disk != nil { self?.busy.remove(bsd) }
                done(msg)
            })
    }

    /// The "연결" button of a mount offer.
    func mount(bsdName: String) {
        guard let d = disks.first(where: { $0.bsdName == bsdName }) else {
            alert = "디스크를 찾을 수 없습니다. 디스크가 분리되었는지 확인하세요."
            return
        }
        if !d.isMounted { mount(d) }
    }

    // MARK: Formatting through Disk Utility

    /// Disk Utility lists file systems from bundles in /Library/Filesystems (FSKit extensions of
    /// other developers are not offered there). The app carries ntfsdrive.fs, whose formatter
    /// (newfs_ntfsdrive) StorageKit runs as root, and installs it on request.
    nonisolated static let installedFormatBundle = URL(fileURLWithPath: "/Library/Filesystems/ntfsdrive.fs")
    nonisolated static var embeddedFormatBundle: URL {
        Bundle.main.bundleURL.appendingPathComponent("Contents/Library/Filesystems/ntfsdrive.fs")
    }
    nonisolated static let diskUtilityID = "com.apple.DiskUtility"

    enum FormatSupport: Equatable { case missing, outdated, installed }
    @Published private(set) var formatSupport: FormatSupport = .missing
    /// The sheet that offers to add NTFS to Disk Utility.
    @Published var formatSetupShown = false
    @Published private(set) var installingFormat = false

    nonisolated static func bundleVersion(_ url: URL) -> String? {
        guard let info = NSDictionary(contentsOf: url.appendingPathComponent("Contents/Info.plist")) as? [String: Any],
              info["CFBundleIdentifier"] as? String == "com.chowonki.NTFSDrive.fs" else { return nil }
        return "\(info["CFBundleShortVersionString"] ?? "")-\(info["CFBundleVersion"] ?? "")-\(info["NTFSDriveFormatterHash"] ?? "")"
    }

    func refreshFormatSupport() {
        guard let installed = Self.bundleVersion(Self.installedFormatBundle) else { formatSupport = .missing; return }
        formatSupport = installed == Self.bundleVersion(Self.embeddedFormatBundle) ? .installed : .outdated
    }

    /// The format buttons: Disk Utility does the erasing; the first time it needs our format added.
    func formatWithDiskUtility() {
        refreshFormatSupport()
        if formatSupport == .installed { Self.openDiskUtility() } else { formatSetupShown = true }
    }

    nonisolated static func openDiskUtility() {
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: diskUtilityID) else { return }
        NSWorkspace.shared.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration())
    }

    /// Copies ntfsdrive.fs to /Library/Filesystems (as root) and restarts StorageKit, which reads
    /// the file system list once per run; then Disk Utility is (re)opened to show "NTFS (NTFS Drive)".
    func installFormatSupport() {
        guard !installingFormat else { return }
        guard Self.bundleVersion(Self.embeddedFormatBundle) != nil else {
            alert = "앱 안에 디스크 유틸리티용 포맷 도구가 없습니다. 앱을 다시 설치하세요."
            return
        }
        installingFormat = true
        let src = Self.shellQuote(Self.embeddedFormatBundle.path)
        // The copy is checked as root, after copying, so what gets installed is our signed bundle.
        let script = """
            set -e
            tmp=$(/usr/bin/mktemp -d /Library/Filesystems/.ntfsdrive-install.XXXXXX)
            trap '/bin/rm -rf "$tmp"' EXIT
            /usr/bin/ditto --noqtn \(src) "$tmp/ntfsdrive.fs"
            /usr/sbin/chown -R root:wheel "$tmp/ntfsdrive.fs"
            /bin/chmod -R go-w "$tmp/ntfsdrive.fs"
            /usr/bin/codesign --verify --strict --deep -R='identifier "com.chowonki.NTFSDrive.fs" and anchor apple generic and certificate leaf[subject.OU] = "T998ZQDGUB"' "$tmp/ntfsdrive.fs"
            /bin/rm -rf /Library/Filesystems/ntfsdrive.fs
            /bin/mv "$tmp/ntfsdrive.fs" /Library/Filesystems/ntfsdrive.fs
            # StorageKit is started again on demand and then reads the new list. It is left alone
            # while it runs a tool (an erase or check for some other app): the new format then
            # shows up after its next start (at the latest after a restart).
            if pid=$(/usr/bin/pgrep -x -u root storagekitd) && ! /usr/bin/pgrep -P "$pid" >/dev/null; then
              /usr/bin/killall -TERM -u root storagekitd || true
              for i in 1 2 3 4 5 6 7 8 9 10; do /bin/kill -0 $pid 2>/dev/null || break; /bin/sleep 0.5; done
            fi
            """
        Task.detached {
            // Disk Utility keeps the format list it got at launch, and StorageKit is restarted
            // below: Disk Utility must be closed first. It refuses to quit while it is working.
            for app in NSRunningApplication.runningApplications(withBundleIdentifier: Self.diskUtilityID) {
                app.terminate()
                for _ in 0..<20 where !app.isTerminated { usleep(250_000) }
                if !app.isTerminated {
                    await MainActor.run {
                        self.installingFormat = false
                        self.formatSetupShown = false
                        self.alert = "디스크 유틸리티가 작업 중이라 끝낼 수 없습니다. 작업이 끝나면 디스크 유틸리티를 닫고 다시 시도하세요."
                    }
                    return
                }
            }
            let r = Self.runPrivileged("exec 2>&1\n" + script,
                                       prompt: "NTFS Drive가 디스크 유틸리티에 NTFS 포맷을 추가하려고 합니다.")
            if case .ok = r { Self.openDiskUtility() }
            await MainActor.run {
                self.installingFormat = false
                self.refreshFormatSupport()
                switch r {
                case .ok:
                    self.formatSetupShown = false
                case .cancelled: break
                case .failed(let out, _), .authFailed(let out):
                    // The sheet goes first: an alert can't be shown over it.
                    self.formatSetupShown = false
                    self.alert = "디스크 유틸리티에 NTFS 포맷을 추가하지 못했습니다.\n\(out.trimmingCharacters(in: .whitespacesAndNewlines))"
                }
            }
        }
    }

    /// `same <device> <key> <value>...` exits (before anything is written) unless every
    /// `diskutil info` field still has the expected value.
    nonisolated static let guardFunction = """
        set -e
        same() {
          dev=$1; shift
          info=$(/usr/sbin/diskutil info -plist "$dev" 2>/dev/null) || { echo "선택한 디스크가 분리되어 작업하지 않았습니다."; exit __GUARD__; }
          while [ $# -gt 1 ]; do
            v=$(printf '%s' "$info" | /usr/bin/plutil -extract "$1" raw -o - - 2>/dev/null || true)
            [ "$v" = "$2" ] || { echo "선택한 디스크가 바뀌어 작업하지 않았습니다 ($1)."; exit __GUARD__; }
            shift 2
          done
        }
        # asuser <partition> <command...>: FSKit extensions are enabled per user, so fsck_fskit
        # must act for the user. Run as root they take the user from SUDO_UID (which
        # the authorization trampoline does not set); root still opens the device, which needs the app to
        # have Full Disk Access. Our extension prints "NTFS: " lines once it runs; without them
        # the extension never got the disk (disabled, or no Full Disk Access): exit __NOEXT__.
        asuser() {
          shift
          if [ "$(/usr/bin/id -u)" != 0 ]; then "$@"; return; fi
          st=0
          out=$(/bin/launchctl asuser __UID__ /usr/bin/env SUDO_UID=__UID__ "$@" 2>&1) || st=$?
          printf '%s\n' "$out"
          case "$out" in *"NTFS: "*) return $st ;; esac
          echo "검사 도구가 NTFS Drive 확장으로 디스크를 열지 못했습니다 (종료 코드 $st)."
          exit __NOEXT__
        }
        """.replacingOccurrences(of: "__UID__", with: String(getuid()))
        .replacingOccurrences(of: "__GUARD__", with: String(HostLogic.guardExitStatus))
        .replacingOccurrences(of: "__NOEXT__", with: String(HostLogic.extensionNotReachedStatus))

    /// Runs a script that opens `device`. A physical disk's device needs root (the device nodes
    /// are root:operator 0640), so unless the user can open the device (a disk image they
    /// attached) it goes through the standard administrator authorization.
    nonisolated static func runDeviceScript(_ script: String, device: String, prompt: String) -> ScriptResult {
        // All output (both streams) of the whole script, in order.
        let merged = "exec 2>&1\n\(script)"
        do {
            if access("/dev/\(device)", W_OK) == 0 {
                let r = try run("/bin/sh", ["-c", merged])
                return r.status == 0 ? .ok(r.output) : .failed(r.output, status: r.status)
            }
            return runPrivileged(merged, prompt: prompt)
        } catch {
            return .failed(error.localizedDescription, status: -1)
        }
    }

    private typealias ExecuteWithPrivileges = @convention(c) (
        AuthorizationRef, UnsafePointer<CChar>, AuthorizationFlags,
        UnsafePointer<UnsafeMutablePointer<CChar>?>, UnsafeMutablePointer<UnsafeMutablePointer<FILE>?>?) -> OSStatus

    /// Runs `script` as root after the standard administrator authorization.
    ///
    /// The privileged shell must be our own child: macOS attributes its disk access (Full Disk
    /// Access, which FSKit checks before opening a physical disk for newfs/fsck) to the
    /// responsible app. `osascript ... with administrator privileges` runs commands through the
    /// authtrampoline daemon instead, and that is denied. AuthorizationExecuteWithPrivileges
    /// starts the setuid trampoline as our child, so the access stays ours.
    nonisolated static func runPrivileged(_ script: String, prompt: String) -> ScriptResult {
        var authRef: AuthorizationRef?
        guard AuthorizationCreate(nil, nil, [], &authRef) == errAuthorizationSuccess, let auth = authRef else {
            return .authFailed("관리자 권한을 요청하지 못했습니다.")
        }
        defer { AuthorizationFree(auth, [.destroyRights]) }
        // Every C string handed to AuthorizationCopyRights must outlive the call.
        let status: OSStatus = kAuthorizationRightExecute.withCString { right in
            kAuthorizationEnvironmentPrompt.withCString { promptKey in
                prompt.withCString { text in
                    var item = AuthorizationItem(name: right, valueLength: 0, value: nil, flags: 0)
                    var promptItem = AuthorizationItem(name: promptKey, valueLength: strlen(text),
                                                       value: UnsafeMutableRawPointer(mutating: text), flags: 0)
                    return withUnsafeMutablePointer(to: &item) { ip in
                        withUnsafeMutablePointer(to: &promptItem) { pp in
                            var rights = AuthorizationRights(count: 1, items: ip)
                            var env = AuthorizationEnvironment(count: 1, items: pp)
                            return AuthorizationCopyRights(auth, &rights, &env,
                                                           [.interactionAllowed, .extendRights, .preAuthorize], nil)
                        }
                    }
                }
            }
        }
        if status == errAuthorizationCanceled { return .cancelled }
        guard status == errAuthorizationSuccess else {
            let why = status == errAuthorizationDenied ? "암호가 맞지 않거나 이 사용자에게 관리자 권한이 없습니다" : "오류 \(status)"
            return .authFailed("관리자 인증에 실패했습니다 (\(why)).")
        }
        guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "AuthorizationExecuteWithPrivileges") else {
            return .failed("관리자 권한으로 실행할 수 없습니다.", status: -1)
        }
        let execute = unsafeBitCast(sym, to: ExecuteWithPrivileges.self)
        // The trampoline reports no exit status, so the outer shell prints it last.
        let marker = "__NTFSDRIVE_EXIT="
        let outer = "/bin/sh -c \"$0\"; echo \(marker)$?"
        var pipe: UnsafeMutablePointer<FILE>?
        let rc: OSStatus = outer.withCString { o in
            script.withCString { sc in
                let argv: [UnsafeMutablePointer<CChar>?] = [strdup("-c"), strdup(o), strdup(sc), nil]
                defer { argv.forEach { free($0) } }
                return argv.withUnsafeBufferPointer { execute(auth, "/bin/sh", [], $0.baseAddress!, &pipe) }
            }
        }
        guard rc == errAuthorizationSuccess, let pipe else { return .failed("관리자 권한으로 실행하지 못했습니다 (\(rc)).", status: -1) }
        let data = FileHandle(fileDescriptor: fileno(pipe), closeOnDealloc: false).readDataToEndOfFile()
        fclose(pipe)
        var output = String(decoding: data, as: UTF8.self)
        var exit: Int32 = 1
        if let r = output.range(of: marker, options: .backwards) {
            exit = Int32(output[r.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines)) ?? 1
            output = String(output[..<r.lowerBound])
        }
        return exit == 0 ? .ok(output) : .failed(output, status: exit)
    }

    nonisolated static func shellQuote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    // MARK: Disk Arbitration helpers

    private final class Box {
        let done: (String?) -> Void
        let volume: String
        let operation: DiskOperation
        init(_ d: @escaping (String?) -> Void, _ volume: String, _ op: DiskOperation) { done = d; self.volume = volume; operation = op }
    }

    private static func message(_ dissenter: DADissenter?, _ box: Box) -> String? {
        guard let dissenter else { return nil }
        return HostLogic.diskArbitrationMessage(status: DADissenterGetStatus(dissenter),
                                                statusString: DADissenterGetStatusString(dissenter) as String?,
                                                operation: box.operation, volume: box.volume)
    }

    static func callback(_ done: @escaping (String?) -> Void, _ volume: String, _ op: DiskOperation) -> UnsafeMutableRawPointer {
        Unmanaged.passRetained(Box(done, volume, op)).toOpaque()
    }

    static let daDone: DADiskMountCallback = { _, dissenter, ctx in
        let box = Unmanaged<Box>.fromOpaque(ctx!).takeRetainedValue()
        box.done(message(dissenter, box))
    }

    static func mount(_ disk: DADisk, volume: String, done: @escaping (String?) -> Void) {
        DADiskMount(disk, nil, DADiskMountOptions(kDADiskMountOptionDefault), daDone, callback(done, volume, .mount))
    }

    static func unmount(_ disk: DADisk, whole: Bool, force: Bool = false, volume: String, done: @escaping (String?) -> Void) {
        var o = whole ? kDADiskUnmountOptionWhole : kDADiskUnmountOptionDefault
        if force { o |= kDADiskUnmountOptionForce }
        let opts = DADiskUnmountOptions(o)
        DADiskUnmount(disk, opts, daDone, callback(done, volume, .unmount))
    }

    static func eject(_ disk: DADisk, volume: String, done: @escaping (String?) -> Void) {
        DADiskEject(disk, DADiskEjectOptions(kDADiskEjectOptionDefault), daDone, callback(done, volume, .eject))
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
