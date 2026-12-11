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
        guard d.isMounted else { return mount(d) }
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
                    asuser \(d.bsdName) /sbin/fsck_fskit -t \(Self.fsShortName) -n /dev/\(d.bsdName)
                    """
                let sr = Self.runDeviceScript(script, device: d.bsdName,
                                              prompt: "NTFS Drive가 디스크를 검사하려고 합니다.")
                if case .cancelled = sr {
                    await MainActor.run {
                        self.checking = nil
                        if wasMounted, let disk = self.raw[d.bsdName] { Self.mount(disk) { _ in } }
                    }
                    return
                }
                var status: Int32 = 1, raw = "fsck_fskit을 실행하지 못했습니다."
                switch sr {
                case .ok(let o): status = 0; raw = o
                case .failed(let o): raw = o
                case .cancelled: break
                }
                let r: (status: Int32, output: String)? = (status, raw)
                let output = (r?.output ?? "fsck_fskit을 실행하지 못했습니다.")
                    .split(whereSeparator: \.isNewline)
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
                case .failed(let out):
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
          info=$(/usr/sbin/diskutil info -plist "$dev" 2>/dev/null) || { echo "선택한 디스크가 분리되어 작업하지 않았습니다."; exit 3; }
          while [ $# -gt 1 ]; do
            v=$(printf '%s' "$info" | /usr/bin/plutil -extract "$1" raw -o - - 2>/dev/null || true)
            [ "$v" = "$2" ] || { echo "선택한 디스크가 바뀌어 작업하지 않았습니다 ($1)."; exit 3; }
            shift 2
          done
        }
        # asuser <partition> <command...>: FSKit extensions are enabled per user, so fsck_fskit
        # must act for the user. Run as root they take the user from SUDO_UID (which
        # the authorization trampoline does not set); root still opens the device, which needs the app to
        # have Full Disk Access. Our extension prints "NTFS: " lines once it runs.
        asuser() {
          shift
          if [ "$(/usr/bin/id -u)" != 0 ]; then "$@"; return; fi
          st=0
          out=$(/bin/launchctl asuser __UID__ /usr/bin/env SUDO_UID=__UID__ "$@" 2>&1) || st=$?
          printf '%s\n' "$out"
          case "$out" in *"NTFS: "*) return $st ;; esac
          echo "디스크 장치를 열지 못했습니다. 시스템 설정 > 개인정보 보호 및 보안 > 전체 디스크 접근 권한에서 NTFS Drive를 켜고, 앱을 다시 연 뒤 시도하세요."
          exit 1
        }
        """.replacingOccurrences(of: "__UID__", with: String(getuid()))

    enum ScriptResult { case ok(String), cancelled, failed(String) }

    /// Runs a script that opens `device`. A physical disk's device needs root (the device nodes
    /// are root:operator 0640), so unless the user can open the device (a disk image they
    /// attached) it goes through the standard administrator authorization.
    nonisolated static func runDeviceScript(_ script: String, device: String, prompt: String) -> ScriptResult {
        // All output (both streams) of the whole script, in order.
        let merged = "exec 2>&1\n\(script)"
        do {
            if access("/dev/\(device)", W_OK) == 0 {
                let r = try run("/bin/sh", ["-c", merged])
                return r.status == 0 ? .ok(r.output) : .failed(r.output)
            }
            return runPrivileged(merged, prompt: prompt)
        } catch {
            return .failed(error.localizedDescription)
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
            return .failed("관리자 권한을 요청하지 못했습니다.")
        }
        defer { AuthorizationFree(auth, [.destroyRights]) }
        let status: OSStatus = kAuthorizationRightExecute.withCString { right in
            prompt.withCString { text in
                var item = AuthorizationItem(name: right, valueLength: 0, value: nil, flags: 0)
                var promptItem = AuthorizationItem(name: kAuthorizationEnvironmentPrompt, valueLength: strlen(text),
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
        if status == errAuthorizationCanceled { return .cancelled }
        guard status == errAuthorizationSuccess else { return .failed("관리자 인증에 실패했습니다 (\(status)).") }
        guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "AuthorizationExecuteWithPrivileges") else {
            return .failed("관리자 권한으로 실행할 수 없습니다.")
        }
        let execute = unsafeBitCast(sym, to: ExecuteWithPrivileges.self)
        // The trampoline reports no exit status, so the outer shell prints it last.
        let marker = "__NTFSDRIVE_EXIT="
        let outer = "/bin/sh -c \"$0\"; echo \(marker)$?"
        var pipe: UnsafeMutablePointer<FILE>?
        let rc: OSStatus = outer.withCString { o in
            script.withCString { sc in
                var argv: [UnsafeMutablePointer<CChar>?] = [strdup("-c"), strdup(o), strdup(sc), nil]
                defer { argv.forEach { free($0) } }
                return argv.withUnsafeBufferPointer { execute(auth, "/bin/sh", [], $0.baseAddress!, &pipe) }
            }
        }
        guard rc == errAuthorizationSuccess, let pipe else { return .failed("관리자 권한으로 실행하지 못했습니다 (\(rc)).") }
        let data = FileHandle(fileDescriptor: fileno(pipe), closeOnDealloc: false).readDataToEndOfFile()
        fclose(pipe)
        var output = String(decoding: data, as: UTF8.self)
        var exit: Int32 = 1
        if let r = output.range(of: marker, options: .backwards) {
            exit = Int32(output[r.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines)) ?? 1
            output = String(output[..<r.lowerBound])
        }
        return exit == 0 ? .ok(output) : .failed(output)
    }

    nonisolated static func shellQuote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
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
