import AppKit
import Combine
import ServiceManagement
import SwiftUI

// NTFS Drive is a menu bar app (LSUIElement): no Dock icon and no main window. The status item
// opens a panel with the disk list; alerts and results come up as their own windows, since the
// work they report (a check, a mount) usually ends after the panel has closed.

@main
enum NTFSDriveMain {
    /// The uninstaller runs the app with this argument, as the logged-in user, before it removes
    /// it (Uninstaller/scripts/postinstall, which looks for this very text in the executable):
    /// the "open at login" registration is the system's, per user, and only the app itself can
    /// take it back. Nothing is shown and the app does not start.
    static let unregisterLoginItemArgument = "--unregister-login-item"

    /// Exit status of that run: 0 when no registration is left.
    static func unregisterLoginItem() -> Int32 {
        let service = SMAppService.mainApp
        switch service.status {
        case .notRegistered, .notFound: return 0
        default: break
        }
        do { try service.unregister() } catch {
            FileHandle.standardError.write(Data("NTFS Drive: \(error.localizedDescription)\n".utf8))
        }
        switch service.status {
        case .notRegistered, .notFound: return 0
        default: return 1
        }
    }

    @MainActor static func main() {
        if CommandLine.arguments.dropFirst().contains(unregisterLoginItemArgument) {
            exit(unregisterLoginItem())
        }
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        app.setActivationPolicy(.accessory)
        withExtendedLifetime(delegate) { app.run() }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var controller: AppController?

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Opened at login the app stays quiet in the menu bar; opened by the user (or by the
        // installer, to show how to turn the extension on) it shows its panel.
        let event = NSAppleEventManager.shared().currentAppleEvent
        let atLogin = event?.eventID == kAEOpenApplication
            && event?.paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue == keyAELaunchedAsLogInItem
        NSApp.mainMenu = Self.mainMenu()
        let controller = AppController(store: DiskStore.shared)
        self.controller = controller
        if !atLogin {
            // The status item gets its place in the menu bar after launch has finished.
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { controller.showPanel() }
        }
    }

    /// Opening the app again while it runs (Finder, Spotlight, Launchpad) shows the panel.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        controller?.showPanel()
        return false
    }

    /// "설정…" of the main menu (⌘, while one of the app's windows has the keyboard).
    @objc func showSettings(_ sender: Any?) { controller?.showSettings() }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    // While a check or mount/unmount is running, quitting would leave the disk unmounted.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard DiskStore.shared.hasActiveWork else { return .terminateNow }
        controller?.closePanel()
        NSApp.activate(ignoringOtherApps: true)
        let a = NSAlert()
        a.messageText = "디스크 작업이 진행 중입니다"
        a.informativeText = "지금 끝내면 검사 중인 디스크가 연결 해제된 채로 남을 수 있습니다."
        a.addButton(withTitle: "기다리기")
        a.addButton(withTitle: "끝내기")
        return a.runModal() == .alertFirstButtonReturn ? .terminateCancel : .terminateNow
    }

    /// An app without a Dock icon shows no menu bar of its own, but its windows still take their
    /// key equivalents from the main menu (⌘C in a check's output, ⌘W, ⌘Q).
    private static func mainMenu() -> NSMenu {
        let main = NSMenu()
        func add(_ title: String, _ items: [NSMenuItem]) {
            let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
            let menu = NSMenu(title: title)
            items.forEach(menu.addItem)
            item.submenu = menu
            main.addItem(item)
        }
        add("NTFS Drive", [
            NSMenuItem(title: "NTFS Drive 정보", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: ""),
            .separator(),
            NSMenuItem(title: "설정…", action: #selector(AppDelegate.showSettings(_:)), keyEquivalent: ","),
            .separator(),
            NSMenuItem(title: "NTFS Drive 끝내기", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"),
        ])
        add("편집", [
            NSMenuItem(title: "복사하기", action: #selector(NSText.copy(_:)), keyEquivalent: "c"),
            NSMenuItem(title: "전체 선택", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a"),
        ])
        add("윈도우", [
            NSMenuItem(title: "닫기", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w"),
        ])
        return main
    }
}

// MARK: - Menu bar item, panel and windows

/// Owns the status item and everything the app shows: the panel under the status item, the
/// alerts `DiskStore` asks for, and the result and format windows.
@MainActor
final class AppController: NSObject, ObservableObject, NSPopoverDelegate, NSWindowDelegate {
    let store: DiskStore
    /// "로그인할 때 열기" as the system has it now (re-read whenever the panel opens).
    @Published private(set) var launchAtLogin = false

    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let popover = NSPopover()
    private var refreshTimer: Timer?
    private var subscriptions: Set<AnyCancellable> = []
    private var knownDisks: Set<String> = []

    private enum WindowKind: Hashable { case panel, result, format, settings }
    private var windows: [WindowKind: NSWindow] = [:]

    init(store: DiskStore) {
        self.store = store
        super.init()
        statusItem.autosaveName = "NTFSDriveStatusItem"
        if let button = statusItem.button {
            button.target = self
            button.action = #selector(statusItemClicked(_:))
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
            button.setAccessibilityTitle("NTFS Drive")
        }
        popover.behavior = .transient
        popover.delegate = self
        let host = NSHostingController(rootView: panelView())
        host.sizingOptions = .preferredContentSize
        popover.contentViewController = host
        refreshLaunchAtLogin()
        updateStatusItem()
        observeStore()
        // The icon also tells the state while the panel is closed. The switches it depends on
        // are in System Settings (re-read when the user leaves it); what a mounted volume allows
        // has no notification at all (re-read now and then, and after sleep).
        let workspace = NSWorkspace.shared.notificationCenter
        workspace.publisher(for: NSWorkspace.didDeactivateApplicationNotification)
            .filter { ($0.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication)?.bundleIdentifier == "com.apple.systempreferences" }
            .merge(with: workspace.publisher(for: NSWorkspace.didWakeNotification))
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in MainActor.assumeIsolated { self?.refresh() } }
            .store(in: &subscriptions)
        let slow = Timer(timeInterval: 60, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.store.refreshVolumes() }
        }
        slow.tolerance = 10
        RunLoop.main.add(slow, forMode: .common)
    }

    private func panelView() -> some View {
        PanelView().environmentObject(store).environmentObject(self)
    }

    // MARK: Status item

    @objc private func statusItemClicked(_ sender: Any?) {
        let event = NSApp.currentEvent
        if event?.type == .rightMouseUp || event?.modifierFlags.contains(.control) == true {
            showStatusMenu()
        } else if popover.isShown {
            popover.performClose(nil)
        } else {
            showPanel()
        }
    }

    /// The secondary-click menu: what stays reachable without opening the panel.
    private func showStatusMenu() {
        closePanel()
        refreshLaunchAtLogin()
        let menu = NSMenu()
        func item(_ title: String, _ action: Selector, key: String = "") -> NSMenuItem {
            let i = NSMenuItem(title: title, action: action, keyEquivalent: key)
            i.target = self
            return i
        }
        menu.addItem(item("NTFS 디스크 보기", #selector(menuShowPanel)))
        menu.addItem(item("디스크 유틸리티에서 NTFS로 포맷…", #selector(menuFormat)))
        menu.addItem(.separator())
        let login = item("로그인할 때 열기", #selector(menuToggleLaunchAtLogin))
        login.state = launchAtLogin ? .on : .off
        menu.addItem(login)
        menu.addItem(item("설정…", #selector(menuSettings), key: ","))
        menu.addItem(.separator())
        menu.addItem(item("NTFS Drive 정보", #selector(menuAbout)))
        menu.addItem(item("NTFS Drive 끝내기", #selector(menuQuit), key: "q"))
        // A status item with a menu shows it on every click: it is set only for this one.
        statusItem.menu = menu
        statusItem.button?.performClick(nil)
        statusItem.menu = nil
    }

    @objc private func menuShowPanel() { showPanel() }
    @objc private func menuFormat() { formatWithDiskUtility() }
    @objc private func menuToggleLaunchAtLogin() { setLaunchAtLogin(!launchAtLogin) }
    @objc private func menuSettings() { showSettings() }
    @objc private func menuAbout() { showAbout() }
    @objc private func menuQuit() { quit() }

    /// The icon tells the one thing worth knowing at a glance: whether NTFS disks can be written.
    private func updateStatusItem() {
        let mounted = store.disks.filter(\.isMounted)
        let writable = mounted.filter {
            $0.driver == .ours && !HostLogic.writeState(mountedReadOnly: $0.isReadOnly, block: $0.writeBlock).readOnly
        }
        let symbol: String, tip: String
        switch store.extensionState {
        case .disabled, .missing:
            symbol = "externaldrive.badge.xmark"
            tip = "NTFS Drive 확장이 꺼져 있습니다"
        default:
            if mounted.isEmpty {
                symbol = "externaldrive"
                tip = store.disks.isEmpty ? "연결된 NTFS 디스크 없음" : "NTFS 디스크 \(store.disks.count)개 (연결 안 됨)"
            } else if writable.count == mounted.count {
                symbol = "externaldrive.fill"
                tip = "NTFS 디스크 \(mounted.count)개 · 읽기·쓰기"
            } else {
                symbol = "externaldrive.badge.exclamationmark"
                tip = "NTFS 디스크 \(mounted.count)개 · 읽기 전용 \(mounted.count - writable.count)개"
            }
        }
        let image = NSImage(systemSymbolName: symbol, accessibilityDescription: tip)
            ?? NSImage(systemSymbolName: "externaldrive", accessibilityDescription: tip)
        image?.isTemplate = true
        statusItem.button?.image = image
        statusItem.button?.toolTip = "NTFS Drive — \(tip)"
    }

    // MARK: Panel

    /// Shows the disk panel under the status item. When the item has no place in the menu bar
    /// (the user turned it off in System Settings, or the menu bar is full), the same panel
    /// opens as a window so the app is never unreachable.
    func showPanel() {
        refresh()
        NSApp.activate(ignoringOtherApps: true)
        if let button = statusItem.button, statusItem.isVisible, let w = button.window, w.isVisible,
           w.screen != nil, w.frame.width > 0 {
            if let panel = windows[.panel] { windows[.panel] = nil; panel.close() }
            if !popover.isShown {
                popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
            }
            popover.contentViewController?.view.window?.makeKey()
        } else {
            showWindow(.panel, title: "NTFS Drive", content: panelView())
        }
        startRefreshing()
    }

    /// Closes the panel under the status item. The window that stands in for it when the status
    /// item has no place stays: nothing else on screen could bring it back.
    func closePanel() {
        if popover.isShown { popover.performClose(nil) }
        if windows[.panel] == nil { stopRefreshing() }
    }

    func popoverDidClose(_ notification: Notification) {
        if windows[.panel] == nil { stopRefreshing() }
    }

    /// What Disk Arbitration doesn't report (free space, the read-only state, the extension's
    /// and Full Disk Access's switches in System Settings) is read again while the panel shows.
    private func refresh() {
        store.refreshExtensionState()
        store.refreshVolumes()
        store.refreshFormatSupport()
        store.refreshFullDiskAccess()
        refreshLaunchAtLogin()
    }

    private func startRefreshing() {
        guard refreshTimer == nil else { return }
        let timer = Timer(timeInterval: 5, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.store.refreshVolumes()
                // The user comes back from System Settings to a panel that is still open.
                if self.store.extensionState != .enabled { self.store.refreshExtensionState() }
                if !self.store.fullDiskAccess { self.store.refreshFullDiskAccess() }
            }
        }
        RunLoop.main.add(timer, forMode: .common)
        refreshTimer = timer
    }

    private func stopRefreshing() {
        refreshTimer?.invalidate()
        refreshTimer = nil
    }

    // MARK: Actions of the panel and the menu

    func open(_ disk: NTFSDisk) {
        closePanel()
        store.open(disk)
    }

    func formatWithDiskUtility() {
        closePanel()
        store.formatWithDiskUtility()
    }

    func openExtensionSettings() {
        closePanel()
        DiskStore.openExtensionSettings()
    }

    func openFullDiskAccessSettings() {
        closePanel()
        DiskStore.openFullDiskAccessSettings()
    }

    func showSettings() {
        closePanel()
        refresh()
        if let window = windows[.settings] {
            NSApp.activate(ignoringOtherApps: true)
            window.makeKeyAndOrderFront(nil)
            window.orderFrontRegardless()
            return
        }
        showWindow(.settings, title: "NTFS Drive 설정",
                   content: SettingsView().environmentObject(store).environmentObject(self))
    }

    func showAbout() {
        closePanel()
        NSApp.activate(ignoringOtherApps: true)
        NSApp.orderFrontStandardAboutPanel(nil)
    }

    func quit() {
        NSApp.terminate(nil)
    }

    /// Asks before "쓰기 다시 허용" runs for `disk` (`before` runs first once confirmed, e.g. to
    /// close the window the button is in).
    func confirmRestoreWrite(_ disk: NTFSDisk, before: (() -> Void)? = nil) {
        let text = HostLogic.restoreWriteConfirmation(volume: disk.displayName)
        enqueueAlert { [weak self] in
            guard let self else { return }
            let choice = self.runAlert(text.title, text.message, buttons: ["검사하고 쓰기 다시 허용", "취소"])
            guard choice == .alertFirstButtonReturn else { return }
            before?()
            self.store.restoreWriteAccess(disk)
        }
    }

    // MARK: Launch at login

    private func refreshLaunchAtLogin() {
        let on = SMAppService.mainApp.status == .enabled
        if on != launchAtLogin { launchAtLogin = on }
    }

    func setLaunchAtLogin(_ on: Bool) {
        let service = SMAppService.mainApp
        do {
            if on { try service.register() } else { try service.unregister() }
        } catch {
            refreshLaunchAtLogin()
            // Asking for the state it already has is not worth an alert, and a registration
            // that waits for the user's approval is answered with how to give it (below).
            if launchAtLogin != on, !(on && service.status == .requiresApproval) {
                showAlert("로그인 항목을 바꾸지 못했습니다.\n\(error.localizedDescription)")
                return
            }
        }
        refreshLaunchAtLogin()
        if on, service.status == .requiresApproval {
            enqueueAlert { [weak self] in
                let choice = self?.runAlert("로그인 항목을 허용해 주세요",
                                            "시스템 설정 › 일반 › 로그인 항목 및 확장 프로그램에서 NTFS Drive를 켜면 로그인할 때 자동으로 열립니다.",
                                            buttons: ["시스템 설정 열기", "닫기"])
                if choice == .alertFirstButtonReturn { SMAppService.openSystemSettingsLoginItems() }
            }
        }
    }

    // MARK: What the store asks to show

    private func observeStore() {
        // @Published tells before the value is stored: the icon is drawn on the next turn.
        store.objectWillChange.receive(on: DispatchQueue.main).sink { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.updateStatusItem()
                // A disk that just appeared may have failed to mount because the extension was
                // turned off meanwhile: the icon should say so without the panel being opened.
                let ids = Set(self.store.disks.map(\.id))
                if !ids.isSubset(of: self.knownDisks) { self.store.refreshExtensionState() }
                self.knownDisks = ids
            }
        }.store(in: &subscriptions)

        store.$alert.receive(on: DispatchQueue.main).sink { [weak self] message in
            MainActor.assumeIsolated {
                guard let self, let message else { return }
                self.store.alert = nil
                self.showAlert(message)
            }
        }.store(in: &subscriptions)

        store.$mountOffer.receive(on: DispatchQueue.main).sink { [weak self] offer in
            MainActor.assumeIsolated {
                guard let self, let offer else { return }
                self.store.mountOffer = nil
                self.enqueueAlert {
                    let choice = self.runAlert("디스크가 연결 해제된 상태입니다", offer.message, buttons: ["연결", "닫기"])
                    if choice == .alertFirstButtonReturn { self.store.mount(bsdName: offer.id) }
                }
            }
        }.store(in: &subscriptions)

        store.$needsFullDiskAccess.receive(on: DispatchQueue.main).sink { [weak self] needed in
            MainActor.assumeIsolated {
                guard let self, needed else { return }
                self.store.needsFullDiskAccess = false
                self.enqueueAlert {
                    let choice = self.runAlert(
                        "전체 디스크 접근 권한이 필요합니다",
                        "macOS는 관리자 권한이 있어도 전체 디스크 접근 권한이 있는 앱만 디스크를 직접 검사할 수 있게 합니다. 시스템 설정 > 개인정보 보호 및 보안 > 전체 디스크 접근 권한에서 NTFS Drive를 켠 뒤, 앱을 끝내고 다시 열어 시도하세요. 디스크는 아직 건드리지 않았습니다.",
                        buttons: ["설정 열기", "취소"])
                    if choice == .alertFirstButtonReturn { DiskStore.openFullDiskAccessSettings() }
                }
            }
        }.store(in: &subscriptions)

        store.$checkResult.receive(on: DispatchQueue.main).sink { [weak self] result in
            MainActor.assumeIsolated {
                guard let self else { return }
                guard let result else { return self.closeWindow(.result) }
                self.closePanel()
                self.showWindow(.result, title: "\(result.disk) \(result.title)",
                                content: ResultView(result: result) { [weak self] in self?.closeWindow(.result) }
                                    .environmentObject(self.store).environmentObject(self))
            }
        }.store(in: &subscriptions)

        store.$formatSetupShown.receive(on: DispatchQueue.main).sink { [weak self] shown in
            MainActor.assumeIsolated {
                guard let self else { return }
                guard shown else { return self.closeWindow(.format) }
                guard self.windows[.format] == nil else {
                    NSApp.activate(ignoringOtherApps: true)
                    self.windows[.format]?.makeKeyAndOrderFront(nil)
                    self.windows[.format]?.orderFrontRegardless()
                    return
                }
                self.closePanel()
                self.showWindow(.format, title: "NTFS 포맷",
                                content: FormatSetupView { [weak self] in self?.closeWindow(.format) }
                                    .environmentObject(self.store).environmentObject(self))
            }
        }.store(in: &subscriptions)
    }

    // MARK: Alerts

    /// Alerts are modal and can be asked for while another one is up (work on several disks
    /// ends on its own time): they are shown one after another, on a later turn of the run loop.
    private var pendingAlerts: [() -> Void] = []
    private var showingAlert = false

    private func enqueueAlert(_ show: @escaping () -> Void) {
        pendingAlerts.append(show)
        guard !showingAlert else { return }
        showingAlert = true
        // Not from here: the store's requests arrive in a main-queue block, and a modal run from
        // inside one keeps the main queue (Disk Arbitration's callbacks, every main-actor task)
        // from running until the alert is dismissed. A run loop block has no such hold.
        RunLoop.main.perform(inModes: [.common]) {
            MainActor.assumeIsolated {
                while !self.pendingAlerts.isEmpty { self.pendingAlerts.removeFirst()() }
                self.showingAlert = false
            }
        }
    }

    func showAlert(_ message: String) {
        enqueueAlert { [weak self] in _ = self?.runAlert("NTFS Drive", message, buttons: ["확인"]) }
    }

    private func runAlert(_ title: String, _ message: String, buttons: [String]) -> NSApplication.ModalResponse {
        // The panel closes when it loses the keyboard anyway; closing it first keeps the alert
        // from coming up behind it.
        closePanel()
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        buttons.forEach { alert.addButton(withTitle: $0) }
        return alert.runModal()
    }

    // MARK: Windows

    private func showWindow<Content: View>(_ kind: WindowKind, title: String, content: Content) {
        let host = NSHostingController(rootView: content)
        host.sizingOptions = .preferredContentSize
        if let window = windows[kind] {
            window.contentViewController = host
            window.title = title
        } else {
            let window = NSWindow(contentViewController: host)
            window.styleMask = [.titled, .closable]
            window.title = title
            window.isReleasedWhenClosed = false
            window.delegate = self
            window.center()
            windows[kind] = window
        }
        NSApp.activate(ignoringOtherApps: true)
        windows[kind]?.makeKeyAndOrderFront(nil)
        // Results arrive while the user works in another app, which may not hand over activation.
        windows[kind]?.orderFrontRegardless()
    }

    private func closeWindow(_ kind: WindowKind) {
        guard let window = windows.removeValue(forKey: kind) else { return }
        window.close()
        windowClosed(kind)
    }

    /// The close button of a window (closing from code takes the window out of `windows` first).
    func windowWillClose(_ notification: Notification) {
        guard let window = notification.object as? NSWindow,
              let kind = windows.first(where: { $0.value === window })?.key else { return }
        windows[kind] = nil
        windowClosed(kind)
    }

    private func windowClosed(_ kind: WindowKind) {
        switch kind {
        case .panel: if !popover.isShown { stopRefreshing() }
        case .result: if store.checkResult != nil { store.checkResult = nil }
        case .format: if store.formatSetupShown { store.formatSetupShown = false }
        case .settings: break
        }
    }
}
