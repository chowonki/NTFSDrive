import AppKit
import SwiftUI

@main
struct NTFSDriveApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var store = DiskStore.shared

    var body: some Scene {
        Window("NTFS Drive", id: "main") {
            ContentView()
                .environmentObject(store)
                .frame(minWidth: 560, minHeight: 420)
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
                    store.refreshExtensionState()
                    store.refreshVolumes()
                    store.refreshFormatSupport()
                    store.refreshFullDiskAccess()
                }
        }
        .defaultSize(width: 620, height: 520)
        .windowResizability(.contentMinSize)
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    // While a check or mount/unmount is running, quitting would leave the disk unmounted.
    @MainActor func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { !DiskStore.shared.hasActiveWork }

    @MainActor func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard DiskStore.shared.hasActiveWork else { return .terminateNow }
        let a = NSAlert()
        a.messageText = "디스크 작업이 진행 중입니다"
        a.informativeText = "지금 끝내면 검사 중인 디스크가 연결 해제된 채로 남을 수 있습니다."
        a.addButton(withTitle: "기다리기")
        a.addButton(withTitle: "끝내기")
        return a.runModal() == .alertFirstButtonReturn ? .terminateCancel : .terminateNow
    }
}

// MARK: - Main view

struct ContentView: View {
    @EnvironmentObject private var store: DiskStore
    @AppStorage("FullDiskAccessLater") private var fullDiskAccessLater = false
    @State private var selectedDiskID: NTFSDisk.ID?

    var body: some View {
        VStack(spacing: 0) {
            if !Bundle.main.bundlePath.hasPrefix("/Applications/") {
                Label("‘응용 프로그램’ 폴더로 옮긴 뒤 실행하세요. 다른 곳(디스크 이미지, 다운로드 폴더)에서 실행하면 확장이 제대로 동작하지 않습니다.",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.callout)
                    .foregroundStyle(.red)
                    .padding([.horizontal, .top], 16)
            }
            ExtensionBanner()
                .padding([.horizontal, .top], 16)
                .padding(.bottom, 8)
            if store.extensionState == .enabled && !store.fullDiskAccess && !fullDiskAccessLater {
                FullDiskAccessBanner(later: $fullDiskAccessLater)
                    .padding(.horizontal, 16)
                    .padding(.bottom, 8)
            }
            if store.disks.isEmpty {
                EmptyState()
            } else {
                List(selection: $selectedDiskID) {
                    Section("NTFS 디스크") {
                        ForEach(store.disks) { disk in
                            DiskRow(disk: disk, selected: selectedDiskID == disk.id)
                                .tag(disk.id)
                        }
                    }
                }
                .listStyle(.inset)
            }
            Footer()
        }
        .onChange(of: store.disks.map(\.id)) { _, ids in
            if let selectedDiskID, !ids.contains(selectedDiskID) { self.selectedDiskID = nil }
        }
        .alert("NTFS Drive", isPresented: Binding(get: { store.alert != nil }, set: { if !$0 { store.alert = nil } })) {
            Button("확인") { store.alert = nil }
        } message: {
            Text(store.alert ?? "")
        }
        .alert("디스크가 연결 해제된 상태입니다",
               isPresented: Binding(get: { store.mountOffer != nil }, set: { if !$0 { store.mountOffer = nil } }),
               presenting: store.mountOffer) { offer in
            Button("연결") { store.mountOffer = nil; store.mount(bsdName: offer.id) }
            Button("닫기", role: .cancel) { store.mountOffer = nil }
        } message: { offer in
            Text(offer.message)
        }
        .alert("전체 디스크 접근 권한이 필요합니다", isPresented: $store.needsFullDiskAccess) {
            Button("설정 열기") { DiskStore.openFullDiskAccessSettings() }
            Button("취소", role: .cancel) {}
        } message: {
            Text("macOS는 관리자 권한이 있어도 전체 디스크 접근 권한이 있는 앱만 디스크를 직접 검사할 수 있게 합니다. 시스템 설정 > 개인정보 보호 및 보안 > 전체 디스크 접근 권한에서 NTFS Drive를 켠 뒤, 앱을 다시 열고 시도하세요. 디스크는 아직 건드리지 않았습니다.")
        }
        .sheet(item: $store.checkResult) { result in
            ResultSheet(title: "\(result.disk) \(result.title)", ok: result.ok, summary: result.summary, output: result.output,
                        restorable: result.restorable)
        }
        .sheet(isPresented: $store.formatSetupShown) { FormatSetupSheet() }
        .toolbar {
            ToolbarItem {
                Button { store.formatWithDiskUtility() } label: {
                    Label("디스크 유틸리티에서 NTFS로 포맷…", systemImage: "externaldrive.badge.plus")
                }
                .help("디스크 유틸리티에서 디스크를 NTFS로 포맷")
            }
        }
    }
}

// MARK: - Extension status

struct ExtensionBanner: View {
    @EnvironmentObject private var store: DiskStore

    var body: some View {
        switch store.extensionState {
        case .enabled:
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text("NTFS Drive가 켜져 있습니다").font(.headline)
                    Text("NTFS 디스크를 연결하면 자동으로 읽기·쓰기로 연결됩니다.")
                        .font(.callout).foregroundStyle(.secondary)
                }
            } icon: {
                Image(systemName: "checkmark.circle.fill").foregroundStyle(.green).font(.title2)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        case .unknown:
            ProgressView().controlSize(.small).frame(maxWidth: .infinity, alignment: .leading)
        case .disabled, .missing:
            VStack(alignment: .leading, spacing: 10) {
                Label {
                    Text("NTFS Drive 확장을 켜 주세요").font(.headline)
                } icon: {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange).font(.title2)
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text("1. 아래 버튼으로 시스템 설정의 ‘파일 시스템 확장 프로그램’을 엽니다.")
                    Text("2. 목록에서 NTFS Drive를 켜고 ‘완료’를 누릅니다.")
                }
                .font(.callout)
                .foregroundStyle(.secondary)
                HStack {
                    Button("시스템 설정 열기") { DiskStore.openExtensionSettings() }
                        .buttonStyle(.borderedProminent)
                    Button("다시 확인") { store.refreshExtensionState() }
                }
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.orange.opacity(0.1), in: RoundedRectangle(cornerRadius: 12))
        }
    }
}

/// Asks for Full Disk Access, which the disk check needs (macOS has no prompt for it: the user
/// turns it on in System Settings).
struct FullDiskAccessBanner: View {
    @Binding var later: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text("전체 디스크 접근 권한을 켜 주세요").font(.headline)
                    Text("디스크 검사에 필요합니다. 시스템 설정 › 개인정보 보호 및 보안 › 전체 디스크 접근 권한에서 NTFS Drive를 켜세요. 목록에 없으면 + 버튼으로 응용 프로그램 폴더의 NTFS Drive를 추가합니다.")
                        .font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } icon: {
                Image(systemName: "lock.shield").foregroundStyle(.blue).font(.title2)
            }
            HStack {
                Button("시스템 설정 열기") { DiskStore.openFullDiskAccessSettings() }
                    .buttonStyle(.borderedProminent)
                Button("나중에") { later = true }
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 12))
    }
}

// MARK: - Disk rows

struct DiskRow: View {
    @EnvironmentObject private var store: DiskStore
    let disk: NTFSDisk
    let selected: Bool
    @State private var confirmRestore = false

    private var working: Bool { store.isWorking(disk) }

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: disk.isInternal ? "internaldrive" : "externaldrive")
                .font(.system(size: 26))
                .foregroundStyle(.secondary)
                .frame(width: 34)
                .overlay(alignment: .bottomTrailing) {
                    if selected {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.system(size: 15, weight: .bold))
                            .symbolRenderingMode(.palette)
                            .foregroundStyle(.white, Color.accentColor)
                            .background(.white, in: Circle())
                            .offset(x: 4, y: 4)
                    }
                }
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(disk.displayName).font(.headline)
                    StatusBadge(disk: disk)
                }
                Text(details).font(.caption).foregroundStyle(.secondary)
                if let note { Text(note).font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true) }
            }
            Spacer(minLength: 8)
            if working {
                ProgressView().controlSize(.small)
                if store.checking == disk.bsdName { Text("검사 중…").font(.caption).foregroundStyle(.secondary) }
            } else {
                actions
            }
        }
        .padding(.vertical, 6)
        .contentShape(Rectangle())
        .accessibilityAddTraits(selected ? .isSelected : [])
        .contextMenu { menuItems }
        .restoreWriteConfirmation(isPresented: $confirmRestore, disk: disk)
    }

    /// What a volume mounted by us allows (nil otherwise): the extension refuses changes on a
    /// volume it mounts read-write, so its own reason counts besides the mount's read-only flag.
    private var writeState: (readOnly: Bool, note: String?, offerRestore: Bool)? {
        guard disk.driver == .ours, disk.isMounted else { return nil }
        return HostLogic.writeState(mountedReadOnly: disk.isReadOnly, block: disk.writeBlock)
    }

    /// Mounted by us with the "not cleanly unmounted" mark: "쓰기 다시 허용" is offered (the
    /// check decides whether it may).
    private var canOfferRestore: Bool { writeState?.offerRestore == true }

    private var details: String {
        var parts = [disk.bsdName, ByteCountFormatter.string(fromByteCount: disk.size, countStyle: .file)]
        if let free = disk.freeBytes { parts.append("\(ByteCountFormatter.string(fromByteCount: free, countStyle: .file)) 남음") }
        if let p = disk.protocolName, !p.isEmpty { parts.append(p) }
        return parts.joined(separator: " · ")
    }

    private var note: String? {
        switch disk.driver {
        case .ours where disk.isMounted:
            return writeState?.note
        case .other(let name) where disk.isThirdParty:
            return "\(name)이 맡고 있는 디스크입니다. NTFS Drive로 쓰려면 그 앱을 끄거나 지우세요."
        case .other(let name):
            return disk.isMounted ? "\(name)로 연결되어 있습니다. ‘NTFS Drive로 연결’을 누르면 다시 연결해 쓰기 가능 여부를 확인합니다." : "‘연결’을 누르면 macOS가 디스크를 다시 연결합니다."
        case .unknown:
            return "NTFS 내용을 읽지 못했습니다. 확장이 꺼져 있거나 디스크가 손상됐을 수 있습니다."
        default:
            return nil
        }
    }

    @ViewBuilder private var actions: some View {
        HStack(spacing: 6) {
            if disk.isMounted {
                Button { store.open(disk) } label: { Image(systemName: "folder") }
                    .help("Finder에서 열기").accessibilityLabel("Finder에서 열기")
            }
            if disk.canMount {
                Button("연결") { store.mount(disk) }
            } else if disk.isMounted, case .other = disk.driver, !disk.isThirdParty {
                Button("NTFS Drive로 연결") { store.remount(disk) }
            } else if disk.driver == .ours, disk.isMounted, disk.isReadOnly, disk.writeBlock == .device {
                Button("다시 연결") { store.remount(disk) }
                    .help("읽기 전용으로 연결된 디스크를 일반 모드로 다시 연결합니다.")
            }
            if canOfferRestore {
                Button("쓰기 다시 허용…") { confirmRestore = true }
                    .help("전체 검사 뒤 문제가 없으면 ‘안전하게 꺼내지 않음’ 표시를 지워 다시 쓸 수 있게 합니다")
                    .disabled(store.checking != nil)
            }
            if disk.driver == .ours {
                Button { store.check(disk) } label: { Image(systemName: "stethoscope") }
                    .help("검사 (읽기만 함)").accessibilityLabel("검사")
                    .disabled(store.checking != nil)
            }
            if !disk.isInternal {
                Button { store.eject(disk) } label: { Image(systemName: "eject") }
                    .help("꺼내기").accessibilityLabel("꺼내기")
            }
        }
        .buttonStyle(.bordered)
    }

    @ViewBuilder private var menuItems: some View {
        if working {
            Text("작업 중…")
        } else if disk.isMounted {
            Button("Finder에서 열기") { store.open(disk) }
            Button("연결 해제") { store.unmount(disk) }
        } else if disk.canMount {
            Button("연결") { store.mount(disk) }
        }
        if !working, disk.driver == .ours { Button("검사") { store.check(disk) }.disabled(store.checking != nil) }
        if !working, canOfferRestore { Button("쓰기 다시 허용…") { confirmRestore = true }.disabled(store.checking != nil) }
        if !working, !disk.isInternal {
            Button("꺼내기") { store.eject(disk) }
            Divider()
            Button("디스크 유틸리티에서 다시 포맷…") { store.formatWithDiskUtility() }
        }
    }
}

struct StatusBadge: View {
    let disk: NTFSDisk

    var body: some View {
        let (text, color): (String, Color) = {
            if !disk.isMounted { return ("연결 안 됨", .gray) }
            if case .ours = disk.driver, !HostLogic.writeState(mountedReadOnly: disk.isReadOnly, block: disk.writeBlock).readOnly {
                return ("읽기·쓰기", .green)
            }
            return ("읽기 전용", .orange)
        }()
        Text(text)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 6).padding(.vertical, 2)
            .foregroundStyle(color)
            .background(color.opacity(0.15), in: Capsule())
    }
}

struct EmptyState: View {
    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: "externaldrive.badge.questionmark")
                .font(.system(size: 44)).foregroundStyle(.tertiary)
            Text("NTFS 디스크가 없습니다").font(.title3.weight(.semibold))
            Text("Windows에서 쓰던 USB 메모리나 외장 디스크를 연결하면 여기에 나타납니다.")
                .font(.callout).foregroundStyle(.secondary).multilineTextAlignment(.center)
        }
        .padding(32)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct Footer: View {
    private var version: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
    }

    var body: some View {
        HStack {
            Text("NTFS Drive \(version)").foregroundStyle(.secondary)
            Spacer()
            Text("꺼낼 때는 Finder나 이 창의 ⏏ 버튼을 쓰세요.").foregroundStyle(.tertiary)
        }
        .font(.caption)
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
    }
}

// MARK: - Results

struct ResultSheet: View {
    @Environment(\.dismiss) private var dismiss
    let title: String
    let ok: Bool
    let summary: String
    let output: String
    /// The disk "쓰기 다시 허용" is offered for (after a check that found only the mark).
    var restorable: NTFSDisk? = nil
    @EnvironmentObject private var store: DiskStore
    @State private var confirmRestore = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.headline)
                    Text(summary).font(.callout).foregroundStyle(.secondary)
                }
            } icon: {
                Image(systemName: ok ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                    .foregroundStyle(ok ? .green : .orange).font(.title)
            }
            ScrollView {
                Text(output.isEmpty ? "(출력 없음)" : output)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
            }
            .frame(minHeight: 140, maxHeight: 260)
            .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
            HStack {
                if restorable != nil {
                    Button("쓰기 다시 허용…") { confirmRestore = true }.disabled(store.checking != nil)
                }
                Spacer()
                Button("닫기") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 480)
        .restoreWriteConfirmation(isPresented: $confirmRestore, disk: restorable) { dismiss() }
    }
}

private struct RestoreWriteConfirmation: ViewModifier {
    @EnvironmentObject private var store: DiskStore
    @Binding var isPresented: Bool
    let disk: NTFSDisk?
    let before: () -> Void

    func body(content: Content) -> some View {
        let text = HostLogic.restoreWriteConfirmation(volume: disk?.displayName ?? "")
        content.alert(text.title, isPresented: $isPresented) {
            Button("검사하고 쓰기 다시 허용") {
                guard let disk else { return }
                before()
                store.restoreWriteAccess(disk)
            }
            Button("취소", role: .cancel) {}
        } message: {
            Text(text.message)
        }
    }
}

extension View {
    /// The confirmation before "쓰기 다시 허용" runs for `disk` (`before` runs first, e.g. to
    /// close the sheet the button is in).
    func restoreWriteConfirmation(isPresented: Binding<Bool>, disk: NTFSDisk?, before: @escaping () -> Void = {}) -> some View {
        modifier(RestoreWriteConfirmation(isPresented: isPresented, disk: disk, before: before))
    }
}

// MARK: - Format

/// Offers to add "NTFS (NTFS Drive)" to Disk Utility's formats (once, and after updates).
struct FormatSetupSheet: View {
    @EnvironmentObject private var store: DiskStore
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text(store.formatSupport == .outdated ? "디스크 유틸리티의 NTFS 포맷 업데이트" : "디스크 유틸리티에 NTFS 포맷 추가")
                        .font(.headline)
                    Text("포맷은 디스크 유틸리티에서 합니다.").font(.callout).foregroundStyle(.secondary)
                }
            } icon: {
                Image(systemName: "externaldrive.badge.plus").font(.title).foregroundStyle(.tint)
            }
            VStack(alignment: .leading, spacing: 6) {
                Text(store.formatSupport == .outdated
                     ? "디스크 유틸리티에 설치된 NTFS 포맷 도구가 이 앱과 버전이 달라 새것으로 바꿉니다."
                     : "디스크 유틸리티의 포맷 목록에 ‘NTFS (NTFS Drive)’를 추가합니다.")
                Text("관리자 암호가 필요합니다. 추가한 뒤 디스크 유틸리티가 열리면:")
                Text("1. 왼쪽에서 외장 디스크를 고르고 ‘지우기’를 누릅니다.\n2. 포맷에서 ‘NTFS (NTFS Drive)’를 고르고 ‘지우기’를 누릅니다.")
                    .foregroundStyle(.secondary)
            }
            .font(.callout)
            .fixedSize(horizontal: false, vertical: true)
            HStack {
                if store.installingFormat { ProgressView().controlSize(.small) }
                Spacer()
                Button("취소") { dismiss() }.keyboardShortcut(.cancelAction)
                Button(store.formatSupport == .outdated ? "업데이트하고 디스크 유틸리티 열기" : "추가하고 디스크 유틸리티 열기") {
                    store.installFormatSupport()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(store.installingFormat)
            }
        }
        .padding(20)
        .frame(width: 460)
    }
}
