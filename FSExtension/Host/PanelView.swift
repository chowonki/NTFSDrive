import AppKit
import SwiftUI

// The views of the menu bar panel and of the result and format windows. What they show comes
// from `DiskStore`; whatever opens or closes something on screen goes through `AppController`.

// MARK: - Panel

struct PanelView: View {
    @EnvironmentObject private var store: DiskStore
    @EnvironmentObject private var app: AppController
    @AppStorage("FullDiskAccessLater") private var fullDiskAccessLater = false
    @AppStorage("MenuBarIntroShown") private var introShown = false

    /// The disk rows at their natural height, up to `maxRowsHeight`; beyond it they scroll.
    @State private var rowsHeight: CGFloat = 0
    private static let maxRowsHeight: CGFloat = 380

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            VStack(spacing: 8) {
                if !Bundle.main.bundlePath.hasPrefix("/Applications/") {
                    Label("‘응용 프로그램’ 폴더로 옮긴 뒤 실행하세요. 다른 곳(디스크 이미지, 다운로드 폴더)에서 실행하면 확장이 제대로 동작하지 않습니다.",
                          systemImage: "exclamationmark.triangle.fill")
                        .font(.callout)
                        .foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                if !introShown { IntroBanner(shown: $introShown) }
                ExtensionBanner()
                if store.extensionState == .enabled && !store.fullDiskAccess && !fullDiskAccessLater {
                    FullDiskAccessBanner(later: $fullDiskAccessLater)
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            Divider()
            if store.disks.isEmpty {
                EmptyState()
            } else {
                ScrollView {
                    diskRows.onGeometryChange(for: CGFloat.self) { $0.size.height } action: { rowsHeight = $0 }
                }
                .frame(height: min(max(rowsHeight, 1), Self.maxRowsHeight))
                .scrollBounceBehavior(.basedOnSize)
            }
            Divider()
            Footer()
        }
        .frame(width: 400)
    }

    private var header: some View {
        HStack(spacing: 8) {
            Text("NTFS Drive").font(.headline)
            Spacer()
            Button { app.formatWithDiskUtility() } label: { Image(systemName: "externaldrive.badge.plus") }
                .buttonStyle(.borderless)
                .help("디스크 유틸리티에서 디스크를 NTFS로 포맷")
                .accessibilityLabel("디스크 유틸리티에서 NTFS로 포맷")
            Menu {
                Toggle("로그인할 때 열기", isOn: Binding(get: { app.launchAtLogin }, set: { app.setLaunchAtLogin($0) }))
                Divider()
                Button("디스크 유틸리티에서 NTFS로 포맷…") { app.formatWithDiskUtility() }
                Button("파일 시스템 확장 설정 열기") { app.openExtensionSettings() }
                Divider()
                Button("NTFS Drive 정보") { app.showAbout() }
                Button("NTFS Drive 끝내기") { app.quit() }
            } label: {
                Image(systemName: "ellipsis.circle")
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .help("설정과 끝내기")
            .accessibilityLabel("설정과 끝내기")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
    }

    private var diskRows: some View {
        VStack(spacing: 0) {
            ForEach(Array(store.disks.enumerated()), id: \.element.id) { index, disk in
                if index > 0 { Divider().padding(.leading, 54) }
                DiskRow(disk: disk)
            }
        }
    }
}

/// Shown until dismissed: the app used to open a window, and an app without one looks as if
/// it had not started.
struct IntroBanner: View {
    @Binding var shown: Bool

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "menubar.arrow.up.rectangle").foregroundStyle(.tint).font(.title2)
            VStack(alignment: .leading, spacing: 2) {
                Text("NTFS Drive는 메뉴 막대에 있습니다").font(.subheadline.weight(.semibold))
                Text("메뉴 막대의 디스크 아이콘을 누르면 이 목록이 열립니다. Dock에는 나타나지 않으며, 끝내려면 오른쪽 위 ⋯ 메뉴를 쓰세요.")
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 4)
            Button("확인") { shown = true }.controlSize(.small)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.accentColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 10))
    }
}

// MARK: - Extension status

struct ExtensionBanner: View {
    @EnvironmentObject private var store: DiskStore
    @EnvironmentObject private var app: AppController

    var body: some View {
        switch store.extensionState {
        case .enabled:
            Label {
                VStack(alignment: .leading, spacing: 1) {
                    Text("NTFS Drive가 켜져 있습니다").font(.subheadline.weight(.semibold))
                    Text("NTFS 디스크를 연결하면 자동으로 읽기·쓰기로 연결됩니다.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            } icon: {
                Image(systemName: "checkmark.circle.fill").foregroundStyle(.green).font(.title3)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        case .unknown:
            ProgressView().controlSize(.small).frame(maxWidth: .infinity, alignment: .leading)
        case .disabled, .missing:
            VStack(alignment: .leading, spacing: 8) {
                Label {
                    Text("NTFS Drive 확장을 켜 주세요").font(.headline)
                } icon: {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange).font(.title2)
                }
                VStack(alignment: .leading, spacing: 3) {
                    Text("1. 아래 버튼으로 시스템 설정의 ‘파일 시스템 확장 프로그램’을 엽니다.")
                    Text("2. 목록에서 NTFS Drive를 켜고 ‘완료’를 누릅니다.")
                }
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                HStack {
                    Button("시스템 설정 열기") { app.openExtensionSettings() }
                        .buttonStyle(.borderedProminent)
                    Button("다시 확인") { store.refreshExtensionState() }
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.orange.opacity(0.1), in: RoundedRectangle(cornerRadius: 10))
        }
    }
}

/// Asks for Full Disk Access, which the disk check needs (macOS has no prompt for it: the user
/// turns it on in System Settings).
struct FullDiskAccessBanner: View {
    @EnvironmentObject private var app: AppController
    @Binding var later: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text("전체 디스크 접근 권한을 켜 주세요").font(.subheadline.weight(.semibold))
                    Text("디스크 검사에 필요합니다. 시스템 설정 › 개인정보 보호 및 보안 › 전체 디스크 접근 권한에서 NTFS Drive를 켜세요. 목록에 없으면 + 버튼으로 응용 프로그램 폴더의 NTFS Drive를 추가합니다.")
                        .font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } icon: {
                Image(systemName: "lock.shield").foregroundStyle(.blue).font(.title2)
            }
            HStack {
                Button("시스템 설정 열기") { app.openFullDiskAccessSettings() }
                    .buttonStyle(.borderedProminent)
                Button("나중에") { later = true }
            }
            .controlSize(.small)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 10))
    }
}

// MARK: - Disk rows

struct DiskRow: View {
    @EnvironmentObject private var store: DiskStore
    @EnvironmentObject private var app: AppController
    let disk: NTFSDisk

    private var working: Bool { store.isWorking(disk) }

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: disk.isInternal ? "internaldrive" : "externaldrive")
                .font(.system(size: 22))
                .foregroundStyle(.secondary)
                .frame(width: 30)
                .padding(.top, 2)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(disk.displayName).font(.headline).lineLimit(1).truncationMode(.middle)
                    StatusBadge(disk: disk)
                    Spacer(minLength: 6)
                    if working {
                        ProgressView().controlSize(.small)
                        if store.checking == disk.bsdName { Text("검사 중…").font(.caption).foregroundStyle(.secondary) }
                    } else {
                        iconActions
                    }
                }
                Text(details).font(.caption).foregroundStyle(.secondary)
                if let note { Text(note).font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true) }
                if !working { textActions }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
        .contextMenu { menuItems }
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

    /// Always in the same place at the row's trailing edge: open, check, eject.
    @ViewBuilder private var iconActions: some View {
        HStack(spacing: 10) {
            if disk.isMounted {
                Button { app.open(disk) } label: { Image(systemName: "folder") }
                    .help("Finder에서 열기").accessibilityLabel("Finder에서 열기")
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
        .buttonStyle(.borderless)
    }

    /// What this disk's state calls for, spelled out under its note.
    @ViewBuilder private var textActions: some View {
        let connect = disk.canMount
        let switchDriver = !connect && disk.isMounted && { if case .other = disk.driver { return !disk.isThirdParty }; return false }()
        let reconnect = !connect && !switchDriver && disk.driver == .ours && disk.isMounted && disk.isReadOnly && disk.writeBlock == .device
        if connect || switchDriver || reconnect || canOfferRestore {
            HStack(spacing: 6) {
                if connect {
                    Button("연결") { store.mount(disk) }
                } else if switchDriver {
                    Button("NTFS Drive로 연결") { store.remount(disk) }
                } else if reconnect {
                    Button("다시 연결") { store.remount(disk) }
                        .help("읽기 전용으로 연결된 디스크를 일반 모드로 다시 연결합니다.")
                }
                if canOfferRestore {
                    Button("쓰기 다시 허용…") { app.confirmRestoreWrite(disk) }
                        .help("전체 검사 뒤 문제가 없으면 ‘안전하게 꺼내지 않음’ 표시를 지워 다시 쓸 수 있게 합니다")
                        .disabled(store.checking != nil)
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .padding(.top, 2)
        }
    }

    @ViewBuilder private var menuItems: some View {
        if working {
            Text("작업 중…")
        } else if disk.isMounted {
            Button("Finder에서 열기") { app.open(disk) }
            Button("연결 해제") { store.unmount(disk) }
        } else if disk.canMount {
            Button("연결") { store.mount(disk) }
        }
        if !working, disk.driver == .ours { Button("검사") { store.check(disk) }.disabled(store.checking != nil) }
        if !working, canOfferRestore { Button("쓰기 다시 허용…") { app.confirmRestoreWrite(disk) }.disabled(store.checking != nil) }
        if !working, !disk.isInternal {
            Button("꺼내기") { store.eject(disk) }
            Divider()
            Button("디스크 유틸리티에서 다시 포맷…") { app.formatWithDiskUtility() }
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
            .fixedSize()
    }
}

struct EmptyState: View {
    var body: some View {
        VStack(spacing: 8) {
            Image(systemName: "externaldrive.badge.questionmark")
                .font(.system(size: 34)).foregroundStyle(.tertiary)
            Text("NTFS 디스크가 없습니다").font(.headline)
            Text("Windows에서 쓰던 USB 메모리나 외장 디스크를 연결하면 여기에 나타납니다.")
                .font(.callout).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 22)
        .frame(maxWidth: .infinity)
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
            Text("꺼낼 때는 Finder나 이 목록의 ⏏ 버튼을 쓰세요.").foregroundStyle(.tertiary)
        }
        .font(.caption)
        .padding(.horizontal, 14)
        .padding(.vertical, 7)
    }
}

// MARK: - Results

/// The window a check or "쓰기 다시 허용" ends in.
struct ResultView: View {
    @EnvironmentObject private var store: DiskStore
    @EnvironmentObject private var app: AppController
    let result: DiskStore.CheckResult
    let close: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text("\(result.disk) \(result.title)").font(.headline)
                    Text(result.summary).font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }
            } icon: {
                Image(systemName: result.ok ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                    .foregroundStyle(result.ok ? .green : .orange).font(.title)
            }
            ScrollView {
                Text(result.output.isEmpty ? "(출력 없음)" : result.output)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
            }
            .frame(height: 220)
            .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
            HStack {
                if let disk = result.restorable {
                    Button("쓰기 다시 허용…") { app.confirmRestoreWrite(disk, before: close) }
                        .disabled(store.checking != nil)
                }
                Spacer()
                Button("닫기", action: close).keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 480)
    }
}

// MARK: - Format

/// Offers to add "NTFS (NTFS Drive)" to Disk Utility's formats (once, and after updates).
struct FormatSetupView: View {
    @EnvironmentObject private var store: DiskStore
    let close: () -> Void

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
                Button("취소", action: close).keyboardShortcut(.cancelAction)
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
