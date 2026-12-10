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
            if store.disks.isEmpty {
                EmptyState()
            } else {
                List {
                    Section("NTFS 디스크") {
                        ForEach(store.disks) { DiskRow(disk: $0) }
                    }
                }
                .listStyle(.inset)
            }
            Footer()
        }
        .alert("NTFS Drive", isPresented: Binding(get: { store.alert != nil }, set: { if !$0 { store.alert = nil } })) {
            Button("확인") { store.alert = nil }
        } message: {
            Text(store.alert ?? "")
        }
        .sheet(item: $store.checkResult) { CheckSheet(result: $0) }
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
                    Text("1. 아래 버튼으로 시스템 설정의 ‘확장 프로그램’을 엽니다.")
                    Text("2. 보기 방식을 ‘카테고리별’로 바꿉니다.")
                    Text("3. ‘파일 시스템 확장 프로그램’의 ⓘ를 눌러 NTFS Drive를 켭니다.")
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

// MARK: - Disk rows

struct DiskRow: View {
    @EnvironmentObject private var store: DiskStore
    let disk: NTFSDisk

    private var working: Bool { store.isWorking(disk) }

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: disk.isInternal ? "internaldrive" : "externaldrive")
                .font(.system(size: 26))
                .foregroundStyle(.secondary)
                .frame(width: 34)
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
        .contextMenu { menuItems }
    }

    private var details: String {
        var parts = [disk.bsdName, ByteCountFormatter.string(fromByteCount: disk.size, countStyle: .file)]
        if let free = disk.freeBytes { parts.append("\(ByteCountFormatter.string(fromByteCount: free, countStyle: .file)) 남음") }
        if let p = disk.protocolName, !p.isEmpty { parts.append(p) }
        return parts.joined(separator: " · ")
    }

    private var note: String? {
        switch disk.driver {
        case .ours where disk.isMounted && disk.isReadOnly:
            return "읽기 전용으로 연결됐습니다. Windows의 ‘빠른 시작’·최대 절전 상태이거나 안전하게 꺼내지 않은 디스크일 수 있습니다. Windows에서 chkdsk 후 ‘시스템 종료’로 끄면 쓸 수 있습니다."
        case .other(let name):
            return "\(name)로 연결되어 있습니다. ‘NTFS Drive로 연결’을 누르면 쓸 수 있습니다."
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
            if case .other = disk.driver {
                Button("NTFS Drive로 연결") { store.remount(disk) }
            } else if !disk.isMounted, disk.driver == .ours {
                Button("연결") { store.mount(disk) }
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
        } else if disk.driver == .ours {
            Button("연결") { store.mount(disk) }
        }
        if !working, disk.driver == .ours { Button("검사") { store.check(disk) }.disabled(store.checking != nil) }
        if !working, !disk.isInternal { Button("꺼내기") { store.eject(disk) } }
    }
}

struct StatusBadge: View {
    let disk: NTFSDisk

    var body: some View {
        let (text, color): (String, Color) = {
            if !disk.isMounted { return ("연결 안 됨", .gray) }
            if case .ours = disk.driver, !disk.isReadOnly { return ("읽기·쓰기", .green) }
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

// MARK: - Check result

struct CheckSheet: View {
    @Environment(\.dismiss) private var dismiss
    let result: DiskStore.CheckResult

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text("\(result.disk) 검사 결과").font(.headline)
                    Text(result.summary).font(.callout).foregroundStyle(.secondary)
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
            .frame(minHeight: 140, maxHeight: 260)
            .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
            HStack {
                Spacer()
                Button("닫기") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 480)
    }
}
