import AppKit
import SwiftUI

/// The settings window: what the app does on its own (opening at login, the hints in the disk
/// list) and the state of everything it depends on outside itself, each with the way to change
/// it. The state is read again whenever the window opens and when the user comes back from
/// System Settings (`AppController.refresh`).
struct SettingsView: View {
    @EnvironmentObject private var store: DiskStore
    @EnvironmentObject private var app: AppController
    @AppStorage("FullDiskAccessLater") private var fullDiskAccessLater = false

    private var version: String {
        let info = Bundle.main.infoDictionary
        let short = info?["CFBundleShortVersionString"] as? String ?? ""
        let build = info?["CFBundleVersion"] as? String ?? ""
        return build.isEmpty ? short : "\(short) (빌드 \(build))"
    }

    var body: some View {
        Form {
            Section("일반") {
                Toggle("로그인할 때 열기", isOn: Binding(get: { app.launchAtLogin }, set: { app.setLaunchAtLogin($0) }))
                Text("NTFS 디스크는 앱이 꺼져 있어도 자동으로 연결됩니다. 앱은 메뉴 막대에서 상태를 보여 주고 검사·꺼내기 같은 작업을 합니다.")
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Section("확장과 권한") {
                StatusRow(title: "파일 시스템 확장", state: extensionStatus,
                          detail: "NTFS 디스크를 읽고 쓰는 데 필요합니다.") {
                    Button("시스템 설정 열기") { app.openExtensionSettings() }
                    Button("다시 확인") { store.refreshExtensionState() }
                }
                StatusRow(title: "전체 디스크 접근 권한", state: store.fullDiskAccess ? .good("허용됨") : .warning("허용 안 됨"),
                          detail: "디스크 검사와 ‘쓰기 다시 허용’에 필요합니다. 켠 뒤에는 앱을 끝내고 다시 열어야 적용됩니다.") {
                    Button("시스템 설정 열기") { app.openFullDiskAccessSettings() }
                }
                // The list shows that hint only once the extension is on (PanelView).
                if store.extensionState == .enabled && !store.fullDiskAccess {
                    Toggle("디스크 목록에 이 권한 안내 표시", isOn: Binding(get: { !fullDiskAccessLater }, set: { fullDiskAccessLater = !$0 }))
                }
            }

            Section("포맷") {
                StatusRow(title: "디스크 유틸리티의 NTFS 포맷", state: formatStatus,
                          detail: "디스크 유틸리티의 ‘지우기’에서 ‘NTFS (NTFS Drive)’ 포맷을 고를 수 있게 합니다.") {
                    switch store.formatSupport {
                    case .installed: Button("디스크 유틸리티 열기") { app.formatWithDiskUtility() }
                    case .outdated: Button("업데이트…") { app.formatWithDiskUtility() }
                    case .missing: Button("추가…") { app.formatWithDiskUtility() }
                    }
                }
            }

            Section("정보") {
                LabeledContent("버전", value: version)
                LabeledContent("새 버전과 도움말") {
                    Link("GitHub 릴리스 페이지", destination: URL(string: "https://github.com/chowonki/NTFSDrive/releases")!)
                }
            }
        }
        .formStyle(.grouped)
        .frame(width: 500)
        .fixedSize(horizontal: false, vertical: true)
    }

    private var extensionStatus: SettingStatus {
        switch store.extensionState {
        case .enabled: return .good("켜짐")
        case .disabled: return .warning("꺼짐")
        case .missing: return .warning("등록 안 됨")
        case .unknown: return .pending("확인 중…")
        }
    }

    private var formatStatus: SettingStatus {
        switch store.formatSupport {
        case .installed: return .good("추가됨")
        case .outdated: return .warning("업데이트 필요")
        case .missing: return .neutral("추가 안 됨")
        }
    }
}

/// How a dependency stands, with the words shown for it.
enum SettingStatus {
    case good(String), warning(String), neutral(String), pending(String)
}

/// One dependency in the settings window: its name, how it stands, what it is for, and the
/// buttons that change it.
struct StatusRow<Actions: View>: View {
    let title: String
    let state: SettingStatus
    let detail: String
    @ViewBuilder let actions: Actions

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Text(title)
                Spacer(minLength: 8)
                badge
            }
            Text(detail).font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) { actions }.controlSize(.small)
        }
        .padding(.vertical, 2)
    }

    @ViewBuilder private var badge: some View {
        switch state {
        case .good(let text):
            Label(text, systemImage: "checkmark.circle.fill").foregroundStyle(.green)
        case .warning(let text):
            Label(text, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
        case .neutral(let text):
            Text(text).foregroundStyle(.secondary)
        case .pending(let text):
            HStack(spacing: 6) { ProgressView().controlSize(.small); Text(text).foregroundStyle(.secondary) }
        }
    }
}
