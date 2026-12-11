import DiskArbitration
import Foundation

// Pure helpers of the host app: no UI and no state, so the `ntfstest` regression suite builds
// this file on its own (SwiftPM target HostLogic) and checks them directly.

/// The Disk Arbitration request that failed: the same status means different things per request.
public enum DiskOperation: Sendable { case mount, unmount, eject }

/// Outcome of a shell script run for a disk (as the user, or as root after authorization).
public enum ScriptResult: Sendable, Equatable {
    case ok(String)
    /// The administrator password prompt was cancelled: nothing ran.
    case cancelled
    /// Authorization was refused (e.g. wrong password three times) or could not be requested.
    case authFailed(String)
    /// The script ran and exited with `status` (or could not be started: status -1).
    case failed(String, status: Int32)
}

public enum HostLogic {
    // MARK: Disk Arbitration messages

    /// Korean explanation of a Disk Arbitration dissenter status for `volume`.
    ///
    /// Besides its own kDAReturn* codes, Disk Arbitration passes on the errno of a failed
    /// unmount/mount as unix_err(errno) = 0xC000 | errno, without a status string: a volume an app
    /// still uses fails to unmount with 0x0000C010 (EBUSY), not kDAReturnBusy.
    public static func diskArbitrationMessage(status: Int32, statusString: String?,
                                              operation: DiskOperation, volume: String) -> String {
        let u = UInt32(bitPattern: status)
        let detail = statusString.flatMap { $0.isEmpty ? nil : $0 }
        let inUse = "‘\(volume)’ 볼륨을 쓰고 있는 앱이 있습니다. 그 볼륨의 파일을 연 앱(문서 앱, 미리보기, 터미널 등)을 닫거나 작업이 끝난 뒤 다시 시도하세요."
        let gone = "‘\(volume)’ 디스크를 찾을 수 없습니다. 디스크가 분리되었는지 확인하세요."
        let denied = "‘\(volume)’ 볼륨에 이 작업을 할 권한이 없습니다."
        var text: String?
        if u & 0xFFFF_C000 == 0xC000 {
            let e = Int32(u & 0x3FFF)
            switch e {
            case EBUSY:
                text = operation == .mount
                    ? "‘\(volume)’ 디스크가 다른 작업 중입니다. 잠시 뒤 다시 시도하세요."
                    : inUse
            case EPERM, EACCES:
                text = operation == .mount
                    ? denied + " NTFS Drive 확장이 켜져 있는지 확인하세요."
                    : denied
            case ENOENT, ENXIO, ENODEV: text = gone
            case EROFS: text = "‘\(volume)’ 볼륨이 읽기 전용입니다."
            case EIO: text = "‘\(volume)’ 디스크를 읽거나 쓰다 입출력 오류가 났습니다. 연결 상태를 확인하세요."
            default:
                text = "‘\(volume)’: \(String(cString: strerror(e))) (오류 \(e))"
            }
        } else {
            switch status {
            case DAReturn(kDAReturnBusy):
                text = operation == .mount
                    ? "‘\(volume)’ 디스크가 이미 연결되어 있거나 다른 작업 중입니다. 잠시 뒤 다시 시도하세요."
                    : inUse
            case DAReturn(kDAReturnExclusiveAccess):
                text = "다른 앱이 ‘\(volume)’ 디스크를 혼자 쓰고 있습니다. 디스크 유틸리티 같은 앱의 작업이 끝난 뒤 다시 시도하세요."
            case DAReturn(kDAReturnNotPermitted), DAReturn(kDAReturnNotPrivileged):
                text = denied
            case DAReturn(kDAReturnNotFound): text = gone
            case DAReturn(kDAReturnNotMounted): text = "‘\(volume)’ 볼륨은 이미 연결 해제되어 있습니다."
            case DAReturn(kDAReturnNotReady): text = "‘\(volume)’ 디스크가 아직 준비되지 않았습니다. 잠시 뒤 다시 시도하세요."
            case DAReturn(kDAReturnUnsupported):
                text = operation == .mount
                    ? "‘\(volume)’ 볼륨을 연결할 파일 시스템이 없습니다. NTFS Drive 확장이 켜져 있는지 확인하세요."
                    : "‘\(volume)’ 디스크는 이 작업을 지원하지 않습니다."
            default: break
            }
        }
        let code = String(format: "오류 0x%08X", u)
        guard let text else { return detail.map { "\($0) (\(code))" } ?? code }
        return detail.map { "\(text)\n(\($0))" } ?? text
    }

    // MARK: Volume information

    /// Read-only state and free space of the volume mounted at `url`, read now. Foundation caches
    /// resource values in the URL instance (also on threads without a run loop), so the stored
    /// mount URL would keep returning the values of its first read: a fresh instance is used.
    public static func volumeInfo(_ url: URL) -> (readOnly: Bool, free: Int64?) {
        var fresh = URL(fileURLWithPath: url.path, isDirectory: true)
        fresh.removeAllCachedResourceValues()
        let v = try? fresh.resourceValues(forKeys: [.volumeIsReadOnlyKey, .volumeAvailableCapacityKey])
        return (v?.volumeIsReadOnly ?? false, v?.volumeAvailableCapacity.map(Int64.init))
    }

    // MARK: Check results

    /// Exit status of the device guard (`same`) when the selected disk vanished or changed.
    public static let guardExitStatus: Int32 = 3
    /// Exit status of `asuser` when fsck_fskit never reached our extension.
    public static let extensionNotReachedStatus: Int32 = 4

    public struct CheckSummary: Equatable, Sendable {
        public let ok: Bool
        /// The check completed and found problems (the volume is then left unmounted).
        public let found: Bool
        public let summary: String
        public let output: String
    }

    /// Headline and cleaned-up output of a read-only check (`fsck_fskit -n`).
    /// The extension ends a completed check with "문제 없음" or "문제 N개 발견"; anything else means
    /// the check itself could not run, and the headline then names the actual cause.
    public static func checkSummary(_ result: ScriptResult, extensionEnabled: Bool, fullDiskAccess: Bool,
                                    wasMounted: Bool) -> CheckSummary {
        var raw = "fsck_fskit을 실행하지 못했습니다.", status: Int32 = 1
        switch result {
        case .ok(let o): raw = o; status = 0
        case .failed(let o, let s): raw = o; status = s
        case .authFailed(let o):
            return CheckSummary(ok: false, found: false,
                                summary: "관리자 인증에 실패해 검사하지 못했습니다. 관리자 이름과 암호를 확인하고 다시 시도하세요.",
                                output: o)
        case .cancelled:
            return CheckSummary(ok: false, found: false, summary: "검사를 취소했습니다.", output: "")
        }
        let output = raw
            .split(whereSeparator: \.isNewline)
            .filter { !$0.hasPrefix("fsck_fskit:") && !$0.hasPrefix("NSPOSIXErrorDomain") && !$0.hasPrefix("completed.") }
            .map { $0.hasPrefix("NTFS: ") ? String($0.dropFirst(6)) : String($0) }
            .joined(separator: "\n")
        let found = output.contains("개 발견")
        let ok = status == 0 && output.contains("문제 없음")
        var summary: String
        if ok { summary = "문제를 찾지 못했습니다." }
        else if found { summary = "문제가 있습니다. Windows에서 chkdsk /f로 고치는 것을 권합니다." }
        else if status == guardExitStatus {
            summary = "선택한 디스크가 분리되었거나 다른 디스크로 바뀌어 검사하지 않았습니다. 디스크 목록을 확인하고 다시 시도하세요."
        } else if !extensionEnabled {
            summary = "검사를 실행하지 못했습니다. NTFS Drive 확장이 켜져 있는지 확인하세요."
        } else if status == extensionNotReachedStatus && !fullDiskAccess {
            summary = "검사 도구가 디스크를 열지 못했습니다. 시스템 설정 > 개인정보 보호 및 보안 > 전체 디스크 접근 권한에서 NTFS Drive를 켜고, 앱을 다시 연 뒤 시도하세요."
        } else {
            let last = output.split(whereSeparator: \.isNewline).last.map { String($0) }
            summary = "검사를 실행하지 못했습니다." + (last.map { " \($0)" } ?? "")
        }
        if found && wasMounted { summary += " 손상이 커지지 않도록 다시 연결하지 않았습니다." }
        return CheckSummary(ok: ok, found: found, summary: summary, output: output)
    }

    // MARK: Mounting again after a check

    /// Mounts a volume that a check unmounted again. `mount` is nil when the disk is no longer
    /// known (it then can't be mounted again). `done` gets nil once the volume is mounted, or the
    /// message telling the user that it stays unmounted and why.
    public static func remountAfterCheck(volume: String, cancelled: Bool,
                                         mount: ((@escaping (String?) -> Void) -> Void)?,
                                         done: @escaping (String?) -> Void) {
        let head = cancelled
            ? "검사를 취소했지만 ‘\(volume)’ 볼륨을 다시 연결하지 못했습니다. 볼륨은 연결 해제된 상태입니다."
            : "검사 뒤 ‘\(volume)’ 볼륨을 다시 연결하지 못했습니다. 볼륨은 연결 해제된 상태입니다."
        guard let mount else {
            done(head + "\n디스크가 목록에 있으면 ‘연결’을 눌러 다시 연결하세요.")
            return
        }
        mount { err in done(err.map { head + "\n\($0)" }) }
    }
}
