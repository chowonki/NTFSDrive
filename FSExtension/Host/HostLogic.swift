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

    /// Why a volume mounted by NTFS Drive refuses changes, as the extension tells it.
    public enum WriteBlock: String, Sendable, Equatable {
        /// The "not cleanly unmounted" mark is set: what "쓰기 다시 허용" is for.
        case dirty
        /// Windows is hibernated or used Fast Startup.
        case hibernated
        /// The Windows journal ($LogFile) is unfinished, marked by chkdsk or damaged.
        case journal
        /// The disk itself is write-protected.
        case device
    }

    /// The extended attribute of a mounted volume's root directory that the extension answers
    /// with the reason (NTFSFS.swift, `writeBlockAttribute`): "none" or a `WriteBlock`. Such a
    /// volume is mounted read-write as far as the mount table goes (each change fails with
    /// EROFS), so the read-only flag of statfs does not show it.
    public static let writeBlockAttribute = "com.chowonki.NTFSDrive.write-block"

    /// The reason in an attribute value; nil for "none", no answer (an older extension, another
    /// file system) or anything unknown.
    public static func writeBlock(code: String?) -> WriteBlock? {
        code.flatMap { WriteBlock(rawValue: $0.trimmingCharacters(in: .whitespacesAndNewlines)) }
    }

    /// Read-only state, the extension's reason for refusing changes and free space of the
    /// volume mounted at `url`, read now. Foundation caches resource values in the URL instance
    /// (also on threads without a run loop), so the stored mount URL would keep returning the
    /// values of its first read: a fresh instance is used.
    public static func volumeInfo(_ url: URL) -> (readOnly: Bool, free: Int64?, writeBlock: WriteBlock?) {
        var fresh = URL(fileURLWithPath: url.path, isDirectory: true)
        fresh.removeAllCachedResourceValues()
        let v = try? fresh.resourceValues(forKeys: [.volumeIsReadOnlyKey, .volumeAvailableCapacityKey])
        var buffer = [UInt8](repeating: 0, count: 64)
        let n = getxattr(url.path, writeBlockAttribute, &buffer, buffer.count, 0, 0)
        let code = n > 0 ? String(decoding: buffer[0..<n], as: UTF8.self) : nil
        return (v?.volumeIsReadOnly ?? false, v?.volumeAvailableCapacity.map(Int64.init), writeBlock(code: code))
    }

    /// What a disk's row shows about writing for a volume mounted by NTFS Drive: whether it
    /// counts as read-only, the note under it, and whether "쓰기 다시 허용" is offered there
    /// (only for the mark it can clear; the check still decides).
    public static func writeState(mountedReadOnly: Bool, block: WriteBlock?) -> (readOnly: Bool, note: String?, offerRestore: Bool) {
        switch block {
        case .dirty?:
            return (true, "쓸 수 없는 상태(읽기 전용)입니다. 안전하게 꺼내지 않아(연결된 채 뽑혔거나 NTFS Drive가 강제 종료됨) 그 표시가 남아 있습니다. ‘쓰기 다시 허용’으로 전체 검사를 한 뒤 문제가 없으면 다시 쓸 수 있습니다. 검사에서 문제가 나오면 Windows에서 chkdsk /f로 고쳐야 합니다.", true)
        case .hibernated?:
            return (true, "쓸 수 없는 상태(읽기 전용)입니다. Windows가 ‘빠른 시작’ 또는 최대 절전 상태로 꺼져 있습니다. Windows에서 ‘시스템 종료’로 완전히 끈 뒤 다시 연결하세요.", false)
        case .journal?:
            return (true, "쓸 수 없는 상태(읽기 전용)입니다. Windows 저널에 끝나지 않은 작업이나 chkdsk가 남긴 표시가 있습니다. Windows에서 디스크를 열고 안전하게 꺼낸 뒤 다시 연결하세요.", false)
        case .device?:
            return (true, "읽기 전용으로 연결됐습니다. 디스크가 쓰기 금지 상태입니다(잠금 스위치나 읽기 전용 이미지인지 확인하세요).", false)
        case nil:
            guard mountedReadOnly else { return (false, nil, false) }
            return (true, "읽기 전용으로 연결됐습니다. 까닭은 ‘검사’(청진기 버튼)를 누르면 알려 줍니다.", false)
        }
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
        /// The check found the volume sound and read-only just for the "not cleanly unmounted"
        /// mark, which "쓰기 다시 허용" can clear (the extension says so).
        public let canRestoreWrite: Bool
        /// Why the volume can't be written to although the check found no problem (the
        /// extension's words), nil when it can.
        public let readOnlyReason: String?

        init(ok: Bool, found: Bool, summary: String, output: String, canRestoreWrite: Bool = false, readOnlyReason: String? = nil) {
            self.ok = ok; self.found = found; self.summary = summary; self.output = output
            self.canRestoreWrite = canRestoreWrite; self.readOnlyReason = readOnlyReason
        }
    }

    /// Beginnings of the lines the extension's check ends its write-access part with
    /// (NTFSFS.swift, `writeAccessMessages`), and of the line telling why the volume is
    /// read-only.
    public static let restorePossibleMark = "쓰기 다시 허용 가능"
    public static let restoreDoneMark = "쓰기 다시 허용: 완료"
    public static let restoreNotNeededMark = "쓰기 다시 허용: 필요 없음"
    public static let restoreRefusedMark = "쓰기 다시 허용 안 함: "
    public static let restoreImpossibleMark = "쓰기 다시 허용 불가: "
    public static let restoreUncertainMark = "쓰기 다시 허용 확인 필요: "
    public static let readOnlyMark = "읽기 전용: "

    /// A check's output taken apart. The extension ends a completed check with the verdict, a
    /// line that is exactly "문제 없음" or "문제 N개 발견", and says everything about writing
    /// after it. Only those later lines (`tail`) are searched for the phrases above, and only at
    /// their beginnings: the lines before the verdict carry text from the disk (the volume's
    /// label, file names in findings), which must not be taken for the extension's word.
    struct ParsedCheck {
        var output = ""
        /// nil: no verdict (the check did not run to its end).
        var problemsFound: Bool?
        var tail: [String] = []

        init(_ raw: String) {
            let lines = raw.split(whereSeparator: \.isNewline)
                .filter { !$0.hasPrefix("fsck_fskit:") && !$0.hasPrefix("NSPOSIXErrorDomain") && !$0.hasPrefix("completed.") }
                .map { $0.hasPrefix("NTFS: ") ? String($0.dropFirst(6)) : String($0) }
            output = lines.joined(separator: "\n")
            func verdict(_ l: String) -> Bool? {
                if l == "문제 없음" { return false }
                guard l.hasPrefix("문제 "), l.hasSuffix("개 발견") else { return nil }
                let n = l.dropFirst(3).dropLast(4)
                return !n.isEmpty && n.allSatisfy { $0.isASCII && $0.isNumber } ? true : nil
            }
            if let i = lines.lastIndex(where: { verdict($0) != nil }) {
                problemsFound = verdict(lines[i])
                tail = Array(lines[(i + 1)...])
            }
        }

        /// The rest of the last line after the verdict that begins with `mark`.
        func after(_ mark: String) -> String? {
            tail.last { $0.hasPrefix(mark) }.map { String($0.dropFirst(mark.count)) }
        }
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
        let parsed = ParsedCheck(raw)
        let output = parsed.output
        let found = parsed.problemsFound == true
        let ok = status == 0 && parsed.problemsFound == false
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
        // Offered only for a completed check without problems.
        let canRestore = ok && parsed.after(restorePossibleMark) != nil
        // A sound volume that still can't be written to: the user is told so, and why.
        let reason = ok ? parsed.after(readOnlyMark) : nil
        if canRestore {
            summary += " 다만 안전하게 꺼내지 않은 표시가 남아 있어 쓸 수 없는 상태(읽기 전용)입니다. ‘쓰기 다시 허용’으로 그 표시를 지우면 다시 쓸 수 있습니다."
        } else if let reason {
            summary = "구조 문제는 찾지 못했습니다. 다만 이 볼륨에는 쓸 수 없습니다(읽기 전용). " + reason
            if let no = parsed.after(restoreImpossibleMark) { summary += " ‘쓰기 다시 허용’도 할 수 없습니다. " + no }
        }
        return CheckSummary(ok: ok, found: found, summary: summary, output: output, canRestoreWrite: canRestore, readOnlyReason: reason)
    }

    // MARK: Allowing writing again

    /// Title and text of the confirmation before "쓰기 다시 허용" runs for `volume`.
    public static func restoreWriteConfirmation(volume: String) -> (title: String, message: String) {
        ("‘\(volume)’에 쓰기를 다시 허용할까요?",
         """
         디스크를 안전하게 꺼내지 않으면(연결된 채 뽑거나 NTFS Drive가 강제 종료된 경우) ‘안전하게 꺼내지 않음’ 표시가 남아, 그 뒤로는 쓸 수 없습니다(읽기 전용).

         ‘쓰기 다시 허용’은 볼륨을 잠시 연결 해제하고 전체 검사를 한 뒤, 문제가 하나도 없을 때만 그 표시를 지우고 다시 연결합니다. 파일 내용은 건드리지 않습니다(폴더 목록에 적힌 크기·수정 시각이 실제와 다르면 그것만 바로잡습니다).

         문제가 발견되면 아무것도 바꾸지 않으며, 그때는 Windows에서 chkdsk /f로 고쳐야 합니다. Windows가 최대 절전·‘빠른 시작’ 상태이거나 Windows 저널에 끝나지 않은 작업이 있을 때도 허용하지 않습니다.

         이 검사는 Windows chkdsk보다 간단합니다. 표시를 남긴 것이 NTFS Drive가 아니라 Windows(문제를 발견해 검사를 요청해 둔 경우)나 다른 NTFS 드라이버일 수 있다면 Windows에서 chkdsk를 실행하는 편이 안전합니다. 누가 남겼는지 확인되면 결과에 알려 줍니다.

         검사하려면 관리자 암호가 필요할 수 있습니다.
         """)
    }

    public struct RepairSummary: Equatable, Sendable {
        /// The mark was cleared: the volume mounts writable now.
        public let restored: Bool
        /// Nothing is left to worry about: the mark was cleared, or there was none and nothing
        /// else keeps the volume read-only.
        public let ok: Bool
        /// The check found problems (nothing was changed; the volume is left unmounted).
        public let found: Bool
        public let summary: String
        public let output: String
    }

    /// Headline and cleaned-up output of "쓰기 다시 허용" (`fsck_fskit -y`): what the extension
    /// said became of the mark, or why the check could not run (as for a plain check).
    public static func repairSummary(_ result: ScriptResult, extensionEnabled: Bool, fullDiskAccess: Bool,
                                     wasMounted: Bool) -> RepairSummary {
        if case .cancelled = result {
            return RepairSummary(restored: false, ok: false, found: false, summary: "쓰기 다시 허용을 취소했습니다. 아무것도 바꾸지 않았습니다.", output: "")
        }
        let base = checkSummary(result, extensionEnabled: extensionEnabled, fullDiskAccess: fullDiskAccess, wasMounted: wasMounted)
        var parsed = ParsedCheck("")
        switch result {
        case .ok(let o), .failed(let o, _): parsed = ParsedCheck(o)
        default: break
        }
        let refusal = parsed.after(restoreRefusedMark)
        let uncertain = parsed.after(restoreUncertainMark)
        let done = parsed.after(restoreDoneMark)
        // Only the extension's own word counts as done, and never next to a refusal or problems.
        let restored = base.ok && refusal == nil && uncertain == nil && done != nil
        var ok = restored
        var summary: String
        if restored {
            summary = "검사에서 문제가 없어 ‘안전하게 꺼내지 않음’ 표시를 지웠습니다. "
                + (wasMounted ? "읽기·쓰기로 다시 연결합니다." : "이제 ‘연결’을 누르면 읽기·쓰기로 연결됩니다.")
            // Whose mark it was, when the extension could not tell (it says so in parentheses).
            if let d = done, let open = d.firstIndex(of: "("), d.hasSuffix(")") { summary += "\n\n" + d[open...].dropFirst().dropLast() }
        } else if base.found {
            summary = "문제가 발견되어 쓰기를 다시 허용하지 않았습니다. 디스크는 아무것도 바꾸지 않았습니다. Windows에서 chkdsk /f로 고치세요."
            if wasMounted { summary += " 손상이 커지지 않도록 다시 연결하지 않았습니다." }
        } else if let uncertain {
            summary = "쓰기를 다시 허용했는지 확인하지 못했습니다. " + uncertain
        } else if let refusal {
            summary = "쓰기를 다시 허용하지 않았습니다. " + refusal
        } else if parsed.after(restoreNotNeededMark) != nil {
            summary = "‘안전하게 꺼내지 않음’ 표시가 없어 바꿀 것이 없습니다."
            if let why = parsed.after(readOnlyMark) {
                summary += " 이 볼륨에 쓸 수 없는 까닭은 따로 있습니다. " + why
            } else {
                summary += " 이 볼륨은 지금도 쓸 수 있습니다."
                ok = base.ok
            }
        } else if base.ok {
            // A check by an extension that does not know the repair (an older version).
            summary = "검사는 끝났지만 쓰기를 다시 허용하지 못했습니다. NTFS Drive 확장이 앱과 같은 버전인지 확인하세요."
        } else {
            summary = base.summary.replacingOccurrences(of: "검사하지 못했습니다", with: "쓰기를 다시 허용하지 못했습니다")
        }
        return RepairSummary(restored: restored, ok: ok, found: base.found, summary: summary, output: base.output)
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
