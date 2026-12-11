import DiskArbitration
import Foundation
import HostLogic

// Scenarios for the host app's helpers (FSExtension/Host/HostLogic.swift) and the package
// scripts (tools/pkgscripts_test.sh). They use no NTFS image, so they return none to check.

private func runTool(_ path: String, _ args: [String], env: [String: String] = [:]) throws -> (Int32, String) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: path)
    p.arguments = args
    var e = ProcessInfo.processInfo.environment
    for (k, v) in env { e[k] = v }
    p.environment = e
    let pipe = Pipe()
    p.standardOutput = pipe
    p.standardError = pipe
    try p.run()
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return (p.terminationStatus, String(decoding: data, as: UTF8.self))
}

let hostScenarios: [Scenario] = [
    // Disk Arbitration reports a volume in use as unix_err(EBUSY) = 0x0000C010 without a status
    // string; it must read as "an app uses the volume", naming it, not as a bare code.
    Scenario(name: "host_da_error_messages") {
        let busy = HostLogic.diskArbitrationMessage(status: 0xC010, statusString: nil, operation: .unmount, volume: "자료")
        try expect(!busy.contains("0x0000C010") && busy.contains("‘자료’") && busy.contains("앱") && busy.contains("닫"),
                   "EBUSY unmount: \(busy)")
        let ejectBusy = HostLogic.diskArbitrationMessage(status: 0xC010, statusString: nil, operation: .eject, volume: "자료")
        try expect(ejectBusy.contains("앱") && ejectBusy.contains("‘자료’"), "EBUSY eject: \(ejectBusy)")
        let perm = HostLogic.diskArbitrationMessage(status: 0xC001, statusString: nil, operation: .unmount, volume: "자료")
        try expect(perm.contains("권한") && !perm.contains("0x"), "EPERM: \(perm)")
        // kDAReturnBusy on mount means "already mounted / busy", not "an app uses it".
        let mountBusy = HostLogic.diskArbitrationMessage(status: DAReturn(kDAReturnBusy), statusString: nil,
                                                         operation: .mount, volume: "자료")
        try expect(mountBusy.contains("이미 연결") && !mountBusy.contains("앱"), "kDAReturnBusy mount: \(mountBusy)")
        let unmountBusy = HostLogic.diskArbitrationMessage(status: DAReturn(kDAReturnBusy), statusString: nil,
                                                           operation: .unmount, volume: "자료")
        try expect(unmountBusy.contains("앱"), "kDAReturnBusy unmount: \(unmountBusy)")
        let other = HostLogic.diskArbitrationMessage(status: DAReturn(kDAReturnNoResources), statusString: nil,
                                                     operation: .mount, volume: "자료")
        try expect(other.contains("0xF8DA0005"), "unknown code keeps the code: \(other)")
        let withString = HostLogic.diskArbitrationMessage(status: DAReturn(kDAReturnNoResources), statusString: "custom",
                                                          operation: .mount, volume: "자료")
        try expect(withString.contains("custom"), "dissenter string dropped: \(withString)")
        return []
    },

    // Free space must be read again on refresh: the stored mount URL caches its first values.
    Scenario(name: "host_volume_info_refreshes") {
        let dir = workDir.appendingPathComponent("volinfo")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let dmg = dir.appendingPathComponent("v.dmg").path
        let mnt = dir.appendingPathComponent("mnt")
        try FileManager.default.createDirectory(at: mnt, withIntermediateDirectories: true)
        var (st, out) = try runTool("/usr/bin/hdiutil", ["create", "-quiet", "-size", "64m", "-fs", "HFS+",
                                                         "-volname", "NTFSTestInfo", "-layout", "NONE", dmg])
        try expect(st == 0, "hdiutil create: \(out)")
        (st, out) = try runTool("/usr/bin/hdiutil", ["attach", "-quiet", "-nobrowse", "-noverify", "-owners", "off",
                                                      "-mountpoint", mnt.path, dmg])
        try expect(st == 0, "hdiutil attach: \(out)")
        defer { _ = try? runTool("/usr/bin/hdiutil", ["detach", "-force", mnt.path]) }
        // As in the app: the URL kept from Disk Arbitration, already read once, read again on a
        // thread without a run loop (a main run loop pass would drop the cached values).
        var result: Result<(before: Int64, after: (readOnly: Bool, free: Int64?, writeBlock: HostLogic.WriteBlock?)), Error>?
        let thread = Thread {
            result = Result {
                let stored = URL(fileURLWithPath: mnt.path, isDirectory: true)
                _ = try stored.resourceValues(forKeys: [.volumeIsReadOnlyKey, .volumeAvailableCapacityKey])
                guard let before = HostLogic.volumeInfo(stored).free else { throw TestFailure(description: "no free space") }
                let fd = open(mnt.appendingPathComponent("fill").path, O_CREAT | O_WRONLY | O_TRUNC, 0o644)
                try expect(fd >= 0, "create fill file")
                let chunk = [UInt8](repeating: 0x5A, count: 1 << 20)
                for _ in 0..<24 { _ = chunk.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) } }
                fsync(fd); close(fd)
                return (before, HostLogic.volumeInfo(stored))
            }
        }
        thread.start()
        while result == nil { usleep(10_000) }
        let (before, after) = try result!.get()
        try expect(!after.readOnly, "read-only")
        let dropped = before - (after.free ?? before)
        try expect(dropped >= 16 << 20, "free space not refreshed: before \(before) after \(after.free ?? -1)")
        return []
    },

    // The check's headline names the real cause: authorization, the device guard, the extension
    // or Full Disk Access - not always "is the extension enabled?".
    Scenario(name: "host_check_summary_causes") {
        let auth = HostLogic.checkSummary(.authFailed("관리자 인증에 실패했습니다 (-60005)."),
                                          extensionEnabled: true, fullDiskAccess: true, wasMounted: true)
        try expect(auth.summary.contains("관리자 인증") && !auth.summary.contains("확장"), "auth: \(auth.summary)")
        let changed = HostLogic.checkSummary(.failed("선택한 디스크가 바뀌어 작업하지 않았습니다 (Size).\n",
                                                     status: HostLogic.guardExitStatus),
                                             extensionEnabled: true, fullDiskAccess: true, wasMounted: true)
        try expect(changed.summary.contains("바뀌어") && !changed.summary.contains("확장"), "guard: \(changed.summary)")
        let noFDA = HostLogic.checkSummary(.failed("검사 도구가 NTFS Drive 확장으로 디스크를 열지 못했습니다 (종료 코드 1).\n",
                                                   status: HostLogic.extensionNotReachedStatus),
                                           extensionEnabled: true, fullDiskAccess: false, wasMounted: false)
        try expect(noFDA.summary.contains("전체 디스크 접근"), "fda: \(noFDA.summary)")
        let disabled = HostLogic.checkSummary(.failed("x\n", status: HostLogic.extensionNotReachedStatus),
                                              extensionEnabled: false, fullDiskAccess: true, wasMounted: false)
        try expect(disabled.summary.contains("확장이 켜져"), "disabled: \(disabled.summary)")
        let other = HostLogic.checkSummary(.failed("fsck_fskit: noise\nNTFS: 볼륨을 읽지 못했습니다: 입출력 오류\n", status: 1),
                                           extensionEnabled: true, fullDiskAccess: true, wasMounted: false)
        try expect(other.summary.contains("입출력 오류") && !other.summary.contains("확장이 켜져"), "other: \(other.summary)")
        try expect(!other.output.contains("fsck_fskit:") && !other.output.contains("NTFS: "), "output not cleaned: \(other.output)")
        let ok = HostLogic.checkSummary(.ok("NTFS: 문제 없음\n"), extensionEnabled: true, fullDiskAccess: true, wasMounted: true)
        try expect(ok.ok && !ok.found, "ok: \(ok)")
        let found = HostLogic.checkSummary(.failed("NTFS: 문제 2개 발견\n", status: 1),
                                           extensionEnabled: true, fullDiskAccess: true, wasMounted: true)
        try expect(!found.ok && found.found && found.summary.contains("다시 연결하지 않았습니다"), "found: \(found.summary)")
        return []
    },

    // Cancelling the password prompt mounts the volume again; if that fails (or the disk is gone)
    // the user is told it stays unmounted instead of nothing being said.
    Scenario(name: "host_check_cancel_remount") {
        var reports: [String?] = []
        HostLogic.remountAfterCheck(volume: "자료", cancelled: true, mount: { done in done("디스크를 찾을 수 없습니다.") },
                                    done: { reports.append($0) })
        try expect(reports.count == 1 && reports[0]?.contains("연결 해제된 상태") == true
                   && reports[0]?.contains("디스크를 찾을 수 없습니다") == true, "failed remount not reported: \(reports)")
        reports = []
        HostLogic.remountAfterCheck(volume: "자료", cancelled: true, mount: nil, done: { reports.append($0) })
        try expect(reports.count == 1 && reports[0]?.contains("연결") == true, "vanished disk not reported: \(reports)")
        reports = []
        var mounted = false
        HostLogic.remountAfterCheck(volume: "자료", cancelled: false, mount: { done in mounted = true; done(nil) },
                                    done: { reports.append($0) })
        try expect(mounted && reports.count == 1 && reports[0] == nil, "remount: mounted \(mounted), reports \(reports)")
        return []
    },

    // Installer/uninstaller scripts with stubbed system commands (tools/pkgscripts_test.sh).
    Scenario(name: "pkg_scripts_remount") {
        let (st, out) = try runTool("/bin/sh", [repoRoot.appendingPathComponent("tools/pkgscripts_test.sh").path],
                                    env: ["PKGSCRIPTS_TEST_DIR": workDir.path])
        print(out.split(separator: "\n").map { "  " + $0 }.joined(separator: "\n"))
        try expect(st == 0, "tools/pkgscripts_test.sh failed")
        return []
    },
]
