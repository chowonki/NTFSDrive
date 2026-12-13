import Foundation
import NTFSCore

// ntfstest [scenario ...]: regression scenarios for NTFSCore. Each scenario formats a small sparse
// image file, exercises the engine, and then runs the read-only checker on the image. Prints
// PASS/FAIL per scenario and exits non-zero if any failed.
//   NTFSTEST_DIR         work folder for the images (default: $TMPDIR)
//   NTFSTEST_SKIP_NEWFS  set to skip the newfs_ntfsdrive scenario (it uses hdiutil images)

struct TestFailure: Error, CustomStringConvertible { let description: String }
struct TestSkipped: Error { let reason: String }

func expect(_ condition: Bool, _ message: @autoclosure () throws -> String) throws {
    if !condition { throw TestFailure(description: try message()) }
}

let workDir = URL(fileURLWithPath: ProcessInfo.processInfo.environment["NTFSTEST_DIR"] ?? NSTemporaryDirectory())
    .appendingPathComponent("ntfstest-\(getpid())")
let repoRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

/// A sparse image file of `size` bytes, formatted with `options`.
func makeImage(_ name: String, size: Int64 = 256 << 20, options: NTFSFormatter.Options = .init()) throws -> String {
    let path = workDir.appendingPathComponent(name + ".img").path
    FileManager.default.createFile(atPath: path, contents: nil)
    guard truncate(path, size) == 0 else { throw TestFailure(description: "truncate \(path) failed") }
    let device = try FileDevice(path: path, writable: true)
    try NTFSFormatter.format(device, options: options)
    try device.flush()
    return path
}

/// Runs the read-only checker on an image; fails the scenario on any problem.
func checkImage(_ path: String) throws {
    let volume = try NTFSVolume(device: try FileDevice(path: path, writable: false))
    let problems = try volume.check()
    try expect(problems.isEmpty, "check: " + problems.prefix(10).joined(separator: "; "))
}

struct Scenario {
    let name: String
    /// Returns the images to check afterwards.
    let run: () throws -> [String]
}

var scenarios: [Scenario] = [
    Scenario(name: "format_empty_volume") {
        let path = try makeImage("format_empty", options: .init(label: "Test"))
        let volume = try NTFSVolume(device: try FileDevice(path: path, writable: false))
        try expect(volume.volumeName == "Test", "label is \(volume.volumeName)")
        return [path]
    },
    // newfs_ntfsdrive refusal cases and label handling (tools/newfs_test.sh, on hdiutil images).
    Scenario(name: "newfs_ntfsdrive") {
        if ProcessInfo.processInfo.environment["NTFSTEST_SKIP_NEWFS"] != nil { throw TestSkipped(reason: "NTFSTEST_SKIP_NEWFS set") }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/zsh")
        p.arguments = [repoRoot.appendingPathComponent("tools/newfs_test.sh").path]
        var env = ProcessInfo.processInfo.environment
        env["NEWFS_TEST_DIR"] = workDir.path
        p.environment = env
        try p.run()
        p.waitUntilExit()
        try expect(p.terminationStatus == 0, "tools/newfs_test.sh failed")
        return []
    },
]

scenarios += hostScenarios   // HostScenarios.swift: host app and package scripts
scenarios += robustnessScenarios   // Robustness.swift: corrupt structures, reparse points, times
scenarios += allocationScenarios   // Allocation.swift: MFT zone, index growth, failure cleanup
scenarios += attributeListScenarios   // AttrList.swift: fragmented files, directories and $MFT
scenarios += namesScenarios   // Names.swift: normalization, long names and $Secure, Windows-safe names
scenarios += macSupportScenarios   // MacSupport.swift: links, extended attributes, cookies, flags, label
scenarios += fixesScenarios   // Fixes.swift: second review round (sparse moves, surrogates, $Secure blocks, damage)
scenarios += baseRoomScenarios   // BaseRoom.swift: a full base record makes room instead of ENOSPC/ENAMETOOLONG
scenarios += atomicityScenarios   // Atomicity.swift: index changes on a full volume, attribute order and instances, stale reads
scenarios += hardLinkScenarios   // HardLinks.swift: hard links (several names per file), their removal and renaming
scenarios += sparseScenarios   // Sparse.swift: writing sparse files (holes filled, grown, cut, fragmented, full volume)
scenarios += compressedScenarios   // Compressed.swift: writing NTFS-compressed (LZNT1) files, the compressor, its layouts
scenarios += wofScenarios   // WOF.swift: reading WOF-compressed files (compact /exe), the XPRESS and LZX decoders
scenarios += review5Scenarios   // Review5.swift: links beside an 8.3 alias, placeholder names, sparse to compressed, runlists growing in the middle
scenarios += writeAccessScenarios   // WriteAccess.swift: clearing the dirty flag of an interrupted session, only when safe
scenarios += linkCountScenarios   // LinkCount.swift: the header link count counts DOS names, check rules against Windows volumes, the check's summary
scenarios += checkRuleScenarios   // CheckRules.swift: states of Windows volumes the check must accept, and the damage beside them
scenarios += review6Scenarios   // Review6.swift: leftovers of 1.0/1.1 (nameless record with count 1, files past $MFT's initialized size), links of an open deleted file, an alias beside two Win32 names
scenarios += crashConsistencyScenarios   // CrashConsistency.swift: crash images of every operation must check clean
scenarios += indexSafetyScenarios
scenarios += recordSafetyScenarios
scenarios += writerSafetyScenarios
if let code = robustnessChildMain() { exit(code) }   // a crash-isolated child operation
if ProcessInfo.processInfo.environment["NTFSTEST_CRASH_PERF"] != nil { setvbuf(stdout, nil, _IOLBF, 0); exit(crashPerfMain()) }
if let mode = ProcessInfo.processInfo.environment["NTFSTEST_CRASH"] { setvbuf(stdout, nil, _IOLBF, 0); exit(crashConsistencyMain(long: mode == "long")) }

setvbuf(stdout, nil, _IOLBF, 0)   // keep order with the output of child processes
let selected = Set(CommandLine.arguments.dropFirst())
let unknown = selected.subtracting(scenarios.map(\.name))
if !unknown.isEmpty {
    print("Unknown scenario(s): " + unknown.sorted().joined(separator: ", "))
    exit(2)
}
try? FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
var passed = 0, skipped = 0, failed = 0
for scenario in scenarios where selected.isEmpty || selected.contains(scenario.name) {
    do {
        for image in try scenario.run() { try checkImage(image) }
        passed += 1
        print("PASS \(scenario.name)")
    } catch let skip as TestSkipped {
        skipped += 1
        print("SKIP \(scenario.name): \(skip.reason)")
    } catch {
        failed += 1
        print("FAIL \(scenario.name): \(error)")
    }
}
try? FileManager.default.removeItem(at: workDir)
print("scenarios: \(passed) passed, \(skipped) skipped, \(failed) failed")
exit(failed == 0 ? 0 : 1)
