import Foundation
import NTFSCore

// Robustness scenarios: corrupt on-disk structures, reparse-point files and directories,
// timestamps, and the checker's memory use. Anything that could trap runs in a child process
// (this executable again, with NTFSTEST_CHILD set), so a crash is reported as a failure instead
// of taking the whole suite down.

// MARK: - Child processes

/// Exit codes of a child operation.
enum ChildExit {
    static let ok: Int32 = 0
    static let ntfsError: Int32 = 10
    static let otherError: Int32 = 11
    static let failed: Int32 = 12
}

struct ChildResult: CustomStringConvertible {
    var status: Int32
    var crashed: Bool
    var output: String
    var description: String {
        (crashed ? "crashed (signal \(status))" : "exit \(status)") + (output.isEmpty ? "" : ": " + output.trimmingCharacters(in: .whitespacesAndNewlines))
    }
}

/// Runs a child operation of this executable and waits for it.
func runChild(_ args: [String]) throws -> ChildResult {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: Bundle.main.executablePath ?? CommandLine.arguments[0])
    p.arguments = args
    var env = ProcessInfo.processInfo.environment
    env["NTFSTEST_CHILD"] = "1"
    p.environment = env
    let pipe = Pipe()
    p.standardOutput = pipe
    p.standardError = pipe
    try p.run()
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return ChildResult(status: p.terminationStatus, crashed: p.terminationReason == .uncaughtSignal,
                       output: String(decoding: data, as: UTF8.self))
}

/// Expects a child operation to end without crashing, with one of `allowed` exit codes.
func expectChild(_ args: [String], _ allowed: Set<Int32>, _ what: String) throws {
    let r = try runChild(args)
    if ProcessInfo.processInfo.environment["NTFSTEST_VERBOSE"] != nil { print("  \(what): \(r)") }
    try expect(!r.crashed && allowed.contains(r.status), "\(what): \(r)")
}

/// Entry point of a child process; nil when this is not one.
func robustnessChildMain() -> Int32? {
    guard ProcessInfo.processInfo.environment["NTFSTEST_CHILD"] != nil else { return nil }
    var args = Array(CommandLine.arguments.dropFirst())
    guard !args.isEmpty else { return ChildExit.failed }
    let op = args.removeFirst()
    do {
        switch op {
        case "open":
            _ = try NTFSVolume(device: try FileDevice(path: args[0], writable: false))
        case "info":
            let v = try NTFSVolume(device: try FileDevice(path: args[0], writable: false))
            _ = try v.freeClusters()
        case "rwopen":
            let v = try NTFSVolume(device: try FileDevice(path: args[0], writable: true))
            _ = v.canWrite
        case "read":
            let v = try NTFSVolume(device: try FileDevice(path: args[0], writable: false))
            let f = try v.resolve(args[1])
            guard let d = f.data else { return ChildExit.failed }
            var off: UInt64 = 0
            while off < d.size {
                let chunk = try v.read(d, offset: off, count: 1 << 20)
                if chunk.isEmpty { break }
                off += UInt64(chunk.count)
            }
        case "list":
            let v = try NTFSVolume(device: try FileDevice(path: args[0], writable: false))
            _ = try v.list(try v.resolve(args[1]))
        case "lookup":
            let v = try NTFSVolume(device: try FileDevice(path: args[0], writable: false))
            _ = try v.lookup(try v.resolve(args[1]), name: args[2])
        case "stat":
            let v = try NTFSVolume(device: try FileDevice(path: args[0], writable: true))
            let f = try v.resolve(args[1])
            _ = (f.created, f.modified, f.changed, f.accessed, f.fileAttributes, f.size, f.reparseTag)
            try v.setTimes(record: f.record, modified: NTFSTime.now())
        case "walk":
            // Everything a mount would touch: every directory, file, and the full check.
            let v = try NTFSVolume(device: try FileDevice(path: args[0], writable: false))
            var errors = 0
            func walk(_ dir: NTFSFile, depth: Int) {
                guard depth < 16, let entries = try? v.list(dir) else { errors += 1; return }
                for e in entries where e.record != dir.record && e.record >= MFTRef.firstUser {
                    guard let f = try? v.file(e.record) else { errors += 1; continue }
                    _ = (f.created, f.modified, f.fileAttributes)
                    if f.isDirectory { walk(f, depth: depth + 1); continue }
                    if let d = f.data, (try? v.read(d, offset: 0, count: 1 << 16)) == nil { errors += 1 }
                }
            }
            walk(try v.file(MFTRef.root), depth: 0)
            if (try? v.check()) == nil { errors += 1 }
            print("errors \(errors)")
        case "time":
            return timeChecks()
        case "checkreports":
            // The checker must report the damage (and not trap): ok only with problems.
            let v = try NTFSVolume(device: try FileDevice(path: args[0], writable: false))
            let problems = try v.check()
            if ProcessInfo.processInfo.environment["NTFSTEST_VERBOSE"] != nil { print(problems.prefix(5)) }
            return problems.isEmpty ? ChildExit.failed : ChildExit.ok
        case "create":
            let v = try NTFSVolume(device: try FileDevice(path: args[0], writable: true))
            _ = try v.create(in: try v.resolve(args[1]).record, name: args[2], directory: false)
            try v.finishWriting()
        case "list512", "check512":
            // On a thread with the 512 KB stack of GCD and FSKit worker threads.
            let v = try NTFSVolume(device: try FileDevice(path: args[0], writable: false))
            var result: Result<[String], Error> = .success([])
            let done = DispatchSemaphore(value: 0)
            let t = Thread {
                result = Result { op == "list512" ? try v.list(try v.resolve(args[1])).map(\.name) : try v.check() }
                done.signal()
            }
            t.stackSize = 512 << 10
            t.start()
            done.wait()
            let out = try result.get()
            if op == "check512" { return out.contains { $0.contains("index too deep") } ? ChildExit.ok : ChildExit.failed }
        case "woffuzz":
            return wofFuzzChild(args)   // WOF.swift: damaged chunks through the decoders
        case "checkmem":
            let v = try NTFSVolume(device: try FileDevice(path: args[0], writable: false))
            let before = footprint()
            let problems = try v.check()
            let after = footprint()
            guard problems.isEmpty else { print(problems.prefix(5)); return ChildExit.failed }
            print(Int64(after.peak) - Int64(before.current))
        default:
            return ChildExit.failed
        }
        return ChildExit.ok
    } catch let e as NTFSError {
        print("\(e)")
        return ChildExit.ntfsError
    } catch {
        print("\(error)")
        return ChildExit.otherError
    }
}

func footprint() -> (current: UInt64, peak: UInt64) {
    var info = task_vm_info_data_t()
    var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
    _ = withUnsafeMutablePointer(to: &info) {
        $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
            task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
        }
    }
    return (info.phys_footprint, UInt64(max(0, info.ledger_phys_footprint_peak)))
}

/// NTFSTime conversions (in a child: overflow used to trap).
func timeChecks() -> Int32 {
    var bad: [String] = []
    func ts(_ s: Int, _ ns: Int = 0) -> timespec { timespec(tv_sec: s, tv_nsec: ns) }
    // Round trips, including before 1970 (NTFS counts from 1601).
    for (s, ns) in [(0, 0), (1_000_000_000, 123_456_700), (-315_619_200, 0), (-1, 999_999_900),
                    (-11_644_473_600, 0), (-2_208_988_800, 500)] {
        let back = NTFSTime.toTimespec(NTFSTime.from(ts(s, ns)))
        if back.tv_sec != s || back.tv_nsec != ns { bad.append("\(s).\(ns) -> \(back.tv_sec).\(back.tv_nsec)") }
    }
    if NTFSTime.from(ts(0)) != 116_444_736_000_000_000 { bad.append("epoch") }
    if NTFSTime.toTimespec(0).tv_sec != -11_644_473_600 { bad.append("0 is 1601-01-01") }
    // Absurd values saturate instead of trapping and never leave the FILETIME range.
    for s in [10_000_000_000_000, 1_833_030_000_000, Int.max, Int.min, -20_000_000_000] {
        let v = NTFSTime.from(ts(s))
        if v > UInt64(Int64.max) { bad.append("from(\(s)) = \(v) is past FILETIME") }
    }
    _ = NTFSTime.toTimespec(UInt64.max)
    _ = NTFSTime.toTimespec(UInt64(Int64.max))
    // Setting times: values Windows can't represent are rejected (EINVAL), not stored.
    for s in [10_000_000_000_000, 1_833_030_000_000, Int.max, Int.min, -20_000_000_000] {
        do { _ = try NTFSTime.validated(ts(s)); bad.append("validated(\(s)) accepted") }
        catch let e as NTFSError { if e.errno != EINVAL { bad.append("validated(\(s)) errno \(e.errno)") } }
        catch { bad.append("validated(\(s)): \(error)") }
    }
    for s in [-315_619_200, 0, 1_700_000_000, -11_644_473_600] where (try? NTFSTime.validated(ts(s))) != NTFSTime.from(ts(s)) {
        bad.append("validated(\(s)) rejected")
    }
    if bad.isEmpty { return ChildExit.ok }
    print(bad.joined(separator: "; "))
    return ChildExit.failed
}

// MARK: - Raw image editing

/// Raw access to MFT records and other bytes of an image file (for planting damage).
final class RawImage {
    let path: String
    let fd: Int32
    let clusterSize: Int
    let recordSize: Int
    let totalClusters: UInt64
    let mftRuns: [Run]

    init(_ path: String) throws {
        self.path = path
        let v = try NTFSVolume(device: try FileDevice(path: path, writable: false))
        clusterSize = v.clusterSize
        recordSize = v.recordSize
        totalClusters = v.boot.totalClusters
        mftRuns = try v.file(MFTRef.mft).data!.runs
        fd = open(path, O_RDWR)
        guard fd >= 0 else { throw TestFailure(description: "open \(path)") }
    }
    deinit { close(fd) }

    func read(_ offset: UInt64, _ count: Int) -> [UInt8] {
        var b = [UInt8](repeating: 0, count: count)
        _ = b.withUnsafeMutableBytes { pread(fd, $0.baseAddress!, count, off_t(offset)) }
        return b
    }
    func write(_ offset: UInt64, _ b: [UInt8]) {
        _ = b.withUnsafeBytes { pwrite(fd, $0.baseAddress!, b.count, off_t(offset)) }
    }

    func recordOffset(_ n: UInt64) throws -> UInt64 {
        let byte = n * UInt64(recordSize)
        let vcn = Int64(byte / UInt64(clusterSize))
        guard let r = mftRuns.first(where: { $0.vcn <= vcn && vcn < $0.vcn + $0.length }), let lcn = r.lcn else {
            throw TestFailure(description: "record \(n) not mapped")
        }
        return UInt64(lcn + vcn - r.vcn) * UInt64(clusterSize) + byte % UInt64(clusterSize)
    }

    /// Reads a record with the fixups undone, edits it, and writes it back protected.
    func editRecord(_ n: UInt64, _ body: (inout [UInt8]) throws -> Void) throws {
        let at = try recordOffset(n)
        var b = read(at, recordSize)
        let usaOfs = Int(b.le16(4)), usaCount = Int(b.le16(6))
        for i in 1..<usaCount { b.setLE16(i * 512 - 2, b.le16(usaOfs + 2 * i)) }
        try body(&b)
        let usn = b.le16(usaOfs)
        for i in 1..<usaCount {
            b.setLE16(usaOfs + 2 * i, b.le16(i * 512 - 2))
            b.setLE16(i * 512 - 2, usn)
        }
        write(at, b)
    }

    /// Offset of the first attribute of `type` (unnamed unless `named`) in a record buffer.
    static func findAttribute(_ b: [UInt8], _ type: UInt32, named: Bool = false) -> Int? {
        var p = Int(b.le16(0x14))
        while p + 8 <= b.count {
            let t = b.le32(p)
            if t == 0xFFFF_FFFF { return nil }
            if t == type && (b[p + 9] != 0) == named { return p }
            p += Int(b.le32(p + 4))
        }
        return nil
    }

    /// Replaces the attribute record at `at` (old length from its header) with `new`.
    static func replaceAttribute(_ b: inout [UInt8], at: Int, with new: [UInt8]) throws {
        let oldLen = Int(b.le32(at + 4))
        let inUse = Int(b.le32(0x18))
        let newInUse = inUse - oldLen + new.count
        guard newInUse <= Int(b.le32(0x1C)) else { throw TestFailure(description: "record full") }
        let tail = Array(b[(at + oldLen)..<inUse])
        var out = Array(b[0..<at]) + new + tail
        out += [UInt8](repeating: 0, count: b.count - out.count)
        b = out
        b.setLE32(0x18, UInt32(newInUse))
    }

    /// Inserts a resident attribute (kept in type order).
    static func insertResident(_ b: inout [UInt8], type: UInt32, value: [UInt8]) throws {
        let len = (0x18 + value.count + 7) / 8 * 8
        var a = [UInt8](repeating: 0, count: len)
        a.setLE32(0, type)
        a.setLE32(4, UInt32(len))
        a.setLE16(10, 0x18)
        let instance = b.le16(0x28)
        b.setLE16(0x28, instance &+ 1)
        a.setLE16(14, instance)
        a.setLE32(0x10, UInt32(value.count))
        a.setLE16(0x14, 0x18)
        a.replaceSubrange(0x18..<0x18 + value.count, with: value)
        var p = Int(b.le16(0x14))
        while b.le32(p) != 0xFFFF_FFFF && b.le32(p) <= type { p += Int(b.le32(p + 4)) }
        let inUse = Int(b.le32(0x18))
        guard inUse + len <= Int(b.le32(0x1C)) else { throw TestFailure(description: "record full") }
        let tail = Array(b[p..<inUse])
        b.replaceSubrange(p..<(p + tail.count + len), with: a + tail)
        b.setLE32(0x18, UInt32(inUse + len))
    }

    /// Replaces the mapping pairs of the non-resident attribute at `at`.
    static func setMappingPairs(_ b: inout [UInt8], at: Int, _ mp: [UInt8]) throws {
        let mpOfs = Int(b.le16(at + 0x20))
        var a = Array(b[at..<(at + mpOfs)]) + mp
        a += [UInt8](repeating: 0, count: (a.count + 7) / 8 * 8 - a.count)
        a.setLE32(4, UInt32(a.count))
        try replaceAttribute(&b, at: at, with: a)
    }
}

extension Array where Element == UInt8 {
    func le16(_ o: Int) -> UInt16 { UInt16(self[o]) | UInt16(self[o + 1]) << 8 }
    func le32(_ o: Int) -> UInt32 { UInt32(le16(o)) | UInt32(le16(o + 2)) << 16 }
    func le64(_ o: Int) -> UInt64 { UInt64(le32(o)) | UInt64(le32(o + 4)) << 32 }
    mutating func setLE16(_ o: Int, _ v: UInt16) { self[o] = UInt8(v & 0xFF); self[o + 1] = UInt8(v >> 8) }
    mutating func setLE32(_ o: Int, _ v: UInt32) { setLE16(o, UInt16(v & 0xFFFF)); setLE16(o + 2, UInt16(v >> 16)) }
    mutating func setLE64(_ o: Int, _ v: UInt64) { setLE32(o, UInt32(v & 0xFFFF_FFFF)); setLE32(o + 4, UInt32(v >> 32)) }
}

/// Little-endian bytes of an integer (`count` bytes).
func leBytes(_ v: Int64, _ count: Int) -> [UInt8] { (0..<count).map { UInt8(truncatingIfNeeded: v >> (8 * $0)) } }

// MARK: - Fixtures

/// A volume with /d (300 files, so it has index blocks), /big.bin (100 KB), /a.txt.
func makeTreeImage(_ name: String) throws -> String {
    let path = try makeImage(name, size: 64 << 20)
    let v = try NTFSVolume(device: try FileDevice(path: path, writable: true))
    let d = try v.create(in: MFTRef.root, name: "d", directory: true)
    for i in 0..<300 { _ = try v.create(in: d.record, name: String(format: "file-with-a-longish-name-%04d.txt", i), directory: false) }
    let big = try v.create(in: MFTRef.root, name: "big.bin", directory: false)
    try v.write(record: big.record, offset: 0, bytes: (0..<100_000).map { UInt8(truncatingIfNeeded: $0 &* 7) })
    let a = try v.create(in: MFTRef.root, name: "a.txt", directory: false)
    try v.write(record: a.record, offset: 0, bytes: Array("hello".utf8))
    try v.finishWriting()
    return path
}

/// A copy of `base` to damage.
func copyImage(_ base: String, _ name: String) throws -> String {
    let path = workDir.appendingPathComponent(name + ".img").path
    try? FileManager.default.removeItem(atPath: path)
    try FileManager.default.copyItem(atPath: base, toPath: path)
    return path
}

func record(of path: String, in image: String) throws -> UInt64 {
    try NTFSVolume(device: try FileDevice(path: image, writable: false)).resolve(path).record
}

/// Reparse point data with `tag` (contents only need to be plausible here).
func reparseValue(_ tag: UInt32, _ data: [UInt8] = [UInt8](repeating: 0, count: 16)) -> [UInt8] {
    var v = [UInt8](repeating: 0, count: 8)
    v.setLE32(0, tag)
    v.setLE16(4, UInt16(data.count))
    return v + data
}

/// Gives a file or directory a $REPARSE_POINT attribute.
func addReparsePoint(_ image: String, _ path: String, tag: UInt32) throws {
    let n = try record(of: path, in: image)
    let raw = try RawImage(image)
    try raw.editRecord(n) { try RawImage.insertResident(&$0, type: 0xC0, value: reparseValue(tag)) }
    // Windows lists every reparse point in $Extend\$Reparse:$R (the check verifies it).
    let v = try NTFSVolume(device: try FileDevice(path: image, writable: true))
    try v.addToReparseIndex(record: n)
    try v.finishWriting()
}

func errnoOf(_ body: () throws -> Void) -> Int32? {
    do { try body(); return nil } catch let e as NTFSError { return e.errno } catch { return -1 }
}

// MARK: - Scenarios

let robustnessScenarios: [Scenario] = [
    // #8: damaged directory indexes must give an error, never a trap.
    Scenario(name: "corrupt_index_structures") {
        let base = try makeTreeImage("idx_base")
        let dir = try record(of: "/d", in: base)
        func rootPatch(_ name: String, _ body: @escaping (inout [UInt8], Int) -> Void) throws {
            let img = try copyImage(base, name)
            try RawImage(img).editRecord(dir) { b in
                let a = RawImage.findAttribute(b, 0x90, named: true)!
                body(&b, a + Int(b.le16(a + 0x14)))      // value offset
            }
            for op in [["list", img, "/d"], ["lookup", img, "/d", "zzz"], ["walk", img]] {
                try expectChild(op, [ChildExit.ok, ChildExit.ntfsError], "\(name) \(op[0])")
            }
        }
        // The root's last entry points at the top index block.
        func lastEntry(_ b: [UInt8], _ v: Int) -> Int {
            var p = v + 0x10 + Int(b.le32(v + 0x10))
            while b.le16(p + 12) & 2 == 0 { p += Int(b.le16(p + 8)) }
            return p
        }
        try rootPatch("idx_negative_vcn") { b, v in let e = lastEntry(b, v); b.setLE64(e + Int(b.le16(e + 8)) - 8, UInt64(bitPattern: -2)) }
        try rootPatch("idx_huge_vcn") { b, v in let e = lastEntry(b, v); b.setLE64(e + Int(b.le16(e + 8)) - 8, 1 << 62) }
        try rootPatch("idx_vcn_past_allocation") { b, v in let e = lastEntry(b, v); b.setLE64(e + Int(b.le16(e + 8)) - 8, 4096) }
        try rootPatch("idx_block_size_zero") { b, v in b.setLE32(v + 8, 0) }
        try rootPatch("idx_block_size_odd") { b, v in b.setLE32(v + 8, 100) }
        try rootPatch("idx_root_length") { b, v in
            let e = lastEntry(b, v)
            b.setLE16(e + 12, b.le16(e + 12) & ~2)
            b.setLE32(v + 0x14, 0x7000)
        }
        // An INDX block whose header points past the block.
        let img = try copyImage(base, "idx_block_header")
        let alloc = try NTFSVolume(device: try FileDevice(path: img, writable: false)).file(dir).attribute(.indexAllocation, name: Array("$I30".utf16))!
        let raw = try RawImage(img)
        let blockAt = UInt64(alloc.runs[0].lcn!) * UInt64(raw.clusterSize)
        var hdr = raw.read(blockAt + 0x18, 8)
        hdr.setLE32(0, 0x7000); hdr.setLE32(4, 0x8000)
        raw.write(blockAt + 0x18, hdr)
        for op in [["list", img, "/d"], ["walk", img]] {
            try expectChild(op, [ChildExit.ok, ChildExit.ntfsError], "idx_block_header \(op[0])")
        }
        return [base]
    },

    // #9: mapping pairs with overflowing or out-of-volume LCNs/VCNs, and absurd boot sectors.
    Scenario(name: "corrupt_runlists_and_boot") {
        let base = try makeTreeImage("runs_base")
        let big = try record(of: "/big.bin", in: base)
        let total = Int64(try RawImage(base).totalClusters)
        func runPatch(_ name: String, _ mp: [UInt8], expectError: Bool = true) throws {
            let img = try copyImage(base, name)
            try RawImage(img).editRecord(big) { b in
                try RawImage.setMappingPairs(&b, at: RawImage.findAttribute(b, 0x80)!, mp)
            }
            try expectChild(["read", img, "/big.bin"], expectError ? [ChildExit.ntfsError] : [ChildExit.ok, ChildExit.ntfsError], "\(name) read")
            try expectChild(["walk", img], [ChildExit.ok], "\(name) walk")
        }
        try runPatch("run_lcn_2_52", [0x81, 25] + leBytes(1 << 52, 8) + [0])
        try runPatch("run_lcn_overflow", [0x81, 1] + leBytes(Int64.max - 5, 8) + [0x11, 24, 100, 0])
        try runPatch("run_lcn_past_volume", [0x41, 25] + leBytes(total + 10, 4) + [0])
        try runPatch("run_lcn_negative", [0x21, 25, 0x00, 0x01, 0x21, 1] + leBytes(-0x200, 2) + [0])
        try runPatch("run_vcn_overflow", [0x08] + leBytes(Int64.max - 0x10, 8) + [0x01, 0x40, 0])
        try runPatch("run_length_past_vcn_limit", [0x08] + leBytes(Int64.max / 2, 8) + [0])

        // Compression unit that makes the unit size zero.
        let cu = try copyImage(base, "compression_unit")
        try RawImage(cu).editRecord(big) { b in
            let a = RawImage.findAttribute(b, 0x80)!
            b.setLE16(a + 12, b.le16(a + 12) | 1)
            b[a + 0x22] = 200
        }
        try expectChild(["read", cu, "/big.bin"], [ChildExit.ntfsError], "compression unit read")

        // Boot sectors with absurd geometry.
        func bootPatch(_ name: String, _ body: (inout [UInt8]) -> Void) throws {
            let img = try copyImage(base, name)
            let raw = try RawImage(img)
            var b = raw.read(0, 512)
            body(&b)
            raw.write(0, b)
            try expectChild(["open", img], [ChildExit.ntfsError], "\(name) open")
        }
        try bootPatch("boot_total_sectors") { $0.setLE64(0x28, 0x7FFF_FFFF_FFFF_FFFF) }
        try bootPatch("boot_mft_lcn") { $0.setLE64(0x30, 1 << 52) }
        try bootPatch("boot_mftmirr_lcn") { $0.setLE64(0x38, 1 << 60) }
        try bootPatch("boot_record_size") { $0[0x40] = 0x80 }
        try bootPatch("boot_index_size") { $0[0x44] = 0x80 }
        try bootPatch("boot_cluster_size") { $0[0x0D] = 0x81 }
        return [base]
    },

    // #9 (attribute and metadata sizes): short $STANDARD_INFORMATION, short $Bitmap, tiny
    // $LogFile, a huge $UpCase size.
    Scenario(name: "corrupt_attribute_sizes") {
        let base = try makeTreeImage("attr_base")
        let a = try record(of: "/a.txt", in: base)
        let si = try copyImage(base, "short_si")
        try RawImage(si).editRecord(a) { b in b.setLE32(RawImage.findAttribute(b, 0x10)! + 0x10, 8) }
        try expectChild(["stat", si, "/a.txt"], [ChildExit.ok, ChildExit.ntfsError], "short $STANDARD_INFORMATION")
        try expectChild(["walk", si], [ChildExit.ok], "short $STANDARD_INFORMATION walk")

        func dataSize(_ name: String, record: UInt64, _ size: UInt64) throws -> String {
            let img = try copyImage(base, name)
            try RawImage(img).editRecord(record) { b in
                let p = RawImage.findAttribute(b, 0x80)!
                if b[p + 8] != 0 { b.setLE64(p + 0x30, size); b.setLE64(p + 0x38, min(size, b.le64(p + 0x38))) }
                else { b.setLE32(p + 0x10, UInt32(size)) }
            }
            return img
        }
        let bm = try dataSize("short_bitmap", record: MFTRef.bitmap, 8)
        try expectChild(["info", bm], [ChildExit.ntfsError], "short $Bitmap")
        let up = try dataSize("huge_upcase", record: MFTRef.upCase, 1 << 62)
        try expectChild(["open", up], [ChildExit.ok, ChildExit.ntfsError], "huge $UpCase")
        let log = try dataSize("tiny_logfile", record: MFTRef.logFile, 2)
        let raw = try RawImage(log)
        let logLCN = try NTFSVolume(device: try FileDevice(path: log, writable: false)).file(MFTRef.logFile).data!.runs[0].lcn!
        raw.write(UInt64(logLCN) * UInt64(raw.clusterSize), Array("RS".utf8))
        try expectChild(["rwopen", log], [ChildExit.ok], "tiny $LogFile")
        return [base]
    },

    // #18, #43: timestamps before 1970 round-trip; absurd ones neither trap nor get stored.
    Scenario(name: "timestamps_range") {
        let r = try runChild(["time"])
        try expect(!r.crashed && r.status == 0, "time conversions: \(r)")
        let path = try makeImage("times", size: 64 << 20)
        let v = try NTFSVolume(device: try FileDevice(path: path, writable: true))
        let f = try v.create(in: MFTRef.root, name: "old.txt", directory: false)
        let t1950 = NTFSTime.from(timespec(tv_sec: -631_152_000, tv_nsec: 0))
        let t1601 = NTFSTime.from(timespec(tv_sec: -11_644_473_600, tv_nsec: 100))
        try v.setTimes(record: f.record, created: t1601, modified: t1950, accessed: t1950)
        try v.finishWriting()
        let g = try NTFSVolume(device: try FileDevice(path: path, writable: false)).resolve("/old.txt")
        try expect(NTFSTime.toTimespec(g.modified).tv_sec == -631_152_000, "1950 mtime read back as \(NTFSTime.toTimespec(g.modified).tv_sec)")
        let c = NTFSTime.toTimespec(g.created)
        try expect(c.tv_sec == -11_644_473_600 && c.tv_nsec == 100, "1601 birth time read back as \(c.tv_sec).\(c.tv_nsec)")
        return [path]
    },

    // #7: WOF / dedup / dehydrated cloud files must not read as zeros or be written.
    Scenario(name: "reparse_placeholder_files") {
        let path = try makeImage("placeholders", size: 64 << 20)
        var v = try NTFSVolume(device: try FileDevice(path: path, writable: true))
        let tags: [(String, UInt32)] = [("wof.dll", 0x8000_0017), ("dedup.vhd", 0x8000_0013), ("cloud.docx", 0x9000_101A),
                                        ("hydrated.docx", 0x9000_101A), ("hsm.dat", 0xC000_0004), ("sync.dat", 0x8000_001E)]
        for (name, _) in tags {
            let f = try v.create(in: MFTRef.root, name: name, directory: false)
            try v.write(record: f.record, offset: 0, bytes: [UInt8](repeating: 0x5A, count: 20000))
        }
        try v.setFileAttributes(record: try v.resolve("/cloud.docx").record, set: 0x0040_0000, clear: 0)   // RECALL_ON_DATA_ACCESS
        try v.finishWriting()
        for (name, tag) in tags { try addReparsePoint(path, "/" + name, tag: tag) }
        v = try NTFSVolume(device: try FileDevice(path: path, writable: true))
        for (name, _) in tags {
            let f = try v.resolve("/" + name)
            let readErr = errnoOf { _ = try v.read(f.data!, offset: 0, count: 4096) }
            if name == "hydrated.docx" {
                try expect(readErr == nil, "\(name): fully present cloud file not readable (\(readErr ?? 0))")
            } else {
                try expect(readErr == EIO, "\(name): read gave \(readErr.map(String.init) ?? "data") instead of EIO")
            }
            let w = errnoOf { try v.write(record: f.record, offset: 0, bytes: [1, 2, 3]) }
            try expect(w == EPERM, "\(name): write gave \(w.map(String.init) ?? "success")")
            let t = errnoOf { try v.truncate(record: f.record, size: 10) }
            try expect(t == EPERM, "\(name): truncate gave \(t.map(String.init) ?? "success")")
        }
        try v.finishWriting()
        return [path]
    },

    // #10: nothing may be created in or moved into a junction / directory symlink.
    Scenario(name: "reparse_directories") {
        let path = try makeImage("junctions", size: 64 << 20)
        var v = try NTFSVolume(device: try FileDevice(path: path, writable: true))
        for name in ["junction", "dirlink", "onedrive", "other"] { _ = try v.create(in: MFTRef.root, name: name, directory: true) }
        _ = try v.create(in: MFTRef.root, name: "doc.txt", directory: false)
        try v.finishWriting()
        try addReparsePoint(path, "/junction", tag: 0xA000_0003)
        try addReparsePoint(path, "/dirlink", tag: 0xA000_000C)
        try addReparsePoint(path, "/onedrive", tag: 0x9000_601A)
        v = try NTFSVolume(device: try FileDevice(path: path, writable: true))
        for dir in ["junction", "dirlink"] {
            let d = try v.resolve("/" + dir)
            for isDir in [false, true] {
                let e = errnoOf { _ = try v.create(in: d.record, name: "saved-from-mac", directory: isDir) }
                try expect(e == EPERM, "create in \(dir) gave \(e.map(String.init) ?? "success")")
            }
            let m = errnoOf { try v.rename(from: MFTRef.root, name: "doc.txt", to: d.record, newName: "doc.txt", replace: false) }
            try expect(m == EPERM, "rename into \(dir) gave \(m.map(String.init) ?? "success")")
            try expect(try v.list(d).isEmpty, "\(dir) is not empty")
        }
        // Cloud-files folders keep their real children: creating there works.
        let od = try v.resolve("/onedrive")
        _ = try v.create(in: od.record, name: "new.txt", directory: false)
        try v.rename(from: MFTRef.root, name: "doc.txt", to: od.record, newName: "doc.txt", replace: false)
        try v.finishWriting()
        return [path]
    },

    // #12 (correctness of the compact check): cross-linked clusters and clusters missing from
    // $Bitmap are still reported with the records that own them.
    Scenario(name: "check_reports_cluster_problems") {
        let base = try makeTreeImage("check_base")
        let img = try copyImage(base, "check_crosslink")
        let v = try NTFSVolume(device: try FileDevice(path: img, writable: false))
        let big = try v.resolve("/big.bin").record
        let log = try v.file(MFTRef.logFile).data!.runs[0]
        let bmLCN = try v.file(MFTRef.bitmap).data!.runs[0].lcn!
        let raw = try RawImage(img)
        // big.bin now claims $LogFile's first 25 clusters; its own 25 are left marked but unowned.
        try raw.editRecord(big) { b in
            try RawImage.setMappingPairs(&b, at: RawImage.findAttribute(b, 0x80)!, [0x41, 25] + leBytes(log.lcn!, 4) + [0])
        }
        // The last $LogFile cluster loses its $Bitmap bit.
        let lost = log.lcn! + log.length - 1
        let at = UInt64(bmLCN) * UInt64(raw.clusterSize) + UInt64(lost / 8)
        raw.write(at, [raw.read(at, 1)[0] & ~UInt8(1 << (lost % 8))])
        let problems = try NTFSVolume(device: try FileDevice(path: img, writable: false)).check()
        let all = problems.joined(separator: "\n")
        try expect(problems.contains("cluster \(log.lcn!) used by records 2 and \(big)"), "no cross-link report: \(all)")
        try expect(problems.contains("… 25 clusters used by more than one record"), "no cross-link count: \(all)")
        try expect(problems.contains("cluster \(lost) used by 2 but free in $Bitmap"), "no missing-bit report: \(all)")
        try expect(problems.contains("25 clusters marked used but owned by nothing"), "no leak report: \(all)")
        return [base]
    },

    // #12: the full check uses about a bit per cluster, not 4 bytes.
    Scenario(name: "check_memory") {
        // 2 GB with 512-byte clusters: 4M clusters (16 MB at 4 bytes a cluster).
        let path = try makeImage("checkmem", size: 2 << 30, options: .init(clusterSize: 512))
        let r = try runChild(["checkmem", path])
        guard !r.crashed, r.status == 0, let bytes = Int64(r.output.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            throw TestFailure(description: "checkmem: \(r)")
        }
        try expect(bytes < 6 << 20, "check peak grew by \(bytes >> 20) MB for 4M clusters")
        return [path]
    },
]
