import Foundation

// Little-endian access to byte arrays (all NTFS on-disk integers are little-endian).
extension Array where Element == UInt8 {
    @inline(__always) func u8(_ o: Int) -> UInt8 { self[o] }
    @inline(__always) func u16(_ o: Int) -> UInt16 { UInt16(self[o]) | UInt16(self[o + 1]) << 8 }
    @inline(__always) func u32(_ o: Int) -> UInt32 {
        UInt32(self[o]) | UInt32(self[o + 1]) << 8 | UInt32(self[o + 2]) << 16 | UInt32(self[o + 3]) << 24
    }
    @inline(__always) func u64(_ o: Int) -> UInt64 { UInt64(u32(o)) | UInt64(u32(o + 4)) << 32 }
    @inline(__always) func i8(_ o: Int) -> Int8 { Int8(bitPattern: self[o]) }

    @inline(__always) mutating func put16(_ o: Int, _ v: UInt16) {
        self[o] = UInt8(v & 0xFF); self[o + 1] = UInt8(v >> 8)
    }
    @inline(__always) mutating func put32(_ o: Int, _ v: UInt32) {
        for i in 0..<4 { self[o + i] = UInt8((v >> (8 * UInt32(i))) & 0xFF) }
    }
    @inline(__always) mutating func put64(_ o: Int, _ v: UInt64) {
        for i in 0..<8 { self[o + i] = UInt8((v >> (8 * UInt64(i))) & 0xFF) }
    }

    /// UTF-16LE code units at `o`.
    func utf16(_ o: Int, count: Int) -> [UInt16] {
        (0..<count).map { u16(o + 2 * $0) }
    }

    static func zeros(_ n: Int) -> [UInt8] { [UInt8](repeating: 0, count: n) }
}

extension String {
    init(utf16Units: [UInt16]) {
        self = String(decoding: utf16Units, as: UTF16.self)
    }
    var utf16Units: [UInt16] { Array(self.utf16) }
}

/// NTFS timestamps: 100 ns intervals since 1601-01-01 UTC.
public enum NTFSTime {
    static let unixEpochOffset: UInt64 = 116_444_736_000_000_000

    /// Largest valid NTFS time (Windows FILETIME is a signed 64-bit count).
    static let maxTime = UInt64(Int64.max)
    /// Seconds from 1601-01-01 to 1970-01-01.
    static let epochSeconds = Int64(unixEpochOffset / 10_000_000)

    /// Converts an NTFS time to a Unix timespec. Times before 1970 give a negative tv_sec (0 is
    /// 1601-01-01); values past the FILETIME range are treated as the largest valid time.
    public static func toTimespec(_ t: UInt64) -> timespec {
        let ticks = Int64(min(t, maxTime))
        // ticks ≥ 0, so this is a floor division and tv_nsec stays in 0..<10^9.
        let sec = ticks / 10_000_000 - epochSeconds, rem = ticks % 10_000_000
        return timespec(tv_sec: Int(sec), tv_nsec: Int(rem) * 100)
    }

    /// The NTFS time for a Unix timespec, saturated to the representable range (1601 … 30828).
    public static func from(_ ts: timespec) -> UInt64 {
        (try? convert(ts)) ?? (ts.tv_sec < 0 ? 0 : maxTime)
    }

    /// The NTFS time for a Unix timespec; times NTFS can't represent (before 1601 or past the
    /// FILETIME range) are rejected with EINVAL instead of being stored as something else.
    public static func validated(_ ts: timespec) throws -> UInt64 {
        try convert(ts)
    }

    private static func convert(_ ts: timespec) throws -> UInt64 {
        // Whole seconds since 1601, then 100 ns ticks; every step is overflow-checked.
        let (sec1601, o1) = Int64(ts.tv_sec).addingReportingOverflow(epochSeconds)
        let nsec = Int64(min(max(0, ts.tv_nsec), 999_999_999))
        guard !o1 else { throw NTFSError.invalidArgument("time outside the NTFS range") }
        guard sec1601 >= 0 else { throw NTFSError.invalidArgument("time before 1601") }
        let (ticks, o2) = sec1601.multipliedReportingOverflow(by: 10_000_000)
        let (total, o3) = ticks.addingReportingOverflow(nsec / 100)
        guard !o2, !o3 else { throw NTFSError.invalidArgument("time past the NTFS range") }
        return UInt64(total)
    }

    public static func now() -> UInt64 {
        var ts = timespec()
        clock_gettime(CLOCK_REALTIME, &ts)
        return from(ts)
    }

    public static func toDate(_ t: UInt64) -> Date {
        let ts = toTimespec(t)
        return Date(timeIntervalSince1970: Double(ts.tv_sec) + Double(ts.tv_nsec) / 1e9)
    }
}
