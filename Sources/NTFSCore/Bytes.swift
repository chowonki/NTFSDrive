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

    public static func toTimespec(_ t: UInt64) -> timespec {
        if t < unixEpochOffset { return timespec(tv_sec: 0, tv_nsec: 0) }
        let d = t - unixEpochOffset
        return timespec(tv_sec: Int(d / 10_000_000), tv_nsec: Int(d % 10_000_000) * 100)
    }

    public static func from(_ ts: timespec) -> UInt64 {
        let sec = max(0, ts.tv_sec)
        return UInt64(sec) * 10_000_000 + UInt64(max(0, ts.tv_nsec)) / 100 + unixEpochOffset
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
