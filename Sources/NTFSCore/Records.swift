import Foundation

@inline(__always) func align8(_ n: Int) -> Int { (n + 7) & ~7 }

/// Encoders for attribute records.
enum AttrEncode {
    static func resident(type: AttrType, name: [UInt16] = [], value: [UInt8], indexed: Bool = false,
                         instance: UInt16, flags: UInt16 = 0) -> [UInt8] {
        let nameOfs = 0x18
        let valueOfs = align8(nameOfs + 2 * name.count)
        let len = align8(valueOfs + value.count)
        var b = [UInt8].zeros(len)
        b.put32(0, type.rawValue)
        b.put32(4, UInt32(len))
        b[8] = 0
        b[9] = UInt8(name.count)
        b.put16(10, UInt16(nameOfs))
        b.put16(12, flags)
        b.put16(14, instance)
        b.put32(0x10, UInt32(value.count))
        b.put16(0x14, UInt16(valueOfs))
        b[0x16] = indexed ? 1 : 0
        for (i, c) in name.enumerated() { b.put16(nameOfs + 2 * i, c) }
        b.replaceSubrange(valueOfs..<valueOfs + value.count, with: value)
        return b
    }

    /// A non-resident attribute record. With `compressedSize` (compressed and sparse attributes)
    /// the header is the 0x48-byte form whose field at 0x40 holds the bytes actually allocated
    /// (Windows reads it as TotalAllocated in the fragment with lowest VCN 0; other fragments
    /// carry the same header with 0 there, as Windows and ntfs-3g write them).
    static func nonResident(type: UInt32, name: [UInt16], runs: [Run], lowestVCN: Int64, highestVCN: Int64,
                            allocatedSize: UInt64, dataSize: UInt64, initializedSize: UInt64,
                            instance: UInt16, flags: UInt16 = 0, compressedSize: UInt64? = nil,
                            compressionUnit: Int = 0) -> [UInt8] {
        let nameOfs = compressedSize == nil ? 0x40 : 0x48
        let mpOfs = align8(nameOfs + 2 * name.count)
        let mp = Runlist.encode(runs)
        let len = align8(mpOfs + mp.count)
        var b = [UInt8].zeros(len)
        b.put32(0, type)
        b.put32(4, UInt32(len))
        b[8] = 1
        b[9] = UInt8(name.count)
        b.put16(10, UInt16(nameOfs))
        b.put16(12, flags)
        b.put16(14, instance)
        b.put64(0x10, UInt64(bitPattern: lowestVCN))
        b.put64(0x18, UInt64(bitPattern: highestVCN))
        b.put16(0x20, UInt16(mpOfs))
        b[0x22] = UInt8(truncatingIfNeeded: compressionUnit)
        b.put64(0x28, allocatedSize)
        b.put64(0x30, dataSize)
        b.put64(0x38, initializedSize)
        if let c = compressedSize { b.put64(0x40, c) }
        for (i, c) in name.enumerated() { b.put16(nameOfs + 2 * i, c) }
        b.replaceSubrange(mpOfs..<mpOfs + mp.count, with: mp)
        return b
    }
}

/// Name order of attributes of one type within a record (and in an attribute list): NTFS
/// collation, case-insensitive through the standard $UpCase table, then case-sensitive.
enum AttrCollation {
    static let upcase: [UInt16] = {
        let b = NTFSFormatter.upcaseTable()
        var t = (0..<(b.count / 2)).map { b.u16(2 * $0) }
        if t.count < 65536 { t += (t.count..<65536).map { UInt16($0) } }
        return t
    }()

    static func compare(_ a: [UInt16], _ b: [UInt16]) -> Int {
        let n = min(a.count, b.count)
        for i in 0..<n {
            let x = upcase[Int(a[i])], y = upcase[Int(b[i])]
            if x != y { return x < y ? -1 : 1 }
        }
        if a.count != b.count { return a.count < b.count ? -1 : 1 }
        for i in 0..<n where a[i] != b[i] { return a[i] < b[i] ? -1 : 1 }
        return 0
    }
}

/// In-place editing of an MFT record buffer (fixups removed).
struct RecordEditor {
    var b: [UInt8]
    let number: UInt64

    init(_ r: MFTRecord) { b = r.bytes; number = r.number }

    var bytesInUse: Int { Int(b.u32(0x18)) }
    var bytesAllocated: Int { Int(b.u32(0x1C)) }
    var free: Int { bytesAllocated - bytesInUse }

    /// A new attribute instance number: the record's next one, skipping numbers attributes of
    /// the record still use (after the 16-bit counter wraps), since instances must be unique
    /// within a record (an attribute list tells attributes apart by them).
    mutating func nextInstance() -> UInt16 {
        let used = Set(attributeHeaders().map(\.instance))
        var i = b.u16(0x28)
        var tries = 0
        while used.contains(i), tries < 0x10000 { i &+= 1; tries += 1 }
        b.put16(0x28, i &+ 1)
        return i
    }

    /// Length of the attribute record at `p`, nil when it is damaged (too short or running past
    /// the bytes in use) — the walks below stop there instead of looping or reading out of bounds.
    func attrLength(at p: Int) -> Int? {
        guard p >= 0, bytesInUse <= b.count, p <= bytesInUse - 0x18 else { return nil }
        let len = Int(b.u32(p + 4))
        guard len >= 0x18, len % 8 == 0, p + len <= bytesInUse else { return nil }
        let nameEnd = Int(b.u16(p + 10)) + 2 * Int(b[p + 9])
        return nameEnd <= len ? len : nil
    }

    /// Offset of the end marker (0xFFFFFFFF).
    var endOffset: Int {
        var p = Int(b.u16(0x14))
        while p + 8 <= bytesInUse, b.u32(p) != AttrType.end.rawValue, let len = attrLength(at: p) { p += len }
        return p
    }

    /// Replaces `oldLength` bytes at `offset` with `bytes` (shifting the rest of the record).
    mutating func replace(at offset: Int, oldLength: Int, with bytes: [UInt8]) throws {
        guard bytesAllocated <= b.count, bytesInUse <= bytesAllocated, offset >= Int(b.u16(0x14)),
              oldLength >= 0, oldLength <= bytesInUse, offset <= bytesInUse - oldLength else {
            throw NTFSError.corrupt("attribute bounds in record \(number)")
        }
        let delta = bytes.count - oldLength
        guard bytesInUse + delta <= bytesAllocated else { throw NTFSError.noSpace }
        let tailStart = offset + oldLength
        let tail = Array(b[tailStart..<bytesInUse])
        var nb = Array(b[0..<offset]) + bytes + tail
        if nb.count < b.count { nb += [UInt8](repeating: 0, count: b.count - nb.count) }
        b = Array(nb[0..<b.count])
        b.put32(0x18, UInt32(bytesInUse + delta))
    }

    /// Inserts an attribute keeping attributes sorted by type, then name in NTFS collation
    /// (case-insensitive through $UpCase, then case-sensitive; unnamed first), the order
    /// Windows, chkdsk and ntfs-3g expect: their lookups stop at the first attribute that sorts
    /// after the name sought. Returns its offset.
    @discardableResult
    mutating func insert(_ attr: [UInt8]) throws -> Int {
        let type = attr.u32(0)
        let nameLen = Int(attr[9]), nameOfs = Int(attr.u16(10))
        let name = attr.utf16(nameOfs, count: nameLen)
        var p = Int(b.u16(0x14))
        while p + 8 <= bytesInUse {
            let t = b.u32(p)
            if t == AttrType.end.rawValue { break }
            if t > type { break }
            guard let len = attrLength(at: p) else { break }
            if t == type {
                let n = b.utf16(p + Int(b.u16(p + 10)), count: Int(b[p + 9]))
                if AttrCollation.compare(n, name) > 0 { break }
            }
            p += len
        }
        try replace(at: p, oldLength: 0, with: attr)
        return p
    }

    mutating func remove(at offset: Int) throws {
        let len = Int(b.u32(offset + 4))
        try replace(at: offset, oldLength: len, with: [])
    }

    /// Use the listed instance when an extension may also hold an unlisted copy.
    func find(_ type: UInt32, name: [UInt16] = [], instance: UInt16? = nil) -> Int? {
        var p = Int(b.u16(0x14))
        while p + 8 <= bytesInUse {
            let t = b.u32(p)
            if t == AttrType.end.rawValue { return nil }
            guard let len = attrLength(at: p) else { return nil }
            if t == type, instance == nil || instance == b.u16(p + 14),
               b.utf16(p + Int(b.u16(p + 10)), count: Int(b[p + 9])) == name { return p }
            p += len
        }
        return nil
    }

    func all(_ type: UInt32) -> [Int] {
        var out: [Int] = []
        var p = Int(b.u16(0x14))
        while p + 8 <= bytesInUse {
            let t = b.u32(p)
            if t == AttrType.end.rawValue { break }
            guard let len = attrLength(at: p) else { break }
            if t == type { out.append(p) }
            p += len
        }
        return out
    }

    /// The value of a resident attribute record at `p`.
    func residentValue(at p: Int) throws -> [UInt8] {
        Array(b[try MFTRecord.residentRange(b, at: p, limit: bytesInUse)])
    }

    /// Replaces the value of a resident attribute (resizing it).
    mutating func setResidentValue(at p: Int, _ value: [UInt8]) throws {
        let vOfs = try MFTRecord.residentRange(b, at: p, limit: bytesInUse).lowerBound - p
        let oldLen = Int(b.u32(p + 4))
        var attr = Array(b[p..<p + vOfs])
        let newLen = align8(vOfs + value.count)
        attr += value + [UInt8](repeating: 0, count: newLen - vOfs - value.count)
        attr.put32(4, UInt32(newLen))
        attr.put32(0x10, UInt32(value.count))
        try replace(at: p, oldLength: oldLen, with: attr)
    }

    /// Writes the value bytes of a resident attribute in place (same length).
    mutating func patchResident(at p: Int, valueOffset: Int, _ bytes: [UInt8]) throws {
        let range = try MFTRecord.residentRange(b, at: p, limit: bytesInUse)
        guard valueOffset >= 0, valueOffset <= range.count, bytes.count <= range.count - valueOffset else {
            throw NTFSError.corrupt("resident patch outside value in record \(number)")
        }
        let start = range.lowerBound + valueOffset
        b.replaceSubrange(start..<(start + bytes.count), with: bytes)
    }

    var record: MFTRecord { MFTRecord(number: number, bytes: b) }
}
