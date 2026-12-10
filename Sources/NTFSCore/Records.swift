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

    static func nonResident(type: UInt32, name: [UInt16], runs: [Run], lowestVCN: Int64, highestVCN: Int64,
                            allocatedSize: UInt64, dataSize: UInt64, initializedSize: UInt64,
                            instance: UInt16, flags: UInt16 = 0) -> [UInt8] {
        let nameOfs = 0x40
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
        b[0x22] = 0
        b.put64(0x28, allocatedSize)
        b.put64(0x30, dataSize)
        b.put64(0x38, initializedSize)
        for (i, c) in name.enumerated() { b.put16(nameOfs + 2 * i, c) }
        b.replaceSubrange(mpOfs..<mpOfs + mp.count, with: mp)
        return b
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

    mutating func nextInstance() -> UInt16 {
        let i = b.u16(0x28)
        b.put16(0x28, i &+ 1)
        return i
    }

    /// Offset of the end marker (0xFFFFFFFF).
    var endOffset: Int {
        var p = Int(b.u16(0x14))
        while p + 8 <= bytesInUse, b.u32(p) != AttrType.end.rawValue { p += Int(b.u32(p + 4)) }
        return p
    }

    /// Replaces `oldLength` bytes at `offset` with `bytes` (shifting the rest of the record).
    mutating func replace(at offset: Int, oldLength: Int, with bytes: [UInt8]) throws {
        let delta = bytes.count - oldLength
        guard bytesInUse + delta <= bytesAllocated else { throw NTFSError.noSpace }
        let tailStart = offset + oldLength
        let tail = Array(b[tailStart..<bytesInUse])
        var nb = Array(b[0..<offset]) + bytes + tail
        if nb.count < b.count { nb += [UInt8](repeating: 0, count: b.count - nb.count) }
        b = Array(nb[0..<b.count])
        b.put32(0x18, UInt32(bytesInUse + delta))
    }

    /// Inserts an attribute keeping attributes sorted by (type, name). Returns its offset.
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
            if t == type {
                let n = b.utf16(p + Int(b.u16(p + 10)), count: Int(b[p + 9]))
                if n.lexicographicallyPrecedes(name) == false && n != name { break }
            }
            p += Int(b.u32(p + 4))
        }
        try replace(at: p, oldLength: 0, with: attr)
        return p
    }

    mutating func remove(at offset: Int) throws {
        let len = Int(b.u32(offset + 4))
        try replace(at: offset, oldLength: len, with: [])
    }

    /// Finds an attribute record by type/name (first fragment).
    func find(_ type: UInt32, name: [UInt16] = []) -> Int? {
        var p = Int(b.u16(0x14))
        while p + 8 <= bytesInUse {
            let t = b.u32(p)
            if t == AttrType.end.rawValue { return nil }
            if t == type, b.utf16(p + Int(b.u16(p + 10)), count: Int(b[p + 9])) == name { return p }
            p += Int(b.u32(p + 4))
        }
        return nil
    }

    func all(_ type: UInt32) -> [Int] {
        var out: [Int] = []
        var p = Int(b.u16(0x14))
        while p + 8 <= bytesInUse {
            let t = b.u32(p)
            if t == AttrType.end.rawValue { break }
            if t == type { out.append(p) }
            p += Int(b.u32(p + 4))
        }
        return out
    }

    /// The value of a resident attribute record at `p`.
    func residentValue(at p: Int) -> [UInt8] {
        let vLen = Int(b.u32(p + 0x10)), vOfs = Int(b.u16(p + 0x14))
        return Array(b[(p + vOfs)..<(p + vOfs + vLen)])
    }

    /// Replaces the value of a resident attribute (resizing it).
    mutating func setResidentValue(at p: Int, _ value: [UInt8]) throws {
        let vOfs = Int(b.u16(p + 0x14))
        let oldLen = Int(b.u32(p + 4))
        var attr = Array(b[p..<p + vOfs])
        let newLen = align8(vOfs + value.count)
        attr += value + [UInt8](repeating: 0, count: newLen - vOfs - value.count)
        attr.put32(4, UInt32(newLen))
        attr.put32(0x10, UInt32(value.count))
        try replace(at: p, oldLength: oldLen, with: attr)
    }

    /// Writes the value bytes of a resident attribute in place (same length).
    mutating func patchResident(at p: Int, valueOffset: Int, _ bytes: [UInt8]) {
        let vOfs = Int(b.u16(p + 0x14))
        b.replaceSubrange((p + vOfs + valueOffset)..<(p + vOfs + valueOffset + bytes.count), with: bytes)
    }

    var record: MFTRecord { MFTRecord(number: number, bytes: b) }
}
