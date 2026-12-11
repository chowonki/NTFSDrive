import Foundation

/// LZX as WIM archives and WOF (compact /exe:lzx) store it: every chunk is compressed on its own
/// with a 32 KiB window. Differences from the LZX of cabinet files: no stream header, a block's
/// size is one bit ("32768") or that bit clear and 16 bits, and the x86 call translation is
/// always on with the fixed "file size" 12000000.
///
/// A chunk is a sequence of blocks. Verbatim (1) and aligned offset (2) blocks carry Huffman
/// codes for the main alphabet (256 literals, then 8 length headers for each offset slot) and
/// the length alphabet; their codeword lengths are sent as differences from the previous
/// block's (all 0 at the start of a chunk), themselves coded with a 20-symbol "precode".
/// Uncompressed blocks (3) hold the three recent offsets and the bytes as they are.
/// The stream is 16-bit little-endian words read from the top bit down.
public enum LZX {
    public static let windowSize = 32768
    /// Offset slots of a 32 KiB window.
    static let offsetSlots = 30
    static let mainSymbols = 256 + offsetSlots * 8
    static let lengthSymbols = 249
    static let magicFileSize: Int32 = 12_000_000

    /// The first formatted offset of an offset slot, and how many more bits give the rest.
    static let slotBase: [Int] = (0..<offsetSlots).map { s in
        s < 4 ? s : (2 + (s & 1)) << (s / 2 - 1)
    }
    static let slotExtraBits: [Int] = (0..<offsetSlots).map { s in s < 4 ? 0 : s / 2 - 1 }

    private struct Bits {
        let src: [UInt8]
        /// Where the next word is read; keeps counting past the end (zeros are read there).
        var next = 0
        /// The loaded bits, first one at the top.
        var buf: UInt64 = 0
        var left = 0

        @inline(__always) mutating func ensure(_ n: Int) {
            while left < n {
                var w: UInt64 = 0
                if next + 2 <= src.count { w = UInt64(src[next]) | UInt64(src[next + 1]) << 8 }
                else if next < src.count { w = UInt64(src[next]) }
                next += 2
                buf |= w << UInt64(48 - left)
                left += 16
            }
        }
        /// The next `n` (≤ 17) bits without using them.
        @inline(__always) mutating func peek(_ n: Int) -> UInt32 {
            ensure(n)
            return UInt32(truncatingIfNeeded: buf >> UInt64(64 - n))
        }
        @inline(__always) mutating func skip(_ n: Int) {
            buf <<= UInt64(n)
            left -= n
        }
        @inline(__always) mutating func read(_ n: Int) -> Int {
            guard n > 0 else { return 0 }
            let v = peek(n)
            skip(n)
            return Int(v)
        }
        /// Bits used so far.
        var used: Int { next * 8 - left }
        /// More bits were used than the input holds.
        var overrun: Bool { used > (src.count + 1) / 2 * 16 }
        /// Skips to the next word boundary, a whole word when already on one (the padding
        /// before an uncompressed block's data is 1 to 16 bits).
        mutating func alignSkippingPadding() {
            let u = used
            next = (u / 16 + 1) * 2
            buf = 0
            left = 0
        }
        @inline(__always) mutating func symbol(_ code: HuffmanDecoder) throws -> Int {
            let r = code.decode(peek(code.maxLen))
            guard r >= 0 else { throw NTFSError.corrupt("LZX: unused Huffman codeword") }
            skip(r & 31)
            return r >> 5
        }
    }

    /// Reads the codeword lengths `range` of an alphabet: a 20-symbol precode (4 bits each),
    /// then per length its difference from the old one modulo 17, or a run (17: 4-19 zeros,
    /// 18: 20-51 zeros, 19: 4-5 times the same difference).
    private static func readLengths(_ bits: inout Bits, _ lens: inout [UInt8], _ range: Range<Int>) throws {
        var pre = [UInt8](repeating: 0, count: 20)
        for i in 0..<20 { pre[i] = UInt8(bits.read(4)) }
        let precode = try HuffmanDecoder(lengths: pre, maxLen: 15)
        var i = range.lowerBound
        while i < range.upperBound {
            let sym = try bits.symbol(precode)
            var run = 1
            var value: Int
            switch sym {
            case 17: run = 4 + bits.read(4); value = 0
            case 18: run = 20 + bits.read(5); value = 0
            case 19:
                run = 4 + bits.read(1)
                let d = try bits.symbol(precode)
                guard d <= 16 else { throw NTFSError.corrupt("LZX: codeword length run") }
                value = Int(lens[i]) - d
                if value < 0 { value += 17 }
            default:
                value = Int(lens[i]) - sym
                if value < 0 { value += 17 }
            }
            // A run may reach past the alphabet; the excess is dropped.
            let end = min(i + run, range.upperBound)
            while i < end { lens[i] = UInt8(value); i += 1 }
            if bits.overrun { throw NTFSError.corrupt("LZX: chunk ends early") }
        }
    }

    /// Decompresses one chunk to exactly `outputSize` (≤ 32768) bytes. Damaged input throws
    /// `NTFSError.corrupt`.
    public static func decompress(_ src: [UInt8], outputSize: Int) throws -> [UInt8] {
        guard outputSize >= 0, outputSize <= windowSize else { throw NTFSError.corrupt("LZX chunk of \(outputSize) bytes") }
        var bits = Bits(src: src)
        var mainLens = [UInt8](repeating: 0, count: mainSymbols)
        var lenLens = [UInt8](repeating: 0, count: lengthSymbols)
        var r0 = 1, r1 = 1, r2 = 1
        var out = [UInt8](repeating: 0, count: outputSize)
        var op = 0
        while op < outputSize {
            let type = bits.read(3)
            let size = bits.read(1) == 1 ? 32768 : bits.read(16)
            guard size >= 1, size <= outputSize - op else { throw NTFSError.corrupt("LZX: block of \(size) bytes") }
            let blockEnd = op + size
            switch type {
            case 1, 2:
                var aligned: HuffmanDecoder? = nil
                if type == 2 {
                    var a = [UInt8](repeating: 0, count: 8)
                    for i in 0..<8 { a[i] = UInt8(bits.read(3)) }
                    aligned = try HuffmanDecoder(lengths: a, maxLen: 7)
                }
                try readLengths(&bits, &mainLens, 0..<256)
                try readLengths(&bits, &mainLens, 256..<mainSymbols)
                let main = try HuffmanDecoder(lengths: mainLens, maxLen: 16)
                try readLengths(&bits, &lenLens, 0..<lengthSymbols)
                let lengths = try HuffmanDecoder(lengths: lenLens, maxLen: 16)
                while op < blockEnd {
                    let sym = try bits.symbol(main)
                    if sym < 256 {
                        out[op] = UInt8(sym)
                        op += 1
                        continue
                    }
                    var length = (sym - 256) & 7
                    let slot = (sym - 256) >> 3
                    if length == 7 { length += try bits.symbol(lengths) }
                    length += 2
                    let offset: Int
                    switch slot {
                    case 0: offset = r0
                    case 1: offset = r1; r1 = r0; r0 = offset
                    case 2: offset = r2; r2 = r0; r0 = offset
                    default:
                        let extra = slotExtraBits[slot]
                        var formatted = slotBase[slot]
                        if let aligned, extra >= 3 {
                            // The low 3 bits come from the aligned offset code.
                            formatted += bits.read(extra - 3) << 3
                            formatted += try bits.symbol(aligned)
                        } else {
                            formatted += bits.read(extra)
                        }
                        offset = formatted - 2
                        r2 = r1; r1 = r0; r0 = offset
                    }
                    guard offset >= 1, offset <= op, length <= blockEnd - op else {
                        throw NTFSError.corrupt("LZX: match outside the block")
                    }
                    for i in op..<op + length { out[i] = out[i - offset] }
                    op += length
                    // Stops a damaged chunk from being decoded out of zeros.
                    if bits.overrun { throw NTFSError.corrupt("LZX: chunk ends early") }
                }
            case 3:
                bits.alignSkippingPadding()
                var p = bits.next
                guard p + 12 <= src.count else { throw NTFSError.corrupt("LZX: uncompressed block header") }
                r0 = Int(src.u32(p)); r1 = Int(src.u32(p + 4)); r2 = Int(src.u32(p + 8))
                p += 12
                guard size <= src.count - p else { throw NTFSError.corrupt("LZX: uncompressed block past the end") }
                out.replaceSubrange(op..<blockEnd, with: src[p..<p + size])
                op = blockEnd
                // The data is padded to a whole word.
                bits.next = p + size + (size & 1)
            default:
                throw NTFSError.corrupt("LZX: block type \(type)")
            }
        }
        guard !bits.overrun else { throw NTFSError.corrupt("LZX: chunk ends early") }
        undoCallTranslation(&out)
        return out
    }

    /// Undoes the x86 call translation the compressor applied: the 32-bit operand after each
    /// E8 byte (except in the last 10 bytes) was turned from a relative into an absolute
    /// address, with positions counted from the start of the chunk.
    static func undoCallTranslation(_ data: inout [UInt8]) {
        guard data.count > 10 else { return }
        var i = 0
        let end = data.count - 10
        while i < end {
            guard data[i] == 0xE8 else { i += 1; continue }
            let abs = Int32(bitPattern: data.u32(i + 1))
            let pos = Int32(i)
            if abs >= 0 {
                if abs < magicFileSize { data.put32(i + 1, UInt32(bitPattern: abs - pos)) }
            } else if abs >= -pos {
                data.put32(i + 1, UInt32(bitPattern: abs + magicFileSize))
            }
            i += 5
        }
    }
}
