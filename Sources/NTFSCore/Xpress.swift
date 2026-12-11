import Foundation

/// A canonical Huffman code given by its codeword lengths (0: symbol unused): codewords are
/// handed out by increasing length, then by increasing symbol, as XPRESS, LZX and Deflate do.
/// Over-subscribed lengths are refused. An incomplete code (some bit patterns name no symbol)
/// is accepted, since encoders produce one when a single symbol is used; decoding such an
/// unused pattern fails instead.
struct HuffmanDecoder {
    let maxLen: Int
    private let tableBits: Int
    /// Indexed by the next `tableBits` bits: symbol << 4 | length, 0 when the codeword is longer.
    private var table: [UInt16]
    /// Codewords per length, and the symbols ordered by (length, symbol).
    private var count: [Int]
    private var sorted: [UInt16]

    /// `maxLen` ≤ 16; at most 4096 symbols.
    init(lengths: ArraySlice<UInt8>, maxLen: Int) throws {
        precondition(maxLen >= 1 && maxLen <= 16 && lengths.count <= 4096)
        self.maxLen = maxLen
        tableBits = min(maxLen, 10)
        count = [Int](repeating: 0, count: maxLen + 1)
        for l in lengths where l != 0 {
            guard Int(l) <= maxLen else { throw NTFSError.corrupt("Huffman codeword length \(l)") }
            count[Int(l)] += 1
        }
        var left = 1
        var firstIndex = [Int](repeating: 0, count: maxLen + 2)
        var firstCode = [Int](repeating: 0, count: maxLen + 2)
        for len in 1...maxLen {
            left = left * 2 - count[len]
            guard left >= 0 else { throw NTFSError.corrupt("over-subscribed Huffman code") }
            firstIndex[len + 1] = firstIndex[len] + count[len]
            firstCode[len + 1] = (firstCode[len] + count[len]) << 1
        }
        sorted = [UInt16](repeating: 0, count: firstIndex[maxLen + 1])
        table = [UInt16](repeating: 0, count: 1 << tableBits)
        var nextIndex = firstIndex, nextCode = firstCode
        for (sym, l) in lengths.enumerated() where l != 0 {
            let len = Int(l)
            sorted[nextIndex[len]] = UInt16(sym)
            nextIndex[len] += 1
            let code = nextCode[len]
            nextCode[len] += 1
            if len <= tableBits {
                let entry = UInt16(sym) << 4 | UInt16(len)
                let lo = code << (tableBits - len)
                for i in lo..<lo + (1 << (tableBits - len)) { table[i] = entry }
            }
        }
    }

    init(lengths: [UInt8], maxLen: Int) throws { try self.init(lengths: lengths[...], maxLen: maxLen) }

    /// Decodes the symbol at the head of `bits` (the stream's next `maxLen` bits, first bit
    /// highest). Returns symbol << 5 | codeword length, or -1 when no codeword matches.
    @inline(__always) func decode(_ bits: UInt32) -> Int {
        let e = table[Int(bits >> UInt32(maxLen - tableBits))]
        if e != 0 { return Int(e >> 4) << 5 | Int(e & 15) }
        var code = 0, first = 0, index = 0
        for len in 1...maxLen {
            code |= Int(bits >> UInt32(maxLen - len)) & 1
            let c = count[len]
            if code - c < first { return Int(sorted[index + code - first]) << 5 | len }
            index += c
            first = (first + c) << 1
            code <<= 1
        }
        return -1
    }
}

/// XPRESS with Huffman codes ("LZ77+Huffman" of [MS-XCA] 2.2), as Windows stores WOF
/// (compact /exe:xpress4k … xpress16k) and WIM chunks: 256 bytes holding the 4-bit codeword
/// lengths of 512 symbols, then a stream of 16-bit little-endian words read from the top bit
/// down. Symbols below 256 are literals; the others carry a match's length (low 4 bits; 15
/// continues in whole bytes of the input) and the bit length of its offset.
public enum XpressHuffman {
    /// One Huffman table covers at most 64 KiB of output; WOF and WIM chunks never exceed it.
    public static let maxOutput = 65536

    /// Decompresses one chunk to exactly `outputSize` bytes. Damaged input throws
    /// `NTFSError.corrupt`.
    public static func decompress(_ src: [UInt8], outputSize: Int) throws -> [UInt8] {
        guard outputSize >= 0, outputSize <= maxOutput else { throw NTFSError.corrupt("XPRESS chunk of \(outputSize) bytes") }
        guard src.count >= 256 else { throw NTFSError.corrupt("XPRESS chunk shorter than its code table") }
        var lens = [UInt8](repeating: 0, count: 512)
        for i in 0..<256 {
            lens[2 * i] = src[i] & 15
            lens[2 * i + 1] = src[i] >> 4
        }
        let code = try HuffmanDecoder(lengths: lens, maxLen: 15)
        let n = src.count
        var pos = 256
        // Words taken from the input, and zero words supplied past its end. A stream may end
        // right after its last used bit, so running out only matters once such bits are used.
        var realWords = 0, allWords = 0
        func word() -> UInt32 {
            allWords += 1
            guard pos + 2 <= n else { pos = n; return 0 }
            let w = UInt32(src[pos]) | UInt32(src[pos + 1]) << 8
            pos += 2
            realWords += 1
            return w
        }
        // As [MS-XCA] reads it: 32 bits are loaded up front, and the next word is fetched as
        // soon as more than 16 of them are used. Match length bytes sit between those words,
        // so the order of the fetches is part of the format.
        var nextBits = word() << 16
        nextBits |= word()
        var extraBits = 16
        func consume(_ k: Int) {
            guard k > 0 else { return }
            nextBits <<= UInt32(k)
            extraBits -= k
            if extraBits < 0 {
                nextBits |= word() << UInt32(-extraBits)
                extraBits += 16
            }
        }
        var out = [UInt8](repeating: 0, count: outputSize)
        var op = 0
        while op < outputSize {
            let r = code.decode(nextBits >> 17)
            guard r >= 0 else { throw NTFSError.corrupt("XPRESS: unused Huffman codeword") }
            consume(r & 31)
            let sym = r >> 5
            if sym < 256 {
                out[op] = UInt8(sym)
                op += 1
                continue
            }
            var length = sym & 15
            let offsetBits = (sym - 256) >> 4
            if length == 15 {
                guard pos < n else { throw NTFSError.corrupt("XPRESS: match length past the end") }
                length = Int(src[pos])
                pos += 1
                if length == 255 {
                    guard pos + 2 <= n else { throw NTFSError.corrupt("XPRESS: match length past the end") }
                    length = Int(src[pos]) | Int(src[pos + 1]) << 8
                    pos += 2
                    guard length >= 15 else { throw NTFSError.corrupt("XPRESS: match length") }
                    length -= 15
                }
                length += 15
            }
            length += 3
            let offset = (offsetBits == 0 ? 0 : Int(nextBits >> UInt32(32 - offsetBits))) + (1 << offsetBits)
            consume(offsetBits)
            guard offset <= op, length <= outputSize - op else { throw NTFSError.corrupt("XPRESS: match outside the chunk") }
            for i in op..<op + length { out[i] = out[i - offset] }
            op += length
        }
        guard 16 * allWords - 16 - extraBits <= 16 * realWords else { throw NTFSError.corrupt("XPRESS: chunk ends early") }
        return out
    }
}
