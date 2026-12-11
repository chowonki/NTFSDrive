import Foundation

/// LZNT1 decompression (NTFS file compression). Data comes in 4096-byte chunks, each with a
/// 2-byte header: low 12 bits = chunk size - 3... (stored size minus 1), bit 15 = compressed.
enum LZNT1 {
    static let chunkSize = 4096

    static func decompress(_ src: [UInt8], outputSize: Int) -> [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(outputSize)
        var p = 0
        while p + 2 <= src.count, out.count < outputSize {
            let header = Int(src.u16(p))
            if header == 0 { break }
            let size = (header & 0x0FFF) + 1
            let compressed = header & 0x8000 != 0
            let start = p + 2
            let end = min(start + size, src.count)
            let chunkStart = out.count
            if !compressed {
                out += src[start..<end]
            } else {
                var q = start
                chunk: while q < end {
                    let flags = src[q]; q += 1
                    for bit in 0..<8 {
                        if q >= end { break chunk }
                        if flags & (1 << bit) == 0 {
                            out.append(src[q]); q += 1
                        } else {
                            guard q + 1 < end else { break chunk }
                            let token = Int(src.u16(q)); q += 2
                            let pos = out.count - chunkStart
                            var lengthMask = 0x0FFF, shift = 12
                            var i = pos - 1
                            while i >= 0x10 { lengthMask >>= 1; shift -= 1; i >>= 1 }
                            let length = (token & lengthMask) + 3
                            let back = (token >> shift) + 1
                            guard back <= pos else { break chunk }   // corrupt: copy from before the chunk
                            let from = out.count - back
                            for k in 0..<length { out.append(out[from + k]) }
                        }
                    }
                }
            }
            // A chunk that decompresses short is padded with zeros to the chunk boundary.
            let produced = out.count - chunkStart
            if produced < chunkSize, end < src.count, src.count - end >= 2, src.u16(end) != 0 {
                out += [UInt8](repeating: 0, count: chunkSize - produced)
            }
            p = end
        }
        if out.count < outputSize { out += [UInt8](repeating: 0, count: outputSize - out.count) }
        if out.count > outputSize { out.removeLast(out.count - outputSize) }
        return out
    }
}

// MARK: - Compression

extension LZNT1 {
    /// For each position in a chunk (bytes already produced): how far the token's offset is
    /// shifted. The split between offset and length bits moves as the chunk fills up.
    private static let shiftAt: [UInt8] = (0...chunkSize).map { pos in
        var shift = 12
        var i = pos - 1
        while i >= 0x10 { shift -= 1; i >>= 1 }
        return UInt8(shift)
    }

    /// Compresses `src` chunk by chunk (4096 bytes each, the last one may be shorter). A chunk
    /// that does not get smaller is stored as it is, under an "uncompressed" header.
    static func compress(_ src: [UInt8]) -> [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(src.count / 2 + 64)
        var table = [Int32](repeating: -1, count: 1 << 12)
        src.withUnsafeBufferPointer { all in
            var p = 0
            while p < all.count {
                let n = min(chunkSize, all.count - p)
                let chunk = UnsafeBufferPointer(rebasing: all[p..<p + n])
                let headerAt = out.count
                out.append(0); out.append(0)
                if compressChunk(chunk, into: &out, table: &table) {
                    let size = out.count - headerAt - 2
                    let header = 0xB000 | (size - 1)
                    out[headerAt] = UInt8(header & 0xFF); out[headerAt + 1] = UInt8(header >> 8)
                } else {
                    out.removeLast(out.count - headerAt - 2)
                    let header = 0x3000 | (n - 1)
                    out[headerAt] = UInt8(header & 0xFF); out[headerAt + 1] = UInt8(header >> 8)
                    out.append(contentsOf: chunk)
                }
                p += n
            }
        }
        return out
    }

    /// Appends the compressed form of one chunk to `out`. False (with `out` holding a partial
    /// result to discard) when it would not be smaller than the chunk itself.
    private static func compressChunk(_ s: UnsafeBufferPointer<UInt8>, into out: inout [UInt8], table: inout [Int32]) -> Bool {
        let n = s.count
        let start = out.count
        let limit = start + n          // a compressed chunk must be shorter than its data
        for i in table.indices { table[i] = -1 }
        @inline(__always) func hash(_ p: Int) -> Int {
            let v = UInt32(s[p]) | UInt32(s[p + 1]) << 8 | UInt32(s[p + 2]) << 16
            return Int((v &* 2654435761) >> 20)
        }
        var p = 0
        while p < n {
            let flagAt = out.count
            out.append(0)
            var flags: UInt8 = 0
            var bit = 0
            while bit < 8, p < n {
                var length = 0, back = 0
                if p + 3 <= n {
                    let h = hash(p)
                    let cand = Int(table[h])
                    table[h] = Int32(p)
                    if cand >= 0 {
                        let shift = Int(shiftAt[p])
                        let maxBack = 1 << (16 - shift)
                        let maxLength = min(n - p, (0xFFFF >> (16 - shift)) + 3)
                        if p - cand <= maxBack {
                            var k = 0
                            while k < maxLength, s[cand + k] == s[p + k] { k += 1 }
                            if k >= 3 { length = k; back = p - cand }
                        }
                    }
                }
                if length >= 3 {
                    let shift = Int(shiftAt[p])
                    let token = (back - 1) << shift | (length - 3)
                    out.append(UInt8(token & 0xFF)); out.append(UInt8(token >> 8))
                    flags |= 1 << UInt8(bit)
                    // The positions the match covers can start later matches too.
                    var q = p + 1
                    let e = min(p + length, n - 2)
                    while q < e { table[hash(q)] = Int32(q); q += 1 }
                    p += length
                } else {
                    out.append(s[p])
                    p += 1
                }
                bit += 1
            }
            out[flagAt] = flags
            if out.count >= limit { return false }
        }
        return true
    }
}

/// The LZNT1 codec of NTFS compression, for tools and tests.
public enum NTFSCompression {
    /// `data` as LZNT1 chunks (4096 bytes of data each).
    public static func compress(_ data: [UInt8]) -> [UInt8] { LZNT1.compress(data) }
    /// `outputSize` bytes expanded from LZNT1 chunks (zeros where the chunks end early).
    public static func decompress(_ data: [UInt8], outputSize: Int) -> [UInt8] { LZNT1.decompress(data, outputSize: outputSize) }
}
