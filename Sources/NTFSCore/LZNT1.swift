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
