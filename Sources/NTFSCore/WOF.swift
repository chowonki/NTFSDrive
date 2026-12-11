import Foundation

/// Reading files Windows compressed with the Windows Overlay Filter ("compact /exe", CompactOS).
///
/// Such a file is a reparse point (IO_REPARSE_TAG_WOF) whose data names the provider (2: the
/// file itself) and the algorithm; its unnamed $DATA is a hole of the uncompressed size, and
/// the contents are in the named stream "WofCompressedData": a table of chunk end offsets
/// (one per chunk but the last, counted from the end of the table; 32-bit when the file is
/// smaller than 4 GiB, else 64-bit), then the chunks. Each chunk holds 4, 8 or 16 KiB (XPRESS)
/// or 32 KiB (LZX) of the file and is compressed on its own; one that did not shrink is
/// stored as it is.
///
/// Reading decompresses only the chunks a read touches. Writing is not supported: such files
/// (and their streams) stay refused like other placeholders, since Windows expects the
/// compressed stream and the reparse point to change together.
final class WOFSource {
    enum Algorithm: UInt32 { case xpress4K = 0, lzx = 1, xpress8K = 2, xpress16K = 3 }
    let algorithm: Algorithm
    /// The "WofCompressedData" stream.
    let stream: Attribute

    init(algorithm: Algorithm, stream: Attribute) {
        self.algorithm = algorithm
        self.stream = stream
    }

    /// log2 of the uncompressed bytes per chunk.
    var chunkOrder: UInt64 {
        switch algorithm {
        case .xpress4K: return 12
        case .xpress8K: return 13
        case .xpress16K: return 14
        case .lzx: return 15
        }
    }
}

extension ReparseTag {
    public static let wof: UInt32 = 0x8000_0017
}

extension Attribute {
    /// The data is read by decompressing the file's WOF stream.
    public var isWOFCompressed: Bool { wof != nil }
}

/// One decompressed chunk kept for the next read.
struct WOFCachedChunk {
    var record: UInt64
    var streamSize: UInt64
    var firstLCN: Int64
    var chunk: UInt64
    var data: [UInt8]
}

extension NTFSVolume {
    static let wofStreamName: [UInt16] = Array("WofCompressedData".utf16)
    private static let wofCacheLimit = 8

    /// How a WOF reparse point's file is read, or (thrown) why it can't be.
    func wofSource(_ f: NTFSFile) throws -> WOFSource {
        guard let r = f.attribute(.reparsePoint) else { throw NTFSError.corrupt("no reparse data") }
        let v = r.nonResident ? try read(r, offset: 0, count: 64) : r.value
        // Reparse header (tag, data length, reserved), then WOF_EXTERNAL_INFO (version,
        // provider) and FILE_PROVIDER_EXTERNAL_INFO_V1 (version, algorithm).
        guard v.count >= 24, v.u32(0) == ReparseTag.wof, Int(v.u16(4)) >= 16 else {
            throw NTFSError.corrupt("damaged WOF reparse data")
        }
        guard v.u32(8) == 1 else { throw NTFSError.unsupported("WOF version \(v.u32(8))") }
        // Provider 1 keeps the data in a separate WIM file (WIMBoot).
        guard v.u32(12) == 2 else { throw NTFSError.unsupported("WOF provider \(v.u32(12)) (data outside the file)") }
        guard v.u32(16) == 1 else { throw NTFSError.unsupported("WOF file provider version \(v.u32(16))") }
        guard let algorithm = WOFSource.Algorithm(rawValue: v.u32(20)) else {
            throw NTFSError.unsupported("WOF compression algorithm \(v.u32(20))")
        }
        guard let s = stream(f, Self.wofStreamName) else { throw NTFSError.corrupt("no WofCompressedData stream") }
        guard !s.isEncrypted else { throw NTFSError.unsupported("encrypted WofCompressedData stream") }
        return WOFSource(algorithm: algorithm, stream: s)
    }

    /// Reads `count` bytes at `offset` of a WOF-compressed file's contents (`a` is its unnamed
    /// $DATA; the range lies within its size).
    func readWOF(_ a: Attribute, _ w: WOFSource, offset: UInt64, count: Int) throws -> [UInt8] {
        lock.lock(); defer { lock.unlock() }
        let size = a.size
        let order = w.chunkOrder
        let chunkSize = UInt64(1) << order
        guard size <= UInt64(Int64.max) - chunkSize else { throw NTFSError.corrupt("WOF file size") }
        let chunks = (size + chunkSize - 1) >> order
        let entrySize: UInt64 = size <= UInt64(UInt32.max) ? 4 : 8
        let streamSize = w.stream.size
        let tableSize = (chunks - 1) * entrySize
        guard tableSize <= streamSize else { throw NTFSError.corrupt("WOF chunk table larger than the stream") }
        let dataSize = streamSize - tableSize
        let firstLCN = w.stream.runs.first?.lcn ?? -1

        func streamBytes(_ at: UInt64, _ n: Int) throws -> [UInt8] {
            let b = try read(w.stream, offset: at, count: n)
            guard b.count == n else { throw NTFSError.corrupt("WOF stream ends early") }
            return b
        }

        let first = offset >> order
        let last = (offset + UInt64(count) - 1) >> order
        // Chunk c lies between table entries c-1 (0 for the first chunk) and c (the end of the
        // stream for the last one): the entries first-1 … last are needed.
        let loEntry = first == 0 ? 0 : first - 1
        let hiEntry = chunks > 1 ? min(last, chunks - 2) : 0   // inclusive; unused when the file has one chunk
        var table: [UInt8] = []
        if chunks > 1, loEntry <= hiEntry {
            table = try streamBytes(loEntry * entrySize, Int((hiEntry - loEntry + 1) * entrySize))
        }
        func entry(_ i: UInt64) -> UInt64 {
            let p = Int((i - loEntry) * entrySize)
            return entrySize == 4 ? UInt64(table.u32(p)) : table.u64(p)
        }

        var out = [UInt8]()
        out.reserveCapacity(count)
        var pos = offset
        let end = offset + UInt64(count)
        for c in first...last {
            let chunkStart = c << order
            let plain = Int(min(chunkSize, size - chunkStart))
            let from = Int(pos - chunkStart)
            let take = Int(min(end, chunkStart + UInt64(plain)) - pos)
            if let hit = wofCache.firstIndex(where: { $0.chunk == c && $0.record == a.owner && $0.streamSize == streamSize && $0.firstLCN == firstLCN }) {
                out += wofCache[hit].data[from..<from + take]
                pos += UInt64(take)
                continue
            }
            let start = c == 0 ? 0 : entry(c - 1)
            let stop = c == chunks - 1 ? dataSize : entry(c)
            guard start < stop, stop <= dataSize else { throw NTFSError.corrupt("WOF chunk \(c) at \(start)..<\(stop) of \(dataSize)") }
            let stored = stop - start
            guard stored <= UInt64(plain) else { throw NTFSError.corrupt("WOF chunk \(c) is larger than its data") }
            if stored == UInt64(plain) {
                // Stored as it is: only the bytes asked for are read.
                out += try streamBytes(tableSize + start + UInt64(from), take)
                pos += UInt64(take)
                continue
            }
            let packed = try streamBytes(tableSize + start, Int(stored))
            let data: [UInt8]
            switch w.algorithm {
            case .lzx: data = try LZX.decompress(packed, outputSize: plain)
            default: data = try XpressHuffman.decompress(packed, outputSize: plain)
            }
            out += data[from..<from + take]
            pos += UInt64(take)
            if wofCache.count >= Self.wofCacheLimit { wofCache.removeFirst() }
            wofCache.append(WOFCachedChunk(record: a.owner, streamSize: streamSize, firstLCN: firstLCN, chunk: c, data: data))
        }
        return out
    }
}
