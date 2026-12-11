import Foundation
import NTFSCore

// Test-only compressors for the two formats of WOF-compressed files (XPRESS Huffman of
// [MS-XCA] 2.1, and the LZX of WIM archives), used to build fixtures for the WOF read
// scenarios. They aim at covering the formats (every block type, repeat offsets, long
// matches, length runs), not at compressing well.

/// Codeword lengths (at most `maxLen`) of a Huffman code for the given symbol frequencies.
/// One used symbol gets length 1; with `completeSingle` an unused symbol gets the other
/// 1-bit codeword, so the code is complete.
func huffmanLengths(_ freq: [Int], maxLen: Int, completeSingle: Bool = true) -> [UInt8] {
    var lens = [UInt8](repeating: 0, count: freq.count)
    let used = freq.indices.filter { freq[$0] > 0 }
    if used.isEmpty { return lens }
    if used.count == 1 {
        lens[used[0]] = 1
        if completeSingle { lens[used[0] == 0 ? 1 : 0] = 1 }
        return lens
    }
    var f = freq
    while true {
        // Nodes: the used symbols, then the inner nodes as they are made.
        var weight = used.map { f[$0] }
        var parent = [Int](repeating: -1, count: used.count)
        var queue = Array(weight.indices).sorted { weight[$0] < weight[$1] }
        while queue.count > 1 {
            let a = queue.removeFirst(), b = queue.removeFirst()
            let n = weight.count
            weight.append(weight[a] + weight[b])
            parent.append(-1)
            parent[a] = n
            parent[b] = n
            let at = queue.firstIndex { weight[$0] > weight[n] } ?? queue.count
            queue.insert(n, at: at)
        }
        var deepest = 0
        for (i, s) in used.enumerated() {
            var d = 0, n = i
            while parent[n] >= 0 { n = parent[n]; d += 1 }
            lens[s] = UInt8(d)
            deepest = max(deepest, d)
        }
        if deepest <= maxLen { return lens }
        // Too deep: flatten the frequencies and try again.
        f = f.map { $0 > 0 ? max(1, $0 / 2) : 0 }
    }
}

/// The canonical codewords for codeword lengths (by length, then by symbol).
func canonicalCodes(_ lens: [UInt8]) -> [Int] {
    var codes = [Int](repeating: 0, count: lens.count)
    var code = 0
    for len in 1...16 {
        for s in lens.indices where Int(lens[s]) == len {
            codes[s] = code
            code += 1
        }
        code <<= 1
    }
    return codes
}

enum LZToken {
    case literal(UInt8)
    case match(length: Int, offset: Int)
}

/// A greedy LZ77 parse with hash chains. `repeatOffsets` also takes 2-byte matches at the
/// offset used last (LZX can code those).
func lz77(_ d: [UInt8], minMatch: Int = 3, maxMatch: Int, maxOffset: Int, depth: Int = 24, shortRepeats: Bool = false) -> [LZToken] {
    var tokens: [LZToken] = []
    var head = [Int](repeating: -1, count: 1 << 14)
    var prev = [Int](repeating: -1, count: d.count)
    func hash(_ i: Int) -> Int { (Int(d[i]) << 9 ^ Int(d[i + 1]) << 5 ^ Int(d[i + 2])) & 0x3FFF }
    func insert(_ i: Int) {
        guard i + 2 < d.count else { return }
        let h = hash(i)
        prev[i] = head[h]
        head[h] = i
    }
    var i = 0
    var lastOffset = 0
    while i < d.count {
        var best = 0, bestOffset = 0
        if i + 2 < d.count {
            var c = head[hash(i)], tries = depth
            while c >= 0, tries > 0, i - c <= maxOffset {
                var l = 0
                while l < maxMatch, i + l < d.count, d[c + l] == d[i + l] { l += 1 }
                if l > best { best = l; bestOffset = i - c }
                c = prev[c]
                tries -= 1
            }
        }
        if best < max(3, minMatch), shortRepeats, lastOffset > 0, lastOffset <= i, i + 1 < d.count,
           d[i] == d[i - lastOffset], d[i + 1] == d[i + 1 - lastOffset] {
            best = 2; bestOffset = lastOffset
        }
        if best >= minMatch, best >= 2 {
            tokens.append(.match(length: best, offset: bestOffset))
            lastOffset = bestOffset
            for k in i..<i + best { insert(k) }
            i += best
        } else {
            tokens.append(.literal(d[i]))
            insert(i)
            i += 1
        }
    }
    return tokens
}

// MARK: - XPRESS Huffman

enum XpressEncoder {
    /// Compresses one chunk (at most 64 KiB). `endMark` adds the end-of-data symbol 256 as
    /// [MS-XCA] does; `literalsOnly` uses no matches.
    static func compress(_ d: [UInt8], endMark: Bool = true, literalsOnly: Bool = false) -> [UInt8] {
        let tokens = literalsOnly ? d.map { LZToken.literal($0) } : lz77(d, maxMatch: 65538, maxOffset: 65535)
        return encode(tokens, endMark: endMark)
    }

    static func symbol(_ t: LZToken) -> Int {
        switch t {
        case .literal(let b): return Int(b)
        case .match(let length, let offset):
            let offsetBits = Int.bitWidth - 1 - offset.leadingZeroBitCount
            return 256 + (offsetBits << 4 | min(15, length - 3))
        }
    }

    static func encode(_ tokens: [LZToken], endMark: Bool, lengths: [UInt8]? = nil) -> [UInt8] {
        var freq = [Int](repeating: 0, count: 512)
        for t in tokens { freq[symbol(t)] += 1 }
        if endMark { freq[256] += 1 }
        let lens = lengths ?? huffmanLengths(freq, maxLen: 15, completeSingle: false)
        let codes = canonicalCodes(lens)
        var out = [UInt8](repeating: 0, count: 256)
        for i in 0..<256 { out[i] = lens[2 * i] | lens[2 * i + 1] << 4 }
        // The reader loads two words first and fetches the next one as soon as more than 16
        // bits are used; the bytes of a long match length lie where it then stands.
        out += [0, 0, 0, 0]
        var bitsAt = 256, nextBitsAt = 258
        var buf: UInt64 = 0, count = 0
        func put(_ v: Int, _ n: Int) {
            guard n > 0 else { return }
            buf = buf << UInt64(n) | UInt64(v)
            count += n
            if count > 16 {
                count -= 16
                let w = UInt16(truncatingIfNeeded: buf >> UInt64(count))
                out[bitsAt] = UInt8(w & 0xFF); out[bitsAt + 1] = UInt8(w >> 8)
                bitsAt = nextBitsAt
                nextBitsAt = out.count
                out += [0, 0]
            }
        }
        for t in tokens {
            let s = symbol(t)
            put(codes[s], Int(lens[s]))
            if case .match(let length, let offset) = t {
                let l = length - 3
                if l >= 15 {
                    if l - 15 < 255 { out.append(UInt8(l - 15)) }
                    else { out += [255, UInt8(l & 0xFF), UInt8(l >> 8)] }
                }
                let offsetBits = (s - 256) >> 4
                put(offset - (1 << offsetBits), offsetBits)
            }
        }
        if endMark { put(codes[256], Int(lens[256])) }
        let w = UInt16(truncatingIfNeeded: buf << UInt64(16 - count))
        out[bitsAt] = UInt8(w & 0xFF); out[bitsAt + 1] = UInt8(w >> 8)
        return out
    }
}

// MARK: - LZX (WIM flavour, 32 KiB window)

enum LZXEncoder {
    enum Block { case verbatim, aligned, uncompressed }

    static let slotBase: [Int] = (0..<30).map { s in s < 4 ? s : (2 + (s & 1)) << (s / 2 - 1) }
    static let slotExtra: [Int] = (0..<30).map { s in s < 4 ? 0 : s / 2 - 1 }

    /// The x86 call translation a compressor applies before compressing a chunk.
    static func translateCalls(_ data: inout [UInt8]) {
        guard data.count > 10 else { return }
        var i = 0
        while i < data.count - 10 {
            guard data[i] == 0xE8 else { i += 1; continue }
            let rel = Int32(bitPattern: UInt32(data[i + 1]) | UInt32(data[i + 2]) << 8 | UInt32(data[i + 3]) << 16 | UInt32(data[i + 4]) << 24)
            let pos = Int32(i)
            if rel >= -pos, rel < 12_000_000 {
                let abs = rel < 12_000_000 - pos ? rel + pos : rel - 12_000_000
                let u = UInt32(bitPattern: abs)
                for k in 0..<4 { data[i + 1 + k] = UInt8(truncatingIfNeeded: u >> UInt32(8 * k)) }
            }
            i += 5
        }
    }

    private struct Writer {
        var out: [UInt8] = []
        var buf: UInt64 = 0
        var count = 0
        mutating func put(_ v: Int, _ n: Int) {
            guard n > 0 else { return }
            buf = buf << UInt64(n) | UInt64(v)
            count += n
            while count >= 16 {
                count -= 16
                let w = UInt16(truncatingIfNeeded: buf >> UInt64(count))
                out.append(UInt8(w & 0xFF)); out.append(UInt8(w >> 8))
            }
        }
        /// Pads to a whole word.
        mutating func flush() { if count > 0 { put(0, 16 - count) } }
    }

    /// Writes the codeword lengths `range` as differences from `old`, with their precode.
    private static func putLengths(_ w: inout Writer, old: [UInt8], new: [UInt8], _ range: Range<Int>, runs: Bool) {
        // (precode symbol, extra bits value, extra bits count, second symbol or -1)
        var items: [(Int, Int, Int, Int)] = []
        var i = range.lowerBound
        while i < range.upperBound {
            var run = 1
            while i + run < range.upperBound, new[i + run] == new[i] { run += 1 }
            let delta = (Int(old[i]) - Int(new[i]) + 17) % 17
            if runs, new[i] == 0, run >= 20 {
                let n = min(run, 51); items.append((18, n - 20, 5, -1)); i += n
            } else if runs, new[i] == 0, run >= 4 {
                let n = min(run, 19); items.append((17, n - 4, 4, -1)); i += n
            } else if runs, run >= 4 {
                let n = min(run, 5); items.append((19, n - 4, 1, delta)); i += n
            } else {
                items.append((delta, 0, 0, -1)); i += 1
            }
        }
        var freq = [Int](repeating: 0, count: 20)
        for it in items { freq[it.0] += 1; if it.3 >= 0 { freq[it.3] += 1 } }
        let lens = huffmanLengths(freq, maxLen: 15)
        let codes = canonicalCodes(lens)
        for l in lens { w.put(Int(l), 4) }
        for it in items {
            w.put(codes[it.0], Int(lens[it.0]))
            w.put(it.1, it.2)
            if it.3 >= 0 { w.put(codes[it.3], Int(lens[it.3])) }
        }
    }

    /// Compresses one chunk (at most 32768 bytes). The tokens are cut into blocks of at most
    /// `blockTokens` tokens whose types cycle through `blocks`.
    static func compress(_ plain: [UInt8], blocks: [Block] = [.verbatim], blockTokens: Int = Int.max, runs: Bool = true) -> [UInt8] {
        var d = plain
        translateCalls(&d)
        let tokens = lz77(d, minMatch: 2, maxMatch: 257, maxOffset: 32765, shortRepeats: true)
        var w = Writer()
        var mainLens = [UInt8](repeating: 0, count: 496), lenLens = [UInt8](repeating: 0, count: 249)
        var r = [1, 1, 1]
        var pos = 0, t = 0, blockIndex = 0
        while t < tokens.count {
            let group = Array(tokens[t..<min(tokens.count, t &+ min(blockTokens, tokens.count))])
            t += group.count
            let size = group.reduce(0) { n, tok in if case .match(let l, _) = tok { return n + l } else { return n + 1 } }
            let type = blocks[blockIndex % blocks.count]
            blockIndex += 1
            w.put(type == .verbatim ? 1 : type == .aligned ? 2 : 3, 3)
            if size == 32768 { w.put(1, 1) } else { w.put(0, 1); w.put(size, 16) }
            if type == .uncompressed {
                // 1 to 16 bits of padding, the recent offsets, the bytes, padding to a word.
                if w.count == 0 { w.put(0, 16) } else { w.flush() }
                for v in r { for k in 0..<4 { w.out.append(UInt8(truncatingIfNeeded: v >> (8 * k))) } }
                w.out += d[pos..<pos + size]
                if size & 1 == 1 { w.out.append(0) }
                pos += size
                continue
            }
            // (main symbol, length symbol or -1, extra value, extra bits)
            var items: [(Int, Int, Int, Int)] = []
            for tok in group {
                switch tok {
                case .literal(let b): items.append((Int(b), -1, 0, 0))
                case .match(let length, let offset):
                    var slot = 0, extraValue = 0
                    if offset == r[0] { slot = 0 }
                    else if offset == r[1] { slot = 1; r.swapAt(0, 1) }
                    else if offset == r[2] { slot = 2; r.swapAt(0, 2) }
                    else {
                        let formatted = offset + 2
                        slot = 29
                        while slotBase[slot] > formatted { slot -= 1 }
                        extraValue = formatted - slotBase[slot]
                        r = [offset, r[0], r[1]]
                    }
                    let header = min(length - 2, 7)
                    items.append((256 + slot * 8 + header, header == 7 ? length - 9 : -1, extraValue, slotExtra[slot]))
                }
            }
            var mainFreq = [Int](repeating: 0, count: 496), lenFreq = [Int](repeating: 0, count: 249)
            var alignedFreq = [Int](repeating: 1, count: 8)
            for it in items {
                mainFreq[it.0] += 1
                if it.1 >= 0 { lenFreq[it.1] += 1 }
                if it.3 >= 3 { alignedFreq[it.2 & 7] += 1 }
            }
            let newMain = huffmanLengths(mainFreq, maxLen: 16), newLen = huffmanLengths(lenFreq, maxLen: 16)
            let alignedLens = huffmanLengths(alignedFreq, maxLen: 7)
            let mainCodes = canonicalCodes(newMain), lenCodes = canonicalCodes(newLen), alignedCodes = canonicalCodes(alignedLens)
            if type == .aligned { for l in alignedLens { w.put(Int(l), 3) } }
            putLengths(&w, old: mainLens, new: newMain, 0..<256, runs: runs)
            putLengths(&w, old: mainLens, new: newMain, 256..<496, runs: runs)
            putLengths(&w, old: lenLens, new: newLen, 0..<249, runs: runs)
            mainLens = newMain
            lenLens = newLen
            for it in items {
                w.put(mainCodes[it.0], Int(newMain[it.0]))
                if it.1 >= 0 { w.put(lenCodes[it.1], Int(newLen[it.1])) }
                if type == .aligned, it.3 >= 3 {
                    w.put(it.2 >> 3, it.3 - 3)
                    w.put(alignedCodes[it.2 & 7], Int(alignedLens[it.2 & 7]))
                } else {
                    w.put(it.2, it.3)
                }
            }
            pos += size
        }
        w.flush()
        return w.out
    }
}

// MARK: - The WofCompressedData stream

enum WOFAlgorithm: UInt32 {
    case xpress4K = 0, lzx = 1, xpress8K = 2, xpress16K = 3
    var chunkSize: Int { [4096, 32768, 8192, 16384][Int(rawValue)] }
    func compress(_ chunk: [UInt8]) -> [UInt8] {
        self == .lzx ? LZXEncoder.compress(chunk) : XpressEncoder.compress(chunk)
    }
}

/// The stream of a WOF-compressed file from its already compressed chunks (`nil`: the chunk
/// is stored as it is; so is one that did not shrink): the table of chunk ends (32-bit below
/// 4 GiB of contents), then the chunks.
func wofStream(size: UInt64, chunkSize: Int, chunks: [[UInt8]]) -> [UInt8] {
    let wide = size > UInt64(UInt32.max)
    var table: [UInt8] = [], body: [UInt8] = []
    body.reserveCapacity(chunks.reduce(0) { $0 + $1.count })
    for (i, c) in chunks.enumerated() {
        body += c
        guard i < chunks.count - 1 else { break }
        let end = UInt64(body.count)
        for k in 0..<(wide ? 8 : 4) { table.append(UInt8(truncatingIfNeeded: end >> UInt64(8 * k))) }
    }
    return table + body
}

/// Compresses `data` into a WOF stream. `raw` chunks are stored as they are.
func wofStream(_ data: [UInt8], _ algorithm: WOFAlgorithm, raw: Set<Int> = [], compress: (([UInt8]) -> [UInt8])? = nil) -> [UInt8] {
    let cs = algorithm.chunkSize
    var chunks: [[UInt8]] = []
    var at = 0, index = 0
    while at < data.count {
        let plain = Array(data[at..<min(data.count, at + cs)])
        let packed = raw.contains(index) ? plain : (compress ?? algorithm.compress)(plain)
        chunks.append(packed.count < plain.count ? packed : plain)
        at += cs
        index += 1
    }
    return wofStream(size: UInt64(data.count), chunkSize: cs, chunks: chunks)
}
