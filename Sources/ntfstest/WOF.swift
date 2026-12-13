import Foundation
import CryptoKit
import NTFSCore

// Reading files compressed by the Windows Overlay Filter (compact /exe, CompactOS): the
// decoders against vectors worked out from the specifications and against the test-only
// compressors (WOFCodecs.swift), files of every algorithm read whole and in pieces against a
// model, the 64-bit chunk table of files of 4 GiB and more, and damaged reparse data, tables,
// streams and codes, which must give EIO and never a crash.
//
// No file compressed by Windows itself is in the suite. Set NTFSTEST_WIM to a WIM archive
// made by Windows (path, or path@offset for one stored inside another file) to run the
// decoders over its XPRESS or LZX chunks, checked by the archive's SHA-1 of every file.

private struct Random {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ z >> 30) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ z >> 27) &* 0x94D0_49BB_1331_11EB
        return z ^ z >> 31
    }
    mutating func below(_ n: Int) -> Int { Int(next() % UInt64(n)) }
    mutating func bytes(_ n: Int) -> [UInt8] { (0..<n).map { _ in UInt8(truncatingIfNeeded: next()) } }
}

/// Bytes with stretches that compress in different ways: text-like, runs, x86-like calls
/// (E8 and an address), zeros, and noise that doesn't compress at all.
private func sampleData(_ size: Int, seed: UInt64, noise: Bool = true) -> [UInt8] {
    var r = Random(state: seed)
    let words = ["the ", "file ", "record ", "attribute ", "cluster ", "index ", "0123456789", "\r\n", "NTFS ", "compact "].map { Array($0.utf8) }
    var out: [UInt8] = []
    out.reserveCapacity(size + 4096)
    while out.count < size {
        let n = 200 + r.below(6000)
        switch r.below(6) + (noise ? 0 : 1) {
        case 0: out += r.bytes(n)
        case 1: out += [UInt8](repeating: UInt8(r.below(4) * 85), count: n)
        case 2:
            for _ in 0..<n / 8 {
                out.append(0xE8)
                let v = Int32(truncatingIfNeeded: Int(r.next() % 13_000_000) - 40_000)
                for k in 0..<4 { out.append(UInt8(truncatingIfNeeded: v >> Int32(8 * k))) }
                out += [0x48, 0x8B, UInt8(r.below(3))]
            }
        case 3:
            let unit = r.bytes(1 + r.below(40))
            for _ in 0..<n / unit.count + 1 { out += unit }
        default:
            var m = 0
            while m < n { let w = words[r.below(words.count)]; out += w; m += w.count }
        }
    }
    return Array(out[0..<size])
}

/// The $REPARSE_POINT value of a WOF-compressed file.
private func wofReparse(_ algorithm: UInt32, version: UInt32 = 1, provider: UInt32 = 2, fileVersion: UInt32 = 1) -> [UInt8] {
    var d = [UInt8](repeating: 0, count: 16)
    d.setLE32(0, version); d.setLE32(4, provider); d.setLE32(8, fileVersion); d.setLE32(12, algorithm)
    return reparseValue(0x8000_0017, d)
}

private struct WOFFixture {
    var name: String
    /// Size of the contents (the unnamed $DATA is a hole this long).
    var size: UInt64
    /// The WofCompressedData stream (nil: none).
    var stream: [UInt8]?
    var reparse: [UInt8]
}

/// Makes the files the way Windows leaves them: a sparse unnamed $DATA of the uncompressed
/// size without clusters, the compressed stream, the reparse point and its $R entry.
private func addWOFFiles(_ path: String, _ files: [WOFFixture]) throws {
    var v = try openWritable(path)
    var records: [UInt64] = []
    for f in files {
        let n = try v.create(in: MFTRef.root, name: f.name, directory: false).record
        try v.setSparse(record: n)
        if f.size > 0 { try v.truncate(record: n, size: f.size) }
        if let s = f.stream { try v.setXattr(record: n, name: "WofCompressedData", value: s) }
        records.append(n)
    }
    try v.finishWriting()
    let raw = try RawImage(path)
    for (f, n) in zip(files, records) {
        try raw.editRecord(n) { b in
            try RawImage.insertResident(&b, type: 0xC0, value: f.reparse)
            let si = RawImage.findAttribute(b, 0x10)!
            let siv = si + Int(b.le16(si + 0x14))
            b.setLE32(siv + 0x20, b.le32(siv + 0x20) | 0x400)   // FILE_ATTRIBUTE_REPARSE_POINT
        }
    }
    v = try openWritable(path)
    for n in records { try v.addToReparseIndex(record: n) }
    try v.finishWriting()
}

/// Reads the whole file in pieces of varying size and `reads` ranges at random offsets, each
/// compared with the model.
private func verifyReads(_ v: NTFSVolume, _ name: String, _ model: [UInt8], reads: Int, seed: UInt64) throws {
    let f = try v.resolve("/" + name)
    guard let d = f.data else { throw TestFailure(description: "\(name): no $DATA") }
    try expect(d.isWOFCompressed, "\(name): not set up as WOF (\(d.unavailableReason ?? "plain"))")
    try expect(f.size == UInt64(model.count), "\(name): size \(f.size), expected \(model.count)")
    var r = Random(state: seed)
    var whole: [UInt8] = []
    var at = 0
    while at < model.count {
        let n = 1 + r.below(150_000)
        let b = try v.read(record: f.record, sequence: f.sequence, offset: UInt64(at), count: n)
        try expect(b.count == min(n, model.count - at), "\(name): read \(b.count) of \(n) at \(at)")
        whole += b
        at += b.count
    }
    try expect(whole == model, "\(name): contents differ" + (zip(whole, model).enumerated().first { $1.0 != $1.1 }.map { " at \($0.offset)" } ?? ""))
    for _ in 0..<reads where !model.isEmpty {
        let offset = r.below(model.count)
        let count = 1 + (r.below(4) == 0 ? r.below(200_000) : r.below(9000))
        let b = try v.read(d, offset: UInt64(offset), count: count)
        let end = min(model.count, offset + count)
        try expect(b == Array(model[offset..<end]), "\(name): read of \(count) at \(offset) differs")
    }
    try expect(try v.read(d, offset: UInt64(model.count), count: 100).isEmpty, "\(name): read past the end")
}

/// The first LCN of a file's WofCompressedData stream and its size (damage is written there).
private func wofStreamPlace(_ path: String, _ name: String) throws -> (lcn: Int64, size: Int, clusterSize: Int) {
    let v = try NTFSVolume(device: try FileDevice(path: path, writable: false))
    let f = try v.resolve("/" + name)
    guard let s = v.namedStreams(f).first(where: { $0.nameString == "WofCompressedData" }), s.nonResident, s.runs.count == 1,
          let lcn = s.runs[0].lcn else { throw TestFailure(description: "\(name): stream not in one run") }
    return (lcn, Int(s.size), v.clusterSize)
}

/// Bits written first-bit-highest into 16-bit little-endian words, as LZX reads them.
private func lzxBits(_ fields: [(Int, Int)], then tail: [UInt8] = []) -> [UInt8] {
    var out: [UInt8] = []
    var buf: UInt64 = 0, count = 0
    for (v, n) in fields {
        buf = buf << UInt64(n) | UInt64(v)
        count += n
        while count >= 16 {
            count -= 16
            let w = UInt16(truncatingIfNeeded: buf >> UInt64(count))
            out += [UInt8(w & 0xFF), UInt8(w >> 8)]
        }
    }
    if count > 0 {
        let w = UInt16(truncatingIfNeeded: buf << UInt64(16 - count))
        out += [UInt8(w & 0xFF), UInt8(w >> 8)]
    }
    return out + tail
}

private func throwsCorrupt(_ body: () throws -> [UInt8]) -> Bool {
    do { _ = try body(); return false } catch let e as NTFSError { return e.errno == EIO } catch { return false }
}

/// Child process: damaged chunks through both decoders. Any result but a trap is fine (WOF
/// has no checksums, so damage may also decode to other bytes); intact chunks must decode.
func wofFuzzChild(_ args: [String]) -> Int32 {
    var r = Random(state: UInt64(args.first ?? "1") ?? 1)
    var decoded = 0, refused = 0
    for round in 0..<60 {
        let size = [1, 2, 11, 300, 4096, 8192, 16384, 32768, 5000, 20000][round % 10]
        let plain = sampleData(size, seed: r.next())
        let lzxBlocks: [[LZXEncoder.Block]] = [[.verbatim], [.aligned], [.verbatim, .uncompressed, .aligned]]
        let packed: [(Bool, [UInt8])] = [
            (false, XpressEncoder.compress(plain)), (false, XpressEncoder.compress(plain, endMark: false)),
            (true, LZXEncoder.compress(plain, blocks: lzxBlocks[round % 3], blockTokens: round % 2 == 0 ? Int.max : 50 + r.below(400))),
        ]
        for (isLZX, good) in packed {
            func run(_ b: [UInt8], _ n: Int) -> [UInt8]? {
                isLZX ? try? LZX.decompress(b, outputSize: n) : try? XpressHuffman.decompress(b, outputSize: n)
            }
            guard run(good, size) == plain else { print("intact chunk of \(size) bytes not decoded (lzx \(isLZX))"); return ChildExit.failed }
            for _ in 0..<60 {
                var b = good
                switch r.below(6) {
                case 0: if !b.isEmpty { b[r.below(b.count)] ^= UInt8(1 << r.below(8)) }
                case 1: if !b.isEmpty { b.removeLast(1 + r.below(b.count)) }
                case 2: for _ in 0..<1 + r.below(8) where !b.isEmpty { b[r.below(b.count)] = UInt8(truncatingIfNeeded: r.next()) }
                case 3: if !b.isEmpty { let at = r.below(b.count); b.replaceSubrange(at..., with: r.bytes(r.below(64))) }
                case 4: if b.count > 2 { b[r.below(min(b.count, 40))] = [0, 0xFF, 0x0F, 0xF0][r.below(4)] }
                default: b = r.bytes(r.below(600))
                }
                // Also with an output size the chunk was not made for.
                let want = r.below(3) == 0 ? [0, 1, size / 2, min(size + 1, isLZX ? 32768 : 65536), isLZX ? 32768 : 65536][r.below(5)] : size
                if let out = run(b, want) {
                    guard out.count == want else { print("decoded \(out.count) bytes instead of \(want)"); return ChildExit.failed }
                    decoded += 1
                } else {
                    refused += 1
                }
            }
        }
    }
    guard refused > 1000 else { print("only \(refused) damaged chunks refused (\(decoded) decoded)"); return ChildExit.failed }
    return ChildExit.ok
}

let wofScenarios: [Scenario] = [
    // The decoders against bytes worked out from the specifications, not from the compressors.
    Scenario(name: "wof_codec_vectors") {
        // [MS-XCA] 3.2, LZ77+Huffman of "abcdefghijklmnopqrstuvwxyz": 'a'-'v' get 5-bit codes,
        // 'w'-'z' and the end mark (256) 4-bit ones.
        var table = [UInt8](repeating: 0, count: 256)
        table[0x30] = 0x50
        for i in 0x31...0x3A { table[i] = 0x55 }
        table[0x3B] = 0x45; table[0x3C] = 0x44; table[0x3D] = 0x04; table[0x80] = 0x04
        let alphabet = table + [0xD8, 0x52, 0x3E, 0xD7, 0x94, 0x11, 0x5B, 0xE9, 0x19, 0x5F, 0xF9, 0xD6, 0x7C, 0xDF, 0x8D, 0x04, 0, 0, 0, 0]
        let az = Array("abcdefghijklmnopqrstuvwxyz".utf8)
        try expect(try XpressHuffman.decompress(alphabet, outputSize: 26) == az, "XPRESS: the alphabet example")
        var lens = [UInt8](repeating: 0, count: 512)
        for i in 0..<256 { lens[2 * i] = table[i] & 15; lens[2 * i + 1] = table[i] >> 4 }
        try expect(XpressEncoder.encode(az.map { .literal($0) }, endMark: true, lengths: lens) == alphabet, "XPRESS compressor: the alphabet example")

        // [MS-XCA] 3.2, "abc" 100 times: three literals, then one match of 297 bytes at
        // offset 3 (symbol 287, its length in the bytes FF 26 01), then the end mark.
        table = [UInt8](repeating: 0, count: 256)
        table[0x30] = 0x30; table[0x31] = 0x23; table[0x80] = 0x02; table[0x8F] = 0x20
        let abc = table + [0xA8, 0xDC, 0x00, 0x00, 0xFF, 0x26, 0x01]
        let abc100 = [UInt8]((0..<300).map { [0x61, 0x62, 0x63][$0 % 3] })
        try expect(try XpressHuffman.decompress(abc, outputSize: 300) == abc100, "XPRESS: the abc example")
        try expect(XpressEncoder.compress(abc100) == abc, "XPRESS compressor: the abc example")
        // The same with the 8-bit match length form (3 + 15 + 0x20 = 50 bytes).
        let abcShort = table + [0xA8, 0xDC, 0x00, 0x00, 0x20]
        try expect(try XpressHuffman.decompress(abcShort, outputSize: 53) == Array(abc100[0..<53]), "XPRESS: 8-bit match length")

        // LZX by hand: an uncompressed block of 5 bytes. Type 3 (011), "not 32768" (0), the
        // size in 16 bits; 12 bits of padding; the three recent offsets; the bytes; a pad byte.
        let recent: [UInt8] = [1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0]
        let hello = Array("hello".utf8)
        try expect(try LZX.decompress([0x00, 0x60, 0x00, 0x50] + recent + hello + [0], outputSize: 5) == hello, "LZX: uncompressed block")
        // Without the pad byte at the very end, and two blocks in one chunk (the second
        // header starts on a word boundary after the pad byte).
        try expect(try LZX.decompress([0x00, 0x60, 0x00, 0x50] + recent + hello, outputSize: 5) == hello, "LZX: unpadded last block")
        let two = [0x00, 0x60, 0x00, 0x50] + recent + hello + [0] + [0x00, 0x60, 0x00, 0x20] + recent + [0x21, 0x21]
        try expect(try LZX.decompress(two, outputSize: 7) == hello + [0x21, 0x21], "LZX: two uncompressed blocks")

        // The call translation, by its definition: E8 at position 16 with the absolute
        // address 0x1010 stored becomes the relative 0x1000; one in the last 10 bytes stays.
        var code = [UInt8](repeating: 0x90, count: 64)
        code[16] = 0xE8; code.setLE32(17, 0x1010)
        code[56] = 0xE8; code.setLE32(57, 0x1010)
        var back = try LZX.decompress(lzxBits([(3, 3), (0, 1), (64, 16)], then: recent + code), outputSize: 64)
        try expect(back.le32(17) == 0x1000 && back.le32(57) == 0x1010, "LZX: call translation")
        // A negative address not below -position has the "file size" 12000000 added.
        code.setLE32(17, UInt32(bitPattern: -5))
        back = try LZX.decompress(lzxBits([(3, 3), (0, 1), (64, 16)], then: recent + code), outputSize: 64)
        try expect(back.le32(17) == 11_999_995, "LZX: compensating call translation")

        // Every layout of the compressors decodes to what went in.
        for (i, size) in [1, 2, 3, 26, 300, 4095, 4096, 8192, 12345, 16384, 30000, 32768].enumerated() {
            let plain = sampleData(size, seed: UInt64(100 + i))
            for end in [true, false] {
                try expect(try XpressHuffman.decompress(XpressEncoder.compress(plain, endMark: end), outputSize: size) == plain, "XPRESS round trip of \(size) bytes")
            }
            try expect(try XpressHuffman.decompress(XpressEncoder.compress(plain, literalsOnly: true), outputSize: size) == plain, "XPRESS literals of \(size) bytes")
            let layouts: [([LZXEncoder.Block], Int, Bool)] = [
                ([.verbatim], Int.max, true), ([.aligned], Int.max, true), ([.uncompressed], 500, true),
                ([.verbatim, .uncompressed, .aligned, .aligned, .uncompressed, .verbatim], 301, true), ([.aligned, .verbatim], 37, false),
            ]
            for (blocks, tokens, runs) in layouts {
                let packed = LZXEncoder.compress(plain, blocks: blocks, blockTokens: tokens, runs: runs)
                try expect(try LZX.decompress(packed, outputSize: size) == plain, "LZX round trip of \(size) bytes as \(blocks) / \(tokens)")
            }
        }
        // 64 KiB in one XPRESS chunk (more than WOF uses) with a match of the longest form.
        let long = [UInt8](repeating: 7, count: 65536)
        try expect(try XpressHuffman.decompress(XpressEncoder.compress(long), outputSize: 65536) == long, "XPRESS 64 KiB run")
        return []
    },

    // Every algorithm: files of several chunks with a partial last one, chunks stored as they
    // are, sizes at the chunk boundaries, read whole and at arbitrary offsets against a model.
    Scenario(name: "wof_read_algorithms") {
        let path = try makeImage("wof_read", size: 128 << 20)
        var fixtures: [WOFFixture] = []
        var models: [String: [UInt8]] = [:]
        func add(_ name: String, _ a: WOFAlgorithm, _ data: [UInt8], raw: Set<Int> = [], compress: (([UInt8]) -> [UInt8])? = nil) {
            models[name] = data
            fixtures.append(WOFFixture(name: name, size: UInt64(data.count), stream: wofStream(data, a, raw: raw, compress: compress),
                                       reparse: wofReparse(a.rawValue)))
        }
        for (i, a) in [WOFAlgorithm.xpress4K, .lzx, .xpress8K, .xpress16K].enumerated() {
            let cs = a.chunkSize
            let seed = UInt64(1000 * (i + 1))
            add("multi\(i).dll", a, sampleData(cs * 9 + cs / 3 + 7, seed: seed), raw: [2, 5])
            add("exact\(i).dll", a, sampleData(cs * 4, seed: seed + 1))
            add("one\(i).dll", a, sampleData(cs, seed: seed + 2))
            add("plus\(i).dll", a, sampleData(cs + 1, seed: seed + 3))
            add("tiny\(i).dll", a, sampleData(1, seed: seed + 4))
            add("small\(i).dll", a, Array("a small file that still shrinks: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".utf8))
            add("zeros\(i).dll", a, [UInt8](repeating: 0, count: cs * 3 + 100))
            var noise = Random(state: seed)
            add("noise\(i).dll", a, noise.bytes(cs * 2 + 999))   // nothing shrinks: all chunks stored
        }
        // LZX with every block type, and XPRESS without end marks.
        add("lzxmixed.dll", .lzx, sampleData(200_000, seed: 77)) {
            LZXEncoder.compress($0, blocks: [.aligned, .uncompressed, .verbatim, .verbatim, .aligned], blockTokens: 257)
        }
        add("lzxaligned.dll", .lzx, sampleData(150_001, seed: 78)) { LZXEncoder.compress($0, blocks: [.aligned]) }
        add("noend.dll", .xpress4K, sampleData(50_000, seed: 79)) { XpressEncoder.compress($0, endMark: false) }
        try addWOFFiles(path, fixtures)

        var v = try openWritable(path)
        for (i, f) in fixtures.enumerated() { try verifyReads(v, f.name, models[f.name]!, reads: 60, seed: UInt64(i)) }
        // Reads of two files turn about (their chunks share numbers in the chunk cache).
        var r = Random(state: 9)
        let a = try v.resolve("/multi0.dll"), b = try v.resolve("/exact0.dll")
        for _ in 0..<200 {
            for (f, m) in [(a, models["multi0.dll"]!), (b, models["exact0.dll"]!)] {
                let at = r.below(m.count), n = 1 + r.below(3000)
                try expect(try v.read(record: f.record, sequence: f.sequence, offset: UInt64(at), count: n) == Array(m[at..<min(m.count, at + n)]),
                           "alternating reads differ at \(at)")
            }
        }
        // The size on disk is the compressed stream's; the stream is not listed as an
        // extended attribute; the file can't be written, cut or have its streams changed.
        let multi = try v.resolve("/multi1.dll")
        let stream = v.namedStreams(multi).first { $0.nameString == "WofCompressedData" }!
        try expect(multi.allocatedSize == UInt64(stream.allocatedClusters) * UInt64(v.clusterSize) && multi.allocatedSize > 0,
                   "size on disk \(multi.allocatedSize)")
        try expect(v.xattrNames(multi).isEmpty, "compressed stream listed as an extended attribute: \(v.xattrNames(multi))")
        try expect(try v.xattr(multi, name: "WofCompressedData") == nil, "compressed stream readable as an extended attribute")
        for f in ["multi1.dll", "tiny0.dll", "noise2.dll"] {
            let n = try v.resolve("/" + f).record
            try expect(errnoOf { try v.write(record: n, offset: 0, bytes: [1, 2, 3]) } == EPERM, "\(f): write not refused")
            try expect(errnoOf { try v.truncate(record: n, size: 10) } == EPERM, "\(f): truncate not refused")
            try expect(errnoOf { try v.truncate(record: n, size: 1 << 20) } == EPERM, "\(f): growing not refused")
            try expect(errnoOf { try v.setXattr(record: n, name: "user.test", value: [1]) } == EPERM, "\(f): xattr change not refused")
        }
        // It can't be removed (like other placeholders), but renaming and moving it is fine.
        try expect(errnoOf { try v.remove(from: MFTRef.root, name: "multi2.dll") } == ENOTSUP, "removal not refused")
        let dir = try v.create(in: MFTRef.root, name: "System32", directory: true)
        try v.rename(from: MFTRef.root, name: "multi2.dll", to: dir.record, newName: "moved.dll", replace: false)
        let moved = try v.resolve("/System32/moved.dll")
        try expect(try v.read(record: moved.record, sequence: moved.sequence, offset: 10_000, count: 50_000) == Array(models["multi2.dll"]![10_000..<60_000]),
                   "moved file reads differently")
        try v.rename(from: dir.record, name: "moved.dll", to: MFTRef.root, newName: "multi2.dll", replace: false)
        try v.finishWriting()
        // Read again by a read-only volume.
        v = try NTFSVolume(device: try FileDevice(path: path, writable: false))
        for (i, f) in fixtures.enumerated() where i % 5 == 0 { try verifyReads(v, f.name, models[f.name]!, reads: 20, seed: UInt64(500 + i)) }
        return [path]
    },

    // 4 GiB and more of contents: the chunk table holds 64-bit entries (32-bit just below).
    // The contents are zeros (every chunk the same few compressed bytes) except chunks at the
    // start, on both sides of 4 GiB and at the end.
    Scenario(name: "wof_read_4gib_table") {
        let path = try makeImage("wof_big", size: 160 << 20)
        let cs = 32768
        let zeroChunk = LZXEncoder.compress([UInt8](repeating: 0, count: cs))
        var fixtures: [WOFFixture] = []
        var specials: [String: [Int: [UInt8]]] = [:]
        let sizes: [(String, UInt64)] = [("below.bin", UInt64(UInt32.max)), ("at.bin", 1 << 32), ("above.bin", (1 << 32) + 100_000)]
        for (k, (name, size)) in sizes.enumerated() {
            let count = Int((size + UInt64(cs) - 1) / UInt64(cs))
            let lastSize = Int(size - UInt64(count - 1) * UInt64(cs))
            var chunks = [[UInt8]](repeating: zeroChunk, count: count)
            var special: [Int: [UInt8]] = [:]
            for (j, c) in [0, 1, 70_000, 131_070, 131_071, count - 2, count - 1].enumerated() {
                let plain = sampleData(c == count - 1 ? lastSize : cs, seed: UInt64(10 * k + j))
                special[c] = plain
                // One of them stored as it is.
                chunks[c] = j == 2 ? plain : LZXEncoder.compress(plain, blocks: [.verbatim, .aligned], blockTokens: 2000)
                if chunks[c].count >= plain.count { chunks[c] = plain }
            }
            specials[name] = special
            let stream = wofStream(size: size, chunkSize: cs, chunks: chunks)
            try expect(stream.count < 16 << 20, "\(name): stream of \(stream.count) bytes")
            // The table's width as the format defines it.
            let entry = size > UInt64(UInt32.max) ? 8 : 4
            try expect(stream.count == (count - 1) * entry + chunks.reduce(0) { $0 + $1.count }, "\(name): table width")
            fixtures.append(WOFFixture(name: name, size: size, stream: stream, reparse: wofReparse(1)))
        }
        try addWOFFiles(path, fixtures)
        let v = try NTFSVolume(device: try FileDevice(path: path, writable: false))
        var r = Random(state: 4)
        for (name, size) in sizes {
            let f = try v.resolve("/" + name)
            try expect(f.size == size && f.data?.isWOFCompressed == true, "\(name): size \(f.size)")
            let special = specials[name]!
            func model(_ offset: UInt64, _ count: Int) -> [UInt8] {
                var out = [UInt8](repeating: 0, count: Int(min(UInt64(count), size - offset)))
                for i in out.indices {
                    let p = offset + UInt64(i)
                    if let s = special[Int(p / UInt64(cs))] { out[i] = s[Int(p % UInt64(cs))] }
                }
                return out
            }
            var ranges: [(UInt64, Int)] = [(0, 100_000), (size - 1, 10), (size - 70_000, 80_000), ((1 << 32) - 40_000, 39_999),
                                           (UInt64(131_070) * UInt64(cs) - 5, 3 * cs + 10), (UInt64(70_000) * UInt64(cs) - 1, cs + 2)]
            for _ in 0..<40 {
                let chunk = [0, 1, 70_000, 131_070, 131_071, Int(size / UInt64(cs)) - 1, r.below(131_072)][r.below(7)]
                ranges.append((UInt64(chunk) * UInt64(cs) + UInt64(r.below(cs)), 1 + r.below(70_000)))
            }
            for (offset, count) in ranges where offset < size {
                let got = try v.read(record: f.record, sequence: f.sequence, offset: offset, count: count)
                try expect(got == model(offset, count), "\(name): read of \(count) at \(offset) differs")
            }
        }
        return [path]
    },

    // Damage must give EIO, never a crash or zeros: reparse data, the chunk table, the stream,
    // Huffman codes. The reads run in child processes; the decoders are also fed damaged
    // chunks by the thousand there.
    Scenario(name: "wof_corrupt") {
        // The decoders, with chunks damaged on purpose.
        let good = XpressEncoder.compress(sampleData(4096, seed: 1))
        try expect(throwsCorrupt { try XpressHuffman.decompress(Array(good[0..<200]), outputSize: 4096) }, "XPRESS: cut inside the table")
        try expect(throwsCorrupt { try XpressHuffman.decompress(Array(good[0..<260]), outputSize: 4096) }, "XPRESS: cut after the table")
        try expect(throwsCorrupt { try XpressHuffman.decompress([UInt8](repeating: 0x11, count: 300), outputSize: 100) }, "XPRESS: over-subscribed code")
        try expect(throwsCorrupt { try XpressHuffman.decompress([UInt8](repeating: 0, count: 300), outputSize: 100) }, "XPRESS: empty code")
        try expect(throwsCorrupt { try XpressHuffman.decompress(good, outputSize: 70_000) }, "XPRESS: output larger than a table covers")
        // A match before the start of the chunk, one running past its end, a long length cut off.
        try expect(throwsCorrupt { try XpressHuffman.decompress(XpressEncoder.encode([.match(length: 5, offset: 1)], endMark: true), outputSize: 5) },
                   "XPRESS: match before the start")
        try expect(throwsCorrupt { try XpressHuffman.decompress(XpressEncoder.encode([.literal(1), .match(length: 500, offset: 1)], endMark: true), outputSize: 300) },
                   "XPRESS: match past the end")
        var cut = XpressEncoder.encode([.literal(1), .match(length: 500, offset: 1)], endMark: false)
        cut.removeLast(2)
        try expect(throwsCorrupt { try XpressHuffman.decompress(cut, outputSize: 501) }, "XPRESS: match length cut off")
        // The 16-bit length form must give at least what the 8-bit form can't.
        var table = [UInt8](repeating: 0, count: 256)
        table[0x30] = 0x30; table[0x31] = 0x23; table[0x80] = 0x02; table[0x8F] = 0x20
        try expect(throwsCorrupt { try XpressHuffman.decompress(table + [0xA8, 0xDC, 0, 0, 0xFF, 0x05, 0x00], outputSize: 300) }, "XPRESS: short 16-bit length")
        // A single used symbol (an incomplete code) decodes; its unused codeword does not.
        try expect(try XpressHuffman.decompress(XpressEncoder.encode([.literal(9)], endMark: false), outputSize: 1) == [9], "XPRESS: one-symbol code")
        var one = XpressEncoder.encode([.literal(9)], endMark: false)
        one[256] = 0xFF; one[257] = 0xFF
        try expect(throwsCorrupt { try XpressHuffman.decompress(one, outputSize: 1) }, "XPRESS: unused codeword")

        let recent: [UInt8] = [1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0]
        for type in [0, 4, 5, 6, 7] {
            try expect(throwsCorrupt { try LZX.decompress(lzxBits([(type, 3), (0, 1), (5, 16)], then: recent + [1, 2, 3, 4, 5, 0]), outputSize: 5) }, "LZX: block type \(type)")
        }
        try expect(throwsCorrupt { try LZX.decompress(lzxBits([(3, 3), (0, 1), (0, 16)], then: recent), outputSize: 5) }, "LZX: empty block")
        try expect(throwsCorrupt { try LZX.decompress(lzxBits([(3, 3), (0, 1), (6, 16)], then: recent + [1, 2, 3, 4, 5, 6]), outputSize: 5) }, "LZX: block larger than the chunk")
        try expect(throwsCorrupt { try LZX.decompress(lzxBits([(3, 3), (1, 1)], then: recent + [1, 2, 3, 4, 5, 6]), outputSize: 5) }, "LZX: 32768-byte block in a short chunk")
        try expect(throwsCorrupt { try LZX.decompress(lzxBits([(3, 3), (0, 1), (5, 16)], then: recent + [1, 2, 3]), outputSize: 5) }, "LZX: uncompressed block cut off")
        try expect(throwsCorrupt { try LZX.decompress(lzxBits([(3, 3), (0, 1), (5, 16)], then: [1, 0, 0]), outputSize: 5) }, "LZX: recent offsets cut off")
        try expect(throwsCorrupt { try LZX.decompress([], outputSize: 5) }, "LZX: empty input")
        try expect(throwsCorrupt { try LZX.decompress([UInt8](repeating: 0xFF, count: 5), outputSize: 5) }, "LZX: ones")
        // A verbatim block whose precode is over-subscribed (twenty 1-bit codewords).
        try expect(throwsCorrupt { try LZX.decompress(lzxBits([(1, 3), (0, 1), (5, 16)] + [(Int, Int)](repeating: (1, 4), count: 20), then: [0, 0, 0, 0]), outputSize: 5) },
                   "LZX: over-subscribed precode")
        // A match reaching before the chunk: an uncompressed block sets the recent offsets to
        // 9, then a verbatim block starts with a repeat match.
        let lzxGood = LZXEncoder.compress([UInt8](repeating: 5, count: 40))   // literal, then repeat matches at R0 = 1
        try expect(try LZX.decompress(lzxGood, outputSize: 40) == [UInt8](repeating: 5, count: 40), "LZX: repeat matches")
        let farRecent: [UInt8] = [9, 0, 0, 0, 9, 0, 0, 0, 9, 0, 0, 0]
        var far = lzxBits([(3, 3), (0, 1), (2, 16)], then: farRecent + [5, 5])
        far += LZXEncoder.compress([UInt8](repeating: 5, count: 40))
        try expect(throwsCorrupt { try LZX.decompress(far, outputSize: 42) }, "LZX: match before the start")
        try expect(throwsCorrupt { try LZX.decompress(lzxGood, outputSize: 41) }, "LZX: chunk shorter than its output")
        try expect(throwsCorrupt { try LZX.decompress(lzxGood, outputSize: 40_000) }, "LZX: output larger than the window")

        try expectChild(["woffuzz", "1"], [ChildExit.ok], "damaged chunks through the decoders")
        try expectChild(["woffuzz", "2"], [ChildExit.ok], "damaged chunks through the decoders (2)")

        // Files on a volume.
        let path = try makeImage("wof_corrupt", size: 128 << 20)
        let data = sampleData(4096 * 40 + 100, seed: 5, noise: false)
        let stream = wofStream(data, .xpress4K)
        let lzxData = sampleData(32768 * 6 + 5, seed: 6, noise: false)
        let lzxStream = wofStream(lzxData, .lzx)
        var fixtures: [WOFFixture] = [WOFFixture(name: "good.dll", size: UInt64(data.count), stream: stream, reparse: wofReparse(0))]
        var expectError: [String] = []
        func bad(_ name: String, size: Int? = nil, noStream: Bool = false, stream s: [UInt8]? = nil, reparse: [UInt8]? = nil) {
            fixtures.append(WOFFixture(name: name, size: UInt64(size ?? data.count), stream: noStream ? nil : (s ?? stream),
                                       reparse: reparse ?? wofReparse(0)))
            expectError.append(name)
        }
        // Reparse data: other versions, the WIM provider, an unknown algorithm, too short,
        // and the right data for another algorithm.
        bad("version.dll", reparse: wofReparse(0, version: 2))
        bad("provider.dll", reparse: wofReparse(0, provider: 1))
        bad("fileversion.dll", reparse: wofReparse(0, fileVersion: 3))
        bad("algorithm.dll", reparse: wofReparse(4))
        bad("shortreparse.dll", reparse: reparseValue(0x8000_0017, [1, 0, 0, 0, 2, 0, 0, 0]))
        bad("emptyreparse.dll", reparse: reparseValue(0x8000_0017, []))
        bad("wrongalgorithm.dll", reparse: wofReparse(1))
        bad("wrongchunks.dll", reparse: wofReparse(2))
        // The stream: none, empty, only part of the table, cut inside the chunks.
        bad("nostream.dll", noStream: true)
        bad("emptystream.dll", stream: [])
        bad("shorttable.dll", stream: Array(stream[0..<100]))
        bad("cutstream.dll", stream: Array(stream[0..<stream.count / 2]))
        bad("cutlast.dll", stream: Array(stream[0..<stream.count - 3]))
        // The contents are larger or smaller than the stream was made for.
        bad("larger.dll", size: data.count + 4096 * 3)
        bad("smaller.dll", size: data.count - 4096 * 3)
        // The chunk table: an entry past the stream, entries going down, an empty chunk, a
        // chunk larger than its data.
        func tabled(_ edit: (inout [UInt8]) -> Void) -> [UInt8] { var s = stream; edit(&s); return s }
        bad("tablepast.dll", stream: tabled { $0.setLE32(4 * 7, 0xFFFF_FF00) })
        bad("tabledown.dll", stream: tabled { $0.setLE32(4 * 7, $0.le32(4 * 6) - 1) })
        bad("tableempty.dll", stream: tabled { $0.setLE32(4 * 7, $0.le32(4 * 6)) })
        bad("tablehuge.dll", stream: tabled { $0.setLE32(4 * 7, $0.le32(4 * 6) + 5000); $0.setLE32(4 * 8, $0.le32(4 * 6) + 5001) })
        bad("tablefirst.dll", stream: tabled { $0.setLE32(0, 0) })
        // Chunk data: the code table of chunk 3 over-subscribed, zeroed, noise.
        let tableBytes = 4 * 40
        let chunk3 = tableBytes + Int(stream.le32(4 * 2))
        bad("codes.dll", stream: tabled { for i in 0..<256 { $0[chunk3 + i] = 0x22 } })
        bad("zeroed.dll", stream: tabled { for i in 0..<300 { $0[chunk3 + i] = 0 } })
        bad("lzxzeroed.dll", size: lzxData.count, stream: { var s = lzxStream; for i in 0..<64 { s[4 * 6 + Int(s.le32(4)) + i] = 0 }; return s }(), reparse: wofReparse(1))
        // Other placeholders stay unreadable even with such a stream.
        bad("dedup.vhd", reparse: reparseValue(0x8000_0013))
        bad("hsm.dat", reparse: reparseValue(0xC000_0004))
        bad("cloud.docx", reparse: reparseValue(0x9000_001A))
        try addWOFFiles(path, fixtures)
        // A dehydrated cloud file is marked for recall.
        var v = try openWritable(path)
        try v.setFileAttributes(record: try v.resolve("/cloud.docx").record, set: 0x0040_0000, clear: 0)
        try v.finishWriting()

        try expectChild(["read", path, "/good.dll"], [ChildExit.ok], "intact WOF file")
        for name in expectError {
            try expectChild(["read", path, "/" + name], [ChildExit.ntfsError], "read of \(name)")
            let f = try v.resolve("/" + name)
            // Every part of it: the damage may sit in one chunk only.
            var failed = false
            var at: UInt64 = 0
            while at < f.size, !failed {
                let e = errnoOf { _ = try v.read(record: f.record, sequence: f.sequence, offset: at, count: 4096) }
                try expect(e == nil || e == EIO, "\(name): read at \(at) gave errno \(e ?? 0)")
                failed = e != nil
                at += 4096
            }
            try expect(failed, "\(name): read without an error")
            try expect(errnoOf { try v.write(record: f.record, offset: 0, bytes: [1]) } == EPERM, "\(name): write not refused")
        }
        // The undamaged chunks of a file with one damaged chunk still read.
        let codes = try v.resolve("/codes.dll")
        try expect(try v.read(record: codes.record, sequence: codes.sequence, offset: 0, count: 3 * 4096) == Array(data[0..<3 * 4096]), "chunks before the damaged one")
        try expect(try v.read(record: codes.record, sequence: codes.sequence, offset: 4 * 4096, count: 5000) == Array(data[4 * 4096..<4 * 4096 + 5000]),
                   "chunks after the damaged one")
        try expect(errnoOf { _ = try v.read(record: codes.record, sequence: codes.sequence, offset: 3 * 4096 + 5, count: 1) } == EIO, "the damaged chunk")

        // Noise written over the stream's clusters of a copy: reads end with EIO or (no
        // checksums) other bytes, in a child process.
        let place = try wofStreamPlace(path, "good.dll")
        for round in 0..<6 {
            let img = try copyImage(path, "wof_noise\(round)")
            var r = Random(state: UInt64(round))
            let raw = try RawImage(img)
            let base = UInt64(place.lcn) * UInt64(place.clusterSize)
            switch round {
            case 0: raw.write(base, r.bytes(place.size))                        // all of it
            case 1: raw.write(base, [UInt8](repeating: 0xFF, count: place.size))
            case 2: raw.write(base, r.bytes(tableBytes))                        // the table only
            case 3: raw.write(base + UInt64(tableBytes), r.bytes(place.size - tableBytes))   // the chunks only
            default:
                for _ in 0..<200 { raw.write(base + UInt64(r.below(place.size)), [UInt8(truncatingIfNeeded: r.next())]) }
            }
            try expectChild(["read", img, "/good.dll"], [ChildExit.ok, ChildExit.ntfsError], "read of a stream with noise (\(round))")
            if round < 4 { try expectChild(["read", img, "/good.dll"], [ChildExit.ntfsError], "noise read without an error (\(round))") }
            try? FileManager.default.removeItem(atPath: img)
        }
        return [path]
    },

    // Optional: the decoders over a WIM archive made by Windows (NTFSTEST_WIM=path[@offset]).
    // WIM chunks are compressed like WOF chunks (32 KiB each), and the archive records the
    // SHA-1 of every file.
    Scenario(name: "wof_codecs_windows_wim") {
        guard let spec = ProcessInfo.processInfo.environment["NTFSTEST_WIM"] else {
            throw TestSkipped(reason: "NTFSTEST_WIM not set")
        }
        var file = spec
        var base: UInt64 = 0
        if let at = spec.lastIndex(of: "@"), let n = UInt64(spec[spec.index(after: at)...]) { file = String(spec[..<at]); base = n }
        let fh = try FileHandle(forReadingFrom: URL(fileURLWithPath: file))
        defer { try? fh.close() }
        func bytes(_ offset: UInt64, _ count: Int) throws -> [UInt8] {
            try fh.seek(toOffset: base + offset)
            return [UInt8](try fh.read(upToCount: count) ?? Data())
        }
        let h = try bytes(0, 208)
        try expect(h.count == 208 && Array(h[0..<5]) == Array("MSWIM".utf8), "not a WIM archive")
        let flags = h.le32(16), chunk = Int(h.le32(20))
        let lzx = flags & 0x4_0000 != 0
        try expect(lzx || flags & 0x2_0000 != 0, "the archive is not XPRESS or LZX compressed")
        try expect(chunk == 32768, "chunk size \(chunk)")
        try expect(h[55] & 4 == 0, "compressed lookup table")
        let table = try bytes(h.le64(56), Int(h.le64(64)))
        var files = 0, chunks = 0
        for i in 0..<table.count / 50 {
            let e = Array(table[i * 50..<i * 50 + 50])
            let stored = Int(e.le64(0) & 0x00FF_FFFF_FFFF_FFFF), original = Int(e.le64(16))
            // Compressed, not solid, and of a size to hold in memory.
            guard e[7] & 4 != 0, e[7] & 0x10 == 0, original > 0, original <= 256 << 20 else { continue }
            let res = try bytes(e.le64(8), stored)
            let count = (original + chunk - 1) / chunk
            let tableSize = (count - 1) * 4
            var out: [UInt8] = []
            out.reserveCapacity(original)
            for c in 0..<count {
                let from = c == 0 ? 0 : Int(res.le32((c - 1) * 4))
                let to = c == count - 1 ? res.count - tableSize : Int(res.le32(c * 4))
                let plain = min(chunk, original - c * chunk)
                try expect(from < to && tableSize + to <= res.count, "resource \(i): chunk table")
                let packed = Array(res[tableSize + from..<tableSize + to])
                if packed.count == plain { out += packed; continue }
                out += lzx ? try LZX.decompress(packed, outputSize: plain) : try XpressHuffman.decompress(packed, outputSize: plain)
                chunks += 1
            }
            try expect(Array(Insecure.SHA1.hash(data: Data(out))) == Array(e[30..<50]), "resource \(i) (\(original) bytes): SHA-1 differs")
            files += 1
        }
        print("  \(lzx ? "LZX" : "XPRESS"): \(files) files, \(chunks) compressed chunks match their SHA-1")
        try expect(files > 0, "no compressed files in the archive")
        return []
    },
]
