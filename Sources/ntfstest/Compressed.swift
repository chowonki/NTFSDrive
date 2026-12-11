import Foundation
import NTFSCore

// NTFS-compressed (LZNT1) file scenarios: the compressor on its own, then writes into
// compressed files (overwrite, append, data that stops compressing and compresses again,
// truncation, holes, a large mixed file, runlists in an attribute list, a full volume, small
// clusters, a seeded random run). Every check compares against a byte model, and the stored
// clusters are expanded by a decoder written here, not by the engine's.

// MARK: - An independent LZNT1 decoder

/// Expands LZNT1 chunks to at most `limit` bytes. nil when the data is malformed.
private func referenceLZNT1(_ src: [UInt8], limit: Int) -> [UInt8]? {
    var out: [UInt8] = []
    var p = 0
    while p + 1 < src.count, out.count < limit {
        let header = Int(src[p]) | Int(src[p + 1]) << 8
        if header == 0 { break }
        guard header & 0x7000 == 0x3000 else { return nil }          // signature 3
        let length = (header & 0xFFF) + 1
        let body = p + 2, next = body + length
        guard next <= src.count else { return nil }
        if header & 0x8000 == 0 {
            guard length == 4096 else { return nil }                   // Windows stores whole chunks
            out += src[body..<next]
        } else {
            var chunk: [UInt8] = []
            var q = body
            while q < next {
                var flags = src[q]; q += 1
                var n = 0
                while n < 8, q < next {
                    if flags & 1 == 0 {
                        chunk.append(src[q]); q += 1
                    } else {
                        guard q + 2 <= next, !chunk.isEmpty else { return nil }
                        let token = Int(src[q]) | Int(src[q + 1]) << 8
                        q += 2
                        // Offset bits: enough for the bytes already expanded (4 at least).
                        var offsetBits = 4
                        while (1 << offsetBits) < chunk.count { offsetBits += 1 }
                        let lengthBits = 16 - offsetBits
                        let distance = (token >> lengthBits) + 1
                        let count = (token & ((1 << lengthBits) - 1)) + 3
                        guard distance <= chunk.count, chunk.count + count <= 4096 else { return nil }
                        for _ in 0..<count { chunk.append(chunk[chunk.count - distance]) }
                    }
                    flags >>= 1
                    n += 1
                }
            }
            guard chunk.count <= 4096 else { return nil }
            out += chunk
            // A chunk in the middle expands to a whole one.
            if chunk.count < 4096, next + 1 < src.count, src[next] != 0 || src[next + 1] != 0 { return nil }
        }
        p = next
    }
    guard out.count <= limit else { return nil }
    return out + [UInt8](repeating: 0, count: limit - out.count)
}

// MARK: - Test data

private struct Rng {
    var s: UInt64
    mutating func next() -> UInt64 {
        s &+= 0x9E37_79B9_7F4A_7C15
        var z = s
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
    mutating func below(_ n: Int) -> Int { Int(next() % UInt64(n)) }
    mutating func bytes(_ n: Int) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: n)
        var i = 0
        while i < n {
            var x = next()
            for _ in 0..<8 where i < n { out[i] = UInt8(truncatingIfNeeded: x); x >>= 8; i += 1 }
        }
        return out
    }
}

/// Text-like bytes (they compress to a fraction).
private func textBytes(_ count: Int, seed: UInt64) -> [UInt8] {
    let words = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliett", "한글", "압축"]
    var rng = Rng(s: seed)
    var out: [UInt8] = []
    out.reserveCapacity(count + 16)
    while out.count < count {
        out += Array(words[rng.below(words.count)].utf8)
        out.append(rng.below(9) == 0 ? 10 : 32)
    }
    return Array(out[0..<count])
}

/// Bytes of mixed kinds in stretches of a few kilobytes to a few hundred: text, noise, zeros,
/// a repeated byte.
private func mixedBytes(_ count: Int, seed: UInt64) -> [UInt8] {
    var rng = Rng(s: seed ^ 0x5151)
    var out: [UInt8] = []
    out.reserveCapacity(count)
    while out.count < count {
        let n = min(count - out.count, 1 + rng.below(rng.below(4) == 0 ? 300_000 : 20_000))
        switch rng.below(5) {
        case 0: out += rng.bytes(n)
        case 1: out += [UInt8](repeating: 0, count: n)
        case 2: out += [UInt8](repeating: UInt8(rng.below(256)), count: n)
        default: out += textBytes(n, seed: rng.next())
        }
    }
    return out
}

// MARK: - A compressed file with its model

private final class CompressedFile {
    let path: String
    let name: String
    var v: NTFSVolume
    let record: UInt64
    let cs: Int
    var model: [UInt8] = []
    var unitBytes: Int { 16 * cs }
    /// Set for a file whose units were left uncompressed on purpose (they stay so until written).
    var plainUnits = false

    /// A new, empty compressed file on its own image.
    init(_ image: String, size: Int64 = 64 << 20, clusterSize: Int? = nil, name: String = "packed.bin") throws {
        path = try makeImage(image, size: size, options: .init(clusterSize: clusterSize))
        self.name = name
        v = try openWritable(path)
        cs = v.clusterSize
        record = try v.create(in: MFTRef.root, name: name, directory: false).record
        try v.setCompressed(record: record)
    }

    /// A file already on the volume, holding `model`.
    init(path: String, v: NTFSVolume, name: String, model: [UInt8]) throws {
        self.path = path
        self.name = name
        self.v = v
        cs = v.clusterSize
        record = try v.lookup(dirRecord: MFTRef.root, name: name).file.record
        self.model = model
    }

    func data() throws -> Attribute {
        guard let d = try v.file(record).data else { throw TestFailure(description: "no $DATA") }
        return d
    }
    func clusters() throws -> Int { Int(try data().allocatedClusters) }
    /// Clusters held by compression unit `u`.
    func clusters(unit u: Int) throws -> Int {
        let lo = Int64(u * 16), hi = lo + 16
        return try data().runs.reduce(0) { $0 + ($1.lcn == nil ? 0 : Int(max(0, min($1.vcn + $1.length, hi) - max($1.vcn, lo)))) }
    }

    func write(_ offset: Int, _ bytes: [UInt8]) throws {
        try v.write(record: record, offset: UInt64(offset), bytes: bytes)
        if model.count < offset + bytes.count { model += [UInt8](repeating: 0, count: offset + bytes.count - model.count) }
        model.replaceSubrange(offset..<offset + bytes.count, with: bytes)
    }
    func truncate(_ size: Int) throws {
        try v.truncate(record: record, size: UInt64(size))
        if size < model.count { model.removeSubrange(size...) } else { model += [UInt8](repeating: 0, count: size - model.count) }
    }
    func punch(_ offset: Int, _ length: Int) throws {
        try v.punchHole(record: record, offset: UInt64(offset), length: UInt64(length))
        let to = min(model.count, offset + length)
        if offset < to { for i in offset..<to { model[i] = 0 } }
    }

    /// Contents through the engine, the layout rules of every unit, and (with `raw`) the stored
    /// clusters expanded by the decoder above.
    func verify(_ what: String, raw: Bool = true, tidy: Bool = true) throws {
        let f = try v.file(record)
        guard let d = f.data else { throw TestFailure(description: "\(what): no $DATA") }
        try expect(d.isCompressed, "\(what): lost the compressed flag")
        try expect(d.size == UInt64(model.count), "\(what): size \(d.size), expected \(model.count)")
        var off = 0
        while off < model.count {
            let n = min(1 << 20, model.count - off)
            let got = try v.read(d, offset: UInt64(off), count: n)
            if got != Array(model[off..<off + n]) {
                let i = zip(got, model[off..<off + n]).enumerated().first { $0.element.0 != $0.element.1 }?.offset ?? got.count
                throw TestFailure(description: "\(what): contents differ at \(off + i) (unit \((off + i) / unitBytes))")
            }
            off += n
        }
        guard d.nonResident else { return }
        try expect(d.compressionUnit == 4, "\(what): compression unit \(d.compressionUnit)")
        let span = d.runs.last.map { $0.vcn + $0.length } ?? 0
        try expect(UInt64(span) * UInt64(cs) == d.allocatedSize, "\(what): runs span \(span) clusters, allocated size \(d.allocatedSize)")
        try expect(d.dataSize <= d.allocatedSize, "\(what): sizes \(d.dataSize)/\(d.allocatedSize)")
        try expect(f.allocatedSize == UInt64(d.allocatedClusters) * UInt64(cs), "\(what): size on disk \(f.allocatedSize)")
        guard tidy else { return }
        try expect(d.initializedSize == d.dataSize, "\(what): initialized \(d.initializedSize) of \(d.dataSize)")
        try expect(span % 16 == 0, "\(what): runs end inside a unit (\(span) clusters)")
        try expect(Int(span) == (model.count + unitBytes - 1) / unitBytes * 16, "\(what): \(span) clusters mapped for \(model.count) bytes")
        for (a, b) in zip(d.runs, d.runs.dropFirst()) { try expect(a.vcn + a.length == b.vcn, "\(what): runs not contiguous at VCN \(b.vcn)") }
        let image: RawImage?
        if raw { try v.finishWriting(); image = try RawImage(path) } else { image = nil }
        var ri = 0
        for u in 0..<Int(span) / 16 {
            let lo = Int64(u * 16), hi = lo + 16
            // The unit's runs: clusters first, then (maybe) a hole.
            var stored: [(lcn: Int64, count: Int)] = []
            var hole = false
            while ri < d.runs.count, d.runs[ri].vcn + d.runs[ri].length <= lo { ri += 1 }
            var k = ri
            while k < d.runs.count, d.runs[k].vcn < hi {
                let r = d.runs[k]
                let s = max(r.vcn, lo), e = min(r.vcn + r.length, hi)
                if let lcn = r.lcn {
                    try expect(!hole, "\(what): unit \(u) has clusters after its hole")
                    stored.append((lcn + (s - r.vcn), Int(e - s)))
                } else { hole = true }
                k += 1
            }
            let n = stored.reduce(0) { $0 + $1.count }
            let from = u * unitBytes, to = min(model.count, from + unitBytes)
            let want = Array(model[from..<to]) + [UInt8](repeating: 0, count: unitBytes - (to - from))
            let allZero = !want.contains { $0 != 0 }
            try expect((n == 0) == allZero, "\(what): unit \(u) holds \(n) clusters, all zeros: \(allZero)")
            guard n > 0, let image else { continue }
            var bytes: [UInt8] = []
            for s in stored { bytes += image.read(UInt64(s.lcn) * UInt64(cs), s.count * cs) }
            if n == 16 {
                try expect(bytes == want, "\(what): uncompressed unit \(u) differs on disk")
                // It is uncompressed only because compressing would not save a cluster.
                try expect(plainUnits || (NTFSCompression.compress(want).count + cs - 1) / cs >= 16, "\(what): unit \(u) left uncompressed though it compresses")
            } else {
                guard let plain = referenceLZNT1(bytes, limit: unitBytes) else {
                    throw TestFailure(description: "\(what): unit \(u) (\(n) clusters) is not valid LZNT1")
                }
                try expect(plain == want, "\(what): unit \(u) expands to different bytes")
            }
        }
    }

    /// The first $DATA fragment's header as stored.
    func rawHeader() throws -> (flags: UInt16, unit: UInt8, mappingPairs: Int, allocated: UInt64, total: UInt64) {
        try v.finishWriting()
        let raw = try RawImage(path)
        for n in [record] + (try v.file(record)).extensionRecords {
            var found: (UInt16, UInt8, Int, UInt64, UInt64)?
            try raw.editRecord(n) { b in
                var p = Int(b.le16(0x14))
                while p + 8 <= b.count, b.le32(p) != 0xFFFF_FFFF {
                    if b.le32(p) == 0x80, b[p + 9] == 0, b[p + 8] == 1, b.le64(p + 0x10) == 0 {
                        found = (b.le16(p + 12), b[p + 0x22], Int(b.le16(p + 0x20)), b.le64(p + 0x28), b.le64(p + 0x40))
                    }
                    p += Int(b.le32(p + 4))
                }
            }
            if let found { return found }
        }
        throw TestFailure(description: "no non-resident $DATA fragment at VCN 0")
    }

    /// Everything at a sync point: contents, checker, the stored header and the directory entry.
    func verifyStored(_ what: String, tidy: Bool = true) throws {
        try verify(what, tidy: tidy)
        try checkOpen(v, what)
        let d = try data()
        if d.nonResident {
            let h = try rawHeader()
            try expect(h.flags & 0x0001 != 0, "\(what): stored flags \(h.flags)")
            try expect(h.unit == 4, "\(what): stored compression unit \(h.unit)")
            try expect(h.mappingPairs >= 0x48, "\(what): short header")
            try expect(h.allocated == d.allocatedSize, "\(what): stored allocated size \(h.allocated)")
            try expect(h.total == UInt64(d.allocatedClusters) * UInt64(cs),
                       "\(what): total allocated \(h.total), the runs hold \(d.allocatedClusters) clusters")
        }
        let e = try v.lookup(dirRecord: MFTRef.root, name: name).entry
        try expect(e.fileName.dataSize == UInt64(model.count), "\(what): directory entry size \(e.fileName.dataSize)")
        try expect(e.fileName.allocatedSize == (try v.file(record)).allocatedSize,
                   "\(what): directory entry size on disk \(e.fileName.allocatedSize)")
        try expect(e.fileName.fileAttributes & 0x800 != 0, "\(what): directory entry lost the compressed attribute")
    }

    func reopen(_ what: String) throws {
        try v.finishWriting()
        try checkImage(path)
        v = try openWritable(path)
        try verify(what + " after reopening")
    }
}

private func expectNoSpace(_ what: String, _ body: () throws -> Void) throws {
    do { try body() } catch NTFSError.noSpace { return }
    throw TestFailure(description: "\(what): expected no space")
}

let compressedScenarios: [Scenario] = [
    // The compressor alone: what it makes expands to the same bytes with the engine's decoder
    // and with the one above, chunk by chunk, for every kind of data and length around the
    // chunk borders.
    Scenario(name: "compressed_lznt1_round_trip") {
        var rng = Rng(s: 20261211)
        var cases: [(String, [UInt8])] = []
        for n in [0, 1, 2, 3, 4, 15, 16, 17, 18, 4094, 4095, 4096, 4097, 4098, 8191, 8192, 8193, 12288, 65535, 65536, 65537] {
            cases.append(("random \(n)", rng.bytes(n)))
            cases.append(("zeros \(n)", [UInt8](repeating: 0, count: n)))
            cases.append(("text \(n)", textBytes(n, seed: UInt64(n))))
            cases.append(("period 1, \(n)", [UInt8](repeating: 0xA7, count: n)))
            for period in [2, 3, 5, 17, 255, 4095, 4096, 4097] {
                let unit = rng.bytes(period)
                cases.append(("period \(period), \(n)", (0..<n).map { unit[$0 % period] }))
            }
            // Noise with a repeat far back, at the very start and at the very end of a chunk.
            var far = rng.bytes(n)
            if n >= 64 { far.replaceSubrange(n - 20..<n, with: far[0..<20]) }
            cases.append(("far match \(n)", far))
        }
        for i in 0..<40 { cases.append(("mixed \(i)", mixedBytes(1 + rng.below(200_000), seed: UInt64(i)))) }
        // Few distinct bytes: many short matches at every distance.
        for i in 0..<10 { let n = 1 + rng.below(70_000); cases.append(("two letters \(i)", (0..<n).map { _ in UInt8(97 + rng.below(2)) })) }

        for (what, plain) in cases {
            let packed = NTFSCompression.compress(plain)
            try expect(NTFSCompression.decompress(packed, outputSize: plain.count) == plain, "\(what): the engine's decoder gives different bytes")
            // Chunk by chunk: headers, sizes, and the contents through the reference decoder.
            var p = 0, done = 0
            while done < plain.count {
                try expect(p + 2 <= packed.count, "\(what): chunks end at \(done) of \(plain.count)")
                let header = Int(packed[p]) | Int(packed[p + 1]) << 8
                let size = (header & 0xFFF) + 1
                let want = Array(plain[done..<min(plain.count, done + 4096)])
                try expect(header & 0x7000 == 0x3000, "\(what): chunk header \(String(header, radix: 16))")
                try expect(p + 2 + size <= packed.count, "\(what): chunk at \(done) runs past the end")
                let body = Array(packed[p + 2..<p + 2 + size])
                if header & 0x8000 == 0 {
                    try expect(body == want, "\(what): stored chunk at \(done) differs")
                } else {
                    try expect(size < want.count, "\(what): compressed chunk at \(done) is \(size) bytes for \(want.count)")
                    guard let got = referenceLZNT1(Array(packed[p..<p + 2 + size]), limit: 4096) else {
                        throw TestFailure(description: "\(what): chunk at \(done) is malformed")
                    }
                    try expect(Array(got[0..<want.count]) == want && !got[want.count...].contains { $0 != 0 }, "\(what): chunk at \(done) expands differently")
                }
                p += 2 + size
                done += want.count
            }
            try expect(p == packed.count, "\(what): \(packed.count - p) bytes after the last chunk")
            if what.hasPrefix("zeros") || what.hasPrefix("period 1,") {
                try expect(packed.count <= 8 * ((plain.count + 4095) / 4096), "\(what): \(packed.count) bytes for \(plain.count)")
            }
            if what.hasPrefix("text"), plain.count >= 4096 { try expect(packed.count < plain.count * 2 / 3, "\(what): only \(packed.count) of \(plain.count)") }
            if what.hasPrefix("random") { try expect(packed.count == plain.count + 2 * ((plain.count + 4095) / 4096), "\(what): \(packed.count) bytes for \(plain.count)") }
        }
        return []
    },

    // An existing file compressed afterwards, then overwritten in place: inside a chunk, across
    // chunks, across units, whole units, one byte. And the layout Windows may leave (every unit
    // uncompressed, the last one short): read, overwritten and appended to.
    Scenario(name: "compressed_overwrite_fixture") {
        let path = try makeImage("compressed_overwrite", size: 64 << 20)
        var v = try openWritable(path)
        let cs = v.clusterSize
        let unit = 16 * cs
        let contents = mixedBytes(20 * unit + 5000, seed: 1)
        for (name, recompress) in [("packed.bin", true), ("plain-units.bin", false)] {
            let r = try v.create(in: MFTRef.root, name: name, directory: false).record
            try v.write(record: r, offset: 0, bytes: contents)
            let before = try v.file(r).allocatedSize
            try v.setCompressed(record: r, recompress: recompress)
            let f = try v.file(r)
            try expect(f.data?.isCompressed == true && f.fileAttributes & 0x800 != 0, "\(name): not marked compressed")
            try expect(try v.read(f.data!, offset: 0, count: contents.count) == contents, "\(name): contents changed by compressing")
            if recompress { try expect(f.allocatedSize < before, "\(name): \(f.allocatedSize) bytes on disk, \(before) before") }
            else { try expect(f.allocatedSize == before && f.data!.runs.allSatisfy { $0.lcn != nil }, "\(name): clusters changed") }
        }
        try checkOpen(v, "fixtures")
        try v.finishWriting()
        try checkImage(path)

        for name in ["packed.bin", "plain-units.bin"] {
            v = try openWritable(path)
            let s = try CompressedFile(path: path, v: v, name: name, model: contents)
            let tidy = name == "packed.bin"
            s.plainUnits = !tidy
            try s.verify("\(name) fixture", tidy: tidy)
            var rng = Rng(s: 99)
            // Inside one chunk; across a chunk border; across a unit border; one byte; a whole unit.
            try s.write(3 * unit + 100, textBytes(300, seed: 5))
            try s.verify("\(name) inside a chunk", tidy: tidy)
            try s.write(5 * unit + 4096 - 7, rng.bytes(20))
            try s.write(7 * unit - 13, textBytes(40, seed: 6))
            try s.write(9 * unit + 12345, [0x5A])
            try s.write(11 * unit, rng.bytes(unit))
            try s.write(12 * unit, [UInt8](repeating: 0, count: unit))
            try s.write(13 * unit + 1, textBytes(3 * unit - 2, seed: 7))
            try s.verifyStored("\(name) overwritten", tidy: tidy)
            // The last (short) unit, then past the end.
            try s.write(20 * unit + 4000, textBytes(900, seed: 8))
            try s.verifyStored("\(name) last unit")
            try s.write(contents.count + 3, textBytes(2 * unit, seed: 9))
            try s.verifyStored("\(name) appended")
            try s.reopen(name)
            v = s.v
            try v.finishWriting()
        }
        return [path]
    },

    // Appends: from an empty compressed file (resident data first, then clusters), in odd
    // pieces, byte by byte across chunk and unit borders, and far past the end.
    Scenario(name: "compressed_append") {
        let s = try CompressedFile("compressed_append")
        try expect(try !s.data().nonResident && s.data().isCompressed, "new compressed file")
        try s.write(0, textBytes(100, seed: 1))
        try s.verifyStored("resident")
        try expect(try !s.data().nonResident, "100 bytes left the record")
        try s.write(100, textBytes(3000, seed: 2))
        try s.verifyStored("out of the record")
        try expect(try s.data().nonResident && s.clusters() == 1, "\(try s.clusters()) clusters for 3100 bytes of text")
        var rng = Rng(s: 7)
        for i in 0..<60 {
            let n = [1, 7, 500, 4096, 4097, 9000, 65536, 70001][i % 8]
            try s.write(s.model.count, i % 5 == 4 ? rng.bytes(n) : textBytes(n, seed: UInt64(i)))
            if i % 10 == 9 { try s.verify("append \(i)") }
        }
        try s.verifyStored("appended")
        // Byte by byte over a chunk border and a unit border.
        try s.truncate(s.unitBytes * 9 - 4096 - 5)
        for i in 0..<10 { try s.write(s.model.count, [UInt8(65 + i)]) }
        try s.truncate(s.unitBytes * 10 - 5)
        for i in 0..<10 { try s.write(s.model.count, [UInt8(97 + i)]) }
        try s.verifyStored("byte by byte")
        // Far past the end: the gap is holes.
        let held = try s.clusters()
        try s.write(s.model.count + 300 * s.unitBytes + 77, textBytes(1000, seed: 3))
        try s.verifyStored("far append")
        try expect(try s.clusters() <= held + 1, "the gap took \(try s.clusters() - held) clusters")
        try s.reopen("appended")
        return [s.path]
    },

    // The same ranges rewritten with noise (the units go to 16 clusters), with text again (a
    // few clusters), with zeros (none).
    Scenario(name: "compressed_incompressible_and_back") {
        let s = try CompressedFile("compressed_back")
        let unit = s.unitBytes
        var rng = Rng(s: 3)
        try s.write(0, textBytes(8 * unit, seed: 1))
        try s.verifyStored("text")
        let small = try s.clusters()
        try expect(small < 8 * 8, "text takes \(small) clusters")
        let free = try s.v.freeClusters()
        try s.write(0, rng.bytes(8 * unit))
        try s.verifyStored("noise")
        try expect(try s.clusters() == 8 * 16, "noise takes \(try s.clusters()) clusters")
        try expect(try s.v.freeClusters() == free - UInt64(8 * 16 - small), "free space after noise")
        // Half a unit of noise leaves it compressible (the other half is text): fewer than 16.
        try s.write(2 * unit, textBytes(unit / 2, seed: 4))
        try expect(try s.clusters(unit: 2) < 16 && s.clusters(unit: 2) > 8, "half text unit: \(try s.clusters(unit: 2)) clusters")
        // One chunk of noise in a unit of text: that chunk is stored as it is, the unit stays compressed.
        try s.write(0, textBytes(8 * unit, seed: 5))
        try s.write(5 * unit + 8192, rng.bytes(4096))
        try s.verifyStored("text again")
        try expect(try s.clusters() <= small + 2 && s.v.freeClusters() >= free - 2, "text again takes \(try s.clusters()) clusters (\(small) at first)")
        try s.write(3 * unit, [UInt8](repeating: 0, count: 2 * unit))
        try s.verifyStored("zeros")
        try expect(try s.clusters(unit: 3) == 0 && s.clusters(unit: 4) == 0, "zero units hold clusters")
        for round in 0..<6 {
            try s.write(round * unit / 2 + 33, round % 2 == 0 ? rng.bytes(3 * unit) : textBytes(3 * unit, seed: UInt64(round)))
            try s.verify("round \(round)")
        }
        try s.verifyStored("rounds")
        try s.write(0, [UInt8](repeating: 0, count: s.model.count))
        try s.verifyStored("all zeros")
        try expect(try s.clusters() == 0 && s.v.freeClusters() == free + UInt64(small), "all zeros: \(try s.clusters()) clusters")
        try s.reopen("back")
        return [s.path]
    },

    // Shorter (inside a chunk, on a chunk border, on a unit border, to nothing) and longer
    // (the new part reads as zeros and takes no clusters), with what was cut off gone for good.
    Scenario(name: "compressed_truncate") {
        let s = try CompressedFile("compressed_truncate")
        let unit = s.unitBytes
        var rng = Rng(s: 11)
        try s.write(0, mixedBytes(30 * unit + 777, seed: 2))
        try s.write(10 * unit, rng.bytes(4 * unit))
        try s.verifyStored("written")
        let free0 = try s.v.freeClusters() + UInt64(try s.clusters())
        for size in [28 * unit + 5000, 28 * unit + 4096, 20 * unit, 13 * unit + 1, 12 * unit + unit - 1, 11 * unit + 100] {
            let before = try s.clusters()
            try s.truncate(size)
            try s.verifyStored("cut to \(size)")
            try expect(try s.clusters() <= before, "cut to \(size): more clusters")
            try expect(try s.v.freeClusters() + UInt64(try s.clusters()) == free0, "cut to \(size): clusters leaked")
            // Longer again: zeros where the cut data was, and no clusters for them.
            let held = try s.clusters()
            try s.truncate(size + 3 * unit + 9)
            try s.verifyStored("grown from \(size)")
            try expect(try s.clusters() == held, "growing took \(try s.clusters() - held) clusters")
            try s.truncate(size)
        }
        // A cut inside an uncompressed unit of noise leaves fewer than 16 clusters there.
        try expect(try s.clusters(unit: 11) < 16 && s.clusters(unit: 11) > 0, "unit 11: \(try s.clusters(unit: 11)) clusters")
        try s.truncate(40 * unit)
        try s.write(35 * unit + 5, textBytes(100, seed: 1))
        try s.verifyStored("grown and written")
        try s.reopen("truncated")
        try s.truncate(1)
        try s.verifyStored("one byte")
        try s.truncate(0)
        try s.verifyStored("empty")
        try expect(try s.clusters() == 0 && s.v.freeClusters() == free0, "empty file holds clusters")
        try s.write(0, textBytes(5 * unit, seed: 4))
        try s.verifyStored("written again")
        // From resident data straight to a long file.
        let t = try s.v.create(in: MFTRef.root, name: "grown.bin", directory: false).record
        try s.v.setCompressed(record: t)
        try s.v.write(record: t, offset: 0, bytes: Array("resident".utf8))
        try s.v.truncate(record: t, size: UInt64(100 * unit))
        let d = try s.v.file(t).data!
        try expect(d.nonResident && d.isCompressed && d.allocatedClusters == 1 && d.dataSize == UInt64(100 * unit), "grown.bin: \(d.allocatedClusters) clusters")
        try expect(try s.v.read(d, offset: 0, count: 100) == Array("resident".utf8) + [UInt8](repeating: 0, count: 92), "grown.bin contents")
        try checkOpen(s.v, "grown.bin")
        return [s.path]
    },

    // Units of zeros are holes: written as zeros, left out by a write far away, or zeroed
    // afterwards (FSCTL_SET_ZERO_DATA: whole units go, the edges are stored afresh).
    Scenario(name: "compressed_sparse_units") {
        let s = try CompressedFile("compressed_sparse")
        let unit = s.unitBytes
        try s.truncate(50 * unit)
        try s.verifyStored("all holes")
        try expect(try s.clusters() == 0, "a file of zeros holds \(try s.clusters()) clusters")
        try s.write(7 * unit + 100, textBytes(50, seed: 1))
        try s.write(20 * unit - 10, textBytes(20, seed: 2))
        try s.verifyStored("three units")
        try expect(try s.clusters() == 3, "\(try s.clusters()) clusters for three small writes")
        // Zeros written into a hole stay a hole; zeros over data make one.
        try s.write(30 * unit, [UInt8](repeating: 0, count: 3 * unit + 5))
        try s.write(7 * unit, [UInt8](repeating: 0, count: unit))
        try s.verifyStored("zeros written")
        try expect(try s.clusters() == 2, "\(try s.clusters()) clusters after zeros")
        var rng = Rng(s: 5)
        try s.write(0, rng.bytes(50 * unit))
        let free = try s.v.freeClusters()
        try s.punch(3 * unit + 500, 10 * unit)                 // edges inside units 3 and 13
        try s.verifyStored("punched")
        try expect(try s.v.freeClusters() >= free + UInt64(9 * 16), "the hole freed \(try s.v.freeClusters() - free) clusters")
        try s.punch(20 * unit, 2 * unit)                       // whole units exactly
        try s.punch(30 * unit + 1, 100)                        // inside one unit
        try s.punch(45 * unit + 7, 100 * unit)                 // past the end
        try s.verifyStored("punched more")
        // The sparse flag on top (Windows allows both): nothing else changes.
        try s.v.setSparse(record: s.record)
        try expect(try s.data().isSparse && s.data().isCompressed, "flags \(try s.data().flags)")
        try s.write(21 * unit + 3, textBytes(2 * unit, seed: 9))
        try s.punch(0, unit + 1)
        try s.truncate(48 * unit + 5)
        try s.verifyStored("sparse and compressed")
        try s.reopen("sparse units")
        return [s.path]
    },

    // 50 MB of mixed data, written in pieces of odd sizes, then overwritten in places.
    Scenario(name: "compressed_large_mixed") {
        let s = try CompressedFile("compressed_large", size: 200 << 20)
        let total = 50 << 20
        let contents = mixedBytes(total, seed: 50)
        var rng = Rng(s: 50)
        var at = 0
        while at < total {
            let n = min(total - at, [1 << 20, 4 << 20, 333_333, 65536, 5_000_001][rng.below(5)])
            try s.write(at, Array(contents[at..<at + n]))
            at += n
        }
        try s.verifyStored("written")
        let held = try s.clusters()
        try expect(held * s.cs < total * 3 / 4 && held * s.cs > total / 10, "\(held) clusters for 50 MB of mixed data")
        try s.reopen("large")
        for i in 0..<40 {
            let n = 1 + rng.below(i % 4 == 0 ? 3 << 20 : 100_000)
            let offset = rng.below(total - n)
            try s.write(offset, i % 3 == 0 ? rng.bytes(n) : (i % 3 == 1 ? textBytes(n, seed: UInt64(i)) : [UInt8](repeating: 0, count: n)))
        }
        try s.verifyStored("overwritten")
        try s.truncate(total / 2 + 12345)
        try s.verifyStored("halved")
        try s.reopen("large, rewritten")
        return [s.path]
    },

    // A compressed file has a run or two per unit: the runlist soon continues in extension
    // records (attribute list). Rewriting, cutting and emptying it work there too.
    Scenario(name: "compressed_attribute_list") {
        let s = try CompressedFile("compressed_list", size: 128 << 20)
        let unit = s.unitBytes
        let count = 1200
        var rng = Rng(s: 8)
        for u in 0..<count {
            // Units of different stored sizes, so neighbouring runs don't join.
            try s.write(u * unit, rng.bytes(4096 * (1 + u % 3)) + textBytes(3000, seed: UInt64(u)))
        }
        try s.truncate(count * unit)
        var layout = try dataLayout(s.v, s.record)
        try expect(layout.list && layout.extensions >= 2, "runlist did not move out: \(layout)")
        try s.verifyStored("fragmented")
        try s.reopen("fragmented")
        for u in stride(from: 5, to: count, by: 9) { try s.write(u * unit + 4000, rng.bytes(200)) }
        try s.write(300 * unit + 11, textBytes(200 * unit, seed: 77))
        try s.verifyStored("rewritten")
        try s.punch(600 * unit + 5, 150 * unit)
        try s.write(100 * unit, rng.bytes(64 * unit))
        try s.verifyStored("punched and noise")
        try s.reopen("list rewritten")
        let free = try s.v.freeClusters()
        let held = try s.clusters()
        try s.truncate(40 * unit + 3)
        try s.verifyStored("cut down")
        try expect(try s.v.freeClusters() >= free + UInt64(held - (try s.clusters())), "the cut freed too few clusters")
        try s.truncate(0)
        layout = try dataLayout(s.v, s.record)
        try expect(layout.runs == 0 && layout.extensions <= 1, "empty file keeps \(layout)")
        try s.verifyStored("emptied")
        try s.write(0, textBytes(3 * unit, seed: 1))
        try s.verifyStored("written again")
        return [s.path]
    },

    // A full volume: a write that needs more clusters than there are changes nothing and leaks
    // nothing; one that fits (it compresses) goes through; cutting the file always works.
    Scenario(name: "compressed_full_volume") {
        let s = try CompressedFile("compressed_full", size: 32 << 20)
        let unit = s.unitBytes
        var rng = Rng(s: 21)
        try s.write(0, textBytes(20 * unit, seed: 1))
        try s.write(4 * unit, rng.bytes(3 * unit))
        try s.verifyStored("before filling")
        _ = try fillVolume(s.v, leaveClusters: 20)
        let free = try s.v.freeClusters()
        try expect(free <= 20 && free >= 8, "\(free) clusters left")
        let layout = try s.data().runs
        // Noise over text needs 32 clusters; there are 20.
        try expectNoSpace("noise over two units") { try s.v.write(record: s.record, offset: UInt64(10 * unit), bytes: rng.bytes(2 * unit)) }
        try expectNoSpace("noise past the end") { try s.v.write(record: s.record, offset: UInt64(s.model.count), bytes: rng.bytes(2 * unit)) }
        try expectNoSpace("noise across the end") { try s.v.write(record: s.record, offset: UInt64(s.model.count - 100), bytes: rng.bytes(2 * unit)) }
        try s.verifyStored("after refused writes")
        try expect(try s.data().runs == layout, "a refused write changed the runlist")
        try expect(try s.v.freeClusters() == free, "refused writes leaked \(free - (try s.v.freeClusters())) clusters")
        // Text over text, and a far append, fit.
        try s.write(12 * unit + 9, textBytes(unit, seed: 3))
        try s.write(s.model.count + 1000 * unit, textBytes(100, seed: 4))
        try s.verifyStored("writes that fit")
        // A long write is made in pieces: the pieces that fit stay, and the model follows what
        // the file then holds.
        let big = rng.bytes(200 * unit)
        do {
            try s.v.write(record: s.record, offset: 0, bytes: big)
            throw TestFailure(description: "200 units of noise fit a full volume")
        } catch NTFSError.noSpace {}
        let d = try s.data()
        try expect(d.dataSize == UInt64(s.model.count), "size changed to \(d.dataSize)")
        let now = try s.v.read(d, offset: 0, count: big.count)
        let done = zip(now, big).enumerated().first { $0.element.0 != $0.element.1 }?.offset ?? big.count
        try expect(done % (64 * unit) == 0 && done < big.count, "\(done) bytes of the long write stayed")
        s.model.replaceSubrange(0..<done, with: big[0..<done])
        try s.verifyStored("after a long refused write")
        // Use up what is left, then cut inside a unit of noise: no room to store that unit
        // afresh, so it keeps its clusters; everything past it is freed.
        let rest = try s.v.create(in: MFTRef.root, name: "rest.bin", directory: false).record
        var step = try s.v.freeClusters()
        while step > 0, try s.v.freeClusters() > 0 {
            let size = (try s.v.file(rest)).size
            do { try s.v.truncate(record: rest, size: size + step * UInt64(s.cs)) } catch NTFSError.noSpace { step /= 2 }
        }
        try expect(try s.v.freeClusters() == 0, "volume not full")
        try expect(try s.clusters(unit: 5) == 16, "unit 5 is not noise")
        try expectNoSpace("noise over noise, nothing free") { try s.v.write(record: s.record, offset: UInt64(5 * unit), bytes: rng.bytes(unit)) }
        try expectNoSpace("growing resident data out") {
            let r = try s.v.create(in: MFTRef.root, name: "small.bin", directory: false).record
            try s.v.setCompressed(record: r)
            try s.v.write(record: r, offset: 0, bytes: textBytes(5000, seed: 1))
        }
        try s.verifyStored("full")
        try s.truncate(5 * unit + 5000)
        try s.verifyStored("cut on a full volume", tidy: false)
        try expect(try s.clusters(unit: 5) == 16 && s.data().initializedSize == UInt64(s.model.count), "unit 5 after the cut: \(try s.clusters(unit: 5)) clusters")
        try expect(try s.v.freeClusters() > 0, "the cut freed nothing")
        // What the kept clusters still hold past the new end does not come back.
        try s.truncate(7 * unit)
        try s.verifyStored("grown after the cut")
        try s.write(5 * unit + 6000, textBytes(10, seed: 2))
        try s.verifyStored("written after the cut")
        try s.reopen("full volume")
        return [s.path]
    },

    // A seeded random run (writes of every kind of data, cuts, growth, zeroed ranges) against
    // the byte model, with clusters of 512, 1024 and 4096 bytes.
    Scenario(name: "compressed_random_model") {
        var images: [String] = []
        for clusterSize in [512, 1024, 4096] {
            let s = try CompressedFile("compressed_random_\(clusterSize)", size: 48 << 20, clusterSize: clusterSize)
            try expect(s.cs == clusterSize, "cluster size \(s.cs)")
            let unit = s.unitBytes
            let limit = 40 * unit
            var rng = Rng(s: UInt64(clusterSize))
            let free0 = try s.v.freeClusters()
            for step in 0..<260 {
                let what = "\(clusterSize) step \(step)"
                switch rng.below(10) {
                case 0:
                    try s.truncate(rng.below(limit))
                case 1:
                    let offset = rng.below(max(1, s.model.count))
                    try s.punch(offset, 1 + rng.below(4 * unit))
                default:
                    let n = 1 + rng.below([10, 5000, unit, 3 * unit][rng.below(4)])
                    let offset = rng.below(limit - n)
                    let bytes: [UInt8]
                    switch rng.below(4) {
                    case 0: bytes = rng.bytes(n)
                    case 1: bytes = [UInt8](repeating: 0, count: n)
                    default: bytes = mixedBytes(n, seed: rng.next())
                    }
                    try s.write(offset, bytes)
                }
                try s.verify(what, raw: step % 20 == 19)
                if step % 65 == 64 { try s.verifyStored(what) }
                if step == 130 { try s.reopen(what) }
            }
            try s.verifyStored("\(clusterSize) done")
            try s.truncate(0)
            try s.verifyStored("\(clusterSize) emptied")
            try expect(try s.v.freeClusters() == free0, "\(clusterSize): \(Int64(free0) - Int64(try s.v.freeClusters())) clusters leaked")
            try s.v.finishWriting()
            images.append(s.path)
        }
        return images
    },

    // A compressed file whose initialized size is below its size (Windows leaves that after
    // growing a file): the rest reads as zeros whatever its clusters hold, and stays zeros when
    // the file is written, grown or cut.
    Scenario(name: "compressed_initialized_size") {
        var images: [String] = []
        for variant in 0..<3 {
            let s = try CompressedFile("compressed_init_\(variant)")
            let unit = s.unitBytes
            var rng = Rng(s: UInt64(variant))
            try s.write(0, textBytes(3 * unit, seed: 1) + rng.bytes(3 * unit + 100))
            try s.v.finishWriting()
            let valid = 2 * unit + 1000 + variant * 2 * unit            // inside unit 2 (text) or 4 (noise) ...
            let initialized = variant == 2 ? 4 * unit : valid           // ... or on a unit border
            let raw = try RawImage(s.path)
            try raw.editRecord(s.record) { b in
                guard let p = RawImage.findAttribute(b, 0x80) else { throw TestFailure(description: "no $DATA") }
                b.setLE64(p + 0x38, UInt64(initialized))
            }
            s.v = try openWritable(s.path)
            for i in initialized..<s.model.count { s.model[i] = 0 }
            try expect(try s.data().initializedSize == UInt64(initialized), "initialized size not planted")
            try s.verify("planted", tidy: false)
            try checkOpen(s.v, "planted")
            switch variant {
            case 0: try s.write(100, textBytes(50, seed: 2))             // before the initialized size
            case 1: try s.write(5 * unit + 9, textBytes(50, seed: 2))    // past it
            default: try s.truncate(9 * unit)
            }
            try s.verifyStored("variant \(variant)")
            try expect(try s.clusters() <= (initialized + s.cs - 1) / s.cs + 1, "variant \(variant): \(try s.clusters()) clusters for \(initialized) initialized bytes")
            try s.reopen("variant \(variant)")
            try s.v.finishWriting()
            images.append(s.path)
        }
        return images
    },

    // Clusters above 4096 bytes: Windows does not compress there, and neither does this engine.
    Scenario(name: "compressed_large_clusters_refused") {
        let path = try makeImage("compressed_refused", size: 64 << 20, options: .init(clusterSize: 8192))
        let v = try openWritable(path)
        let r = try v.create(in: MFTRef.root, name: "a.bin", directory: false).record
        do {
            try v.setCompressed(record: r)
            throw TestFailure(description: "compression accepted with 8192-byte clusters")
        } catch NTFSError.unsupported {}
        try v.write(record: r, offset: 0, bytes: textBytes(100_000, seed: 1))
        try expect(try v.file(r).data?.isCompressed == false, "the file got compressed")
        try v.finishWriting()
        return [path]
    },
]
