import Foundation
import NTFSCore

// Sparse file scenarios: writes into holes (middle, start, end, across hole + data + hole),
// growing and shrinking, the initialized size, runlists fragmented into an attribute list,
// a full volume (nothing changes, nothing leaks), the header Windows expects (long form,
// compression unit, total allocated), and a seeded random run against a byte model.

/// A sparse file on its own image, with the bytes it must hold.
private final class SparseFile {
    let path: String
    var v: NTFSVolume
    let record: UInt64
    let cs: Int
    var model: [UInt8] = []

    init(_ name: String, size: Int64 = 64 << 20) throws {
        path = try makeImage(name, size: size)
        v = try openWritable(path)
        cs = v.clusterSize
        record = try v.create(in: MFTRef.root, name: "sparse.bin", directory: false).record
        try v.setSparse(record: record)
    }

    func data() throws -> Attribute {
        guard let d = try v.file(record).data else { throw TestFailure(description: "no $DATA") }
        return d
    }
    /// Clusters the file holds.
    func clusters() throws -> Int { Int(try data().allocatedClusters) }

    func write(_ offset: Int, _ bytes: [UInt8]) throws {
        try v.write(record: record, offset: UInt64(offset), bytes: bytes)
        if model.count < offset + bytes.count { model += [UInt8](repeating: 0, count: offset + bytes.count - model.count) }
        model.replaceSubrange(offset..<offset + bytes.count, with: bytes)
    }
    /// Writes the pattern for `tag` over `clusters` whole clusters at cluster `at`.
    func writeClusters(_ at: Int, _ count: Int, tag: UInt64) throws {
        try write(at * cs, patternBytes(tag: tag, offset: UInt64(at * cs), count: count * cs))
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

    /// The contents and the attribute's own consistency, as the open volume sees them.
    func verify(_ what: String) throws {
        let f = try v.file(record)
        guard let d = f.data else { throw TestFailure(description: "\(what): no $DATA") }
        try expect(d.size == UInt64(model.count), "\(what): size \(d.size), expected \(model.count)")
        if d.nonResident {
            try expect(d.isSparse, "\(what): lost the sparse flag")
            let span = d.runs.last.map { $0.vcn + $0.length } ?? 0
            try expect(UInt64(span) * UInt64(cs) == d.allocatedSize, "\(what): runs span \(span) clusters, allocated size \(d.allocatedSize)")
            try expect(d.initializedSize <= d.dataSize && d.dataSize <= d.allocatedSize,
                       "\(what): sizes \(d.initializedSize)/\(d.dataSize)/\(d.allocatedSize)")
            for (a, b) in zip(d.runs, d.runs.dropFirst()) {
                try expect(a.vcn + a.length == b.vcn, "\(what): runs not contiguous at VCN \(b.vcn)")
                let joinable = (a.lcn == nil && b.lcn == nil) || (a.lcn != nil && b.lcn != nil && a.lcn! + a.length == b.lcn!)
                // (Runs in different attribute records stay apart.)
                try expect(!joinable || f.hasAttributeList, "\(what): runs at VCN \(a.vcn) and \(b.vcn) should be one")
            }
            try expect(f.allocatedSize == UInt64(d.allocatedClusters) * UInt64(cs), "\(what): size on disk \(f.allocatedSize)")
        }
        var off = 0
        while off < model.count {
            let n = min(1 << 20, model.count - off)
            let got = try v.read(d, offset: UInt64(off), count: n)
            if got != Array(model[off..<off + n]) {
                let i = zip(got, model[off..<off + n]).enumerated().first { $0.element.0 != $0.element.1 }?.offset ?? got.count
                throw TestFailure(description: "\(what): contents differ at \(off + i) (cluster \((off + i) / cs))")
            }
            off += n
        }
    }

    /// The first $DATA fragment's header as stored: (flags, compression unit, mapping pairs
    /// offset, allocated size, total allocated).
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
    func verifyStored(_ what: String) throws {
        try verify(what)
        try checkOpen(v, what)
        let d = try data()
        if d.nonResident {
            let h = try rawHeader()
            try expect(h.flags & 0x8000 != 0, "\(what): stored flags \(h.flags)")
            try expect(h.mappingPairs >= 0x48, "\(what): short header")
            try expect(h.allocated == d.allocatedSize, "\(what): stored allocated size \(h.allocated)")
            try expect(h.total == UInt64(d.allocatedClusters) * UInt64(cs),
                       "\(what): total allocated \(h.total), the runs hold \(d.allocatedClusters) clusters")
        }
        let e = try v.lookup(dirRecord: MFTRef.root, name: "sparse.bin").entry
        try expect(e.fileName.dataSize == UInt64(model.count), "\(what): directory entry size \(e.fileName.dataSize)")
        try expect(e.fileName.allocatedSize == (try v.file(record)).allocatedSize,
                   "\(what): directory entry size on disk \(e.fileName.allocatedSize)")
        try expect(e.fileName.fileAttributes & 0x200 != 0, "\(what): directory entry lost the sparse attribute")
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

let sparseScenarios: [Scenario] = [
    // Writes into holes: in the middle, at the start, at the end, and across hole + data + hole,
    // on and off cluster boundaries. Only the clusters written get allocated.
    Scenario(name: "sparse_write_into_holes") {
        let s = try SparseFile("sparse_holes")
        let cs = s.cs
        try s.truncate(256 * cs)
        try expect(try s.clusters() == 0, "a grown sparse file holds \(try s.clusters()) clusters")
        try s.verifyStored("all hole")
        // Middle, whole clusters.
        try s.writeClusters(100, 8, tag: 1)
        try expect(try s.clusters() == 8, "middle write: \(try s.clusters()) clusters")
        try s.verifyStored("middle")
        // Start, ending inside a cluster.
        try s.write(0, patternBytes(tag: 2, offset: 0, count: 3 * cs + 700))
        try expect(try s.clusters() == 12, "start write: \(try s.clusters()) clusters")
        try s.verify("start")
        // End, starting inside a cluster.
        try s.write(250 * cs + 123, patternBytes(tag: 3, offset: 9, count: 6 * cs - 123))
        try expect(try s.clusters() == 18, "end write: \(try s.clusters()) clusters")
        try s.verifyStored("end")
        // Hole + data + hole in one write, both edges inside clusters.
        try s.write(96 * cs + 17, patternBytes(tag: 4, offset: 0, count: 16 * cs + 5))
        try expect(try s.clusters() == 18 + 4 + 5, "spanning write: \(try s.clusters()) clusters")
        try s.verifyStored("hole + data + hole")
        // Inside one cluster of a hole: the rest of that cluster reads as zeros.
        try s.write(50 * cs + 1000, [0xAB, 0xCD, 0xEF])
        try expect(try s.clusters() == 28, "small write: \(try s.clusters()) clusters")
        try s.verify("inside a cluster")
        // Over data only: nothing new.
        try s.write(101 * cs + 5, patternBytes(tag: 5, offset: 0, count: 2 * cs))
        try expect(try s.clusters() == 28, "overwrite allocated: \(try s.clusters()) clusters")
        // Zeros don't make holes.
        try s.write(100 * cs, [UInt8](repeating: 0, count: 4 * cs))
        try expect(try s.clusters() == 28, "zero write changed the allocation: \(try s.clusters()) clusters")
        // Filling the hole between two runs joins them when the clusters follow on disk
        // (verify() refuses runs that could be one).
        try s.writeClusters(4, 46, tag: 6)
        try s.verifyStored("joined")
        try s.reopen("holes")
        return [s.path]
    },

    // Growing (by a write past the end and by a longer size) leaves a hole; shrinking frees
    // clusters, also when the new end is inside a hole or inside a cluster.
    Scenario(name: "sparse_extend_and_truncate") {
        let s = try SparseFile("sparse_resize")
        let cs = s.cs
        let free0 = try s.v.freeClusters()
        // A first small write keeps the data in the record; growing moves it out, still sparse.
        try s.write(0, Array("resident".utf8))
        try expect(!(try s.data()).nonResident && (try s.data()).isSparse, "small sparse file not resident")
        try s.write(40 * cs + 9, patternBytes(tag: 1, offset: 0, count: 2 * cs))
        try s.verifyStored("write past the end")
        try expect(try s.clusters() == 1 + 3, "write past the end: \(try s.clusters()) clusters")
        // A longer size: no clusters.
        try s.truncate(5000 * cs + 77)
        try expect(try s.clusters() == 4, "longer size: \(try s.clusters()) clusters")
        try s.verifyStored("longer size")
        try s.writeClusters(3000, 10, tag: 2)
        try s.writeClusters(4990, 10, tag: 3)
        try s.verifyStored("far writes")
        // Into a hole: the clusters past it go back.
        try s.truncate(3500 * cs + 5)
        try expect(try s.clusters() == 14, "cut in a hole: \(try s.clusters()) clusters")
        try s.verifyStored("cut in a hole")
        // Inside a data cluster, then longer again: what was cut reads as zeros.
        try s.truncate(3004 * cs + 100)
        try expect(try s.clusters() == 4 + 5, "cut in data: \(try s.clusters()) clusters")
        try s.truncate(3100 * cs)
        try s.verifyStored("cut in data and grown")
        try s.write(3004 * cs + 300, [1, 2, 3])
        try s.verify("write after the cut")
        try s.writeClusters(3050, 2, tag: 4)
        try s.verifyStored("write past the initialized end")
        try s.reopen("resize")
        // To nothing and back.
        try s.truncate(0)
        try expect(try s.clusters() == 0, "empty file holds \(try s.clusters()) clusters")
        try s.verifyStored("empty")
        try expect(try s.v.freeClusters() == free0, "clusters leaked: \(free0 - (try s.v.freeClusters()))")
        try s.write(7 * cs, patternBytes(tag: 5, offset: 0, count: 100))
        try s.verifyStored("written again")
        // A size no NTFS file can have.
        try expect(errnoOf { try s.v.truncate(record: s.record, size: UInt64(1) << 62) } == EINVAL, "huge size accepted")
        try s.verify("after the refused size")
        try s.reopen("written again")
        return [s.path]
    },

    // The initialized size: clusters past it hold old bytes that must never be read; a write
    // further on zeroes what lies between (where there are clusters) and leaves holes alone.
    Scenario(name: "sparse_initialized_size") {
        let s = try SparseFile("sparse_init")
        let cs = s.cs
        try s.writeClusters(0, 32, tag: 1)
        try s.punch(12 * cs, 4 * cs)
        try s.verifyStored("fixture")
        try expect(try s.clusters() == 28, "fixture holds \(try s.clusters()) clusters")
        // As Windows leaves a file whose valid data ends early: the clusters past it keep
        // whatever they held.
        let valid = 4 * cs + 100
        try s.v.finishWriting()
        try RawImage(s.path).editRecord(s.record) { b in
            let p = RawImage.findAttribute(b, 0x80)!
            b.setLE64(p + 0x38, UInt64(valid))
        }
        s.v = try openWritable(s.path)
        for i in valid..<s.model.count { s.model[i] = 0 }
        try s.verify("valid data cut")
        // A write well past it, across the hole.
        try s.write(20 * cs + 50, patternBytes(tag: 2, offset: 0, count: 300))
        try expect((try s.data()).initializedSize == UInt64(20 * cs + 350), "initialized size \((try s.data()).initializedSize)")
        try expect(try s.clusters() == 28, "zeroing filled a hole: \(try s.clusters()) clusters")
        try s.verifyStored("write past the valid data")
        // The old bytes are really gone from the clusters in between.
        let d = try s.data()
        let lcn = d.runs.first { $0.vcn <= 8 && 8 < $0.vcn + $0.length }.flatMap { r in r.lcn.map { $0 + 8 - r.vcn } }
        guard let lcn else { throw TestFailure(description: "cluster 8 not allocated") }
        let onDisk = try RawImage(s.path).read(UInt64(lcn) * UInt64(cs), cs)
        try expect(onDisk.allSatisfy { $0 == 0 }, "cluster 8 still holds old bytes")
        // Into the hole before the initialized end, and past the end of everything.
        try s.write(13 * cs + 1, patternBytes(tag: 3, offset: 0, count: cs))
        try s.write(40 * cs, patternBytes(tag: 4, offset: 0, count: 10))
        try s.verifyStored("more writes")
        try s.reopen("initialized size")
        return [s.path]
    },

    // Many small writes, every other cluster: the runlist outgrows the record and continues in
    // extension records (attribute list); filling, cutting and emptying it work there too.
    Scenario(name: "sparse_fragmented_into_attribute_list") {
        let s = try SparseFile("sparse_list")
        let cs = s.cs
        let count = 1500
        try s.truncate(2 * count * cs)
        for i in 0..<count {
            try s.write(2 * i * cs + (i % 7) * 100, patternBytes(tag: UInt64(i), offset: 0, count: 200))
        }
        var layout = try dataLayout(s.v, s.record)
        try expect(layout.list && layout.extensions >= 2, "runlist did not move out: \(layout)")
        try expect(layout.runs == 2 * count, "\(layout.runs) runs")
        try expect(try s.clusters() == count, "\(try s.clusters()) clusters")
        try s.verifyStored("fragmented")
        try s.reopen("fragmented")
        // Writes into the holes of the fragmented list (more runs, then fewer as they fill).
        for i in stride(from: 1, to: 2 * count, by: 6) { try s.writeClusters(i, 1, tag: 900 + UInt64(i)) }
        try s.verifyStored("holes written")
        // One write across hundreds of holes and data runs.
        try s.write(600 * cs + 11, patternBytes(tag: 77, offset: 0, count: 500 * cs))
        try s.verifyStored("across many runs")
        try s.punch(100 * cs + 5, 300 * cs)
        try s.verifyStored("big hole")
        try s.reopen("fragmented and rewritten")
        // Cut down: the extension records go back.
        let free = try s.v.freeClusters()
        let held = try s.clusters()
        try s.truncate(40 * cs + 3)
        try s.verifyStored("cut down")
        try expect(try s.v.freeClusters() >= free + UInt64(held - (try s.clusters())), "the cut freed too few clusters")
        try s.truncate(0)
        layout = try dataLayout(s.v, s.record)
        try expect(layout.runs == 0 && layout.extensions <= 1, "empty file keeps \(layout)")
        try expect(try s.clusters() == 0, "empty file holds \(try s.clusters()) clusters")
        try s.verifyStored("emptied")
        try s.write(3 * cs + 1, patternBytes(tag: 5, offset: 0, count: 2 * cs))
        try s.reopen("cut down")
        return [s.path]
    },

    // A full volume: a write that needs more clusters than there are fails with nothing
    // changed and nothing leaked, also when the first of its holes could be filled.
    Scenario(name: "sparse_write_full_volume") {
        let s = try SparseFile("sparse_full", size: 32 << 20)
        let cs = s.cs
        try s.truncate(400 * cs)
        try s.writeClusters(10, 2, tag: 1)
        try s.writeClusters(100, 4, tag: 2)
        try s.verify("fixture")
        _ = try fillVolume(s.v, leaveClusters: 6)
        let free = try s.v.freeClusters()
        try expect(free > 0 && free <= 6, "\(free) clusters left")
        let before = try s.data()
        // More than is free, in one hole.
        try expectNoSpace("one hole") { try s.v.write(record: s.record, offset: UInt64(200 * cs), bytes: [UInt8](repeating: 1, count: (Int(free) + 1) * cs)) }
        // Hole (3 clusters, fits) + data + hole (more than the rest).
        try expectNoSpace("two holes") {
            try s.v.write(record: s.record, offset: UInt64(97 * cs), bytes: [UInt8](repeating: 2, count: (3 + 4 + Int(free)) * cs))
        }
        // Past the end.
        try expectNoSpace("past the end") {
            try s.v.write(record: s.record, offset: UInt64(500 * cs), bytes: [UInt8](repeating: 3, count: (Int(free) + 3) * cs))
        }
        let after = try s.data()
        try expect(after.runs == before.runs && after.dataSize == before.dataSize && after.initializedSize == before.initializedSize,
                   "a failed write changed the file")
        try expect(try s.v.freeClusters() == free, "failed writes leaked \(free - (try s.v.freeClusters())) clusters")
        try s.verifyStored("after failed writes")
        // What fits still works, to the last cluster; growing needs none.
        try s.writeClusters(300, Int(free), tag: 4)
        try expect(try s.v.freeClusters() == 0, "volume not full")
        try s.truncate(900 * cs)
        try s.write(11 * cs + 5, patternBytes(tag: 5, offset: 0, count: 100))
        try expectNoSpace("no cluster left") { try s.v.write(record: s.record, offset: UInt64(800 * cs), bytes: [9]) }
        try s.verifyStored("full")
        // Shrinking gives clusters back for the next write.
        try s.truncate(102 * cs)
        try expect(try s.v.freeClusters() == free + 2, "\(try s.v.freeClusters()) clusters free after the cut")
        try s.writeClusters(50, 3, tag: 6)
        try s.verifyStored("after the cut")
        try s.reopen("full volume")
        return [s.path]
    },

    // A sparse attribute as older Windows versions and other drivers store it: compression
    // unit 4 in the header without being compressed. The unit stays, and the allocated size
    // stays on a unit boundary.
    Scenario(name: "sparse_compression_unit_kept") {
        let s = try SparseFile("sparse_unit")
        let cs = s.cs
        try s.writeClusters(0, 32, tag: 1)
        try s.punch(8 * cs, 16 * cs)
        try s.v.finishWriting()
        try RawImage(s.path).editRecord(s.record) { b in
            let p = RawImage.findAttribute(b, 0x80)!
            b[p + 0x22] = 4
        }
        try checkImage(s.path)
        s.v = try openWritable(s.path)
        try s.verify("fixture")
        func unitKept(_ what: String) throws {
            try s.verifyStored(what)
            let h = try s.rawHeader()
            try expect(h.unit == 4, "\(what): compression unit \(h.unit)")
            try expect(h.allocated % UInt64(16 * cs) == 0, "\(what): allocated size \(h.allocated) not on a unit boundary")
            try expect(h.flags == 0x8000, "\(what): flags \(h.flags)")
        }
        try s.write(10 * cs + 3, patternBytes(tag: 2, offset: 0, count: 3 * cs))
        try unitKept("hole written")
        try s.write(37 * cs, patternBytes(tag: 3, offset: 0, count: 100))
        try unitKept("grown by a write")
        try expect((try s.data()).allocatedSize == UInt64(48 * cs), "allocated size \((try s.data()).allocatedSize)")
        try s.truncate(21 * cs + 1)
        try unitKept("cut")
        try expect((try s.data()).allocatedSize == UInt64(32 * cs), "allocated size after the cut \((try s.data()).allocatedSize)")
        try s.truncate(1000 * cs + 5)
        try unitKept("grown")
        try s.writeClusters(999, 1, tag: 4)
        try unitKept("last cluster")
        try s.reopen("compression unit")
        return [s.path]
    },

    // Making holes: only `punchHole` does (whole clusters go back, partial ones are zeroed),
    // only in sparse files; an ordinary file's holes stay refused.
    Scenario(name: "sparse_punch_holes") {
        let s = try SparseFile("sparse_punch")
        let cs = s.cs
        try s.writeClusters(0, 64, tag: 1)
        let free = try s.v.freeClusters()
        try s.punch(10 * cs + 100, 5 * cs)             // 4 whole clusters, two edges
        try expect(try s.clusters() == 60, "punch: \(try s.clusters()) clusters")
        try expect(try s.v.freeClusters() == free + 4, "punch freed \(try s.v.freeClusters() - free) clusters")
        try s.verifyStored("punch")
        try s.punch(20 * cs + 5, cs - 10)               // inside one cluster: zeros only
        try expect(try s.clusters() == 60, "punch inside a cluster: \(try s.clusters()) clusters")
        try s.punch(60 * cs + 1, 100 * cs)              // to the end and beyond
        try expect(try s.clusters() == 57, "punch to the end: \(try s.clusters()) clusters")
        try s.punch(12 * cs, 2 * cs)                    // already a hole
        try s.punch(0, cs)                              // the start
        try s.verifyStored("more holes")
        try s.write(11 * cs - 3, patternBytes(tag: 2, offset: 0, count: 2 * cs))
        try s.verifyStored("hole written again")
        try s.reopen("punch")
        // An ordinary file: no holes, and the flag can be given later.
        let plain = try s.v.create(in: MFTRef.root, name: "plain.bin", directory: false).record
        try s.v.write(record: plain, offset: 0, bytes: patternBytes(tag: 9, offset: 0, count: 8 * cs))
        try expect(errnoOf { try s.v.punchHole(record: plain, offset: 0, length: UInt64(2 * cs)) } == ENOTSUP, "hole in an ordinary file")
        try s.v.setSparse(record: plain)
        try s.v.setSparse(record: plain)
        try s.v.punchHole(record: plain, offset: UInt64(cs), length: UInt64(2 * cs))
        let p = try s.v.file(plain)
        try expect(p.data!.isSparse && p.data!.allocatedClusters == 6 && p.fileAttributes & 0x200 != 0, "ordinary file made sparse: \(p.data!.runs)")
        try verifyFile(s.v, plain, size: UInt64(8 * cs), "plain made sparse") { off, n in
            var b = patternBytes(tag: 9, offset: off, count: n)
            for i in 0..<n where (off + UInt64(i)) / UInt64(cs) == 1 || (off + UInt64(i)) / UInt64(cs) == 2 { b[i] = 0 }
            return b
        }
        try s.verifyStored("with a second file")
        return [s.path]
    },

    // A seeded random run of writes, size changes and holes against a byte model, on a small
    // volume that fills up now and then.
    Scenario(name: "sparse_random_against_model") {
        for seed in [UInt64(1), 2, 3] {
            let s = try SparseFile("sparse_random_\(seed)", size: 24 << 20)
            let cs = s.cs
            var rng = SeededRandom(seed: seed)
            let limit = 12 << 20   // of file offsets; more than the volume holds when written through
            var refused = 0
            for op in 0..<700 {
                let what = "seed \(seed) op \(op)"
                let free = try s.v.freeClusters()
                switch Int.random(in: 0..<10, using: &rng) {
                case 0..<6:
                    let offset = Int.random(in: 0..<limit, using: &rng)
                    let length = Bool.random(using: &rng) ? Int.random(in: 1...300, using: &rng) : Int.random(in: 1...(40 * cs), using: &rng)
                    let bytes = patternBytes(tag: UInt64(op) << 8 | seed, offset: 0, count: length)
                    let before = try s.data()
                    do { try s.write(offset, bytes) } catch NTFSError.noSpace {
                        refused += 1
                        let after = try s.data()
                        try expect(after.nonResident == before.nonResident && after.runs == before.runs && after.dataSize == before.dataSize,
                                   "\(what): a refused write changed the file")
                        try expect(try s.v.freeClusters() == free, "\(what): a refused write leaked clusters")
                    }
                case 6..<8:
                    let size = Bool.random(using: &rng) ? Int.random(in: 0..<limit, using: &rng) : max(0, s.model.count + Int.random(in: -3 * cs...3 * cs, using: &rng))
                    do { try s.truncate(size) } catch NTFSError.noSpace { refused += 1 }
                default:
                    guard try s.data().nonResident else { continue }
                    try s.punch(Int.random(in: 0..<limit, using: &rng), Int.random(in: 1...(200 * cs), using: &rng))
                }
                if op % 25 == 24 { try s.verify(what) }
                if op % 175 == 174 { try s.verifyStored(what); try s.reopen(what) }
            }
            try s.verifyStored("seed \(seed) end")
            try s.reopen("seed \(seed) end")
            // Everything goes back when the file does.
            try s.v.remove(from: MFTRef.root, name: "sparse.bin")
            try checkOpen(s.v, "seed \(seed) removed")
            _ = refused
        }
        return []
    },
]
