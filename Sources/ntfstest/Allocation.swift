import Foundation
import NTFSCore

// Allocation and growth scenarios: the MFT zone and $MFT growth, $MFT:$BITMAP size, directory
// index growth and deletion in big folders, and cleanup after failed operations.

/// Deterministic pseudo-random numbers (SplitMix64), so failures can be replayed.
struct SeededRandom: RandomNumberGenerator {
    var state: UInt64
    init(seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

func openWritable(_ path: String) throws -> NTFSVolume {
    try NTFSVolume(device: try FileDevice(path: path, writable: true))
}

/// Problems the checker finds on a volume that is still open (after a sync point).
func checkOpen(_ volume: NTFSVolume, _ what: String) throws {
    try volume.finishWriting()
    let problems = try volume.check()
    try expect(problems.isEmpty, "\(what): check: " + problems.prefix(8).joined(separator: "; "))
}

/// $MFT:$DATA runs, record count and the records its $BITMAP covers.
func mftLayout(_ volume: NTFSVolume) throws -> (runs: Int, records: Int, bitmapRecords: Int) {
    let mft = try volume.file(MFTRef.mft)
    guard let d = mft.data, let bm = mft.attribute(.bitmap) else { throw TestFailure(description: "$MFT attributes") }
    return (d.runs.count, Int(d.dataSize) / volume.recordSize, Int(bm.size) * 8)
}

/// Runs of a directory's $INDEX_ALLOCATION (0 when it has none).
func indexRuns(_ volume: NTFSVolume, _ dir: UInt64) throws -> Int {
    let f = try volume.file(dir)
    let i30: [UInt16] = Array("$I30".utf16)
    return f.attribute(.indexAllocation, name: i30)?.runs.count ?? 0
}

/// A directory's attributes, for failure messages.
func describeAttributes(_ volume: NTFSVolume, _ record: UInt64) -> String {
    guard let f = try? volume.file(record) else { return "?" }
    return f.attributes.map { a in
        String(format: "0x%X%@:%@", a.type, a.name.isEmpty ? "" : "(" + a.nameString + ")",
               a.nonResident ? "nr \(a.dataSize)/\(a.runs.count) runs" : "r \(a.value.count)")
    }.joined(separator: " ")
}

/// Fills the volume with one file until (almost) no cluster is left; returns its record.
func fillVolume(_ volume: NTFSVolume, leaveClusters: UInt64 = 0) throws -> UInt64 {
    let f = try volume.create(in: MFTRef.root, name: "filler.bin", directory: false)
    let free = try volume.freeClusters()
    guard free > leaveClusters + 64 else { return f.record }
    // Several chunks: the free space is in a few separate ranges.
    var size: UInt64 = 0
    var step = (free - leaveClusters) * UInt64(volume.clusterSize)
    while step >= UInt64(volume.clusterSize) {
        do {
            try volume.truncate(record: f.record, size: size + step)
            size += step
        } catch NTFSError.noSpace {
            step /= 2
        }
        if try volume.freeClusters() <= leaveClusters { break }
    }
    return f.record
}

private let dataBlock: [UInt8] = (0..<5000).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ 7) }

let allocationScenarios: [Scenario] = [
    // A failed create must give back its MFT record (and anything else it took): the long-name
    // case runs out of room in the new record after the record was reserved.
    Scenario(name: "alloc_failed_create_no_leak") {
        let path = try makeImage("alloc_failed_create", size: 64 << 20)
        let volume = try openWritable(path)
        let long = String(repeating: "가", count: 255)
        var failures = 0
        for i in 0..<6 {
            do {
                _ = try volume.create(in: MFTRef.root, name: long, directory: i % 2 == 1)
                try volume.remove(from: MFTRef.root, name: long)   // long names may well work
            } catch { failures += 1 }
        }
        _ = try volume.create(in: MFTRef.root, name: "ok", directory: false)
        try checkOpen(volume, "after failed creates (\(failures) failed)")
        return [path]
    },
    // On a full volume, creates/mkdirs that need new index blocks or MFT records, writes that
    // need clusters and renames into a full folder fail cleanly: nothing leaks, nothing is lost.
    Scenario(name: "alloc_failed_ops_full_volume_no_leak") {
        let path = try makeImage("alloc_full", size: 48 << 20)
        let volume = try openWritable(path)
        let dir = try volume.create(in: MFTRef.root, name: "d", directory: true)
        let other = try volume.create(in: MFTRef.root, name: "o", directory: true)
        for i in 0..<20 { _ = try volume.create(in: other.record, name: String(format: "moved-%03d.txt", i), directory: false) }
        _ = try fillVolume(volume)
        try checkOpen(volume, "after fill")
        var created = 0, failed = 0
        for i in 0..<3000 {
            let name = String(format: "a-long-file-name-to-fill-index-blocks-%05d.txt", i)
            do {
                let f = try volume.create(in: dir.record, name: name, directory: i % 7 == 0)
                created += 1
                if !f.isDirectory {
                    do { try volume.write(record: f.record, offset: 0, bytes: dataBlock) } catch { failed += 1 }
                }
            } catch { failed += 1 }
            if failed > 40 { break }
        }
        try expect(failed > 0, "nothing failed on a full volume (\(created) created)")
        try checkOpen(volume, "after failed creates/writes (\(created) created, \(failed) failed)")
        // Renames into the full folder.
        for i in 0..<20 {
            _ = try? volume.rename(from: other.record, name: String(format: "moved-%03d.txt", i), to: dir.record,
                                   newName: String(format: "renamed-with-a-much-longer-name-%03d.txt", i), replace: false)
        }
        try checkOpen(volume, "after renames")
        let names = Set(try volume.list(try volume.file(dir.record)).map(\.name))
            .union(try volume.list(try volume.file(other.record)).map(\.name))
        for i in 0..<20 {
            try expect(names.contains(String(format: "moved-%03d.txt", i)) ||
                       names.contains(String(format: "renamed-with-a-much-longer-name-%03d.txt", i)), "file \(i) lost in rename")
        }
        return [path]
    },
    // $MFT:$BITMAP must cover every $MFT record, and $MFT must grow in few, large runs.
    Scenario(name: "alloc_mft_bitmap_covers_records") {
        let path = try makeImage("alloc_mft_bitmap", size: 256 << 20)
        let volume = try openWritable(path)
        let root = MFTRef.root
        var dirs: [UInt64] = []
        for i in 0..<5000 {
            if i % 100 == 0 { dirs.append(try volume.create(in: root, name: "d\(i / 100)", directory: true).record) }
            let f = try volume.create(in: dirs.last!, name: "f\(i)", directory: false)
            if i % 2 == 0 { try volume.write(record: f.record, offset: 0, bytes: dataBlock) }
            if i % 500 == 0 {
                let l = try mftLayout(volume)
                try expect(l.bitmapRecords >= l.records, "after \(i): $MFT has \(l.records) records, bitmap covers \(l.bitmapRecords)")
            }
        }
        let l = try mftLayout(volume)
        try expect(l.bitmapRecords >= l.records, "$MFT has \(l.records) records, bitmap covers \(l.bitmapRecords)")
        try expect(l.runs <= 3, "$MFT has \(l.runs) runs after 5000 files")
        try checkOpen(volume, "after 5000 files")
        return [path]
    },
    // 100,000 files of 5000 bytes across folders (like copying a photo library): $MFT keeps
    // growing contiguously inside its zone while data goes elsewhere.
    Scenario(name: "alloc_100k_files_across_folders") {
        let path = try makeImage("alloc_100k", size: 2 << 30)
        let volume = try openWritable(path)
        var dir: UInt64 = 0
        for i in 0..<100_000 {
            if i % 200 == 0 {
                dir = try volume.create(in: MFTRef.root, name: "폴더\(i / 200)", directory: true).record
            }
            let f: NTFSFile
            do { f = try volume.create(in: dir, name: String(format: "사진_%05d.jpg", i), directory: false) }
            catch { throw TestFailure(description: "create \(i): \(error); $MFT runs \(try mftLayout(volume).runs)") }
            try volume.write(record: f.record, offset: 0, bytes: dataBlock)
        }
        let l = try mftLayout(volume)
        try expect(l.runs <= 8, "$MFT has \(l.runs) runs after 100k files")
        try expect(l.bitmapRecords >= l.records, "$MFT has \(l.records) records, bitmap covers \(l.bitmapRecords)")
        try volume.finishWriting()
        return [path]
    },
    // 50,000 files in one folder, then all deleted in random order: the index grows in few
    // runs and deleting never needs new space.
    Scenario(name: "alloc_50k_files_one_folder_random_delete") {
        let path = try makeImage("alloc_50k", size: 2 << 30)
        let volume = try openWritable(path)
        let dir = try volume.create(in: MFTRef.root, name: "photos", directory: true).record
        let count = 50_000
        for i in 0..<count {
            let f: NTFSFile
            do { f = try volume.create(in: dir, name: String(format: "IMG_%05d.JPG", i), directory: false) }
            catch { throw TestFailure(description: "create \(i): \(error); \(describeAttributes(volume, dir))") }
            try volume.write(record: f.record, offset: 0, bytes: dataBlock)
        }
        let runs = try indexRuns(volume, dir)
        try expect(runs <= 24, "$INDEX_ALLOCATION has \(runs) runs after \(count) files")
        try checkOpen(volume, "after creating \(count) files")
        try expect(try volume.list(try volume.file(dir)).count == count, "listing count")
        var order = Array(0..<count)
        var rng = SeededRandom(seed: 0x5EED)
        order.shuffle(using: &rng)
        for (k, i) in order.enumerated() {
            do { try volume.remove(from: dir, name: String(format: "IMG_%05d.JPG", i)) }
            catch { throw TestFailure(description: "remove #\(k) (IMG_\(i)): \(error)") }
            if k == count / 2 { try checkOpen(volume, "after deleting half") }
        }
        try expect(try volume.list(try volume.file(dir)).isEmpty, "folder not empty")
        try volume.remove(from: MFTRef.root, name: "photos")
        try volume.finishWriting()
        return [path]
    },
    // Random interleaved inserts and deletes with long and short names keep the index sound
    // (node splits, merges, borrowing from a sibling, replacing inner entries, root push-down).
    Scenario(name: "alloc_index_random_insert_delete") {
        let path = try makeImage("alloc_index_mix", size: 256 << 20)
        let volume = try openWritable(path)
        // (longest padding, distinct names, rounds): many short names, then few long ones
        // (about 7 per index block, so leaves empty out next to full siblings).
        for (c, config) in [(180, 4000, 12_000), (240, 600, 30_000)].enumerated() {
            let dir = try volume.create(in: MFTRef.root, name: "mix\(c)", directory: true).record
            var rng = SeededRandom(seed: 42 + UInt64(c))
            var present = Set<String>()
            func name(_ k: Int) -> String {
                "n\(k)-" + String(repeating: "x", count: Int(UInt64(k) &* 2654435761 % UInt64(config.0)))
            }
            for round in 0..<config.2 {
                let k = Int(rng.next() % UInt64(config.1))
                let n = name(k)
                if present.contains(n) {
                    try volume.remove(from: dir, name: n)
                    present.remove(n)
                } else {
                    // (Directories with very long names don't fit a record yet.)
                    _ = try volume.create(in: dir, name: n, directory: k % 5 == 0 && n.count < 100)
                    present.insert(n)
                }
                if round % 3000 == 2999 { try checkOpen(volume, "config \(c) round \(round)") }
            }
            let listed = Set(try volume.list(try volume.file(dir)).map(\.name))
            try expect(listed == present, "listing differs: \(listed.count) vs \(present.count)")
            for n in present { try volume.remove(from: dir, name: n) }
            try expect(try volume.list(try volume.file(dir)).isEmpty, "folder not empty")
        }
        try volume.finishWriting()
        return [path]
    },
]
