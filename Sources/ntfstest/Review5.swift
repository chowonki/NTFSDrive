import Foundation
import NTFSCore

// Regression scenarios for the fifth review round: hard links renamed beside an 8.3 alias,
// names of placeholder files, the exclusive rename onto another name of the same file, making a
// sparse file compressed, and runlists that grow in the middle (extension records stay full,
// the attribute list stays within its limit).

private func nameSpaces(_ v: NTFSVolume, _ record: UInt64) throws -> [String] {
    try v.file(record).fileNames.map { "\($0.nameString):\($0.namespace)" }.sorted()
}

private func contents(_ v: NTFSVolume, _ record: UInt64) throws -> [UInt8] {
    let f = try v.file(record)
    return try v.read(record: f.record, sequence: f.sequence, offset: 0, count: Int(f.size))
}

private struct Random {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
    mutating func below(_ n: Int) -> Int { Int(next() % UInt64(n)) }
}

/// The size of the file's $ATTRIBUTE_LIST as stored in its base record (0 without one).
private func attributeListSize(_ image: String, _ record: UInt64) throws -> Int {
    let raw = try RawImage(image)
    let b = raw.read(try raw.recordOffset(record), raw.recordSize)
    var p = Int(b.le16(0x14))
    while p + 8 <= b.count, b.le32(p) != 0xFFFF_FFFF {
        let len = Int(b.le32(p + 4))
        guard len > 0 else { break }
        if b.le32(p) == 0x20 { return b[p + 8] == 0 ? Int(b.le32(p + 0x10)) : Int(b.le64(p + 0x30)) }
        p += len
    }
    return 0
}

let review5Scenarios: [Scenario] = [
    // A hard link of a file with an 8.3 alias, renamed inside the alias's folder or moved into
    // it, got a Win32 name: two Win32 names beside one DOS name, which the check reports, and
    // deleting the long name then left the alias attached to the link.
    Scenario(name: "hardlink_rename_beside_dos_alias") {
        let path = try makeImage("hl_alias_rename", size: 64 << 20)
        var v = try openWritable(path)
        let d = try v.create(in: MFTRef.root, name: "d", directory: true).record
        let e = try v.create(in: MFTRef.root, name: "e", directory: true).record
        let long = "Long File Name One.txt", alias = "LONGFI~1.TXT"
        let f = try v.create(in: d, name: long, directory: false).record
        try v.write(record: f, offset: 0, bytes: Array(long.utf8))
        try v.link(record: f, to: d, name: alias)
        try v.finishWriting()
        try makeDOSAlias(path, file: f, dir: d, alias: alias)
        try checkImage(path)
        v = try openWritable(path)
        // Inside the alias's folder.
        try v.link(record: f, to: d, name: "link")
        try v.rename(from: d, name: "link", to: d, newName: "link2", replace: false)
        try expect(try nameSpaces(v, f) == ["\(alias):2", "\(long):1", "link2:0"], "renamed beside the alias: \(try nameSpaces(v, f))")
        try checkOpen(v, "link renamed beside the alias")
        // Moved in from another folder, and renamed where it is.
        try v.link(record: f, to: e, name: "elsewhere.txt")
        try v.rename(from: e, name: "elsewhere.txt", to: e, newName: "elsewhere2.txt", replace: false)
        try v.rename(from: e, name: "elsewhere2.txt", to: d, newName: "here.txt", replace: false)
        try expect(try nameSpaces(v, f) == ["\(alias):2", "\(long):1", "here.txt:0", "link2:0"], "moved beside the alias: \(try nameSpaces(v, f))")
        // Three links; the header counts the DOS name too.
        try expect(try v.file(f).links == 3 && v.file(f).linkCount == 4, "links \(try v.file(f).links), link count \(try v.file(f).linkCount)")
        try checkOpen(v, "link moved beside the alias")
        // The alias still belongs to the long name: it goes with it.
        try v.remove(from: d, name: long)
        try expect(errnoOf { _ = try v.lookup(dirRecord: d, name: alias) } == ENOENT, "the alias outlived its long name")
        try expect(try nameSpaces(v, f) == ["here.txt:0", "link2:0"], "after deleting the long name: \(try nameSpaces(v, f))")
        // Without an alias a renamed name is a Win32 name again.
        try v.rename(from: d, name: "link2", to: d, newName: "link3", replace: false)
        try expect(try nameSpaces(v, f) == ["here.txt:0", "link3:1"], "renamed without an alias: \(try nameSpaces(v, f))")
        try expect(try contents(v, f) == Array(long.utf8), "contents")
        try checkOpen(v, "alias gone")
        return [path]
    },

    // A second name given to a placeholder file (WOF, cloud …) could never be removed or
    // replaced again. Only the file's last name is protected.
    Scenario(name: "hardlink_placeholder_names") {
        let path = try makeImage("hl_placeholder", size: 64 << 20)
        var v = try openWritable(path)
        _ = try v.create(in: MFTRef.root, name: "ph", directory: false)
        try v.finishWriting()
        try addReparsePoint(path, "/ph", tag: 0x8000_0017)
        v = try openWritable(path)
        let ph = try v.resolve("/ph").record
        try v.link(record: ph, to: MFTRef.root, name: "ph2")
        try v.remove(from: MFTRef.root, name: "ph2")
        try expect(try v.file(ph).linkCount == 1, "link count after removing the extra name")
        try checkOpen(v, "extra name removed")
        // Replaced by another file.
        try v.link(record: ph, to: MFTRef.root, name: "ph2")
        let tmp = try v.create(in: MFTRef.root, name: "tmp", directory: false).record
        try v.rename(from: MFTRef.root, name: "tmp", to: MFTRef.root, newName: "ph2", replace: true)
        try expect(try v.resolve("/ph2").record == tmp, "the extra name was not replaced")
        try expect(try v.file(ph).linkCount == 1 && v.file(ph).reparseTag == 0x8000_0017, "placeholder after its extra name was replaced")
        try checkOpen(v, "extra name replaced")
        // The original name may go while another stays; the last one may not.
        try v.link(record: ph, to: MFTRef.root, name: "ph3")
        try v.remove(from: MFTRef.root, name: "ph")
        try expect(errnoOf { try v.remove(from: MFTRef.root, name: "ph3") } == ENOTSUP, "the last name of a placeholder was removed")
        try expect(errnoOf { try v.rename(from: MFTRef.root, name: "ph2", to: MFTRef.root, newName: "ph3", replace: true) } == ENOTSUP,
                   "the last name of a placeholder was replaced")
        try expect(try v.resolve("/ph3").record == ph && v.resolve("/ph2").record == tmp, "names after the refusals")
        try checkOpen(v, "last name kept")
        return [path]
    },

    // rename(replace: false) onto another name of the same file reported success although
    // nothing was renamed. With replace it stays the POSIX no-op.
    Scenario(name: "rename_exclusive_onto_own_link") {
        let path = try makeImage("rename_excl_link", size: 64 << 20)
        let v = try openWritable(path)
        let d = try v.create(in: MFTRef.root, name: "d", directory: true).record
        let f = try v.create(in: MFTRef.root, name: "z1", directory: false).record
        try v.link(record: f, to: MFTRef.root, name: "z2")
        try v.link(record: f, to: d, name: "z3")
        try expect(errnoOf { try v.rename(from: MFTRef.root, name: "z1", to: MFTRef.root, newName: "z2", replace: false) } == EEXIST,
                   "exclusive rename onto a link in the same folder")
        try expect(errnoOf { try v.rename(from: MFTRef.root, name: "z1", to: d, newName: "z3", replace: false) } == EEXIST,
                   "exclusive rename onto a link in another folder")
        try v.rename(from: MFTRef.root, name: "z1", to: MFTRef.root, newName: "z2", replace: true)
        try v.rename(from: MFTRef.root, name: "z1", to: d, newName: "z3", replace: true)
        try expect(try v.file(f).linkCount == 3, "link count \(try v.file(f).linkCount)")
        for (dir, n) in [(MFTRef.root, "z1"), (MFTRef.root, "z2"), (d, "z3")] {
            try expect(try v.lookup(dirRecord: dir, name: n).entry.record == f, "\(n) lost")
        }
        // An entry onto itself (a change of case) is no conflict.
        try v.rename(from: MFTRef.root, name: "z1", to: MFTRef.root, newName: "Z1", replace: false)
        try expect(try v.lookup(dirRecord: MFTRef.root, name: "Z1").entry.name == "Z1", "case-only rename")
        try checkOpen(v, "exclusive renames")
        return [path]
    },

    // A sparse file whose holes are not on 16-cluster boundaries: setting the compressed flag
    // made its units read as LZNT1 data (wrong contents; with recompression stored for good).
    Scenario(name: "compress_sparse_partial_units") {
        var images: [String] = []
        for recompress in [false, true] {
            let path = try makeImage("compress_sparse_\(recompress)", size: 64 << 20, options: .init(clusterSize: 4096))
            images.append(path)
            var v = try openWritable(path)
            let cs = v.clusterSize
            var rng = Random(state: recompress ? 11 : 12)
            var files: [(record: UInt64, model: [UInt8])] = []
            // 0: the reviewed case; 1: holes at the start of a unit, at the end of the data and
            // inside one unit, a size off the cluster; 2: random holes; 3: mostly holes.
            let shapes: [(clusters: Int, tail: Int, holes: [(Int, Int)])] = [
                (32, 0, [(4, 4)]),
                (70, 123, [(0, 3), (20, 2), (26, 3), (40, 30)]),
                (200, 1, (0..<25).map { _ in (rng.below(200), 1 + rng.below(9)) }),
                (300, 0, [(1, 150), (153, 140)]),
            ]
            for (i, shape) in shapes.enumerated() {
                let f = try v.create(in: MFTRef.root, name: "s\(i).bin", directory: false).record
                let size = shape.clusters * cs - (shape.tail == 0 ? 0 : cs - shape.tail)
                // Text that compresses in the first half, noise in the second.
                var model = [UInt8](repeating: 0, count: size)
                for k in 0..<size { model[k] = k < size / 2 ? UInt8(65 + (k / 7) % 23) : UInt8(truncatingIfNeeded: rng.next()) }
                try v.write(record: f, offset: 0, bytes: model)
                try v.setSparse(record: f)
                for (at, n) in shape.holes {
                    try v.punchHole(record: f, offset: UInt64(at * cs), length: UInt64(n * cs))
                    for k in min(size, at * cs)..<min(size, (at + n) * cs) { model[k] = 0 }
                }
                try expect(try contents(v, f) == model, "fixture \(i)")
                files.append((f, model))
            }
            try checkOpen(v, "sparse fixtures")
            for (i, file) in files.enumerated() {
                try v.setCompressed(record: file.record, recompress: recompress)
                guard let d = try v.file(file.record).data else { throw TestFailure(description: "no $DATA") }
                try expect(d.isCompressed && d.compressionUnit == 4, "file \(i): not compressed")
                let got = try contents(v, file.record)
                if got != file.model {
                    let at = zip(got, file.model).enumerated().first { $0.element.0 != $0.element.1 }?.offset ?? -1
                    throw TestFailure(description: "file \(i), recompress \(recompress): contents differ at \(at); runs \(d.runs)")
                }
            }
            try checkOpen(v, "made compressed (recompress \(recompress))")
            // Still right when written afterwards and read by a new mount.
            var models = files.map(\.model)
            for (i, file) in files.enumerated() {
                let patch = [UInt8](repeating: 0x5A, count: 3 * cs + 7)
                let at = 5 * cs - 3
                try v.write(record: file.record, offset: UInt64(at), bytes: patch)
                models[i].replaceSubrange(at..<at + patch.count, with: patch)
            }
            try v.finishWriting()
            v = try openWritable(path)
            for (i, file) in files.enumerated() {
                try expect(try contents(v, file.record) == models[i], "file \(i) after a write and reopening (recompress \(recompress))")
            }
            try checkOpen(v, "written after compression")
        }
        return images
    },

    // Holes of a sparse file filled in random order: every write grows the runlist in the
    // middle. A full fragment used to push its last runs into one more extension record each
    // time (a few runs per record, thousands of records, slower and slower writes).
    Scenario(name: "runlist_middle_growth_keeps_records_full") {
        let path = try makeImage("runlist_middle", size: 64 << 20, options: .init(clusterSize: 512))
        var v = try openWritable(path)
        let cs = v.clusterSize
        let f = try v.create(in: MFTRef.root, name: "pieces.bin", directory: false).record
        try v.setSparse(record: f)
        let piece = 4 * cs, pieces = 3072
        try v.truncate(record: f, size: UInt64(pieces * piece))
        var order = Array(0..<pieces)
        var rng = Random(state: 5)
        for i in stride(from: pieces - 1, to: 0, by: -1) { order.swapAt(i, rng.below(i + 1)) }
        func pattern(_ offset: UInt64, _ count: Int) -> [UInt8] { patternBytes(tag: 77, offset: offset, count: count) }
        var worst = 0
        for (n, p) in order.enumerated() {
            try v.write(record: f, offset: UInt64(p * piece), bytes: pattern(UInt64(p * piece), piece))
            if n % 256 == 255 || n == pieces - 1 {
                let l = try dataLayout(v, f)
                worst = max(worst, l.extensions)
                // Records half full on average would be about 70 runs each.
                try expect(l.extensions * 30 <= l.runs + 60, "after \(n + 1) pieces: \(l.runs) runs in \(l.extensions) extension records")
            }
        }
        try verifyFile(v, f, size: UInt64(pieces * piece), "all pieces written", expected: pattern)
        try checkOpen(v, "random fill")
        // Holes punched and filled at random: fragments shrink, grow, join and split, and the
        // contents stay what the model says.
        var model = pattern(0, pieces * piece)
        for step in 0..<2500 {
            let at = rng.below(pieces * 4 - 12) * cs, n = (1 + rng.below(12)) * cs
            if rng.below(2) == 0 {
                try v.punchHole(record: f, offset: UInt64(at), length: UInt64(n))
                for k in at..<at + n { model[k] = 0 }
            } else {
                let bytes = patternBytes(tag: UInt64(100 + step), offset: UInt64(at), count: n)
                try v.write(record: f, offset: UInt64(at), bytes: bytes)
                model.replaceSubrange(at..<at + n, with: bytes)
            }
            if step % 500 == 499 {
                let l = try dataLayout(v, f)
                try expect(l.extensions * 30 <= l.runs + 60, "random holes, step \(step + 1): \(l.runs) runs in \(l.extensions) extension records")
            }
        }
        try verifyFile(v, f, size: UInt64(pieces * piece), "random holes") { off, n in Array(model[Int(off)..<Int(off) + n]) }
        try checkOpen(v, "random holes")
        try v.write(record: f, offset: 0, bytes: pattern(0, pieces * piece))
        // Fragments that shrink are joined again: punching most of the file leaves few records.
        try v.punchHole(record: f, offset: UInt64(8 * piece), length: UInt64((pieces - 16) * piece))
        let after = try dataLayout(v, f)
        try expect(after.extensions <= 1, "after punching: \(after.runs) runs in \(after.extensions) extension records (was \(worst))")
        try v.finishWriting()
        v = try openWritable(path)
        try verifyFile(v, f, size: UInt64(pieces * piece), "after punching") { off, n in
            var b = pattern(off, n)
            for k in 0..<n where off + UInt64(k) >= UInt64(8 * piece) && off + UInt64(k) < UInt64((pieces - 8) * piece) { b[k] = 0 }
            return b
        }
        // The same for a compressed file overwritten at random places.
        let c = try v.create(in: MFTRef.root, name: "compressed.bin", directory: false).record
        try v.setCompressed(record: c)
        let unit = 16 * cs, units = 1024
        func text(_ u: Int, _ gen: Int) -> [UInt8] { (0..<unit).map { UInt8(65 + ($0 / (3 + (u + gen) % 5) + gen) % 26) } }
        model = []
        for u in 0..<units { model += text(u, 0) }
        try v.write(record: c, offset: 0, bytes: model)
        for gen in 1...1200 {
            let u = rng.below(units)
            // Noise in part of the unit: its stored size changes every time.
            var bytes = text(u, gen)
            for k in 0..<rng.below(unit) { bytes[k] = UInt8(truncatingIfNeeded: rng.next()) }
            try v.write(record: c, offset: UInt64(u * unit), bytes: bytes)
            model.replaceSubrange(u * unit..<(u + 1) * unit, with: bytes)
            if gen % 200 == 0 {
                let l = try dataLayout(v, c)
                try expect(l.extensions * 30 <= l.runs + 60, "compressed, \(gen) overwrites: \(l.runs) runs in \(l.extensions) extension records")
            }
        }
        try expect(try contents(v, c) == model, "compressed contents")
        try checkOpen(v, "compressed overwrites")
        return [path]
    },

    // The $ATTRIBUTE_LIST may not grow past 256 KB (Windows and ntfs-3g refuse such a file):
    // the change that would take it there fails with "no space" and changes nothing.
    Scenario(name: "attrlist_size_limit") {
        let path = try makeImage("attrlist_limit", size: 64 << 20)
        var v = try openWritable(path)
        let f = try v.create(in: MFTRef.root, name: "many-attributes", directory: false).record
        try v.write(record: f, offset: 0, bytes: Array("data".utf8))
        // Long attribute names: about 530 bytes of list per attribute.
        func name(_ i: Int) -> String { "user." + String(repeating: "n", count: 240) + String(format: "%05d", i) }
        var stored = 0
        var refused = false
        for i in 0..<700 {
            do {
                try v.setXattr(record: f, name: name(i), value: [UInt8(i & 0xFF)])
                stored += 1
            } catch NTFSError.noSpace {
                refused = true
                break
            }
        }
        try v.finishWriting()
        let size = try attributeListSize(path, f)
        try expect(refused, "\(stored) attributes stored, list of \(size) bytes, nothing refused")
        try expect(size > 0x40000 - 1024 && size <= 0x40000, "list of \(size) bytes at the refusal")
        try expect(try v.xattrNames(record: f, sequence: nil).count == stored, "attributes after the refusal")
        try checkOpen(v, "list at its limit")
        // The file still works: its attributes read, go away, and others fit again.
        try expect(try v.xattr(record: f, sequence: nil, name: name(stored - 1)) == [UInt8((stored - 1) & 0xFF)], "last attribute")
        for i in 0..<10 { try v.removeXattr(record: f, name: name(i)) }
        try v.setXattr(record: f, name: name(9000), value: [1])
        try v.finishWriting()
        v = try openWritable(path)
        try expect(try contents(v, f) == Array("data".utf8), "data")
        try expect(try v.xattrNames(record: f, sequence: nil).count == stored - 9, "attributes after reopening")
        try checkOpen(v, "after removing some")
        return [path]
    },
]
