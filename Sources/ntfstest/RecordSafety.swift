import Foundation
import NTFSCore

private func expectCorrupt(_ reason: String, _ body: () throws -> Void) throws {
    do {
        try body()
        throw TestFailure(description: "\(reason) accepted")
    } catch NTFSError.corrupt {}
}

let recordSafetyScenarios: [Scenario] = [
    Scenario(name: "records_boot_cluster_size_bounds") {
        let path = try makeImage("rs_boot", size: 64 << 20)
        var boot = try RawImage(path).read(0, 512)
        for bytes in [256, 512, 1024, 2048, 4096] {
            boot.setLE16(0x0B, UInt16(bytes))
            for code in 0x81...0xFF where 256 - code > (2 << 20).trailingZeroBitCount - bytes.trailingZeroBitCount {
                boot[0x0D] = UInt8(code)
                try expectCorrupt("cluster code \(code) at \(bytes) bytes/sector") { _ = try BootSector(boot) }
            }
        }
        return [path]
    },

    Scenario(name: "records_resident_and_file_name_bounds") {
        let base = try makeImage("rs_regions", size: 64 << 20)
        let v = try openWritable(base)
        let f = try v.create(in: MFTRef.root, name: "current", directory: false).record
        try v.finishWriting()
        for offset: UInt16 in [0, 4, 16, 23, 65535] {
            let path = try copyImage(base, "rs_data_\(offset)")
            try RawImage(path).editRecord(f) { b in
                guard let p = RawImage.findAttribute(b, 0x80) else { throw TestFailure(description: "missing $DATA") }
                b.setLE16(p + 0x14, offset)
            }
            let w = try openWritable(path)
            try expectCorrupt("resident value offset \(offset)") { _ = try w.file(f) }
        }
        let path = try copyImage(base, "rs_file_name")
        try RawImage(path).editRecord(f) { b in
            guard let p = RawImage.findAttribute(b, 0x30) else { throw TestFailure(description: "missing $FILE_NAME") }
            let name = Array(b[p..<(p + Int(b.le32(p + 4)))])
            // The VCN of a non-resident attribute cannot be treated as a resident value length.
            let bad = rawNonResident(0x30, [], low: 4096, sizes: (0, 0, 0), instance: b.le16(0x28))
            try RawImage.replaceAttribute(&b, at: p, with: bad + name)
        }
        let w = try openWritable(path)
        try expectCorrupt("non-resident $FILE_NAME") { _ = try w.file(f) }
        try expectCorrupt("write with a non-resident $FILE_NAME") {
            try w.write(record: f, offset: 0, bytes: [1])
            try w.finishWriting()
        }
        return [base]
    },

    Scenario(name: "records_duplicate_logical_attributes") {
        for size in [4, 8192] {
            let path = try makeImage("rs_duplicate_\(size)", size: 64 << 20)
            let v = try openWritable(path)
            let f = try v.create(in: MFTRef.root, name: "f", directory: false).record
            try v.link(record: f, to: MFTRef.root, name: "second")
            try v.write(record: f, offset: 0, bytes: [UInt8](repeating: 1, count: size))
            try v.finishWriting()
            try checkImage(path)
            try RawImage(path).editRecord(f) { try RawImage.insertResident(&$0, type: 0x80, value: [2]) }
            let r = try openWritable(path).checkReport()
            try expect(r.problems.contains { $0.hasPrefix("record \(f): duplicate attribute 0x80") },
                       "duplicate $DATA beside \(size) bytes: \(r.problems)")
        }
        return []
    },

    // A crash just after unlisting an extension attribute leaves the old bytes in the
    // extension. The repair may proceed, but a later edit must never re-list those bytes.
    Scenario(name: "records_unlisted_extension_stays_unlisted") {
        let path = try makeImage("rs_unlisted", size: 64 << 20)
        let v = try openWritable(path)
        let files = try interleavedWriters(v, in: MFTRef.root, names: ("win.bin", "other.bin"), chunk: 64 << 10, size: 1 << 20)
        let spare = try v.create(in: MFTRef.root, name: "spare", directory: false).record
        try v.remove(from: MFTRef.root, name: "spare")
        try v.finishWriting()
        let f = files[0].record
        try makeWindowsStyleAttributeList(path, file: f, spare: spare)
        try checkImage(path)
        do {
            let w = try openWritable(path)
            _ = try w.create(in: MFTRef.root, name: "interrupt", directory: false)
            try w.dev.flush()   // No finishWriting: leave the session mark.
        }
        try RawImage(path).editRecord(spare) { b in
            guard let p = RawImage.findAttribute(b, 0x30) else { throw TestFailure(description: "fixture: $FILE_NAME") }
            let value = p + Int(b.le16(p + 0x14))
            var old = Array(b[value..<(value + Int(b.le32(p + 0x10)))])
            old.setLE16(0x42, 0x67) // win.bin → gin.bin
            try RawImage.insertResident(&b, type: 0x30, value: old)
            try RawImage.insertResident(&b, type: 0x80, value: [9])
        }
        let w = try openWritable(path)
        let repair = w.restoreWriteAccess()
        try expect(repair.outcome == .restored && repair.report?.leaks.count == 2,
                   "fixture: \(repair.outcome), \(repair.report?.problems ?? [])")
        try w.link(record: f, to: MFTRef.root, name: "added")
        try w.finishWriting()
        let reopened = try openWritable(path)
        let fresh = try reopened.file(f)
        try expect(fresh.fileNames.map(\.nameString).sorted() == ["added", "win.bin"] && fresh.linkCount == 2,
                   "a removed name came back: \(fresh.fileNames.map(\.nameString))")
        try expect(fresh.attributes.filter { $0.type == 0x80 }.count == 1 && fresh.size == files[0].size,
                   "a removed stream came back")
        return [path]
    },

    Scenario(name: "records_cache_bounded_on_create") {
        final class CountingDevice: BlockDevice {
            let inner: FileDevice
            var reads = 0
            init(_ d: FileDevice) { inner = d }
            var sectorSize: Int { inner.sectorSize }
            var size: UInt64 { inner.size }
            var isWritable: Bool { true }
            func readAligned(at offset: UInt64, into buffer: UnsafeMutableRawBufferPointer) throws {
                reads += 1
                try inner.readAligned(at: offset, into: buffer)
            }
            func writeAligned(at offset: UInt64, from buffer: UnsafeRawBufferPointer) throws { try inner.writeAligned(at: offset, from: buffer) }
            func flush() throws { try inner.flush() }
        }
        let path = try makeImage("rs_cache", size: 64 << 20)
        let dev = CountingDevice(try FileDevice(path: path, writable: true))
        let v = try NTFSVolume(device: dev)
        let first = try v.create(in: MFTRef.root, name: "first", directory: false).record
        for i in 0..<4200 { _ = try v.create(in: MFTRef.root, name: "file\(i)", directory: false) }
        try v.dev.flush()
        let before = dev.reads
        _ = try v.file(first)
        let after = dev.reads
        _ = try v.file(first)
        try expect(after > before && after == dev.reads, "the oldest new record was not evicted and cached again")
        try v.finishWriting()
        return [path]
    },
]
