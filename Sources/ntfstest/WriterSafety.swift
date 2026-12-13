import Foundation
import NTFSCore

private func rejectCorruption(_ body: () throws -> Void) throws {
    do {
        try body()
        throw TestFailure(description: "write accepted on inconsistent metadata")
    } catch NTFSError.corrupt {}
}

let writerSafetyScenarios: [Scenario] = [
    Scenario(name: "writer_mft_bit_clear_on_live_record") {
        let path = try makeImage("live_slot", size: 64 << 20)
        let v = try openWritable(path)
        let live = try v.create(in: MFTRef.root, name: "live", directory: false)
        let data = Array("preserve the existing file".utf8)
        try v.write(record: live.record, offset: 0, bytes: data)
        try v.finishWriting()
        guard let map = try v.file(MFTRef.mft).attribute(.bitmap), let start = map.runs.first?.lcn else {
            throw TestFailure(description: "fixture: missing MFT bitmap")
        }
        let raw = try RawImage(path)
        let at = UInt64(start) * UInt64(v.clusterSize) + live.record / 8
        raw.write(at, [raw.read(at, 1)[0] & ~(1 << UInt8(live.record % 8))])
        let offset = try raw.recordOffset(live.record)
        let before = raw.read(offset, raw.recordSize)
        let w = try openWritable(path)
        try rejectCorruption { _ = try w.create(in: MFTRef.root, name: "new", directory: false) }
        try w.dev.flush()
        try expect(raw.read(offset, raw.recordSize) == before, "live record was overwritten")
        let after = try openWritable(path)
        try expect(try after.read(record: live.record, sequence: live.sequence, offset: 0, count: data.count) == data, "lost file data")
        return []
    },
    Scenario(name: "writer_short_system_values") {
        for shortBitmap in [true, false] {
            let path = try makeImage("short_system_\(shortBitmap)", size: 64 << 20)
            let v = try openWritable(path)
            _ = try v.create(in: MFTRef.root, name: "keep", directory: false)
            try v.finishWriting()
            let raw = try RawImage(path)
            if shortBitmap {
                try raw.editRecord(MFTRef.mft) { b in
                    guard let p = RawImage.findAttribute(b, 0xB0), b[p + 8] == 1 else {
                        throw TestFailure(description: "fixture: MFT bitmap")
                    }
                    b.setLE64(p + 0x30, 2)
                    b.setLE64(p + 0x38, 2)
                }
            } else {
                try raw.editRecord(MFTRef.volume) { b in
                    guard let p = RawImage.findAttribute(b, 0x70) else { throw TestFailure(description: "fixture: volume info") }
                    b.setLE32(p + 0x10, 10)
                }
            }
            let before = try Data(contentsOf: URL(fileURLWithPath: path))
            let w = try openWritable(path)
            let r = try w.checkReport()
            let label = shortBitmap ? "$MFT bitmap" : "$VOLUME_INFORMATION"
            try expect(r.problems.contains { $0.contains(label) }, "check missed \(label): \(r.problems)")
            try rejectCorruption { try w.remove(from: MFTRef.root, name: "keep") }
            try w.dev.flush()
            try expect(try Data(contentsOf: URL(fileURLWithPath: path)) == before, "\(label): disk changed")
        }
        return []
    },
    Scenario(name: "writer_stale_directory_handle") {
        let path = try makeImage("stale_folder", size: 64 << 20)
        let v = try openWritable(path)
        let first = try v.create(in: MFTRef.root, name: "first", directory: true)
        try v.remove(from: MFTRef.root, name: "first")
        let next = try v.create(in: MFTRef.root, name: "next", directory: true)
        try expect(first.record == next.record && first.sequence != next.sequence, "fixture: no slot reuse")
        do {
            try v.withDirectory(reference: first.reference) {
                _ = try v.create(in: first.record, name: "unexpected", directory: false)
                throw TestFailure(description: "accepted a stale parent")
            }
        } catch NTFSError.notFound {}
        let entries = try v.withDirectory(reference: next.reference) { try v.list(dirRecord: next.record).entries }
        try expect(entries.isEmpty, "changed a reused slot")
        try v.finishWriting()
        return [path]
    },
    Scenario(name: "writer_cli_error_closes_session") {
        let path = try makeImage("cli_dirty", size: 64 << 20)
        let cli = Bundle.main.executableURL!.deletingLastPathComponent().appendingPathComponent("ntfscli")
        func invoke(_ args: [String], succeeds: Bool) throws {
            let process = Process()
            process.executableURL = cli
            process.arguments = [path] + args
            process.standardError = FileHandle.nullDevice
            try process.run()
            process.waitUntilExit()
            try expect(process.terminationReason == .exit && (process.terminationStatus == 0) == succeeds,
                       "\(args) returned \(process.terminationStatus)")
            try expect(try !openWritable(path).isDirty, "\(args) left the volume dirty")
        }
        try invoke(["mkdir", "/dir"], succeeds: true)
        try invoke(["mkdir", "/dir"], succeeds: false)
        try invoke(["truncate", "/dir", "bogus"], succeeds: false)
        try invoke(["mv", "/dir"], succeeds: false)
        try invoke(["mkdir", "/again"], succeeds: true)
        return [path]
    },
]
