import Foundation
import NTFSCore

// ntfscli <image|/dev/rdiskN> <command> [args]
//   info                 volume information
//   ls [-a] <path>       list a directory (-a: include $-metafiles)
//   cat <path>           write a file's data to stdout
//   stat <path>          show a file's attributes

func fail(_ msg: String) -> Never {
    FileHandle.standardError.write((msg + "\n").data(using: .utf8)!)
    exit(1)
}

func parent(_ vol: NTFSVolume, _ path: String) throws -> (NTFSFile, String) {
    var comps = path.split(separator: "/").map(String.init)
    guard let name = comps.popLast() else { fail("bad path") }
    return (try vol.resolve(comps.joined(separator: "/")), name)
}

var args = Array(CommandLine.arguments.dropFirst())
guard args.count >= 2 else { fail("usage: ntfscli <image> info|ls|cat|stat … ") }
let imagePath = args.removeFirst()
let command = args.removeFirst()
// NTFS_SECTOR_SIZE=4096 treats an image as a 4K-sector device (for testing).
let sectorSize = Int(ProcessInfo.processInfo.environment["NTFS_SECTOR_SIZE"] ?? "") ?? 512
let writeArguments = ["put": 2, "mkdir": 1, "rm": 1, "mv": 2, "ln": 2, "truncate": 2]
let writable = writeArguments[command] != nil
if let count = writeArguments[command], args.count != count { fail("\(command) expects \(count) argument(s)") }

if command == "format" {   // format [label] [cluster size]
    do {
        let dev = try FileDevice(path: imagePath, writable: true, sectorSize: sectorSize)
        let label = args.first ?? ""
        let cs = args.count > 1 ? Int(args[1]) : nil
        try NTFSFormatter.format(dev, options: .init(label: label, clusterSize: cs))
        print("formatted")
    } catch { fail("\(error)") }
    exit(0)
}

func runCommand(_ vol: NTFSVolume) throws {
    switch command {
    case "info":
        print("name: \(vol.volumeName)")
        print("version: \(vol.ntfsVersion.0).\(vol.ntfsVersion.1)  dirty: \(vol.isDirty)")
        print("cluster: \(vol.clusterSize)  record: \(vol.recordSize)  index block: \(vol.boot.indexBlockSize)")
        print("clusters: \(vol.boot.totalClusters)  free: \(try vol.freeClusters())")
        print(String(format: "serial: %016llX", vol.boot.serial))

    case "rec":   // rec <record number>…: raw description of MFT slots (read-only)
        for a in args { if let n = UInt64(a) { print(vol.recordReport(n)) } }

    case "report":   // read-only full check with every finding
        let rep = try vol.checkReport()
        print("dirty: \(vol.isDirty)  problems: \(rep.problems.count)  leaks: \(rep.leaks.count)  notes: \(rep.notes.count)  stale: \(rep.staleEntries.count)")
        for p in rep.problems.prefix(300) { print("PROBLEM \(p)") }
        for p in rep.leaks.prefix(100) { print("LEAK \(p)") }
        for p in rep.notes.prefix(100) { print("NOTE \(p)") }

    case "entries":   // entries <dir record> [name filter]: index entries with record/sequence
        if let n = UInt64(args.first ?? "") {
            let filter = args.count > 1 ? args[1] : nil
            for e in try vol.list(dirRecord: n).entries where filter == nil || e.name.contains(filter!) {
                print("\(e.name)  → record \(e.record) seq \(e.reference >> 48)")
            }
        }

    case "ls":
        let all = args.first == "-a"
        if all { args.removeFirst() }
        let dir = try vol.resolve(args.first ?? "/")
        for e in try vol.list(dir) {
            if !all && e.record < MFTRef.firstUser && e.name.hasPrefix("$") { continue }
            let f = try vol.file(e.record)
            let kind = f.isDirectory ? "d" : "-"
            let date = ISO8601DateFormatter().string(from: NTFSTime.toDate(f.modified))
            print("\(kind) \(String(f.size).padding(toLength: 12, withPad: " ", startingAt: 0)) \(date)  #\(e.record)  \(e.name)")
        }

    case "cat":
        let f = try vol.resolve(args.first ?? "")
        guard let d = f.data else { fail("no data") }
        var off: UInt64 = 0
        while off < d.size {
            let chunk = try vol.read(d, offset: off, count: 1 << 20)
            FileHandle.standardOutput.write(Data(chunk))
            off += UInt64(chunk.count)
        }

    case "stat":
        let f = try vol.resolve(args.first ?? "/")
        print("record #\(f.record) seq \(f.sequence) links \(f.linkCount) dir \(f.isDirectory) attrlist \(f.hasAttributeList)")
        print(String(format: "attributes 0x%08X", f.fileAttributes))
        for a in f.attributes {
            let name = a.nameString.isEmpty ? "" : " \"\(a.nameString)\""
            if a.nonResident {
                let runs = a.runs.map { "\($0.vcn)+\($0.length)@\($0.lcn.map(String.init) ?? "sparse")" }.joined(separator: " ")
                print(String(format: "  0x%X", a.type) + "\(name) non-resident size \(a.dataSize) alloc \(a.allocatedSize) init \(a.initializedSize) flags \(a.flags) cu \(a.compressionUnit) runs [\(runs)]")
            } else {
                print(String(format: "  0x%X", a.type) + "\(name) resident \(a.value.count) bytes")
            }
        }
        for n in f.fileNames { print("  name[\(n.namespace)] \(n.nameString) parent #\(n.parentRecord)") }

    case "check":
        let p = try vol.check()
        p.prefix(40).forEach { print($0) }
        print(p.isEmpty ? "clean" : "\(p.count) problems")

    case "put":      // put <local file> <ntfs path>
        let data = [UInt8](try Data(contentsOf: URL(fileURLWithPath: args[0])))
        let (dir, name) = try parent(vol, args[1])
        let f: NTFSFile
        if let e = try? vol.lookup(dir, name: name) { f = try vol.file(e.record) }
        else { f = try vol.create(in: dir.record, name: name, directory: false) }
        try vol.truncate(record: f.record, size: 0)
        var off = 0
        while off < data.count {
            let n = min(1 << 20, data.count - off)
            try vol.write(record: f.record, offset: UInt64(off), bytes: Array(data[off..<off + n]))
            off += n
        }

    case "mkdir":
        let (dir, name) = try parent(vol, args[0])
        _ = try vol.create(in: dir.record, name: name, directory: true)

    case "rm":
        let (dir, name) = try parent(vol, args[0])
        try vol.remove(from: dir.record, name: name)

    case "mv":
        let (a, an) = try parent(vol, args[0])
        let (b, bn) = try parent(vol, args[1])
        try vol.rename(from: a.record, name: an, to: b.record, newName: bn, replace: true)

    case "ln":       // ln <existing ntfs path> <new ntfs path>: a hard link
        let f = try vol.resolve(args[0])
        let (b, bn) = try parent(vol, args[1])
        try vol.link(record: f.record, to: b.record, name: bn)

    case "truncate":
        guard let size = UInt64(args[1]) else { fail("invalid truncate size") }
        let f = try vol.resolve(args[0])
        try vol.truncate(record: f.record, size: size)

    default:
        fail("unknown command \(command)")
    }
}

do {
    let dev = try FileDevice(path: imagePath, writable: writable, sectorSize: sectorSize)
    let vol = try NTFSVolume(device: dev)
    do {
        try runCommand(vol)
    } catch let operation as NTFSError {
        // An ordinary refusal (e.g. EEXIST) can happen after beginWriting. End that
        // session, but never sign off on an I/O failure or damaged metadata.
        switch operation {
        case .corrupt, .io, .notNTFS: break
        default:
            if writable {
                do { try vol.finishWriting() }
                catch { fail("error: \(operation); closing the volume failed: \(error)") }
            }
        }
        throw operation
    }
    if writable { try vol.finishWriting() }
} catch {
    fail("error: \(error)")
}
