// Run via tools/fskit_stale_directory_test.sh. FSKit supplies task options and the
// enumeration packer only when mounted, so construct the root from its NTFS record
// and exercise the other directory callbacks directly, without opening a device.
import Foundation
import FSKit

private struct Failure: Error, CustomStringConvertible {
    let description: String
    init(_ message: String) { description = message }
}

@main
struct FSKitStaleDirectory {
    static func main() {
        do {
            try exercise()
            let reopened = try NTFSVolume(device: FileDevice(path: "scratch.img", writable: false))
            let problems = try reopened.check()
            guard problems.isEmpty else { throw Failure("check: \(problems.prefix(5))") }
            print("PASS FSKit stale directory callbacks and read-only recheck")
        } catch {
            print("FAIL FSKit stale directory: \(error)")
            exit(1)
        }
    }

    static func exercise() throws {
        let fd = open("scratch.img", O_RDWR | O_CREAT | O_EXCL, 0o600)
        guard fd >= 0, ftruncate(fd, 64 << 20) == 0 else { throw Failure("scratch image") }
        let device = FileDevice(fileDescriptor: fd, writable: true)
        try NTFSFormatter.format(device)
        try device.flush()
        let ntfs = try NTFSVolume(device: device)
        let volume = NTFSFSVolume(ntfs: ntfs, serial: ntfs.boot.serial)
        let rootFile = try ntfs.file(MFTRef.root)
        let root = NTFSItem(record: MFTRef.root, sequence: rootFile.sequence, isDirectory: true, parent: MFTRef.root)
        func name(_ s: String) -> FSFileName { FSFileName(string: s) }

        // These callbacks complete synchronously. Check the reply is actually issued.
        func create(_ s: String, in dir: NTFSItem, type: FSItem.ItemType) throws -> NTFSItem {
            var result: NTFSItem?
            var failure: Error?
            volume.createItem(named: name(s), type: type, inDirectory: dir, attributes: .init()) { item, _, error in
                result = item as? NTFSItem
                failure = error
            }
            if let failure { throw failure }
            guard let result else { throw Failure("no item for \(s)") }
            return result
        }
        func expect(_ operation: String, _ expected: POSIXError.Code?,
                    _ call: (@escaping (Error?) -> Void) -> Void) throws {
            var replies: [Error?] = []
            call { replies.append($0) }
            guard replies.count == 1 else { throw Failure("\(operation): \(replies.count) replies") }
            if let expected {
                guard (replies[0] as? POSIXError)?.code == expected else {
                    throw Failure("\(operation): expected \(expected), got \(String(describing: replies[0]))")
                }
            } else if let error = replies[0] { throw Failure("\(operation): \(error)") }
        }

        let old = try create("old", in: root, type: .directory)
        try expect("remove old directory", nil) { reply in
            volume.removeItem(old, named: name("old"), fromDirectory: root, replyHandler: reply)
        }
        let live = try create("live", in: root, type: .directory)
        guard old.record == live.record, old.sequence != live.sequence else { throw Failure("no MFT slot reuse") }
        let child = try create("child", in: live, type: .file)
        let source = try create("source", in: root, type: .file)
        try expect("stale lookup", .ENOENT) { reply in
            volume.lookupItem(named: name("child"), inDirectory: old) { _, _, error in reply(error) }
        }
        try expect("stale create", .ENOENT) { reply in
            volume.createItem(named: name("file"), type: .file, inDirectory: old, attributes: .init()) {
                _, _, error in reply(error)
            }
        }
        try expect("stale symlink", .ENOENT) { reply in
            volume.createSymbolicLink(named: name("sym"), inDirectory: old, attributes: .init(),
                                      linkContents: name("child")) { _, _, error in reply(error) }
        }
        try expect("stale hard link", .ENOENT) { reply in
            volume.createLink(to: source, named: name("hard"), inDirectory: old) { _, error in reply(error) }
        }
        try expect("stale remove", .ENOENT) { reply in
            volume.removeItem(child, named: name("child"), fromDirectory: old, replyHandler: reply)
        }
        try expect("stale rename source", .ENOENT) { reply in
            volume.renameItem(child, inDirectory: old, named: name("child"), to: name("moved"),
                              inDirectory: root, overItem: nil) { _, error in reply(error) }
        }
        try expect("stale rename destination", .ENOENT) { reply in
            volume.renameItem(source, inDirectory: root, named: name("source"), to: name("child"),
                              inDirectory: old, overItem: child) { _, error in reply(error) }
        }
        try expect("reclaim old", nil) { reply in volume.reclaimItem(old, replyHandler: reply) }
        for (dir, entry, expected) in [(root, "live", live), (live, "child", child), (root, "source", source)] {
            var found: FSItem?
            try expect("live lookup \(entry)", nil) { reply in
                volume.lookupItem(named: name(entry), inDirectory: dir) { item, _, error in
                    found = item
                    reply(error)
                }
            }
            guard found === expected else { throw Failure("changed or evicted \(entry)") }
        }
        guard try ntfs.list(dirRecord: live.record).entries.map(\.name) == ["child"] else {
            throw Failure("replacement directory changed")
        }
        try ntfs.finishWriting()
    }
}
