import Foundation
import FSKit
import os

let log = Logger(subsystem: "com.chowonki.NTFSDrive.ntfs", category: "fs")

@main
struct NTFSExtension: UnaryFileSystemExtension {
    let fileSystem = NTFSFileSystem()
}

/// The disk as NTFSCore sees it: sector reads/writes through FSKit's block device resource.
final class FSKitDevice: BlockDevice {
    let resource: FSBlockDeviceResource
    let sectorSize: Int
    let size: UInt64
    let isWritable: Bool
    /// Outside a mount (format), FSKit has no metadata cache to flush: resource writes go
    /// straight to the device and `metadataFlush` fails with EIO.
    let maintenance: Bool

    init(_ r: FSBlockDeviceResource, maintenance: Bool = false) {
        resource = r
        self.maintenance = maintenance
        sectorSize = Int(max(r.blockSize, 512))
        size = r.blockSize * r.blockCount
        isWritable = r.isWritable
    }

    func readAligned(at offset: UInt64, into buffer: UnsafeMutableRawBufferPointer) throws {
        var done = 0
        while done < buffer.count {
            let n: Int
            do {
                n = try resource.read(into: UnsafeMutableRawBufferPointer(rebasing: buffer[done...]),
                                      startingAt: off_t(offset) + off_t(done), length: buffer.count - done)
            } catch {
                log.error("read \(offset + UInt64(done)) +\(buffer.count - done) failed: \(String(describing: error), privacy: .public)")
                throw error
            }
            if n <= 0 { throw NTFSError.io("short read at \(offset)") }
            done += n
        }
    }

    func writeAligned(at offset: UInt64, from buffer: UnsafeRawBufferPointer) throws {
        var done = 0
        while done < buffer.count {
            let n: Int
            do {
                n = try resource.write(from: UnsafeRawBufferPointer(rebasing: buffer[done...]),
                                       startingAt: off_t(offset) + off_t(done), length: buffer.count - done)
            } catch {
                log.error("write \(offset + UInt64(done)) +\(buffer.count - done) failed: \(String(describing: error), privacy: .public)")
                throw error
            }
            if n <= 0 { throw NTFSError.io("short write at \(offset)") }
            done += n
        }
    }

    /// Pushes everything written so far to the device (FSKit's resource cache flush).
    func flush() throws {
        if maintenance { return }
        do { try resource.metadataFlush() } catch {
            log.error("metadataFlush failed: \(String(describing: error), privacy: .public)")
            throw error
        }
    }
}

final class NTFSFileSystem: FSUnaryFileSystem, FSUnaryFileSystemOperations, FSManageableResourceMaintenanceOperations {
    /// The device handed to loadResource; a check (fsck) runs against it.
    private var resource: FSBlockDeviceResource?

    func probeResource(resource: FSResource, replyHandler: @escaping (FSProbeResult?, (any Error)?) -> Void) {
        guard let r = resource as? FSBlockDeviceResource else { return replyHandler(.notRecognized, nil) }
        do {
            let vol = try NTFSVolume(device: FSKitDevice(r))
            let id = FSContainerIdentifier(uuid: UUID.ntfs(serial: vol.boot.serial))
            let name = vol.volumeName.isEmpty ? "NTFS" : vol.volumeName
            replyHandler(.usable(name: name, containerID: id), nil)
        } catch {
            replyHandler(.notRecognized, nil)
        }
    }

    func loadResource(resource: FSResource, options: FSTaskOptions, replyHandler: @escaping (FSVolume?, (any Error)?) -> Void) {
        guard let r = resource as? FSBlockDeviceResource else { return replyHandler(nil, POSIXError(.EINVAL)) }
        self.resource = r
        // newfs_fskit loads the resource with "-f" before startFormat: the disk may hold anything
        // (or nothing), so don't try to read it. The volume is only a handle for the format task.
        if options.taskOptions.contains("-f") {
            containerStatus = .ready
            let name = FSFileName(string: "NTFS")
            return replyHandler(FSVolume(volumeID: FSVolume.Identifier(uuid: UUID()), volumeName: name), nil)
        }
        do {
            let vol = try NTFSVolume(device: FSKitDevice(r))
            log.info("load \(r.bsdName, privacy: .public): \(vol.volumeName, privacy: .public) writable=\(r.isWritable)")
            containerStatus = .ready
            replyHandler(NTFSFSVolume(ntfs: vol, serial: vol.boot.serial), nil)
        } catch {
            log.error("load failed: \(String(describing: error), privacy: .public)")
            replyHandler(nil, POSIXError(.EIO))
        }
    }

    func unloadResource(resource: FSResource, options: FSTaskOptions, replyHandler: @escaping ((any Error)?) -> Void) {
        self.resource = nil
        replyHandler(nil)
    }

    // MARK: Maintenance

    /// Disk Arbitration runs a check before every mount. This one is read-only: it confirms the
    /// volume's core structures load and the root directory reads. It never repairs; a volume
    /// that isn't safe to write (dirty, hibernated) still mounts, read-only, via the volume's
    /// own safety checks.
    func startCheck(task: FSTask, options: FSTaskOptions) throws -> Progress {
        guard let r = resource else { throw POSIXError(.ENODEV) }
        let progress = Progress(totalUnitCount: 1)
        let args = options.taskOptions
        DispatchQueue.global(qos: .userInitiated).async {
            var failure: (any Error)?
            do {
                let vol = try NTFSVolume(device: FSKitDevice(r))
                _ = try vol.list(try vol.file(MFTRef.root))
                if !args.contains("-n"), let why = vol.readOnlyReason() { task.logMessage("NTFS: 읽기 전용: \(why)") }
                // "-q" is the quick check before mounting; anything else gets the full check.
                if !args.contains("-q") {
                    task.logMessage("NTFS: \(vol.volumeName.isEmpty ? r.bsdName : vol.volumeName) 검사 (MFT 레코드, 클러스터 비트맵, 디렉터리 인덱스, 링크 수)")
                    let problems = try vol.check()
                    for p in problems.prefix(200) { task.logMessage("NTFS: \(p)") }
                    if problems.count > 200 { task.logMessage("NTFS: … 외 \(problems.count - 200)개") }
                    task.logMessage(problems.isEmpty ? "NTFS: 문제 없음" : "NTFS: 문제 \(problems.count)개 발견")
                    log.info("full check \(r.bsdName, privacy: .public): \(problems.count) problems")
                    if !problems.isEmpty { failure = POSIXError(.EFTYPE) }
                }
                log.info("check \(r.bsdName, privacy: .public) \(args, privacy: .public): ok")
            } catch {
                log.error("check \(r.bsdName, privacy: .public) failed: \(String(describing: error), privacy: .public)")
                task.logMessage("NTFS: \(error)")
                if case NTFSError.corrupt = error {
                    // Damaged structures are a finding, not a failure to run the check.
                    task.logMessage("NTFS: 문제 1개 발견")
                    failure = POSIXError(.EFTYPE)
                } else {
                    failure = POSIXError(.EIO)
                }
            }
            progress.completedUnitCount = 1
            task.didComplete(error: failure)
        }
        return progress
    }

    /// `newfs_fskit -t ntfsdrive [-v label] device`: writes a new, empty NTFS volume.
    func startFormat(task: FSTask, options: FSTaskOptions) throws -> Progress {
        guard let r = resource else { throw POSIXError(.ENODEV) }
        guard r.isWritable else { throw POSIXError(.EROFS) }
        let args = options.taskOptions
        var label = ""
        if let i = args.firstIndex(of: "-v"), i + 1 < args.count { label = args[i + 1] }
        guard label.utf16.count <= NTFSFormatter.maxLabelLength else { throw POSIXError(.ENAMETOOLONG) }
        let progress = Progress(totalUnitCount: 100)
        log.info("format \(r.bsdName, privacy: .public) label=\(label, privacy: .public) block=\(r.blockSize) count=\(r.blockCount) phys=\(r.physicalBlockSize)")
        DispatchQueue.global(qos: .userInitiated).async {
            var failure: (any Error)?
            do {
                task.logMessage("NTFS: \(r.bsdName) 포맷 중…")
                try NTFSFormatter.format(FSKitDevice(r, maintenance: true), options: .init(label: label)) { f in
                    progress.completedUnitCount = Int64(f * 100)
                }
                task.logMessage("NTFS: 포맷 완료")
                log.info("format \(r.bsdName, privacy: .public): ok")
            } catch {
                log.error("format \(r.bsdName, privacy: .public) failed: \(String(describing: error), privacy: .public)")
                task.logMessage("NTFS: 포맷 실패: \(error)")
                failure = (error as? NTFSError).map { _ in POSIXError(.EIO) } ?? error
            }
            progress.completedUnitCount = 100
            task.didComplete(error: failure)
        }
        return progress
    }
}

extension UUID {
    /// Stable UUID from the NTFS volume serial number.
    static func ntfs(serial: UInt64) -> UUID {
        var b = [UInt8](repeating: 0, count: 16)
        for i in 0..<8 { b[i] = UInt8((serial >> (8 * UInt64(i))) & 0xFF) }
        for (i, c) in "NTFSDRIV".utf8.enumerated() { b[8 + i] = c }
        b[6] = (b[6] & 0x0F) | 0x40
        b[8] = (b[8] & 0x3F) | 0x80
        return UUID(uuid: (b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]))
    }
}

extension NTFSError {
    var posix: POSIXError { POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
}

func posix(_ e: any Error) -> any Error {
    if let n = e as? NTFSError { return n.posix }
    return e
}

// MARK: - Items

final class NTFSItem: FSItem, @unchecked Sendable {
    let record: UInt64
    var sequence: UInt16
    var isDirectory: Bool
    var parent: UInt64

    init(record: UInt64, sequence: UInt16, isDirectory: Bool, parent: UInt64) {
        self.record = record
        self.sequence = sequence
        self.isDirectory = isDirectory
        self.parent = parent
        super.init()
    }

    /// FSKit item IDs: the root must be 2 and 0/1 are reserved, so records are offset by 16.
    static func fileID(_ record: UInt64) -> UInt64 { record == MFTRef.root ? FSItem.Identifier.rootDirectory.rawValue : record + 16 }
    var fileID: UInt64 { Self.fileID(record) }
}

// MARK: - Volume

final class NTFSFSVolume: FSVolume, FSVolume.Operations, FSVolume.ReadWriteOperations, FSVolume.OpenCloseOperations,
                          @unchecked Sendable {
    let ntfs: NTFSVolume
    private let lock = NSRecursiveLock()
    private var items: [UInt64: NTFSItem] = [:]
    /// Records currently open (FSKit open/close); an open file that loses its last name is kept
    /// as an orphan until the kernel reclaims its item.
    private var openRecords: Set<UInt64> = []
    private var orphaned: Set<UInt64> = []
    /// Directory cookies: token -> name of the last entry handed out, so a listing resumes after
    /// that name even when entries were added or removed in between (rm -rf deletes as it reads).
    private var cookieNames: [UInt64: [UInt16]] = [:]
    private var cookieOrder: [UInt64] = []
    private var nextCookie: UInt64 = 1
    private let root: NTFSItem

    init(ntfs: NTFSVolume, serial: UInt64) {
        self.ntfs = ntfs
        root = NTFSItem(record: MFTRef.root, sequence: 0, isDirectory: true, parent: MFTRef.root)
        let name = ntfs.volumeName.isEmpty ? "NTFS" : ntfs.volumeName
        super.init(volumeID: FSVolume.Identifier(uuid: UUID.ntfs(serial: serial)), volumeName: FSFileName(string: name))
        items[MFTRef.root] = root
    }

    private func locked<T>(_ body: () throws -> T) rethrows -> T { lock.lock(); defer { lock.unlock() }; return try body() }

    /// The file behind an item, refusing a record that was freed and reused by another file.
    private func liveFile(_ it: NTFSItem) throws -> NTFSFile {
        let f = try ntfs.file(it.record)
        guard f.sequence == it.sequence else { throw POSIXError(.ENOENT) }
        return f
    }

    /// Finds `name` in `dir`: exactly as given first (so an NFC/NFD pair of distinct files
    /// resolves to the right one), then NFC (what this driver writes), then NFD (what some other
    /// drivers wrote). With `record`, the entry for that file wins among the candidates.
    private func resolve(_ name: String, in dir: NTFSFile, record: UInt64? = nil) throws -> DirEntry {
        var tried = Set<String>()
        var first: DirEntry?
        for cand in [name, name.precomposedStringWithCanonicalMapping, name.decomposedStringWithCanonicalMapping]
        where tried.insert(cand).inserted {
            let e: DirEntry
            do { e = try ntfs.lookup(dir, name: cand) } catch NTFSError.notFound { continue }
            if record == nil || e.record == record { return e }
            if first == nil { first = e }
        }
        if let e = first { return e }
        throw NTFSError.notFound
    }

    private func item(record: UInt64, sequence: UInt16, isDirectory: Bool, parent: UInt64) -> NTFSItem {
        locked {
            if let it = items[record], it.sequence == sequence { it.parent = parent; return it }
            let it = NTFSItem(record: record, sequence: sequence, isDirectory: isDirectory, parent: parent)
            items[record] = it
            return it
        }
    }

    /// Metafiles in the root ($MFT, $Bitmap, …) are not shown.
    private static func hidden(_ e: DirEntry, in dir: UInt64) -> Bool {
        e.record == dir || (dir == MFTRef.root && e.record < MFTRef.firstUser && e.name.hasPrefix("$"))
    }

    private func attributes(of f: NTFSFile, item: NTFSItem) -> FSItem.Attributes {
        let a = FSItem.Attributes()
        let ro = f.fileAttributes & FileAttr.readOnly != 0
        a.type = f.isDirectory ? .directory : .file
        a.mode = f.isDirectory ? UInt32(S_IFDIR | 0o755) : UInt32(S_IFREG | (ro ? 0o444 : 0o644))
        a.linkCount = f.isDirectory ? 2 : UInt32(max(1, f.fileNames.filter { $0.namespace != 2 }.count))
        a.uid = getuid()
        a.gid = getgid()
        a.size = f.size
        a.allocSize = f.allocatedSize
        a.fileID = FSItem.Identifier(rawValue: item.fileID) ?? .invalid
        a.parentID = FSItem.Identifier(rawValue: item.record == MFTRef.root ? FSItem.Identifier.parentOfRoot.rawValue
                                                                              : NTFSItem.fileID(item.parent)) ?? .invalid
        a.birthTime = NTFSTime.toTimespec(f.created)
        a.modifyTime = NTFSTime.toTimespec(f.modified)
        a.changeTime = NTFSTime.toTimespec(f.changed)
        a.accessTime = NTFSTime.toTimespec(f.accessed)
        var flags: UInt32 = 0
        if f.fileAttributes & FileAttr.hidden != 0 { flags |= UInt32(UF_HIDDEN) }
        a.flags = flags
        return a
    }

    // MARK: Volume properties

    var supportedVolumeCapabilities: FSVolume.SupportedCapabilities {
        let c = FSVolume.SupportedCapabilities()
        c.supportsPersistentObjectIDs = true
        c.supports64BitObjectIDs = true
        c.supportsHiddenFiles = true
        c.supports2TBFiles = true
        c.supportsSparseFiles = true
        c.supportsFastStatFS = true
        c.doesNotSupportSettingFilePermissions = true
        c.caseFormat = .insensitiveCasePreserving
        return c
    }

    private var freeCache: (Date, UInt64)?

    var volumeStatistics: FSStatFSResult {
        let r = FSStatFSResult(fileSystemTypeName: "ntfs")
        let cs = UInt64(ntfs.clusterSize)
        let total = ntfs.boot.totalClusters
        let free: UInt64 = locked {
            if let c = freeCache, Date().timeIntervalSince(c.0) < 2 { return c.1 }
            let f = (try? ntfs.freeClusters()) ?? 0
            freeCache = (Date(), f)
            return f
        }
        r.blockSize = Int(cs)
        r.ioSize = 1 << 20
        r.totalBlocks = total
        r.availableBlocks = free
        r.freeBlocks = free
        r.usedBlocks = total - free
        r.totalBytes = total * cs
        r.availableBytes = free * cs
        r.freeBytes = free * cs
        r.usedBytes = (total - free) * cs
        return r
    }

    var maximumLinkCount: Int { 1024 }
    /// NTFS sizes are 64-bit. Without this, pathconf(_PC_FILESIZEBITS) is 0 and Finder refuses
    /// to copy files over 4 GB onto the volume.
    var maximumFileSizeInBits: Int { 64 }
    var maximumNameLength: Int { 255 }
    var restrictsOwnershipChanges: Bool { true }
    var truncatesLongNames: Bool { false }

    // MARK: Lifecycle

    func mount(options: FSTaskOptions, replyHandler: @escaping ((any Error)?) -> Void) { replyHandler(nil) }
    func unmount(replyHandler: @escaping () -> Void) {
        ntfs.releaseAllOrphans()
        do { try ntfs.finishWriting() } catch { log.error("unmount: \(String(describing: error), privacy: .public)") }
        replyHandler()
    }

    func synchronize(flags: FSSyncFlags, replyHandler: @escaping ((any Error)?) -> Void) {
        do { try ntfs.finishWriting(); replyHandler(nil) } catch { replyHandler(posix(error)) }
    }

    func activate(options: FSTaskOptions, replyHandler: @escaping (FSItem?, (any Error)?) -> Void) {
        do {
            let f = try ntfs.file(MFTRef.root)
            root.sequence = f.sequence
            replyHandler(root, nil)
        } catch {
            replyHandler(nil, posix(error))
        }
    }

    func deactivate(options: FSDeactivateOptions = [], replyHandler: @escaping ((any Error)?) -> Void) {
        ntfs.releaseAllOrphans()
        try? ntfs.finishWriting()
        replyHandler(nil)
    }

    // MARK: Open / close

    func openItem(_ item: FSItem, modes: FSVolume.OpenModes, replyHandler: @escaping ((any Error)?) -> Void) {
        if let it = item as? NTFSItem, !it.isDirectory { _ = locked { openRecords.insert(MFTRef.make(it.record, it.sequence)) } }
        replyHandler(nil)
    }

    func closeItem(_ item: FSItem, modes: FSVolume.OpenModes, replyHandler: @escaping ((any Error)?) -> Void) {
        // `modes` are the ones still held; empty means fully closed. The orphan (if any) is still
        // released at reclaim, after the kernel's last write-back.
        if let it = item as? NTFSItem, modes.isEmpty { _ = locked { openRecords.remove(MFTRef.make(it.record, it.sequence)) } }
        replyHandler(nil)
    }

    /// Whether removing this item must keep its record (it is open).
    private func keepOpen(_ it: NTFSItem) -> Bool {
        let ref = MFTRef.make(it.record, it.sequence)
        return locked {
            guard openRecords.contains(ref) else { return false }
            orphaned.insert(ref)
            return true
        }
    }

    // MARK: Lookup / attributes

    func lookupItem(named name: FSFileName, inDirectory directory: FSItem,
                    replyHandler: @escaping (FSItem?, FSFileName?, (any Error)?) -> Void) {
        guard let dir = directory as? NTFSItem, let s = name.string else { return replyHandler(nil, nil, POSIXError(.ENOENT)) }
        do {
            let d = try ntfs.file(dir.record)
            let e = try resolve(s, in: d)
            if Self.hidden(e, in: dir.record) { return replyHandler(nil, nil, POSIXError(.ENOENT)) }
            let f = try ntfs.file(e.record)
            let it = item(record: f.record, sequence: f.sequence, isDirectory: f.isDirectory, parent: dir.record)
            replyHandler(it, FSFileName(string: e.name), nil)
        } catch {
            replyHandler(nil, nil, posix(error))
        }
    }

    func reclaimItem(_ item: FSItem, replyHandler: @escaping ((any Error)?) -> Void) {
        if let it = item as? NTFSItem, it.record != MFTRef.root {
            let orphan = locked { () -> Bool in
                if items[it.record] === it { items[it.record] = nil }
                let ref = MFTRef.make(it.record, it.sequence)
                openRecords.remove(ref)
                return orphaned.remove(ref) != nil
            }
            if orphan {
                do { try ntfs.releaseOrphan(it.record, sequence: it.sequence) }
                catch { log.error("release orphan \(it.record): \(String(describing: error), privacy: .public)") }
            }
        }
        replyHandler(nil)
    }

    func getAttributes(_ desiredAttributes: FSItem.GetAttributesRequest, of item: FSItem,
                       replyHandler: @escaping (FSItem.Attributes?, (any Error)?) -> Void) {
        guard let it = item as? NTFSItem else { return replyHandler(nil, POSIXError(.ENOENT)) }
        do {
            let f = try liveFile(it)
            replyHandler(attributes(of: f, item: it), nil)
        } catch {
            replyHandler(nil, posix(error))
        }
    }

    func setAttributes(_ newAttributes: FSItem.SetAttributesRequest, on item: FSItem,
                       replyHandler: @escaping (FSItem.Attributes?, (any Error)?) -> Void) {
        guard let it = item as? NTFSItem else { return replyHandler(nil, POSIXError(.ENOENT)) }
        do {
            let r = it.record
            let seq = it.sequence
            _ = try liveFile(it)
            var consumed: FSItem.Attribute = []
            if newAttributes.isValid(.size) {
                guard !it.isDirectory else { throw POSIXError(.EISDIR) }
                try ntfs.truncate(record: r, sequence: seq, size: newAttributes.size)
                consumed.insert(.size)
            }
            let times: [FSItem.Attribute] = [.birthTime, .modifyTime, .accessTime, .changeTime]
            if times.contains(where: { newAttributes.isValid($0) }) {
                func t(_ a: FSItem.Attribute, _ ts: timespec) -> UInt64? { newAttributes.isValid(a) ? NTFSTime.from(ts) : nil }
                try ntfs.setTimes(record: r, sequence: seq, created: t(.birthTime, newAttributes.birthTime),
                                  modified: t(.modifyTime, newAttributes.modifyTime),
                                  accessed: t(.accessTime, newAttributes.accessTime),
                                  changed: t(.changeTime, newAttributes.changeTime))
                for a in times where newAttributes.isValid(a) { consumed.insert(a) }
            }
            if newAttributes.isValid(.flags) {
                let hidden = newAttributes.flags & UInt32(UF_HIDDEN) != 0
                try ntfs.setFileAttributes(record: r, sequence: seq, set: hidden ? FileAttr.hidden : 0, clear: hidden ? 0 : FileAttr.hidden)
                consumed.insert(.flags)
            }
            if newAttributes.isValid(.mode), !it.isDirectory {
                let ro = newAttributes.mode & 0o222 == 0
                try ntfs.setFileAttributes(record: r, sequence: seq, set: ro ? FileAttr.readOnly : 0, clear: ro ? 0 : FileAttr.readOnly)
                consumed.insert(.mode)
            }
            consumed.formUnion([.uid, .gid, .backupTime, .addedTime, .inhibitKernelOffloadedIO])
            newAttributes.consumedAttributes = consumed
            replyHandler(attributes(of: try liveFile(it), item: it), nil)
        } catch {
            replyHandler(nil, posix(error))
        }
    }

    func enumerateDirectory(_ directory: FSItem, startingAt cookie: FSDirectoryCookie, verifier: FSDirectoryVerifier,
                            attributes: FSItem.GetAttributesRequest?, packer: FSDirectoryEntryPacker,
                            replyHandler: @escaping (FSDirectoryVerifier, (any Error)?) -> Void) {
        guard let dir = directory as? NTFSItem, dir.isDirectory else { return replyHandler(verifier, POSIXError(.ENOTDIR)) }
        do {
            let d = try ntfs.file(dir.record)
            let entries = try ntfs.list(d).filter { !Self.hidden($0, in: dir.record) }
            var index = 0
            if cookie.rawValue != 0 {
                guard let after = locked({ cookieNames[cookie.rawValue] }) else { throw POSIXError(.EINVAL) }
                // Resume right after that exact entry when it is still there (case-only twins may
                // be stored in either order); otherwise after where it would sort.
                if let i = entries.firstIndex(where: { $0.fileName.name == after }) { index = i + 1 }
                else { index = entries.firstIndex(where: { ntfs.compareNames($0.fileName.name, after) > 0 }) ?? entries.count }
            }
            while index < entries.count {
                let e = entries[index]
                index += 1
                var attrs: FSItem.Attributes?
                var itemID = FSItem.Identifier(rawValue: NTFSItem.fileID(e.record)) ?? .invalid
                var isDir = e.isDirectory
                if attributes != nil, let f = try? ntfs.file(e.record) {
                    let it = item(record: f.record, sequence: f.sequence, isDirectory: f.isDirectory, parent: dir.record)
                    attrs = self.attributes(of: f, item: it)
                    itemID = FSItem.Identifier(rawValue: it.fileID) ?? .invalid
                    isDir = f.isDirectory
                }
                let token = remember(e.fileName.name)
                let ok = packer.packEntry(name: FSFileName(string: e.name), itemType: isDir ? .directory : .file,
                                          itemID: itemID, nextCookie: FSDirectoryCookie(rawValue: token),
                                          attributes: attrs)
                if !ok { break }
            }
            replyHandler(FSDirectoryVerifier(rawValue: 1), nil)
        } catch {
            replyHandler(verifier, posix(error))
        }
    }

    /// Hands out a cookie token for "resume after this name" (bounded table, oldest dropped).
    private func remember(_ name: [UInt16]) -> UInt64 {
        locked {
            let t = nextCookie
            nextCookie += 1
            cookieNames[t] = name
            cookieOrder.append(t)
            if cookieOrder.count > 65536 {
                for old in cookieOrder.prefix(16384) { cookieNames[old] = nil }
                cookieOrder.removeFirst(16384)
            }
            return t
        }
    }

    // MARK: Data

    func read(from item: FSItem, at offset: off_t, length: Int, into buffer: FSMutableFileDataBuffer,
              replyHandler: @escaping (Int, (any Error)?) -> Void) {
        guard let it = item as? NTFSItem, !it.isDirectory else { return replyHandler(0, POSIXError(.EISDIR)) }
        do {
            let f = try liveFile(it)
            guard let d = f.data else { return replyHandler(0, nil) }
            let data = try ntfs.read(d, offset: UInt64(offset), count: min(length, buffer.length))
            buffer.withUnsafeMutableBytes { dst in
                data.withUnsafeBytes { src in if !data.isEmpty { dst.baseAddress!.copyMemory(from: src.baseAddress!, byteCount: data.count) } }
            }
            replyHandler(data.count, nil)
        } catch {
            replyHandler(0, posix(error))
        }
    }

    func write(contents: Data, to item: FSItem, at offset: off_t, replyHandler: @escaping (Int, (any Error)?) -> Void) {
        guard let it = item as? NTFSItem, !it.isDirectory else { return replyHandler(0, POSIXError(.EISDIR)) }
        do {
            try ntfs.write(record: it.record, sequence: it.sequence, offset: UInt64(offset), bytes: [UInt8](contents))
            replyHandler(contents.count, nil)
        } catch {
            replyHandler(0, posix(error))
        }
    }

    // MARK: Changes

    func createItem(named name: FSFileName, type: FSItem.ItemType, inDirectory directory: FSItem,
                    attributes newAttributes: FSItem.SetAttributesRequest,
                    replyHandler: @escaping (FSItem?, FSFileName?, (any Error)?) -> Void) {
        guard let dir = directory as? NTFSItem else { return replyHandler(nil, nil, POSIXError(.ENOENT)) }
        guard type == .file || type == .directory else { return replyHandler(nil, nil, POSIXError(.ENOTSUP)) }
        do {
            let s = try Self.name(name)
            let f = try ntfs.create(in: dir.record, name: s, directory: type == .directory)
            let it = item(record: f.record, sequence: f.sequence, isDirectory: f.isDirectory, parent: dir.record)
            newAttributes.consumedAttributes = [.mode, .uid, .gid, .flags, .modifyTime, .accessTime, .changeTime,
                                                .birthTime, .backupTime, .addedTime, .size]
            replyHandler(it, FSFileName(string: s), nil)
        } catch {
            replyHandler(nil, nil, posix(error))
        }
    }

    /// File names are stored precomposed (NFC), as Windows expects.
    private static func name(_ n: FSFileName) throws -> String {
        guard let s = n.string, !s.isEmpty, s != ".", s != ".." else { throw POSIXError(.EINVAL) }
        return s.precomposedStringWithCanonicalMapping
    }

    func createSymbolicLink(named name: FSFileName, inDirectory directory: FSItem,
                            attributes newAttributes: FSItem.SetAttributesRequest, linkContents contents: FSFileName,
                            replyHandler: @escaping (FSItem?, FSFileName?, (any Error)?) -> Void) {
        replyHandler(nil, nil, POSIXError(.ENOTSUP))
    }

    func createLink(to item: FSItem, named name: FSFileName, inDirectory directory: FSItem,
                    replyHandler: @escaping (FSFileName?, (any Error)?) -> Void) {
        replyHandler(nil, POSIXError(.ENOTSUP))
    }

    func readSymbolicLink(_ item: FSItem, replyHandler: @escaping (FSFileName?, (any Error)?) -> Void) {
        replyHandler(nil, POSIXError(.EINVAL))
    }

    func removeItem(_ item: FSItem, named name: FSFileName, fromDirectory directory: FSItem,
                    replyHandler: @escaping ((any Error)?) -> Void) {
        guard let dir = directory as? NTFSItem, let it = item as? NTFSItem, let s = name.string else {
            return replyHandler(POSIXError(.ENOENT))
        }
        do {
            // Act on exactly the item the kernel resolved (by stored name and reference).
            let e = try resolve(s, in: try ntfs.file(dir.record), record: it.record)
            let keep = keepOpen(it)
            do {
                try ntfs.remove(from: dir.record, name: e.name, expect: MFTRef.make(it.record, it.sequence), keepOpen: keep)
            } catch {
                if keep { _ = locked { orphaned.remove(MFTRef.make(it.record, it.sequence)) } }
                throw error
            }
            replyHandler(nil)
        } catch {
            replyHandler(posix(error))
        }
    }

    func renameItem(_ item: FSItem, inDirectory sourceDirectory: FSItem, named sourceName: FSFileName,
                    to destinationName: FSFileName, inDirectory destinationDirectory: FSItem, overItem: FSItem?,
                    replyHandler: @escaping (FSFileName?, (any Error)?) -> Void) {
        guard let src = sourceDirectory as? NTFSItem, let dst = destinationDirectory as? NTFSItem,
              let it = item as? NTFSItem else { return replyHandler(nil, POSIXError(.ENOENT)) }
        do {
            let newName = try Self.name(destinationName)
            guard let s = sourceName.string else { throw POSIXError(.EINVAL) }
            let e = try resolve(s, in: try ntfs.file(src.record), record: it.record)
            // The entry being replaced, exactly as stored (it may differ in normalization).
            var targetName: String?
            var targetExpect: UInt64?
            if let over = overItem as? NTFSItem, let d = destinationName.string {
                let t = try resolve(d, in: try ntfs.file(dst.record), record: over.record)
                targetName = t.name
                targetExpect = MFTRef.make(over.record, over.sequence)
            }
            let over = overItem as? NTFSItem
            let keepTarget = over.map { keepOpen($0) } ?? false
            do {
                try ntfs.rename(from: src.record, name: e.name, to: dst.record, newName: newName,
                                replace: overItem != nil, expect: MFTRef.make(it.record, it.sequence),
                                targetName: targetName, targetExpect: targetExpect, keepTargetOpen: keepTarget)
            } catch {
                if keepTarget, let o = over { _ = locked { orphaned.remove(MFTRef.make(o.record, o.sequence)) } }
                throw error
            }
            it.parent = dst.record
            replyHandler(FSFileName(string: newName), nil)
        } catch {
            replyHandler(nil, posix(error))
        }
    }
}
