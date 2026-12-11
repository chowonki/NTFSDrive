import Foundation

public enum NTFSError: Error, CustomStringConvertible {
    case io(String)
    case corrupt(String)
    case notNTFS
    case notFound
    case notDirectory
    case isDirectory
    case unsupported(String)
    case noSpace
    case exists
    case notEmpty
    case nameTooLong
    case readOnly(String)
    /// The operation is refused for this item (e.g. a Windows link or placeholder): EPERM.
    case notPermitted(String)
    /// A value the volume can't store (e.g. a time outside the NTFS range): EINVAL.
    case invalidArgument(String)
    /// A value larger than the operation takes (an extended attribute over the size limit):
    /// E2BIG.
    case tooLarge(String)
    /// The file already has as many names (hard links) as NTFS allows: EMLINK.
    case tooManyLinks

    public var description: String {
        switch self {
        case .io(let s): return "I/O error: \(s)"
        case .corrupt(let s): return "corrupt volume: \(s)"
        case .notNTFS: return "not an NTFS volume"
        case .notFound: return "not found"
        case .notDirectory: return "not a directory"
        case .isDirectory: return "is a directory"
        case .unsupported(let s): return "unsupported: \(s)"
        case .noSpace: return "no space left"
        case .exists: return "already exists"
        case .notEmpty: return "directory not empty"
        case .nameTooLong: return "name too long"
        case .readOnly(let s): return "read-only: \(s)"
        case .notPermitted(let s): return "not permitted: \(s)"
        case .invalidArgument(let s): return "invalid argument: \(s)"
        case .tooLarge(let s): return "too large: \(s)"
        case .tooManyLinks: return "too many links"
        }
    }

    /// The errno an operation should report for this error.
    public var errno: Int32 {
        switch self {
        case .notFound: return ENOENT
        case .notDirectory: return ENOTDIR
        case .isDirectory: return EISDIR
        case .noSpace: return ENOSPC
        case .exists: return EEXIST
        case .notEmpty: return ENOTEMPTY
        case .nameTooLong: return ENAMETOOLONG
        case .unsupported: return ENOTSUP
        case .readOnly: return EROFS
        case .notPermitted: return EPERM
        case .invalidArgument: return EINVAL
        case .tooLarge: return E2BIG
        case .tooManyLinks: return EMLINK
        case .notNTFS, .corrupt: return EIO
        case .io: return EIO
        }
    }
}

/// Raw access to the volume. Offsets and lengths are in bytes; callers may use any alignment
/// (`AlignedDevice` takes care of sector alignment for raw devices).
public protocol BlockDevice: AnyObject {
    /// Smallest unit the device can transfer (512 or 4096).
    var sectorSize: Int { get }
    var size: UInt64 { get }
    var isWritable: Bool { get }
    /// Reads exactly `length` bytes at an aligned offset.
    func readAligned(at offset: UInt64, into buffer: UnsafeMutableRawBufferPointer) throws
    /// Writes an aligned buffer.
    func writeAligned(at offset: UInt64, from buffer: UnsafeRawBufferPointer) throws
    func flush() throws
}

/// A disk image or device node opened with POSIX I/O (used by the command-line tool and tests).
public final class FileDevice: BlockDevice {
    private let fd: Int32
    public let sectorSize: Int
    public let size: UInt64
    public let isWritable: Bool

    public convenience init(path: String, writable: Bool, sectorSize: Int = 512) throws {
        let fd = open(path, writable ? O_RDWR : O_RDONLY)
        guard fd >= 0 else { throw NTFSError.io("open \(path): \(String(cString: strerror(errno)))") }
        self.init(fileDescriptor: fd, writable: writable, sectorSize: sectorSize)
    }

    /// Takes ownership of an open descriptor (closed when the device goes away).
    public init(fileDescriptor fd: Int32, writable: Bool, sectorSize: Int = 512) {
        self.fd = fd
        var st = stat()
        fstat(fd, &st)
        if (st.st_mode & S_IFMT) == S_IFCHR || (st.st_mode & S_IFMT) == S_IFBLK {
            var count: UInt64 = 0
            var bs: UInt32 = 0
            _ = ioctl(fd, 0x40046418 /* DKIOCGETBLOCKSIZE */, &bs)
            _ = ioctl(fd, 0x40086419 /* DKIOCGETBLOCKCOUNT */, &count)
            self.sectorSize = Int(bs == 0 ? 512 : bs)
            self.size = count * UInt64(self.sectorSize)
        } else {
            self.sectorSize = sectorSize
            self.size = UInt64(st.st_size)
        }
        isWritable = writable
    }

    deinit { close(fd) }

    public func readAligned(at offset: UInt64, into buffer: UnsafeMutableRawBufferPointer) throws {
        var done = 0
        while done < buffer.count {
            let n = pread(fd, buffer.baseAddress! + done, buffer.count - done, off_t(offset) + off_t(done))
            if n < 0 { throw NTFSError.io("read at \(offset): \(String(cString: strerror(errno)))") }
            if n == 0 { // past the end: zeros
                memset(buffer.baseAddress! + done, 0, buffer.count - done)
                return
            }
            done += n
        }
    }

    public func writeAligned(at offset: UInt64, from buffer: UnsafeRawBufferPointer) throws {
        guard isWritable else { throw NTFSError.readOnly("device opened read-only") }
        var done = 0
        while done < buffer.count {
            let n = pwrite(fd, buffer.baseAddress! + done, buffer.count - done, off_t(offset) + off_t(done))
            if n <= 0 { throw NTFSError.io("write at \(offset): \(String(cString: strerror(errno)))") }
            done += n
        }
    }

    public func flush() throws {
        var st = stat()
        let isDevice = fstat(fd, &st) == 0 && ((st.st_mode & S_IFMT) == S_IFCHR || (st.st_mode & S_IFMT) == S_IFBLK)
        if !isDevice && fcntl(fd, F_FULLFSYNC) == 0 { return }
        if fsync(fd) != 0 { throw NTFSError.io("fsync: \(String(cString: strerror(errno)))") }
        // Ask the drive to empty its volatile write cache.
        if isDevice, ioctl(fd, 0x20006416 /* DKIOCSYNCHRONIZECACHE */) != 0, errno != ENOTTY, errno != ENOTSUP {
            throw NTFSError.io("synchronize cache: \(String(cString: strerror(errno)))")
        }
    }
}

/// Byte-granular reads/writes on top of a sector device. Metadata writes can be deferred: they
/// are kept as dirty sectors (seen by later reads) and written out together on `flush`, after a
/// short delay, or when too many pile up. Data writes go straight to the device.
public final class AlignedDevice {
    public let device: BlockDevice
    public var sectorSize: Int { device.sectorSize }
    private let lock = NSRecursiveLock()
    /// Sector index -> sector contents not yet on the device.
    private var dirty: [UInt64: [UInt8]] = [:]
    private var flushScheduled = false
    private let flushQueue = DispatchQueue(label: "ntfs.metadata-flush")
    /// Deferred metadata is written out this long after it first became dirty.
    public var flushDelay: TimeInterval = 1.0
    private static let maxDirtyBytes = 8 << 20
    /// Set when clusters were freed by metadata that is still pending: before any direct write
    /// (which may land in those clusters) the pending metadata is made durable first.
    private var freedPending = false

    /// Called after freeing clusters through deferred metadata.
    public func noteFreed() { lock.withLock { freedPending = true } }

    public init(_ device: BlockDevice) { self.device = device }

    // MARK: Undo

    /// Old contents of the sectors written while an undo scope is open (sector index and
    /// contents, in the order they were first written), so a failed multi-step change can be
    /// put back exactly. Scopes nest: each keeps the sectors it saved itself.
    private var undoJournal: [(UInt64, [UInt8])] = []
    private var undoScopes: [(start: Int, saved: Set<UInt64>)] = []

    /// Starts recording the old contents of every sector written from now on.
    func beginUndo() { lock.withLock { undoScopes.append((undoJournal.count, [])) } }

    /// Keeps the writes made since the matching `beginUndo` (an outer scope can still undo them).
    func commitUndo() {
        lock.withLock {
            guard let top = undoScopes.popLast() else { return }
            if undoScopes.isEmpty { undoJournal.removeAll() } else { undoScopes[undoScopes.count - 1].saved.formUnion(top.saved) }
        }
    }

    /// Puts back every sector written since the matching `beginUndo`. The old contents become
    /// pending metadata (written out with the next flush), like any deferred write.
    func rollbackUndo() {
        lock.withLock {
            guard let top = undoScopes.popLast() else { return }
            for (k, old) in undoJournal[top.start...].reversed() { dirty[k] = old }
            undoJournal.removeSubrange(top.start...)
            // Clusters allocated by the undone change are free again.
            freedPending = true
            if !dirty.isEmpty, !flushScheduled {
                flushScheduled = true
                flushQueue.asyncAfter(deadline: .now() + flushDelay) { [weak self] in
                    guard let self else { return }
                    self.lock.withLock {
                        self.flushScheduled = false
                        try? self.writeDirty()
                    }
                }
            }
        }
    }

    /// Saves the current contents of the sectors in `start..<end` (sector aligned) that the
    /// innermost undo scope has not saved yet. Called with the lock held.
    private func saveForUndo(start: UInt64, end: UInt64) throws {
        guard !undoScopes.isEmpty else { return }
        let ss = UInt64(sectorSize)
        let top = undoScopes.count - 1
        var k = start / ss
        while k < end / ss {
            guard !undoScopes[top].saved.contains(k) else { k += 1; continue }
            // A run of sectors not saved yet: read it in one go.
            var n: UInt64 = 1
            while k + n < end / ss, !undoScopes[top].saved.contains(k + n) { n += 1 }
            var buf = [UInt8](repeating: 0, count: Int(n * ss))
            try buf.withUnsafeMutableBytes { try device.readAligned(at: k * ss, into: $0) }
            overlay(&buf, start: k * ss)
            for i in 0..<n {
                undoJournal.append((k + i, Array(buf[Int(i * ss)..<Int((i + 1) * ss)])))
                undoScopes[top].saved.insert(k + i)
            }
            k += n
        }
    }

    public func read(at offset: UInt64, count: Int) throws -> [UInt8] {
        guard count > 0 else { return [] }
        let ss = UInt64(sectorSize)
        let start = offset / ss * ss
        let end = (offset + UInt64(count) + ss - 1) / ss * ss
        var buf = [UInt8](repeating: 0, count: Int(end - start))
        try lock.withLock {
            try buf.withUnsafeMutableBytes { try device.readAligned(at: start, into: $0) }
            overlay(&buf, start: start)
        }
        let skip = Int(offset - start)
        if skip == 0 && buf.count == count { return buf }
        return Array(buf[skip..<skip + count])
    }

    /// Copies dirty sectors over a buffer read from the device at `start` (sector aligned).
    private func overlay(_ buf: inout [UInt8], start: UInt64) {
        guard !dirty.isEmpty else { return }
        let ss = UInt64(sectorSize)
        let first = start / ss, n = UInt64(buf.count) / ss
        if n <= UInt64(dirty.count) {
            for i in 0..<n { if let d = dirty[first + i] { buf.replaceSubrange(Int(i * ss)..<Int((i + 1) * ss), with: d) } }
        } else {
            for (k, d) in dirty where k >= first && k < first + n {
                buf.replaceSubrange(Int((k - first) * ss)..<Int((k - first + 1) * ss), with: d)
            }
        }
    }

    /// Writes straight to the device (file data).
    /// `undo: false` skips saving the old contents for an open undo scope (for clusters that were
    /// free when the scope began: undoing frees them again, so their contents don't matter).
    public func write(at offset: UInt64, bytes: [UInt8], undo: Bool = true) throws {
        guard !bytes.isEmpty else { return }
        let ss = UInt64(sectorSize)
        let start = offset / ss * ss
        let end = (offset + UInt64(bytes.count) + ss - 1) / ss * ss
        try lock.withLock {
            if undo { try saveForUndo(start: start, end: end) }
            if freedPending {
                try writeDirty()
                try device.flush()
                freedPending = false
            }
            // Anything pending for these sectors is superseded (partial sectors are merged below).
            if !dirty.isEmpty { for k in (start / ss)..<(end / ss) where k * ss >= offset && (k + 1) * ss <= offset + UInt64(bytes.count) { dirty[k] = nil } }
            if start == offset && end == offset + UInt64(bytes.count) {
                try bytes.withUnsafeBytes { try device.writeAligned(at: start, from: $0) }
                return
            }
            // Read-modify-write the partial sectors (including any pending contents).
            var buf = [UInt8](repeating: 0, count: Int(end - start))
            try buf.withUnsafeMutableBytes { try device.readAligned(at: start, into: $0) }
            overlay(&buf, start: start)
            let skip = Int(offset - start)
            buf.replaceSubrange(skip..<skip + bytes.count, with: bytes)
            for k in (start / ss)..<(end / ss) { dirty[k] = nil }
            try buf.withUnsafeBytes { try device.writeAligned(at: start, from: $0) }
        }
    }

    /// Records a metadata write to be written out later.
    public func writeDeferred(at offset: UInt64, bytes: [UInt8]) throws {
        guard !bytes.isEmpty else { return }
        let ss = UInt64(sectorSize)
        let start = offset / ss * ss
        let end = (offset + UInt64(bytes.count) + ss - 1) / ss * ss
        try lock.withLock {
            try saveForUndo(start: start, end: end)
            var buf: [UInt8]
            if start == offset && end == offset + UInt64(bytes.count) {
                buf = bytes
            } else {
                buf = [UInt8](repeating: 0, count: Int(end - start))
                try buf.withUnsafeMutableBytes { try device.readAligned(at: start, into: $0) }
                overlay(&buf, start: start)
                let skip = Int(offset - start)
                buf.replaceSubrange(skip..<skip + bytes.count, with: bytes)
            }
            let first = start / ss
            for i in 0..<(UInt64(buf.count) / ss) {
                dirty[first + i] = Array(buf[Int(i * ss)..<Int((i + 1) * ss)])
            }
            if dirty.count * sectorSize > Self.maxDirtyBytes {
                // The change is queued either way; a failed write-out is retried by the next flush.
                try? writeDirty()
            } else if !flushScheduled {
                flushScheduled = true
                flushQueue.asyncAfter(deadline: .now() + flushDelay) { [weak self] in
                    guard let self else { return }
                    self.lock.withLock {
                        self.flushScheduled = false
                        try? self.writeDirty()
                    }
                }
            }
        }
    }

    /// Writes all pending sectors, coalescing neighbours, in ascending order.
    private func writeDirty() throws {
        guard !dirty.isEmpty else { return }
        let ss = sectorSize
        let keys = dirty.keys.sorted()
        var i = 0
        while i < keys.count {
            var j = i
            var run = dirty[keys[i]]!
            while j + 1 < keys.count, keys[j + 1] == keys[j] + 1, run.count < (1 << 20) {
                j += 1
                run += dirty[keys[j]]!
            }
            try run.withUnsafeBytes { try device.writeAligned(at: keys[i] * UInt64(ss), from: $0) }
            for k in keys[i]...keys[j] { dirty[k] = nil }
            i = j + 1
        }
    }

    /// Drops the metadata writes that are still waiting (after a failed write-out, when what
    /// they would have written must not reach the device later on its own).
    public func discardDeferred() {
        lock.withLock { dirty.removeAll() }
    }

    /// Writes pending metadata and asks the device to make everything durable.
    public func flush() throws {
        try lock.withLock {
            try writeDirty()
            try device.flush()
            freedPending = false
        }
    }
}
