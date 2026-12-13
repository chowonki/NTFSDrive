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
    /// Request ordering between earlier and later writes. Defaults to flush().
    /// Persistence across power loss depends on the backing device and host API.
    func barrier() throws
}

extension BlockDevice {
    public func barrier() throws { try flush() }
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

    /// On an image file, F_BARRIERFSYNC: the writes so far reach the disk before later ones,
    /// without waiting for the drive to empty its cache (much cheaper than F_FULLFSYNC).
    public func barrier() throws {
        var st = stat()
        let isDevice = fstat(fd, &st) == 0 && ((st.st_mode & S_IFMT) == S_IFCHR || (st.st_mode & S_IFMT) == S_IFBLK)
        if !isDevice && fcntl(fd, 85 /* F_BARRIERFSYNC */) == 0 { return }
        try flush()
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

/// Byte-granular reads/writes on top of a sector device, with ordered write-back of metadata.
///
/// This driver keeps no journal, so what an interrupted session leaves on the disk is whatever
/// part of its writes got there. Metadata writes are therefore kept in memory and written out
/// in dependency order ("soft updates"). The model below assumes that the backend
/// honors barriers and that each metadata unit reaches the medium intact. In particular,
/// FSKit's metadata-cache flush does not document a hardware persistence guarantee.
///
///  - Every change runs inside an operation (`beginOp`/`endOp`; `NTFSVolume` opens one for
///    each outermost hold of its lock, i.e. each public call). Within an operation the
///    metadata writes reach the disk in the order they were made: a write is put on the
///    device only after every earlier write of its operation is durable (written and flushed).
///    The engine makes its writes in an order that is safe at every prefix (allocation bitmaps
///    before what uses the space, a record before the index entry naming it, an index entry
///    removed before its record is freed, new index blocks before the one write that links
///    them, and so on).
///  - Each write of a sector is kept as its own version; a version carries the changes of all
///    earlier versions of that sector and goes out only once everything every one of those
///    versions waits for is durable. So the disk holds, for every operation, a prefix of its
///    writes, and the operations' prefixes agree wherever they touch the same sectors.
///  - Sharing sectors is not the only way an operation builds on an earlier one: a file whose
///    index entry was just moved by a B-tree split (the old block still lists it on the disk
///    until the split's later writes are there), or an index block a split has not linked yet.
///    Writes are therefore tagged with the file they belong to (a directory's index blocks and
///    records with the directory), and a write that takes something away for good (a record
///    freed or renamed, an index block freed) first waits for every write other operations
///    made to the directories involved (`awaitGroups`). A wait on a write of the same sectors
///    is met by writing the newer version (it holds the older one): it costs no extra round.
///  - A metadata write made after a direct (file data) write of the same operation waits for a
///    flush after it, so a runlist or size never points at data that may not be on the disk.
///  - Writing out is done in rounds: every version whose predecessors are durable is written
///    (coalesced, in ascending order; any subset of one round is safe since nothing in it waits
///    for anything else in it), then the device is flushed (an ordering barrier). The number of
///    rounds is the length of the longest chain of dependent writes, not the number of
///    operations.
///  - A fixup-protected structure (a 1 KB record, a 4 KB index block) is always one staged
///    write, also when its clusters are not contiguous (`writeDeferredUnit`), and a long
///    coalesced run is cut only where a staged write begins. Its contiguous clusters go out as
///    one device write; a tear inside one (power lost in the middle of the device's write) is
///    caught by its fixups (the update sequence number changes with every write) and reported
///    by the check.
///
/// Data writes go straight to the device. Metadata is written out together on `flush`, after
/// a short delay, or when too much piles up.
public final class AlignedDevice {
    public let device: BlockDevice
    public var sectorSize: Int { device.sectorSize }
    private let lock = NSRecursiveLock()
    private var flushScheduled = false
    private let flushQueue = DispatchQueue(label: "ntfs.metadata-flush")
    /// Deferred metadata is written out this long after it first became dirty.
    public var flushDelay: TimeInterval = 1.0
    private static let maxDirtyBytes = 8 << 20
    /// Set when clusters were freed by metadata that is still pending: before any direct write
    /// (which may land in those clusters) the pending metadata is made durable first.
    private var freedPending = false

    /// Write-out rounds and device flushes/barriers so far (for measurements and tests).
    public private(set) var writeOutRounds = 0
    public private(set) var deviceFlushes = 0

    // MARK: Ordered write-back

    /// A wait: every write of `group` staged before `limit` must be durable (`awaitGroups`),
    /// or, with `dep`, write `depSeq` of that operation (`awaitWrites`).
    private struct Wait {
        let group: UInt64
        let limit: Int
        var dep: Op? = nil
        var depSeq = 0
    }

    /// The writes of a group in the order they were staged (`head`: none before it is pending).
    private final class GroupLog {
        var entries: [(op: Op, seq: Int, stamp: Int)] = []
        var head = 0
    }

    /// One operation: its writes, numbered in the order they were made.
    private final class Op {
        /// Per write: how many of its sector versions are not durable yet.
        var remaining: [Int] = []
        /// Per write: what it waits for besides its operation's earlier writes (`awaitGroups`).
        var waits: [[Wait]] = []
        /// Waits for the next write staged.
        var nextWaits: [Wait] = []
        /// Writes 0..<donePrefix are all durable.
        var donePrefix = 0
        /// `flushes` at the last direct write of this operation (nil: none).
        var directAt: UInt64?
        /// Per write: its sectors (first sector, count), one range per part.
        var ranges: [[(UInt64, Int)]] = []

        func markDone(_ seq: Int) {
            remaining[seq] -= 1
            while donePrefix < remaining.count, remaining[donePrefix] == 0 { donePrefix += 1 }
        }
    }

    /// One version of a sector: its contents after write `seq` of `op`.
    private struct Version {
        var data: [UInt8]
        let op: Op
        let seq: Int
        /// Must not go out before a flush that came after this `flushes` value (direct data
        /// of the same operation written before it).
        var after: UInt64?
        /// The first sector of a part of its write (a long run is only cut there).
        let first: Bool
        /// Needs none of its operation's earlier writes (a block nothing can refer to yet).
        let independent: Bool
    }

    /// Sector index -> versions not yet durable, oldest first.
    private var pending: [UInt64: [Version]] = [:]
    private var pendingBytes = 0
    /// Device flushes so far.
    private var flushes: UInt64 = 0
    /// The operation writes belong to; outside one, `loose` (writes then keep their order).
    private var current: Op?
    private var opDepth = 0
    private var loose = Op()
    /// Per group (a file: its base record number; `allGroups`: every write), its writes in
    /// the order they were staged, as far as they are not durable yet.
    private var groups: [UInt64: GroupLog] = [:]
    private static let allGroups = UInt64.max
    /// Writes staged so far (the order of `GroupLog` entries).
    private var stamp = 0

    /// Starts an operation (nested calls belong to the outermost one).
    public func beginOp() {
        lock.withLock {
            opDepth += 1
            if opDepth == 1 { current = Op() }
        }
    }

    /// Ends the operation begun by the matching `beginOp`.
    public func endOp() {
        lock.withLock {
            guard opDepth > 0 else { return }
            opDepth -= 1
            if opDepth == 0 { current = nil }
        }
    }

    private var op: Op {
        if let c = current { return c }
        if pending.isEmpty, loose.donePrefix == loose.remaining.count, !loose.remaining.isEmpty { loose = Op() }
        return loose
    }

    /// Called after freeing clusters through deferred metadata.
    public func noteFreed() { lock.withLock { freedPending = true } }

    /// The next write of the current operation (and so everything after it) waits until every
    /// write other operations made so far to any of `groups` is durable. Called before a write
    /// that takes something away for good which those writes may still refer to on the disk:
    /// a record freed or renamed while an earlier change of its directory (a B-tree split that
    /// moved its entry, a block not linked yet) is still on its way, an index block freed.
    public func awaitGroups(_ gs: [UInt64]) {
        lock.withLock {
            let o = op
            for g in Set(gs) where groups[g] != nil { o.nextWaits.append(Wait(group: g, limit: stamp)) }
        }
    }

    /// The next write of the current operation waits until every write made so far by other
    /// operations is durable (when it is not known which directories may refer to what it takes
    /// away).
    /// The next write of the current operation waits until the writes of other operations
    /// still pending in these byte ranges are durable (it holds what they wrote, copied
    /// elsewhere: see `IndexWriter.emitBatch`).
    public func awaitWrites(at ranges: [(offset: UInt64, length: Int)]) {
        lock.withLock {
            let o = op
            let ss = UInt64(sectorSize)
            var seen = Set<String>()
            for r in ranges where r.length > 0 {
                for k in (r.offset / ss)...((r.offset + UInt64(r.length) - 1) / ss) {
                    for v in pending[k] ?? [] where v.op !== o {
                        if seen.insert("\(ObjectIdentifier(v.op).hashValue):\(v.seq)").inserted {
                            o.nextWaits.append(Wait(group: 0, limit: 0, dep: v.op, depSeq: v.seq))
                        }
                    }
                }
            }
        }
    }

    public func awaitAllWrites() {
        lock.withLock { op.nextWaits.append(Wait(group: Self.allGroups, limit: stamp)) }
    }

    public init(_ device: BlockDevice) { self.device = device }

    // MARK: Undo

    /// Keep the same boundaries on the way back as on the way out. In particular an INDX
    /// block can occupy several discontiguous clusters, yet all its fixups belong to one
    /// write. A barrier between its parts would make a partly restored block durable.
    private struct UndoEntry {
        let parts: [(UInt64, [UInt8])]
        let group: UInt64?
    }
    private var undoJournal: [UndoEntry] = []
    private var undoScopes: [Int] = []

    /// Starts recording the old contents of every sector written from now on.
    func beginUndo() { lock.withLock { undoScopes.append(undoJournal.count) } }

    /// Keeps the writes made since the matching `beginUndo` (an outer scope can still undo them).
    func commitUndo() {
        lock.withLock {
            guard undoScopes.popLast() != nil else { return }
            if undoScopes.isEmpty { undoJournal.removeAll() }
        }
    }

    /// Puts back every sector written since the matching `beginUndo`, one write at a time in
    /// reverse order. The old contents become pending metadata (written out with the next
    /// flush, in that order), like any deferred write.
    func rollbackUndo() {
        lock.withLock {
            guard let top = undoScopes.popLast() else { return }
            let entries = undoJournal[top...]
            undoJournal.removeSubrange(top...)
            // stage() does not log another undo entry. Preserve the group too, so a later
            // operation waiting for this file waits for its rollback as well.
            for entry in entries.reversed() { stage(entry.parts, group: entry.group) }
            // Clusters allocated by the undone change are free again.
            freedPending = true
            scheduleWriteOut()
        }
    }

    /// The current contents of the sectors in `start..<end` (sector aligned), with the lock held.
    private func beforeImage(start: UInt64, end: UInt64) throws -> (UInt64, [UInt8]) {
        var buf = [UInt8](repeating: 0, count: Int(end - start))
        let ss = UInt64(sectorSize)
        // Sectors with pending contents need no device read.
        let first = start / ss, n = (end - start) / ss
        var all = true
        for i in 0..<n where pending[first + i] == nil { all = false; break }
        if !all { try buf.withUnsafeMutableBytes { try device.readAligned(at: start, into: $0) } }
        overlay(&buf, start: start)
        return (first, buf)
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

    /// Copies the newest pending contents over a buffer read from the device at `start`.
    private func overlay(_ buf: inout [UInt8], start: UInt64) {
        guard !pending.isEmpty else { return }
        let ss = UInt64(sectorSize)
        let first = start / ss, n = UInt64(buf.count) / ss
        if n <= UInt64(pending.count) {
            for i in 0..<n { if let d = pending[first + i]?.last?.data { buf.replaceSubrange(Int(i * ss)..<Int((i + 1) * ss), with: d) } }
        } else {
            for (k, vs) in pending where k >= first && k < first + n {
                buf.replaceSubrange(Int((k - first) * ss)..<Int((k - first + 1) * ss), with: vs.last!.data)
            }
        }
    }

    /// Drops the pending versions of sector `k` (superseded by a direct write).
    private func dropPending(_ k: UInt64) {
        guard let vs = pending.removeValue(forKey: k) else { return }
        for v in vs { v.op.markDone(v.seq); pendingBytes -= v.data.count }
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
            if undo, !undoScopes.isEmpty {
                undoJournal.append(UndoEntry(parts: [try beforeImage(start: start, end: end)], group: nil))
            }
            if freedPending {
                try writeOut()
                try deviceFlush(barrier: true)
                freedPending = false
            }
            // Metadata written later in this operation waits for this data to be durable.
            op.directAt = flushes
            // Anything pending for these sectors is superseded (partial sectors are merged below).
            if !pending.isEmpty { for k in (start / ss)..<(end / ss) where k * ss >= offset && (k + 1) * ss <= offset + UInt64(bytes.count) { dropPending(k) } }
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
            for k in (start / ss)..<(end / ss) { dropPending(k) }
            try buf.withUnsafeBytes { try device.writeAligned(at: start, from: $0) }
        }
    }

    /// Records a metadata write to be written out later, after the earlier writes of its
    /// operation (see the class comment). `group`: the file it belongs to (see `awaitGroups`).
    ///
    /// `unordered`: the change is harmless in any order relative to the other writes (a value
    /// that only refreshes what the structure says, like the size and times copied into a
    /// directory entry). It then joins the newest pending version of those sectors, or goes
    /// out on its own, instead of waiting behind everything its operation wrote before.
    public func writeDeferred(at offset: UInt64, bytes: [UInt8], unordered: Bool = false, group: UInt64? = nil) throws {
        try writeDeferredUnit([(offset, bytes)], unordered: unordered, group: group)
    }

    /// Like `writeDeferred` for one structure stored in several places (a record or an index
    /// block whose clusters are not contiguous): all parts are one write, so they go out in the
    /// same round, never with a barrier between them.
    /// `independent`: the write needs none of its operation's earlier writes on the disk first,
    /// because nothing on the disk can refer to where it goes (index blocks the change is about
    /// to link, in space that was free on the disk: see `IndexWriter`). The operation's later
    /// writes still wait for it. Not while clusters freed by pending metadata may be reused
    /// (`noteFreed`): then it is an ordinary write.
    public func writeDeferredUnit(_ parts: [(UInt64, [UInt8])], unordered: Bool = false, group: UInt64? = nil,
                                  independent: Bool = false) throws {
        let ss = UInt64(sectorSize)
        try lock.withLock {
            var staged: [(UInt64, [UInt8])] = []
            var saved: [(UInt64, [UInt8])] = []
            for (offset, bytes) in parts where !bytes.isEmpty {
                let start = offset / ss * ss
                let end = (offset + UInt64(bytes.count) + ss - 1) / ss * ss
                if !undoScopes.isEmpty { saved.append(try beforeImage(start: start, end: end)) }
                var buf: [UInt8]
                if start == offset && end == offset + UInt64(bytes.count) {
                    buf = bytes
                } else {
                    if let old = saved.last { buf = old.1 }
                    else { buf = try beforeImage(start: start, end: end).1 }
                    let skip = Int(offset - start)
                    buf.replaceSubrange(skip..<skip + bytes.count, with: bytes)
                }
                staged.append((start / ss, buf))
            }
            guard !staged.isEmpty else { return }
            // A failed read of any part above has changed nothing, so only log a complete unit.
            if !saved.isEmpty { undoJournal.append(UndoEntry(parts: saved, group: group)) }
            if unordered && staged.count == 1 { stageUnordered(firstSector: staged[0].0, staged[0].1) }
            else { stage(staged, group: group, independent: independent && !freedPending) }
            if pendingBytes > Self.maxDirtyBytes {
                // The change is queued either way; a failed write-out is retried by the next flush.
                try? writeOut()
            } else {
                scheduleWriteOut()
            }
        }
    }

    /// An unordered write (see `writeDeferred`): when the newest pending versions of all its
    /// sectors are one write, that write takes the new contents (so the sectors still go out
    /// together); when none of them is pending, it is a write of its own; otherwise an
    /// ordinary write of the current operation.
    private func stageUnordered(firstSector: UInt64, _ buf: [UInt8]) {
        let ss = sectorSize
        let n = buf.count / ss
        let lasts = (0..<n).map { pending[firstSector + UInt64($0)]?.last }
        if lasts.allSatisfy({ $0 == nil }) { return stage([(firstSector, buf)], in: Op()) }
        if let f = lasts[0], lasts.allSatisfy({ $0.map { $0.op === f.op && $0.seq == f.seq } ?? false }) {
            for i in 0..<n {
                let k = firstSector + UInt64(i)
                pending[k]![pending[k]!.count - 1].data = Array(buf[i * ss..<(i + 1) * ss])
            }
            return
        }
        stage([(firstSector, buf)])
    }

    /// Adds `parts` (whole sectors from each first sector) as the next write of `o` (by default
    /// the current operation).
    private func stage(_ parts: [(UInt64, [UInt8])], in given: Op? = nil, group: UInt64? = nil, independent: Bool = false) {
        let ss = sectorSize
        let o = given ?? op
        // Writing the same sectors again right after (nothing else of the operation in between)
        // just updates that write.
        let last = o.remaining.count - 1
        if !independent, last >= 0, last >= o.donePrefix, parts.allSatisfy({ part in
            (0..<part.1.count / ss).allSatisfy { i in
                pending[part.0 + UInt64(i)]?.last.map { $0.op === o && $0.seq == last } ?? false
            }
        }) {
            for (firstSector, buf) in parts {
                for i in 0..<buf.count / ss {
                    let k = firstSector + UInt64(i)
                    var vs = pending[k]!
                    vs[vs.count - 1].data = Array(buf[i * ss..<(i + 1) * ss])
                    if let d = o.directAt { vs[vs.count - 1].after = max(vs[vs.count - 1].after ?? 0, d) }
                    pending[k] = vs
                }
            }
            if !o.nextWaits.isEmpty { o.waits[last] += o.nextWaits; o.nextWaits = [] }
            return
        }
        let seq = o.remaining.count
        var total = 0
        for (firstSector, buf) in parts {
            let n = buf.count / ss
            for i in 0..<n {
                let k = firstSector + UInt64(i)
                pending[k, default: []].append(Version(data: Array(buf[i * ss..<(i + 1) * ss]), op: o, seq: seq,
                                                       after: o.directAt, first: i == 0, independent: independent))
                pendingBytes += ss
            }
            total += n
        }
        o.remaining.append(total)
        o.waits.append(o.nextWaits)
        o.nextWaits = []
        o.ranges.append(parts.map { ($0.0, $0.1.count / ss) })
        log(Self.allGroups, o, seq, stamp)
        if let g = group { log(g, o, seq, stamp) }
        stamp += 1
    }

    private func log(_ g: UInt64, _ o: Op, _ seq: Int, _ at: Int) {
        let l: GroupLog
        if let x = groups[g] { l = x } else { l = GroupLog(); groups[g] = l }
        if let e = l.entries.last, e.op === o, e.seq == seq { return }
        l.entries.append((o, seq, at))
    }

    private func scheduleWriteOut() {
        guard !flushScheduled, !pending.isEmpty else { return }
        flushScheduled = true
        flushQueue.asyncAfter(deadline: .now() + flushDelay) { [weak self] in
            guard let self else { return }
            self.lock.withLock {
                self.flushScheduled = false
                try? self.writeOut()
            }
        }
    }

    /// A full flush (`flush`) or, between the rounds of a write-out, an ordering point.
    private func deviceFlush(barrier: Bool = false) throws {
        if barrier { try device.barrier() } else { try device.flush() }
        flushes += 1
        deviceFlushes += 1
    }

    /// Whether the wait of write `seq` of `o` is satisfied: what it waits for is durable, or
    /// goes out within that write (`covered`).
    private func met(_ w: Wait, _ o: Op, _ seq: Int, _ memo: inout [ObjectIdentifier: [Int: Bool]]) -> Bool {
        if let d = w.dep { return d.remaining[w.depSeq] == 0 || covered(d, w.depSeq, by: o, seq, &memo) }
        guard let l = groups[w.group] else { return true }
        while l.head < l.entries.count, l.entries[l.head].op.donePrefix > l.entries[l.head].seq { l.head += 1 }
        var i = l.head
        while i < l.entries.count, l.entries[i].stamp < w.limit {
            let e = l.entries[i]
            if e.op.remaining[e.seq] > 0, !(e.op === o && e.seq == seq), !covered(e.op, e.seq, by: o, seq, &memo) { return false }
            i += 1
        }
        return true
    }

    /// Whether write `eSeq` of `e` goes out within write `seq` of `o`: all its pending sectors
    /// are rewritten by that later write (so its contents reach the disk in the same device
    /// writes), and it may go out itself (its operation's earlier writes are durable, and
    /// what it waits for is durable or goes out within that write too). Then waiting for it
    /// costs no round.
    private func covered(_ e: Op, _ eSeq: Int, by o: Op, _ seq: Int, _ memo: inout [ObjectIdentifier: [Int: Bool]]) -> Bool {
        let key = ObjectIdentifier(e)
        if let m = memo[key]?[eSeq] { return m }
        memo[key, default: [:]][eSeq] = false
        guard e.donePrefix >= eSeq || (pending[e.ranges[eSeq][0].0]?.contains { $0.op === e && $0.seq == eSeq && $0.independent } ?? false)
        else { return false }
        for (first, n) in e.ranges[eSeq] {
            for k in first..<(first + UInt64(n)) {
                guard let vs = pending[k], let a = vs.firstIndex(where: { $0.op === e && $0.seq == eSeq }) else { continue }
                guard vs[(a + 1)...].contains(where: { $0.op === o && $0.seq == seq }) else { return false }
                if let after = vs[a].after, flushes <= after { return false }
            }
        }
        // What it waits for: durable or within `o`'s write too (all of `e`'s sectors are, so
        // whatever goes out within `e` does as well).
        for w in e.waits[eSeq] {
            if let d = w.dep {
                if d.remaining[w.depSeq] > 0, !covered(d, w.depSeq, by: o, seq, &memo) { return false }
                continue
            }
            guard let l = groups[w.group] else { continue }
            var i = l.head
            while i < l.entries.count, l.entries[i].stamp < w.limit {
                let x = l.entries[i]
                if x.op.remaining[x.seq] > 0, !(x.op === e && x.seq == eSeq), !covered(x.op, x.seq, by: o, seq, &memo) { return false }
                i += 1
            }
        }
        memo[key]![eSeq] = true
        return true
    }

    /// Per sector, the newest version that may go out in this round.
    private func plan() -> [UInt64: Int] {
        var chosen: [UInt64: Int] = [:]
        for (k, vs) in pending {
            var j = -1
            for i in vs.indices {
                let v = vs[i]
                guard v.independent || v.op.donePrefix >= v.seq, v.after.map({ flushes > $0 }) ?? true else { break }
                let waits = v.op.waits[v.seq]
                if !waits.isEmpty {
                    var memo: [ObjectIdentifier: [Int: Bool]] = [:]
                    if !waits.allSatisfy({ met($0, v.op, v.seq, &memo) }) { break }
                }
                j = i
            }
            if j >= 0 { chosen[k] = j }
        }
        return chosen
    }

    /// Writes out all pending metadata, round by round (see the class comment).
    private func writeOut() throws {
        while !pending.isEmpty {
            let chosen = plan()
            if chosen.isEmpty {
                // Only waiting for data written directly: a flush makes it durable.
                try deviceFlush(barrier: true)
                if plan().isEmpty { throw NTFSError.io("ordered write-out cannot proceed") }
                continue
            }
            let order = chosen.sorted { $0.key < $1.key }
            let ss = sectorSize
            var i = 0
            while i < order.count {
                var j = i
                var run = pending[order[i].key]![order[i].value].data
                // Neighbours are joined; a long run is cut only where a staged write begins, so a
                // record or index block is never split between two device writes.
                while j + 1 < order.count, order[j + 1].key == order[j].key + 1,
                      run.count < (1 << 20) || !pending[order[j + 1].key]![order[j + 1].value].first {
                    j += 1
                    run += pending[order[j].key]![order[j].value].data
                }
                try run.withUnsafeBytes { try device.writeAligned(at: order[i].key * UInt64(ss), from: $0) }
                i = j + 1
            }
            writeOutRounds += 1
            try deviceFlush(barrier: true)
            for (k, j) in order {
                var vs = pending[k]!
                for v in vs[0...j] { v.op.markDone(v.seq); pendingBytes -= v.data.count }
                vs.removeSubrange(0...j)
                pending[k] = vs.isEmpty ? nil : vs
            }
        }
        for (g, l) in groups {
            while l.head < l.entries.count, l.entries[l.head].op.donePrefix > l.entries[l.head].seq { l.head += 1 }
            if l.head == l.entries.count { groups[g] = nil }
            else if l.head > 256 { l.entries.removeFirst(l.head); l.head = 0 }
        }
    }

    /// Drops the metadata writes that are still waiting (after a failed write-out, when what
    /// they would have written must not reach the device later on its own).
    public func discardDeferred() {
        lock.withLock {
            for k in Array(pending.keys) { dropPending(k) }
            groups.removeAll()
        }
    }

    /// Writes pending metadata and asks the device to make everything durable.
    public func flush() throws {
        try lock.withLock {
            try writeOut()
            try deviceFlush()
            freedPending = false
        }
    }
}
