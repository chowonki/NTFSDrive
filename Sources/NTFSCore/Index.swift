import Foundation

/// An entry of an index node ($INDEX_ROOT or an INDX block).
struct IndexEntry {
    var reference: UInt64      // file reference (directory indexes)
    var flags: UInt16          // 1 = has sub-node, 2 = last entry
    var key: [UInt8]           // $FILE_NAME value for $I30
    var subnode: Int64?        // VCN of the child INDX block

    var isLast: Bool { flags & 2 != 0 }
    var hasSubnode: Bool { flags & 1 != 0 }

    /// Size of the entry when encoded.
    var encodedLength: Int { (16 + key.count + 7) / 8 * 8 + (hasSubnode ? 8 : 0) }

    func encoded() throws -> [UInt8] {
        guard encodedLength <= Int(UInt16.max) else { throw NTFSError.corrupt("index entry too long") }
        var b = [UInt8].zeros(encodedLength)
        b.put64(0, isLast ? 0 : reference)
        b.put16(8, UInt16(encodedLength))
        b.put16(10, UInt16(key.count))
        b.put16(12, flags)
        b.replaceSubrange(16..<16 + key.count, with: key)
        if hasSubnode, let s = subnode { b.put64(encodedLength - 8, UInt64(bitPattern: s)) }
        return b
    }

    static func parse(_ b: [UInt8], from start: Int, to end: Int) throws -> [IndexEntry] {
        // The node header's offsets come from disk: keep the entries inside the buffer.
        guard start >= 0, start <= end, end <= b.count, start % 8 == 0, end % 8 == 0 else {
            throw NTFSError.corrupt("index node header")
        }
        var out: [IndexEntry] = []
        var p = start
        while p + 16 <= end {
            let len = Int(b.u16(p + 8)), keyLen = Int(b.u16(p + 10)), flags = b.u16(p + 12)
            // The length includes key padding and, for a branch, a separate child VCN.
            let childBytes = flags & 1 == 0 ? 0 : 8
            guard len % 8 == 0, p + len <= end, 16 + keyLen + childBytes <= len else {
                throw NTFSError.corrupt("index entry")
            }
            var e = IndexEntry(reference: b.u64(p), flags: flags, key: Array(b[(p + 16)..<(p + 16 + keyLen)]), subnode: nil)
            if childBytes != 0 {
                guard let vcn = Int64(exactly: b.u64(p + len - 8)) else { throw NTFSError.corrupt("negative index VCN") }
                e.subnode = vcn
            }
            out.append(e)
            if flags & 2 != 0 { return out }
            p += len
        }
        throw NTFSError.corrupt("index node without last entry")
    }
}

/// An INDX block of $INDEX_ALLOCATION.
struct IndexBlock {
    var vcn: Int64
    var bytes: [UInt8]            // fixups removed
    var entries: [IndexEntry]

    static let headerOffset = 0x18
    var entriesOffset: Int { Self.headerOffset + Int(bytes.u32(Self.headerOffset)) }
    var hasChildren: Bool { bytes[Self.headerOffset + 12] & 1 != 0 }
}

extension NTFSVolume {
    struct IndexInfo {
        var root: Attribute
        var rootEntries: [IndexEntry]
        var rootHasChildren: Bool
        var blockSize: Int
        var allocation: Attribute?
        var bitmap: Attribute?
        /// Bytes per index-allocation VCN.
        var vcnSize: Int

        /// The referenced block must occupy one whole bitmap slot in the allocation.
        func blockOffset(_ vcn: Int64) throws -> UInt64 {
            let bytes = UInt64(blockSize)
            guard let a = allocation, vcn >= 0, a.dataSize >= bytes,
                  UInt64(vcn) <= (a.dataSize - bytes) / UInt64(vcnSize) else {
                throw NTFSError.corrupt("index sub-node VCN \(vcn) outside the allocation")
            }
            let offset = UInt64(vcn) * UInt64(vcnSize)
            guard offset % bytes == 0 else { throw NTFSError.corrupt("misaligned index sub-node VCN \(vcn)") }
            return offset
        }
    }

    static let i30: [UInt16] = Array("$I30".utf16)
    /// Deepest index tree accepted. Real trees are a few levels deep; a longer chain of blocks
    /// is damage, and walking it recursively would exhaust a worker thread's stack.
    static let maxIndexDepth = 64

    func indexInfo(_ dir: NTFSFile) throws -> IndexInfo {
        guard dir.isDirectory, let root = dir.attribute(.indexRoot, name: Self.i30) else { throw NTFSError.notDirectory }
        let v = root.value
        guard v.count >= 0x20 else { throw NTFSError.corrupt("$INDEX_ROOT") }
        let blockSize = Int(v.u32(8))
        guard blockSize >= 256, blockSize <= 65536, blockSize & (blockSize - 1) == 0 else {
            throw NTFSError.corrupt("index block size \(blockSize) in record \(dir.record)")
        }
        let hdr = 0x10
        let entries = try IndexEntry.parse(v, from: hdr + Int(v.u32(hdr)), to: hdr + Int(v.u32(hdr + 4)))
        let info = IndexInfo(root: root, rootEntries: entries, rootHasChildren: v[hdr + 12] & 1 != 0, blockSize: blockSize,
                             allocation: dir.attribute(.indexAllocation, name: Self.i30),
                             bitmap: dir.attribute(.bitmap, name: Self.i30),
                             vcnSize: blockSize >= clusterSize ? clusterSize : 512)
        try checkIndexSizes(info, record: dir.record)
        return info
    }

    /// Bytes of $BITMAP an index needs for its allocation (8-byte multiples, as NTFS keeps it).
    func indexBitmapBytes(_ info: IndexInfo) -> Int {
        let blocks = Int((info.allocation?.dataSize ?? 0) / UInt64(info.blockSize))
        return align8((blocks + 7) / 8)
    }

    /// An index's $INDEX_ALLOCATION must be real clusters on the volume and its $BITMAP about
    /// as large as the allocation needs: both are read and rewritten whole, so a damaged size
    /// must be an error, not a buffer of that size (or a loop over that many blocks).
    func checkIndexSizes(_ info: IndexInfo, record: UInt64) throws {
        // A larger size in the root would make a single rewrite span adjacent blocks.
        guard info.blockSize == boot.indexBlockSize, info.blockSize >= info.vcnSize, info.blockSize % info.vcnSize == 0 else {
            throw NTFSError.corrupt("index block size \(info.blockSize) in record \(record) disagrees with volume geometry")
        }
        if let a = info.allocation {
            guard a.nonResident, !a.isCompressed, !a.isSparse else {
                throw NTFSError.corrupt("index allocation of record \(record) is not plain clusters")
            }
            let cs = UInt64(clusterSize)
            let clusters = a.runs.reduce(UInt64(0)) { $0 + ($1.lcn != nil ? UInt64($1.length) : 0) }
            guard a.dataSize % UInt64(info.blockSize) == 0, a.dataSize <= boot.totalClusters * cs,
                  a.runs.allSatisfy({ $0.lcn != nil }), a.dataSize <= clusters * cs else {
                throw NTFSError.corrupt("index allocation size \(a.dataSize) in record \(record)")
            }
        }
        if let bm = info.bitmap {
            // Room for an allocation twice as large: Windows never shrinks the bitmap.
            let limit = max(indexBitmapBytes(info), 8) * 2 + 4096
            guard bm.size <= UInt64(limit) else { throw NTFSError.corrupt("index bitmap size \(bm.size) in record \(record)") }
        }
    }

    func readIndexBlock(_ info: IndexInfo, vcn: Int64) throws -> IndexBlock {
        guard let alloc = info.allocation else { throw NTFSError.corrupt("sub-node without $INDEX_ALLOCATION") }
        let offset = try info.blockOffset(vcn)
        var b = try readNonResident(alloc, offset: offset, count: info.blockSize)
        guard b.count == info.blockSize, Array(b[0..<4]) == Array("INDX".utf8) else {
            throw NTFSError.corrupt("INDX signature at vcn \(vcn)")
        }
        try Fixup.apply(&b)
        let h = IndexBlock.headerOffset
        guard b.u64(0x10) == UInt64(vcn), Int(b.u32(h + 8)) == info.blockSize - h,
              Int(b.u32(h)) >= 16, Int(b.u32(h)) + h >= Int(b.u16(4)) + 2 * Int(b.u16(6)) else {
            throw NTFSError.corrupt("INDX block geometry at VCN \(vcn)")
        }
        let entries = try IndexEntry.parse(b, from: h + Int(b.u32(h)), to: h + Int(b.u32(h + 4)))
        return IndexBlock(vcn: vcn, bytes: b, entries: entries)
    }

    /// All entries of a directory in collation order (DOS-only 8.3 names skipped).
    public func list(_ dir: NTFSFile) throws -> [DirEntry] {
        lock.lock(); defer { lock.unlock() }
        let info = try indexInfo(dir)
        var out: [DirEntry] = []
        var visited = Set<Int64>()
        func walk(_ entries: [IndexEntry], depth: Int) throws {
            guard depth < Self.maxIndexDepth else { throw NTFSError.corrupt("index too deep") }
            for e in entries {
                if let s = e.subnode {
                    guard !visited.contains(s) else { throw NTFSError.corrupt("index loop") }
                    visited.insert(s)
                    try walk(try readIndexBlock(info, vcn: s).entries, depth: depth + 1)
                }
                if !e.isLast, let fn = FileNameAttr(e.key), fn.namespace != 2 {
                    out.append(DirEntry(reference: e.reference, fileName: fn))
                }
            }
        }
        try walk(info.rootEntries, depth: 0)
        return out
    }

    /// Finds a name (as macOS gives it) in a directory. Every stored form the name may have
    /// (`NTFSNames.candidates`: as given, NFC, NFD, with and without the Windows-safe stand-ins)
    /// is tried exactly (case-sensitive) first, so case-only or normalization-only twins resolve
    /// to the entry spelled the same way, then case-insensitively like Windows.
    /// With `record`, an entry of that file wins over other matches (the caller already knows
    /// which file it means).
    public func lookup(_ dir: NTFSFile, name: String, record: UInt64? = nil) throws -> DirEntry {
        lock.lock(); defer { lock.unlock() }
        let candidates = NTFSNames.candidates(name)
        var first: DirEntry?
        for exact in [true, false] {
            for want in candidates {
                let e: DirEntry
                do { e = try lookup(dir, units: want, exact: exact) } catch NTFSError.notFound { continue }
                if record == nil || e.record == record { return e }
                if first == nil { first = e }
            }
        }
        if let e = first { return e }
        // The caller knows the file: its name in this directory as listed (a name no candidate
        // reproduces, e.g. one holding a stand-in for a lone surrogate that is also a real
        // private-use character).
        if let rec = record, let f = try? file(rec) {
            for fn in f.fileNames where fn.namespace != 2 && fn.parentRecord == dir.record
                && Array(NTFSNames.displayName(fn.name).utf16) == Array(name.utf16) {
                if let e = try? lookup(dir, units: fn.name, exact: true), e.record == rec { return e }
            }
        }
        throw NTFSError.notFound
    }

    private func lookup(_ dir: NTFSFile, units want: [UInt16], exact: Bool) throws -> DirEntry {
        let e = try indexEntry(dir, units: want, exact: exact)
        if e.fileName.namespace == 2, let long = try? longName(of: e, in: dir.record) { return long }
        return e
    }

    /// The actual index key, before resolving a DOS alias to its long name.
    func indexEntry(_ dir: NTFSFile, units want: [UInt16], exact: Bool) throws -> DirEntry {
        let info = try indexInfo(dir)
        var entries = info.rootEntries
        var depth = 0
        while true {
            var next: Int64?
            for e in entries {
                if e.isLast { next = e.subnode; break }
                guard let fn = FileNameAttr(e.key) else { continue }
                let c = exact ? compareNames(want, fn.name) : compareNamesIgnoringCase(want, fn.name)
                if c == 0 {
                    return DirEntry(reference: e.reference, fileName: fn)
                }
                if c < 0 { next = e.subnode; break }
            }
            guard let vcn = next else { throw NTFSError.notFound }
            depth += 1
            guard depth < 64 else { throw NTFSError.corrupt("index too deep") }
            entries = try readIndexBlock(info, vcn: vcn).entries
        }
    }

    private func longName(of alias: DirEntry, in parent: UInt64) throws -> DirEntry {
        let f = try file(alias.record)
        // A stale DOS flag on a hard link must never redirect a removal to a different link.
        let here = f.fileNames.filter { $0.parentRecord == parent }
        guard f.reference == alias.reference, alias.fileName.parentRecord == parent,
              here.contains(where: { $0.namespace == 2 && $0.name == alias.fileName.name }),
              let fn = here.first(where: { $0.namespace == 1 }) else { throw NTFSError.notFound }
        return DirEntry(reference: alias.reference, fileName: fn, viaAlias: true)
    }

    func compareNamesIgnoringCase(_ a: [UInt16], _ b: [UInt16]) -> Int {
        let n = min(a.count, b.count)
        for i in 0..<n {
            let x = up(a[i]), y = up(b[i])
            if x != y { return x < y ? -1 : 1 }
        }
        return a.count == b.count ? 0 : (a.count < b.count ? -1 : 1)
    }

    // MARK: Snapshot and use under one lock

    /// Lists a directory by record: the directory is read and listed under one hold of the
    /// volume lock, so a concurrent change (a block split, a root pushed down) can't leave the
    /// listing walking a stale root. Returns the directory as listed.
    public func list(dirRecord: UInt64) throws -> (dir: NTFSFile, entries: [DirEntry]) {
        lock.lock(); defer { lock.unlock() }
        let d = try file(dirRecord)
        return (d, try list(d))
    }

    /// Looks a name up in a directory given by record, and loads the file it names, under one
    /// hold of the volume lock (see `list(dirRecord:)`).
    public func lookup(dirRecord: UInt64, name: String, record: UInt64? = nil) throws -> (entry: DirEntry, file: NTFSFile) {
        lock.lock(); defer { lock.unlock() }
        let e = try lookup(try file(dirRecord), name: name, record: record)
        return (e, try file(e.record))
    }

    /// Reads a file's unnamed $DATA by record, with its current runlist (under the volume lock,
    /// so a concurrent truncate can't free the clusters being read). `sequence` makes sure the
    /// record still holds that file.
    public func read(record: UInt64, sequence: UInt16?, offset: UInt64, count: Int) throws -> [UInt8] {
        lock.lock(); defer { lock.unlock() }
        let f = try file(record)
        if let s = sequence, f.sequence != s { throw NTFSError.notFound }
        guard let d = f.data else { return [] }
        return try read(d, offset: offset, count: count)
    }

    /// Runs `body` holding the volume lock, so several calls see one state of the volume.
    public func withLock<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock(); defer { lock.unlock() }
        return try body()
    }

    /// FSKit may still hold a directory vnode after its slot has been recycled. Keep
    /// the sequence check and the operation under the same volume lock.
    public func withDirectory<T>(reference: UInt64, _ body: () throws -> T) throws -> T {
        try withLock {
            let directory = try file(MFTRef.record(reference))
            guard directory.reference == reference else { throw NTFSError.notFound }
            guard directory.isDirectory, directory.linkTag == nil else { throw NTFSError.notDirectory }
            return try body()
        }
    }

    /// Resolves a "/"-separated path from the root.
    public func resolve(_ path: String) throws -> NTFSFile {
        var f = try file(MFTRef.root)
        for comp in path.split(separator: "/") where !comp.isEmpty {
            let e = try lookup(f, name: String(comp))
            f = try file(e.record)
        }
        return f
    }
}
