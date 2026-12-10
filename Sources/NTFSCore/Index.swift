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

    func encoded() -> [UInt8] {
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
        var out: [IndexEntry] = []
        var p = start
        while p + 16 <= end {
            let len = Int(b.u16(p + 8)), keyLen = Int(b.u16(p + 10)), flags = b.u16(p + 12)
            guard len >= 16, p + len <= end, 16 + keyLen <= len else { throw NTFSError.corrupt("index entry") }
            var e = IndexEntry(reference: b.u64(p), flags: flags, key: Array(b[(p + 16)..<(p + 16 + keyLen)]), subnode: nil)
            if flags & 1 != 0 { e.subnode = Int64(bitPattern: b.u64(p + len - 8)) }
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
    }

    static let i30: [UInt16] = Array("$I30".utf16)

    func indexInfo(_ dir: NTFSFile) throws -> IndexInfo {
        guard dir.isDirectory, let root = dir.attribute(.indexRoot, name: Self.i30) else { throw NTFSError.notDirectory }
        let v = root.value
        guard v.count >= 0x20 else { throw NTFSError.corrupt("$INDEX_ROOT") }
        let blockSize = Int(v.u32(8))
        let hdr = 0x10
        let entries = try IndexEntry.parse(v, from: hdr + Int(v.u32(hdr)), to: hdr + Int(v.u32(hdr + 4)))
        return IndexInfo(root: root, rootEntries: entries, rootHasChildren: v[hdr + 12] & 1 != 0, blockSize: blockSize,
                         allocation: dir.attribute(.indexAllocation, name: Self.i30),
                         bitmap: dir.attribute(.bitmap, name: Self.i30),
                         vcnSize: blockSize >= clusterSize ? clusterSize : 512)
    }

    func readIndexBlock(_ info: IndexInfo, vcn: Int64) throws -> IndexBlock {
        guard let alloc = info.allocation else { throw NTFSError.corrupt("sub-node without $INDEX_ALLOCATION") }
        var b = try readNonResident(alloc, offset: UInt64(vcn) * UInt64(info.vcnSize), count: info.blockSize)
        guard Array(b[0..<4]) == Array("INDX".utf8) else { throw NTFSError.corrupt("INDX signature at vcn \(vcn)") }
        try Fixup.apply(&b)
        let h = IndexBlock.headerOffset
        let entries = try IndexEntry.parse(b, from: h + Int(b.u32(h)), to: h + Int(b.u32(h + 4)))
        return IndexBlock(vcn: vcn, bytes: b, entries: entries)
    }

    /// All entries of a directory in collation order (DOS-only 8.3 names skipped).
    public func list(_ dir: NTFSFile) throws -> [DirEntry] {
        lock.lock(); defer { lock.unlock() }
        let info = try indexInfo(dir)
        var out: [DirEntry] = []
        var visited = Set<Int64>()
        func walk(_ entries: [IndexEntry]) throws {
            for e in entries {
                if let s = e.subnode {
                    guard !visited.contains(s) else { throw NTFSError.corrupt("index loop") }
                    visited.insert(s)
                    try walk(try readIndexBlock(info, vcn: s).entries)
                }
                if !e.isLast, let fn = FileNameAttr(e.key), fn.namespace != 2 {
                    out.append(DirEntry(reference: e.reference, fileName: fn))
                }
            }
        }
        try walk(info.rootEntries)
        return out
    }

    /// Finds a name in a directory: an exact (case-sensitive) match first, so case-only twins in
    /// case-sensitive folders resolve correctly, then case-insensitively like Windows.
    public func lookup(_ dir: NTFSFile, name: String) throws -> DirEntry {
        lock.lock(); defer { lock.unlock() }
        let want = name.utf16Units
        if let e = try? lookup(dir, units: want, exact: true) { return e }
        return try lookup(dir, units: want, exact: false)
    }

    private func lookup(_ dir: NTFSFile, units want: [UInt16], exact: Bool) throws -> DirEntry {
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
                    // Prefer the long name if this is the DOS alias of the same file.
                    if fn.namespace == 2, let long = try? longName(of: e.reference, in: dir.record) { return long }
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

    private func longName(of ref: UInt64, in parent: UInt64) throws -> DirEntry {
        let f = try file(MFTRef.record(ref))
        guard let fn = f.fileNames.first(where: { $0.namespace != 2 && $0.parentRecord == parent }) else { throw NTFSError.notFound }
        return DirEntry(reference: ref, fileName: fn)
    }

    func compareNamesIgnoringCase(_ a: [UInt16], _ b: [UInt16]) -> Int {
        let n = min(a.count, b.count)
        for i in 0..<n {
            let x = up(a[i]), y = up(b[i])
            if x != y { return x < y ? -1 : 1 }
        }
        return a.count == b.count ? 0 : (a.count < b.count ? -1 : 1)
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
