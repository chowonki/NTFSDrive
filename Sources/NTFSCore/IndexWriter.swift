import Foundation

/// Changes to directory indexes ($I30). Simple cases are edited in place; anything that would split,
/// empty or restructure a node rebuilds the whole B-tree from the sorted entry list.
extension NTFSVolume {
    private static func endEntry(_ subnode: Int64?) -> IndexEntry {
        IndexEntry(reference: 0, flags: 2 | (subnode != nil ? 1 : 0), key: [], subnode: subnode)
    }

    private func keyName(_ e: IndexEntry) -> [UInt16] { FileNameAttr(e.key)?.name ?? [] }

    private func blockEntriesOffset(_ blockSize: Int) -> Int { align8(0x28 + 2 * (blockSize / 512 + 1)) }

    private func blockCapacity(_ blockSize: Int) -> Int { blockSize - blockEntriesOffset(blockSize) }

    // MARK: Encoding

    private func encodeBlock(vcn: Int64, entries: [IndexEntry], blockSize: Int) -> [UInt8] {
        var b = [UInt8].zeros(blockSize)
        b.replaceSubrange(0..<4, with: Array("INDX".utf8))
        let usaCount = blockSize / 512 + 1
        b.put16(4, 0x28)
        b.put16(6, UInt16(usaCount))
        b.put16(0x28, 1)
        b.put64(0x10, UInt64(bitPattern: vcn))
        let eo = blockEntriesOffset(blockSize)
        var p = eo
        for e in entries {
            let enc = e.encoded()
            b.replaceSubrange(p..<p + enc.count, with: enc)
            p += enc.count
        }
        let h = IndexBlock.headerOffset
        b.put32(h, UInt32(eo - h))
        b.put32(h + 4, UInt32(p - h))
        b.put32(h + 8, UInt32(blockSize - h))
        b[h + 12] = entries.contains(where: { $0.hasSubnode }) ? 1 : 0
        Fixup.protect(&b)
        return b
    }

    private func writeBlock(_ dir: UInt64, vcn: Int64, entries: [IndexEntry]) throws {
        let d = try file(dir)
        let info = try indexInfo(d)
        guard let alloc = info.allocation else { throw NTFSError.corrupt("no $INDEX_ALLOCATION") }
        let b = encodeBlock(vcn: vcn, entries: entries, blockSize: info.blockSize)
        try writeNonResident(alloc, offset: UInt64(vcn) * UInt64(info.vcnSize), bytes: b)
    }

    /// Rewrites $INDEX_ROOT with `entries` (throws noSpace if the record can't hold it).
    private func writeRoot(_ dir: UInt64, entries: [IndexEntry]) throws {
        let d = try file(dir)
        let info = try indexInfo(d)
        var v = Array(info.root.value[0..<0x10])
        var body: [UInt8] = []
        for e in entries { body += e.encoded() }
        var hdr = [UInt8].zeros(0x10)
        hdr.put32(0, 0x10)
        hdr.put32(4, UInt32(0x10 + body.count))
        hdr.put32(8, UInt32(0x10 + body.count))
        hdr[12] = entries.contains(where: { $0.hasSubnode }) ? 1 : 0
        v += hdr + body
        let frag = info.root.fragments[0]
        var ed = RecordEditor(try readRecord(frag.record))
        guard let p = ed.find(AttrType.indexRoot.rawValue, name: Self.i30) else { throw NTFSError.corrupt("$INDEX_ROOT") }
        try ed.setResidentValue(at: p, v)
        try writeRecord(ed.record)
    }

    // MARK: Walking

    /// A node on the path from the root: nil vcn = root.
    private struct PathNode { var vcn: Int64?; var entries: [IndexEntry]; var index: Int }

    /// Path from the root to where `name` is (or would be inserted). The last node's `index` is
    /// the matching entry or the insertion position.
    private func descend(_ info: IndexInfo, name: [UInt16], reference: UInt64?) throws -> (path: [PathNode], found: Bool) {
        var path: [PathNode] = []
        var vcn: Int64? = nil
        var entries = info.rootEntries
        while true {
            var i = 0
            var found = false
            while i < entries.count {
                let e = entries[i]
                if e.isLast { break }
                let c = compareNames(name, keyName(e))
                if c == 0, reference == nil || MFTRef.record(e.reference) == MFTRef.record(reference!) { found = true; break }
                if c < 0 { break }
                i += 1
            }
            path.append(PathNode(vcn: vcn, entries: entries, index: i))
            if found { return (path, true) }
            guard let sub = entries[i].subnode else { return (path, false) }
            guard path.count < 64 else { throw NTFSError.corrupt("index too deep") }
            vcn = sub
            entries = try readIndexBlock(info, vcn: sub).entries
        }
    }

    /// Every real entry of the index in collation order (subnode pointers dropped).
    private func allEntries(_ info: IndexInfo) throws -> [IndexEntry] {
        var out: [IndexEntry] = []
        var seen = Set<Int64>()
        func walk(_ entries: [IndexEntry]) throws {
            for e in entries {
                if let s = e.subnode {
                    guard seen.insert(s).inserted else { throw NTFSError.corrupt("index loop") }
                    try walk(try readIndexBlock(info, vcn: s).entries)
                }
                if !e.isLast { out.append(IndexEntry(reference: e.reference, flags: 0, key: e.key, subnode: nil)) }
            }
        }
        try walk(info.rootEntries)
        return out
    }

    // MARK: Public operations

    func indexInsert(dir: UInt64, reference: UInt64, fileName: FileNameAttr) throws {
        let d = try file(dir)
        let info = try indexInfo(d)
        let entry = IndexEntry(reference: reference, flags: 0, key: fileName.encoded(), subnode: nil)
        let (path, found) = try descend(info, name: fileName.name, reference: nil)
        if found { throw NTFSError.exists }
        var leaf = path.last!
        leaf.entries.insert(entry, at: leaf.index)
        if let vcn = leaf.vcn {
            let used = leaf.entries.reduce(0) { $0 + $1.encodedLength }
            if used <= blockCapacity(info.blockSize) {
                return try writeBlock(dir, vcn: vcn, entries: leaf.entries)
            }
        } else {
            do { return try writeRoot(dir, entries: leaf.entries) } catch NTFSError.noSpace {}
        }
        var all = try allEntries(info)
        let pos = all.firstIndex(where: { compareNames(fileName.name, keyName($0)) < 0 }) ?? all.count
        all.insert(entry, at: pos)
        try rebuild(dir, entries: all)
    }

    /// Removes the entry for `reference` named `name` (exact name).
    func indexRemove(dir: UInt64, reference: UInt64, name: [UInt16]) throws {
        let d = try file(dir)
        let info = try indexInfo(d)
        let (path, found) = try descend(info, name: name, reference: reference)
        guard found else { throw NTFSError.notFound }
        var node = path.last!
        let isLeaf = !node.entries[node.index].hasSubnode
        if isLeaf {
            node.entries.remove(at: node.index)
            if node.vcn == nil { return try writeRoot(dir, entries: node.entries) }
            if node.entries.count > 1 { return try writeBlock(dir, vcn: node.vcn!, entries: node.entries) }
        }
        var all = try allEntries(info)
        all.removeAll { MFTRef.record($0.reference) == MFTRef.record(reference) && keyName($0) == name }
        // Packed full: a removal must never need more blocks (and clusters) than it had.
        try rebuild(dir, entries: all, slack: false)
    }

    /// Replaces the key of an entry in place (same name, so same length and position).
    func indexUpdateKey(dir: UInt64, reference: UInt64, fileName: FileNameAttr) throws {
        let d = try file(dir)
        let info = try indexInfo(d)
        let (path, found) = try descend(info, name: fileName.name, reference: reference)
        guard found else { throw NTFSError.notFound }
        var node = path.last!
        let key = fileName.encoded()
        guard node.entries[node.index].key.count == key.count else { throw NTFSError.corrupt("index key size") }
        node.entries[node.index].key = key
        if let vcn = node.vcn { try writeBlock(dir, vcn: vcn, entries: node.entries) }
        else { try writeRoot(dir, entries: node.entries) }
    }

    /// Leaves at least `bytes` free in the directory's base record by moving root entries out
    /// to index blocks.
    func indexMakeRoom(dir: UInt64, bytes: Int) throws {
        let info = try indexInfo(try file(dir))
        try rebuild(dir, entries: try allEntries(info), reserve: bytes)
    }

    // MARK: Rebuild

    /// Builds a fresh B-tree holding `entries` (sorted): fits in the root if it can (and the
    /// directory has no index blocks yet), otherwise packs leaves bottom-up.
    /// `reserve` is how many bytes of the base record must be free afterwards (for a new
    /// attribute such as a longer $FILE_NAME); more of the index moves out to blocks for it.
    private func rebuild(_ dir: UInt64, entries: [IndexEntry], reserve: Int = 0, slack: Bool = true) throws {
        var info = try indexInfo(try file(dir))
        if info.allocation == nil {
            let size = entries.reduce(0) { $0 + $1.encodedLength } + Self.endEntry(nil).encodedLength
            if try reserve == 0 || size <= rootCapacity(dir) - reserve {
                do { return try writeRoot(dir, entries: entries + [Self.endEntry(nil)]) } catch NTFSError.noSpace {}
            }
        }
        // Pack nodes to ~75% so later inserts land in a leaf with room instead of forcing
        // another full rebuild.
        let cap = slack ? blockCapacity(info.blockSize) * 3 / 4 : blockCapacity(info.blockSize)
        // Leave room for $INDEX_ALLOCATION/$BITMAP (when they are still to be added) and for the
        // allocation's runlist to grow.
        // $INDEX_ALLOCATION ($I30, one run) is ~0x50 bytes and $BITMAP ~0x28.
        let rootRoom = try rootCapacity(dir) - (info.allocation == nil ? 0xA0 : 0x10) - reserve
        // The root must at least hold the end entry pointing at the top block.
        guard rootRoom >= Self.endEntry(0).encodedLength else { throw NTFSError.noSpace }
        var nodes: [(vcn: Int64, entries: [IndexEntry])] = []
        let vcnsPerBlock = Int64(max(1, info.blockSize / info.vcnSize))
        func newVCN() -> Int64 { Int64(nodes.count) * vcnsPerBlock }

        // Level by level, until what is left fits in the root.
        var items = entries
        var lastPtr: Int64? = nil
        var first = true
        while first || items.reduce(0, { $0 + $1.encodedLength }) + Self.endEntry(lastPtr).encodedLength > rootRoom {
            first = false
            var ups: [IndexEntry] = []
            var cur: [IndexEntry] = []
            var size = 0
            var i = 0
            while i < items.count {
                let e = items[i]
                if size + e.encodedLength + 24 <= cap { cur.append(e); size += e.encodedLength; i += 1; continue }
                if i == items.count - 1, cur.count >= 2 {
                    // The last item can't be a separator (it would leave an empty last node).
                    let sep = cur.removeLast()
                    let vcn = newVCN()
                    nodes.append((vcn, cur + [Self.endEntry(sep.subnode)]))
                    ups.append(IndexEntry(reference: sep.reference, flags: 1, key: sep.key, subnode: vcn))
                    cur = []; size = 0
                    continue
                }
                guard !cur.isEmpty else { throw NTFSError.corrupt("index entry larger than a block") }
                let vcn = newVCN()
                nodes.append((vcn, cur + [Self.endEntry(e.subnode)]))
                ups.append(IndexEntry(reference: e.reference, flags: 1, key: e.key, subnode: vcn))
                cur = []; size = 0
                i += 1
            }
            let vcn = newVCN()
            nodes.append((vcn, cur + [Self.endEntry(lastPtr)]))
            items = ups
            lastPtr = vcn
        }

        // Make room for the blocks (shrinking the root first so the new attributes fit), then
        // write them and the root.
        if info.allocation == nil {
            // The root must shrink before $INDEX_ALLOCATION/$BITMAP fit beside it; if adding them
            // fails, put the entries back so the directory keeps its contents.
            let originalRoot = info.rootEntries
            try writeRoot(dir, entries: [Self.endEntry(nil)])
            do {
                try ensureIndexBlocks(dir, count: nodes.count)
            } catch {
                try? writeRoot(dir, entries: originalRoot)
                throw error
            }
        } else {
            try ensureIndexBlocks(dir, count: nodes.count)
        }
        info = try indexInfo(try file(dir))
        for n in nodes {
            let b = encodeBlock(vcn: n.vcn, entries: n.entries, blockSize: info.blockSize)
            try writeNonResident(info.allocation!, offset: UInt64(n.vcn) * UInt64(info.vcnSize), bytes: b)
        }
        try writeRoot(dir, entries: items + [Self.endEntry(lastPtr)])
    }

    /// Bytes available for root entries (including the end entry).
    private func rootCapacity(_ dir: UInt64) throws -> Int {
        let d = try file(dir)
        let info = try indexInfo(d)
        let frag = info.root.fragments[0]
        let rec = try readRecord(frag.record)
        let free = rec.bytesAllocated - rec.bytesInUse
        // Attribute = 0x20 header (with the "$I30" name) + 0x20 of root/index headers + entries.
        return frag.length + free - 0x40
    }

    /// Makes sure blocks 0..<count exist in $INDEX_ALLOCATION and are the only ones marked used.
    private func ensureIndexBlocks(_ dir: UInt64, count: Int) throws {
        var d = try file(dir)
        var info = try indexInfo(d)
        let blockBytes = UInt64(info.blockSize)
        if info.allocation == nil {
            try addIndexAllocation(dir, blocks: count)
            d = try file(dir)
            info = try indexInfo(d)
        } else if info.allocation!.dataSize < UInt64(count) * blockBytes {
            var a = info.allocation!
            try resizeNonResident(d, &a, newSize: UInt64(count) * blockBytes, zeroNew: true)
            d = try file(dir)
            info = try indexInfo(d)
        }
        let total = Int(info.allocation!.dataSize / blockBytes)
        let needBytes = align8((total + 7) / 8)
        var bits = [UInt8].zeros(needBytes)
        for i in 0..<count { bits[i >> 3] |= 1 << (i & 7) }
        guard let bm = info.bitmap else { throw NTFSError.corrupt("index without $BITMAP") }
        if bm.nonResident {
            var a = bm
            if a.dataSize != UInt64(needBytes) {
                try resizeNonResident(d, &a, newSize: UInt64(needBytes), zeroNew: true)
            }
            try writeNonResident(a, offset: 0, bytes: bits)
        } else {
            let frag = bm.fragments[0]
            var ed = RecordEditor(try readRecord(frag.record))
            guard let p = ed.find(AttrType.bitmap.rawValue, name: Self.i30) else { throw NTFSError.corrupt("$BITMAP") }
            let keep = max(needBytes, bm.value.count)
            try ed.setResidentValue(at: p, bits + [UInt8](repeating: 0, count: keep - bits.count))
            try writeRecord(ed.record)
        }
    }

    /// First index block of a directory: $INDEX_ALLOCATION + $BITMAP named $I30.
    private func addIndexAllocation(_ dir: UInt64, blocks: Int) throws {
        let d = try file(dir)
        let info = try indexInfo(d)
        let bytes = UInt64(blocks * info.blockSize)
        let clusters = Int((bytes + UInt64(clusterSize) - 1) / UInt64(clusterSize))
        var runs = try allocateClusters(clusters)
        var vcn: Int64 = 0
        for i in runs.indices { runs[i].vcn = vcn; vcn += runs[i].length }
        var ed = RecordEditor(try readRecord(dir))
        let alloc = AttrEncode.nonResident(type: AttrType.indexAllocation.rawValue, name: Self.i30, runs: runs,
                                           lowestVCN: 0, highestVCN: Int64(clusters) - 1,
                                           allocatedSize: UInt64(clusters * clusterSize), dataSize: bytes,
                                           initializedSize: bytes, instance: ed.nextInstance())
        let bm = AttrEncode.resident(type: .bitmap, name: Self.i30, value: [UInt8].zeros(8), instance: ed.nextInstance())
        do {
            try ed.insert(alloc)
            try ed.insert(bm)
        } catch {
            try freeClusters(runs)
            throw NTFSError.unsupported("directory record is full")
        }
        try writeRecord(ed.record)
    }
}
