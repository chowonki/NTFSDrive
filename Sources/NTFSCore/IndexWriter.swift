import Foundation

/// Changes to directory indexes ($I30), as B-tree operations: a full node splits (the root moves
/// its entries down into a block when the record is full), a node left empty merges with or
/// borrows from a sibling, and $INDEX_ALLOCATION grows by doubling. The whole tree is rebuilt
/// from the sorted entry list only for a directory's first index blocks, to make room in the
/// record, or for a malformed tree.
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
        do {
            try ed.setResidentValue(at: p, v)
        } catch NTFSError.noSpace {
            // The record is full: other attributes move out of it (`makeRoomInBase`; pushing
            // entries down into blocks is the callers' part), then try again.
            let grow = align8(Int(ed.b.u16(p + 0x14)) + v.count) - Int(ed.b.u32(p + 4))
            guard frag.record == dir, try makeRoomInBase(dir, bytes: grow, steps: []) else { throw NTFSError.noSpace }
            ed = RecordEditor(try readRecord(dir))
            guard let q = ed.find(AttrType.indexRoot.rawValue, name: Self.i30) else { throw NTFSError.corrupt("$INDEX_ROOT") }
            try ed.setResidentValue(at: q, v)
        }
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
        func walk(_ entries: [IndexEntry], depth: Int) throws {
            guard depth < Self.maxIndexDepth else { throw NTFSError.corrupt("index too deep") }
            for e in entries {
                if let s = e.subnode {
                    guard seen.insert(s).inserted else { throw NTFSError.corrupt("index loop") }
                    try walk(try readIndexBlock(info, vcn: s).entries, depth: depth + 1)
                }
                if !e.isLast { out.append(IndexEntry(reference: e.reference, flags: 0, key: e.key, subnode: nil)) }
            }
        }
        try walk(info.rootEntries, depth: 0)
        return out
    }

    // MARK: Public operations

    /// Adds an entry. Atomic: a failure (typically noSpace) leaves the index as it was.
    func indexInsert(dir: UInt64, reference: UInt64, fileName: FileNameAttr) throws {
        try undoable { try insertEntry(dir: dir, reference: reference, fileName: fileName) }
    }

    private func insertEntry(dir: UInt64, reference: UInt64, fileName: FileNameAttr) throws {
        let d = try file(dir)
        let info = try indexInfo(d)
        let entry = IndexEntry(reference: reference, flags: 0, key: fileName.encoded(), subnode: nil)
        var (path, found) = try descend(info, name: fileName.name, reference: nil)
        if found { throw NTFSError.exists }
        let level = path.count - 1
        path[level].entries.insert(entry, at: path[level].index)
        let leaf = path[level]
        if let vcn = leaf.vcn {
            if entriesSize(leaf.entries) <= blockCapacity(info.blockSize) {
                return try writeBlock(dir, vcn: vcn, entries: leaf.entries)
            }
        } else if info.allocation == nil {
            do { return try writeRoot(dir, entries: leaf.entries) } catch NTFSError.noSpace {}
            // The first index blocks: build them from scratch.
            var all = try allEntries(info)
            let pos = all.firstIndex(where: { compareNames(fileName.name, keyName($0)) < 0 }) ?? all.count
            all.insert(entry, at: pos)
            return try rebuild(dir, entries: all)
        }
        // A full node: split it (and its parents as needed).
        try storeNode(dir, path: path, level: level)
    }

    /// Removes the entry for `reference` named `name` (exact name).
    /// A standard B-tree delete: an inner node's entry is replaced by its neighbour from a leaf,
    /// and a leaf left empty is merged with (or borrows from) a sibling. None of it needs new
    /// clusters or more room in the directory's record, so deleting works on a full volume and
    /// in a directory whose record is full — except when the neighbour taking an inner entry's
    /// place has a longer key and its node can't grow; then nothing changes and it is noSpace.
    /// Atomic: a failure leaves the index as it was.
    func indexRemove(dir: UInt64, reference: UInt64, name: [UInt16]) throws {
        try undoable { try removeEntry(dir: dir, reference: reference, name: name) }
    }

    private func removeEntry(dir: UInt64, reference: UInt64, name: [UInt16]) throws {
        let d = try file(dir)
        let info = try indexInfo(d)
        var (path, found) = try descend(info, name: name, reference: reference)
        guard found else { throw NTFSError.notFound }
        let level = path.count - 1
        let i = path[level].index
        let target = path[level].entries[i]
        guard let leftChild = target.subnode else {
            path[level].entries.remove(at: i)
            try writeNode(dir, path[level])
            if path[level].vcn != nil, isEmptyNode(path[level].entries) { try rebalance(dir, path: path, level: level) }
            return
        }
        // An inner node's entry: the predecessor (largest key of the left subtree) or the
        // successor (smallest key of the right one), whichever is shorter, takes its place.
        let left = try edgePath(info, from: leftChild, rightmost: true)
        let right = try path[level].entries[i + 1].subnode.map { try edgePath(info, from: $0, rightmost: false) }
        let pred = leafEntry(left), succ = right.flatMap(leafEntry)
        let useRight: Bool
        switch (pred, succ) {
        case let (p?, s?): useRight = s.encodedLength < p.encodedLength
        case (nil, _?): useRight = true
        case (_?, nil): useRight = false
        case (nil, nil):
            // Not a well-formed B-tree (empty leaves): rebuild it.
            var all = try allEntries(info)
            all.removeAll { MFTRef.record($0.reference) == MFTRef.record(reference) && keyName($0) == name }
            return try rebuild(dir, entries: all, slack: false)
        }
        let moving = useRight ? succ! : pred!
        var full = path
        full[level].index = useRight ? i + 1 : i
        full += useRight ? right! : left
        let leafLevel = full.count - 1
        // Into the inner node first (the only step that can run out of space: a longer key may
        // make the node grow or split), then out of its leaf (which may stay empty for a moment).
        // A failure in the first step changes nothing; the leaf below is never touched by it.
        full[leafLevel].entries.remove(at: full[leafLevel].index)
        full[level].entries[i] = IndexEntry(reference: moving.reference, flags: 1, key: moving.key, subnode: leftChild)
        let leafEmpty = isEmptyNode(full[leafLevel].entries)
        if moving.encodedLength <= target.encodedLength {
            // Same size or smaller: fits where the old entry was.
            try writeNode(dir, full[level])
            try writeNode(dir, full[leafLevel])
            if leafEmpty { try rebalance(dir, path: full, level: leafLevel) }
            return
        }
        // A longer key: the node may overflow and split (rare), which changes the path to the
        // leaf (not the leaf itself, which keeps its block).
        try storeNode(dir, path: Array(full[0...level]), level: level)
        try writeNode(dir, full[leafLevel])
        if leafEmpty, let vcn = full[leafLevel].vcn {
            try rebalanceEmptyLeaf(dir, vcn: vcn, separator: moving, rightSide: useRight)
        }
    }

    // MARK: B-tree nodes

    private func entriesSize(_ es: [IndexEntry]) -> Int { es.reduce(0) { $0 + $1.encodedLength } }

    /// A node holding nothing but its end entry.
    private func isEmptyNode(_ es: [IndexEntry]) -> Bool { !es.contains(where: { !$0.isLast }) }

    private func writeNode(_ dir: UInt64, _ n: PathNode) throws {
        if let vcn = n.vcn { try writeBlock(dir, vcn: vcn, entries: n.entries) } else { try writeRoot(dir, entries: n.entries) }
    }

    /// The real entry a path's last node points at (nil for an empty leaf).
    private func leafEntry(_ p: [PathNode]) -> IndexEntry? {
        guard let l = p.last, l.index >= 0, l.index < l.entries.count, !l.entries[l.index].isLast else { return nil }
        return l.entries[l.index]
    }

    /// Path from block `vcn` down its rightmost (or leftmost) edge to a leaf. The leaf's index is
    /// its last (or first) real entry, -1 when it has none.
    private func edgePath(_ info: IndexInfo, from vcn: Int64, rightmost: Bool) throws -> [PathNode] {
        var out: [PathNode] = []
        var v = vcn
        while true {
            guard out.count < 64 else { throw NTFSError.corrupt("index too deep") }
            let es = try readIndexBlock(info, vcn: v).entries
            let i = rightmost ? es.count - 1 : 0
            if let sub = es[i].subnode {
                out.append(PathNode(vcn: v, entries: es, index: i))
                v = sub
                continue
            }
            out.append(PathNode(vcn: v, entries: es, index: rightmost ? es.count - 2 : 0))
            return out
        }
    }

    /// Splits an overfull node's entries (end entry last) into a left node, a separator to move
    /// up and a right node, both halves fitting `cap`. With `maxSeparator`, a separator no longer
    /// than that is preferred (so the parent doesn't grow); otherwise the halves are balanced.
    private func split(_ es: [IndexEntry], cap: Int, maxSeparator: Int? = nil)
        throws -> (left: [IndexEntry], separator: IndexEntry, right: [IndexEntry]) {
        let real = Array(es.dropLast())
        let end = es.last!
        var prefix = [0]
        for e in real { prefix.append(prefix.last! + e.encodedLength) }
        let all = prefix.last!
        var best: (m: Int, score: Int)?
        for m in 1..<max(1, real.count - 1) {
            let leftSize = prefix[m] + Self.endEntry(real[m].subnode).encodedLength
            let rightSize = all - prefix[m + 1] + end.encodedLength
            guard leftSize <= cap, rightSize <= cap else { continue }
            var score = abs(leftSize - rightSize)
            if let maxSep = maxSeparator, real[m].encodedLength > maxSep { score += 1 << 30 }
            if best == nil || score < best!.score { best = (m, score) }
        }
        guard let m = best?.m else { throw NTFSError.corrupt("index entries larger than a block") }
        let sep = real[m]
        return (Array(real[0..<m]) + [Self.endEntry(sep.subnode)], sep, Array(real[(m + 1)...]) + [end])
    }

    /// Stores node `path[level]` (with its new entries), splitting it and its parents as long
    /// as they overflow; the root moves its entries down into new blocks when its record is
    /// full. All new blocks are allocated before anything is written, so running out of space
    /// leaves the index as it was.
    private func storeNode(_ dir: UInt64, path: [PathNode], level: Int) throws {
        for attempt in 0..<3 {
            let info = try indexInfo(try file(dir))
            let cap = blockCapacity(info.blockSize)
            // Keep room in the record for the allocation's runlist and $BITMAP to grow.
            let rootRoom = try rootCapacity(dir) - 0x20
            var writes: [(vcn: Int64?, entries: [IndexEntry])] = []   // nil = the root
            var newBlocks = 0
            func placeholder() -> Int64 { newBlocks += 1; return -Int64(newBlocks) }
            var p = path
            var l = level
            while true {
                let node = p[l]
                if let vcn = node.vcn {
                    if entriesSize(node.entries) <= cap { writes.append((vcn, node.entries)); break }
                    guard l > 0 else { throw NTFSError.corrupt("index node without parent") }
                    let (left, sep, right) = try split(node.entries, cap: cap)
                    let lv = placeholder()
                    writes.append((lv, left))
                    writes.append((vcn, right))
                    p[l - 1].entries.insert(IndexEntry(reference: sep.reference, flags: 1, key: sep.key, subnode: lv),
                                            at: p[l - 1].index)
                    l -= 1
                } else {
                    if entriesSize(node.entries) <= rootRoom { writes.append((nil, node.entries)); break }
                    if entriesSize(node.entries) <= cap {
                        let v = placeholder()
                        writes.append((v, node.entries))
                        writes.append((nil, [Self.endEntry(v)]))
                    } else {
                        let (left, sep, right) = try split(node.entries, cap: cap)
                        let lv = placeholder(), rv = placeholder()
                        writes.append((lv, left))
                        writes.append((rv, right))
                        writes.append((nil, [IndexEntry(reference: sep.reference, flags: 1, key: sep.key, subnode: lv),
                                             Self.endEntry(rv)]))
                    }
                    break
                }
            }
            let fresh = try allocateIndexBlocks(dir, count: newBlocks)
            // Growing the allocation takes room in the record: plan again if the root no
            // longer fits.
            if let root = writes.first(where: { $0.vcn == nil }), newBlocks > 0, attempt < 2,
               entriesSize(root.entries) > (try rootCapacity(dir)) - 0x10 {
                try freeIndexBlocks(dir, fresh)
                continue
            }
            func real(_ v: Int64) -> Int64 { v < 0 ? fresh[Int(-v) - 1] : v }
            for w in writes {
                let es = w.entries.map { e -> IndexEntry in
                    var e = e
                    if let s = e.subnode { e.subnode = real(s) }
                    return e
                }
                if let v = w.vcn { try writeBlock(dir, vcn: real(v), entries: es) } else { try writeRoot(dir, entries: es) }
            }
            return
        }
    }

    /// Fixes block `path[level]` left without real entries: it is merged with a sibling and
    /// the separator between them, or, when that doesn't fit in one block, the two share the
    /// entries evenly. A merge takes an entry from the parent, which may leave the parent empty
    /// in turn. Only a borrow with a longer separator can make the parent overflow (rare).
    private func rebalance(_ dir: UInt64, path: [PathNode], level: Int) throws {
        var path = path
        var level = level
        while level > 0 {
            let info = try indexInfo(try file(dir))
            let cap = blockCapacity(info.blockSize)
            let node = path[level]
            guard let vcn = node.vcn, isEmptyNode(node.entries) else { return }
            var parent = path[level - 1]
            let realCount = parent.entries.count - 1
            if realCount <= 0 {
                // The only child of the root: the tree loses a level.
                guard parent.vcn == nil else { return }
                try writeRoot(dir, entries: [Self.endEntry(node.entries.last!.subnode)])
                return try freeIndexBlocks(dir, [vcn])
            }
            let j = parent.index
            let sepIndex = j < realCount ? j : j - 1
            let sep = parent.entries[sepIndex]
            guard let leftVCN = sep.subnode, let rightVCN = parent.entries[sepIndex + 1].subnode else {
                throw NTFSError.corrupt("index node without sub-node")
            }
            let leftEntries = leftVCN == vcn ? node.entries : try readIndexBlock(info, vcn: leftVCN).entries
            let rightEntries = rightVCN == vcn ? node.entries : try readIndexBlock(info, vcn: rightVCN).entries
            let leftEnd = leftEntries.last!
            let down = IndexEntry(reference: sep.reference, flags: leftEnd.subnode != nil ? 1 : 0, key: sep.key,
                                  subnode: leftEnd.subnode)
            let combined = Array(leftEntries.dropLast()) + [down] + rightEntries
            if entriesSize(combined) <= cap {
                // Merge into the right block; the parent's next entry already points there.
                try writeBlock(dir, vcn: rightVCN, entries: combined)
                parent.entries.remove(at: sepIndex)
                try writeNode(dir, parent)
                try freeIndexBlocks(dir, [leftVCN])
                path[level - 1] = parent
                if parent.vcn == nil || !isEmptyNode(parent.entries) { return }
                path[level - 1].index = 0
                level -= 1
                continue
            }
            let (l, s, r) = try split(combined, cap: cap, maxSeparator: sep.encodedLength)
            try writeBlock(dir, vcn: leftVCN, entries: l)
            try writeBlock(dir, vcn: rightVCN, entries: r)
            parent.entries[sepIndex] = IndexEntry(reference: s.reference, flags: 1, key: s.key, subnode: leftVCN)
            path[level - 1] = parent
            path[level - 1].index = sepIndex
            return try storeNode(dir, path: path, level: level - 1)
        }
    }

    /// Rebalances the empty leaf `vcn` next to `separator` after the tree above it changed.
    private func rebalanceEmptyLeaf(_ dir: UInt64, vcn: Int64, separator: IndexEntry, rightSide: Bool) throws {
        let info = try indexInfo(try file(dir))
        var (path, found) = try descend(info, name: keyName(separator), reference: separator.reference)
        guard found else { return }
        let k = path[path.count - 1].index + (rightSide ? 1 : 0)
        guard k < path[path.count - 1].entries.count, let child = path[path.count - 1].entries[k].subnode else { return }
        path[path.count - 1].index = k
        path += try edgePath(info, from: child, rightmost: !rightSide)
        guard path.last!.vcn == vcn, isEmptyNode(path.last!.entries) else { return }
        try rebalance(dir, path: path, level: path.count - 1)
    }

    // MARK: Index blocks

    /// Marks `count` free blocks used and returns their VCNs, growing $INDEX_ALLOCATION (by
    /// doubling, so it stays in few runs) when there are not enough.
    private func allocateIndexBlocks(_ dir: UInt64, count: Int) throws -> [Int64] {
        guard count > 0 else { return [] }
        let d = try file(dir)
        let info = try indexInfo(d)
        guard let alloc = info.allocation, let bm = info.bitmap else { throw NTFSError.corrupt("index without $BITMAP") }
        let per = Int64(max(1, info.blockSize / info.vcnSize))
        let blockBytes = UInt64(info.blockSize)
        var total = Int(alloc.dataSize / blockBytes)
        var bits = try read(bm, offset: 0, count: Int(bm.size))
        var free: [Int] = []
        var i = 0
        while free.count < count, i < total {
            if i >> 3 >= bits.count || bits[i >> 3] & (1 << (i & 7)) == 0 { free.append(i) }
            i += 1
        }
        if free.count < count {
            let least = total + count - free.count
            // The bitmap first: a big one moves out of the record, leaving room for the runlist.
            let bigger = align8((max(least, total * 2) + 7) / 8)
            if bits.count < bigger {
                bits += [UInt8](repeating: 0, count: bigger - bits.count)
                try writeIndexBitmap(dir, bits)
            }
            var a = alloc
            do {
                try resizeNonResident(d, &a, newSize: UInt64(max(least, total * 2)) * blockBytes, zeroNew: true)
            } catch NTFSError.noSpace where total * 2 > least {
                a = alloc
                try resizeNonResident(d, &a, newSize: UInt64(least) * blockBytes, zeroNew: true)
            }
            let newTotal = Int(a.dataSize / blockBytes)
            for k in total..<newTotal where free.count < count { free.append(k) }
            total = newTotal
        }
        let need = align8((total + 7) / 8)
        if bits.count < need { bits += [UInt8](repeating: 0, count: need - bits.count) }
        for k in free { bits[k >> 3] |= 1 << (k & 7) }
        try writeIndexBitmap(dir, bits)
        return free.map { Int64($0) * per }
    }

    /// Marks blocks free in the directory's $I30 $BITMAP.
    private func freeIndexBlocks(_ dir: UInt64, _ vcns: [Int64]) throws {
        guard !vcns.isEmpty else { return }
        let info = try indexInfo(try file(dir))
        guard let bm = info.bitmap else { throw NTFSError.corrupt("index without $BITMAP") }
        let per = Int64(max(1, info.blockSize / info.vcnSize))
        var bits = try read(bm, offset: 0, count: Int(bm.size))
        for v in vcns {
            let k = Int(v / per)
            if k >> 3 < bits.count { bits[k >> 3] &= ~(1 << (k & 7)) }
        }
        try writeIndexBitmap(dir, bits)
    }

    /// Writes the $I30 $BITMAP (never shrinking it), growing it as needed; a resident bitmap
    /// that no longer fits in the record moves out to clusters.
    private func writeIndexBitmap(_ dir: UInt64, _ bits: [UInt8]) throws {
        let d = try file(dir)
        guard let bm = d.attribute(.bitmap, name: Self.i30) else { throw NTFSError.corrupt("index without $BITMAP") }
        let size = max(bits.count, Int(bm.size))
        let value = bits + [UInt8](repeating: 0, count: size - bits.count)
        if bm.nonResident {
            var a = bm
            if a.dataSize < UInt64(size) {
                try resizeNonResident(d, &a, newSize: UInt64(size), zeroNew: true,
                                      allocation: max(UInt64(size), a.allocatedSize * 2))
            }
            return try writeNonResident(a, offset: 0, bytes: value)
        }
        let frag = bm.fragments[0]
        var ed = RecordEditor(try readRecord(frag.record))
        guard let p = ed.find(AttrType.bitmap.rawValue, name: Self.i30) else { throw NTFSError.corrupt("$BITMAP") }
        // Resident while small (up to 512 blocks); a bigger one would crowd the record, which
        // also has to hold the index root and the allocation's runlist.
        if value.count > 0x40 { return try moveIndexBitmapOut(dir, value) }
        do {
            try ed.setResidentValue(at: p, value)
        } catch NTFSError.noSpace {
            return try moveIndexBitmapOut(dir, value)
        }
        try writeRecord(ed.record)
    }

    /// Replaces a resident $I30 $BITMAP by a non-resident one holding `value`.
    private func moveIndexBitmapOut(_ dir: UInt64, _ value: [UInt8]) throws {
        let d = try file(dir)
        guard let bm = d.attribute(.bitmap, name: Self.i30), !bm.nonResident else { throw NTFSError.corrupt("$BITMAP") }
        let cs = clusterSize
        let clusters = max(1, (value.count + cs - 1) / cs)
        var runs = try allocateClusters(clusters)
        do {
            var vcn: Int64 = 0
            for i in runs.indices { runs[i].vcn = vcn; vcn += runs[i].length }
            let buf = value + [UInt8](repeating: 0, count: clusters * cs - value.count)
            var at = 0
            for r in runs {
                let n = Int(r.length) * cs
                try dev.write(at: UInt64(r.lcn!) * UInt64(cs), bytes: Array(buf[at..<at + n]), undo: false)
                at += n
            }
            let frag = bm.fragments[0]
            /// The record with the bitmap replaced (same instance, so an attribute list stays valid).
            func replaced() throws -> RecordEditor {
                var ed = RecordEditor(try readRecord(frag.record))
                guard let p = ed.find(AttrType.bitmap.rawValue, name: Self.i30) else { throw NTFSError.corrupt("$BITMAP") }
                let attr = AttrEncode.nonResident(type: AttrType.bitmap.rawValue, name: Self.i30, runs: runs, lowestVCN: 0,
                                                  highestVCN: Int64(clusters) - 1, allocatedSize: UInt64(clusters * cs),
                                                  dataSize: UInt64(value.count), initializedSize: UInt64(value.count),
                                                  instance: ed.b.u16(p + 14))
                try ed.remove(at: p)
                try ed.insert(attr)
                return ed
            }
            let ed: RecordEditor
            do {
                ed = try replaced()
            } catch NTFSError.noSpace {
                // The record is full: other attributes move out of it, then try again.
                guard frag.record == dir, try makeRoomInBase(dir, bytes: 0x60, steps: []) else { throw NTFSError.noSpace }
                ed = try replaced()
            }
            try writeRecord(ed.record)
        } catch {
            try? freeClusters(runs)
            throw error
        }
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
        // Leave room for $INDEX_ALLOCATION/$BITMAP when they are still to be added (their real
        // size, plus their entries in a resident attribute list) and, when the record has it, for
        // the allocation's runlist to grow (later growth that doesn't fit makes room through
        // `makeRoomInBase`, like any other).
        let (newAttributes, listEntries) = try info.allocation == nil ? indexAllocationOverhead(dir) : (0, 0)
        let endRoom = Self.endEntry(0).encodedLength
        let slack = info.allocation == nil ? 0x28 + listEntries : 0x10
        func room(slack: Int) throws -> Int { try rootCapacity(dir) - newAttributes - slack - reserve }
        var rootRoom = try room(slack: slack)
        // Too short of room even for the end entry: other attributes move out of the record
        // (streams to extension records, the attribute list to clusters, a descriptor to $Secure).
        if rootRoom < endRoom {
            let r = try readRecord(dir)
            let need = r.bytesAllocated - r.bytesInUse + endRoom - rootRoom
            if try makeRoomInBase(dir, bytes: need, steps: [.rootDescriptor]) {
                rootRoom = try room(slack: slack)
            }
        }
        // Still short: do without the slack (`addIndexAllocation` makes room for list entries).
        if rootRoom < endRoom { rootRoom = try room(slack: 0) }
        // The root must at least hold the end entry pointing at the top block.
        guard rootRoom >= endRoom else { throw NTFSError.noSpace }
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

    /// Bytes the first index blocks add to the base record: $INDEX_ALLOCATION ($I30, one run;
    /// the run is sized for the largest cluster numbers of the volume) and a resident $BITMAP of
    /// 8 bytes; and their entries in the attribute list when that is resident in the record.
    private func indexAllocationOverhead(_ dir: UInt64) throws -> (attributes: Int, listEntries: Int) {
        let total = Int64(max(boot.totalClusters, 1))
        let alloc = AttrEncode.nonResident(type: AttrType.indexAllocation.rawValue, name: Self.i30,
                                           runs: [Run(vcn: 0, length: total, lcn: total - 1)], lowestVCN: 0,
                                           highestVCN: 0, allocatedSize: 0, dataSize: 0, initializedSize: 0, instance: 0)
        let bm = AttrEncode.resident(type: .bitmap, name: Self.i30, value: [UInt8].zeros(8), instance: 0)
        let ed = RecordEditor(try readRecord(dir))
        let listResident = ed.find(AttrType.attributeList.rawValue).map { ed.b[$0 + 8] == 0 } ?? false
        return (alloc.count + bm.count, listResident ? 2 * AttrListEntry.length(nameUnits: Self.i30.count) : 0)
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
    /// The allocation grows by doubling, so it stays in few runs.
    private func ensureIndexBlocks(_ dir: UInt64, count: Int) throws {
        var d = try file(dir)
        var info = try indexInfo(d)
        let blockBytes = UInt64(info.blockSize)
        if info.allocation == nil {
            try addIndexAllocation(dir, blocks: count)
            d = try file(dir)
            info = try indexInfo(d)
        } else if info.allocation!.dataSize < UInt64(count) * blockBytes {
            let alloc = info.allocation!
            let total = Int(alloc.dataSize / blockBytes)
            var a = alloc
            do {
                try resizeNonResident(d, &a, newSize: UInt64(max(count, total * 2)) * blockBytes, zeroNew: true)
            } catch NTFSError.noSpace where total * 2 > count {
                a = alloc
                try resizeNonResident(d, &a, newSize: UInt64(count) * blockBytes, zeroNew: true)
            }
            d = try file(dir)
            info = try indexInfo(d)
        }
        let total = Int(info.allocation!.dataSize / blockBytes)
        var bits = [UInt8].zeros(align8((total + 7) / 8))
        for i in 0..<count { bits[i >> 3] |= 1 << (i & 7) }
        try writeIndexBitmap(dir, bits)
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
        // Room for both attributes (and their attribute list entries) in the base record.
        let entries = RecordEditor(try readRecord(dir)).find(AttrType.attributeList.rawValue) != nil
            ? 2 * AttrListEntry.length(nameUnits: Self.i30.count) : 0
        let need = AttrEncode.nonResident(type: AttrType.indexAllocation.rawValue, name: Self.i30, runs: runs, lowestVCN: 0,
                                          highestVCN: 0, allocatedSize: 0, dataSize: 0, initializedSize: 0, instance: 0).count
            + AttrEncode.resident(type: .bitmap, name: Self.i30, value: [UInt8].zeros(8), instance: 0).count + entries
        do {
            _ = try makeRoomInBase(dir, bytes: need, steps: [])
        } catch {
            try? freeClusters(runs)
            throw error
        }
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
            throw NTFSError.noSpace
        }
        do {
            // With an attribute list, the new attributes get list entries in the same write.
            try commitBaseRecord(ed)
        } catch {
            try? freeClusters(runs)
            throw error
        }
    }
}
