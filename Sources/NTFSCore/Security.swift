import Foundation

/// $Secure (record 9): the security descriptors files share on NTFS 3.x. Files refer to a
/// descriptor by the security id in their 72-byte $STANDARD_INFORMATION (offset 0x34).
///
///   $SDS  stream of entries (20-byte header: hash, id, offset, length; then the descriptor),
///         16-byte aligned, in 256 KiB blocks each followed by a 256 KiB mirror copy, so an
///         entry at offset o has its copy at o + 256 KiB and never crosses a block.
///   $SII  view index id → header (collation NTOFS_ULONG)
///   $SDH  view index (hash, id) → header (collation NTOFS_SECURITY_HASH)
///
/// New descriptors are added to both indexes like any view-index change (`updateViewIndex`):
/// in $INDEX_ROOT while they fit there, else rebuilt into index blocks, also on Windows volumes
/// whose indexes have blocks already. Offsets and lengths read from $SII/$SDH are checked
/// against $SDS before any arithmetic, so a damaged entry is an error, never a trap.
extension NTFSVolume {
    static let sdsName: [UInt16] = Array("$SDS".utf16)
    static let siiName: [UInt16] = Array("$SII".utf16)
    static let sdhName: [UInt16] = Array("$SDH".utf16)
    static let sdsBlock: UInt64 = 0x40000

    /// An $SDS entry header (also the data of the $SII and $SDH entries).
    struct SecurityHeader: Equatable {
        var hash: UInt32
        var id: UInt32
        var offset: UInt64
        var length: UInt32      // header + descriptor

        init(hash: UInt32, id: UInt32, offset: UInt64, length: UInt32) {
            self.hash = hash; self.id = id; self.offset = offset; self.length = length
        }

        init?(_ b: [UInt8], at p: Int = 0) {
            guard p >= 0, p + 20 <= b.count else { return nil }
            hash = b.u32(p); id = b.u32(p + 4); offset = b.u64(p + 8); length = b.u32(p + 16)
        }

        var encoded: [UInt8] {
            var h = [UInt8].zeros(20)
            h.put32(0, hash); h.put32(4, id); h.put64(8, offset); h.put32(16, length)
            return h
        }
    }

    /// One entry of a view index: its raw bytes (to copy it unchanged), key and data.
    struct ViewIndexEntry {
        var raw: [UInt8]
        var key: [UInt8]
        var data: [UInt8]
        var subnode: Int64?
        var isLast: Bool
    }

    /// What a new file's security comes from.
    enum NewFileSecurity {
        case id(UInt32)
        case inline([UInt8])
    }

    // MARK: Reading

    /// A view index's root, blocks and bitmap (nil when the file has no such index).
    func viewIndexInfo(_ f: NTFSFile, name: [UInt16]) throws -> IndexInfo? {
        guard let root = f.attribute(.indexRoot, name: name) else { return nil }
        let v = root.value
        guard v.count >= 0x20 else { throw NTFSError.corrupt("$INDEX_ROOT of record \(f.record)") }
        let blockSize = Int(v.u32(8))
        guard blockSize >= 256, blockSize <= 65536, blockSize & (blockSize - 1) == 0 else {
            throw NTFSError.corrupt("index block size \(blockSize) in record \(f.record)")
        }
        let hdr = 0x10
        let entries = try IndexEntry.parse(v, from: hdr + Int(v.u32(hdr)), to: hdr + Int(v.u32(hdr + 4)))
        let info = IndexInfo(root: root, rootEntries: entries, rootHasChildren: v[hdr + 12] & 1 != 0, blockSize: blockSize,
                             allocation: f.attribute(.indexAllocation, name: name),
                             bitmap: f.attribute(.bitmap, name: name),
                             vcnSize: blockSize >= clusterSize ? clusterSize : 512)
        try checkIndexSizes(info, record: f.record)
        return info
    }

    /// Parses a view-index node (entries keep their data, unlike `IndexEntry.parse`).
    static func parseViewNode(_ b: [UInt8], from start: Int, to end: Int) throws -> [ViewIndexEntry] {
        guard start >= 0, start <= end, end <= b.count else { throw NTFSError.corrupt("index node header") }
        var out: [ViewIndexEntry] = []
        var p = start
        while p + 16 <= end {
            let dataOfs = Int(b.u16(p)), dataLen = Int(b.u16(p + 2))
            let len = Int(b.u16(p + 8)), keyLen = Int(b.u16(p + 10)), flags = b.u16(p + 12)
            guard len >= 16, len % 8 == 0, p + len <= end else { throw NTFSError.corrupt("view index entry") }
            let last = flags & 2 != 0
            var e = ViewIndexEntry(raw: Array(b[p..<p + len]), key: [], data: [], subnode: nil, isLast: last)
            if flags & 1 != 0 {
                guard len >= 24 else { throw NTFSError.corrupt("view index entry") }
                e.subnode = Int64(bitPattern: b.u64(p + len - 8))
            }
            if !last {
                let bodyEnd = len - (e.subnode == nil ? 0 : 8)
                guard dataOfs >= 16 + keyLen, dataOfs + dataLen <= bodyEnd else {
                    throw NTFSError.corrupt("view index entry")
                }
                e.key = Array(b[(p + 16)..<(p + 16 + keyLen)])
                e.data = Array(b[(p + dataOfs)..<(p + dataOfs + dataLen)])
            }
            out.append(e)
            if last { return out }
            p += len
        }
        throw NTFSError.corrupt("index node without last entry")
    }

    /// Every real entry of a view index in collation order.
    func viewIndexEntries(_ f: NTFSFile, name: [UInt16]) throws -> [ViewIndexEntry]? {
        guard let info = try viewIndexInfo(f, name: name) else { return nil }
        let v = info.root.value, hdr = 0x10
        var out: [ViewIndexEntry] = []
        var seen = Set<Int64>()
        func walk(_ entries: [ViewIndexEntry], depth: Int) throws {
            guard depth < 64 else { throw NTFSError.corrupt("index too deep") }
            for e in entries {
                if let s = e.subnode {
                    guard seen.insert(s).inserted else { throw NTFSError.corrupt("index loop") }
                    let blk = try readIndexBlock(info, vcn: s)
                    let h = IndexBlock.headerOffset
                    try walk(try Self.parseViewNode(blk.bytes, from: h + Int(blk.bytes.u32(h)), to: h + Int(blk.bytes.u32(h + 4))),
                             depth: depth + 1)
                }
                if !e.isLast { out.append(e) }
            }
        }
        try walk(try Self.parseViewNode(v, from: hdr + Int(v.u32(hdr)), to: hdr + Int(v.u32(hdr + 4))), depth: 0)
        return out
    }

    /// The $SII entries (id → $SDS header) in id order; nil without $Secure (NTFS 1.x).
    func securityIndex() throws -> [SecurityHeader]? {
        guard let secure = try? file(MFTRef.secure), secure.attribute(.data, name: Self.sdsName) != nil,
              let entries = try viewIndexEntries(secure, name: Self.siiName) else { return nil }
        return try entries.map { e in
            guard e.key.count == 4, let h = SecurityHeader(e.data), h.id == e.key.u32(0) else {
                throw NTFSError.corrupt("$Secure:$SII entry")
            }
            return h
        }
    }

    /// Whether an entry header lies inside $SDS (of `size` bytes), without overflowing.
    static func headerInside(_ h: SecurityHeader, sdsSize size: UInt64) -> Bool {
        h.length >= 20 && h.length <= 0x10000 && h.offset <= size && UInt64(h.length) <= size - h.offset
    }

    /// The descriptor bytes of an $SDS entry (nil when its header doesn't match).
    func securityDescriptor(_ h: SecurityHeader) throws -> [UInt8]? {
        guard let sds = try file(MFTRef.secure).attribute(.data, name: Self.sdsName),
              Self.headerInside(h, sdsSize: sds.dataSize) else { return nil }
        let b = try read(sds, offset: h.offset, count: Int(h.length))
        guard b.count == Int(h.length), SecurityHeader(b) == h else { return nil }
        return Array(b[20...])
    }

    /// The id of a descriptor already in $Secure (found through $SDH by hash).
    func existingSecurityID(_ sd: [UInt8]) throws -> UInt32? {
        let hash = NTFSFormatter.securityHash(sd)
        guard let secure = try? file(MFTRef.secure), let entries = try viewIndexEntries(secure, name: Self.sdhName) else {
            return nil
        }
        for e in entries where e.key.count == 8 && e.key.u32(0) == hash {
            guard let h = SecurityHeader(e.data), h.hash == hash else { continue }
            if try securityDescriptor(h) == sd { return h.id }
        }
        return nil
    }

    // MARK: Adding

    /// What Windows puts after the data of each $SDH entry.
    static let sdhPadding: [UInt8] = [0x49, 0, 0x49, 0]   // "II"

    /// The id for `sd`: an existing $Secure entry with the same bytes, or a new one. nil when
    /// $Secure can't take a new entry (no $Secure, an unusual layout, a damaged index, or no
    /// room left); nothing in the indexes is changed then.
    func registerSecurityDescriptor(_ sd: [UInt8]) throws -> UInt32? {
        guard sd.count >= 20, sd.count <= 0xFFFF - 20 else { return nil }
        if let id = try existingSecurityID(sd) { return id }
        guard let headers = try securityIndex() else { return nil }
        let secure = try file(MFTRef.secure)
        guard let siiInfo = try viewIndexInfo(secure, name: Self.siiName), let sdhInfo = try viewIndexInfo(secure, name: Self.sdhName),
              siiInfo.root.fragments[0].record == MFTRef.secure, sdhInfo.root.fragments[0].record == MFTRef.secure,
              var sds = secure.attribute(.data, name: Self.sdsName), sds.nonResident, !sds.isCompressed, !sds.isSparse
        else { return nil }
        // Every entry must lie inside $SDS (the headers come from disk); then the sums below
        // can't overflow ($SDS's size is validated against its runs).
        guard headers.allSatisfy({ Self.headerInside($0, sdsSize: sds.dataSize) }) else { return nil }

        let maxID = max(0xFF, headers.map(\.id).max() ?? 0)
        guard maxID < 0xFFFF_FFFE else { return nil }
        let id = maxID + 1
        let length = UInt32(20 + sd.count)
        // After the last entry, 16-byte aligned; an entry never crosses into the mirror half.
        var offset = headers.map { ($0.offset + UInt64($0.length) + 15) & ~15 }.max() ?? 0
        if offset % (2 * Self.sdsBlock) + UInt64(length) > Self.sdsBlock {
            offset = (offset / (2 * Self.sdsBlock) + 1) * 2 * Self.sdsBlock
        }
        let header = SecurityHeader(hash: NTFSFormatter.securityHash(sd), id: id, offset: offset, length: length)

        // The entry and its mirror copy first: until the indexes name it, it is unused space.
        let (end, overflow) = (offset + Self.sdsBlock).addingReportingOverflow(UInt64(length))
        guard !overflow, end <= UInt64(Int64.max) else { return nil }
        do {
            if end > sds.dataSize {
                try resizeNonResident(secure, &sds, newSize: end, zeroNew: true)
            }
            let entry = header.encoded + sd
            try writeNonResident(sds, offset: offset, bytes: entry)
            try writeNonResident(sds, offset: offset + Self.sdsBlock, bytes: entry)
        } catch NTFSError.noSpace {
            return nil
        }

        // Then $SII (id → header) and $SDH ((hash, id) → header), each switched over in one
        // record write; if $SDH can't take it, the $SII entry goes again.
        let idKey = Array(header.encoded[4..<8]), hashKey = Array(header.encoded[0..<8])
        do {
            try updateViewIndex(MFTRef.secure, name: Self.siiName) { es in
                es.append(ViewKey(key: idKey, data: header.encoded))
            }
        } catch NTFSError.noSpace {
            return nil
        }
        do {
            try updateViewIndex(MFTRef.secure, name: Self.sdhName, padding: Self.sdhPadding) { es in
                es.append(ViewKey(key: hashKey, data: header.encoded, padding: Self.sdhPadding))
            }
        } catch {
            try? updateViewIndex(MFTRef.secure, name: Self.siiName) { es in es.removeAll { $0.key == idKey } }
            if case NTFSError.noSpace = error { return nil }
            throw error
        }
        return id
    }

    /// Registers a security descriptor in $Secure and returns its id (nil when $Secure can't
    /// take it). For tools and tests; files get theirs through `create`.
    public func addSecurityDescriptor(_ sd: [UInt8]) throws -> UInt32? {
        lock.lock(); defer { lock.unlock() }
        try beginWriting()
        return try registerSecurityDescriptor(sd)
    }

    /// The security a new child of `dir` gets: the parent's security id; else the parent's own
    /// descriptor (or a default one), registered in $Secure. Only when $Secure can't take it
    /// does the descriptor go into the new record itself.
    func securityForNewChild(of dir: NTFSFile) throws -> NewFileSecurity {
        if let psi = dir.standardInfo, psi.count >= Self.siSize, psi.u32(0x34) != 0 {
            return .id(psi.u32(0x34))
        }
        var sd = Self.everyoneFullControl
        if let a = dir.attribute(.securityDescriptor), !a.nonResident, a.value.count >= 20 { sd = a.value }
        if legacyInlineSecurity { return .inline(sd) }
        if let id = try registerSecurityDescriptor(sd) { return .id(id) }
        // $Secure can't take it: share the id of the nearest ancestor that has one (the root
        // has one on Windows volumes), so the descriptor doesn't crowd the new record.
        var cur = dir
        var seen: Set<UInt64> = [dir.record]
        while cur.record != MFTRef.root, let up = cur.fileNames.first(where: { $0.namespace != 2 })?.parentRecord,
              seen.insert(up).inserted, let p = try? file(up) {
            if let si = p.standardInfo, si.count >= Self.siSize, si.u32(0x34) != 0 { return .id(si.u32(0x34)) }
            cur = p
        }
        return .inline(sd)
    }

    /// Moves a record's own (resident) $SECURITY_DESCRIPTOR into $Secure and makes its
    /// $STANDARD_INFORMATION refer to it (the 72-byte NTFS 3.x form): frees about 250 bytes in
    /// files and folders that NTFS Drive 1.0.x created. Returns whether it did.
    @discardableResult
    func moveDescriptorToSecure(_ record: UInt64) throws -> Bool {
        let f = try file(record)
        guard record != MFTRef.secure, let sdAttr = f.attribute(.securityDescriptor), !sdAttr.nonResident,
              sdAttr.fragments[0].record == record, let siAttr = f.attribute(.standardInformation), !siAttr.nonResident,
              siAttr.fragments[0].record == record, siAttr.value.count >= 0x30 else { return false }
        guard let id = try registerSecurityDescriptor(sdAttr.value) else { return false }
        var si = siAttr.value
        if si.count < Self.siSize { si += [UInt8].zeros(Self.siSize - si.count) }
        si.put32(0x34, id)
        var ed = RecordEditor(try readRecord(record))
        guard let sdAt = ed.find(AttrType.securityDescriptor.rawValue) else { return false }
        try ed.remove(at: sdAt)
        guard let siAt = ed.find(AttrType.standardInformation.rawValue) else { return false }
        try ed.setResidentValue(at: siAt, si)
        try commitBaseRecord(ed)
        return true
    }

    // MARK: Checking

    /// $Secure's entries against each other ($SII, $SDH, $SDS and its mirror) and the security
    /// ids in use against $SII.
    func securityProblems(usedIDs: [UInt64: UInt32], leaks: inout [String]) -> [String] {
        let headers: [SecurityHeader]
        do {
            guard let h = try securityIndex() else {
                return usedIDs.isEmpty ? [] : ["security ids in use, but the volume has no $Secure:$SII"]
            }
            headers = h
        } catch { return ["$Secure: \(error)"] }
        var out: [String] = []
        var known = Set<UInt32>()
        // (Volumes long in use hold tens of thousands of descriptors.)
        let byID = Dictionary(headers.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        for (i, h) in headers.enumerated() {
            if i > 0, headers[i - 1].id >= h.id { out.append("$Secure:$SII out of order at id \(h.id)") }
            known.insert(h.id)
            do {
                guard let sd = try securityDescriptor(h) else { out.append("$Secure: id \(h.id): $SDS entry missing or different"); continue }
                if NTFSFormatter.securityHash(sd) != h.hash { out.append("$Secure: id \(h.id): wrong hash") }
                if h.offset % (2 * Self.sdsBlock) + UInt64(h.length) > Self.sdsBlock || h.offset % 16 != 0 {
                    out.append("$Secure: id \(h.id): misplaced $SDS entry at \(h.offset)")
                } else if let sds = try file(MFTRef.secure).attribute(.data, name: Self.sdsName),
                          h.offset <= sds.dataSize, Self.sdsBlock <= sds.dataSize - h.offset,
                          Self.headerInside(SecurityHeader(hash: h.hash, id: h.id, offset: h.offset + Self.sdsBlock, length: h.length),
                                            sdsSize: sds.dataSize) {
                    let a = try read(sds, offset: h.offset, count: Int(h.length))
                    let b = try read(sds, offset: h.offset + Self.sdsBlock, count: Int(h.length))
                    if a != b { out.append("$Secure: id \(h.id): $SDS mirror copy differs") }
                } else {
                    out.append("$Secure: id \(h.id): $SDS mirror copy missing")
                }
            } catch { out.append("$Secure: id \(h.id): \(error)") }
        }
        do {
            if let secure = try? file(MFTRef.secure), let sdh = try viewIndexEntries(secure, name: Self.sdhName) {
                var prev: (UInt32, UInt32)?
                var ids = Set<UInt32>()
                for e in sdh {
                    guard e.key.count == 8, let h = SecurityHeader(e.data), h.hash == e.key.u32(0), h.id == e.key.u32(4) else {
                        out.append("$Secure:$SDH bad entry"); continue
                    }
                    if let p = prev, p >= (h.hash, h.id) { out.append("$Secure:$SDH out of order at id \(h.id)") }
                    prev = (h.hash, h.id)
                    ids.insert(h.id)
                    if byID[h.id] != h { out.append("$Secure:$SDH id \(h.id) differs from $SII") }
                }
                if !ids.isSubset(of: known) {
                    out.append("$Secure: $SDH and $SII list different ids")
                } else if ids != known {
                    // Ids $SII has and $SDH (the lookup by hash) not yet: a descriptor added by an
                    // interrupted session. Nothing is lost: at worst the same descriptor is stored
                    // once more under a new id.
                    leaks.append("$Secure: \(known.count - ids.count) ids in $SII but not in $SDH")
                }
            }
        } catch { out.append("$Secure:$SDH: \(error)") }
        for (rec, id) in usedIDs.sorted(by: { $0.key < $1.key }) where !known.contains(id) {
            out.append("record \(rec): security id \(id) not in $Secure")
        }
        return out
    }
}
