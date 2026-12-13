import Foundation

// $ATTRIBUTE_LIST support for writing: when a file's attributes no longer fit in its base MFT
// record (typically a fragmented non-resident runlist), the runlist is split by VCN into
// fragments kept in extension records, and the base record gets an $ATTRIBUTE_LIST naming
// every attribute record of the file.

/// One entry of an $ATTRIBUTE_LIST value.
struct AttrListEntry {
    var type: UInt32
    var name: [UInt16]
    var lowestVCN: Int64
    var reference: UInt64      // MFT reference (record | sequence << 48) of the record holding it
    var instance: UInt16

    var record: UInt64 { MFTRef.record(reference) }
    var encodedLength: Int { Self.length(nameUnits: name.count) }

    static func length(nameUnits: Int) -> Int { align8(0x1A + 2 * nameUnits) }

    func encoded() -> [UInt8] {
        var b = [UInt8].zeros(encodedLength)
        b.put32(0, type)
        b.put16(4, UInt16(encodedLength))
        b[6] = UInt8(name.count)
        b[7] = 0x1A
        b.put64(8, UInt64(bitPattern: lowestVCN))
        b.put64(0x10, reference)
        b.put16(0x18, instance)
        for (i, c) in name.enumerated() { b.put16(0x1A + 2 * i, c) }
        return b
    }

    /// Parses a list value; `complete` is false when it stops at a damaged entry.
    static func parse(_ v: [UInt8]) -> (entries: [AttrListEntry], complete: Bool) {
        var out: [AttrListEntry] = []
        var p = 0
        while p < v.count {
            guard p + 0x1A <= v.count else { return (out, false) }
            let len = Int(v.u16(p + 4)), nameLen = Int(v[p + 6]), nameOfs = Int(v[p + 7])
            guard len >= 0x1A, p + len <= v.count, nameOfs + 2 * nameLen <= len else { return (out, false) }
            out.append(AttrListEntry(type: v.u32(p), name: v.utf16(p + nameOfs, count: nameLen),
                                     lowestVCN: Int64(bitPattern: v.u64(p + 8)), reference: v.u64(p + 0x10),
                                     instance: v.u16(p + 0x18)))
            p += len
        }
        return (out, true)
    }
}

/// The header fields of one attribute record inside a record editor.
struct AttrHeader {
    var offset: Int
    var type: UInt32
    var name: [UInt16]
    var nonResident: Bool
    var lowestVCN: Int64
    var instance: UInt16
}

extension RecordEditor {
    /// Every attribute record (stops at damage, like the other walks).
    func attributeHeaders() -> [AttrHeader] {
        var out: [AttrHeader] = []
        var p = Int(b.u16(0x14))
        while p + 8 <= bytesInUse {
            let t = b.u32(p)
            if t == AttrType.end.rawValue { break }
            guard let len = attrLength(at: p) else { break }
            let nonRes = b[p + 8] != 0
            out.append(AttrHeader(offset: p, type: t, name: b.utf16(p + Int(b.u16(p + 10)), count: Int(b[p + 9])),
                                  nonResident: nonRes,
                                  lowestVCN: nonRes && len >= 0x18 ? Int64(bitPattern: b.u64(p + 0x10)) : 0,
                                  instance: b.u16(p + 14)))
            p += len
        }
        return out
    }

    /// True when the record holds any attribute.
    var hasAttributes: Bool { !attributeHeaders().isEmpty }

    var sequence: UInt16 { b.u16(0x10) }
}

/// A file's base record and extension records, edited together and written by
/// `commitRecords`.
struct FileRecords {
    let base: UInt64
    var eds: [UInt64: RecordEditor]
    /// Extension records in list order (existing ones first, then new ones).
    var extensions: [UInt64]
    /// Records as they were read (nil for records allocated by this change).
    var originals: [UInt64: [UInt8]]
    /// Records allocated for this change (not yet written).
    var newRecords: Set<UInt64> = []
}

/// What a commit left to do once the change is known to stand: extension records that became
/// empty and the clusters of a replaced non-resident attribute list. `newListClusters` are
/// clusters the commit allocated (to free if the caller undoes the change).
struct CommitCleanup {
    var emptyRecords: [UInt64] = []
    var oldListClusters: [Run] = []
    var newListClusters: [Run] = []
}

extension NTFSVolume {
    // MARK: Reading

    /// The entries of the $ATTRIBUTE_LIST in a base record (nil when it has none).
    func attributeList(of base: RecordEditor) throws -> (entries: [AttrListEntry], complete: Bool)? {
        guard let p = base.find(AttrType.attributeList.rawValue) else { return nil }
        if base.b[p + 8] == 0 { return AttrListEntry.parse(try base.residentValue(at: p)) }
        guard let rec = try MFTRecord(number: base.number, bytes: base.b).attributes()
            .first(where: { $0.type == AttrType.attributeList.rawValue }) else { return nil }
        let a = Self.merge([rec])
        try validate(a)
        guard a.dataSize <= 1 << 20 else { throw NTFSError.corrupt("attribute list size in record \(base.number)") }
        return AttrListEntry.parse(try readNonResident(a, offset: 0, count: Int(a.dataSize)))
    }

    /// Loads a file's base record and the extension records its attribute list names.
    func loadRecords(_ baseNo: UInt64) throws -> FileRecords {
        let base = RecordEditor(try readRecord(baseNo))
        var rs = FileRecords(base: baseNo, eds: [baseNo: base], extensions: [], originals: [baseNo: base.b])
        guard let list = try attributeList(of: base) else { return rs }
        guard list.complete else { throw NTFSError.corrupt("attribute list in record \(baseNo)") }
        var listed: [UInt64: [UInt16: AttrListEntry]] = [:]
        for e in list.entries where e.record != baseNo {
            if listed[e.record] == nil { rs.extensions.append(e.record) }
            guard listed[e.record, default: [:]].updateValue(e, forKey: e.instance) == nil else {
                throw NTFSError.corrupt("duplicate attribute list entry in record \(baseNo)")
            }
        }
        for n in rs.extensions {
            let r = try readRecord(n)
            guard r.inUse, r.isExtension, r.baseRecord == baseNo else {
                throw NTFSError.corrupt("record \(n) is not an extension of \(baseNo)")
            }
            var ed = RecordEditor(r)
            var remaining = listed[n]!
            // A crash can leave attributes in an extension after the base record has
            // stopped listing them. Trim only the editor, keeping the disk original for
            // write ordering. Never reclaim clusters from an unlisted runlist here.
            for h in ed.attributeHeaders().reversed() {
                guard let e = remaining.removeValue(forKey: h.instance) else {
                    try ed.remove(at: h.offset)
                    continue
                }
                guard MFTRef.sequence(e.reference) == r.sequence, e.type == h.type,
                      e.name == h.name, e.lowestVCN == h.lowestVCN else {
                    throw NTFSError.corrupt("attribute list mismatch in record \(n)")
                }
            }
            guard remaining.isEmpty else { throw NTFSError.corrupt("missing listed attribute in record \(n)") }
            rs.eds[n] = ed
            rs.originals[n] = r.bytes
        }
        return rs
    }

    /// Attribute list order: type, then name (unnamed first, then by NTFS collation), then
    /// lowest VCN, then where the attribute lives.
    func attrListPrecedes(_ x: AttrListEntry, _ y: AttrListEntry) -> Bool {
        if x.type != y.type { return x.type < y.type }
        if x.name != y.name { return compareNames(x.name, y.name) < 0 }
        if x.lowestVCN != y.lowestVCN { return x.lowestVCN < y.lowestVCN }
        if x.record != y.record { return x.record < y.record }
        return x.instance < y.instance
    }

    /// The list entries describing what the records hold now.
    private func listEntries(_ rs: FileRecords, extensions: [UInt64]) -> [AttrListEntry] {
        var entries: [AttrListEntry] = []
        for n in [rs.base] + extensions {
            let ed = rs.eds[n]!
            for h in ed.attributeHeaders() where h.type != AttrType.attributeList.rawValue {
                entries.append(AttrListEntry(type: h.type, name: h.name, lowestVCN: h.lowestVCN,
                                             reference: MFTRef.make(n, ed.sequence), instance: h.instance))
            }
        }
        return entries.sorted(by: attrListPrecedes)
    }

    // MARK: Writing

    /// The most bytes an $ATTRIBUTE_LIST may hold (256 KB).
    static let maximumAttributeListSize = 0x40000

    /// Writes a file's records after attributes were added, removed or moved between them.
    /// The base record's $ATTRIBUTE_LIST is rebuilt from what the records hold (or dropped when
    /// everything is back in the base record). Everything that can fail for lack of space is
    /// done before the first write; then extension records are written before the base record
    /// that refers to them. The volume is marked dirty while writing (`beginWriting`), so an
    /// interrupted change is left for chkdsk. With `deferCleanup` the caller frees what the
    /// change made unused (`finishCommit`) once it knows the change stands. A resident list
    /// must leave `baseReserve` bytes free in the base record, or it moves to clusters.
    @discardableResult
    func commitRecords(_ rs: inout FileRecords, deferCleanup: Bool = false, baseReserve: Int = 0) throws -> CommitCleanup {
        var cleanup = CommitCleanup()
        var base = rs.eds[rs.base]!
        // The list as it was on disk: its instance and clusters.
        var listInstance: UInt16?
        var oldListRuns: [Run] = []
        var oldListAllocated: UInt64 = 0
        var oldListSize = 0
        if let orig = rs.originals[rs.base],
           let old = try MFTRecord(number: rs.base, bytes: orig).attributes().first(where: { $0.type == AttrType.attributeList.rawValue }) {
            listInstance = old.instance
            if old.nonResident {
                oldListRuns = old.runs.filter { $0.lcn != nil }
                oldListAllocated = old.allocatedSize
                oldListSize = Int(min(old.dataSize, 1 << 20))
            }
        }
        if let p = base.find(AttrType.attributeList.rawValue) { try base.remove(at: p) }

        let live = rs.extensions.filter { rs.eds[$0]!.hasAttributes }
        cleanup.emptyRecords = rs.extensions.filter { !rs.eds[$0]!.hasAttributes && !rs.newRecords.contains($0) }
        // New records left empty were never written: only their bits are taken.
        for n in rs.extensions where rs.newRecords.contains(n) && !rs.eds[n]!.hasAttributes { try freeRecordBit(n) }
        var listWrite: (runs: [Run], bytes: [UInt8])?
        var reusedOldClusters = false
        if !live.isEmpty {
            let value = listEntries(rs, extensions: live).flatMap { $0.encoded() }
            // The list's size limit in NTFS: Windows and other drivers refuse a longer one.
            // (A list that is already longer may still shrink.)
            guard value.count <= max(Self.maximumAttributeListSize, oldListSize) else { throw NTFSError.noSpace }
            let instance = listInstance ?? base.nextInstance()
            do {
                let resident = AttrEncode.resident(type: .attributeList, value: value, instance: instance)
                guard base.free - resident.count >= baseReserve else { throw NTFSError.noSpace }
                try base.insert(resident)
            } catch NTFSError.noSpace {
                // Too big to stay in the base record: the list moves to clusters (its own
                // runlist stays in the base record). Clusters it already has are reused.
                // New clusters each time, so the list the base record names now stays intact
                // until the base record names the new one (see `AlignedDevice`). Only when
                // there are none left is the old list rewritten in place.
                let cs = clusterSize
                let clusters = (value.count + cs - 1) / cs
                var runs: [Run]
                do {
                    runs = try allocateClusters(clusters)
                    var vcn: Int64 = 0
                    for i in runs.indices { runs[i].vcn = vcn; vcn += runs[i].length }
                    cleanup.newListClusters = runs
                } catch NTFSError.noSpace where !oldListRuns.isEmpty && oldListAllocated >= UInt64(clusters * cs) {
                    runs = oldListRuns
                    reusedOldClusters = true
                }
                let total = runs.reduce(Int64(0)) { $0 + $1.length }
                let attr = AttrEncode.nonResident(type: AttrType.attributeList.rawValue, name: [], runs: runs, lowestVCN: 0,
                                                  highestVCN: total - 1, allocatedSize: UInt64(total) * UInt64(cs),
                                                  dataSize: UInt64(value.count), initializedSize: UInt64(value.count),
                                                  instance: instance)
                do {
                    try base.insert(attr)
                } catch {
                    try? freeClusters(cleanup.newListClusters)
                    throw NTFSError.noSpace
                }
                listWrite = (runs, value + [UInt8](repeating: 0, count: Int(total) * cs - value.count))
            }
        }
        if !reusedOldClusters { cleanup.oldListClusters = oldListRuns }
        rs.eds[rs.base] = base

        // Writes, in an order that is safe at every point (see `AlignedDevice`): the list's
        // contents (in clusters nothing refers to yet), the extension records that gain
        // attributes (not yet listed: leftovers at worst), the base record with the new list,
        // then the extension records that lose attributes (no longer listed by then).
        if let lw = listWrite {
            var at = 0
            for r in lw.runs {
                let n = Int(r.length) * clusterSize
                try dev.writeDeferred(at: UInt64(r.lcn!) * UInt64(clusterSize), bytes: Array(lw.bytes[at..<at + n]))
                at += n
            }
        }
        let changed = live.filter { rs.originals[$0] != rs.eds[$0]!.b }
        let late = changed.filter { n in rs.originals[n].map { Self.losesAttributes(from: $0, to: rs.eds[n]!.b) } ?? false }
        for n in changed where !late.contains(n) { try writeRecord(rs.eds[n]!.record) }
        if rs.originals[rs.base] != base.b { try writeRecord(base.record) }
        for n in late { try writeRecord(rs.eds[n]!.record) }
        for n in rs.extensions { rs.originals[n] = rs.eds[n]!.b }
        rs.originals[rs.base] = base.b
        rs.newRecords.removeAll()
        if !deferCleanup { try finishCommit(cleanup) }
        return cleanup
    }

    /// Whether an extension record only loses attributes (or fragments of them shrink) from
    /// `old` to `new`: then it is written after the base record stops listing what it loses.
    /// A record that gains anything is written before the base record lists it.
    static func losesAttributes(from old: [UInt8], to new: [UInt8]) -> Bool {
        func headers(_ b: [UInt8]) -> [String: (nonResident: Bool, highest: Int64)] {
            var out: [String: (Bool, Int64)] = [:]
            let ed = RecordEditor(MFTRecord(number: 0, bytes: b))
            for h in ed.attributeHeaders() {
                let highest = h.nonResident && h.offset + 0x20 <= b.count ? Int64(bitPattern: b.u64(h.offset + 0x18)) : 0
                out["\(h.type)/\(h.name)/\(h.lowestVCN)/\(h.instance)"] = (h.nonResident, highest)
            }
            return out
        }
        let a = headers(old), b = headers(new)
        var loses = false
        for (k, x) in a {
            guard let y = b[k] else { loses = true; continue }
            if x.nonResident && y.nonResident {
                if y.highest > x.highest { return false }
                if y.highest < x.highest { loses = true }
            }
        }
        if b.keys.contains(where: { a[$0] == nil }) { return false }
        return loses
    }

    /// Frees what a committed change made unused.
    func finishCommit(_ c: CommitCleanup) throws {
        if !c.emptyRecords.isEmpty { try releaseRecords(c.emptyRecords) }
        if !c.oldListClusters.isEmpty { try freeClusters(c.oldListClusters) }
    }

    /// Writes an edited base record: directly when the file has no attribute list, otherwise
    /// together with its list (rebuilt, as attributes may have been added or removed).
    func commitBaseRecord(_ ed: RecordEditor) throws {
        let onDisk = try readRecord(ed.number)
        if RecordEditor(onDisk).find(AttrType.attributeList.rawValue) == nil {
            return try writeRecord(ed.record)
        }
        var rs = try loadRecords(ed.number)
        rs.eds[ed.number] = ed
        try commitRecords(&rs)
    }

    // MARK: Non-resident attributes over several records

    /// Stores the runlist and sizes of the non-resident attribute `a` (of the file whose base
    /// record is `a.owner`). The runlist stays split where it was, as far as that works: the
    /// last fragment, when it no longer fits in its record, keeps what fits and the rest
    /// continues in new extension records (one fragment each), with an $ATTRIBUTE_LIST in the
    /// base record; a fragment in the middle that no longer fits shares runs with the next one
    /// or splits in half; neighbours that fit in one record are joined. Fragments past the end
    /// (after truncation) are removed and their records freed once empty; when everything fits
    /// in the base record again the list goes away. `reserveInBase` bytes are kept free in the
    /// base record (beyond the list), for an attribute about to be added there.
    /// Returns the attribute as stored.
    @discardableResult
    func storeNonResident(_ a: Attribute, reserveInBase: Int = 0) throws -> Attribute {
        // A compressed attribute's runs follow its compression units (Compressed.swift lays
        // them out; here they are stored as given). A sparse attribute may carry a compression
        // unit without being compressed (older Windows versions and other drivers write 4
        // there); it is kept as it is.
        guard a.compressionUnit == 0 || a.isSparse || a.isCompressed else { throw NTFSError.unsupported("compression unit without the flag") }
        // Sparse and compressed attributes keep the longer (0x48-byte) header with the size
        // of the clusters they really hold, as Windows writes it; without it Windows would
        // read the runlist as that size.
        let longHeader = a.isSparse || a.isCompressed
        let baseNo = a.owner
        var rs = try loadRecords(baseNo)
        let isMFTData = baseNo == MFTRef.mft && a.type == AttrType.data.rawValue && a.name.isEmpty
        let cs = Int64(clusterSize)

        // The current fragments, then take them (and the list) out of their records.
        var old: [(record: UInt64, low: Int64, instance: UInt16)] = []
        for n in [baseNo] + rs.extensions {
            var ed = rs.eds[n]!
            for h in ed.attributeHeaders().reversed() where h.type == a.type && h.name == a.name && h.nonResident {
                old.append((n, h.lowestVCN, h.instance))
                try ed.remove(at: h.offset)
            }
            rs.eds[n] = ed
        }
        guard !old.isEmpty else { throw NTFSError.corrupt("attribute 0x\(String(a.type, radix: 16)) vanished from record \(baseNo)") }
        old.sort { $0.low < $1.low }
        if let p = rs.eds[baseNo]!.find(AttrType.attributeList.rawValue) { try rs.eds[baseNo]!.remove(at: p) }
        let pristine = rs

        struct Slot { var record: UInt64?; var start: Int64; var runs: [Run]; var instance: UInt16? }
        // The runs, split at the existing fragment boundaries.
        var initial = old.map { Slot(record: $0.record, start: $0.low, runs: [], instance: $0.instance) }
        initial[0].start = 0
        var j = 0
        for run in a.runs {
            var r = run
            while true {
                while j + 1 < initial.count, initial[j + 1].start <= r.vcn { j += 1 }
                let limit = j + 1 < initial.count ? initial[j + 1].start : Int64.max
                if r.vcn + r.length <= limit { initial[j].runs.append(r); break }
                let k = limit - r.vcn
                initial[j].runs.append(Run(vcn: r.vcn, length: k, lcn: r.lcn))
                r = Run(vcn: limit, length: r.length - k, lcn: r.lcn.map { $0 + k })
            }
        }
        initial = [initial[0]] + initial.dropFirst().filter { !$0.runs.isEmpty }

        let mpOfs = align8((longHeader ? 0x48 : 0x40) + 2 * a.name.count)
        let allocatedBytes = UInt64(a.runs.filter { $0.lcn != nil }.reduce(Int64(0)) { $0 + $1.length }) * UInt64(cs)
        /// How many of `runs` fit in an attribute record of at most `capacity` bytes.
        func fitting(_ runs: [Run], _ capacity: Int) -> Int {
            guard capacity >= mpOfs + 8 else { return -1 }
            var bytes = 1   // terminator
            var prev: Int64 = 0
            for (i, r) in runs.enumerated() {
                bytes += 1 + Self.signedBytes(r.length)
                if let l = r.lcn { bytes += Self.signedBytes(l - prev); prev = l }
                if align8(mpOfs + bytes) > capacity { return i }
            }
            return runs.count
        }
        let fresh = RecordEditor(MFTRecord(number: 0, bytes: emptyRecord(0, sequence: 1, inUse: true)))
        /// The bytes of the fragment with `instance` in record `n` as it was read.
        func unchangedFragment(_ n: UInt64, instance: UInt16) -> [UInt8]? {
            guard let orig = rs.originals[n] else { return nil }
            let ed = RecordEditor(MFTRecord(number: n, bytes: orig))
            guard let h = ed.attributeHeaders().first(where: { $0.instance == instance && $0.type == a.type && $0.name == a.name }) else { return nil }
            return Array(orig[h.offset..<h.offset + Int(orig.u32(h.offset + 4))])
        }
        // $MFT's own fragments stay where they are: its extension records must lie in the part
        // of the table the runs in record 0 map.
        let repack = baseNo != MFTRef.mft

        /// Places the slots, keeping `baseReserve` bytes free in the base record. New records
        /// get placeholder numbers (UInt64.max - k) until they are allocated.
        func plan(baseReserve: Int) throws -> (FileRecords, [Slot]) {
            var rs = pristine
            var slots = initial
            var placeholders = 0
            var i = 0
            while i < slots.count {
                let slotsBefore = slots
                var s = slots[i]
                let rec: UInt64
                if let r = s.record { rec = r } else {
                    rec = UInt64.max - UInt64(placeholders)
                    placeholders += 1
                    rs.eds[rec] = fresh
                    rs.extensions.append(rec)
                    rs.newRecords.insert(rec)
                    s.instance = nil
                }
                var ed = rs.eds[rec]!
                let capacity = ed.free - (rec == baseNo ? baseReserve : 0)
                // Neighbouring fragments that fit in this record together become one again
                // (the other record is freed once it is empty).
                while repack, i + 1 < slots.count, fitting(s.runs + slots[i + 1].runs, capacity) == s.runs.count + slots[i + 1].runs.count {
                    s.runs += slots[i + 1].runs
                    slots.remove(at: i + 1)
                }
                slots[i] = s
                let k = fitting(s.runs, capacity)
                if k < 0 || (k == 0 && !s.runs.isEmpty) {
                    // Not even one run fits: the fragment moves to a new extension record.
                    if rs.newRecords.contains(rec) { throw NTFSError.corrupt("run does not fit in an empty record") }
                    // $MFT's first runs must stay in record 0 (they locate everything else).
                    if isMFTData && i == 0 { throw NTFSError.noSpace }
                    slots[i].record = nil
                    continue
                }
                if k < s.runs.count, repack, i + 1 < slots.count {
                    // A fragment in the middle overflows (a hole was filled, a compression unit
                    // rewritten). Shedding just what is too much into a record of its own every
                    // time would leave a trail of records with a few runs each. Instead the
                    // fragment shares its runs with the next one when that has the room, and
                    // otherwise splits in half, so both halves can take what comes next.
                    let next = slots[i + 1]
                    let nextCapacity = next.record.map { rs.eds[$0]!.free - ($0 == baseNo ? baseReserve : 0) } ?? fresh.free
                    let all = s.runs + next.runs
                    var cut = -1
                    for h in [min(k, max(1, all.count / 2)), k] where cut < 0 {
                        if fitting(Array(all[h...]), nextCapacity) == all.count - h { cut = h }
                    }
                    if cut >= 0 {
                        s.runs = Array(all[..<cut])
                        slots[i + 1].runs = Array(all[cut...])
                        slots[i + 1].start = all[cut].vcn
                    } else {
                        let h = min(k, max(1, s.runs.count / 2))
                        let rest = Array(s.runs[h...])
                        s.runs = Array(s.runs[..<h])
                        slots.insert(Slot(record: nil, start: rest[0].vcn, runs: rest, instance: nil), at: i + 1)
                    }
                } else if k < s.runs.count {
                    // The last fragment (a file that grows): it keeps what fits, so records fill up.
                    let rest = Array(s.runs[k...])
                    s.runs = Array(s.runs[..<k])
                    slots.insert(Slot(record: nil, start: rest[0].vcn, runs: rest, instance: nil), at: i + 1)
                }
                let count = s.runs.reduce(Int64(0)) { $0 + $1.length }
                let first = i == 0
                // Only the first fragment carries the sizes (as Windows writes them).
                let attr = AttrEncode.nonResident(
                    type: a.type, name: a.name, runs: s.runs, lowestVCN: s.start, highestVCN: s.start + count - 1,
                    allocatedSize: first ? a.allocatedSize : 0, dataSize: first ? a.dataSize : 0,
                    initializedSize: first ? a.initializedSize : 0,
                    instance: s.instance ?? ed.nextInstance(), flags: a.flags,
                    compressedSize: longHeader ? (first ? allocatedBytes : 0) : nil,
                    compressionUnit: longHeader ? a.compressionUnit : 0)
                if repack, rec != baseNo, !rs.newRecords.contains(rec), let inst = s.instance,
                   unchangedFragment(rec, instance: inst) != attr {
                    // A fragment that changes in an extension record goes to a new extension record
                    // instead (copy-on-write): the list and the first fragment's sizes, which must
                    // agree with every fragment's runs, change in the base record (or in the record
                    // holding the first fragment), never in the same write as this record. In a
                    // new record it is not listed until the one write of the base record that
                    // names it, and the record it leaves is freed (or loses it) after that write.
                    slots = slotsBefore
                    slots[i].record = nil
                    slots[i].instance = nil
                    continue
                }
                try ed.insert(attr)
                rs.eds[rec] = ed
                s.record = rec
                slots[i] = s
                i += 1
            }
            return (rs, slots)
        }

        func needsList(_ rs: FileRecords) -> Bool { rs.extensions.contains { rs.eds[$0]!.hasAttributes } }
        func residentListSize(_ rs: FileRecords) -> Int {
            var bytes = 0
            for n in [baseNo] + rs.extensions.filter({ rs.eds[$0]!.hasAttributes }) {
                for h in rs.eds[n]!.attributeHeaders() { bytes += AttrListEntry.length(nameUnits: h.name.count) }
            }
            return align8(0x18 + bytes)
        }
        // Room for the list: as much as a resident list needs, or a non-resident list's header
        // when a resident one can never fit.
        let nonResidentListRoom = 0x48 + 0x18
        var (planned, slots) = try plan(baseReserve: reserveInBase)
        if needsList(planned) {
            let baseFree = pristine.eds[baseNo]!.free - reserveInBase - (isMFTData ? mpOfs + 0x20 : 0)
            var listRoom = 0
            for attempt in 0..<8 {
                let need = residentListSize(planned)
                if planned.eds[baseNo]!.free - reserveInBase >= need { break }
                if need > baseFree || attempt == 7 {
                    listRoom = max(listRoom, nonResidentListRoom)
                    (planned, slots) = try plan(baseReserve: reserveInBase + listRoom)
                    break
                }
                listRoom = max(need, listRoom + 0x20)
                (planned, slots) = try plan(baseReserve: reserveInBase + listRoom)
            }
        }

        // Allocate the new extension records, then write everything.
        var allocated: [UInt64] = []
        var committed = false
        do {
            var mapping: [UInt64: UInt64] = [:]
            let baseSeq = planned.eds[baseNo]!.sequence
            for ph in planned.extensions where planned.newRecords.contains(ph) {
                let (n, seq): (UInt64, UInt16)
                if baseNo == MFTRef.mft {
                    // $MFT's extension records must be readable through the runs in record 0.
                    let firstRuns = isMFTData ? slots[0].runs : (mftData.fragments.first?.runs ?? [])
                    let mapped = Int(firstRuns.reduce(Int64(0)) { $0 + $1.length } * cs) / recordSize
                    (n, seq) = try allocateRecord(mftExtensionBelow: mapped)
                } else {
                    (n, seq) = try allocateRecord()
                }
                allocated.append(n)
                mapping[ph] = n
                var b = planned.eds[ph]!.b
                b.put16(0x10, seq)
                b.put64(0x20, MFTRef.make(baseNo, baseSeq))
                b.put32(0x2C, UInt32(truncatingIfNeeded: n))
                planned.eds[ph] = nil
                planned.eds[n] = RecordEditor(MFTRecord(number: n, bytes: b))
            }
            planned.extensions = planned.extensions.map { mapping[$0] ?? $0 }
            planned.newRecords = Set(allocated)
            try commitRecords(&planned, baseReserve: reserveInBase)
            committed = true
        } catch {
            // Nothing refers to the new records until the commit wrote the base record.
            if !committed { for n in allocated { try? freeRecordBit(n) } }
            throw error
        }
        let f = try file(baseNo)
        guard let stored = f.attributes.first(where: { $0.type == a.type && $0.name == a.name && $0.nonResident }) else {
            throw NTFSError.corrupt("attribute vanished")
        }
        if isMFTData { mftData = stored }
        return stored
    }

    /// Bytes of a signed little-endian run field (as `Runlist.encode` writes it).
    static func signedBytes(_ v: Int64) -> Int {
        var n = 1
        var v = v
        while true {
            let byte = UInt8(truncatingIfNeeded: v)
            v >>= 8
            if (v == 0 && byte & 0x80 == 0) || (v == -1 && byte & 0x80 != 0) { return n }
            n += 1
        }
    }

    /// What `makeRoomInBase` may do besides moving attributes around. A caller that is itself
    /// one of these steps (or runs inside one) leaves it out, so the steps never recurse.
    struct RoomSteps: OptionSet {
        let rawValue: Int
        /// A directory's $INDEX_ROOT entries move down into $INDEX_ALLOCATION blocks.
        static let indexPushDown = RoomSteps(rawValue: 1)
        /// A file's resident unnamed $DATA moves out to clusters.
        static let dataOut = RoomSteps(rawValue: 2)
        /// The root folder's own security descriptor moves to $Secure (a 1.0.x-style format
        /// keeps it there on purpose; only when nothing else makes the room).
        static let rootDescriptor = RoomSteps(rawValue: 4)
        static let all: RoomSteps = [.indexPushDown, .dataOut, .rootDescriptor]
    }

    /// Makes at least `bytes` bytes free in the base record `record`: the one routine every
    /// change that grows a base record uses when it is full. Steps, until the room is there:
    ///  0. a security descriptor kept in the record itself (NTFS Drive 1.0.x) moves to $Secure
    ///     first: that frees the room for good, without adding an extension record (the root
    ///     folder's only after everything else);
    ///  1. non-resident attributes' base-record fragments, then resident attributes that may
    ///     live outside the base record (named streams such as extended attributes, $OBJECT_ID,
    ///     $EA, $REPARSE_POINT …; never $STANDARD_INFORMATION, $FILE_NAME, the index attributes
    ///     or the list itself), largest first, move to extension records, as Windows does;
    ///  2. a resident $ATTRIBUTE_LIST moves to clusters (its runlist stays in the base record);
    ///  3. a directory's index root moves its entries down into index blocks (a file's resident
    ///     data moves to clusters when that frees room);
    ///  4. a file's $FILE_NAMEs move to extension records, largest first, all but one (a file
    ///     with hard links can fill its base record with names alone; Windows moves them out
    ///     as well).
    /// Every step keeps the file's contents as they are and either completes or changes
    /// nothing, so a caller that still can't make its change has changed nothing visible.
    /// Returns whether the room is there.
    @discardableResult
    func makeRoomInBase(_ record: UInt64, bytes: Int, steps: RoomSteps = .all) throws -> Bool {
        func free() throws -> Int {
            let r = try readRecord(record)
            return r.bytesAllocated - r.bytesInUse
        }
        func roomy() throws -> Bool { try free() >= bytes }
        /// A step that can't be done for lack of space is skipped.
        func attempt(_ body: () throws -> Void) throws {
            do { try body() } catch NTFSError.noSpace {}
        }
        if try roomy() { return true }
        // $MFT's own record keeps its runs (they locate the other records).
        guard record != MFTRef.mft, bytes <= recordSize else { return false }
        let user = record >= MFTRef.firstUser || record == MFTRef.root

        // 0. A descriptor kept in the record itself becomes a $Secure id. (The root folder's,
        // which a 1.0.x-style format keeps there on purpose, only as the last resort.)
        if record >= MFTRef.firstUser {
            try attempt { _ = try moveDescriptorToSecure(record) }
            if try roomy() { return true }
        }

        // 1. Non-resident runlists (largest first).
        let rec = try readRecord(record)
        let candidates = try rec.attributes()
            .filter { $0.nonResident && $0.type != AttrType.attributeList.rawValue && ($0.compressionUnit == 0 || $0.isSparse || $0.isCompressed) }
            .sorted { $0.length > $1.length }
        for c in candidates {
            guard let a = try file(record).attributes.first(where: { $0.type == c.type && $0.name == c.name && $0.nonResident }),
                  a.fragments.contains(where: { $0.record == record }) else { continue }
            try attempt { try storeNonResident(a, reserveInBase: bytes) }
            if try roomy() { return true }
        }
        // System files keep their attributes where Windows expects them (the root folder is a
        // user folder here: it takes extended attributes and entries like any other).
        guard user else { return false }

        // 1b. Resident attributes that may live elsewhere. Without an attribute list yet, the
        // list the move creates must cost less than what moves.
        let base = RecordEditor(try readRecord(record))
        let movableBytes = movableResident(base).reduce(0) { $0 + Int(base.b.u32($1.offset + 4)) }
        if base.find(AttrType.attributeList.rawValue) != nil || movableBytes > 0x60 {
            while try !roomy() {
                var moved = false
                try attempt { moved = try moveResidentAttributeOut(record, reserve: bytes) }
                if !moved { break }
            }
            if try roomy() { return true }
        }

        // 2. The attribute list moves to clusters (rebuilt by the commit, which keeps it
        // resident only when that still leaves `bytes` free).
        let ed = RecordEditor(try readRecord(record))
        if let p = ed.find(AttrType.attributeList.rawValue), ed.b[p + 8] == 0 {
            try attempt {
                var rs = try loadRecords(record)
                try commitRecords(&rs, baseReserve: bytes)
            }
            if try roomy() { return true }
        }

        // 3. Index root entries down into blocks; a file's resident data out to clusters.
        let f = try file(record)
        if f.isDirectory, steps.contains(.indexPushDown),
           let root = f.attribute(.indexRoot, name: Self.i30), root.fragments.first?.record == record {
            // Adding $INDEX_ALLOCATION/$BITMAP may itself take room (attribute list entries):
            // a second pass pushes down what is still missing.
            for _ in 0..<2 {
                try attempt { try indexMakeRoom(dir: record, bytes: bytes) }
                if try roomy() { return true }
            }
        }
        if !f.isDirectory, steps.contains(.dataOut), f.attribute(.reparsePoint) == nil, let d = f.data, !d.nonResident,
           !d.isCompressed, !d.isEncrypted, !d.isSparse, d.fragments.first?.record == record,
           0x18 + align8(d.value.count) > 0x48 + 0x10 {
            try attempt { try makeNonResident(f, d, contents: d.value) }
            if try roomy() { return true }
        }
        if record == MFTRef.root, steps.contains(.rootDescriptor) {
            try attempt { _ = try moveDescriptorToSecure(record) }
        }
        if try roomy() { return true }
        // 4. Names of a file with several of them; one stays in the base record. The list this
        // may create (or grow) costs room too, so it goes on while there is a name to move.
        if record >= MFTRef.firstUser, !f.isDirectory {
            while try !roomy() {
                var moved = false
                try attempt { moved = try moveResidentAttributeOut(record, reserve: bytes, names: true) }
                if !moved { break }
            }
        }
        return try roomy()
    }

    /// Resident attributes of a base record that may move to an extension record. The base
    /// record keeps $STANDARD_INFORMATION, $ATTRIBUTE_LIST, the unnamed $DATA and the index
    /// attributes, which other code edits in place there, $FILE_NAME (names move out only as
    /// the last resort, see `makeRoomInBase` step 4), and an inline
    /// $SECURITY_DESCRIPTOR (it goes to $Secure instead). ($REPARSE_POINT may move: it is only
    /// read after the link is made, through the merged attribute, as Windows allows.)
    private func movableResident(_ base: RecordEditor) -> [AttrHeader] {
        let stay: Set<UInt32> = [AttrType.standardInformation.rawValue, AttrType.attributeList.rawValue,
                                 AttrType.fileName.rawValue, AttrType.indexRoot.rawValue, AttrType.securityDescriptor.rawValue,
                                 AttrType.indexAllocation.rawValue, AttrType.bitmap.rawValue,
                                 AttrType.volumeName.rawValue, AttrType.volumeInformation.rawValue]
        return base.attributeHeaders().filter { h in
            !h.nonResident && !stay.contains(h.type) && !(h.type == AttrType.data.rawValue && h.name.isEmpty)
        }
    }

    /// Adds a new, empty extension record of `rs`'s file (allocated now; its bit is freed by
    /// the caller if the change is not committed). Returns its number.
    func addExtensionRecord(_ rs: inout FileRecords) throws -> UInt64 {
        let (n, seq) = try allocateRecord()
        var b = emptyRecord(n, sequence: seq, inUse: true)
        b.put64(0x20, MFTRef.make(rs.base, rs.eds[rs.base]!.sequence))
        rs.eds[n] = RecordEditor(MFTRecord(number: n, bytes: b))
        rs.extensions.append(n)
        rs.newRecords.insert(n)
        return n
    }

    /// Moves the largest resident attribute that may live in an extension record (see
    /// `movableResident`) out of the base record `record`, into an extension record with room
    /// (or a new one). The extension record is written before the base record that lists it
    /// (`commitRecords`); the list keeps `reserve` bytes free in the base record or moves to
    /// clusters. With `names` it is the largest $FILE_NAME instead (the last one stays). Returns
    /// false when nothing is left to move.
    private func moveResidentAttributeOut(_ record: UInt64, reserve: Int, names: Bool = false) throws -> Bool {
        var rs = try loadRecords(record)
        var base = rs.eds[record]!
        let candidates = names ? base.attributeHeaders().filter { $0.type == AttrType.fileName.rawValue && !$0.nonResident }
                               : movableResident(base)
        if names, candidates.count < 2 { return false }
        guard let h = candidates.max(by: { base.b.u32($0.offset + 4) < base.b.u32($1.offset + 4) }) else { return false }
        let length = Int(base.b.u32(h.offset + 4))
        var attr = Array(base.b[h.offset..<h.offset + length])
        // An extension record with room (keeping a little slack), else a new one.
        var allocated: UInt64?
        var target: UInt64
        if let t = rs.extensions.first(where: { rs.eds[$0]!.free >= length + 8 }) { target = t } else {
            target = try addExtensionRecord(&rs)
            allocated = target
        }
        var committed = false
        do {
            var ext = rs.eds[target]!
            attr.put16(14, ext.nextInstance())
            try ext.insert(attr)
            rs.eds[target] = ext
            try base.remove(at: h.offset)
            rs.eds[record] = base
            try commitRecords(&rs, baseReserve: reserve)
            committed = true
        } catch {
            if !committed, let n = allocated { try? freeRecordBit(n) }
            throw error
        }
        return true
    }
}
