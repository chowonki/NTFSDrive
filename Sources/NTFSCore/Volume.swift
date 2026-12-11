import Foundation

/// Well-known MFT record numbers.
public enum MFTRef {
    public static let mft: UInt64 = 0
    public static let mftMirr: UInt64 = 1
    public static let logFile: UInt64 = 2
    public static let volume: UInt64 = 3
    public static let attrDef: UInt64 = 4
    public static let root: UInt64 = 5
    public static let bitmap: UInt64 = 6
    public static let boot: UInt64 = 7
    public static let badClus: UInt64 = 8
    public static let secure: UInt64 = 9
    public static let upCase: UInt64 = 10
    public static let extend: UInt64 = 11
    public static let firstUser: UInt64 = 24    // records 12…23 are reserved, 16…23 for $MFT extents

    public static func record(_ ref: UInt64) -> UInt64 { ref & 0x0000_FFFF_FFFF_FFFF }
    public static func sequence(_ ref: UInt64) -> UInt16 { UInt16(ref >> 48) }
    public static func make(_ record: UInt64, _ seq: UInt16) -> UInt64 { record | UInt64(seq) << 48 }
}

/// A file (MFT base record) with all of its attributes loaded.
public struct NTFSFile {
    public let record: UInt64
    public let sequence: UInt16
    public let linkCount: UInt16
    public let isDirectory: Bool
    public var attributes: [Attribute]
    public let hasAttributeList: Bool
    /// Extension records (from the attribute list).
    public let extensionRecords: [UInt64]

    public var reference: UInt64 { MFTRef.make(record, sequence) }

    public func attribute(_ type: AttrType, name: [UInt16] = []) -> Attribute? {
        attributes.first { $0.type == type.rawValue && $0.name == name }
    }
    public var data: Attribute? { attribute(.data) }
    public var fileNames: [FileNameAttr] {
        attributes.filter { $0.type == AttrType.fileName.rawValue }.compactMap { FileNameAttr($0.value) }
    }
    /// The name to show: Win32 / POSIX names win over the 8.3 DOS name.
    public var primaryName: FileNameAttr? {
        let names = fileNames
        return names.first { $0.namespace != 2 } ?? names.first
    }
    public var standardInfo: [UInt8]? { attribute(.standardInformation)?.value }

    // A damaged (too short) $STANDARD_INFORMATION reads as zeros rather than out of bounds.
    public var created: UInt64 { standardInfo.flatMap { $0.count >= 0x08 ? $0.u64(0) : nil } ?? 0 }
    public var modified: UInt64 { standardInfo.flatMap { $0.count >= 0x10 ? $0.u64(8) : nil } ?? 0 }
    public var changed: UInt64 { standardInfo.flatMap { $0.count >= 0x18 ? $0.u64(0x10) : nil } ?? 0 }
    public var accessed: UInt64 { standardInfo.flatMap { $0.count >= 0x20 ? $0.u64(0x18) : nil } ?? 0 }
    public var fileAttributes: UInt32 { standardInfo.flatMap { $0.count >= 0x24 ? $0.u32(0x20) : nil } ?? 0 }
    public var size: UInt64 { isDirectory ? 0 : (data?.size ?? 0) }
    public var allocatedSize: UInt64 {
        guard let d = data else { return 0 }
        guard d.nonResident else { return UInt64((d.value.count + 7) / 8 * 8) }
        // The size on disk of a sparse file leaves out its holes (as Windows reports it).
        // A WOF-compressed file occupies its compressed stream.
        if let w = d.wof {
            let s = w.stream
            return s.nonResident ? UInt64(s.allocatedClusters) * UInt64(clusterSize) : UInt64((s.value.count + 7) / 8 * 8)
        }
        if d.isSparse || d.isCompressed, clusterSize > 0 { return UInt64(d.allocatedClusters) * UInt64(clusterSize) }
        return d.allocatedSize
    }
    /// The volume's cluster size (0 when the file was not loaded through a volume).
    var clusterSize: Int = 0
    /// The tag of a non-resident $REPARSE_POINT, read when the file was loaded.
    var nonResidentReparseTag: UInt32? = nil

    /// The file's reparse tag (nil without a $REPARSE_POINT). Reparse data that can't be read
    /// (damaged, too short) gives 0: an unknown tag, so the file is treated as a placeholder
    /// (unreadable data, no stream changes) rather than as an ordinary file.
    public var reparseTag: UInt32? {
        guard let r = attribute(.reparsePoint) else { return nil }
        if r.nonResident { return nonResidentReparseTag ?? 0 }
        return r.value.count >= 4 ? r.value.u32(0) : 0
    }
}

/// A directory entry from an $I30 index.
public struct DirEntry {
    public let reference: UInt64
    public let fileName: FileNameAttr
    public var record: UInt64 { MFTRef.record(reference) }
    /// The name as macOS sees it (Windows-safe stand-ins mapped back, see `NTFSNames`).
    public var name: String { NTFSNames.displayName(fileName.name) }
    public var isDirectory: Bool { fileName.fileAttributes & FileAttr.directory != 0 }
}

public final class NTFSVolume {
    public let dev: AlignedDevice
    public let boot: BootSector
    public var clusterSize: Int { boot.clusterSize }
    public var recordSize: Int { boot.mftRecordSize }
    var mftData: Attribute!
    var upcase: [UInt16] = []
    public internal(set) var volumeName = ""
    public private(set) var ntfsVersion: (UInt8, UInt8) = (0, 0)
    public internal(set) var volumeFlags: UInt16 = 0
    var writing = false
    /// The WOF chunks decompressed last (WOF.swift).
    var wofCache: [WOFCachedChunk] = []
    var logReset = false
    /// Whether $Volume's record is written with the session mark (Writer.swift): set while a
    /// session of this object has the dirty flag set.
    var sessionMark = false
    var allocHint: Int64 = 0
    var mirrorCountStore: Int?
    /// Directory entries whose duplicated sizes/times must be refreshed: dir record → child records.
    var pendingDirUpdates: Set<UInt64> = []
    /// Files unlinked while still open: nameless but kept until `releaseOrphan`.
    var orphans: Set<UInt64> = []
    let lock = NSRecursiveLock()
    /// Creates files the way NTFS Drive 1.0.x did: each new record gets its own copy of the
    /// parent's security descriptor instead of a $Secure id. Only for testing how such files
    /// are handled.
    public var legacyInlineSecurity = false
    private var recordCache: [UInt64: MFTRecord] = [:]
    private var recordCacheOrder: [UInt64] = []

    public init(device: BlockDevice) throws {
        dev = AlignedDevice(device)
        boot = try BootSector(try dev.read(at: 0, count: 512))
        guard boot.totalSectors * UInt64(boot.bytesPerSector) <= device.size + UInt64(boot.bytesPerSector) else {
            throw NTFSError.corrupt("volume larger than device")
        }
        // Bootstrap: $MFT's own record sits at the start of the MFT.
        var mftBytes = try dev.read(at: boot.mftLCN * UInt64(clusterSize), count: recordSize)
        try Fixup.apply(&mftBytes)
        let rec0 = MFTRecord(number: 0, bytes: mftBytes)
        guard rec0.isValid else { throw NTFSError.corrupt("$MFT record") }
        let frags = try rec0.attributes().filter { $0.type == AttrType.data.rawValue && $0.name.isEmpty }
        guard !frags.isEmpty, frags.allSatisfy(\.nonResident) else { throw NTFSError.corrupt("$MFT has no data") }
        mftData = Self.merge(frags)
        try validate(mftData)
        // A large MFT keeps the rest of its runlist in extension records (via $ATTRIBUTE_LIST).
        let mftFile = try file(0)
        if let d = mftFile.data { mftData = d }
        try loadUpcase()
        try loadVolumeInfo()
        // New data goes after the MFT zone (kept free for $MFT to grow into).
        allocHint = Int64(mftZone().upperBound) % Int64(max(boot.totalClusters, 1))
    }

    // MARK: Records

    func readRecord(_ n: UInt64) throws -> MFTRecord {
        lock.lock(); defer { lock.unlock() }
        if let r = recordCache[n] { return r }
        let (byteOfs, overflow) = n.multipliedReportingOverflow(by: UInt64(recordSize))
        guard !overflow, byteOfs + UInt64(recordSize) <= mftData.dataSize else { throw NTFSError.notFound }
        var b = try readNonResident(mftData, offset: byteOfs, count: recordSize)
        guard Array(b[0..<4]) == Array("FILE".utf8) else {
            if b.allSatisfy({ $0 == 0 }) || Array(b[0..<4]) == Array("BAAD".utf8) { throw NTFSError.notFound }
            throw NTFSError.corrupt("record \(n) has no FILE signature")
        }
        try Fixup.apply(&b)
        let r = MFTRecord(number: n, bytes: b)
        // The header fields every parser and editor relies on.
        guard r.bytesAllocated <= b.count, r.bytesInUse <= r.bytesAllocated, r.attrsOffset >= 0x18,
              r.attrsOffset + 8 <= r.bytesInUse else {
            throw NTFSError.corrupt("record \(n) header")
        }
        recordCache[n] = r
        recordCacheOrder.append(n)
        if recordCacheOrder.count > 4096 {
            for old in recordCacheOrder.prefix(1024) { recordCache[old] = nil }
            recordCacheOrder.removeFirst(1024)
        }
        return r
    }

    func invalidateRecord(_ n: UInt64) {
        lock.lock(); defer { lock.unlock() }
        recordCache[n] = nil
    }

    func clearRecordCache() {
        lock.lock(); defer { lock.unlock() }
        recordCache = [:]
        recordCacheOrder = []
    }

    func cacheRecord(_ r: MFTRecord) {
        lock.lock(); defer { lock.unlock() }
        if recordCache[r.number] == nil { recordCacheOrder.append(r.number) }
        recordCache[r.number] = r
    }

    public func file(_ n: UInt64) throws -> NTFSFile {
        lock.lock(); defer { lock.unlock() }
        let base = try readRecord(n)
        guard base.inUse, !base.isExtension else { throw NTFSError.notFound }
        var recs = try base.attributes()
        var extensions: [UInt64] = []
        let listRec = recs.first { $0.type == AttrType.attributeList.rawValue }
        if let listRec {
            let list: [UInt8]
            if listRec.nonResident {
                let a = Self.merge([listRec])
                try validate(a)
                // Windows keeps attribute lists far below this; a bigger size is damage.
                guard a.dataSize <= 1 << 20 else { throw NTFSError.corrupt("attribute list size in record \(n)") }
                list = try readNonResident(a, offset: 0, count: Int(a.dataSize))
            } else {
                list = listRec.value
            }
            var seen: Set<UInt64> = [n]
            var p = 0
            while p + 0x1A <= list.count {
                let len = Int(list.u16(p + 4))
                guard len >= 0x1A, p + len <= list.count else { break }
                let rec = MFTRef.record(list.u64(p + 0x10))
                if !seen.contains(rec) {
                    seen.insert(rec)
                    extensions.append(rec)
                    let er = try readRecord(rec)
                    if er.inUse, er.isExtension, er.baseRecord == n { recs += try er.attributes() }
                }
                p += len
            }
        }
        // Merge fragments by (type, name).
        var groups: [[AttrRecord]] = []
        for r in recs where r.type != AttrType.attributeList.rawValue {
            if let i = groups.firstIndex(where: { $0[0].type == r.type && $0[0].name == r.name && $0[0].nonResident && r.nonResident }) {
                groups[i].append(r)
            } else {
                groups.append([r])
            }
        }
        for g in groups where g.count > 1 { try checkFragmentChain(g, record: n) }
        var attrs = groups.map { Self.merge($0) }
        if let listRec { attrs.append(Self.merge([listRec])) }
        for i in attrs.indices { attrs[i].owner = n }
        for a in attrs {
            try validate(a)
            try validateSizes(a, record: n)
        }
        var f = NTFSFile(record: n, sequence: base.sequence, linkCount: base.linkCount, isDirectory: base.isDirectory,
                         attributes: attrs, hasAttributeList: listRec != nil, extensionRecords: extensions)
        f.clusterSize = clusterSize
        if let r = f.attribute(.reparsePoint), r.nonResident {
            // Placeholders (cloud files, WOF …) may keep their reparse data out of the record.
            if let b = try? read(r, offset: 0, count: 4), b.count == 4 { f.nonResidentReparseTag = b.u32(0) }
        }
        if !f.isDirectory, let tag = f.reparseTag,
           let i = f.attributes.firstIndex(where: { $0.type == AttrType.data.rawValue && $0.name.isEmpty }) {
            if tag == ReparseTag.wof {
                // Compressed by the Windows Overlay Filter: read through its compressed stream.
                // One this engine can't read (damaged, data in a WIM file) stays unreadable.
                do { f.attributes[i].wof = try wofSource(f) }
                catch { f.attributes[i].unavailableReason = Self.wofReason(tag, "\(error)") }
            } else if let why = Self.placeholderReason(tag: tag, file: f, clusterSize: clusterSize) {
                f.attributes[i].unavailableReason = why
            }
        }
        return f
    }

    /// Rejects runlists and sizes that point outside the volume or would overflow byte
    /// arithmetic, so code mapping VCNs to disk offsets can rely on plain arithmetic.
    func validate(_ a: Attribute) throws {
        guard a.nonResident else { return }
        let what = "attribute 0x\(String(a.type, radix: 16))"
        let limit = UInt64(Int64.max)
        guard a.allocatedSize <= limit, a.dataSize <= limit, a.initializedSize <= limit else {
            throw NTFSError.corrupt("\(what) size")
        }
        let maxVCN = Int64.max / Int64(clusterSize)
        let total = Int64(boot.totalClusters)
        for r in a.runs {
            guard r.vcn >= 0, r.length > 0, r.vcn <= maxVCN - r.length else { throw NTFSError.corrupt("\(what) VCN range") }
            if let lcn = r.lcn, lcn < 0 || lcn > total - r.length {
                throw NTFSError.corrupt("\(what) clusters \(lcn)+\(r.length) outside the volume")
            }
        }
    }

    /// The fragments of a non-resident attribute split over several attribute records must
    /// chain: the first starts at VCN 0, each next one starts right after the previous one, and
    /// each one's runs cover exactly its VCN range. Overlapping or repeated fragments would
    /// otherwise merge into a runlist that maps the same VCNs more than once.
    func checkFragmentChain(_ frags: [AttrRecord], record n: UInt64) throws {
        let what = "attribute 0x\(String(frags[0].type, radix: 16)) in record \(n)"
        var next: Int64 = 0
        for f in frags.sorted(by: { $0.lowestVCN < $1.lowestVCN }) {
            guard f.lowestVCN == next else { throw NTFSError.corrupt("\(what): fragment at VCN \(f.lowestVCN), expected \(next)") }
            var covered: Int64 = 0
            for r in f.runs {
                let (sum, overflow) = covered.addingReportingOverflow(r.length)
                guard !overflow else { throw NTFSError.corrupt("\(what): runs overflow") }
                covered = sum
            }
            let (span, o1) = f.highestVCN.subtractingReportingOverflow(f.lowestVCN)
            let (count, o2) = span.addingReportingOverflow(1)
            guard !o1, !o2, count == covered else { throw NTFSError.corrupt("\(what): fragment runs don't cover its VCNs") }
            let (end, o3) = f.highestVCN.addingReportingOverflow(1)
            guard !o3 else { throw NTFSError.corrupt("\(what): VCN range") }
            next = end
        }
    }

    /// A non-resident attribute's sizes must agree with each other and with its runs: data
    /// and initialized size within the allocation, and the allocation within what the runs map
    /// (compressed attributes excepted). Code that sizes buffers from them (index bitmaps,
    /// attribute lists) relies on that.
    func validateSizes(_ a: Attribute, record n: UInt64) throws {
        guard a.nonResident else { return }
        let what = "attribute 0x\(String(a.type, radix: 16)) in record \(n)"
        guard a.dataSize <= a.allocatedSize, a.initializedSize <= a.allocatedSize else {
            throw NTFSError.corrupt("\(what): sizes \(a.dataSize)/\(a.initializedSize) exceed allocation \(a.allocatedSize)")
        }
        if !a.isCompressed {
            // Validated runs end below Int64.max bytes, so this can't overflow.
            let mapped = UInt64(a.runs.map { $0.vcn + $0.length }.max() ?? 0) * UInt64(clusterSize)
            guard a.allocatedSize <= mapped else { throw NTFSError.corrupt("\(what): allocation \(a.allocatedSize) beyond its runs") }
        }
    }

    static func wofReason(_ tag: UInt32, _ why: String) -> String {
        "Windows-compressed file (WOF/CompactOS, reparse tag \(String(format: "0x%08X", tag))) that can't be read: \(why)"
    }

    /// Why a file's unnamed $DATA does not hold its contents, judged by its reparse tag (nil:
    /// the data is the file's own). Deduplicated, HSM/tiered and not yet downloaded cloud files
    /// keep a sparse or empty stand-in there; returning it would hand out zeros as if they were
    /// the file. (WOF-compressed files keep one too; `file(_:)` sets those up to be read from
    /// their compressed stream instead.)
    static func placeholderReason(tag: UInt32, file f: NTFSFile, clusterSize: Int) -> String? {
        let hex = String(format: "0x%08X", tag)
        // Name surrogates (symbolic links, junctions) have no data of their own.
        if tag & 0x2000_0000 != 0 { return nil }
        // Cloud Files (OneDrive …): readable once fully downloaded ("hydrated").
        if tag & 0xFFFF_0FFF == 0x9000_001A {
            guard let d = f.data else { return nil }
            let recall: UInt32 = 0x1000 | 0x4_0000 | 0x40_0000   // OFFLINE, RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS
            var dehydrated = f.fileAttributes & recall != 0
            if d.nonResident {
                let cs = UInt64(clusterSize)
                // Validated runs end below Int64.max bytes, so these products can't overflow.
                let holes = d.runs.contains { $0.lcn == nil && UInt64($0.vcn) * cs < d.dataSize }
                let mappedEnd = d.runs.map { UInt64($0.vcn + $0.length) * cs }.max() ?? 0
                dehydrated = dehydrated || holes || mappedEnd < d.dataSize || d.initializedSize < d.dataSize
            }
            return dehydrated ? "cloud file that is not downloaded (reparse tag \(hex))" : nil
        }
        switch tag {
        case ReparseTag.wof: return wofReason(tag, "not set up for reading")
        case 0x8000_0013: return "deduplicated file (reparse tag \(hex)); its data is in the dedup chunk store"
        default: return "file whose data is stored outside this volume (reparse tag \(hex))"
        }
    }

    static func merge(_ frags: [AttrRecord]) -> Attribute {
        let sorted = frags.sorted { $0.lowestVCN < $1.lowestVCN }
        let first = sorted[0]
        return Attribute(type: first.type, name: first.name, nonResident: first.nonResident, flags: first.flags,
                         value: first.value, compressionUnit: first.compressionUnit,
                         allocatedSize: first.allocatedSize, dataSize: first.dataSize,
                         initializedSize: first.initializedSize, runs: sorted.flatMap(\.runs), fragments: sorted)
    }

    // MARK: Reading attribute data

    /// Disk byte ranges for `count` bytes at `offset` of a non-resident attribute (nil = sparse).
    func extents(_ a: Attribute, offset: UInt64, count: Int) -> [(disk: UInt64?, length: Int)] {
        var out: [(UInt64?, Int)] = []
        let cs = UInt64(clusterSize)
        var pos = offset
        let end = offset + UInt64(count)
        var ri = 0
        while pos < end {
            let vcn = Int64(pos / cs)
            while ri < a.runs.count, a.runs[ri].vcn + a.runs[ri].length <= vcn { ri += 1 }
            let inCluster = pos % cs
            if ri >= a.runs.count || a.runs[ri].vcn > vcn {
                // Not mapped (beyond the runlist or a hole): reads as zeros.
                let next = ri < a.runs.count ? UInt64(a.runs[ri].vcn) * cs : end
                let n = Int(min(end, max(next, pos + 1)) - pos)
                out.append((nil, n)); pos += UInt64(n); continue
            }
            let r = a.runs[ri]
            let runEnd = UInt64(r.vcn + r.length) * cs
            let n = Int(min(end, runEnd) - pos)
            if let lcn = r.lcn {
                out.append((UInt64(lcn + (vcn - r.vcn)) * cs + inCluster, n))
            } else {
                out.append((nil, n))
            }
            pos += UInt64(n)
        }
        // Coalesce adjacent extents.
        var merged: [(disk: UInt64?, length: Int)] = []
        for e in out {
            if let last = merged.last,
               (last.disk == nil && e.0 == nil) || (last.disk != nil && e.0 != nil && last.disk! + UInt64(last.length) == e.0!) {
                merged[merged.count - 1].length += e.1
            } else {
                merged.append((e.0, e.1))
            }
        }
        return merged
    }

    func readNonResident(_ a: Attribute, offset: UInt64, count: Int) throws -> [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(count)
        for e in extents(a, offset: offset, count: count) {
            if let d = e.disk { out += try dev.read(at: d, count: e.length) }
            else { out += [UInt8](repeating: 0, count: e.length) }
        }
        return out
    }

    /// Reads up to `count` bytes of an attribute's value at `offset` (short at end of data).
    public func read(_ a: Attribute, offset: UInt64, count: Int) throws -> [UInt8] {
        let size = a.size
        guard offset < size, count > 0 else { return [] }
        if let why = a.unavailableReason { throw NTFSError.io(why) }
        let n = Int(min(UInt64(count), size - offset))
        if let w = a.wof { return try readWOF(a, w, offset: offset, count: n) }
        if !a.nonResident { return Array(a.value[Int(offset)..<Int(offset) + n]) }
        if a.isEncrypted { throw NTFSError.unsupported("encrypted file (EFS)") }
        if a.isCompressed && a.compressionUnit > 0 { return try readCompressed(a, offset: offset, count: n) }
        // Bytes past the initialized size read as zeros.
        let initEnd = a.initializedSize
        if offset >= initEnd { return [UInt8](repeating: 0, count: n) }
        let real = Int(min(UInt64(n), initEnd - offset))
        var out = try readNonResident(a, offset: offset, count: real)
        if real < n { out += [UInt8](repeating: 0, count: n - real) }
        return out
    }

    private func readCompressed(_ a: Attribute, offset: UInt64, count: Int) throws -> [UInt8] {
        // Windows uses 16-cluster units; anything far off that is damage.
        guard a.compressionUnit <= 8, (1 << a.compressionUnit) * clusterSize <= 16 << 20 else {
            throw NTFSError.corrupt("compression unit \(a.compressionUnit)")
        }
        let unitBytes = (1 << a.compressionUnit) * clusterSize
        var out = [UInt8]()
        out.reserveCapacity(count)
        var pos = offset
        let end = offset + UInt64(count)
        // Bytes past the initialized size read as zeros, whatever the clusters hold.
        let initEnd = min(end, max(offset, a.initializedSize))
        while pos < initEnd {
            let unit = pos / UInt64(unitBytes)
            let unitStart = unit * UInt64(unitBytes)
            let unitData = try compressedUnitData(a, unit: Int64(unit))
            let from = Int(pos - unitStart)
            let take = min(unitBytes - from, Int(initEnd - pos))
            out += unitData[from..<from + take]
            pos += UInt64(take)
        }
        if out.count < count { out += [UInt8](repeating: 0, count: count - out.count) }
        return out
    }

    // MARK: Volume metadata

    private func loadUpcase() throws {
        let f = try file(MFTRef.upCase)
        guard let d = f.data else { throw NTFSError.corrupt("$UpCase") }
        // 65536 UTF-16 units; anything past that is ignored.
        let b = try read(d, offset: 0, count: Int(min(d.size, 2 * 65536)))
        upcase = (0..<(b.count / 2)).map { b.u16(2 * $0) }
        if upcase.count < 65536 { upcase += (upcase.count..<65536).map { UInt16($0) } }
    }

    private func loadVolumeInfo() throws {
        let f = try file(MFTRef.volume)
        if let n = f.attribute(.volumeName) { volumeName = String(utf16Units: n.value.utf16(0, count: n.value.count / 2)) }
        if let i = f.attribute(.volumeInformation), i.value.count >= 12 {
            ntfsVersion = (i.value[8], i.value[9])
            volumeFlags = i.value.u16(10)
        }
    }

    public var isDirty: Bool { volumeFlags & 0x0001 != 0 }

    // MARK: Names

    func up(_ c: UInt16) -> UInt16 { upcase[Int(c)] }

    /// NTFS filename collation: case-insensitive (via $UpCase), then case-sensitive.
    func compareNames(_ a: [UInt16], _ b: [UInt16]) -> Int {
        let n = min(a.count, b.count)
        for i in 0..<n {
            let x = up(a[i]), y = up(b[i])
            if x != y { return x < y ? -1 : 1 }
        }
        if a.count != b.count { return a.count < b.count ? -1 : 1 }
        for i in 0..<n where a[i] != b[i] { return a[i] < b[i] ? -1 : 1 }
        return 0
    }

    func namesEqualIgnoringCase(_ a: [UInt16], _ b: [UInt16]) -> Bool {
        guard a.count == b.count else { return false }
        for i in 0..<a.count where up(a[i]) != up(b[i]) { return false }
        return true
    }

    // MARK: Statistics

    public func freeClusters() throws -> UInt64 {
        let bm = try bitmap()
        var used: UInt64 = 0
        let total = Int(boot.totalClusters)
        let fullBytes = total / 8
        for i in 0..<fullBytes { used += UInt64(bm[i].nonzeroBitCount) }
        for c in (fullBytes * 8)..<total where bm[c / 8] & (1 << (c % 8)) != 0 { used += 1 }
        return boot.totalClusters - used
    }

    var bitmapCache: [UInt8]?

    func bitmap() throws -> [UInt8] {
        lock.lock(); defer { lock.unlock() }
        if let b = bitmapCache { return b }
        let f = try file(MFTRef.bitmap)
        guard let d = f.data else { throw NTFSError.corrupt("$Bitmap") }
        // One bit per cluster; a shorter $Bitmap would leave clusters without a bit.
        let need = Int((boot.totalClusters + 7) / 8)
        guard d.size >= UInt64(need) else { throw NTFSError.corrupt("$Bitmap is \(d.size) bytes, needs \(need)") }
        let b = try read(d, offset: 0, count: need)
        guard b.count == need else { throw NTFSError.corrupt("$Bitmap") }
        bitmapCache = b
        return b
    }
}
