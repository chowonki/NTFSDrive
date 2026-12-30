import Foundation

/// Extended attributes, stored as named $DATA streams (alternate data streams) of the file, so
/// macOS keeps them on the file instead of writing "._name" AppleDouble files next to it.
///
/// Naming, as Windows Services for Macintosh and Samba (vfs_fruit) store Mac metadata:
///   com.apple.ResourceFork → stream "AFP_Resource" (the fork's bytes)
///   com.apple.FinderInfo   → stream "AFP_AfpInfo" (a 60-byte AfpInfo record with the 32 bytes of
///                            Finder info at offset 16)
///   any other name         → a stream of that name, stored like file names (NFC; characters
///                            Windows refuses in names, such as ':' in "com.apple.metadata:…",
///                            as their SFM stand-ins, see `NTFSNames`)
/// Listing shows every named stream the same way back, so streams Windows put on a file (such as
/// "Zone.Identifier") are visible and copyable as extended attributes, and removable. Streams that
/// can't be handed over as an extended attribute are left out of the listing: encrypted ones and
/// ones larger than `MacXattr.maxSize`. Stream names compare case-insensitively on NTFS, so two
/// attributes differing only in case are the same attribute here.
///
/// One stream is not an extended attribute: an empty stream named "MacExecutable" marks a file
/// as executable (see `setMacMode`). It is not listed or read as an attribute and can't be
/// removed as one; setting an attribute of that name marks the file (a copy from a file system
/// that shows the stream as an attribute then carries the permission instead of failing).
public enum MacXattr {
    static let executableStream: [UInt16] = Array("MacExecutable".utf16)
    static func isExecutableMarker(_ stream: [UInt16]) -> Bool {
        String(utf16Units: stream).uppercased() == "MACEXECUTABLE"
    }
    public static let finderInfo = "com.apple.FinderInfo"
    public static let resourceFork = "com.apple.ResourceFork"
    static let afpInfoStream: [UInt16] = Array("AFP_AfpInfo".utf16)
    static let afpResourceStream: [UInt16] = Array("AFP_Resource".utf16)
    /// Largest attribute value accepted or listed (a whole value travels in one message).
    public static let maxSize = 16 << 20
    /// Values up to this size stay in the file record when there is room.
    static let maxResident = 256

    /// Where set/replace may act.
    public enum Policy { case any, create, replace }

    /// The stream name for an extended attribute name.
    public static func streamName(_ xattr: String) throws -> [UInt16] {
        if xattr == finderInfo { return afpInfoStream }
        if xattr == resourceFork { return afpResourceStream }
        guard !xattr.isEmpty, !xattr.utf16.contains(0) else { throw NTFSError.invalidArgument("attribute name") }
        let u = NTFSNames.storedUnits(xattr)
        guard u.count <= 255 else { throw NTFSError.nameTooLong }
        // The SFM streams are reserved for the two Mac attributes above.
        let upper = String(utf16Units: u).uppercased()
        if upper == "AFP_AFPINFO" || upper == "AFP_RESOURCE" || isExecutableMarker(u) {
            throw NTFSError.invalidArgument("reserved attribute name")
        }
        return u
    }

    /// The extended attribute name for a stream name.
    public static func xattrName(_ stream: [UInt16]) -> String {
        let upper = String(utf16Units: stream).uppercased()
        if upper == "AFP_AFPINFO" { return finderInfo }
        if upper == "AFP_RESOURCE" { return resourceFork }
        return NTFSNames.displayName(stream)
    }

    /// A 60-byte AfpInfo holding `info` as its Finder info (other fields kept from `old`).
    static func afpInfo(finderInfo info: [UInt8], old: [UInt8]?) -> [UInt8] {
        var v: [UInt8]
        if let o = old, o.count >= 60, o.u32(0) == 0x0050_4641 { v = Array(o[0..<60]) } else {
            v = [UInt8].zeros(60)
            v.put32(0, 0x0050_4641)          // "AFP\0"
            v.put32(4, 0x0001_0000)          // version 1.0
            v.put32(12, 0x8000_0000)         // backup time: never
        }
        v.replaceSubrange(16..<48, with: info)
        return v
    }

    /// The Finder info in an AfpInfo stream (nil when it isn't a valid AfpInfo).
    static func finderInfo(fromAfpInfo v: [UInt8]) -> [UInt8]? {
        guard v.count >= 48, v.u32(0) == 0x0050_4641 else { return nil }
        return Array(v[16..<48])
    }
}

extension NTFSVolume {
    // MARK: Streams

    /// The named $DATA streams of a file.
    public func namedStreams(_ f: NTFSFile) -> [Attribute] {
        f.attributes.filter { $0.type == AttrType.data.rawValue && !$0.name.isEmpty }
    }

    /// A named stream (names compare case-insensitively, as on Windows).
    func stream(_ f: NTFSFile, _ name: [UInt16]) -> Attribute? {
        namedStreams(f).first { namesEqualIgnoringCase($0.name, name) }
    }

    /// The stream an extended attribute name refers to, found the way file names are: the
    /// stored form first, then the other forms the name may have been stored in (as listed,
    /// NFD, with or without the Windows-safe stand-ins, a lone surrogate's stand-in), so every
    /// listed name reaches its own stream. The two SFM streams answer only to their Mac names.
    func xattrStream(_ f: NTFSFile, _ name: String) throws -> Attribute? {
        // The executable marker is no attribute: there is none of its name to read or remove.
        if NTFSNames.candidates(name).contains(where: MacXattr.isExecutableMarker) { return nil }
        let primary = try MacXattr.streamName(name)
        if let a = stream(f, primary) { return a }
        if name == MacXattr.finderInfo || name == MacXattr.resourceFork { return nil }
        for u in NTFSNames.candidates(name) where u != primary {
            let upper = String(utf16Units: u).uppercased()
            if upper == "AFP_AFPINFO" || upper == "AFP_RESOURCE" { continue }
            if let a = stream(f, u) { return a }
        }
        // As listed: the stream whose displayed name is exactly this one.
        return namedStreams(f).first { !MacXattr.isExecutableMarker($0.name) &&
            Array(MacXattr.xattrName($0.name).utf16) == Array(name.utf16) &&
            MacXattr.xattrName($0.name) != MacXattr.finderInfo && MacXattr.xattrName($0.name) != MacXattr.resourceFork }
    }

    /// Whether `a` is the stream holding the contents of a WOF-compressed file: it is the
    /// file's data, not an extended attribute (shown as one, copying the file would carry the
    /// compressed bytes along).
    func isWOFData(_ f: NTFSFile, _ a: Attribute) -> Bool {
        f.reparseTag == ReparseTag.wof && namesEqualIgnoringCase(a.name, Self.wofStreamName)
    }

    /// The whole value of a stream.
    func streamValue(_ a: Attribute) throws -> [UInt8] {
        guard a.size <= UInt64(MacXattr.maxSize) else { throw NTFSError.tooLarge("stream larger than \(MacXattr.maxSize) bytes") }
        if a.size == 0 { return [] }
        return try read(a, offset: 0, count: Int(a.size))
    }

    /// Files whose streams may be changed: user files and the root folder, not placeholders.
    private func checkStreamsWritable(_ f: NTFSFile) throws {
        if f.record < MFTRef.firstUser && f.record != MFTRef.root { throw NTFSError.readOnly("system file") }
        if let tag = f.reparseTag, !ReparseTag.isNameSurrogate(tag) {
            throw NTFSError.notPermitted("changing a Windows placeholder (reparse point)")
        }
    }

    /// Replaces (or creates) a named stream with `value`. The new value is written to fresh
    /// clusters (or kept in the record when small) before the record switches from the old
    /// attribute to the new one in one write; the old clusters are freed afterwards.
    func setStream(_ record: UInt64, sequence: UInt16?, name: [UInt16], value: [UInt8]) throws {
        let f = try file(record)
        if let s = sequence, f.sequence != s { throw NTFSError.notFound }
        try checkStreamsWritable(f)
        try beginWriting()
        let old = stream(f, name)
        let stored = old?.name ?? name

        // Room the old attribute leaves in the base record.
        func baseFree() throws -> Int {
            let ed = RecordEditor(try readRecord(record))
            let freed = ed.attributeHeaders().filter { $0.type == AttrType.data.rawValue && $0.name == stored }
                .reduce(0) { $0 + Int(ed.b.u32($1.offset + 4)) }
            return ed.free + freed
        }
        let resident = AttrEncode.resident(type: .data, name: stored, value: value, instance: 0)
        let keepFree = recordSize / 8
        let room = try baseFree() - keepFree
        let useResident = value.isEmpty || (value.count <= MacXattr.maxResident && resident.count <= room)
        var runs: [Run] = []
        let cs = clusterSize
        if !useResident {
            runs = try allocateClusters((value.count + cs - 1) / cs)
            var vcn: Int64 = 0
            for i in runs.indices { runs[i].vcn = vcn; vcn += runs[i].length }
        }
        do {
            var attr = resident
            if !useResident {
                let clusters = runs.reduce(Int64(0)) { $0 + $1.length }
                let padded = value + [UInt8].zeros(Int(clusters) * cs - value.count)
                var at = 0
                for r in runs {
                    let n = Int(r.length) * cs
                    try dev.write(at: UInt64(r.lcn!) * UInt64(cs), bytes: Array(padded[at..<at + n]))
                    at += n
                }
                attr = AttrEncode.nonResident(type: AttrType.data.rawValue, name: stored, runs: runs, lowestVCN: 0,
                                              highestVCN: clusters - 1, allocatedSize: UInt64(Int(clusters) * cs),
                                              dataSize: UInt64(value.count), initializedSize: UInt64(value.count), instance: 0)
            }
            try placeStream(record, name: stored, attr: attr)
        } catch {
            try? freeClusters(runs)
            throw error
        }
        if let o = old, o.nonResident { try? freeClusters(o.runs) }
        try touchChanged(record)
    }

    /// Puts the stream attribute `attr` in place of every record of stream `name`: in the
    /// base record, after making room there (`makeRoomInBase`) when it is full, else in an
    /// extension record (with an attribute list), as Windows does. Each try either commits or
    /// changes nothing.
    private func placeStream(_ record: UInt64, name: [UInt16], attr: [UInt8]) throws {
        func attempt(inBase: Bool) throws {
            var rs = try loadRecords(record)
            // The instance the stream had in each record: a stream rewritten in the same record
            // keeps it (as Windows does when it resizes a value), instead of using up a new number
            // on every change (macOS rewrites some attributes each time a file is opened).
            var oldInstance: [UInt64: UInt16] = [:]
            for n in [record] + rs.extensions {
                var ed = rs.eds[n]!
                for h in ed.attributeHeaders().reversed() where h.type == AttrType.data.rawValue && h.name == name {
                    if h.lowestVCN == 0 { oldInstance[n] = h.instance }
                    try ed.remove(at: h.offset)
                }
                rs.eds[n] = ed
            }
            var allocated: UInt64?
            var committed = false
            do {
                var a = attr
                let target: UInt64
                if inBase {
                    target = record
                } else if let t = rs.extensions.first(where: { rs.eds[$0]!.free >= attr.count + 8 }) {
                    target = t
                } else {
                    target = try addExtensionRecord(&rs)
                    allocated = target
                }
                var ed = rs.eds[target]!
                a.put16(14, oldInstance[target] ?? ed.nextInstance())
                // Not ENOTSUP: macOS would then store the attribute in a "._" file instead.
                try ed.insert(a)
                rs.eds[target] = ed
                try commitRecords(&rs)
                committed = true
            } catch {
                if !committed, let n = allocated { try? freeRecordBit(n) }
                throw error
            }
        }
        do { return try attempt(inBase: true) } catch NTFSError.noSpace {}
        // The base record is full: make room for the attribute (and its list entry).
        let base = RecordEditor(try readRecord(record))
        let inBase = base.attributeHeaders().filter { $0.type == AttrType.data.rawValue && $0.name == name }
            .reduce(0) { $0 + Int(base.b.u32($1.offset + 4)) }
        let entry = AttrListEntry.length(nameUnits: name.count)
        if try makeRoomInBase(record, bytes: attr.count + entry - inBase) {
            do { return try attempt(inBase: true) } catch NTFSError.noSpace {}
        }
        // Still no room (a long name, a big index root …): an extension record takes it; the
        // base record only needs room for the list, resident or (its header) non-resident.
        do { return try attempt(inBase: false) } catch NTFSError.noSpace {}
        if try makeRoomInBase(record, bytes: 0x18 + 0x60 + entry) {
            do { return try attempt(inBase: false) } catch NTFSError.noSpace {}
        }
        _ = try makeRoomInBase(record, bytes: 0x60)
        try attempt(inBase: false)
    }

    /// Removes a named stream (notFound when there is none).
    func removeStream(_ record: UInt64, sequence: UInt16?, name: [UInt16]) throws {
        let f = try file(record)
        if let s = sequence, f.sequence != s { throw NTFSError.notFound }
        guard let old = stream(f, name) else { throw NTFSError.notFound }
        try checkStreamsWritable(f)
        try beginWriting()
        var rs = try loadRecords(record)
        for n in [record] + rs.extensions {
            var ed = rs.eds[n]!
            for h in ed.attributeHeaders().reversed() where h.type == AttrType.data.rawValue && h.name == old.name {
                try ed.remove(at: h.offset)
            }
            rs.eds[n] = ed
        }
        try commitRecords(&rs)
        if old.nonResident { try? freeClusters(old.runs) }
        try touchChanged(record)
    }

    /// Sets the change time (an attribute changed), as the Mac expects after setxattr.
    private func touchChanged(_ record: UInt64) throws {
        try setTimes(record: record, changed: NTFSTime.now())
    }

    // MARK: Extended attributes

    /// The file as it is now, under the volume lock, for reads that go on to read clusters: a
    /// snapshot taken earlier may name clusters a later change freed and reused (nil when the
    /// record was freed or reused by another file since).
    func current(_ f: NTFSFile) -> NTFSFile? {
        guard let g = try? file(f.record), g.sequence == f.sequence else { return nil }
        return g
    }

    /// The extended attribute names of a file (see `MacXattr`). The file is read again under
    /// the volume lock (`f` may be an older snapshot).
    public func xattrNames(_ f: NTFSFile) -> [String] {
        lock.lock(); defer { lock.unlock() }
        guard let f = current(f) else { return [] }
        var out: [String] = []
        for a in namedStreams(f) where !a.isEncrypted && a.size <= UInt64(MacXattr.maxSize) {
            if isWOFData(f, a) || MacXattr.isExecutableMarker(a.name) { continue }
            let n = MacXattr.xattrName(a.name)
            if n == MacXattr.finderInfo {
                guard let v = try? streamValue(a), let info = MacXattr.finderInfo(fromAfpInfo: v), info.contains(where: { $0 != 0 }) else { continue }
            } else if n == MacXattr.resourceFork, a.size == 0 {
                continue
            }
            if !out.contains(n) { out.append(n) }
        }
        return out
    }

    /// The extended attribute names of file `record` (notFound when `sequence` no longer matches).
    public func xattrNames(record: UInt64, sequence: UInt16?) throws -> [String] {
        lock.lock(); defer { lock.unlock() }
        let f = try file(record)
        if let s = sequence, f.sequence != s { throw NTFSError.notFound }
        return xattrNames(f)
    }

    /// The value of an extended attribute of file `record` (nil when it has none of that name;
    /// notFound when `sequence` no longer matches).
    public func xattr(record: UInt64, sequence: UInt16?, name: String) throws -> [UInt8]? {
        lock.lock(); defer { lock.unlock() }
        let f = try file(record)
        if let s = sequence, f.sequence != s { throw NTFSError.notFound }
        return try xattr(f, name: name)
    }

    /// The value of an extended attribute (nil when the file has none of that name). The file
    /// is read again under the volume lock (`f` may be an older snapshot); notFound when its
    /// record was freed or reused since.
    public func xattr(_ f: NTFSFile, name: String) throws -> [UInt8]? {
        lock.lock(); defer { lock.unlock() }
        guard let f = current(f) else { throw NTFSError.notFound }
        guard let a = try xattrStream(f, name), !isWOFData(f, a) else { return nil }
        let v = try streamValue(a)
        if name == MacXattr.finderInfo {
            guard let info = MacXattr.finderInfo(fromAfpInfo: v), info.contains(where: { $0 != 0 }) else { return nil }
            return info
        }
        if name == MacXattr.resourceFork, v.isEmpty { return nil }
        return v
    }

    /// Sets an extended attribute. `.create` fails with `exists` when it is there, `.replace`
    /// with `notFound` when it isn't. Finder info must be 32 bytes; all zeros removes it.
    public func setXattr(record: UInt64, sequence: UInt16? = nil, name: String, value: [UInt8],
                         policy: MacXattr.Policy = .any) throws {
        lock.lock(); defer { lock.unlock() }
        // E2BIG, not ENOTSUP: on ENOTSUP macOS would store the value in a "._" file that
        // getxattr never reads.
        guard value.count <= MacXattr.maxSize else { throw NTFSError.tooLarge("attribute larger than \(MacXattr.maxSize) bytes") }
        let f = try file(record)
        if let s = sequence, f.sequence != s { throw NTFSError.notFound }
        if NTFSNames.candidates(name).contains(where: MacXattr.isExecutableMarker) {
            return try setMacExecutable(f, true)
        }
        let exists = try xattr(f, name: name) != nil
        if policy == .create && exists { throw NTFSError.exists }
        if policy == .replace && !exists { throw NTFSError.notFound }
        // An existing stream keeps its stored name (it may be stored in another form).
        let existing = try xattrStream(f, name)
        let sname = try existing?.name ?? MacXattr.streamName(name)
        var stored = value
        if name == MacXattr.finderInfo {
            guard value.count == 32 else { throw NTFSError.invalidArgument("Finder info must be 32 bytes") }
            if !value.contains(where: { $0 != 0 }) {
                if existing != nil { try removeStream(record, sequence: sequence, name: sname) }
                return
            }
            stored = MacXattr.afpInfo(finderInfo: value, old: try existing.map(streamValue))
        }
        try setStream(record, sequence: sequence, name: sname, value: stored)
    }

    /// Removes an extended attribute (notFound when there is none).
    public func removeXattr(record: UInt64, sequence: UInt16? = nil, name: String) throws {
        lock.lock(); defer { lock.unlock() }
        let f = try file(record)
        if let s = sequence, f.sequence != s { throw NTFSError.notFound }
        guard try xattr(f, name: name) != nil, let a = try xattrStream(f, name) else { throw NTFSError.notFound }
        try removeStream(record, sequence: sequence, name: a.name)
    }
}
