import Foundation

/// Symbolic links as Windows-compatible reparse points, and the volume's reparse point index
/// ($Extend\$Reparse:$R) that Windows keeps in step with them.
///
/// Format choice: a link NTFS Drive creates is an IO_REPARSE_TAG_SYMLINK (0xA000000C) reparse
/// point with SYMLINK_FLAG_RELATIVE, its target's '/' turned into '\'. Windows follows such a
/// link itself (Explorer, cmd, every program), which the WSL-only LX_SYMLINK (0xA000001D) tag
/// would not give. An absolute POSIX target ("/usr/lib") is stored the same way, as "\usr\lib":
/// for Windows that is a path from the root of the drive holding the link, which it accepts,
/// and reading it back gives "/usr/lib" again, so every target round-trips. Each path component
/// is stored the way file names are (NFC, characters Windows refuses mapped to their SFM
/// stand-ins, see `NTFSNames`), so Windows resolves a link to a file whose name holds ':' too;
/// a '\' inside a component becomes its stand-in and can't be confused with a separator.
/// A link whose target is a directory on this volume (when it is made) is a directory record,
/// as Windows' `mklink /D` makes it; Windows can't traverse a file-kind link to a directory.
///
/// Read as links: IO_REPARSE_TAG_SYMLINK (relative and absolute; an absolute Windows target
/// such as "C:\Users" reads as "C:/Users", which macOS can't follow but shows), junctions
/// (IO_REPARSE_TAG_MOUNT_POINT) and WSL links (IO_REPARSE_TAG_LX_SYMLINK, UTF-8 target).
public enum ReparseTag {
    public static let mountPoint: UInt32 = 0xA000_0003
    public static let symlink: UInt32 = 0xA000_000C
    public static let lxSymlink: UInt32 = 0xA000_001D

    /// Name surrogates (links, junctions) stand for another name; they own no data, so
    /// removing or replacing one only removes the link.
    public static func isNameSurrogate(_ tag: UInt32) -> Bool { tag & 0x2000_0000 != 0 }

    /// The tags shown on the Mac as symbolic links.
    public static func isLink(_ tag: UInt32) -> Bool { tag == symlink || tag == mountPoint || tag == lxSymlink }
}

/// SYMLINK_FLAG_RELATIVE.
private let symlinkRelative: UInt32 = 1
/// Longest target accepted (PATH_MAX, in UTF-8 bytes like macOS counts it).
private let maxLinkTarget = 1023

public enum SymlinkCodec {
    /// The stored (UTF-16) form of a POSIX target: components as file names are stored,
    /// separated by '\'. "." and ".." stay as they are.
    static func storedTarget(_ target: String) -> [UInt16] {
        var out: [UInt16] = []
        for (i, comp) in target.split(separator: "/", omittingEmptySubsequences: false).enumerated() {
            if i > 0 { out.append(0x5C) }
            if comp == "." || comp == ".." || comp.isEmpty { out += Array(comp.utf16) }
            else { out += NTFSNames.storedUnits(String(comp)) }
        }
        return out
    }

    /// The POSIX form of a stored target (inverse of `storedTarget`).
    static func posixTarget(_ units: [UInt16]) -> String {
        units.split(separator: 0x5C, omittingEmptySubsequences: false).map { comp -> String in
            let c = Array(comp)
            if c == [0x2E] || c == [0x2E, 0x2E] || c.isEmpty { return String(utf16Units: c) }
            return NTFSNames.displayName(c)
        }.joined(separator: "/")
    }

    /// The $REPARSE_POINT value for a link to `target`. Without `printName` the print name is
    /// left empty (Windows only displays it) so a longer target fits in the record.
    public static func encode(target: String, printName: Bool = true) -> [UInt8] {
        let sub = storedTarget(target)
        let print = printName ? sub : []
        var data = [UInt8].zeros(12 + 2 * (sub.count + print.count))
        data.put16(0, UInt16(2 * print.count))          // substitute name offset (after the print name)
        data.put16(2, UInt16(2 * sub.count))
        data.put16(4, 0)                                 // print name offset
        data.put16(6, UInt16(2 * print.count))
        data.put32(8, symlinkRelative)
        for (i, c) in (print + sub).enumerated() { data.put16(12 + 2 * i, c) }
        var v = [UInt8].zeros(8)
        v.put32(0, ReparseTag.symlink)
        v.put16(4, UInt16(data.count))
        return v + data
    }

    /// The POSIX target of a link's $REPARSE_POINT value (nil: not a link, or damaged).
    public static func decode(_ v: [UInt8]) -> String? {
        guard v.count >= 8 else { return nil }
        let tag = v.u32(0)
        let len = min(Int(v.u16(4)), v.count - 8)
        let data = Array(v[8..<8 + len])
        func name(_ base: Int, _ ofs: Int, _ bytes: Int) -> [UInt16]? {
            guard ofs % 2 == 0, bytes % 2 == 0, base + ofs + bytes <= data.count else { return nil }
            return data.utf16(base + ofs, count: bytes / 2)
        }
        switch tag {
        case ReparseTag.lxSymlink:
            // Version 2, then the target in UTF-8.
            guard data.count >= 4, data.u32(0) == 2 else { return nil }
            return String(decoding: data[4...], as: UTF8.self)
        case ReparseTag.symlink, ReparseTag.mountPoint:
            let base = tag == ReparseTag.symlink ? 12 : 8
            guard data.count >= base else { return nil }
            guard let sub = name(base, Int(data.u16(0)), Int(data.u16(2))),
                  let print = name(base, Int(data.u16(4)), Int(data.u16(6))) else { return nil }
            let relative = tag == ReparseTag.symlink && data.u32(8) & symlinkRelative != 0
            if relative { return posixTarget(sub) }
            // An absolute Windows path ("\??\C:\Users"): the print name ("C:\Users") if there is
            // one, else the substitute name without its NT prefix.
            var u = print.isEmpty ? sub : print
            let nt: [UInt16] = Array("\\??\\".utf16)
            if u.starts(with: nt) { u.removeFirst(nt.count) }
            return posixTarget(u)
        default:
            return nil
        }
    }
}

extension NTFSFile {
    /// The reparse tag when the file is a link shown as a symbolic link on the Mac.
    public var linkTag: UInt32? {
        guard let t = reparseTag, ReparseTag.isLink(t) else { return nil }
        return t
    }
}

extension DirEntry {
    /// Whether the index entry describes a link (Windows copies the reparse tag into it).
    public var isLink: Bool {
        fileName.fileAttributes & FileAttr.reparsePoint != 0 && ReparseTag.isLink(fileName.reparseTag)
    }
}

extension NTFSVolume {
    static let reparseIndexName: [UInt16] = Array("$R".utf16)

    // MARK: Links

    /// The target of a link (nil when the file is not one or its data is damaged).
    /// The file is read again under the volume lock (`f` may be an older snapshot whose reparse
    /// data clusters were freed since); notFound when its record was freed or reused.
    public func linkTarget(_ f: NTFSFile) throws -> String? {
        lock.lock(); defer { lock.unlock() }
        guard let f = current(f) else { throw NTFSError.notFound }
        guard f.linkTag != nil, let a = f.attribute(.reparsePoint) else { return nil }
        let v = a.nonResident ? try read(a, offset: 0, count: Int(min(a.size, 16 * 1024))) : a.value
        return SymlinkCodec.decode(v)
    }

    /// The target of link `record` (notFound when `sequence` no longer matches).
    public func linkTarget(record: UInt64, sequence: UInt16?) throws -> String? {
        lock.lock(); defer { lock.unlock() }
        let f = try file(record)
        if let s = sequence, f.sequence != s { throw NTFSError.notFound }
        return try linkTarget(f)
    }

    /// Creates a symbolic link `name` in a directory (see the type comment for the format).
    public func createSymlink(in dirRecord: UInt64, name: String, target: String) throws -> NTFSFile {
        lock.lock(); defer { lock.unlock() }
        guard !target.isEmpty, !target.utf16.contains(0) else { throw NTFSError.invalidArgument("empty link target") }
        guard target.utf8.count <= maxLinkTarget else { throw NTFSError.nameTooLong }
        // The index must be able to take the link before anything is created.
        _ = try reparseIndexFile()
        let isDir = linkTargetIsDirectory(from: dirRecord, target)
        let f = try create(in: dirRecord, name: name, directory: isDir)
        do {
            try attachLink(f, in: dirRecord, target: target)
        } catch {
            if let e = try? file(f.record), e.sequence == f.sequence, let fn = e.fileNames.first {
                try? remove(from: dirRecord, name: NTFSNames.displayName(fn.name), expect: f.reference)
            }
            throw error
        }
        return try file(f.record)
    }

    /// Whether a relative `target` names a directory on this volume, seen from `dir`. Targets
    /// that leave the volume (absolute ones), cross other links or don't exist count as files.
    func linkTargetIsDirectory(from dir: UInt64, _ target: String) -> Bool {
        guard !target.hasPrefix("/") else { return false }
        var cur = dir
        for comp in target.split(separator: "/") {
            if comp == "." { continue }
            if comp == ".." {
                if cur == MFTRef.root { continue }
                guard let f = try? file(cur), let parent = f.fileNames.first?.parentRecord else { return false }
                cur = parent
                continue
            }
            guard let d = try? file(cur), d.isDirectory, d.reparseTag == nil,
                  let e = try? lookup(d, name: String(comp)) else { return false }
            cur = e.record
        }
        guard let f = try? file(cur) else { return false }
        return f.isDirectory && f.reparseTag == nil
    }

    /// Turns a new, empty file or directory into a link: $REPARSE_POINT, the reparse flag in
    /// $STANDARD_INFORMATION and $FILE_NAME (with the tag, as Windows keeps it there and in the
    /// directory entry), then the $R entry.
    private func attachLink(_ f: NTFSFile, in dirRecord: UInt64, target: String) throws {
        var ed = RecordEditor(try readRecord(f.record))
        // The reparse data stays in the record when it fits (as Windows keeps links), else it
        // goes to clusters, with the print name either way (Windows allows reparse data up to
        // 16 KB, resident or not; a 1023-byte target needs about 4 KB).
        let full = SymlinkCodec.encode(target: target, printName: true)
        var clusters: [Run] = []
        if AttrEncode.resident(type: .reparsePoint, value: full, instance: 0).count <= ed.free {
            try ed.insert(AttrEncode.resident(type: .reparsePoint, value: full, instance: ed.nextInstance()))
        } else {
            guard full.count <= 16 * 1024 else { throw NTFSError.nameTooLong }
            let cs = clusterSize
            let count = (full.count + cs - 1) / cs
            clusters = try allocateClusters(count)
            var vcn: Int64 = 0
            for i in clusters.indices { clusters[i].vcn = vcn; vcn += clusters[i].length }
            do {
                // The clusters first: nothing refers to them until the record is written.
                let padded = full + [UInt8].zeros(count * cs - full.count)
                var at = 0
                for r in clusters {
                    let n = Int(r.length) * cs
                    try dev.write(at: UInt64(r.lcn!) * UInt64(cs), bytes: Array(padded[at..<at + n]))
                    at += n
                }
                let attr = AttrEncode.nonResident(type: AttrType.reparsePoint.rawValue, name: [], runs: clusters, lowestVCN: 0,
                                                  highestVCN: Int64(count) - 1, allocatedSize: UInt64(count * cs),
                                                  dataSize: UInt64(full.count), initializedSize: UInt64(full.count),
                                                  instance: ed.nextInstance())
                do { try ed.insert(attr) } catch NTFSError.noSpace { throw NTFSError.nameTooLong }
            } catch {
                try? freeClusters(clusters)
                throw error
            }
        }
        let fn: FileNameAttr
        do {
            fn = try markLink(&ed)
            // The $R entry before the link it lists: interrupted in between, an entry without
            // its link is left (harmless), never a link that $R doesn't list.
            try reparseIndexAdd(tag: ReparseTag.symlink, reference: f.reference)
            do { try writeRecord(ed.record) } catch {
                try? reparseIndexRemove(reference: f.reference, tag: ReparseTag.symlink)
                throw error
            }
        } catch {
            // The record was not written: the clusters belong to nothing. (Afterwards they are
            // the link's, freed with it if the steps below fail.)
            try? freeClusters(clusters)
            throw error
        }
        try indexUpdateKey(dir: dirRecord, reference: f.reference, fileName: fn)
    }

    /// Sets the reparse flags in $STANDARD_INFORMATION and $FILE_NAME (with the tag, as Windows
    /// keeps it there and in the directory entry); returns the new $FILE_NAME.
    private func markLink(_ ed: inout RecordEditor) throws -> FileNameAttr {
        guard let si = ed.find(AttrType.standardInformation.rawValue) else { throw NTFSError.corrupt("$STANDARD_INFORMATION") }
        let standard = try ed.residentValue(at: si)
        guard standard.count >= 0x24 else { throw NTFSError.corrupt("short $STANDARD_INFORMATION") }
        let attrs = standard.u32(0x20) | FileAttr.reparsePoint
        var a4 = [UInt8].zeros(4); a4.put32(0, attrs)
        try ed.patchResident(at: si, valueOffset: 0x20, a4)
        guard let fnAt = ed.find(AttrType.fileName.rawValue), var fn = FileNameAttr(try ed.residentValue(at: fnAt)) else {
            throw NTFSError.corrupt("$FILE_NAME")
        }
        fn.fileAttributes |= FileAttr.reparsePoint
        fn.reparseTag = ReparseTag.symlink
        try ed.setResidentValue(at: fnAt, fn.encoded())
        return fn
    }

    // MARK: The $R index

    /// $Extend\$Reparse, checked to be a file this code can update ($R in its base record).
    func reparseIndexFile() throws -> NTFSFile {
        guard let ext = try? file(MFTRef.extend), let e = try? lookup(ext, name: "$Reparse") else {
            throw NTFSError.unsupported("the volume has no reparse point index ($Extend\\$Reparse)")
        }
        let f = try file(e.record)
        guard let root = f.attribute(.indexRoot, name: Self.reparseIndexName), root.fragments.first?.record == f.record else {
            throw NTFSError.unsupported("unusual reparse point index")
        }
        return f
    }

    /// The $R key: tag, then the file reference.
    static func reparseKey(tag: UInt32, reference: UInt64) -> [UInt8] {
        var k = [UInt8].zeros(12)
        k.put32(0, tag)
        k.put64(4, reference)
        return k
    }

    func reparseIndexAdd(tag: UInt32, reference: UInt64) throws {
        let key = Self.reparseKey(tag: tag, reference: reference)
        let f = try reparseIndexFile()
        if try editReparseLeaf(f, key: key, adding: true) { return }
        try updateViewIndex(f.record, name: Self.reparseIndexName) { es in
            if es.contains(where: { $0.key == key }) { return }
            es.append(ViewKey(key: key, data: []))
        }
    }

    /// Remove the link's key. Fall back to a scan by reference if the tag is unavailable.
    func reparseIndexRemove(reference: UInt64, tag: UInt32?) throws {
        let f = try reparseIndexFile()
        if let tag, try editReparseLeaf(f, key: Self.reparseKey(tag: tag, reference: reference), adding: false) { return }
        try updateViewIndex(f.record, name: Self.reparseIndexName) { es in
            es.removeAll { $0.key.count == 12 && $0.key.u64(4) == reference }
        }
    }

    /// Update a single $R leaf when no separator or child pointer will change. A split, an
    /// empty leaf or a separator deletion still uses the copy-on-write tree builder below.
    private func editReparseLeaf(_ f: NTFSFile, key: [UInt8], adding: Bool) throws -> Bool {
        guard let info = try viewIndexInfo(f, name: Self.reparseIndexName), info.rootHasChildren,
              let allocation = info.allocation, info.root.value.u32(4) == 0x13 else { return false }
        var entries = info.rootEntries
        for _ in 0..<Self.maxIndexDepth {
            guard let pivot = entries.first(where: { $0.isLast || Self.compareULongs($0.key, key) >= 0 }),
                  let child = pivot.subnode else { throw NTFSError.corrupt("$Reparse:$R child") }
            if !pivot.isLast && pivot.key == key { return adding }
            let block = try readIndexBlock(info, vcn: child)
            if block.hasChildren { entries = block.entries; continue }

            let h = IndexBlock.headerOffset, start = block.entriesOffset
            var bytes = block.bytes
            let end = h + Int(bytes.u32(h + 4))
            let leaf = try Self.parseViewNode(bytes, from: start, to: end)
            guard leaf.allSatisfy({ $0.subnode == nil && ($0.isLast || $0.key.count == 12) }),
                  let at = leaf.firstIndex(where: { $0.isLast || Self.compareULongs($0.key, key) >= 0 })
            else { throw NTFSError.corrupt("$Reparse:$R leaf") }
            let found = !leaf[at].isLast && leaf[at].key == key
            if adding && found { return true }
            if !adding && !found { return false }
            var raw = leaf.map(\.raw)
            if adding {
                let entry = Self.encodeViewEntry(ViewKey(key: key, data: []), subnode: nil)
                guard end + entry.count <= bytes.count else { return false }
                raw.insert(entry, at: at)
            } else {
                guard leaf.count > 2 else { return false }
                raw.remove(at: at)
            }
            let body = raw.flatMap { $0 }
            guard start + body.count <= bytes.count else { throw NTFSError.corrupt("$Reparse:$R block size") }
            bytes.replaceSubrange(start..<start + body.count, with: body)
            if start + body.count < end {
                bytes.replaceSubrange((start + body.count)..<end, with: [UInt8].zeros(end - start - body.count))
            }
            bytes.put32(h + 4, UInt32(start + body.count - h))
            Fixup.protect(&bytes)
            // A prior rebuild may not have published the root that points to this leaf yet.
            let offset = try info.blockOffset(child)
            dev.awaitGroups([f.record])
            try writeNonResident(allocation, offset: offset, bytes: bytes, group: f.record)
            return true
        }
        throw NTFSError.corrupt("$Reparse:$R too deep")
    }

    /// Adds the $R entry for a file that has a reparse point (repair, and for tests that give a
    /// file a reparse point directly).
    public func addToReparseIndex(record: UInt64) throws {
        lock.lock(); defer { lock.unlock() }
        let f = try file(record)
        guard let tag = reparseTagOf(f) else { throw NTFSError.invalidArgument("not a reparse point") }
        try beginWriting()
        try reparseIndexAdd(tag: tag, reference: f.reference)
    }

    /// The reparse tag of a file, also when its $REPARSE_POINT is non-resident.
    func reparseTagOf(_ f: NTFSFile) -> UInt32? {
        guard let r = f.attribute(.reparsePoint) else { return nil }
        if !r.nonResident { return r.value.count >= 4 ? r.value.u32(0) : nil }
        guard let b = try? read(r, offset: 0, count: 4), b.count == 4 else { return nil }
        return b.u32(0)
    }

    /// Whether removing `f` is allowed with respect to its reparse point: only links (and other
    /// name surrogates) may go, since they own no data; the $R entry goes with them.
    func checkRemovableReparse(_ f: NTFSFile) throws {
        guard f.attribute(.reparsePoint) != nil else { return }
        guard let tag = reparseTagOf(f), ReparseTag.isNameSurrogate(tag) else {
            throw NTFSError.unsupported("deleting a Windows placeholder (reparse point)")
        }
    }

    // MARK: Checking

    /// $R against the files with reparse points (`files`: reference → tag), its order, and its
    /// blocks against its $BITMAP.
    func reparseIndexProblems(files: [UInt64: UInt32], leaks: inout [String]) -> [String] {
        guard let ext = try? file(MFTRef.extend), let e = try? lookup(ext, name: "$Reparse"), let f = try? file(e.record) else {
            return files.isEmpty ? [] : ["reparse points, but the volume has no $Extend\\$Reparse"]
        }
        var out: [String] = []
        do {
            guard let info = try viewIndexInfo(f, name: Self.reparseIndexName),
                  let entries = try viewIndexEntries(f, name: Self.reparseIndexName) else { return ["$Reparse has no $R index"] }
            var seen: [UInt64: UInt32] = [:]
            for (i, x) in entries.enumerated() {
                guard x.key.count == 12 else { out.append("$Reparse:$R entry with a \(x.key.count)-byte key"); continue }
                if i > 0, Self.compareULongs(entries[i - 1].key, x.key) >= 0 { out.append("$Reparse:$R out of order at entry \(i)") }
                seen[x.key.u64(4)] = x.key.u32(0)
            }
            for (ref, tag) in files.sorted(by: { $0.key < $1.key }) {
                if seen[ref] != tag { out.append("record \(MFTRef.record(ref)): reparse point (tag 0x\(String(tag, radix: 16))) missing from $Reparse:$R") }
            }
            for (ref, tag) in seen.sorted(by: { $0.key < $1.key }) where files[ref] != tag {
                // An entry for a file that is not (or no longer) such a reparse point: what an
                // interrupted session leaves between listing a new link and writing it, or
                // between removing a link and its entry. The entry names the file with its
                // sequence number, so it can't be taken for a later file in the same record;
                // at worst a tool listing reparse points finds nothing there.
                leaks.append("$Reparse:$R entry for record \(MFTRef.record(ref)) (tag 0x\(String(tag, radix: 16))) without such a reparse point")
            }
            if let alloc = info.allocation, let bm = info.bitmap {
                let used = Set(try viewIndexBlocks(info))
                let per = Int64(max(1, info.blockSize / info.vcnSize))
                let blocks = Int(alloc.dataSize / UInt64(info.blockSize))
                let bits = try read(bm, offset: 0, count: Int(bm.size))
                for i in 0..<blocks {
                    let marked = i >> 3 < bits.count && bits[i >> 3] & (1 << (i & 7)) != 0
                    if marked != used.contains(Int64(i) * per) {
                        let text = "$Reparse:$R block \(i) bitmap \(marked), used \(!marked)"
                        if marked { leaks.append(text) } else { out.append(text) }
                    }
                }
            } else if info.rootHasChildren {
                out.append("$Reparse:$R has sub-nodes but no index allocation")
            }
        } catch {
            out.append("$Reparse:$R: \(error)")
        }
        return out
    }

    // MARK: View indexes (keys collated as 32-bit integers)

    /// A view-index entry's key and data; `padding` follows the data inside the entry (Windows
    /// pads $Secure:$SDH entries with "II").
    struct ViewKey { var key: [UInt8]; var data: [UInt8]; var padding: [UInt8] = [] }

    /// COLLATION_NTOFS_ULONGS: the keys compared as sequences of little-endian 32-bit integers.
    static func compareULongs(_ a: [UInt8], _ b: [UInt8]) -> Int {
        let n = min(a.count, b.count) / 4
        for i in 0..<n {
            let x = a.u32(4 * i), y = b.u32(4 * i)
            if x != y { return x < y ? -1 : 1 }
        }
        return a.count == b.count ? 0 : (a.count < b.count ? -1 : 1)
    }

    /// VCNs of the blocks a view index's tree uses.
    func viewIndexBlocks(_ info: IndexInfo) throws -> [Int64] {
        var out: [Int64] = []
        var seen = Set<Int64>()
        let v = info.root.value, hdr = 0x10
        func walk(_ entries: [ViewIndexEntry], depth: Int) throws {
            guard depth < 64 else { throw NTFSError.corrupt("index too deep") }
            for e in entries {
                guard let s = e.subnode else { continue }
                guard seen.insert(s).inserted else { throw NTFSError.corrupt("index loop") }
                out.append(s)
                let blk = try readIndexBlock(info, vcn: s)
                let h = IndexBlock.headerOffset
                try walk(try Self.parseViewNode(blk.bytes, from: h + Int(blk.bytes.u32(h)), to: h + Int(blk.bytes.u32(h + 4))),
                         depth: depth + 1)
            }
        }
        try walk(try Self.parseViewNode(v, from: hdr + Int(v.u32(hdr)), to: hdr + Int(v.u32(hdr + 4))), depth: 0)
        return out
    }

    /// Encodes a view-index entry; `subnode` makes it an inner-node entry, `last` the end entry.
    private static func encodeViewEntry(_ e: ViewKey?, subnode: Int64?) -> [UInt8] {
        let key = e?.key ?? [], data = e?.data ?? [], padding = e?.padding ?? []
        let dataOfs = 16 + key.count
        let body = e == nil ? 16 : align8(dataOfs + data.count + padding.count)
        let len = body + (subnode != nil ? 8 : 0)
        var b = [UInt8].zeros(len)
        if e != nil {
            b.put16(0, UInt16(dataOfs))
            b.put16(2, UInt16(data.count))
            b.put16(10, UInt16(key.count))
            b.replaceSubrange(16..<16 + key.count, with: key)
            b.replaceSubrange(dataOfs..<dataOfs + data.count, with: data)
            b.replaceSubrange(dataOfs + data.count..<dataOfs + data.count + padding.count, with: padding)
        }
        b.put16(8, UInt16(len))
        b.put16(12, (e == nil ? 2 : 0) | (subnode != nil ? 1 : 0))
        if let s = subnode { b.put64(len - 8, UInt64(bitPattern: s)) }
        return b
    }

    /// A node: its entries (with the sub-node each points to) and the end entry's sub-node.
    private struct ViewNode { var entries: [(ViewKey, Int64?)]; var last: Int64? }

    private static func nodeBytes(_ n: ViewNode) -> [UInt8] {
        n.entries.flatMap { encodeViewEntry($0.0, subnode: $0.1) } + encodeViewEntry(nil, subnode: n.last)
    }

    /// Changes a view index (collated as 32-bit integers, which also gives $SDH's hash-then-id
    /// order) and writes it out again. Small indexes live in $INDEX_ROOT; larger ones are
    /// rebuilt into blocks the current tree doesn't use, and only then does one record write
    /// switch the root (and the resident $BITMAP) over, so an interruption leaves the old tree
    /// intact. Every entry gets `padding` after its data.
    func updateViewIndex(_ record: UInt64, name: [UInt16], padding: [UInt8] = [],
                         _ change: (inout [ViewKey]) throws -> Void) throws {
        try beginWriting()
        var f = try file(record)
        guard let info0 = try viewIndexInfo(f, name: name), let current = try viewIndexEntries(f, name: name) else {
            throw NTFSError.corrupt("view index missing in record \(record)")
        }
        var keys = current.map { ViewKey(key: $0.key, data: $0.data, padding: padding) }
        try change(&keys)
        if keys.count == current.count, zip(keys, current).allSatisfy({ $0.key == $1.key && $0.data == $1.data }) { return }
        keys.sort { Self.compareULongs($0.key, $1.key) < 0 }
        let bs = info0.blockSize
        let entriesOfs = align8(0x28 + 2 * (bs / 512 + 1))
        let cap = bs - entriesOfs

        /// Bytes the root's entries may take in the record as it is now.
        func rootRoom() throws -> Int {
            let rec = try readRecord(record)
            let ed = RecordEditor(rec)
            guard let p = ed.find(AttrType.indexRoot.rawValue, name: name) else { throw NTFSError.corrupt("$INDEX_ROOT") }
            let vOfs = Int(ed.b.u16(p + 0x14))
            return Int(ed.b.u32(p + 4)) + ed.free - vOfs - 0x20 - 8
        }
        let leafSize = keys.reduce(0) { $0 + Self.encodeViewEntry($1, subnode: nil).count } + 16

        if leafSize <= (try rootRoom()) {
            if info0.allocation != nil { dev.awaitGroups([record]) }
            try writeViewRoot(record, name: name, node: ViewNode(entries: keys.map { ($0, nil) }, last: nil), bitmap: [])
            return
        }

        // Bottom-up: full leaves, separators moving up, until what is left fits in the root.
        for _ in 0..<3 {
            f = try file(record)
            let info = try viewIndexInfo(f, name: name)!
            let perBlock = Int64(max(1, bs / info.vcnSize))
            let room = try rootRoom() - (info.allocation == nil ? 0x80 : 0)
            var nodes: [ViewNode] = []
            var items: [(ViewKey, Int64?)] = keys.map { ($0, nil) }
            var lastPtr: Int64? = nil
            func size(_ es: [(ViewKey, Int64?)], _ last: Int64?) -> Int {
                es.reduce(0) { $0 + Self.encodeViewEntry($1.0, subnode: $1.1).count } + Self.encodeViewEntry(nil, subnode: last).count
            }
            var firstRound = true
            while firstRound || size(items, lastPtr) > room {
                firstRound = false
                var ups: [(ViewKey, Int64?)] = []
                var cur: [(ViewKey, Int64?)] = []
                var i = 0
                while i < items.count {
                    let e = items[i]
                    if size(cur + [e], e.1) <= cap { cur.append(e); i += 1; continue }
                    guard !cur.isEmpty else { throw NTFSError.corrupt("index entry larger than a block") }
                    if i == items.count - 1, cur.count >= 2 {
                        // The last item can't be the separator (it would leave an empty last node):
                        // the one before it moves up instead.
                        let sep = cur.removeLast()
                        nodes.append(ViewNode(entries: cur, last: sep.1))
                        ups.append((sep.0, -Int64(nodes.count)))
                        cur = []
                        continue
                    }
                    // items[i] becomes the separator; its sub-node is the new node's end pointer.
                    nodes.append(ViewNode(entries: cur, last: e.1))
                    ups.append((e.0, -Int64(nodes.count)))
                    cur = []
                    i += 1
                }
                guard !cur.isEmpty || ups.isEmpty else { throw NTFSError.unsupported("index entries too large for a block") }
                nodes.append(ViewNode(entries: cur, last: lastPtr))
                items = ups
                lastPtr = -Int64(nodes.count)
                guard nodes.count < 1 << 20 else { throw NTFSError.unsupported("index too large") }
            }
            // Blocks for the nodes: ones the current tree doesn't use.
            let inUse = Set(try viewIndexBlocks(info))
            var slots: [Int64] = []
            var k: Int64 = 0
            while slots.count < nodes.count {
                if !inUse.contains(k * perBlock) { slots.append(k * perBlock) }
                k += 1
            }
            let totalBlocks = Int(k)
            func real(_ v: Int64?) -> Int64? { v.map { $0 < 0 ? slots[Int(-$0) - 1] : $0 } }
            let placed = nodes.map { n in ViewNode(entries: n.entries.map { ($0.0, real($0.1)) }, last: real(n.last)) }
            let rootNode = ViewNode(entries: items.map { ($0.0, real($0.1)) }, last: real(lastPtr))
            if info.allocation == nil {
                // The first blocks: written to new clusters, then one record write replaces the
                // root and adds $INDEX_ALLOCATION and $BITMAP.
                try addViewIndexBlocks(record, name: name, info: info, nodes: placed, vcns: slots, blocks: totalBlocks,
                                       root: rootNode, entriesOffset: entriesOfs)
                return
            }
            try ensureViewAllocation(record, name: name, blocks: totalBlocks)
            f = try file(record)
            let infoNow = try viewIndexInfo(f, name: name)!
            if size(items, lastPtr) > (try rootRoom()) { continue }   // the larger runlist took room: plan again
            // A slot free in the in-memory tree may still be reachable through the root on
            // disk. Publish all previous root changes before overwriting even the first slot.
            dev.awaitGroups([record])
            for (j, node) in placed.enumerated() {
                try writeNonResident(infoNow.allocation!, offset: UInt64(slots[j]) * UInt64(infoNow.vcnSize),
                                     bytes: Self.viewBlockBytes(bs, vcn: slots[j], node: node, entriesOffset: entriesOfs))
            }
            var bits = [UInt8].zeros(align8((max(totalBlocks, Int(infoNow.allocation!.dataSize / UInt64(bs))) + 7) / 8))
            for s in slots { let b = Int(s / perBlock); bits[b >> 3] |= 1 << (b & 7) }
            try writeViewRoot(record, name: name, node: rootNode, bitmap: bits)
            return
        }
        throw NTFSError.noSpace
    }

    /// An INDX block holding `node`.
    private static func viewBlockBytes(_ bs: Int, vcn: Int64, node: ViewNode, entriesOffset eo: Int) -> [UInt8] {
        var b = [UInt8].zeros(bs)
        b.replaceSubrange(0..<4, with: Array("INDX".utf8))
        b.put16(4, 0x28)
        b.put16(6, UInt16(bs / 512 + 1))
        b.put16(0x28, 1)
        b.put64(0x10, UInt64(bitPattern: vcn))
        let body = nodeBytes(node)
        b.replaceSubrange(eo..<eo + body.count, with: body)
        let h = IndexBlock.headerOffset
        b.put32(h, UInt32(eo - h))
        b.put32(h + 4, UInt32(eo + body.count - h))
        b.put32(h + 8, UInt32(bs - h))
        b[h + 12] = node.last != nil ? 1 : 0
        Fixup.protect(&b)
        return b
    }

    /// An $INDEX_ROOT value with `node`, keeping the root's own header (type, collation, size).
    private static func viewRootValue(_ old: [UInt8], node: ViewNode) -> [UInt8] {
        let body = nodeBytes(node)
        var hdr = [UInt8].zeros(0x10)
        hdr.put32(0, 0x10)
        hdr.put32(4, UInt32(0x10 + body.count))
        hdr.put32(8, UInt32(0x10 + body.count))
        hdr[12] = node.last != nil ? 1 : 0
        return Array(old[0..<0x10]) + hdr + body
    }

    /// Gives a view index its first blocks: clusters written first (zeros, then the nodes), then
    /// one record write with the new root, $INDEX_ALLOCATION and $BITMAP.
    private func addViewIndexBlocks(_ record: UInt64, name: [UInt16], info: IndexInfo, nodes: [ViewNode], vcns: [Int64],
                                    blocks: Int, root: ViewNode, entriesOffset: Int) throws {
        let bs = info.blockSize
        let bytes = UInt64(blocks * bs)
        let clusters = Int((bytes + UInt64(clusterSize) - 1) / UInt64(clusterSize))
        var runs = try allocateClusters(clusters)
        var vcn: Int64 = 0
        for i in runs.indices { runs[i].vcn = vcn; vcn += runs[i].length }
        do {
            for r in runs {
                try dev.write(at: UInt64(r.lcn!) * UInt64(clusterSize), bytes: [UInt8].zeros(Int(r.length) * clusterSize))
            }
            let place = Attribute(type: AttrType.indexAllocation.rawValue, name: name, nonResident: true, flags: 0, value: [],
                                  compressionUnit: 0, allocatedSize: UInt64(clusters * clusterSize), dataSize: bytes,
                                  initializedSize: bytes, runs: runs, fragments: [])
            for (j, node) in nodes.enumerated() {
                try writeNonResident(place, offset: UInt64(vcns[j]) * UInt64(info.vcnSize),
                                     bytes: Self.viewBlockBytes(bs, vcn: vcns[j], node: node, entriesOffset: entriesOffset),
                                     deferred: false)
            }
            let per = Int64(max(1, bs / info.vcnSize))
            var bits = [UInt8].zeros(align8((blocks + 7) / 8))
            for v in vcns { let b = Int(v / per); bits[b >> 3] |= 1 << (b & 7) }
            var ed = RecordEditor(try readRecord(record))
            guard let p = ed.find(AttrType.indexRoot.rawValue, name: name) else { throw NTFSError.corrupt("$INDEX_ROOT") }
            try ed.setResidentValue(at: p, Self.viewRootValue(ed.residentValue(at: p), node: root))
            if let q = ed.find(AttrType.bitmap.rawValue, name: name) { try ed.remove(at: q) }
            try ed.insert(AttrEncode.nonResident(type: AttrType.indexAllocation.rawValue, name: name, runs: runs, lowestVCN: 0,
                                                 highestVCN: Int64(clusters) - 1, allocatedSize: UInt64(clusters * clusterSize),
                                                 dataSize: bytes, initializedSize: bytes, instance: ed.nextInstance()))
            try ed.insert(AttrEncode.resident(type: .bitmap, name: name, value: bits, instance: ed.nextInstance()))
            try commitBaseRecord(ed)
        } catch {
            try? freeClusters(runs)
            throw error
        }
    }

    /// Writes the root node and, with `bitmap`, the index's $BITMAP: one record write when the
    /// bitmap is resident (an empty `bitmap` clears it).
    private func writeViewRoot(_ record: UInt64, name: [UInt16], node: ViewNode, bitmap: [UInt8]) throws {
        let f = try file(record)
        var bm = f.attribute(.bitmap, name: name)
        guard bitmap.isEmpty || bm != nil else { throw NTFSError.corrupt("missing view index bitmap") }
        // Growing an external bitmap can change the base record. Do that before editing it.
        if var a = bm, a.nonResident {
            guard !a.isSparse, !a.isCompressed, !a.isEncrypted, a.dataSize == a.initializedSize
            else { throw NTFSError.unsupported("unusual view index bitmap") }
            if a.dataSize < UInt64(bitmap.count) {
                try resizeNonResident(f, &a, newSize: UInt64(bitmap.count), zeroNew: true)
                bm = a
            }
        }
        var ed = RecordEditor(try readRecord(record))
        guard let p = ed.find(AttrType.indexRoot.rawValue, name: name) else { throw NTFSError.corrupt("$INDEX_ROOT") }
        try ed.setResidentValue(at: p, Self.viewRootValue(ed.residentValue(at: p), node: node))
        if let a = bm, a.nonResident {
            // Reserve the new blocks while keeping every old one marked. Until the root
            // switch is durable a crash may leak slots, never expose a reachable free slot.
            let old = try read(a, offset: 0, count: Int(a.dataSize))
            guard old.count == Int(a.dataSize) else { throw NTFSError.corrupt("short view index bitmap") }
            let final = bitmap + [UInt8].zeros(old.count - bitmap.count)
            let both = zip(old, final).map { $0 | $1 }
            if both != old { try writeNonResident(a, offset: 0, bytes: both) }
            try commitBaseRecord(ed)
            if both != final { try writeNonResident(a, offset: 0, bytes: final) }
            return
        }
        if bm != nil {
            guard let q = ed.find(AttrType.bitmap.rawValue, name: name) else {
                throw NTFSError.unsupported("view index bitmap outside base record")
            }
            let cur = try ed.residentValue(at: q)
            let n = align8(max(cur.count, bitmap.count))
            try ed.setResidentValue(at: q, bitmap + [UInt8].zeros(n - bitmap.count))
        }
        try commitBaseRecord(ed)
    }

    /// Grows the index's $INDEX_ALLOCATION to hold `blocks` blocks (by doubling).
    private func ensureViewAllocation(_ record: UInt64, name: [UInt16], blocks: Int) throws {
        let f = try file(record)
        guard let info = try viewIndexInfo(f, name: name), var alloc = info.allocation else { throw NTFSError.corrupt("view index") }
        let bytes = UInt64(blocks * info.blockSize)
        if alloc.dataSize < bytes {
            try resizeNonResident(f, &alloc, newSize: max(bytes, alloc.dataSize * 2), zeroNew: true)
        }
    }
}
