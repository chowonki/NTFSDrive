import Foundation

/// File-level changes: create, write, truncate, remove, rename, times and flags.
extension NTFSVolume {
    public var canWrite: Bool { readOnlyReason() == nil }

    static let siSize = 0x48

    /// Self-relative security descriptor: owner/group Administrators, DACL granting Everyone full control.
    static let everyoneFullControl: [UInt8] = {
        let admins: [UInt8] = [1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x20, 2, 0, 0]      // S-1-5-32-544
        let everyone: [UInt8] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]                     // S-1-1-0
        var ace: [UInt8] = [0, 0x03, 0, 0, 0xFF, 0x01, 0x1F, 0x00] + everyone            // allow, OI|CI, FILE_ALL_ACCESS
        ace.put16(2, UInt16(ace.count))
        var acl: [UInt8] = [2, 0, 0, 0, 1, 0, 0, 0] + ace
        acl.put16(2, UInt16(acl.count))
        var sd = [UInt8].zeros(20)
        sd[0] = 1
        sd.put16(2, 0x8004)                       // self-relative, DACL present
        sd.put32(4, 20)                           // owner
        sd.put32(8, UInt32(20 + admins.count))    // group
        sd.put32(16, UInt32(20 + 2 * admins.count))
        return sd + admins + admins + acl
    }()

    // MARK: Names

    private func checkName(_ name: String) throws -> [UInt16] {
        let u = name.utf16Units
        guard !u.isEmpty, name != ".", name != ".." else { throw NTFSError.unsupported("invalid name") }
        guard u.count <= 255 else { throw NTFSError.nameTooLong }
        guard !u.contains(0), !u.contains(UInt16(UInt8(ascii: "/"))) else { throw NTFSError.unsupported("invalid name") }
        return u
    }

    /// Win32 namespace when Windows can use the name as is, POSIX otherwise.
    private func namespace(for name: [UInt16]) -> UInt8 {
        let bad: Set<UInt16> = Set("\\:*?\"<>|".utf16)
        if name.contains(where: { $0 < 0x20 || bad.contains($0) }) { return 0 }
        if let last = name.last, last == 0x20 || last == 0x2E { return 0 }
        return 1
    }

    // MARK: Create

    /// Creates an empty file or directory and returns it.
    public func create(in dirRecord: UInt64, name: String, directory: Bool) throws -> NTFSFile {
        lock.lock(); defer { lock.unlock() }
        try beginWriting()
        let units = try checkName(name)
        let dir = try file(dirRecord)
        guard dir.isDirectory else { throw NTFSError.notDirectory }
        if (try? lookup(dir, name: name)) != nil { throw NTFSError.exists }

        let (n, seq) = try allocateRecord()
        let now = NTFSTime.now()
        var ed = RecordEditor(MFTRecord(number: n, bytes: emptyRecord(n, sequence: seq, inUse: true, directory: directory)))
        ed.b.put16(0x12, 1)   // link count

        var si = [UInt8].zeros(Self.siSize)
        si.put64(0, now); si.put64(8, now); si.put64(0x10, now); si.put64(0x18, now)
        si.put32(0x20, directory ? 0 : FileAttr.archive)
        // Security: share the parent's $Secure id, or copy its own descriptor.
        var descriptor: [UInt8]?
        if let psi = dir.standardInfo, psi.count >= Self.siSize, psi.u32(0x34) != 0 {
            si.put32(0x34, psi.u32(0x34))
        } else if let sd = dir.attribute(.securityDescriptor), !sd.nonResident {
            descriptor = sd.value
        } else {
            descriptor = Self.everyoneFullControl
        }
        try ed.insert(AttrEncode.resident(type: .standardInformation, value: si, instance: ed.nextInstance()))
        if let descriptor {
            try ed.insert(AttrEncode.resident(type: .securityDescriptor, value: descriptor, instance: ed.nextInstance()))
        }

        var fn = FileNameAttr(parent: dir.reference, name: units, namespace: namespace(for: units), time: now,
                              fileAttributes: directory ? FileAttr.directory : FileAttr.archive)
        try ed.insert(AttrEncode.resident(type: .fileName, value: fn.encoded(), indexed: true, instance: ed.nextInstance()))

        if directory {
            let bs = boot.indexBlockSize
            var v = [UInt8].zeros(0x30)
            v.put32(0, AttrType.fileName.rawValue)
            v.put32(4, 1)                                // COLLATION_FILE_NAME
            v.put32(8, UInt32(bs))
            v[12] = UInt8(bs >= clusterSize ? bs / clusterSize : bs / 512)
            v.put32(0x10, 0x10)                          // entries offset
            v.put32(0x14, 0x20)                          // index length
            v.put32(0x18, 0x20)                          // allocated
            v.put16(0x20 + 8, 16)                        // end entry: length
            v.put16(0x20 + 12, 2)                        //            flags = last
            try ed.insert(AttrEncode.resident(type: .indexRoot, name: Self.i30, value: v, instance: ed.nextInstance()))
        } else {
            try ed.insert(AttrEncode.resident(type: .data, value: [], instance: ed.nextInstance()))
        }
        try writeRecord(ed.record)

        do {
            fn.allocatedSize = 0; fn.dataSize = 0
            try indexInsert(dir: dirRecord, reference: MFTRef.make(n, seq), fileName: fn)
        } catch {
            try? releaseRecords([n])
            throw error
        }
        try touch(dirRecord, modified: now)
        return try file(n)
    }

    // MARK: Data

    private func dataAttr(_ f: NTFSFile) throws -> Attribute {
        guard !f.isDirectory else { throw NTFSError.isDirectory }
        guard let d = f.data else { throw NTFSError.corrupt("file without $DATA") }
        if d.isCompressed { throw NTFSError.unsupported("writing compressed files") }
        if d.isEncrypted { throw NTFSError.unsupported("writing encrypted files") }
        if d.isSparse { throw NTFSError.unsupported("writing sparse files") }
        if f.reparseTag != nil { throw NTFSError.unsupported("writing reparse points") }
        return d
    }

    /// Loads a file and, when `sequence` is given, makes sure the record still holds that same
    /// file (not a later file that reused a freed record).
    private func live(_ record: UInt64, _ sequence: UInt16?) throws -> NTFSFile {
        let f = try file(record)
        if let s = sequence, f.sequence != s { throw NTFSError.notFound }
        return f
    }

    /// Writes bytes at `offset`, growing the file as needed.
    public func write(record: UInt64, sequence: UInt16? = nil, offset: UInt64, bytes: [UInt8]) throws {
        guard !bytes.isEmpty else { return }
        lock.lock(); defer { lock.unlock() }
        let f = try live(record, sequence)
        try beginWriting()
        var d = try dataAttr(f)
        let end = offset + UInt64(bytes.count)

        if !d.nonResident {
            if end <= UInt64(recordSize / 2) {
                var v = d.value
                if end > UInt64(v.count) { v += [UInt8](repeating: 0, count: Int(end) - v.count) }
                v.replaceSubrange(Int(offset)..<Int(end), with: bytes)
                do {
                    try setResidentData(f, d, v)
                    try markModified(record)
                    return
                } catch NTFSError.noSpace {}
            }
            // Too big to stay resident: move the current contents out, then write normally.
            try makeNonResident(f, d, contents: d.value)
            d = try dataAttr(try file(record))
        }

        if end > d.dataSize {
            try resizeNonResident(f, &d, newSize: end, zeroNew: false, keepInitialized: true)
        }
        // Zero the gap between the old initialized end and the write.
        if offset > d.initializedSize {
            var z = d.initializedSize
            let zeros = [UInt8](repeating: 0, count: 1 << 20)
            while z < offset {
                let n = Int(min(UInt64(zeros.count), offset - z))
                try writeData(d, offset: z, bytes: Array(zeros[0..<n]))
                z += UInt64(n)
            }
        }
        try writeData(d, offset: offset, bytes: bytes)
        if end > d.initializedSize {
            d.initializedSize = end
            try storeNonResidentHeader(d)
        }
        try markModified(record)
    }

    private func writeData(_ d: Attribute, offset: UInt64, bytes: [UInt8]) throws {
        if extents(d, offset: offset, count: bytes.count).contains(where: { $0.disk == nil }) {
            throw NTFSError.unsupported("writing into a sparse region")
        }
        try writeNonResident(d, offset: offset, bytes: bytes, deferred: false)
    }

    /// Sets the file size (zero-extending or truncating).
    public func truncate(record: UInt64, sequence: UInt16? = nil, size: UInt64) throws {
        lock.lock(); defer { lock.unlock() }
        let f = try live(record, sequence)
        try beginWriting()
        var d = try dataAttr(f)
        if !d.nonResident {
            var v = d.value
            if size < UInt64(v.count) { v = Array(v[0..<Int(size)]) }
            else if size > UInt64(v.count) {
                guard size <= UInt64(recordSize / 2) else { try makeNonResident(f, d, contents: v, size: size); return try markModified(record) }
                v += [UInt8](repeating: 0, count: Int(size) - v.count)
            }
            do { try setResidentData(f, d, v) } catch NTFSError.noSpace { try makeNonResident(f, d, contents: v) }
        } else if size != d.dataSize {
            try resizeNonResident(f, &d, newSize: size, zeroNew: false)
        }
        try markModified(record)
    }

    private func setResidentData(_ f: NTFSFile, _ d: Attribute, _ v: [UInt8]) throws {
        let frag = d.fragments[0]
        var ed = RecordEditor(try readRecord(frag.record))
        guard let p = ed.find(AttrType.data.rawValue) else { throw NTFSError.corrupt("$DATA") }
        try ed.setResidentValue(at: p, v)
        try writeRecord(ed.record)
    }

    /// Moves resident data out to clusters.
    private func makeNonResident(_ f: NTFSFile, _ d: Attribute, contents: [UInt8], size: UInt64? = nil) throws {
        let dataSize = size ?? UInt64(contents.count)
        let cs = clusterSize
        let clusters = Int((dataSize + UInt64(cs) - 1) / UInt64(cs))
        var runs = try allocateClusters(clusters)
        var vcn: Int64 = 0
        for i in runs.indices { runs[i].vcn = vcn; vcn += runs[i].length }
        // Only the clusters holding real contents are written; the rest stays uninitialized
        // (initializedSize marks where real data ends, reads beyond it return zeros).
        let padded = clusters * cs
        let written = (contents.count + cs - 1) / cs * cs
        var buf = contents
        if buf.count < written { buf += [UInt8](repeating: 0, count: written - buf.count) }
        var p = 0
        for r in runs where p < written {
            let n = min(Int(r.length) * cs, written - p)
            try dev.write(at: UInt64(r.lcn!) * UInt64(cs), bytes: Array(buf[p..<p + n]))
            p += n
        }
        let frag = d.fragments[0]
        var ed = RecordEditor(try readRecord(frag.record))
        guard let at = ed.find(AttrType.data.rawValue) else { throw NTFSError.corrupt("$DATA") }
        let attr = AttrEncode.nonResident(type: AttrType.data.rawValue, name: [], runs: runs, lowestVCN: 0,
                                          highestVCN: Int64(clusters) - 1, allocatedSize: UInt64(padded),
                                          dataSize: dataSize, initializedSize: UInt64(contents.count),
                                          instance: ed.b.u16(at + 14))
        do {
            try ed.remove(at: at)
            try ed.insert(attr)
        } catch {
            try freeClusters(runs)
            throw error
        }
        try writeRecord(ed.record)
    }

    // MARK: Times and flags

    private func patchStandardInfo(_ record: UInt64, _ body: (inout [UInt8]) -> Void) throws {
        let f = try file(record)
        guard let si = f.attribute(.standardInformation) else { throw NTFSError.corrupt("$STANDARD_INFORMATION") }
        var v = si.value
        body(&v)
        let frag = si.fragments[0]
        var ed = RecordEditor(try readRecord(frag.record))
        guard let p = ed.find(AttrType.standardInformation.rawValue) else { throw NTFSError.corrupt("$STANDARD_INFORMATION") }
        ed.patchResident(at: p, valueOffset: 0, v)
        try writeRecord(ed.record)
        pendingDirUpdates.insert(record)
    }

    private func markModified(_ record: UInt64) throws {
        let now = NTFSTime.now()
        try patchStandardInfo(record) { v in
            v.put64(8, now); v.put64(0x10, now)
            v.put32(0x20, v.u32(0x20) | FileAttr.archive)
        }
    }

    private func touch(_ record: UInt64, modified: UInt64) throws {
        try patchStandardInfo(record) { v in v.put64(8, modified); v.put64(0x10, modified) }
    }

    /// Sets any of the times (NTFS time units); nil leaves a time unchanged.
    public func setTimes(record: UInt64, sequence: UInt16? = nil, created: UInt64? = nil, modified: UInt64? = nil,
                         accessed: UInt64? = nil, changed: UInt64? = nil) throws {
        lock.lock(); defer { lock.unlock() }
        _ = try live(record, sequence)
        try beginWriting()
        try patchStandardInfo(record) { v in
            if let t = created { v.put64(0, t) }
            if let t = modified { v.put64(8, t) }
            v.put64(0x10, changed ?? NTFSTime.now())
            if let t = accessed { v.put64(0x18, t) }
        }
    }

    /// Sets or clears file attribute bits (read-only, hidden, …).
    public func setFileAttributes(record: UInt64, sequence: UInt16? = nil, set: UInt32, clear: UInt32) throws {
        lock.lock(); defer { lock.unlock() }
        _ = try live(record, sequence)
        try beginWriting()
        try patchStandardInfo(record) { v in v.put32(0x20, (v.u32(0x20) & ~clear) | set) }
    }

    /// Refreshes the copies of times/sizes kept in $FILE_NAME and in the parents' index entries.
    func flushDirectoryEntries() throws {
        lock.lock(); defer { lock.unlock() }
        let pending = pendingDirUpdates
        pendingDirUpdates.removeAll()
        for rec in pending {
            guard let f = try? file(rec), let si = f.standardInfo, si.count >= 0x24 else { continue }
            for fn in f.fileNames {
                var n = fn
                n.created = si.u64(0); n.modified = si.u64(8); n.mftChanged = si.u64(0x10); n.accessed = si.u64(0x18)
                n.fileAttributes = (si.u32(0x20) & ~FileAttr.directory) | (f.isDirectory ? FileAttr.directory : 0)
                if !f.isDirectory, let d = f.data {
                    n.dataSize = d.size
                    n.allocatedSize = d.nonResident ? d.allocatedSize : UInt64(align8(d.value.count))
                }
                try replaceFileName(f, old: fn, new: n)
                try? indexUpdateKey(dir: fn.parentRecord, reference: f.reference, fileName: n)
            }
        }
    }

    /// Replaces a $FILE_NAME value in the file's record (matched by parent and name).
    private func replaceFileName(_ f: NTFSFile, old: FileNameAttr, new: FileNameAttr) throws {
        for rec in [f.record] + f.extensionRecords {
            var ed = RecordEditor(try readRecord(rec))
            for p in ed.all(AttrType.fileName.rawValue) {
                guard let cur = FileNameAttr(ed.residentValue(at: p)),
                      cur.parentRecord == old.parentRecord, cur.name == old.name, cur.namespace == old.namespace else { continue }
                try ed.setResidentValue(at: p, new.encoded())
                try writeRecord(ed.record)
                return
            }
        }
    }

    // MARK: Remove

    /// Removes `name` from a directory; the file itself is deleted when it was its last name.
    /// `expect` (record + sequence) guards against acting on a different file than the caller
    /// resolved.
    /// With `keepOpen`, a file losing its last name keeps its record and clusters (it is still
    /// open somewhere) until `releaseOrphan` is called.
    public func remove(from dirRecord: UInt64, name: String, expect: UInt64? = nil, keepOpen: Bool = false) throws {
        lock.lock(); defer { lock.unlock() }
        let dir = try file(dirRecord)
        let e = try lookup(dir, name: name)
        if let x = expect, MFTRef.record(x) != e.record || MFTRef.sequence(x) != MFTRef.sequence(e.reference) {
            throw NTFSError.notFound
        }
        let f = try file(e.record)
        if f.record < MFTRef.firstUser { throw NTFSError.readOnly("system file") }
        if f.isDirectory, !(try list(f)).isEmpty { throw NTFSError.notEmpty }
        let gone = namesToRemove(f, entry: e)
        let remainingNames = f.fileNames.filter { n in n.namespace != 2 && !gone.contains(where: { $0.name == n.name && $0.parentRecord == n.parentRecord }) }
        if f.attribute(.reparsePoint) != nil {
            throw NTFSError.unsupported("deleting a Windows link or placeholder (reparse point)")
        }
        if !remainingNames.isEmpty && f.hasAttributeList {
            throw NTFSError.unsupported("removing one hard link of a file with an attribute list")
        }
        try beginWriting()
        for n in gone { try indexRemove(dir: dirRecord, reference: f.reference, name: n.name) }
        let remaining = f.fileNames.filter { n in n.namespace != 2 && !gone.contains(where: { $0.name == n.name && $0.parentRecord == n.parentRecord }) }
        if remaining.isEmpty && !keepOpen {
            try release(f)
        } else {
            try removeFileNames(f, gone)
            if remaining.isEmpty { orphans.insert(f.record) }
        }
        try touch(dirRecord, modified: NTFSTime.now())
    }

    private func release(_ f: NTFSFile) throws {
        for a in f.attributes where a.nonResident { try freeClusters(a.runs) }
        try releaseRecords([f.record] + f.extensionRecords)
        pendingDirUpdates.remove(f.record)
    }

    /// Frees a file that was unlinked while open, once its last user is gone.
    public func releaseOrphan(_ record: UInt64, sequence: UInt16) throws {
        lock.lock(); defer { lock.unlock() }
        guard orphans.contains(record) else { return }
        let f = try file(record)
        guard f.sequence == sequence, f.fileNames.isEmpty else { orphans.remove(record); return }
        try beginWriting()
        try release(f)
        orphans.remove(record)
    }

    /// Frees every remaining orphan (unmount).
    public func releaseAllOrphans() {
        lock.lock(); defer { lock.unlock() }
        for r in orphans {
            if let f = try? file(r) { try? releaseOrphan(r, sequence: f.sequence) }
        }
    }

    /// The entry's name in this directory plus its DOS 8.3 alias, if it has one.
    private func namesToRemove(_ f: NTFSFile, entry e: DirEntry) -> [FileNameAttr] {
        var out = [e.fileName]
        if e.fileName.namespace == 1,
           let dos = f.fileNames.first(where: { $0.namespace == 2 && $0.parentRecord == e.fileName.parentRecord }) {
            out.append(dos)
        }
        return out
    }

    private func removeFileNames(_ f: NTFSFile, _ names: [FileNameAttr]) throws {
        for rec in [f.record] + f.extensionRecords {
            var ed = RecordEditor(try readRecord(rec))
            var changed = false
            for p in ed.all(AttrType.fileName.rawValue).reversed() {
                guard let cur = FileNameAttr(ed.residentValue(at: p)) else { continue }
                if names.contains(where: { $0.name == cur.name && $0.parentRecord == cur.parentRecord && $0.namespace == cur.namespace }) {
                    try ed.remove(at: p)
                    changed = true
                }
            }
            if rec == f.record {
                let links = names.filter { $0.namespace != 2 }.count
                ed.b.put16(0x12, UInt16(max(0, Int(ed.b.u16(0x12)) - links)))
                changed = true
            }
            if changed { try writeRecord(ed.record) }
        }
    }

    /// Ensures the base record can take a $FILE_NAME of `nameUnits` UTF-16 units once `removing`
    /// is gone: a directory pushes index-root entries out to blocks, a file moves resident data
    /// out to clusters.
    private func makeRoomForName(_ record: UInt64, removing: [FileNameAttr], nameUnits: Int) throws {
        /// Bytes still missing in the base record (0 when the name fits).
        func deficit() throws -> Int {
            var ed = RecordEditor(try readRecord(record))
            for p in ed.all(AttrType.fileName.rawValue).reversed() {
                guard let cur = FileNameAttr(ed.residentValue(at: p)) else { continue }
                if removing.contains(where: { $0.name == cur.name && $0.parentRecord == cur.parentRecord && $0.namespace == cur.namespace }) {
                    try ed.remove(at: p)
                }
            }
            let probe = AttrEncode.resident(type: .fileName, value: [UInt8](repeating: 0, count: 0x42 + 2 * nameUnits),
                                            indexed: true, instance: 0)
            return max(0, probe.count - ed.free)
        }
        let missing = try deficit()
        if missing == 0 { return }
        let f = try file(record)
        if f.isDirectory {
            let rec = try readRecord(record); let free = rec.bytesAllocated - rec.bytesInUse
            do { try indexMakeRoom(dir: record, bytes: free + missing + 8) }
            catch NTFSError.noSpace { throw NTFSError.unsupported("file record is full") }
        } else if let d = f.data, !d.nonResident {
            // Resident $DATA is 0x18 + value; non-resident is ≥ 0x48 + runlist. Only worth it when
            // that actually frees enough.
            let gain = (0x18 + align8(d.value.count)) - (0x48 + 0x10)
            guard gain >= missing else { throw NTFSError.unsupported("file record is full") }
            try makeNonResident(f, d, contents: d.value)
        }
        guard try deficit() == 0 else { throw NTFSError.unsupported("file record is full") }
    }

    /// Marks records free: clears the in-use flag, bumps the sequence number, frees the MFT bit.
    func releaseRecords(_ records: [UInt64]) throws {
        for n in records {
            var ed = RecordEditor(try readRecord(n))
            ed.b.put16(0x16, 0)
            var seq = ed.b.u16(0x10) &+ 1
            if seq == 0 { seq = 1 }
            ed.b.put16(0x10, seq)
            try writeRecord(ed.record)
            try freeRecordBit(n)
        }
    }

    // MARK: Rename

    /// Renames/moves `name` in `fromDir` to `newName` in `toDir`, replacing an existing target
    /// (a file, or an empty directory) when `replace` is set.
    /// `targetName`/`targetExpect` name the exact entry being replaced when the caller already
    /// resolved it (it may be stored under a different normalization than `newName`).
    public func rename(from fromDir: UInt64, name: String, to toDir: UInt64, newName: String, replace: Bool,
                       expect: UInt64? = nil, targetName: String? = nil, targetExpect: UInt64? = nil,
                       keepTargetOpen: Bool = false) throws {
        lock.lock(); defer { lock.unlock() }
        let units = try checkName(newName)
        let src = try file(fromDir)
        let e = try lookup(src, name: name)
        if let x = expect, MFTRef.record(x) != e.record || MFTRef.sequence(x) != MFTRef.sequence(e.reference) {
            throw NTFSError.notFound
        }
        let f = try file(e.record)
        if f.record < MFTRef.firstUser { throw NTFSError.readOnly("system file") }
        if f.hasAttributeList { throw NTFSError.unsupported("renaming a file with an attribute list") }
        try beginWriting()
        let dst = try file(toDir)
        guard dst.isDirectory else { throw NTFSError.notDirectory }

        // A directory can't move into itself.
        if f.isDirectory {
            var p = toDir
            var hops = 0
            while p != MFTRef.root, hops < 4096 {
                if p == f.record { throw NTFSError.unsupported("move into itself") }
                guard let pf = try? file(p), let fn = pf.fileNames.first else { break }
                p = fn.parentRecord
                hops += 1
            }
        }

        var target: DirEntry?
        let found = try? lookup(dst, name: targetName ?? newName)
        if let x = targetExpect, let t = found,
           MFTRef.record(x) != t.record || MFTRef.sequence(x) != MFTRef.sequence(t.reference) {
            throw NTFSError.notFound
        }
        if let existing = found, existing.record == f.record {
            // Same file. Renaming one name onto another link of it is a POSIX no-op; renaming an
            // entry onto itself (or a case-only change of it) goes ahead.
            let sameEntry = existing.fileName.parentRecord == e.fileName.parentRecord &&
                namesEqualIgnoringCase(existing.fileName.name, e.fileName.name)
            if !sameEntry { return }
        } else if let existing = found {
            guard replace else { throw NTFSError.exists }
            let t = try file(existing.record)
            if t.isDirectory != f.isDirectory { throw t.isDirectory ? NTFSError.isDirectory : NTFSError.notDirectory }
            if t.isDirectory, !(try list(t)).isEmpty { throw NTFSError.notEmpty }
            if t.record < MFTRef.firstUser { throw NTFSError.readOnly("system file") }
            if t.attribute(.reparsePoint) != nil { throw NTFSError.unsupported("replacing a Windows link or placeholder") }
            if t.hasAttributeList { throw NTFSError.unsupported("replacing a file with an attribute list") }
            target = existing
        }

        let old = namesToRemove(f, entry: e)
        // Make sure the new $FILE_NAME will fit before anything is changed.
        try makeRoomForName(f.record, removing: old, nameUnits: units.count)

        // Swap the names in the record in one write.
        let g = try file(f.record)
        let original = try readRecord(g.record)
        let si = g.standardInfo ?? []
        var fn = FileNameAttr(parent: dst.reference, name: units, namespace: namespace(for: units),
                              time: si.count >= 8 ? si.u64(0) : NTFSTime.now(),
                              fileAttributes: (si.count >= 0x24 ? si.u32(0x20) : 0) | (g.isDirectory ? FileAttr.directory : 0))
        if si.count >= 0x20 { fn.modified = si.u64(8); fn.mftChanged = NTFSTime.now(); fn.accessed = si.u64(0x18) }
        // Keep the reparse tag / EA size field the index entries carry.
        fn.reparseTag = e.fileName.reparseTag
        if !g.isDirectory, let d = g.data {
            fn.dataSize = d.size
            fn.allocatedSize = d.nonResident ? d.allocatedSize : UInt64(align8(d.value.count))
        }
        var ed = RecordEditor(original)
        for p in ed.all(AttrType.fileName.rawValue).reversed() {
            guard let cur = FileNameAttr(ed.residentValue(at: p)) else { continue }
            if old.contains(where: { $0.name == cur.name && $0.parentRecord == cur.parentRecord && $0.namespace == cur.namespace }) {
                try ed.remove(at: p)
            }
        }
        do {
            try ed.insert(AttrEncode.resident(type: .fileName, value: fn.encoded(), indexed: true, instance: ed.nextInstance()))
        } catch {
            throw NTFSError.unsupported("file record is full")
        }
        let links = Int(ed.b.u16(0x12)) - old.filter { $0.namespace != 2 }.count + 1
        ed.b.put16(0x12, UInt16(max(1, links)))
        try writeRecord(ed.record)

        // Index changes. The replaced file only loses its index entries here; it is released
        // after the new entry is in place, so any failure can be rolled back completely.
        var tf: NTFSFile?
        var targetGone: [FileNameAttr] = []
        if let t = target {
            let x = try file(t.record)
            tf = x
            targetGone = namesToRemove(x, entry: t)
        }
        var removed: [FileNameAttr] = []
        var targetRemoved: [FileNameAttr] = []
        do {
            for n in old {
                try indexRemove(dir: fromDir, reference: g.reference, name: n.name)
                removed.append(n)
            }
            if let x = tf {
                for n in targetGone {
                    try indexRemove(dir: toDir, reference: x.reference, name: n.name)
                    targetRemoved.append(n)
                }
            }
            try indexInsert(dir: toDir, reference: g.reference, fileName: fn)
        } catch {
            try? writeRecord(original)
            if let x = tf { for n in targetRemoved { try? indexInsert(dir: toDir, reference: x.reference, fileName: n) } }
            for n in removed { try? indexInsert(dir: fromDir, reference: g.reference, fileName: n) }
            throw error
        }
        if let x = tf {
            let remaining = x.fileNames.filter { n in n.namespace != 2 && !targetGone.contains(where: { $0.name == n.name && $0.parentRecord == n.parentRecord }) }
            if remaining.isEmpty && !keepTargetOpen {
                try release(x)
            } else {
                try removeFileNames(x, targetGone)
                if remaining.isEmpty { orphans.insert(x.record) }
            }
        }
        let now = NTFSTime.now()
        try touch(fromDir, modified: now)
        if toDir != fromDir { try touch(toDir, modified: now) }
    }
}
