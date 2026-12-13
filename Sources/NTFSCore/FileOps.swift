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

    /// Checks a new name (as macOS gives it) and returns the units to store: NFC, with the
    /// characters Windows refuses mapped to their stand-ins (see `NTFSNames`).
    private func checkName(_ name: String) throws -> [UInt16] {
        guard !name.isEmpty, name != ".", name != ".." else { throw NTFSError.invalidArgument("invalid name") }
        let raw = name.utf16Units
        guard !raw.contains(0), !raw.contains(UInt16(UInt8(ascii: "/"))) else { throw NTFSError.invalidArgument("invalid name") }
        let u = NTFSNames.storedUnits(name)
        guard u.count <= 255 else { throw NTFSError.nameTooLong }
        // Windows opens the device instead of a file named CON, NUL, COM1, LPT1 … (also with an
        // extension), so such a file could not be opened, renamed or deleted there at all.
        // Refused (EINVAL) rather than created undeletable; names already on the volume stay
        // reachable.
        if NTFSNames.isWindowsDeviceName(u) { throw NTFSError.invalidArgument("reserved Windows device name") }
        return u
    }

    /// Win32 namespace when Windows can use the name as is, POSIX otherwise (new names are
    /// always Win32-safe after `checkName`; this guards names that are not).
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
        try checkCanAddEntries(dir)
        if (try? lookup(dir, name: name)) != nil { throw NTFSError.exists }

        // Security: the parent's $Secure id (registered in $Secure first when the parent keeps
        // its descriptor in its own record), like Windows; the descriptor goes into the new
        // record itself only when $Secure can't take it.
        let security = try securityForNewChild(of: dir)
        let now = NTFSTime.now()
        let (n, seq) = try allocateRecord()
        // Until the record is written only its bit is taken; after that the record is released.
        // Either way a failure gives back everything it took.
        var written = false
        do {
            var ed = RecordEditor(MFTRecord(number: n, bytes: emptyRecord(n, sequence: seq, inUse: true, directory: directory)))
            ed.b.put16(0x12, 1)   // link count: one $FILE_NAME

            var si = [UInt8].zeros(Self.siSize)
            si.put64(0, now); si.put64(8, now); si.put64(0x10, now); si.put64(0x18, now)
            si.put32(0x20, directory ? 0 : FileAttr.archive)
            var descriptor: [UInt8]?
            switch security {
            case .id(let id): si.put32(0x34, id)
            case .inline(let sd): descriptor = sd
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
            written = true
            fn.allocatedSize = 0; fn.dataSize = 0
            try indexInsert(dir: dirRecord, reference: MFTRef.make(n, seq), fileName: fn)
        } catch {
            if written { try? releaseRecords([n]) } else { try? freeRecordBit(n) }
            // A new, empty record that can't take its attributes: the name is too long for it.
            if !written, case NTFSError.noSpace = error { throw NTFSError.nameTooLong }
            throw error
        }
        try touch(dirRecord, modified: now)
        return try file(n)
    }

    /// Refuses new entries in a directory that is a Windows junction, directory symbolic link or
    /// other reparse point: Windows follows the reparse point instead of reading the directory's
    /// own index, so anything stored there would be invisible in Windows. Cloud Files folders
    /// (OneDrive …) hold their children for real and stay writable.
    private func checkCanAddEntries(_ dir: NTFSFile) throws {
        guard let tag = dir.reparseTag ?? (dir.attribute(.reparsePoint) != nil ? 0 : nil) else { return }
        if tag & 0xFFFF_0FFF == 0x9000_001A { return }
        throw NTFSError.notPermitted(String(format: "the folder is a Windows link or reparse point (tag 0x%08X)", tag))
    }

    // MARK: Data

    func dataAttr(_ f: NTFSFile) throws -> Attribute {
        guard !f.isDirectory else { throw NTFSError.isDirectory }
        // A reparse point's $DATA may be a stand-in (WOF, dedup, cloud placeholder …): changing
        // it would corrupt the real file, so writes are refused outright.
        if f.attribute(.reparsePoint) != nil {
            throw NTFSError.notPermitted("writing a Windows link or placeholder (reparse point)")
        }
        guard let d = f.data else { throw NTFSError.corrupt("file without $DATA") }
        if d.isEncrypted { throw NTFSError.unsupported("writing encrypted files") }
        // A sparse file's holes are filled as they are written (Sparse.swift).
        if d.isSparse, d.nonResident, d.compressionUnit > 8 { throw NTFSError.corrupt("compression unit \(d.compressionUnit)") }
        // A compressed file is rewritten a compression unit at a time (Compressed.swift).
        try checkCompressedWritable(d)
        return d
    }

    /// Loads a file and, when `sequence` is given, makes sure the record still holds that same
    /// file (not a later file that reused a freed record).
    func live(_ record: UInt64, _ sequence: UInt16?) throws -> NTFSFile {
        let f = try file(record)
        if let s = sequence, f.sequence != s { throw NTFSError.notFound }
        return f
    }

    /// Writes bytes at `offset`, growing the file as needed.
    public func write(record: UInt64, sequence: UInt16? = nil, offset: UInt64, bytes: [UInt8]) throws {
        guard !bytes.isEmpty else { return }
        guard offset <= UInt64(Int64.max) - UInt64(bytes.count) else { throw NTFSError.invalidArgument("file offset") }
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

        if d.isCompressed {
            do { try writeCompressed(record: record, d, offset: offset, bytes: bytes) } catch {
                // Pieces written before the failure stay: the file did change.
                if let now = try? file(record).data, now.dataSize != d.dataSize { try? markModified(record) }
                throw error
            }
            return try markModified(record)
        }
        if d.isSparse {
            try writeSparse(d, offset: offset, bytes: bytes)
            return try markModified(record)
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
        guard size <= UInt64(Int64.max) else { throw NTFSError.invalidArgument("file size") }
        lock.lock(); defer { lock.unlock() }
        let f = try live(record, sequence)
        try beginWriting()
        var d = try dataAttr(f)
        if !d.nonResident {
            var v = d.value
            if size < UInt64(v.count) { v = Array(v[0..<Int(size)]) }
            else if size > UInt64(v.count) {
                guard size <= UInt64(recordSize / 2) else {
                    if d.isCompressed, compressionSupported {
                        try makeNonResident(f, d, contents: v, size: size)
                    } else if d.isSparse {
                        // A sparse file grows by a hole: clusters for what it holds, no more.
                        try undoable {
                            try makeNonResident(f, d, contents: v)
                            try resizeSparse(try dataAttr(try file(record)), size: size)
                        }
                    } else {
                        try makeNonResident(f, d, contents: v, size: size)
                    }
                    return try markModified(record)
                }
                v += [UInt8](repeating: 0, count: Int(size) - v.count)
            }
            do { try setResidentData(f, d, v) } catch NTFSError.noSpace { try makeNonResident(f, d, contents: v) }
        } else if d.isCompressed {
            if size != d.dataSize { try resizeCompressed(d, size: size) }
        } else if d.isSparse {
            if size != d.dataSize { try resizeSparse(d, size: size) }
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

    /// Moves resident data out to clusters. The non-resident header is bigger than the resident
    /// one: a full base record makes room first (`makeRoomInBase`).
    /// Data marked compressed (a small file made in a compressed folder in Windows) becomes a
    /// compressed attribute: first an empty one, then the contents go in unit by unit.
    func makeNonResident(_ f: NTFSFile, _ d: Attribute, contents: [UInt8], size: UInt64? = nil) throws {
        if d.isCompressed, compressionSupported, !contents.isEmpty || size ?? 0 > 0 {
            return try undoable {
                try makeNonResident(f, d, contents: [])
                guard let empty = try file(f.record).data, empty.nonResident, empty.isCompressed else { throw NTFSError.corrupt("$DATA") }
                // (Nothing is freed in this change, so undoing it is safe.)
                try rewriteCompressed(empty, size: size ?? UInt64(contents.count), write: contents.isEmpty ? nil : (0, contents))
            }
        }
        let compressed = d.isCompressed && compressionSupported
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
        // Until the record refers to them, a failure gives the clusters back.
        do {
            var p = 0
            for r in runs where p < written {
                let n = min(Int(r.length) * cs, written - p)
                try dev.write(at: UInt64(r.lcn!) * UInt64(cs), bytes: Array(buf[p..<p + n]))
                p += n
            }
            let frag = d.fragments[0]
            /// The record with $DATA switched over (same instance, so an attribute list stays valid).
            func switched() throws -> RecordEditor {
                var ed = RecordEditor(try readRecord(frag.record))
                guard let at = ed.find(AttrType.data.rawValue) else { throw NTFSError.corrupt("$DATA") }
                let attr = AttrEncode.nonResident(type: AttrType.data.rawValue, name: [], runs: runs, lowestVCN: 0,
                                                  highestVCN: Int64(clusters) - 1, allocatedSize: UInt64(padded),
                                                  dataSize: dataSize, initializedSize: UInt64(contents.count),
                                                  instance: ed.b.u16(at + 14), flags: d.flags & (compressed ? 0x8001 : 0x8000),
                                                  compressedSize: d.isSparse || compressed ? UInt64(padded) : nil,
                                                  compressionUnit: compressed ? 4 : 0)
                try ed.remove(at: at)
                try ed.insert(attr)
                return ed
            }
            let ed: RecordEditor
            do {
                ed = try switched()
            } catch NTFSError.noSpace where frag.record == f.record {
                // A full base record (long name, extended attributes …): make room, then again.
                let cur = RecordEditor(try readRecord(frag.record))
                guard let at = cur.find(AttrType.data.rawValue) else { throw NTFSError.corrupt("$DATA") }
                let newLength = AttrEncode.nonResident(type: AttrType.data.rawValue, name: [], runs: runs, lowestVCN: 0,
                                                       highestVCN: Int64(clusters) - 1, allocatedSize: 0, dataSize: 0,
                                                       initializedSize: 0, instance: 0,
                                                       compressedSize: d.isSparse || compressed ? 0 : nil).count
                _ = try makeRoomInBase(f.record, bytes: newLength - Int(cur.b.u32(at + 4)), steps: [])
                ed = try switched()
            }
            try writeRecord(ed.record)
        } catch {
            try? freeClusters(runs)
            throw error
        }
    }

    // MARK: Times and flags

    /// `unordered`: only times (or the archive bit) change, harmless in any order relative to
    /// the other writes (see `AlignedDevice.writeDeferred`).
    func patchStandardInfo(_ record: UInt64, unordered: Bool = false, _ body: (inout [UInt8]) -> Void) throws {
        let f = try file(record)
        guard let si = f.attribute(.standardInformation), !si.nonResident, si.value.count >= 0x30 else {
            throw NTFSError.corrupt("$STANDARD_INFORMATION")
        }
        var v = si.value
        body(&v)
        let frag = si.fragments[0]
        var ed = RecordEditor(try readRecord(frag.record))
        guard let p = ed.find(AttrType.standardInformation.rawValue) else { throw NTFSError.corrupt("$STANDARD_INFORMATION") }
        ed.patchResident(at: p, valueOffset: 0, v)
        try writeRecord(ed.record, unordered: unordered)
        pendingDirUpdates.insert(record)
    }

    func markModified(_ record: UInt64) throws {
        let now = NTFSTime.now()
        try patchStandardInfo(record, unordered: true) { v in
            v.put64(8, now); v.put64(0x10, now)
            v.put32(0x20, v.u32(0x20) | FileAttr.archive)
        }
    }

    private func touch(_ record: UInt64, modified: UInt64) throws {
        try patchStandardInfo(record, unordered: true) { v in v.put64(8, modified); v.put64(0x10, modified) }
    }

    /// Sets any of the times (NTFS time units); nil leaves a time unchanged.
    public func setTimes(record: UInt64, sequence: UInt16? = nil, created: UInt64? = nil, modified: UInt64? = nil,
                         accessed: UInt64? = nil, changed: UInt64? = nil) throws {
        lock.lock(); defer { lock.unlock() }
        _ = try live(record, sequence)
        try beginWriting()
        try patchStandardInfo(record, unordered: true) { v in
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
        // One file that fails (a write error) must not drop the others' updates: each file is
        // done on its own, and the ones that failed stay queued for the next flush.
        var failure: Error?
        for rec in pending {
            guard let f = try? file(rec), let si = f.standardInfo, si.count >= 0x24 else { continue }
            do {
                for fn in f.fileNames {
                    var n = fn
                    n.created = si.u64(0); n.modified = si.u64(8); n.mftChanged = si.u64(0x10); n.accessed = si.u64(0x18)
                    n.fileAttributes = (si.u32(0x20) & ~FileAttr.directory) | (f.isDirectory ? FileAttr.directory : 0)
                    if !f.isDirectory, let d = f.data {
                        n.dataSize = d.size
                        n.allocatedSize = sizeOnDisk(d)
                    }
                    // Every name of the file (hard links): each one's copy in the record and in its
                    // directory's index entry. A copy that is already current is not rewritten.
                    if n.encoded() != fn.encoded() { try replaceFileName(f, old: fn, new: n) }
                    try? indexUpdateKey(dir: fn.parentRecord, reference: f.reference, fileName: n)
                }
            } catch {
                pendingDirUpdates.insert(rec)
                if failure == nil { failure = error }
            }
        }
        if let failure { throw failure }
    }

    /// Replaces a $FILE_NAME value in the file's record (matched by parent and name).
    private func replaceFileName(_ f: NTFSFile, old: FileNameAttr, new: FileNameAttr) throws {
        for rec in [f.record] + f.extensionRecords {
            var ed = RecordEditor(try readRecord(rec))
            for p in ed.all(AttrType.fileName.rawValue) {
                guard let cur = FileNameAttr(ed.residentValue(at: p)),
                      cur.parentRecord == old.parentRecord, cur.name == old.name, cur.namespace == old.namespace else { continue }
                try ed.setResidentValue(at: p, new.encoded())
                // Same name, same length: only the copied times, sizes and attributes change.
                try writeRecord(ed.record, unordered: true)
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
        let e = try lookup(dir, name: name, record: expect.map(MFTRef.record))
        if let x = expect, MFTRef.record(x) != e.record || MFTRef.sequence(x) != MFTRef.sequence(e.reference) {
            throw NTFSError.notFound
        }
        let f = try file(e.record)
        if f.record < MFTRef.firstUser { throw NTFSError.readOnly("system file") }
        if f.isDirectory, !(try list(f)).isEmpty { throw NTFSError.notEmpty }
        let gone = try namesToRemove(f, entry: e, in: dir)
        // Only this name goes (with its DOS alias); the file's other names (hard links) stay,
        // and the file itself is freed with its last name. One change: the index entries and
        // the record are changed together or not at all.
        let remaining = f.fileNames.filter { n in n.namespace != 2 && !gone.contains(where: { $0.name == n.name && $0.parentRecord == n.parentRecord }) }
        // Links (name surrogates) may go; placeholders whose data lives elsewhere may not. That
        // protects the file itself: one of several names of a placeholder may go like any other
        // (the data stays under the names that remain).
        if remaining.isEmpty { try checkRemovableReparse(f) }
        try beginWriting()
        try undoable {
            for n in gone { try indexRemove(dir: dirRecord, reference: f.reference, name: n.name) }
            // The record loses the name (or is freed) only after every change of the directory
            // still on its way to the disk: one may still list the name there (a B-tree split
            // that moved the entry, a block not linked yet; see `AlignedDevice.awaitGroups`).
            dev.awaitGroups([dirRecord])
            if remaining.isEmpty && !keepOpen {
                try release(f)
            } else {
                try removeFileNames(f, gone)
            }
        }
        if remaining.isEmpty && keepOpen { orphans.insert(f.record) }
        let now = NTFSTime.now()
        try touch(dirRecord, modified: now)
        // The file's change time follows its link count, as on other file systems.
        if !remaining.isEmpty { try? patchStandardInfo(f.record, unordered: true) { v in v.put64(0x10, now) } }
    }

    /// Frees a file whose index entries are gone. In this order, each step safe if the ones
    /// after it never happen (see `AlignedDevice`): the base record (the file is gone; its
    /// extension records, no longer named by a record in use, are only leftovers), then the
    /// extension records, then the reparse point index entry (an entry for a file that is not
    /// there is harmless, a link missing from it is not), then the clusters, which nothing
    /// refers to any more.
    private func release(_ f: NTFSFile) throws {
        // Only extension records that really belong to the file (a damaged list could name
        // another file's record).
        let own = f.extensionRecords.filter { n in
            guard let r = try? readRecord(n) else { return false }
            return r.inUse && r.isExtension && r.baseRecord == f.record
        }
        try releaseRecords([f.record] + own)
        pendingDirUpdates.remove(f.record)
        if f.attribute(.reparsePoint) != nil { try reparseIndexRemove(reference: f.reference) }
        // Windows gives many files an object ID (link tracking, Office, OneDrive); its entry in
        // $Extend\$ObjId:$O must go with the file, or the index points at a free (later reused)
        // record and Windows chkdsk reports it. Like a $R entry, one left behind by an interruption
        // is harmless; a failure here leaves what earlier versions always left, so it doesn't
        // fail the delete.
        if let oid = f.attribute(.objectID), !oid.nonResident, oid.value.count >= 16 {
            try? objectIdIndexRemove(guid: Array(oid.value[0..<16]), reference: f.reference)
        }
        for a in f.attributes where a.nonResident { try freeClusters(a.runs) }
    }

    static let objectIdIndexName = Array("$O".utf16)

    /// Removes a file's entry from the object ID index ($Extend\$ObjId:$O: key the 16-byte GUID,
    /// data starting with the file reference). Nothing to do without the index or the entry.
    func objectIdIndexRemove(guid: [UInt8], reference: UInt64) throws {
        guard let ext = try? file(MFTRef.extend), let e = try? lookup(ext, name: "$ObjId") else { return }
        let f = try file(e.record)
        guard let root = f.attribute(.indexRoot, name: Self.objectIdIndexName), root.fragments.first?.record == f.record,
              let entries = try viewIndexEntries(f, name: Self.objectIdIndexName) else { return }
        func matches(_ k: [UInt8], _ d: [UInt8]) -> Bool { k == guid && d.count >= 8 && d.u64(0) == reference }
        guard entries.contains(where: { matches($0.key, $0.data) }) else { return }
        try updateViewIndex(f.record, name: Self.objectIdIndexName) { ks in ks.removeAll { matches($0.key, $0.data) } }
    }

    /// Frees a file that was unlinked while open, once its last user is gone.
    public func releaseOrphan(_ record: UInt64, sequence: UInt16) throws {
        lock.lock(); defer { lock.unlock() }
        guard orphans.contains(record) else { return }
        let f = try file(record)
        guard f.sequence == sequence, f.fileNames.isEmpty else { orphans.remove(record); return }
        try beginWriting()
        // Its directory entries went in an earlier change; whatever of its directories is
        // still on its way to the disk goes first.
        dev.awaitAllWrites()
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
    private func namesToRemove(_ f: NTFSFile, entry e: DirEntry, in dir: NTFSFile) throws -> [FileNameAttr] {
        // Use the namespace in the record when locating the attribute to remove. A
        // skipped, unreadable name could be a link that still needs the record.
        let names = f.fileNames
        guard names.count == f.attributes.filter({ $0.type == AttrType.fileName.rawValue }).count,
              names.allSatisfy({ !$0.name.isEmpty && $0.namespace <= 3 }),
              e.reference == f.reference, e.fileName.parentRecord == dir.record,
              e.fileName.namespace <= 3, e.fileName.namespace != 2,
              let stored = names.first(where: { $0.parentRecord == dir.record && $0.name == e.fileName.name }),
              stored.namespace != 2 else { throw NTFSError.corrupt("file names of record \(f.record)") }
        let aliases = names.filter { $0.namespace == 2 }
        guard let dos = aliases.first else { return [stored] }
        let partners = names.filter { $0.namespace == 1 && $0.parentRecord == dos.parentRecord }
        guard aliases.count == 1, !partners.isEmpty else { throw NTFSError.corrupt("DOS name of record \(f.record)") }
        guard dos.parentRecord == dir.record else { return [stored] }

        // Lookup by alias returns the long name from the record. Check both raw keys
        // before removing either, so a stale namespace cannot leave an alias behind.
        for fn in [stored, dos] {
            let key = try indexEntry(dir, units: fn.name, exact: true)
            guard key.reference == f.reference, key.fileName.parentRecord == dir.record,
                  key.fileName.namespace == fn.namespace else {
                throw NTFSError.corrupt("index name of record \(f.record)")
            }
        }
        // With several Win32 names (hard links ntfs-3g makes beside the pair) the last one
        // takes the alias with it. The name the alias itself was used for (`viaAlias`: lookup
        // gave the first Win32 name for it) goes with the alias in any case: the 8.3 name is
        // what the caller wants gone, and its index entry would otherwise stay in the way of a
        // name put in its place.
        return stored.namespace == 1 && (partners.count == 1 || e.viaAlias) ? [stored, dos] : [stored]
    }

    /// The link count a record header must hold for `rs`: the number of $FILE_NAME attributes
    /// in the base record and its extension records, the DOS (8.3) names included. That is
    /// what Windows keeps there (a file with a Win32 name and a separate DOS name has 2), what
    /// Linux ntfs3 compares it with and what ntfs-3g adds and subtracts per name. The number of
    /// links user space sees (st_nlink) is another one: the names that are not DOS names.
    /// Every change of a file's names writes this number rather than adding to the old one,
    /// so a count that was off (see `CheckReport.leaks`) is right again afterwards.
    func nameCount(_ rs: FileRecords) -> UInt16 {
        var n = 0
        for rec in [rs.base] + rs.extensions {
            if let ed = rs.eds[rec] { n += ed.all(AttrType.fileName.rawValue).count }
        }
        return UInt16(min(n, Int(UInt16.max)))
    }

    /// Removes $FILE_NAMEs from the file's records (base or extension) and sets the link
    /// count to the names that are left (a DOS name removed with its Win32 name counts like
    /// any other); the attribute list, if any, is rebuilt and emptied extension records are
    /// freed.
    private func removeFileNames(_ f: NTFSFile, _ names: [FileNameAttr]) throws {
        var rs = try loadRecords(f.record)
        for rec in [f.record] + rs.extensions {
            var ed = rs.eds[rec]!
            for p in ed.all(AttrType.fileName.rawValue).reversed() {
                guard let cur = FileNameAttr(ed.residentValue(at: p)) else { continue }
                if names.contains(where: { $0.name == cur.name && $0.parentRecord == cur.parentRecord && $0.namespace == cur.namespace }) {
                    try ed.remove(at: p)
                }
            }
            rs.eds[rec] = ed
        }
        var counted = rs.eds[f.record]!
        counted.b.put16(0x12, nameCount(rs))
        rs.eds[f.record] = counted
        // When names are all that is left in the extension records and the base record has
        // room for them again, they come back and the attribute list goes away.
        var base = rs.eds[f.record]!
        if let p = base.find(AttrType.attributeList.rawValue) { try base.remove(at: p) }
        var back: [[UInt8]] = []
        var onlyNames = true
        for rec in rs.extensions {
            let ed = rs.eds[rec]!
            for h in ed.attributeHeaders() {
                if h.type == AttrType.fileName.rawValue, !h.nonResident {
                    back.append(Array(ed.b[h.offset..<h.offset + Int(ed.b.u32(h.offset + 4))]))
                } else { onlyNames = false }
            }
        }
        if onlyNames, !back.isEmpty, back.reduce(0, { $0 + $1.count }) <= base.free {
            for var attr in back {
                attr.put16(14, base.nextInstance())
                try base.insert(attr)
            }
            rs.eds[f.record] = base
            for rec in rs.extensions {
                var ed = rs.eds[rec]!
                for p in ed.all(AttrType.fileName.rawValue).reversed() { try ed.remove(at: p) }
                rs.eds[rec] = ed
            }
        }
        try commitRecords(&rs)
    }

    /// Ensures the base record can take a $FILE_NAME of `nameUnits` UTF-16 units once `removing`
    /// is gone (`makeRoomInBase`: attributes move to extension records, the attribute list to
    /// clusters, a directory's index root entries to blocks, a file's resident data to clusters).
    /// Running out of room is noSpace: the name itself is valid.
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
        let r = try readRecord(record)
        _ = try makeRoomInBase(record, bytes: r.bytesAllocated - r.bytesInUse + missing)
        guard try deficit() == 0 else { throw NTFSError.noSpace }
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

    // MARK: Hard links

    /// The most links a file may have (the NTFS limit; a DOS 8.3 name is not a link).
    public static let maximumLinkCount = 1024

    /// Writes `rs` with one more $FILE_NAME: in the base record when it (and the attribute
    /// list) fits there, else in an extension record with room, else in a new extension record.
    /// Call inside `undoable`: a new record's bit is given back by the undo when this fails.
    private func commitAddingName(_ rs0: FileRecords, _ fn: FileNameAttr, deferCleanup: Bool = false) throws -> CommitCleanup {
        let value = fn.encoded()
        let size = AttrEncode.resident(type: .fileName, value: value, indexed: true, instance: 0).count
        if rs0.eds[rs0.base]!.free >= size {
            var rs = rs0
            var ed = rs.eds[rs.base]!
            try ed.insert(AttrEncode.resident(type: .fileName, value: value, indexed: true, instance: ed.nextInstance()))
            rs.eds[rs.base] = ed
            // With the name there the attribute list may no longer fit: then the name moves out.
            do { return try commitRecords(&rs, deferCleanup: deferCleanup) } catch NTFSError.noSpace {}
        }
        var rs = rs0
        let target: UInt64
        if let t = rs.extensions.first(where: { rs.eds[$0]!.free >= size }) { target = t } else { target = try addExtensionRecord(&rs) }
        let allocated = rs.newRecords
        do {
            var ext = rs.eds[target]!
            try ext.insert(AttrEncode.resident(type: .fileName, value: value, indexed: true, instance: ext.nextInstance()))
            rs.eds[target] = ext
            return try commitRecords(&rs, deferCleanup: deferCleanup)
        } catch {
            // The caller may go on (make room, try again): the record taken here is given back.
            for n in allocated { try? freeRecordBit(n) }
            throw error
        }
    }

    /// Makes a hard link: gives the file `record` one more name, `name` in the directory
    /// `dirRecord` (the same directory as another name of it, or any other). The file gets one
    /// more $FILE_NAME (in its base record, or in an extension record once that is full), the
    /// directory an index entry for it, and the record's link count (the number of its
    /// $FILE_NAMEs, DOS names included) goes up; all of it is one
    /// change, so a failure (typically noSpace) leaves the file and the directory as they were.
    /// Directories can't be linked (notPermitted, EPERM), nor system files or files already
    /// deleted; a file holds at most `maximumLinkCount` names (tooManyLinks, EMLINK).
    @discardableResult
    public func link(record: UInt64, sequence: UInt16? = nil, to dirRecord: UInt64, name: String) throws -> NTFSFile {
        lock.lock(); defer { lock.unlock() }
        let units = try checkName(name)
        let f = try live(record, sequence)
        // A directory symbolic link or junction is a directory record too: one name only.
        guard !f.isDirectory else { throw NTFSError.notPermitted("hard link to a directory") }
        if f.record < MFTRef.firstUser { throw NTFSError.readOnly("system file") }
        let names = f.fileNames
        // A file deleted while open has no name left to link from.
        guard !orphans.contains(record), let any = names.first(where: { $0.namespace != 2 }) else { throw NTFSError.notFound }
        let dir = try file(dirRecord)
        guard dir.isDirectory else { throw NTFSError.notDirectory }
        try checkCanAddEntries(dir)
        if (try? lookup(dir, name: name)) != nil { throw NTFSError.exists }
        // The limit is on links as Windows counts them: the names that are not DOS names. (The
        // header count is one higher for a file with a DOS name.)
        guard names.filter({ $0.namespace != 2 }).count < Self.maximumLinkCount, names.count < Int(UInt16.max) else {
            throw NTFSError.tooManyLinks
        }
        try beginWriting()

        // The new name carries the same copies of the times, sizes and flags as the others.
        let si = f.standardInfo ?? []
        let now = NTFSTime.now()
        // A file that has a DOS (8.3) alias gets POSIX names for its links, as Windows gives
        // them: the alias then still pairs with exactly one Win32 name.
        let hasAlias = names.contains { $0.namespace == 2 }
        var fn = FileNameAttr(parent: dir.reference, name: units, namespace: hasAlias ? 0 : namespace(for: units),
                              time: si.count >= 8 ? si.u64(0) : now,
                              fileAttributes: si.count >= 0x24 ? si.u32(0x20) & ~FileAttr.directory : any.fileAttributes)
        if si.count >= 0x20 { fn.modified = si.u64(8); fn.mftChanged = now; fn.accessed = si.u64(0x18) }
        fn.reparseTag = any.reparseTag
        if let d = f.data {
            fn.dataSize = d.size
            fn.allocatedSize = sizeOnDisk(d)
        }
        let size = AttrEncode.resident(type: .fileName, value: fn.encoded(), indexed: true, instance: 0).count

        try undoable {
            /// The file's records as they are now, with the link count the new name makes.
            func records() throws -> FileRecords {
                var rs = try loadRecords(record)
                var ed = rs.eds[record]!
                ed.b.put16(0x12, nameCount(rs) &+ 1)
                rs.eds[record] = ed
                return rs
            }
            // A full base record first makes room the cheap way (a descriptor to $Secure,
            // streams and runlists to extension records, the list to clusters); what is still
            // missing is no failure, the name then lives in an extension record.
            if try readRecord(record).bytesAllocated - readRecord(record).bytesInUse < size {
                do { _ = try makeRoomInBase(record, bytes: size, steps: []) } catch NTFSError.noSpace {}
            }
            do {
                _ = try commitAddingName(try records(), fn)
            } catch NTFSError.noSpace {
                // Not even the attribute list's header fits in the base record: resident data
                // moves out to clusters or names to extension records, then once more.
                guard try makeRoomInBase(record, bytes: 0x60) else { throw NTFSError.noSpace }
                _ = try commitAddingName(try records(), fn)
            }
            try indexInsert(dir: dirRecord, reference: f.reference, fileName: fn)
        }
        try touch(dirRecord, modified: now)
        try patchStandardInfo(record, unordered: true) { v in v.put64(0x10, now) }
        return try file(record)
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
        let e = try lookup(src, name: name, record: expect.map(MFTRef.record))
        if let x = expect, MFTRef.record(x) != e.record || MFTRef.sequence(x) != MFTRef.sequence(e.reference) {
            throw NTFSError.notFound
        }
        let f = try file(e.record)
        if f.record < MFTRef.firstUser { throw NTFSError.readOnly("system file") }
        let dst = try file(toDir)
        guard dst.isDirectory else { throw NTFSError.notDirectory }
        if toDir != fromDir { try checkCanAddEntries(dst) }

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

        var tf: NTFSFile?
        var targetGone: [FileNameAttr] = []
        var ontoOwnAlias = false
        let found = try? lookup(dst, name: targetName ?? newName, record: targetExpect.map(MFTRef.record))
        if let x = targetExpect, let t = found,
           MFTRef.record(x) != t.record || MFTRef.sequence(x) != MFTRef.sequence(t.reference) {
            throw NTFSError.notFound
        }
        if let existing = found, existing.record == f.record {
            // Same file. Renaming one name onto another link of it is a POSIX no-op; renaming an
            // entry onto itself (or a case-only change of it) goes ahead.
            let sameEntry = existing.fileName.parentRecord == e.fileName.parentRecord &&
                namesEqualIgnoringCase(existing.fileName.name, e.fileName.name)
            if !sameEntry {
                // The exclusive form must not report a rename that did not happen.
                guard replace else { throw NTFSError.exists }
                return
            }
            // A name renamed to its own 8.3 alias: the alias makes way for the new name.
            ontoOwnAlias = existing.viaAlias
        } else if let existing = found {
            guard replace else { throw NTFSError.exists }
            let t = try file(existing.record)
            // A link to a directory is a directory record, but a link (not a directory) to macOS.
            let tDir = t.isDirectory && t.linkTag == nil, fDir = f.isDirectory && f.linkTag == nil
            if tDir != fDir { throw tDir ? NTFSError.isDirectory : NTFSError.notDirectory }
            if t.isDirectory, !(try list(t)).isEmpty { throw NTFSError.notEmpty }
            if t.record < MFTRef.firstUser { throw NTFSError.readOnly("system file") }
            targetGone = try namesToRemove(t, entry: existing, in: dst)
            if t.attribute(.reparsePoint) != nil {
                // As in `remove`: only a placeholder's last name is refused.
                let stays = t.fileNames.contains { n in n.namespace != 2 && !targetGone.contains(where: { $0.name == n.name && $0.parentRecord == n.parentRecord }) }
                if !stays {
                    do { try checkRemovableReparse(t) } catch { throw NTFSError.unsupported("replacing a Windows placeholder") }
                }
            }
            tf = t
        }

        var old = try namesToRemove(f, entry: e, in: src)
        // (`namesToRemove` has held the alias against its index entry; with one Win32 name
        // beside it, it is among the names to go already.)
        if ontoOwnAlias, let dos = f.fileNames.first(where: { $0.namespace == 2 && $0.parentRecord == dst.record }),
           !old.contains(where: { $0.namespace == 2 }) {
            old.append(dos)
        }
        try beginWriting()
        // Make room for the new $FILE_NAME in the base record before anything is changed. When
        // that can't be had (a file with many hard links: names never leave the base record to
        // make room), the name goes to an extension record instead (`commitAddingName`).
        do { try makeRoomForName(f.record, removing: old, nameUnits: units.count) } catch NTFSError.noSpace {}

        // Swap the names in the base record (old names may also sit in extension records of a
        // file with an attribute list; the list is rebuilt in the same commit).
        let g = try file(f.record)
        var rs = try loadRecords(g.record)
        let si = g.standardInfo ?? []
        // As in `link`: while the file keeps a DOS (8.3) alias (the name renamed is not the
        // alias's own Win32 name), the new name is a POSIX name, so the alias still pairs with
        // exactly one Win32 name.
        let keepsAlias = g.fileNames.contains { n in
            n.namespace == 2 && !old.contains(where: { $0.namespace == 2 && $0.name == n.name && $0.parentRecord == n.parentRecord })
        }
        var fn = FileNameAttr(parent: dst.reference, name: units, namespace: keepsAlias ? 0 : namespace(for: units),
                              time: si.count >= 8 ? si.u64(0) : NTFSTime.now(),
                              fileAttributes: (si.count >= 0x24 ? si.u32(0x20) : 0) | (g.isDirectory ? FileAttr.directory : 0))
        if si.count >= 0x20 { fn.modified = si.u64(8); fn.mftChanged = NTFSTime.now(); fn.accessed = si.u64(0x18) }
        // Keep the reparse tag / EA size field the index entries carry.
        fn.reparseTag = e.fileName.reparseTag
        if !g.isDirectory, let d = g.data {
            fn.dataSize = d.size
            fn.allocatedSize = sizeOnDisk(d)
        }
        for rec in [g.record] + rs.extensions {
            var x = rs.eds[rec]!
            for p in x.all(AttrType.fileName.rawValue).reversed() {
                guard let cur = FileNameAttr(x.residentValue(at: p)) else { continue }
                if old.contains(where: { $0.name == cur.name && $0.parentRecord == cur.parentRecord && $0.namespace == cur.namespace }) {
                    try x.remove(at: p)
                }
            }
            rs.eds[rec] = x
        }
        // The names that stay plus the new one (a DOS alias dropped with its Win32 name is
        // one name less, like any other).
        var ed = rs.eds[g.record]!
        ed.b.put16(0x12, nameCount(rs) &+ 1)
        rs.eds[g.record] = ed
        // Index changes. The replaced file only loses its index entries here; it is released
        // after the new entry is in place. The record switch and the index changes are one
        // undoable change: when any step fails (typically noSpace in a full directory or on a
        // full volume), the records, the indexes and the cluster and record bitmaps are put back
        // exactly as they were, so no name is lost.
        // On the disk (see `AlignedDevice`): the old entries go first (the file's and the
        // replaced file's), then the record takes its new name, then the new entry goes in.
        // Interrupted anywhere, every index entry matches a name of its record; a name may be
        // left that no directory lists for the moment (harmless, see `CheckReport.leaks`).
        let cleanup = try undoable { () throws -> CommitCleanup in
            for n in old { try indexRemove(dir: fromDir, reference: g.reference, name: n.name) }
            if let x = tf {
                for n in targetGone { try indexRemove(dir: toDir, reference: x.reference, name: n.name) }
            }
            // The records change their names only after every change of these directories still
            // on its way to the disk (see `remove`).
            dev.awaitGroups([fromDir, toDir])
            // Running short of room here is noSpace, not the name's fault.
            let cleanup = try commitAddingName(rs, fn, deferCleanup: true)
            try indexInsert(dir: toDir, reference: g.reference, fileName: fn)
            return cleanup
        }
        try finishCommit(cleanup)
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
