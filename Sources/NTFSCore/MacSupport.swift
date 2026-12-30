import Foundation

// What the FSKit extension needs from the engine beyond plain file operations: stateless
// directory cookies, BSD file flags, Mac time rules and the volume label.

/// Directory enumeration cookies that need no per-listing state, so a listing can always be
/// resumed. A cookie holds the position (1-based) of the entry it follows in the directory's
/// collation order (28 bits), that entry's sort key (16 bits: its first UTF-16 unit as the
/// collation upcases it, so keys never decrease along a listing) and a 20-bit hash of its name.
/// Resuming takes the entry at that position when it still has that key and hash, else the
/// entry of that name wherever it moved to. Names of recently handed-out cookies are also
/// remembered (a bounded table, a cookie per position and name, so listing the same
/// directories again doesn't grow it); when the entry itself is gone (a deleting listing such
/// as `rm -rf`) that name finds where it would sort. When the name was forgotten too, the
/// listing goes on at the first entry with the cookie's sort key: everything before it was
/// listed already, so nothing is skipped (entries sharing that first character may come
/// twice, which readers tolerate; skipping would leave files behind).
public final class DirectoryCookies {
    /// Cookies after "." and ".." (listings without attributes start with them).
    public static let afterDot: UInt64 = 1
    public static let afterDotDot: UInt64 = 2

    private let lock = NSLock()
    private var names: [UInt64: [UInt16]] = [:]
    private var order: [UInt64] = []
    private let limit: Int
    private let sortKey: ([UInt16]) -> UInt16

    /// `sortKey` must be the first unit of a name as the directory's collation upcases it
    /// (`NTFSVolume.collationKey`); the default upcases ASCII only.
    public init(limit: Int = 16384, sortKey: @escaping ([UInt16]) -> UInt16 = DirectoryCookies.asciiKey) {
        self.limit = max(limit, 16)
        self.sortKey = sortKey
    }

    public static func asciiKey(_ name: [UInt16]) -> UInt16 {
        guard let c = name.first else { return 0 }
        return c >= 0x61 && c <= 0x7A ? c - 0x20 : c
    }

    static func hash(_ name: [UInt16]) -> UInt32 {
        var h: UInt32 = 2_166_136_261
        for u in name {
            h = (h ^ UInt32(u & 0xFF)) &* 16_777_619
            h = (h ^ UInt32(u >> 8)) &* 16_777_619
        }
        return h & 0xF_FFFF
    }

    private static let maxPosition = (1 << 28) - 1

    /// The cookie for continuing after entry `index` (0-based) named `name`.
    public func cookie(after index: Int, name: [UInt16]) -> UInt64 {
        let pos = UInt64(min(index + 1, Self.maxPosition))
        let c = pos << 36 | UInt64(sortKey(name)) << 20 | UInt64(Self.hash(name))
        lock.lock(); defer { lock.unlock() }
        if names[c] == nil {
            order.append(c)
            if order.count > limit {
                let drop = limit / 4
                for old in order.prefix(drop) { names[old] = nil }
                order.removeFirst(drop)
            }
        }
        names[c] = name
        return c
    }

    /// Where to continue in `entries` (names in collation order) for `cookie`.
    public func resumeIndex(_ cookie: UInt64, entries: [[UInt16]], compare: ([UInt16], [UInt16]) -> Int) -> Int {
        let pos = Int(cookie >> 36)
        guard pos >= 1 else { return 0 }   // the initial cookie, or the ones after "." and ".."
        let key = UInt16(truncatingIfNeeded: cookie >> 20), h = UInt32(cookie & 0xF_FFFF)
        func same(_ e: [UInt16]) -> Bool { Self.hash(e) == h && sortKey(e) == key }
        if pos - 1 < entries.count, same(entries[pos - 1]) { return pos }
        lock.lock()
        let remembered = names[cookie]
        lock.unlock()
        if let name = remembered, same(name) {
            if let i = entries.firstIndex(of: name) { return i + 1 }
            return entries.firstIndex(where: { compare($0, name) > 0 }) ?? entries.count
        }
        // The entry that moved: the one with that key and hash nearest to the old position.
        var best: Int?
        for (i, e) in entries.enumerated() where same(e) {
            if best == nil || abs(i - (pos - 1)) < abs(best! - (pos - 1)) { best = i }
        }
        if let b = best { return b + 1 }
        // Gone and forgotten: entries with a smaller key sort before it and were listed.
        return entries.firstIndex { sortKey($0) >= key } ?? entries.count
    }
}

/// BSD file flags (st_flags) and the NTFS file attributes they map to.
///   UF_HIDDEN    ↔ FILE_ATTRIBUTE_HIDDEN (files and folders). Not the volume's root folder:
///                  Windows marks it hidden and system on every volume, and a hidden root
///                  keeps the volume off the Finder desktop. It is never reported hidden,
///                  and the attribute is left as it is.
///   UF_IMMUTABLE → FILE_ATTRIBUTE_READONLY (files only: Finder's "Locked" and `chflags uchg`
///                  make a file read-only for Windows too). It is not reported back: Windows,
///                  Git for Windows (.git/objects) and copies from CDs mark many files
///                  READONLY, and an immutable file can't be deleted or renamed on the Mac at
///                  all (rm, git, rsync would fail with EPERM). A read-only file shows as mode
///                  0444 (0555 when executable) instead, and `chmod u+w` clears READONLY again (`setMacMode`), as
///                  before. Windows sets READONLY on folders to mark customized ones
///                  (desktop.ini), not to protect them, so a folder can't be locked (ENOTSUP).
/// Other protections (append-only, system immutable, no-unlink, opaque) can't be stored and are
/// refused with ENOTSUP rather than reported as set. Purely advisory flags (UF_NODUMP,
/// UF_TRACKED, UF_COMPRESSED, SF_ARCHIVED and the like, which copies carry along) are accepted
/// and not kept.
public enum MacFlags {
    public static let hidden: UInt32 = 0x0000_8000        // UF_HIDDEN
    public static let immutable: UInt32 = 0x0000_0002     // UF_IMMUTABLE
    /// UF_APPEND, UF_OPAQUE, SF_IMMUTABLE, SF_APPEND, SF_NOUNLINK.
    static let unsupportedProtections: UInt32 = 0x0000_0004 | 0x0000_0008 | 0x0002_0000 | 0x0004_0000 | 0x0010_0000

    public static func flags(fileAttributes a: UInt32, isDirectory: Bool, isRoot: Bool = false) -> UInt32 {
        !isRoot && a & FileAttr.hidden != 0 ? hidden : 0
    }
}

extension NTFSVolume {
    /// NTFS file name collation (the order of directory listings): <0, 0, >0.
    public func collate(_ a: [UInt16], _ b: [UInt16]) -> Int { compareNames(a, b) }

    /// A name's first unit as the collation upcases it (never decreasing along a listing).
    public func collationKey(_ name: [UInt16]) -> UInt16 { name.first.map(up) ?? 0 }

    /// Sets the BSD flags of a file or folder (see `MacFlags`).
    public func setMacFlags(record: UInt64, sequence: UInt16? = nil, flags: UInt32) throws {
        lock.lock(); defer { lock.unlock() }
        let f = try file(record)
        if let s = sequence, f.sequence != s { throw NTFSError.notFound }
        if flags & MacFlags.unsupportedProtections != 0 || (f.isDirectory && flags & MacFlags.immutable != 0) {
            throw NTFSError.unsupported("file flags 0x\(String(flags, radix: 16))")
        }
        var set: UInt32 = 0, clear: UInt32 = 0
        if record == MFTRef.root {
            // Never shown as hidden, so a request without it says nothing (see `MacFlags`).
        } else if flags & MacFlags.hidden != 0 { set |= FileAttr.hidden } else { clear |= FileAttr.hidden }
        // Locking makes a file read-only. A request without UF_IMMUTABLE leaves READONLY alone:
        // it is never reported as UF_IMMUTABLE, so its absence says nothing (chmod clears it).
        if !f.isDirectory, flags & MacFlags.immutable != 0 { set |= FileAttr.readOnly }
        let cur = f.fileAttributes
        if (cur | set) & ~clear == cur { return }
        try setFileAttributes(record: record, sequence: sequence, set: set, clear: clear)
    }

    /// Whether a regular file is marked executable (see `setMacMode`).
    public func isMacExecutable(_ f: NTFSFile) -> Bool {
        !f.isDirectory && f.linkTag == nil && f.attributes.contains {
            $0.type == AttrType.data.rawValue && !$0.name.isEmpty && MacXattr.isExecutableMarker($0.name)
        }
    }

    /// Applies a chmod to a regular file: no write permission at all makes it read-only
    /// (FILE_ATTRIBUTE_READONLY), any write permission clears that. Any execute permission is
    /// kept as an empty stream named "MacExecutable" (NTFS has nowhere else to keep it, and
    /// programs unpacked or copied onto the volume must stay runnable); Windows carries the
    /// stream along with the file. Other permission bits are not stored. Folders and links are
    /// left alone, and so is the mark on files whose streams can't be changed (Windows
    /// placeholders such as WOF-compressed files, system files): there chmod succeeds as it
    /// did before execute permission was kept.
    public func setMacMode(record: UInt64, sequence: UInt16? = nil, mode: UInt32) throws {
        lock.lock(); defer { lock.unlock() }
        let f = try file(record)
        if let s = sequence, f.sequence != s { throw NTFSError.notFound }
        guard !f.isDirectory, f.linkTag == nil else { return }
        let readOnly = mode & 0o222 == 0
        if (f.fileAttributes & FileAttr.readOnly != 0) != readOnly {
            try setFileAttributes(record: record, sequence: sequence, set: readOnly ? FileAttr.readOnly : 0,
                                  clear: readOnly ? 0 : FileAttr.readOnly)
        }
        try setMacExecutable(f, mode & 0o111 != 0)
    }

    /// Adds or removes the mark of an executable file (nothing on a file that can't carry it).
    func setMacExecutable(_ f: NTFSFile, _ executable: Bool) throws {
        guard !f.isDirectory, f.linkTag == nil, isMacExecutable(f) != executable else { return }
        if f.record < MFTRef.firstUser { return }
        if let tag = f.reparseTag, !ReparseTag.isNameSurrogate(tag) { return }
        if executable {
            try setStream(f.record, sequence: f.sequence, name: MacXattr.executableStream, value: [])
        } else if let a = namedStreams(f).first(where: { MacXattr.isExecutableMarker($0.name) }) {
            try removeStream(f.record, sequence: f.sequence, name: a.name)
        }
    }

    /// Sets times as macOS file systems do: a modification time set earlier than the creation
    /// time (without a creation time of its own) moves the creation time back with it, as APFS
    /// and HFS+ do. `cp -p`, `ditto` and the Finder copy only set the modification time, so this
    /// is what keeps a copied file's creation date at or before its modification date.
    public func setTimesFromMac(record: UInt64, sequence: UInt16? = nil, created: UInt64? = nil, modified: UInt64? = nil,
                                accessed: UInt64? = nil, changed: UInt64? = nil) throws {
        lock.lock(); defer { lock.unlock() }
        var birth = created
        if birth == nil, let m = modified {
            let f = try file(record)
            if let s = sequence, f.sequence != s { throw NTFSError.notFound }
            if m < f.created { birth = m }
        }
        try setTimes(record: record, sequence: sequence, created: birth, modified: modified, accessed: accessed, changed: changed)
    }

    // MARK: Volume label

    /// Longest label Windows accepts, in UTF-16 units.
    public static let maxVolumeNameLength = 32

    /// Renames the volume: $VOLUME_NAME of $Volume (record 3, which $MFTMirr also holds; the
    /// record write updates both). Stored NFC, as Windows writes names; at most 32 UTF-16 units.
    @discardableResult
    public func setVolumeName(_ name: String) throws -> String {
        let units = Array(name.precomposedStringWithCanonicalMapping.utf16)
        guard units.count <= Self.maxVolumeNameLength else { throw NTFSError.nameTooLong }
        guard !units.contains(where: { $0 < 0x20 }) else { throw NTFSError.invalidArgument("control character in volume name") }
        lock.lock(); defer { lock.unlock() }
        try beginWriting()
        var ed = RecordEditor(try readRecord(MFTRef.volume))
        var value = [UInt8].zeros(2 * units.count)
        for (i, u) in units.enumerated() { value.put16(2 * i, u) }
        if let p = ed.find(AttrType.volumeName.rawValue) {
            guard ed.b[p + 8] == 0 else { throw NTFSError.corrupt("$VOLUME_NAME is not resident") }
            try ed.setResidentValue(at: p, value)
        } else {
            try ed.insert(AttrEncode.resident(type: .volumeName, value: value, instance: ed.nextInstance()))
        }
        try commitBaseRecord(ed)
        volumeName = String(utf16Units: units)
        return volumeName
    }
}
