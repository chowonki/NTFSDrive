import Foundation

// MARK: - Boot sector

public struct BootSector {
    public let bytesPerSector: Int
    public let sectorsPerCluster: Int
    public let clusterSize: Int
    public let totalSectors: UInt64
    public let mftLCN: UInt64
    public let mftMirrLCN: UInt64
    public let mftRecordSize: Int
    public let indexBlockSize: Int
    public let serial: UInt64

    public var totalClusters: UInt64 { totalSectors * UInt64(bytesPerSector) / UInt64(clusterSize) }

    public init(_ b: [UInt8]) throws {
        guard b.count >= 512, Array(b[3..<11]) == Array("NTFS    ".utf8), b.u16(510) == 0xAA55 else {
            throw NTFSError.notNTFS
        }
        bytesPerSector = Int(b.u16(0x0B))
        guard [256, 512, 1024, 2048, 4096].contains(bytesPerSector) else { throw NTFSError.corrupt("bytes/sector \(bytesPerSector)") }
        let spc = b.u8(0x0D)
        // Reject an impossible exponent before shifting or multiplying by the sector size.
        // Even with 256-byte sectors, 2 MB holds at most 2^13 sectors.
        let exponent = 256 - Int(spc)
        guard spc <= 0x80 || exponent <= 13 else { throw NTFSError.corrupt("sectors/cluster") }
        sectorsPerCluster = spc <= 0x80 ? Int(spc) : 1 << exponent
        guard sectorsPerCluster > 0, sectorsPerCluster <= (2 << 20) / bytesPerSector else {
            throw NTFSError.corrupt("sectors/cluster")
        }
        clusterSize = bytesPerSector * sectorsPerCluster
        totalSectors = b.u64(0x28)
        mftLCN = b.u64(0x30)
        mftMirrLCN = b.u64(0x38)
        // Keep every byte offset on the volume within Int64, so cluster arithmetic can't overflow.
        guard totalSectors > 0, totalSectors <= UInt64(Int64.max) / UInt64(bytesPerSector) else {
            throw NTFSError.corrupt("total sectors \(totalSectors)")
        }
        let clusters = totalSectors * UInt64(bytesPerSector) / UInt64(clusterSize)
        guard mftLCN < clusters, mftMirrLCN < clusters else { throw NTFSError.corrupt("MFT location") }
        let cs = clusterSize
        // Positive: clusters per record; negative: log2 of the size in bytes.
        func recordSize(_ v: Int8) -> Int { v > 0 ? Int(v) * cs : (-Int(v) < 31 ? 1 << -Int(v) : 0) }
        mftRecordSize = recordSize(b.i8(0x40))
        indexBlockSize = recordSize(b.i8(0x44))
        serial = b.u64(0x48)
        guard mftRecordSize >= 256, mftRecordSize <= 65536, indexBlockSize >= 256, indexBlockSize <= 65536 else {
            throw NTFSError.corrupt("record sizes \(mftRecordSize)/\(indexBlockSize)")
        }
    }
}

// MARK: - Multi-sector transfer protection (fixups)

enum Fixup {
    /// Verifies and removes the update sequence from a record read from disk ("FILE" / "INDX").
    static func apply(_ b: inout [UInt8], sectorSize: Int = 512) throws {
        guard b.count >= 8 else { throw NTFSError.corrupt("update sequence") }
        let usaOfs = Int(b.u16(4)), usaCount = Int(b.u16(6))
        guard usaCount >= 1, usaOfs + usaCount * 2 <= b.count, (usaCount - 1) * sectorSize <= b.count else {
            throw NTFSError.corrupt("update sequence")
        }
        let usn = b.u16(usaOfs)
        for i in 1..<usaCount {
            let end = i * sectorSize - 2
            guard b.u16(end) == usn else { throw NTFSError.corrupt("torn write (fixup mismatch)") }
            b.put16(end, b.u16(usaOfs + 2 * i))
        }
    }

    /// Increments the update sequence number and protects the record for writing.
    static func protect(_ b: inout [UInt8], sectorSize: Int = 512) {
        let usaOfs = Int(b.u16(4)), usaCount = Int(b.u16(6))
        var usn = b.u16(usaOfs) &+ 1
        if usn == 0 || usn == 0xFFFF { usn = 1 }
        b.put16(usaOfs, usn)
        for i in 1..<usaCount {
            let end = i * sectorSize - 2
            b.put16(usaOfs + 2 * i, b.u16(end))
            b.put16(end, usn)
        }
    }
}

// MARK: - Attributes

public enum AttrType: UInt32 {
    case standardInformation = 0x10
    case attributeList = 0x20
    case fileName = 0x30
    case objectID = 0x40
    case securityDescriptor = 0x50
    case volumeName = 0x60
    case volumeInformation = 0x70
    case data = 0x80
    case indexRoot = 0x90
    case indexAllocation = 0xA0
    case bitmap = 0xB0
    case reparsePoint = 0xC0
    case eaInformation = 0xD0
    case ea = 0xE0
    case loggedUtilityStream = 0x100
    case end = 0xFFFF_FFFF
}

public struct Run: Equatable {
    public var vcn: Int64
    public var length: Int64
    /// nil = sparse (no clusters allocated).
    public var lcn: Int64?
}

/// One attribute record as stored in an MFT record (a non-resident attribute may be split over
/// several records; `Attribute` merges those).
struct AttrRecord {
    var type: UInt32
    var name: [UInt16]
    var nonResident: Bool
    var flags: UInt16
    var instance: UInt16
    var value: [UInt8] = []          // resident
    var lowestVCN: Int64 = 0
    var highestVCN: Int64 = -1
    var compressionUnit: Int = 0
    var allocatedSize: UInt64 = 0
    var dataSize: UInt64 = 0
    var initializedSize: UInt64 = 0
    var runs: [Run] = []
    /// Non-resident: where the mapping pairs and the name start in the attribute record (a
    /// compressed or sparse attribute's header is 0x48 bytes, with its compressed size at 0x40).
    var mappingPairsOffset: Int = 0
    var nameOffset: Int = 0
    /// The field at 0x40 of the long header (bytes actually allocated), when the record has one.
    var compressedSize: UInt64? = nil
    var record: UInt64 = 0          // MFT record holding it
    var offset: Int = 0              // byte offset inside that record
    var length: Int = 0              // length of the attribute record

    var isCompressed: Bool { flags & 0x0001 != 0 }
    var isEncrypted: Bool { flags & 0x4000 != 0 }
    var isSparse: Bool { flags & 0x8000 != 0 }
}

/// An attribute with all its fragments merged.
public struct Attribute {
    public var type: UInt32
    public var name: [UInt16]
    public var nonResident: Bool
    public var flags: UInt16
    public var value: [UInt8]
    public var compressionUnit: Int
    public var allocatedSize: UInt64
    public var dataSize: UInt64
    public var initializedSize: UInt64
    public var runs: [Run]
    /// Where the fragments live (record, offset) — the writer updates them in place.
    var fragments: [AttrRecord]
    /// The base record of the file the attribute belongs to (fragments may live in its
    /// extension records).
    var owner: UInt64 = 0
    /// Set when the stored bytes are not the file's contents (e.g. the unnamed $DATA of a dedup
    /// or cloud placeholder, or of a WOF-compressed file whose stream can't be used): reading
    /// fails with EIO instead of returning them.
    public var unavailableReason: String? = nil
    /// Set on the unnamed $DATA of a file compressed by the Windows Overlay Filter: its
    /// contents are read from the file's WofCompressedData stream (WOF.swift).
    var wof: WOFSource? = nil

    public var isCompressed: Bool { flags & 0x0001 != 0 }
    public var isEncrypted: Bool { flags & 0x4000 != 0 }
    public var isSparse: Bool { flags & 0x8000 != 0 }
    public var size: UInt64 { nonResident ? dataSize : UInt64(value.count) }
    /// Clusters the attribute really occupies (holes of a sparse attribute don't count).
    public var allocatedClusters: Int64 { runs.reduce(Int64(0)) { $0 + ($1.lcn == nil ? 0 : $1.length) } }
    public var nameString: String { String(utf16Units: name) }
}

enum Runlist {
    static func decode(_ b: [UInt8], from start: Int, to end: Int, startVCN: Int64) throws -> [Run] {
        var runs: [Run] = []
        var p = start
        var vcn = startVCN
        var lcn: Int64 = 0
        while p < end, b[p] != 0 {
            let h = b[p]
            let lenBytes = Int(h & 0x0F), ofsBytes = Int(h >> 4)
            p += 1
            guard lenBytes > 0, lenBytes <= 8, ofsBytes <= 8, p + lenBytes + ofsBytes <= end else {
                throw NTFSError.corrupt("mapping pairs")
            }
            var len: Int64 = 0
            for i in 0..<lenBytes { len |= Int64(b[p + i]) << (8 * Int64(i)) }
            p += lenBytes
            guard len > 0 else { throw NTFSError.corrupt("zero-length run") }
            if ofsBytes == 0 {
                runs.append(Run(vcn: vcn, length: len, lcn: nil))
            } else {
                var delta: Int64 = 0
                for i in 0..<ofsBytes { delta |= Int64(b[p + i]) << (8 * Int64(i)) }
                if b[p + ofsBytes - 1] & 0x80 != 0, ofsBytes < 8 { delta -= Int64(1) << (8 * Int64(ofsBytes)) } // sign-extend
                p += ofsBytes
                let (next, overflow) = lcn.addingReportingOverflow(delta)
                guard !overflow, next >= 0 else { throw NTFSError.corrupt("LCN out of range") }
                lcn = next
                guard !lcn.addingReportingOverflow(len).overflow else { throw NTFSError.corrupt("run past the volume") }
                runs.append(Run(vcn: vcn, length: len, lcn: lcn))
            }
            let (nextVCN, overflow) = vcn.addingReportingOverflow(len)
            guard !overflow else { throw NTFSError.corrupt("VCN out of range") }
            vcn = nextVCN
        }
        return runs
    }

    /// Encodes runs (must start at `runs[0].vcn` and be contiguous in VCN), terminated by 0.
    static func encode(_ runs: [Run]) -> [UInt8] {
        var out: [UInt8] = []
        var prevLCN: Int64 = 0
        func bytesSigned(_ v: Int64) -> [UInt8] {
            var r: [UInt8] = []
            var v = v
            while true {
                let byte = UInt8(truncatingIfNeeded: v)
                r.append(byte)
                v >>= 8
                if (v == 0 && byte & 0x80 == 0) || (v == -1 && byte & 0x80 != 0) { break }
            }
            return r
        }
        for r in runs {
            // Windows decodes the length as signed too: 128 clusters must be "80 00", not "80".
            let len = bytesSigned(r.length)
            if let lcn = r.lcn {
                let ofs = bytesSigned(lcn - prevLCN)
                out.append(UInt8(ofs.count << 4 | len.count))
                out += len + ofs
                prevLCN = lcn
            } else {
                out.append(UInt8(len.count))
                out += len
            }
        }
        out.append(0)
        return out
    }
}

// MARK: - MFT record

struct MFTRecord {
    var number: UInt64
    var bytes: [UInt8]      // fixups removed

    var isValid: Bool { bytes.count >= 48 && Array(bytes[0..<4]) == Array("FILE".utf8) }
    var sequence: UInt16 { bytes.u16(0x10) }
    var linkCount: UInt16 { bytes.u16(0x12) }
    var attrsOffset: Int { Int(bytes.u16(0x14)) }
    var flags: UInt16 { bytes.u16(0x16) }
    var inUse: Bool { flags & 1 != 0 }
    var isDirectory: Bool { flags & 2 != 0 }
    var bytesInUse: Int { Int(bytes.u32(0x18)) }
    var bytesAllocated: Int { Int(bytes.u32(0x1C)) }
    var baseRecord: UInt64 { bytes.u64(0x20) & 0x0000_FFFF_FFFF_FFFF }
    /// An extension record has a base reference. Compare the whole reference: $MFT's own
    /// extension records point at record 0 (with its sequence number 1).
    var isExtension: Bool { bytes.u64(0x20) != 0 }
    var nextInstance: UInt16 { bytes.u16(0x28) }

    /// Both parsing and editing must keep the value within its own resident attribute,
    /// past the fixed header and any name. An editor may be working on a raw record.
    static func residentRange(_ bytes: [UInt8], at p: Int, limit: Int) throws -> Range<Int> {
        guard p >= 0, limit <= bytes.count, p <= limit - 0x18, bytes[p + 8] == 0 else {
            throw NTFSError.corrupt("resident header")
        }
        let len = Int(bytes.u32(p + 4)), vLen = Int(bytes.u32(p + 0x10)), vOfs = Int(bytes.u16(p + 0x14))
        let nameLen = Int(bytes[p + 9]), nameOfs = Int(bytes.u16(p + 10))
        guard len % 8 == 0, len <= limit - p, vOfs >= 0x18, vOfs + vLen <= len,
              nameLen == 0 || (nameOfs >= 0x18 && nameOfs + nameLen * 2 <= vOfs) else {
            throw NTFSError.corrupt("resident value")
        }
        return (p + vOfs)..<(p + vOfs + vLen)
    }

    func attributes() throws -> [AttrRecord] {
        var out: [AttrRecord] = []
        var p = attrsOffset
        let limit = min(bytesInUse, bytes.count)
        while p + 8 <= limit {
            let type = bytes.u32(p)
            if type == AttrType.end.rawValue { break }
            let len = Int(bytes.u32(p + 4))
            guard len >= 16, len % 8 == 0, p + len <= limit else { throw NTFSError.corrupt("attribute length in record \(number)") }
            let nonRes = bytes[p + 8] != 0
            let nameLen = Int(bytes[p + 9]), nameOfs = Int(bytes.u16(p + 10))
            guard nameOfs + nameLen * 2 <= len else { throw NTFSError.corrupt("attribute name") }
            var a = AttrRecord(type: type, name: bytes.utf16(p + nameOfs, count: nameLen), nonResident: nonRes,
                               flags: bytes.u16(p + 12), instance: bytes.u16(p + 14))
            a.record = number
            a.offset = p
            a.length = len
            if nonRes {
                guard type != AttrType.fileName.rawValue else { throw NTFSError.corrupt("non-resident $FILE_NAME") }
                guard len >= 0x40 else { throw NTFSError.corrupt("non-resident header") }
                a.lowestVCN = Int64(bitPattern: bytes.u64(p + 0x10))
                a.highestVCN = Int64(bitPattern: bytes.u64(p + 0x18))
                let mpOfs = Int(bytes.u16(p + 0x20))
                a.compressionUnit = Int(bytes[p + 0x22])
                a.allocatedSize = bytes.u64(p + 0x28)
                a.dataSize = bytes.u64(p + 0x30)
                a.initializedSize = bytes.u64(p + 0x38)
                guard mpOfs < len else { throw NTFSError.corrupt("mapping pairs offset") }
                a.mappingPairsOffset = mpOfs
                a.nameOffset = nameOfs
                if a.flags & 0x80FF != 0, mpOfs >= 0x48, len >= 0x48, nameLen == 0 || nameOfs >= 0x48 {
                    a.compressedSize = bytes.u64(p + 0x40)
                }
                a.runs = try Runlist.decode(bytes, from: p + mpOfs, to: p + len, startVCN: a.lowestVCN)
            } else {
                a.value = Array(bytes[try Self.residentRange(bytes, at: p, limit: limit)])
            }
            out.append(a)
            p += len
        }
        return out
    }
}

// MARK: - $FILE_NAME

public struct FileNameAttr {
    public var parent: UInt64          // MFT reference (record | seq << 48)
    public var created: UInt64
    public var modified: UInt64
    public var mftChanged: UInt64
    public var accessed: UInt64
    public var allocatedSize: UInt64
    public var dataSize: UInt64
    public var fileAttributes: UInt32
    public var reparseTag: UInt32
    public var namespace: UInt8        // 0 POSIX, 1 Win32, 2 DOS, 3 Win32&DOS
    public var name: [UInt16]

    public var parentRecord: UInt64 { parent & 0x0000_FFFF_FFFF_FFFF }
    public var nameString: String { String(utf16Units: name) }

    init?(_ v: [UInt8]) {
        guard v.count >= 0x42 else { return nil }
        parent = v.u64(0)
        created = v.u64(8); modified = v.u64(0x10); mftChanged = v.u64(0x18); accessed = v.u64(0x20)
        allocatedSize = v.u64(0x28); dataSize = v.u64(0x30)
        fileAttributes = v.u32(0x38); reparseTag = v.u32(0x3C)
        let n = Int(v[0x40])
        namespace = v[0x41]
        guard v.count >= 0x42 + 2 * n else { return nil }
        name = v.utf16(0x42, count: n)
    }

    init(parent: UInt64, name: [UInt16], namespace: UInt8, time: UInt64, fileAttributes: UInt32) {
        self.parent = parent
        created = time; modified = time; mftChanged = time; accessed = time
        allocatedSize = 0; dataSize = 0
        self.fileAttributes = fileAttributes; reparseTag = 0
        self.namespace = namespace
        self.name = name
    }

    func encoded() -> [UInt8] {
        var v = [UInt8].zeros(0x42 + 2 * name.count)
        v.put64(0, parent)
        v.put64(8, created); v.put64(0x10, modified); v.put64(0x18, mftChanged); v.put64(0x20, accessed)
        v.put64(0x28, allocatedSize); v.put64(0x30, dataSize)
        v.put32(0x38, fileAttributes); v.put32(0x3C, reparseTag)
        v[0x40] = UInt8(name.count); v[0x41] = namespace
        for (i, c) in name.enumerated() { v.put16(0x42 + 2 * i, c) }
        return v
    }
}

/// File attribute flags ($STANDARD_INFORMATION / $FILE_NAME).
public enum FileAttr {
    public static let readOnly: UInt32 = 0x0001
    public static let hidden: UInt32 = 0x0002
    public static let system: UInt32 = 0x0004
    public static let archive: UInt32 = 0x0020
    public static let sparse: UInt32 = 0x0200
    public static let reparsePoint: UInt32 = 0x0400
    public static let compressed: UInt32 = 0x0800
    public static let encrypted: UInt32 = 0x4000
    public static let directory: UInt32 = 0x1000_0000   // "has $I30 index" (FILE_NAME only)
}
