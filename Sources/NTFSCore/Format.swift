import Foundation

/// Creates a new, empty NTFS 3.1 volume on a block device (what Windows `format /fs:ntfs` or
/// `mkntfs` do). The layout follows the classic mkntfs layout that Windows accepts:
///
///   cluster 0            $Boot (8 KiB: boot sector + zeros)
///   next                 $MFT's $BITMAP
///   16 KiB               $MFT (27 records: 0-15 system files, 16-23 reserved, 24-26 $Extend files)
///   end of MFT zone      $AttrDef, $Bitmap, $Secure:$SDS, $UpCase
///   middle of volume     $MFTMirr, then $LogFile (filled with 0xFF: "never used")
///   last sector          backup boot sector
///
/// Directory indexes ("." and $Extend) are filled through the normal index code once the
/// volume can be opened, and the result is checked before returning.
public enum NTFSFormatter {
    public struct Options {
        public var label: String
        /// Cluster size in bytes; nil picks the Windows default for the volume size.
        public var clusterSize: Int?
        /// Partition start in sectors (boot sector "hidden sectors"); only matters for booting.
        public var hiddenSectors: UInt32
        /// Lays the root's security out as NTFS Drive 1.0.x did (its descriptor inside its own
        /// record, no security id, nothing for it in $Secure). Only for testing how volumes
        /// formatted by those versions are handled.
        public var legacyRootSecurity: Bool
        public init(label: String = "", clusterSize: Int? = nil, hiddenSectors: UInt32 = 0,
                    legacyRootSecurity: Bool = false) {
            self.label = label
            self.clusterSize = clusterSize
            self.hiddenSectors = hiddenSectors
            self.legacyRootSecurity = legacyRootSecurity
        }
    }

    public static let minimumSize: UInt64 = 8 << 20
    public static let maxLabelLength = 32

    /// The partition map in a whole disk's first two sectors ("GPT", "MBR"), or nil when there
    /// is none. Formatting such a disk would wipe every partition on it, so the formatters
    /// refuse it. GPT: the "EFI PART" header at LBA 1. MBR: the boot signature in a sector that
    /// is not a volume boot sector (those start with a jump) and holds at least one well-formed
    /// partition entry.
    public static func partitionMap(firstSectors b: [UInt8], sectorSize: Int) -> String? {
        guard sectorSize >= 512, b.count >= 2 * sectorSize else { return nil }
        if Array(b[sectorSize..<sectorSize + 8]) == Array("EFI PART".utf8) { return "GPT" }
        guard b[510] == 0x55, b[511] == 0xAA, b[0] != 0xEB, b[0] != 0xE9 else { return nil }
        for i in 0..<4 {
            let e = 446 + i * 16
            let status = b[e], type = b[e + 4]
            let count = UInt32(b[e + 12]) | UInt32(b[e + 13]) << 8 | UInt32(b[e + 14]) << 16 | UInt32(b[e + 15]) << 24
            if status == 0x00 || status == 0x80, type != 0, count != 0 { return "MBR" }
        }
        return nil
    }

    /// Windows' default cluster size for a volume of `bytes`.
    public static func defaultClusterSize(volumeBytes bytes: UInt64, sectorSize: Int) -> Int {
        let tb: UInt64 = 1 << 40
        let cs: Int
        switch bytes {
        case ..<(16 * tb): cs = 4096
        case ..<(32 * tb): cs = 8192
        case ..<(64 * tb): cs = 16384
        case ..<(128 * tb): cs = 32768
        default: cs = 65536
        }
        return max(cs, sectorSize)
    }

    /// Formats `device`. Everything previously on it is lost.
    public static func format(_ device: BlockDevice, options: Options = Options(),
                              progress: ((Double) -> Void)? = nil) throws {
        var f = try Layout(device: device, options: options)
        try f.write(progress: progress)
        progress?(0.9)
        try f.populateIndexes()
        progress?(1)
    }

    // MARK: - Layout

    private struct Layout {
        let dev: AlignedDevice
        let ss: Int                  // bytes per sector
        let cs: Int                  // cluster size
        let rs: Int                  // MFT record size
        let ibs = 4096               // index block size
        let totalSectors: UInt64     // excludes the backup boot sector
        let totalClusters: Int64
        let label: [UInt16]
        let hiddenSectors: UInt32
        let serial: UInt64
        let now: UInt64

        // Cluster positions.
        let bootClusters: Int64
        let mftBitmapLCN: Int64
        let mftLCN: Int64
        let mftRecords = 27
        let mftClusters: Int64
        var attrDefLCN: Int64 = 0, bitmapLCN: Int64 = 0, sdsLCN: Int64 = 0, upcaseLCN: Int64 = 0
        let mirrLCN: Int64
        let mirrClusters: Int64
        let logLCN: Int64
        let logBytes: Int64
        let bitmapBytes: Int          // $Bitmap data size
        let sdsBytes: Int
        let legacyRoot: Bool
        /// The $Secure entries and where they start in $SDS.
        let security: [(id: UInt32, descriptor: [UInt8], offset: Int)]

        init(device: BlockDevice, options: Options) throws {
            guard device.isWritable else { throw NTFSError.readOnly("device is read-only") }
            dev = AlignedDevice(device)
            ss = device.sectorSize
            guard [512, 1024, 2048, 4096].contains(ss) else { throw NTFSError.unsupported("sector size \(ss)") }
            guard device.size >= NTFSFormatter.minimumSize else {
                throw NTFSError.unsupported("volume smaller than \(NTFSFormatter.minimumSize >> 20) MB")
            }
            let sectors = device.size / UInt64(ss)
            totalSectors = sectors - 1
            cs = options.clusterSize ?? NTFSFormatter.defaultClusterSize(volumeBytes: device.size, sectorSize: ss)
            guard cs >= ss, cs <= 2 << 20, cs & (cs - 1) == 0 else { throw NTFSError.unsupported("cluster size \(cs)") }
            rs = max(1024, ss)
            totalClusters = Int64(totalSectors * UInt64(ss) / UInt64(cs))
            guard totalClusters < 1 << 32 else { throw NTFSError.unsupported("too many clusters; use a larger cluster size") }
            // Stored precomposed (NFC), as Windows writes names; the limit counts that form.
            let units = Array(options.label.precomposedStringWithCanonicalMapping.utf16)
            guard units.count <= NTFSFormatter.maxLabelLength else { throw NTFSError.unsupported("label longer than 32 characters") }
            label = units
            hiddenSectors = options.hiddenSectors
            serial = UInt64.random(in: 1...UInt64.max)
            now = NTFSTime.now()

            let csz = Int64(cs), rsz = rs
            func clusters(_ bytes: Int64) -> Int64 { (bytes + csz - 1) / csz }
            bootClusters = clusters(8192)
            mftBitmapLCN = bootClusters
            mftLCN = max(clusters(16384), mftBitmapLCN + 1)
            mftClusters = clusters(Int64(27 * rsz))
            mirrClusters = clusters(Int64(4 * rsz))
            mirrLCN = totalClusters / 2
            // $LogFile size as mkntfs chooses it.
            let vol = Int64(sectors - 1) * Int64(device.sectorSize)
            var log: Int64
            if vol < 2 << 20 { log = 256 << 10 }
            else if vol < 4_000_000 { log = 512 << 10 }
            else if vol <= 200 << 20 { log = 2 << 20 }
            else if vol >= 12 << 30 { log = 64 << 20 }
            else { log = (vol / 200) & ~(csz - 1) }
            log = max(log, 2 << 20)
            let lb = (log + csz - 1) / csz * csz
            logBytes = lb
            logLCN = mirrLCN + mirrClusters
            let tc = totalClusters
            let bmb = Int((tc + 63) / 64 * 8)
            bitmapBytes = bmb
            legacyRoot = options.legacyRootSecurity
            security = NTFSFormatter.securityLayout(legacyRoot: legacyRoot)
            // $SDS ends with the mirror copy of the last entry (1.0.x wrote a fixed size).
            let last = security[security.count - 1]
            let sdsb = legacyRoot ? 0x40000 + 0x80 + 124 : 0x40000 + last.offset + 20 + last.descriptor.count
            sdsBytes = sdsb

            // System files go right after the MFT zone (1/8 of the volume), like mkntfs.
            var next = mftLCN + max(tc / 8, mftClusters)
            attrDefLCN = next; next += clusters(Int64(NTFSFormatter.attrDef.count))
            bitmapLCN = next; next += clusters(Int64(bmb))
            sdsLCN = next; next += clusters(Int64(sdsb))
            upcaseLCN = next; next += clusters(0x20000)
            guard next <= mirrLCN, logLCN + clusters(lb) <= tc else {
                throw NTFSError.unsupported("volume too small for this cluster size")
            }
        }

        private func clusterCount(_ bytes: Int) -> Int64 { (Int64(bytes) + Int64(cs) - 1) / Int64(cs) }
        private func at(_ lcn: Int64) -> UInt64 { UInt64(lcn) * UInt64(cs) }

        // MARK: Writing

        mutating func write(progress: ((Double) -> Void)?) throws {
            // Wipe the first 64 KiB so no older file system signature survives next to ours.
            try dev.write(at: 0, bytes: [UInt8].zeros(max(65536, Int(mftLCN + mftClusters) * cs)))
            let boot = bootSector()
            var bootArea = [UInt8].zeros(Int(bootClusters) * cs)
            bootArea.replaceSubrange(0..<512, with: boot)
            try dev.write(at: 0, bytes: bootArea)
            if ss > 512 { try dev.write(at: 0, bytes: boot + [UInt8].zeros(ss - 512)) }
            // Backup boot sector in the last sector of the partition.
            try dev.write(at: totalSectors * UInt64(ss), bytes: boot + [UInt8].zeros(ss - 512))
            progress?(0.05)

            // $MFT bitmap: records 0-15 and 24-26 in use.
            var mftBitmap = [UInt8].zeros(cs)
            mftBitmap[0] = 0xFF; mftBitmap[1] = 0xFF; mftBitmap[3] = 0x07
            try dev.write(at: at(mftBitmapLCN), bytes: mftBitmap)

            // Records.
            var mft = [UInt8]()
            for n in 0..<mftRecords { mft += protected(record(n)) }
            mft += [UInt8].zeros(Int(mftClusters) * cs - mft.count)
            try dev.write(at: at(mftLCN), bytes: mft)
            var mirr = Array(mft[0..<4 * rs])
            mirr += [UInt8].zeros(Int(mirrClusters) * cs - mirr.count)
            try dev.write(at: at(mirrLCN), bytes: mirr)
            progress?(0.1)

            // $AttrDef, $Bitmap, $Secure:$SDS, $UpCase.
            try dev.write(at: at(attrDefLCN), bytes: padded(NTFSFormatter.attrDef))
            try dev.write(at: at(bitmapLCN), bytes: padded(clusterBitmap()))
            try dev.write(at: at(sdsLCN), bytes: padded(securityStream()))
            try dev.write(at: at(upcaseLCN), bytes: padded(NTFSFormatter.upcaseTable()))
            progress?(0.15)

            // $LogFile: all 0xFF means "empty"; Windows initialises it on first mount.
            let chunk = [UInt8](repeating: 0xFF, count: 1 << 20)
            var off: Int64 = 0
            while off < logBytes {
                let n = Int(min(Int64(chunk.count), logBytes - off))
                try dev.write(at: at(logLCN) + UInt64(off), bytes: n == chunk.count ? chunk : Array(chunk[0..<n]))
                off += Int64(n)
                progress?(0.15 + 0.7 * Double(off) / Double(logBytes))
            }
            try dev.flush()
        }

        private func padded(_ b: [UInt8]) -> [UInt8] {
            b + [UInt8].zeros(Int(clusterCount(b.count)) * cs - b.count)
        }

        /// Fills "." and $Extend through the normal index code and checks the result.
        func populateIndexes() throws {
            let vol = try NTFSVolume(device: dev.device)
            try vol.beginWriting()
            for n: UInt64 in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11] {
                let f = try vol.file(n)
                guard let fn = f.fileNames.first else { throw NTFSError.corrupt("record \(n) has no name") }
                try vol.indexInsert(dir: 5, reference: MFTRef.make(n, f.sequence), fileName: fn)
            }
            for n: UInt64 in [24, 25, 26] {
                let f = try vol.file(n)
                guard let fn = f.fileNames.first else { throw NTFSError.corrupt("record \(n) has no name") }
                try vol.indexInsert(dir: 11, reference: MFTRef.make(n, f.sequence), fileName: fn)
            }
            try vol.finishWriting()
            let problems = try vol.check()
            guard problems.isEmpty else { throw NTFSError.corrupt("new volume failed its check: \(problems.prefix(3).joined(separator: "; "))") }
        }

        // MARK: Boot sector

        private func bootSector() -> [UInt8] {
            var b = [UInt8].zeros(512)
            b[0] = 0xEB; b[1] = 0x52; b[2] = 0x90
            b.replaceSubrange(3..<11, with: Array("NTFS    ".utf8))
            b.put16(0x0B, UInt16(ss))
            let spc = cs / ss
            b[0x0D] = spc <= 128 ? UInt8(spc) : UInt8(256 - spc.trailingZeroBitCount)
            b[0x15] = 0xF8                       // fixed disk
            b.put16(0x18, 63)                    // sectors per track
            b.put16(0x1A, 255)                   // heads
            b.put32(0x1C, hiddenSectors)
            b[0x24] = 0x80; b[0x26] = 0x80        // drive number, extended boot signature
            b.put64(0x28, totalSectors)
            b.put64(0x30, UInt64(mftLCN))
            b.put64(0x38, UInt64(mirrLCN))
            b[0x40] = UInt8(bitPattern: sizeCode(rs))
            b[0x44] = UInt8(bitPattern: sizeCode(ibs))
            b.put64(0x48, serial)
            // Not bootable: halt if anything ever jumps here.
            b.replaceSubrange(0x54..<0x58, with: [0xFA, 0xF4, 0xEB, 0xFD])
            b.put16(510, 0xAA55)
            return b
        }

        /// Clusters per record/index block, or -log2(bytes) when smaller than a cluster.
        private func sizeCode(_ bytes: Int) -> Int8 {
            bytes >= cs ? Int8(bytes / cs) : -Int8(bytes.trailingZeroBitCount)
        }

        // MARK: $Bitmap

        private func clusterBitmap() -> [UInt8] {
            var bm = [UInt8].zeros(bitmapBytes)
            func mark(_ lcn: Int64, _ count: Int64) {
                for c in lcn..<lcn + count { bm[Int(c >> 3)] |= 1 << UInt8(c & 7) }
            }
            mark(0, bootClusters)
            mark(mftBitmapLCN, 1)
            mark(mftLCN, mftClusters)
            mark(attrDefLCN, clusterCount(NTFSFormatter.attrDef.count))
            mark(bitmapLCN, clusterCount(bitmapBytes))
            mark(sdsLCN, clusterCount(sdsBytes))
            mark(upcaseLCN, clusterCount(0x20000))
            mark(mirrLCN, mirrClusters)
            mark(logLCN, logBytes / Int64(cs))
            // Bits past the end of the volume count as in use.
            mark(totalClusters, Int64(bitmapBytes) * 8 - totalClusters)
            return bm
        }

        // MARK: $Secure

        /// $SDS: the descriptors system files and the root refer to, written twice (each
        /// 256 KiB block has a mirror copy in the next one).
        private func securityStream() -> [UInt8] {
            var s = [UInt8].zeros(sdsBytes)
            for (i, e) in security.enumerated() {
                let entry = sdsHeader(i) + e.descriptor
                s.replaceSubrange(e.offset..<e.offset + entry.count, with: entry)
                s.replaceSubrange(0x40000 + e.offset..<0x40000 + e.offset + entry.count, with: entry)
            }
            return s
        }

        private func sdsHeader(_ i: Int) -> [UInt8] {
            let e = security[i]
            var h = [UInt8].zeros(20)
            h.put32(0, NTFSFormatter.securityHash(e.descriptor))
            h.put32(4, e.id)
            h.put64(8, UInt64(e.offset))
            h.put32(16, UInt32(20 + e.descriptor.count))
            return h
        }

        // MARK: Records

        private func protected(_ r: [UInt8]) -> [UInt8] {
            var b = r
            Fixup.protect(&b)
            return b
        }

        private func standardInformation(_ attrs: UInt32, securityID: UInt32? = nil) -> [UInt8] {
            var v = [UInt8].zeros(securityID == nil ? 48 : 72)
            for o in stride(from: 0, to: 32, by: 8) { v.put64(o, now) }
            v.put32(0x20, attrs)
            if let id = securityID { v.put32(0x34, id) }
            return v
        }

        private func fileName(_ name: String, parent: UInt64 = MFTRef.make(5, 5), attrs: UInt32,
                              allocated: Int64 = 0, size: Int64 = 0) -> [UInt8] {
            var fn = FileNameAttr(parent: parent, name: Array(name.utf16), namespace: 3, time: now, fileAttributes: attrs)
            fn.allocatedSize = UInt64(allocated)
            fn.dataSize = UInt64(size)
            return fn.encoded()
        }

        private func nonResident(_ type: AttrType, name: String = "", lcn: Int64?, clusters: Int64,
                                 size: Int64, initialized: Int64? = nil, instance: UInt16) -> [UInt8] {
            AttrEncode.nonResident(type: type.rawValue, name: Array(name.utf16),
                                   runs: [Run(vcn: 0, length: clusters, lcn: lcn)],
                                   lowestVCN: 0, highestVCN: clusters - 1,
                                   allocatedSize: UInt64(clusters * Int64(cs)), dataSize: UInt64(size),
                                   initializedSize: UInt64(initialized ?? size), instance: instance)
        }

        private func indexRoot(type: UInt32, collation: UInt32, entries: [[UInt8]]) -> [UInt8] {
            var v = [UInt8].zeros(16)
            v.put32(0, type)
            v.put32(4, collation)
            v.put32(8, UInt32(ibs))
            v[12] = UInt8(ibs >= cs ? ibs / cs : ibs / 512)
            var body = entries.flatMap { $0 }
            var end = [UInt8].zeros(16)
            end.put16(8, 16); end.put16(12, 2)
            body += end
            var node = [UInt8].zeros(16)
            node.put32(0, 16)
            node.put32(4, UInt32(16 + body.count))
            node.put32(8, UInt32(16 + body.count))
            return v + node + body
        }

        /// An entry of a view index (data after the key).
        private func viewEntry(key: [UInt8], data: [UInt8], padding: [UInt8] = []) -> [UInt8] {
            let dataOfs = 16 + key.count
            let len = align8(dataOfs + data.count + padding.count)
            var e = [UInt8].zeros(len)
            e.put16(0, UInt16(dataOfs))
            e.put16(2, UInt16(data.count))
            e.put16(8, UInt16(len))
            e.put16(10, UInt16(key.count))
            e.replaceSubrange(16..<16 + key.count, with: key)
            e.replaceSubrange(dataOfs..<dataOfs + data.count, with: data)
            if !padding.isEmpty { e.replaceSubrange(dataOfs + data.count..<dataOfs + data.count + padding.count, with: padding) }
            return e
        }

        private func record(_ n: Int) -> [UInt8] {
            var b = [UInt8].zeros(rs)
            b.replaceSubrange(0..<4, with: Array("FILE".utf8))
            b.put16(4, 0x30)
            // Update sequence array: one entry per 512-byte stride plus the check value; the first
            // attribute follows it (0x38 for 1K records, 0x48 for 4K).
            let usaCount = rs / 512 + 1
            let firstAttr = (0x30 + 2 * usaCount + 7) & ~7
            b.put16(6, UInt16(usaCount))
            let seq: UInt16 = n >= 24 ? 1 : UInt16(max(n, 1))
            b.put16(0x10, seq)
            b.put16(0x14, UInt16(firstAttr))
            b.put32(0x1C, UInt32(rs))
            b.put32(0x2C, UInt32(n))
            var attrs: [[UInt8]] = []
            var flags: UInt16 = 1
            var links: UInt16 = 1
            var id: UInt16 = 0
            func add(_ a: [UInt8]) { attrs.append(a); id += 1 }
            func res(_ t: AttrType, _ v: [UInt8], name: String = "", indexed: Bool = false) {
                add(AttrEncode.resident(type: t, name: Array(name.utf16), value: v, indexed: indexed, instance: id))
            }
            let sys = FileAttr.hidden | FileAttr.system
            let viewIndex: UInt32 = 0x2000_0000
            func dataFile(_ name: String, lcn: Int64?, clusters: Int64, size: Int64, sd: Bool = false, secID: UInt32? = 0x100) {
                res(.standardInformation, standardInformation(sys, securityID: sd ? nil : secID))
                res(.fileName, fileName(name, attrs: sys, allocated: clusters * Int64(cs), size: size), indexed: true)
                if sd { res(.securityDescriptor, NTFSFormatter.readOnlySystemDescriptor) }
                add(nonResident(.data, lcn: lcn, clusters: clusters, size: size, instance: id))
            }
            switch n {
            case 0:
                let size = Int64(mftRecords * rs)
                dataFile("$MFT", lcn: mftLCN, clusters: mftClusters, size: size)
                add(nonResident(.bitmap, lcn: mftBitmapLCN, clusters: 1, size: 8, instance: id))
            case 1:
                dataFile("$MFTMirr", lcn: mirrLCN, clusters: mirrClusters, size: Int64(4 * rs))
            case 2:
                dataFile("$LogFile", lcn: logLCN, clusters: logBytes / Int64(cs), size: logBytes)
            case 3:
                res(.standardInformation, standardInformation(sys))
                res(.fileName, fileName("$Volume", attrs: sys), indexed: true)
                res(.securityDescriptor, NTFSFormatter.systemDescriptor)
                res(.volumeName, label.flatMap { [UInt8($0 & 0xFF), UInt8($0 >> 8)] })
                var info = [UInt8].zeros(12)
                info[8] = 3; info[9] = 1
                res(.volumeInformation, info)
                res(.data, [])
            case 4:
                let size = Int64(NTFSFormatter.attrDef.count)
                dataFile("$AttrDef", lcn: attrDefLCN, clusters: clusterCount(Int(size)), size: size, sd: true)
            case 5:
                // The root refers to its descriptor in $Secure, like on a Windows volume; new
                // files and folders share that id instead of carrying a copy.
                flags = 3
                res(.standardInformation, standardInformation(sys | FileAttr.archive,
                                                              securityID: legacyRoot ? nil : NTFSFormatter.rootSecurityID))
                res(.fileName, fileName(".", attrs: sys | FileAttr.directory), indexed: true)
                if legacyRoot { res(.securityDescriptor, NTFSFormatter.rootDescriptor) }
                res(.indexRoot, indexRoot(type: AttrType.fileName.rawValue, collation: 1, entries: []), name: "$I30")
            case 6:
                dataFile("$Bitmap", lcn: bitmapLCN, clusters: clusterCount(bitmapBytes), size: Int64(bitmapBytes))
            case 7:
                dataFile("$Boot", lcn: 0, clusters: bootClusters, size: 8192, sd: true)
            case 8:
                res(.standardInformation, standardInformation(sys, securityID: 0x100))
                res(.fileName, fileName("$BadClus", attrs: sys), indexed: true)
                res(.data, [])
                add(nonResident(.data, name: "$Bad", lcn: nil, clusters: totalClusters,
                                size: totalClusters * Int64(cs), initialized: 0, instance: id))
            case 9:
                flags = 9
                res(.standardInformation, standardInformation(sys | viewIndex, securityID: 0x101))
                res(.fileName, fileName("$Secure", attrs: sys | viewIndex), indexed: true)
                add(nonResident(.data, name: "$SDS", lcn: sdsLCN, clusters: clusterCount(sdsBytes),
                                size: Int64(sdsBytes), instance: id))
                // $SDH is ordered by (hash, id).
                let byHash = security.indices.sorted {
                    let a = security[$0], b = security[$1]
                    let ha = NTFSFormatter.securityHash(a.descriptor), hb = NTFSFormatter.securityHash(b.descriptor)
                    return ha != hb ? ha < hb : a.id < b.id
                }
                let sdh = byHash.map { i -> [UInt8] in
                    let h = sdsHeader(i)
                    return viewEntry(key: Array(h[0..<8]), data: h, padding: [0x49, 0, 0x49, 0])
                }
                res(.indexRoot, indexRoot(type: 0, collation: 0x12, entries: sdh), name: "$SDH")
                let sii = security.indices.map { i -> [UInt8] in
                    let h = sdsHeader(i)
                    return viewEntry(key: Array(h[4..<8]), data: h)
                }
                res(.indexRoot, indexRoot(type: 0, collation: 0x10, entries: sii), name: "$SII")
            case 10:
                dataFile("$UpCase", lcn: upcaseLCN, clusters: clusterCount(0x20000), size: 0x20000)
            case 11:
                flags = 3
                res(.standardInformation, standardInformation(sys, securityID: 0x101))
                res(.fileName, fileName("$Extend", attrs: sys | FileAttr.directory), indexed: true)
                res(.indexRoot, indexRoot(type: AttrType.fileName.rawValue, collation: 1, entries: []), name: "$I30")
            case 12...15:
                links = 0
                res(.standardInformation, standardInformation(sys))
                res(.securityDescriptor, NTFSFormatter.systemDescriptor)
                res(.data, [])
            case 16...23:
                flags = 0
                links = 0
                res(.standardInformation, standardInformation(sys))
            case 24:
                flags = 0x0D
                let a = sys | FileAttr.archive | viewIndex
                res(.standardInformation, standardInformation(a, securityID: 0x101))
                res(.fileName, fileName("$Quota", parent: MFTRef.make(11, 11), attrs: a), indexed: true)
                res(.indexRoot, indexRoot(type: 0, collation: 0x11, entries: [
                    viewEntry(key: NTFSFormatter.administratorsSID, data: [0x00, 0x01, 0x00, 0x00], padding: [0x20, 0, 0, 0]),
                ]), name: "$O")
                res(.indexRoot, indexRoot(type: 0, collation: 0x10, entries: [
                    viewEntry(key: [1, 0, 0, 0], data: quotaControl(sid: [])),
                    viewEntry(key: [0, 1, 0, 0], data: quotaControl(sid: NTFSFormatter.administratorsSID)),
                ]), name: "$Q")
            case 25:
                flags = 0x0D
                let a = sys | FileAttr.archive | viewIndex
                res(.standardInformation, standardInformation(a, securityID: 0x101))
                res(.fileName, fileName("$ObjId", parent: MFTRef.make(11, 11), attrs: a), indexed: true)
                res(.indexRoot, indexRoot(type: 0, collation: 0x13, entries: []), name: "$O")
            case 26:
                flags = 0x0D
                let a = sys | FileAttr.archive | viewIndex
                res(.standardInformation, standardInformation(a, securityID: 0x101))
                res(.fileName, fileName("$Reparse", parent: MFTRef.make(11, 11), attrs: a), indexed: true)
                res(.indexRoot, indexRoot(type: 0, collation: 0x13, entries: []), name: "$R")
            default:
                break
            }
            b.put16(0x12, links)
            b.put16(0x16, flags)
            var p = firstAttr
            for a in attrs {
                b.replaceSubrange(p..<p + a.count, with: a)
                p += a.count
            }
            b.put32(p, AttrType.end.rawValue)
            p += 8
            b.put32(0x18, UInt32(p))
            b.put16(0x28, id)
            return b
        }

        private func quotaControl(sid: [UInt8]) -> [UInt8] {
            var q = [UInt8].zeros(48)
            q.put32(0, 2)                        // version
            q.put32(4, 1)                        // flags: default limits
            q.put64(16, now)                     // change time
            q.put64(24, UInt64.max)              // threshold: none
            q.put64(32, UInt64.max)              // limit: none
            return q + sid
        }
    }

    // MARK: - Fixed tables

    /// S-1-5-32-544 (BUILTIN\Administrators).
    static let administratorsSID: [UInt8] = [1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x20, 2, 0, 0]
    static let systemSID: [UInt8] = [1, 1, 0, 0, 0, 0, 0, 5, 0x12, 0, 0, 0]
    static let authenticatedUsersSID: [UInt8] = [1, 1, 0, 0, 0, 0, 0, 5, 0x0B, 0, 0, 0]
    static let usersSID: [UInt8] = [1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x21, 2, 0, 0]

    private static func ace(_ flags: UInt8, _ mask: UInt32, _ sid: [UInt8]) -> [UInt8] {
        var a = [UInt8].zeros(8)
        a[0] = 0                                  // ACCESS_ALLOWED
        a[1] = flags
        a.put16(2, UInt16(8 + sid.count))
        a.put32(4, mask)
        return a + sid
    }

    /// Self-relative security descriptor: owner and group Administrators (or `owner`), one DACL.
    private static func descriptor(owner: [UInt8], group: [UInt8], aces: [[UInt8]]) -> [UInt8] {
        let acl = aces.flatMap { $0 }
        var aclHeader = [UInt8].zeros(8)
        aclHeader[0] = 2
        aclHeader.put16(2, UInt16(8 + acl.count))
        aclHeader.put16(4, UInt16(aces.count))
        var sd = [UInt8].zeros(20)
        sd[0] = 1
        sd.put16(2, 0x8004)                      // self-relative, DACL present
        let daclOfs = 20
        let ownerOfs = daclOfs + aclHeader.count + acl.count
        let groupOfs = ownerOfs + owner.count
        sd.put32(4, UInt32(ownerOfs))
        sd.put32(8, UInt32(groupOfs))
        sd.put32(16, UInt32(daclOfs))
        return sd + aclHeader + acl + owner + group
    }

    /// For $Volume, $AttrDef, $Boot and the reserved records: owner SYSTEM, group Administrators,
    /// both with read/write access.
    static let systemDescriptor: [UInt8] = {
        var sd = systemDescriptorWith(mask: 0x0012_019F)
        let ownerOfs = Int(sd.u32(4))
        // Owner SYSTEM (12 bytes) instead of Administrators (16): group moves up.
        sd = Array(sd[0..<ownerOfs]) + systemSID + administratorsSID
        sd.put32(8, UInt32(ownerOfs + systemSID.count))
        return sd
    }()

    /// For $AttrDef and $Boot: like `systemDescriptor` but read-only.
    static let readOnlySystemDescriptor: [UInt8] = {
        var sd = systemDescriptor
        let dacl = Int(sd.u32(16))
        sd.put32(dacl + 8 + 4, 0x0012_0089)
        sd.put32(dacl + 8 + 20 + 4, 0x0012_0089)
        return sd
    }()

    /// Root directory: Administrators and SYSTEM full control, Authenticated Users modify,
    /// Users read & execute, each also inherited by new files and folders.
    static let rootDescriptor: [UInt8] = descriptor(owner: systemSID, group: systemSID, aces: [
        ace(0x00, 0x001F_01FF, administratorsSID), ace(0x0B, 0x1000_0000, administratorsSID),
        ace(0x00, 0x001F_01FF, systemSID), ace(0x0B, 0x1000_0000, systemSID),
        ace(0x00, 0x0013_01BF, authenticatedUsersSID), ace(0x0B, 0xE001_0000, authenticatedUsersSID),
        ace(0x00, 0x0012_00A9, usersSID), ace(0x0B, 0xA000_0000, usersSID),
    ])

    /// Security ids 0x100 (read-only system files), 0x101 (system files that change) and 0x102
    /// (the root directory, shared by new files and folders).
    static let rootSecurityID: UInt32 = 0x102
    static let securityEntries: [(id: UInt32, descriptor: [UInt8])] = [
        (0x100, systemDescriptorWith(mask: 0x0012_0089)),
        (0x101, systemDescriptorWith(mask: 0x0012_019F)),
        (rootSecurityID, rootDescriptor),
    ]

    /// $SDS offsets: entries back to back, each 16-byte aligned (all fit in the first 256 KiB
    /// block). Sorted by id, as $SII is.
    static func securityLayout(legacyRoot: Bool) -> [(id: UInt32, descriptor: [UInt8], offset: Int)] {
        var out: [(id: UInt32, descriptor: [UInt8], offset: Int)] = []
        var offset = 0
        for e in securityEntries where !(legacyRoot && e.id == rootSecurityID) {
            out.append((e.id, e.descriptor, offset))
            offset = (offset + 20 + e.descriptor.count + 15) & ~15
        }
        return out
    }

    private static func systemDescriptorWith(mask: UInt32) -> [UInt8] {
        let aces = ace(0, mask, systemSID) + ace(0, mask, administratorsSID)
        var acl = [UInt8].zeros(8)
        acl[0] = 2
        acl.put16(2, UInt16(8 + aces.count))
        acl.put16(4, 2)
        var sd = [UInt8].zeros(20)
        sd[0] = 1
        sd.put16(2, 0x8004)
        let body = acl + aces
        sd.put32(4, UInt32(0x14 + body.count))
        sd.put32(8, UInt32(0x14 + body.count + administratorsSID.count))
        sd.put32(16, 0x14)
        return sd + body + administratorsSID + administratorsSID
    }

    /// The $Secure hash: rotate left 3 and add each 32-bit word.
    static func securityHash(_ sd: [UInt8]) -> UInt32 {
        var h: UInt32 = 0
        for i in stride(from: 0, to: sd.count / 4 * 4, by: 4) {
            h = ((h << 3) | (h >> 29)) &+ sd.u32(i)
        }
        return h
    }

    /// $AttrDef: 15 attribute definitions + an empty terminator, 160 bytes each.
    static let attrDef: [UInt8] = {
        let defs: [(String, UInt32, UInt32, Int64, Int64)] = [
            ("$STANDARD_INFORMATION", 0x10, 0x40, 48, 72),
            ("$ATTRIBUTE_LIST", 0x20, 0x80, 0, -1),
            ("$FILE_NAME", 0x30, 0x42, 68, 578),
            ("$OBJECT_ID", 0x40, 0x40, 0, 256),
            ("$SECURITY_DESCRIPTOR", 0x50, 0x80, 0, -1),
            ("$VOLUME_NAME", 0x60, 0x40, 2, 256),
            ("$VOLUME_INFORMATION", 0x70, 0x40, 12, 12),
            ("$DATA", 0x80, 0x00, 0, -1),
            ("$INDEX_ROOT", 0x90, 0x40, 0, -1),
            ("$INDEX_ALLOCATION", 0xA0, 0x80, 0, -1),
            ("$BITMAP", 0xB0, 0x80, 0, -1),
            ("$REPARSE_POINT", 0xC0, 0x80, 0, 16384),
            ("$EA_INFORMATION", 0xD0, 0x40, 8, 8),
            ("$EA", 0xE0, 0x00, 0, 65536),
            ("$LOGGED_UTILITY_STREAM", 0x100, 0x80, 0, 65536),
        ]
        var out = [UInt8].zeros(16 * 160)
        for (i, d) in defs.enumerated() {
            let o = i * 160
            for (k, c) in d.0.utf16.enumerated() { out.put16(o + 2 * k, c) }
            out.put32(o + 128, d.1)
            out.put32(o + 140, d.2)
            out.put64(o + 144, UInt64(bitPattern: d.3))
            out.put64(o + 152, UInt64(bitPattern: d.4))
        }
        return out
    }()

    /// $UpCase: 64K UTF-16 units, the same table mkntfs and macOS write.
    static func upcaseTable() -> [UInt8] {
        var t = [UInt16](unsafeUninitializedCapacity: 65536) { buf, n in
            for i in 0..<65536 { buf[i] = UInt16(i) }
            n = 65536
        }
        for (first, count, delta, step) in upcaseRuns {
            for i in 0..<count {
                let c = first + i * step
                t[c] = UInt16(c + delta)
            }
        }
        var out = [UInt8].zeros(0x20000)
        for i in 0..<65536 { out.put16(2 * i, t[i]) }
        return out
    }

    // (first, count, delta, step): upcase[first + i*step] = first + i*step + delta
    static let upcaseRuns: [(Int, Int, Int, Int)] = [
        (0x0061, 26, -32, 1), (0x00E0, 23, -32, 1), (0x00F8, 7, -32, 1), (0x00FF, 1, 121, 1), (0x0101, 24, -1, 2), (0x0133, 3, -1, 2),
        (0x013A, 8, -1, 2), (0x014B, 23, -1, 2), (0x017A, 3, -1, 2), (0x0180, 1, 195, 1), (0x0183, 2, -1, 2), (0x0188, 1, -1, 1),
        (0x018C, 1, -1, 1), (0x0192, 1, -1, 1), (0x0195, 1, 97, 1), (0x0199, 1, -1, 1), (0x019A, 1, 163, 1), (0x019E, 1, 130, 1),
        (0x01A1, 3, -1, 2), (0x01A8, 1, -1, 1), (0x01AD, 1, -1, 1), (0x01B0, 1, -1, 1), (0x01B4, 2, -1, 2), (0x01B9, 1, -1, 1),
        (0x01BD, 1, -1, 1), (0x01BF, 1, 56, 1), (0x01C6, 1, -2, 1), (0x01C9, 1, -2, 1), (0x01CC, 1, -2, 1), (0x01CE, 8, -1, 2),
        (0x01DD, 1, -79, 1), (0x01DF, 9, -1, 2), (0x01F3, 1, -2, 1), (0x01F5, 1, -1, 1), (0x01F9, 20, -1, 2), (0x0223, 9, -1, 2),
        (0x023A, 1, 10795, 1), (0x023C, 1, -1, 1), (0x023E, 1, 10792, 1), (0x0242, 1, -1, 1), (0x0247, 5, -1, 2), (0x0253, 1, -210, 1),
        (0x0254, 1, -206, 1), (0x0256, 2, -205, 1), (0x0259, 1, -202, 1), (0x025B, 1, -203, 1), (0x0260, 1, -205, 1), (0x0263, 1, -207, 1),
        (0x0268, 1, -209, 1), (0x0269, 1, -211, 1), (0x026B, 1, 10743, 1), (0x026F, 1, -211, 1), (0x0272, 1, -213, 1), (0x0275, 1, -214, 1),
        (0x027D, 1, 10727, 1), (0x0280, 1, -218, 1), (0x0283, 1, -218, 1), (0x0288, 1, -218, 1), (0x0289, 1, -69, 1), (0x028A, 2, -217, 1),
        (0x028C, 1, -71, 1), (0x0292, 1, -219, 1), (0x037B, 3, 130, 1), (0x03AC, 1, -38, 1), (0x03AD, 3, -37, 1), (0x03B1, 17, -32, 1),
        (0x03C2, 1, -31, 1), (0x03C3, 9, -32, 1), (0x03CC, 1, -64, 1), (0x03CD, 2, -63, 1), (0x03D9, 12, -1, 2), (0x03F2, 1, 7, 1),
        (0x03F8, 1, -1, 1), (0x03FB, 1, -1, 1), (0x0430, 32, -32, 1), (0x0450, 16, -80, 1), (0x0461, 17, -1, 2), (0x048B, 27, -1, 2),
        (0x04C2, 7, -1, 2), (0x04CF, 1, -15, 1), (0x04D1, 34, -1, 2), (0x0561, 38, -48, 1), (0x1D7D, 1, 3814, 1), (0x1E01, 75, -1, 2),
        (0x1EA1, 45, -1, 2), (0x1F00, 8, 8, 1), (0x1F10, 6, 8, 1), (0x1F20, 8, 8, 1), (0x1F30, 8, 8, 1), (0x1F40, 6, 8, 1),
        (0x1F51, 4, 8, 2), (0x1F60, 8, 8, 1), (0x1F70, 2, 74, 1), (0x1F72, 4, 86, 1), (0x1F76, 2, 100, 1), (0x1F78, 2, 128, 1),
        (0x1F7A, 2, 112, 1), (0x1F7C, 2, 126, 1), (0x1F80, 8, 8, 1), (0x1F90, 8, 8, 1), (0x1FA0, 8, 8, 1), (0x1FB0, 2, 8, 1),
        (0x1FB3, 1, 9, 1), (0x1FCC, 1, -9, 1), (0x1FD0, 2, 8, 1), (0x1FE0, 2, 8, 1), (0x1FE5, 1, 7, 1), (0x1FFC, 1, -9, 1),
        (0x214E, 1, -28, 1), (0x2170, 16, -16, 1), (0x2184, 1, -1, 1), (0x24D0, 26, -26, 1), (0x2C30, 47, -48, 1), (0x2C61, 1, -1, 1),
        (0x2C68, 3, -1, 2), (0x2C76, 1, -1, 1), (0x2C81, 50, -1, 2), (0x2D00, 38, -7264, 1), (0xFF41, 26, -32, 1),
    ]
}
