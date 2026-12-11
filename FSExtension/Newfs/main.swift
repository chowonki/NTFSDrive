// newfs_ntfsdrive: the formatter Disk Utility (StorageKit) runs for the "NTFS (NTFS Drive)"
// personality of /Library/Filesystems/ntfsdrive.fs. It runs as root after the selected volume
// was unmounted, and writes an empty NTFS volume straight to the device with NTFSCore.
//
//   newfs_ntfsdrive [-v volume-name] /dev/diskN[sM]

import Darwin
import DiskArbitration
import Foundation
import IOKit
import IOKit.storage

func fail(_ message: String, _ code: Int32 = EXIT_FAILURE) -> Never {
    FileHandle.standardError.write("newfs_ntfsdrive: \(message)\n".data(using: .utf8)!)
    exit(code)
}

/// "disk4s1" from "/dev/disk4s1", "/dev/rdisk4s1", "disk4s1" or "rdisk4s1".
func bsdName(_ argument: String) -> String? {
    var name = Substring(argument)
    if name.hasPrefix("/dev/") { name = name.dropFirst(5) }
    if name.hasPrefix("rdisk") { name = name.dropFirst() }
    guard name.hasPrefix("disk") else { return nil }
    let parts = name.dropFirst(4).split(separator: "s", omittingEmptySubsequences: false)
    guard (1...2).contains(parts.count), parts.allSatisfy({ !$0.isEmpty && $0.allSatisfy(\.isASCII) && $0.allSatisfy(\.isNumber) })
    else { return nil }
    return String(name)
}

/// Refuses a whole disk that carries a partition map, which formatting would wipe out (every
/// partition on it would be lost). This must run BEFORE the exclusive write open: opening a whole
/// disk O_RDWR|O_EXLOCK makes IOKit tear down its partition-scheme children, and from then on the
/// disk reports itself as a leaf. Returns whether `name` is a whole disk.
func refuseDiskWithPartitions(_ name: String) -> Bool {
    guard let match = IOBSDNameMatching(kIOMainPortDefault, 0, name) else { fail("/dev/\(name): no such disk") }
    let media = IOServiceGetMatchingService(kIOMainPortDefault, match)
    guard media != 0 else { fail("/dev/\(name): no such disk") }
    defer { IOObjectRelease(media) }
    guard IOObjectConformsTo(media, kIOMediaClass) != 0 else { fail("/dev/\(name) is not a disk") }
    let leaf = IORegistryEntryCreateCFProperty(media, kIOMediaLeafKey as CFString, kCFAllocatorDefault, 0)?
        .takeRetainedValue() as? Bool
    let whole = IORegistryEntryCreateCFProperty(media, kIOMediaWholeKey as CFString, kCFAllocatorDefault, 0)?
        .takeRetainedValue() as? Bool
    // Leaf is false while a partition scheme has published child media; also look for any IOMedia
    // below this one in case the flag is stale.
    var childMedia = false
    var iterator: io_iterator_t = 0
    if IORegistryEntryCreateIterator(media, kIOServicePlane, IOOptionBits(kIORegistryIterateRecursively), &iterator) == KERN_SUCCESS {
        defer { IOObjectRelease(iterator) }
        while case let child = IOIteratorNext(iterator), child != 0 {
            if IOObjectConformsTo(child, kIOMediaClass) != 0 { childMedia = true }
            IOObjectRelease(child)
            if childMedia { break }
        }
    }
    guard leaf == true, !childMedia else { fail("/dev/\(name) has partitions; format one of them", EX_USAGE) }
    return whole == true
}

/// Second line of defence for a whole disk, read through the opened node: refuses a disk whose
/// first sectors hold a GPT header or an MBR partition table (IOKit may not have recognised the
/// scheme, or it may have appeared since the check above).
func refusePartitionMapOnDisk(_ name: String, fd: Int32, sectorSize: UInt32) {
    let size = Int(sectorSize)
    var buffer = [UInt8](repeating: 0, count: size * 2)
    let n = buffer.withUnsafeMutableBytes { pread(fd, $0.baseAddress, size * 2, 0) }
    guard n == size * 2 else { fail("/dev/\(name): \(String(cString: strerror(errno)))") }
    // A GPT header at LBA 1, or an MBR partition table (shared with the FSKit format path).
    if NTFSFormatter.partitionMap(firstSectors: buffer, sectorSize: size) != nil {
        fail("/dev/\(name) has partitions; format one of them", EX_USAGE)
    }
}

/// IOMedia facts for `name` that must match the opened node; returns the partition start in sectors.
func checkMedia(_ name: String, fd: Int32, sectorSize: UInt32) -> UInt32 {
    var st = stat()
    guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFBLK else { fail("/dev/\(name) is not a block device") }
    guard let match = IOBSDNameMatching(kIOMainPortDefault, 0, name) else { fail("/dev/\(name): no such disk") }
    let media = IOServiceGetMatchingService(kIOMainPortDefault, match)
    guard media != 0 else { fail("/dev/\(name): no such disk") }
    defer { IOObjectRelease(media) }
    func property(_ key: String) -> Any? {
        IORegistryEntryCreateCFProperty(media, key as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue()
    }
    guard IOObjectConformsTo(media, kIOMediaClass) != 0,
          (property(kIOBSDMajorKey) as? Int).map({ Int32($0) == (st.st_rdev >> 24) & 0xff }) == true,
          (property(kIOBSDMinorKey) as? Int).map({ Int32($0) == st.st_rdev & 0xffffff }) == true
    else { fail("/dev/\(name) changed while opening it") }
    guard property(kIOMediaWritableKey) as? Bool == true else { fail("/dev/\(name) is read-only") }

    if let session = DASessionCreate(kCFAllocatorDefault),
       let disk = DADiskCreateFromIOMedia(kCFAllocatorDefault, session, media),
       let info = DADiskCopyDescription(disk) as? [String: Any],
       info[kDADiskDescriptionVolumePathKey as String] != nil {
        fail("/dev/\(name) is mounted")
    }
    var mounts: UnsafeMutablePointer<statfs>?
    let count = getmntinfo_r_np(&mounts, MNT_NOWAIT)
    defer { free(mounts) }
    for i in 0..<Int(max(count, 0)) {
        let from = withUnsafeBytes(of: mounts![i].f_mntfromname) { String(cString: $0.bindMemory(to: CChar.self).baseAddress!) }
        if from == "/dev/\(name)" || from == "/dev/r\(name)" { fail("/dev/\(name) is mounted") }
    }

    // The boot sector's "hidden sectors" (partition start) is a 32-bit field.
    guard let base = property(kIOMediaBaseKey) as? UInt64, base % UInt64(sectorSize) == 0 else { return 0 }
    let start = base / UInt64(sectorSize)
    return start > UInt64(UInt32.max) ? 0 : UInt32(start)
}

var label = ""
var operands: [String] = []
var args = Array(CommandLine.arguments.dropFirst())
while !args.isEmpty {
    let a = args.removeFirst()
    switch a {
    case "-v", "-L":
        guard !args.isEmpty else { fail("option \(a) needs a volume name", EX_USAGE) }
        label = args.removeFirst()
    case "-q", "-Q", "-f": break   // always a quick format
    case "--": operands += args; args = []
    default:
        if a.hasPrefix("-") { fail("unknown option \(a)", EX_USAGE) }
        operands.append(a)
    }
}
guard operands.count == 1, let name = bsdName(operands[0]) else {
    fail("usage: newfs_ntfsdrive [-v volume-name] /dev/diskN[sM]", EX_USAGE)
}
// Names are stored precomposed (NFC), as Windows expects; the limit counts UTF-16 units of that form.
label = label.precomposedStringWithCanonicalMapping
guard label.utf16.count <= NTFSFormatter.maxLabelLength else {
    fail("volume names are at most \(NTFSFormatter.maxLabelLength) characters", EX_DATAERR)
}

// The buffered block node accepts any buffer address; O_EXLOCK keeps other writers out.
let path = "/dev/\(name)"
let isWholeDisk = refuseDiskWithPartitions(name)
let fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_EXLOCK | O_NONBLOCK)
guard fd >= 0 else { fail("\(path): \(String(cString: strerror(errno)))") }
var sectorSize: UInt32 = 0
var blockCount: UInt64 = 0
guard ioctl(fd, 0x40046418 /* DKIOCGETBLOCKSIZE */, &sectorSize) == 0,
      ioctl(fd, 0x40086419 /* DKIOCGETBLOCKCOUNT */, &blockCount) == 0,
      [512, 4096].contains(sectorSize), blockCount > 0
else { fail("\(path): unsupported sector size or size") }
let hiddenSectors = checkMedia(name, fd: fd, sectorSize: sectorSize)
if isWholeDisk { refusePartitionMapOnDisk(name, fd: fd, sectorSize: sectorSize) }
// Synchronous writes: on the buffered node a failed write would otherwise only be noticed (or
// not at all) long after write() returned, and Disk Utility would report a good erase.
_ = fcntl(fd, F_SETFL, (fcntl(fd, F_GETFL) & ~O_NONBLOCK) | O_SYNC)

do {
    let device = FileDevice(fileDescriptor: fd, writable: true)
    try NTFSFormatter.format(device, options: .init(label: label, hiddenSectors: hiddenSectors))
    try device.flush()
} catch {
    fail("\(path): \(error)")
}
