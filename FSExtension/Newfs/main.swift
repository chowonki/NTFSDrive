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
    // A whole disk with partitions would lose its partition map: format leaves (partitions) only.
    guard property(kIOMediaLeafKey) as? Bool == true else { fail("/dev/\(name) has partitions; format one of them", EX_USAGE) }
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
guard label.utf16.count <= NTFSFormatter.maxLabelLength else {
    fail("volume names are at most \(NTFSFormatter.maxLabelLength) characters", EX_DATAERR)
}

// The buffered block node accepts any buffer address; O_EXLOCK keeps other writers out.
let path = "/dev/\(name)"
let fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_EXLOCK | O_NONBLOCK)
guard fd >= 0 else { fail("\(path): \(String(cString: strerror(errno)))") }
var sectorSize: UInt32 = 0
var blockCount: UInt64 = 0
guard ioctl(fd, 0x40046418 /* DKIOCGETBLOCKSIZE */, &sectorSize) == 0,
      ioctl(fd, 0x40086419 /* DKIOCGETBLOCKCOUNT */, &blockCount) == 0,
      [512, 4096].contains(sectorSize), blockCount > 0
else { fail("\(path): unsupported sector size or size") }
let hiddenSectors = checkMedia(name, fd: fd, sectorSize: sectorSize)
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
