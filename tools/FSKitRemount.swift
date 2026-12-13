// Run only via fskit_remount_test.sh. The extension is the installed version,
// while DiskStore and HostLogic are compiled from the current checkout.
import Foundation

@main
struct FSKitRemount {
    @MainActor static func main() async throws {
        guard CommandLine.arguments.count == 3 else { exit(2) }
        let bsd = CommandLine.arguments[1], label = CommandLine.arguments[2]
        let store = DiskStore.shared
        func image() -> NTFSDisk? {
            store.disks.first {
                $0.bsdName == bsd && $0.name == label && $0.size == 96 << 20 &&
                ($0.model == "Disk Image" || $0.protocolName == "Disk Image")
            }
        }
        for _ in 0..<80 {
            if store.extensionState == .enabled, image()?.isMounted == true { break }
            try await Task.sleep(for: .milliseconds(100))
        }
        guard let before = image(), let first = before.mountURL, HostLogic.volumeInfo(first).readOnly else {
            print("Expected a read-only test image"); exit(3)
        }
        print("Initial driver", before.driver)
        store.remount(before)
        for _ in 0..<120 {
            if !store.busy.contains(bsd) { break }
            try await Task.sleep(for: .milliseconds(100))
        }
        guard store.alert == nil, !store.busy.contains(bsd), let after = image(), after.driver == .ours,
              let url = after.mountURL, url.path != first.path, !HostLogic.volumeInfo(url).readOnly else {
            print(store.alert ?? "Wrong driver, mount point or access mode"); exit(4)
        }
        var bytes = [UInt8](repeating: 0, count: 64)
        let n = getxattr(url.path, HostLogic.writeBlockAttribute, &bytes, bytes.count, 0, 0)
        guard n == 4, bytes.prefix(n).elementsEqual("none".utf8) else { print("No write access"); exit(5) }
        try Data(label.utf8).write(to: url.appendingPathComponent("probe.txt"), options: .withoutOverwriting)
        store.unmount(after)
        for _ in 0..<80 {
            if !store.busy.contains(bsd), !FileManager.default.fileExists(atPath: url.path) { break }
            try await Task.sleep(for: .milliseconds(100))
        }
        guard store.alert == nil, !store.busy.contains(bsd), !FileManager.default.fileExists(atPath: url.path)
        else { print(store.alert ?? "Mount folder was not released"); exit(6) }
    }
}
