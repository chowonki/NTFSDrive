// Run only via fskit_remount_test.sh. The extension is the installed version,
// while DiskStore and HostLogic are compiled from the current checkout.
import Foundation

@main
struct FSKitRemount {
    @MainActor static func main() async throws {
        guard CommandLine.arguments.count == 3 else { exit(2) }
        let bsd = CommandLine.arguments[1], label = CommandLine.arguments[2]
        // Only this script's scratch device may reach a system mount request.
        var requests: [Bool] = []
        let store = DiskStore(mountRequest: { device, readOnly in
            guard device == bsd else { print("Unexpected device"); exit(7) }
            requests.append(readOnly)
            if requests.count == 1 { return "Simulated mount failure" }
            return await DiskStore.systemMount(device, readOnly)
        })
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
        func reconnect(_ disk: NTFSDisk) async throws {
            store.remount(disk)
            for _ in 0..<200 {
                if !store.busy.contains(bsd), image()?.isMounted == true { return }
                try await Task.sleep(for: .milliseconds(100))
            }
            print(store.alert ?? "Remount timed out"); exit(8)
        }
        try await reconnect(before)
        guard requests == [false, true], store.alert?.contains("읽기 전용") == true,
              let restored = image(), let fallback = restored.mountURL,
              fallback.deletingLastPathComponent().path == "/Volumes", HostLogic.volumeInfo(fallback).readOnly else {
            print(store.alert ?? "Failed to recover read-only access"); exit(9)
        }
        print("PASS read-only fallback")
        store.alert = nil
        try await reconnect(restored)
        guard requests == [false, true, false], store.alert == nil, let after = image(), after.driver == .ours,
              let url = after.mountURL, url.deletingLastPathComponent().path == "/Volumes",
              !HostLogic.volumeInfo(url).readOnly else {
            print(store.alert ?? "Wrong driver, mount point or access mode"); exit(4)
        }
        var bytes = [UInt8](repeating: 0, count: 64)
        let n = getxattr(url.path, HostLogic.writeBlockAttribute, &bytes, bytes.count, 0, 0)
        guard n == 4, bytes.prefix(n).elementsEqual("none".utf8) else { print("No write access"); exit(5) }
        try Data(label.utf8).write(to: url.appendingPathComponent("probe.txt"), options: .withoutOverwriting)
        store.unmount(after)
        for _ in 0..<80 {
            if !store.busy.contains(bsd), image()?.canMount == true { break }
            try await Task.sleep(for: .milliseconds(100))
        }
        guard store.alert == nil, !store.busy.contains(bsd), let detached = image(), !detached.isMounted,
              detached.canMount, requests == [false, true, false]
        else { print(store.alert ?? "Unmounted test image has no mount action"); exit(6) }

        // The affected row was recognized as Apple's NTFS after disconnect. Simulate that
        // cached description, but exercise the real system mount against our image.
        let apple = NTFSDisk(bsdName: bsd, wholeBSDName: detached.wholeBSDName, name: label,
                             size: detached.size, driver: .other("macOS 기본 NTFS(읽기 전용)"),
                             mountURL: nil, isInternal: false, protocolName: detached.protocolName, model: detached.model)
        guard apple.canMount else { print("Missing Apple NTFS mount action"); exit(10) }
        store.mount(apple)
        for _ in 0..<120 {
            if !store.busy.contains(bsd) { break }
            try await Task.sleep(for: .milliseconds(100))
        }
        guard requests == [false, true, false, false], store.alert == nil, let connected = image(),
              connected.driver == .ours, let path = connected.mountURL,
              try Data(contentsOf: path.appendingPathComponent("probe.txt")) == Data(label.utf8)
        else { print(store.alert ?? "Ordinary connect failed"); exit(11) }
        print("PASS ordinary connect with cached Apple NTFS description")
        store.unmount(connected)
        for _ in 0..<80 {
            if !store.busy.contains(bsd), image()?.canMount == true { return }
            try await Task.sleep(for: .milliseconds(100))
        }
        print(store.alert ?? "Final unmount failed"); exit(12)
    }
}
