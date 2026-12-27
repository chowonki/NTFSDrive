// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "NTFSDrive",
    platforms: [.macOS("26.0")],
    targets: [
        // Pure Swift NTFS reader/writer over a block device; shared by the FSKit extension.
        .target(name: "NTFSCore", swiftSettings: [.swiftLanguageMode(.v5)]),
        // Command-line tool for testing NTFSCore against disk images.
        .executableTarget(name: "ntfscli", dependencies: ["NTFSCore"], swiftSettings: [.swiftLanguageMode(.v5)]),
        // Regression scenarios on small formatted image files (run: .build/release/ntfstest).
        // The host app's UI-free helpers (FSExtension/Host/HostLogic.swift), for ntfstest.
        .target(name: "HostLogic", path: "FSExtension/Host", exclude: ["AppIcon.icns", "DiskStore.swift",
                "Host.entitlements", "Info.plist", "NTFSDriveApp.swift", "PanelView.swift", "SettingsView.swift"], sources: ["HostLogic.swift"],
                swiftSettings: [.swiftLanguageMode(.v5)]),
        .executableTarget(name: "ntfstest", dependencies: ["NTFSCore", "HostLogic"], swiftSettings: [.swiftLanguageMode(.v5)]),
    ]
)
