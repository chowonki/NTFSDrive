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
    ]
)
