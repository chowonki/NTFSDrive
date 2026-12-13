#!/bin/zsh
# macOS 26+, Xcode. No extension installation, disk attachment or mount.
set -euo pipefail
cd "${0:A:h:h}"
work=$(mktemp -d "${TMPDIR:-/tmp}/ntfs-fskit-test.XXXXXX")
trap 'rm -rf "$work"' EXIT

# Keep the real callbacks, replacing only the extension entry point in this copy.
sed '/^@main$/d' FSExtension/Ext/NTFSFS.swift > "$work/NTFSFS.swift"
xcrun --sdk macosx swiftc -swift-version 5 -target "$(uname -m)-apple-macos26.0" \
    -module-cache-path "$work/modules" -parse-as-library Sources/NTFSCore/*.swift \
    "$work/NTFSFS.swift" tools/FSKitStaleDirectory.swift -o "$work/test"
(cd "$work" && ./test)
