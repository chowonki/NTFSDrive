#!/bin/zsh
# Xcode build phase of the host app: builds ntfsdrive.fs (Disk Utility's "NTFS (NTFS Drive)"
# format personality, with the newfs_ntfsdrive formatter) into Contents/Library/Filesystems.
# The app copies it to /Library/Filesystems when the user turns on Disk Utility formatting.
set -euo pipefail
FS="$TARGET_BUILD_DIR/$CONTENTS_FOLDER_PATH/Library/Filesystems/ntfsdrive.fs"
TOOL="$FS/Contents/Resources/newfs_ntfsdrive"
rm -rf "$FS"
mkdir -p "$FS/Contents/Resources" "$DERIVED_FILE_DIR/newfs"
cp "$SRCROOT/FSBundle/Info.plist" "$FS/Contents/Info.plist"
# Same version as the app, so the app can tell when the installed copy is out of date.
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$SRCROOT/Host/Info.plist")" \
  -c "Set :CFBundleVersion $(/usr/libexec/PlistBuddy -c 'Print CFBundleVersion' "$SRCROOT/Host/Info.plist")" "$FS/Contents/Info.plist"
slices=()
for arch in ${=ARCHS}; do
  out="$DERIVED_FILE_DIR/newfs/newfs_ntfsdrive-$arch"
  xcrun --sdk "$SDKROOT" swiftc -O -swift-version 5 -module-name newfs_ntfsdrive \
    -target "$arch-apple-macos$MACOSX_DEPLOYMENT_TARGET" \
    "$SRCROOT"/../Sources/NTFSCore/*.swift "$SRCROOT/Newfs/main.swift" -o "$out"
  slices+=("$out")
done
lipo -create "${slices[@]}" -output "$TOOL"
# Identifies this formatter build (taken before signing; export re-signs it): the app reinstalls
# the bundle whenever the installed one has a different value.
/usr/libexec/PlistBuddy -c "Add :NTFSDriveFormatterHash string $(shasum -a 256 "$TOOL" | cut -d' ' -f1)" "$FS/Contents/Info.plist"
if [[ -n "${EXPANDED_CODE_SIGN_IDENTITY:-}" ]]; then
  codesign --force --options runtime --timestamp=none --sign "$EXPANDED_CODE_SIGN_IDENTITY" \
    --identifier com.chowonki.NTFSDrive.newfs "$TOOL"
  codesign --force --timestamp=none --sign "$EXPANDED_CODE_SIGN_IDENTITY" "$FS"
fi
