#!/bin/zsh
# Host source + installed, enabled extension. Only mount the newly created raw image.
set -euo pipefail
cd "${0:A:h:h}"
cli="$PWD/.build/release/ntfscli"
[[ -x "$cli" ]] || swift build -c release --product ntfscli
work=$(mktemp -d "${TMPDIR:-/tmp}/ntfs-remount.XXXXXXXX")
label="NTFS$(uuidgen | cut -c1-8)"
disk=""
cleanup() {
  if [[ -n "$disk" ]]; then
    hdiutil detach "$disk" >/dev/null || return
  fi
  rm -rf "$work"
}
trap cleanup EXIT
xcrun swiftc -parse-as-library -swift-version 5 -target "$(uname -m)-apple-macos26.0" \
  FSExtension/Host/{DiskStore,HostLogic}.swift tools/FSKitRemount.swift -o "$work/test"
image="$work/volume.img"
mkfile -n 96m "$image"
"$cli" "$image" format "$label"
dev=$(hdiutil attach -noverify -nomount -imagekey diskimage-class=CRawDiskImage "$image" | awk 'NR==1{print $1}')
[[ "$dev" == /dev/disk<-> ]]
disk="$dev"
diskutil info -plist "$disk" > "$work/info.plist"
[[ "$(plutil -extract BusProtocol raw -o - "$work/info.plist")" == "Disk Image" ]]
diskutil mount readOnly nobrowse "$disk"
"$work/test" "${disk#/dev/}" "$label"
hdiutil detach "$disk" >/dev/null
disk=""
[[ "$("$cli" "$image" cat /probe.txt)" == "$label" ]]
report=$("$cli" "$image" check)
[[ "$report" == clean ]] || { print -r -- "$report"; exit 1; }
print "PASS host_explicit_ntfsdrive_remount"
