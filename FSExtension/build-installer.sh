#!/bin/zsh
# NTFS Drive 설치 패키지: 앱(/Applications)과 디스크 유틸리티용 ntfsdrive.fs(/Library/Filesystems)를
# 관리자 권한으로 한 번에 설치한다.  build-installer.sh <앱> <버전> <출력.pkg>
set -euo pipefail
cd "$(dirname "$0")"
APP=$1 VER=$2 OUT=$3
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
ROOT="$STAGE/root"
SCRIPTS="$STAGE/scripts"
mkdir -p "$ROOT/Library/Filesystems" "$STAGE/app"
ditto "$APP/Contents/Library/Filesystems/ntfsdrive.fs" "$ROOT/Library/Filesystems/ntfsdrive.fs"
# Launch Services registers an app again at every launch while the bundle's modification time is
# less than 5 minutes before its registration, and every re-registration kills the running file
# system extension (mounted volumes go empty). Installer touches and registers every app bundle
# of a payload after the scripts have run, and once installed macOS's app protection refuses
# changes to the bundle. So the app is not in the payload: it travels as an archive next to the
# scripts, with a modification time in the past, and postinstall unpacks and registers it once.
ditto "$APP" "$STAGE/app/NTFS Drive.app"
touch -t 202601010000 "$STAGE/app/NTFS Drive.app"
ditto Installer/scripts "$SCRIPTS"
/usr/bin/tar -cpf "$SCRIPTS/app.tar" -C "$STAGE/app" "NTFS Drive.app"
printf '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><array/></plist>\n' > "$STAGE/components.plist"
pkgbuild --quiet --root "$ROOT" --component-plist "$STAGE/components.plist" --scripts "$SCRIPTS" \
  --identifier com.chowonki.NTFSDrive --version "$VER" --ownership recommended --install-location / "$STAGE/app.pkg"
productbuild --quiet --distribution Installer/Distribution.xml --resources Installer/Resources \
  --package-path "$STAGE" --sign "Developer ID Installer: wonki cho (T998ZQDGUB)" --timestamp "$OUT"
pkgutil --check-signature "$OUT" | grep -q "Developer ID Installer"
