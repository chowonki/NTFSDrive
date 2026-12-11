#!/bin/zsh
# NTFS Drive 설치 패키지: 앱(/Applications)과 디스크 유틸리티용 ntfsdrive.fs(/Library/Filesystems)를
# 관리자 권한으로 한 번에 설치한다.  build-installer.sh <앱> <버전> <출력.pkg>
set -euo pipefail
cd "$(dirname "$0")"
APP=$1 VER=$2 OUT=$3
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
ROOT="$STAGE/root"
mkdir -p "$ROOT/Applications" "$ROOT/Library/Filesystems"
ditto "$APP" "$ROOT/Applications/NTFS Drive.app"
ditto "$APP/Contents/Library/Filesystems/ntfsdrive.fs" "$ROOT/Library/Filesystems/ntfsdrive.fs"
pkgbuild --quiet --analyze --root "$ROOT" "$STAGE/components.plist"
# Always to /Applications (never "upgrade" a stray copy found elsewhere, e.g. a build folder).
/usr/bin/python3 - "$STAGE/components.plist" <<'PY'
import plistlib, sys
p = sys.argv[1]
items = plistlib.load(open(p, "rb"))
def fix(xs):
    for x in xs:
        x["BundleIsRelocatable"] = False
        # Lay down exactly this version, also over a newer copy (reinstall/downgrade).
        x["BundleIsVersionChecked"] = False
        x["BundleOverwriteAction"] = "upgrade"
        fix(x.get("ChildBundles", []))
fix(items)
plistlib.dump(items, open(p, "wb"))
PY
pkgbuild --quiet --root "$ROOT" --component-plist "$STAGE/components.plist" --scripts Installer/scripts \
  --identifier com.chowonki.NTFSDrive --version "$VER" --ownership recommended --install-location / "$STAGE/app.pkg"
productbuild --quiet --distribution Installer/Distribution.xml --resources Installer/Resources \
  --package-path "$STAGE" --sign "Developer ID Installer: wonki cho (T998ZQDGUB)" --timestamp "$OUT"
pkgutil --check-signature "$OUT" | grep -q "Developer ID Installer"
