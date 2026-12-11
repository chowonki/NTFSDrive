#!/bin/zsh
# 릴리스 파일 만들기: package-release.sh <서명된 앱>
#   build/NTFSDrive-<버전>.zip / .pkg(설치) / -Uninstall-<버전>.pkg(제거) / .dmg / .sha256
# NOTARIZE=1이면 앱·pkg·dmg를 공증하고 스테이플한다 (이미 스테이플된 앱은 다시 공증하지 않음).
set -euo pipefail
setopt null_glob
cd "$(dirname "$0")"
APP=$1
DEVID="Developer ID Application: wonki cho (T998ZQDGUB)"
VER=$(/usr/libexec/PlistBuddy -c "Print CFBundleShortVersionString" "$APP/Contents/Info.plist")
ZIP="build/NTFSDrive-$VER.zip"
DMG="build/NTFSDrive-$VER.dmg"
PKG="build/NTFSDrive-$VER.pkg"
UNPKG="build/NTFSDrive-Uninstall-$VER.pkg"
rm -f build/NTFSDrive*.zip build/NTFSDrive*.dmg build/NTFSDrive*.sha256 build/NTFSDrive*.pkg
notarize() { xcrun notarytool submit "$1" --keychain-profile AppsPad --wait; xcrun stapler staple "$1"; }

if [[ "${NOTARIZE:-0}" == "1" ]] && ! xcrun stapler validate -q "$APP" 2>/dev/null; then
  ditto -c -k --keepParent "$APP" "$ZIP"
  xcrun notarytool submit "$ZIP" --keychain-profile AppsPad --wait
  xcrun stapler staple "$APP"
  rm -f "$ZIP"
fi
ditto -c -k --keepParent "$APP" "$ZIP"
./build-installer.sh "$APP" "$VER" "$PKG"
./build-uninstaller.sh "$VER" "$UNPKG"
[[ "${NOTARIZE:-0}" == "1" ]] || { echo "공증 안 함: $ZIP $PKG $UNPKG"; exit 0; }
notarize "$PKG"
notarize "$UNPKG"
# 디스크 이미지: 앱 + 응용 프로그램 폴더 바로가기 + 제거 패키지
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
ditto "$APP" "$STAGE/NTFS Drive.app"
ln -s /Applications "$STAGE/Applications"
cp "$UNPKG" "$STAGE/NTFS Drive 제거.pkg"
hdiutil create -quiet -volname "NTFS Drive $VER" -srcfolder "$STAGE" -fs HFS+ -format UDZO -ov "$DMG"
rm -rf "$STAGE"
codesign --sign "$DEVID" --timestamp "$DMG"
notarize "$DMG"
(cd build && shasum -a 256 "${ZIP:t}" "${DMG:t}" "${PKG:t}" "${UNPKG:t}" > "NTFSDrive-$VER.sha256")
echo "릴리스 파일: $ZIP $DMG $PKG $UNPKG"
