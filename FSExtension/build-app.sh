#!/bin/zsh
# NTFS Drive 빌드: Developer ID 서명 → (NOTARIZE=1이면) 공증·스테이플 → zip
set -euo pipefail
setopt null_glob
cd "$(dirname "$0")"

if [[ "${INSTALL:-0}" == "1" ]] && mount | grep -q "(ntfs.*fskit"; then
  echo "NTFS Drive 볼륨이 연결돼 있습니다. 연결 해제 후 다시 실행하세요 (설치가 확장을 재시작함)." >&2
  exit 1
fi
python3 gen_project.py
rm -rf build/NTFSDrive.xcarchive build/export
xcodebuild -project NTFSFS.xcodeproj -scheme NTFSDrive -configuration Release \
  -derivedDataPath build/dd -archivePath build/NTFSDrive.xcarchive \
  -allowProvisioningUpdates archive | grep -E "error|ARCHIVE"
xcodebuild -exportArchive -archivePath build/NTFSDrive.xcarchive \
  -exportPath build/export -exportOptionsPlist exportOptions.plist \
  -allowProvisioningUpdates | grep -E "error|EXPORT"

APP="build/export/NTFS Drive.app"
# Export re-signs the formatter inside ntfsdrive.fs with Developer ID but leaves the .fs bundle's
# own seal (made at archive time) stale: seal the bundle again, then the app around it.
DEVID="Developer ID Application: wonki cho (T998ZQDGUB)"
FSB="$APP/Contents/Library/Filesystems/ntfsdrive.fs"
codesign --force --timestamp --sign "$DEVID" "$FSB"
codesign --force --timestamp --options runtime --preserve-metadata=identifier,entitlements,requirements,flags,runtime \
  --sign "$DEVID" "$APP"
codesign --verify --strict --deep "$APP"
codesign --verify --strict -R='anchor apple generic and certificate leaf[subject.OU] = "T998ZQDGUB"' "$FSB"
VER=$(/usr/libexec/PlistBuddy -c "Print CFBundleShortVersionString" "$APP/Contents/Info.plist")
ZIP="build/NTFSDrive-$VER.zip"
DMG="build/NTFSDrive-$VER.dmg"
PKG="build/NTFSDrive-Uninstall-$VER.pkg"
rm -f build/NTFSDrive*.zip build/NTFSDrive*.dmg build/NTFSDrive*.sha256 build/NTFSDrive*.pkg
rm -f "$ZIP"
./build-uninstaller.sh "$VER" "$PKG"
ditto -c -k --keepParent "$APP" "$ZIP"

if [[ "${NOTARIZE:-0}" == "1" ]]; then
  xcrun notarytool submit "$ZIP" --keychain-profile AppsPad --wait
  xcrun stapler staple "$APP"
  xcrun notarytool submit "$PKG" --keychain-profile AppsPad --wait
  xcrun stapler staple "$PKG"
  rm -f "$ZIP"
  ditto -c -k --keepParent "$APP" "$ZIP"
  # 디스크 이미지: 앱 + 응용 프로그램 폴더 바로가기, 서명·공증·스테이플
  STAGE=$(mktemp -d)
  ditto "$APP" "$STAGE/NTFS Drive.app"
  ln -s /Applications "$STAGE/Applications"
  cp "$PKG" "$STAGE/NTFS Drive 제거.pkg"
  hdiutil create -quiet -volname "NTFS Drive $VER" -srcfolder "$STAGE" -fs HFS+ -format UDZO -ov "$DMG"
  rm -rf "$STAGE"
  codesign --sign "$DEVID" --timestamp "$DMG"
  xcrun notarytool submit "$DMG" --keychain-profile AppsPad --wait
  xcrun stapler staple "$DMG"
  (cd build && shasum -a 256 "${ZIP:t}" "${DMG:t}" "${PKG:t}" > "NTFSDrive-$VER.sha256")
fi
# 빌드 폴더의 사본이 Launch Services에 남으면 FSKit이 확장을 못 띄움(-10814) → 해제
LSR=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
for p in build/dd/Build/Intermediates.noindex/ArchiveIntermediates/NTFSDrive/InstallationBuildProductsLocation/Applications/*.app \
         build/dd/Build/Products/*/*.app build/NTFSDrive.xcarchive/Products/Applications/*.app "$APP"; do
  [[ -e "$p" ]] && "$LSR" -u "$PWD/$p" 2>/dev/null || true
done

if [[ "${INSTALL:-0}" == "1" ]]; then
  # Replacing the app re-registers the extension, which kills it under any mounted volume.
  if mount | grep -q "(ntfs.*fskit"; then
    echo "NTFS Drive 볼륨이 연결돼 있어 설치하지 않았습니다. 연결 해제 후 다시 실행하세요." >&2
    exit 1
  fi
  rm -rf "/Applications/NTFS Drive.app"
  ditto "$APP" "/Applications/NTFS Drive.app"
  # LaunchServices re-registers an app at every launch while its bundle was modified less than
  # 5 minutes before its registration, and each re-registration kills the running file system
  # extension (mounted volumes go stale). Date the bundle back before registering it.
  touch -t 202601010000 "/Applications/NTFS Drive.app"
  "$LSR" -f -R "/Applications/NTFS Drive.app"
fi
echo "완료: $APP"
