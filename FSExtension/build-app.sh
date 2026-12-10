#!/bin/zsh
# NTFS Drive 빌드: Developer ID 서명 → (NOTARIZE=1이면) 공증·스테이플 → zip
set -euo pipefail
setopt null_glob
cd "$(dirname "$0")"

python3 gen_project.py
rm -rf build/NTFSDrive.xcarchive build/export
xcodebuild -project NTFSFS.xcodeproj -scheme NTFSDrive -configuration Release \
  -derivedDataPath build/dd -archivePath build/NTFSDrive.xcarchive \
  -allowProvisioningUpdates archive | grep -E "error|ARCHIVE"
xcodebuild -exportArchive -archivePath build/NTFSDrive.xcarchive \
  -exportPath build/export -exportOptionsPlist exportOptions.plist \
  -allowProvisioningUpdates | grep -E "error|EXPORT"

APP="build/export/NTFS Drive.app"
VER=$(/usr/libexec/PlistBuddy -c "Print CFBundleShortVersionString" "$APP/Contents/Info.plist")
ZIP="build/NTFSDrive-$VER.zip"
DMG="build/NTFSDrive-$VER.dmg"
rm -f build/NTFSDrive*.zip build/NTFSDrive*.dmg build/NTFSDrive*.sha256
rm -f "$ZIP"
ditto -c -k --keepParent "$APP" "$ZIP"

if [[ "${NOTARIZE:-0}" == "1" ]]; then
  xcrun notarytool submit "$ZIP" --keychain-profile AppsPad --wait
  xcrun stapler staple "$APP"
  rm -f "$ZIP"
  ditto -c -k --keepParent "$APP" "$ZIP"
  # 디스크 이미지: 앱 + 응용 프로그램 폴더 바로가기, 서명·공증·스테이플
  STAGE=$(mktemp -d)
  ditto "$APP" "$STAGE/NTFS Drive.app"
  ln -s /Applications "$STAGE/Applications"
  hdiutil create -quiet -volname "NTFS Drive $VER" -srcfolder "$STAGE" -fs HFS+ -format UDZO -ov "$DMG"
  rm -rf "$STAGE"
  codesign --sign "Developer ID Application: wonki cho (T998ZQDGUB)" --timestamp "$DMG"
  xcrun notarytool submit "$DMG" --keychain-profile AppsPad --wait
  xcrun stapler staple "$DMG"
  (cd build && shasum -a 256 "${ZIP:t}" "${DMG:t}" > "NTFSDrive-$VER.sha256")
fi
# 빌드 폴더의 사본이 Launch Services에 남으면 FSKit이 확장을 못 띄움(-10814) → 해제
LSR=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
for p in build/dd/Build/Intermediates.noindex/ArchiveIntermediates/NTFSDrive/InstallationBuildProductsLocation/Applications/*.app \
         build/dd/Build/Products/*/*.app build/NTFSDrive.xcarchive/Products/Applications/*.app "$APP"; do
  [[ -e "$p" ]] && "$LSR" -u "$PWD/$p" 2>/dev/null || true
done

if [[ "${INSTALL:-0}" == "1" ]]; then
  rm -rf "/Applications/NTFS Drive.app"
  ditto "$APP" "/Applications/NTFS Drive.app"
  "$LSR" -f -R "/Applications/NTFS Drive.app"
fi
echo "완료: $APP"
