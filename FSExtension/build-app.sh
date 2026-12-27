#!/bin/zsh
# NTFS Drive 빌드: Developer ID 서명 → 릴리스 파일(package-release.sh; NOTARIZE=1이면 공증) → INSTALL=1이면 설치
set -euo pipefail
setopt null_glob
cd "$(dirname "$0")"

# NTFS Drive volumes (Apple's own NTFS also mounts through FSKit: tell them apart by bundle).
ntfsdrive_mounted() {
  local dev
  for dev in $(mount | awk '/fskit/ { print $1 }'); do
    [[ "$(diskutil info "$dev" 2>/dev/null | awk -F': *' '/Type \(Bundle\)/ { print $2 }')" == ntfsdrive ]] && return 0
  done
  return 1
}
if [[ "${INSTALL:-0}" == "1" ]] && ntfsdrive_mounted; then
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
# 빌드 폴더의 사본이 Launch Services에 남으면 FSKit이 확장을 못 띄움(-10814) → 해제.
# 공증 실패 등으로 중간에 끝나도 해제되도록 EXIT에서도 처리.
LSR=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
unregister_build_copies() {
  for p in build/dd/Build/Intermediates.noindex/ArchiveIntermediates/NTFSDrive/InstallationBuildProductsLocation/Applications/*.app \
           build/dd/Build/Products/*/*.app build/NTFSDrive.xcarchive/Products/Applications/*.app "$APP"; do
    [[ -e "$p" ]] && "$LSR" -u "$PWD/$p" 2>/dev/null || true
  done
}
trap unregister_build_copies EXIT
./package-release.sh "$APP"
unregister_build_copies

if [[ "${INSTALL:-0}" == "1" ]]; then
  # Replacing the app re-registers the extension, which kills it under any mounted volume.
  if ntfsdrive_mounted; then
    echo "NTFS Drive 볼륨이 연결돼 있어 설치하지 않았습니다. 연결 해제 후 다시 실행하세요." >&2
    exit 1
  fi
  # A copy installed by the .pkg is root's: that one is replaced with the new .pkg.
  if [[ -e "/Applications/NTFS Drive.app" && ! -w "/Applications/NTFS Drive.app" ]]; then
    echo "설치 패키지로 설치된 앱이라 바꾸지 않았습니다. 설치: sudo installer -pkg build/NTFSDrive-$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$APP/Contents/Info.plist").pkg -target /" >&2
    exit 1
  fi
  # The menu bar app keeps running (it may be a login item): quit it before its bundle is replaced.
  was_running=0
  if pgrep -x "NTFS Drive" >/dev/null; then
    was_running=1
    pkill -x "NTFS Drive" || true
    for i in {1..50}; do pgrep -x "NTFS Drive" >/dev/null || break; sleep 0.1; done
  fi
  rm -rf "/Applications/NTFS Drive.app"
  ditto "$APP" "/Applications/NTFS Drive.app"
  # LaunchServices re-registers an app at every launch while its bundle was modified less than
  # 5 minutes before its registration, and each re-registration kills the running file system
  # extension (mounted volumes go stale). Date the bundle back before registering it.
  touch -t 202601010000 "/Applications/NTFS Drive.app"
  "$LSR" -f -R "/Applications/NTFS Drive.app"
  [[ "$was_running" == 1 ]] && open "/Applications/NTFS Drive.app"
fi
echo "완료: $APP"
