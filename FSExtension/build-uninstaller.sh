#!/bin/zsh
# NTFS Drive 제거 패키지(스크립트만 있는 pkg)를 만든다: build-uninstaller.sh <버전> <출력.pkg>
set -euo pipefail
cd "$(dirname "$0")"
VER=$1 OUT=$2
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
pkgbuild --quiet --nopayload --scripts Uninstaller/scripts \
  --identifier com.chowonki.NTFSDrive.uninstall --version "$VER" "$STAGE/uninstall.pkg"
productbuild --quiet --distribution Uninstaller/Distribution.xml --resources Uninstaller/Resources \
  --package-path "$STAGE" --sign "Developer ID Installer: wonki cho (T998ZQDGUB)" --timestamp "$OUT"
pkgutil --check-signature "$OUT" | grep -q "Developer ID Installer"
