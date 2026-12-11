#!/bin/zsh
# Regression tests for newfs_ntfsdrive's refusal cases and label handling, run on small hdiutil
# images that this script creates, attaches without mounting, and detaches again. It never
# touches any other disk: every device it formats is one it attached itself and is checked to be
# a disk image first.
#
#   tools/newfs_test.sh            (no root needed; NEWFS_TEST_DIR picks the work folder)
#
# Prints PASS/FAIL per scenario and exits non-zero if any failed.
set -u
ROOT="${0:A:h:h}"
WORK="$(mktemp -d "${NEWFS_TEST_DIR:-${TMPDIR:-/tmp}}/newfs_test.XXXXXX")"
SRC="${NEWFS_SRC:-$ROOT/FSExtension/Newfs/main.swift}"   # override to test another copy
NEWFS="$WORK/newfs_ntfsdrive"
CLI="$ROOT/.build/release/ntfscli"
failures=0
attached=()

cleanup() {
  for d in "${attached[@]}"; do hdiutil detach -force "/dev/$d" >/dev/null 2>&1; done
  rm -rf "$WORK"
}
trap cleanup EXIT

pass() { print "PASS $1"; }
failed() { print "FAIL $1: $2"; failures=$((failures + 1)); }

xcrun swiftc -O -swift-version 5 -module-name newfs_ntfsdrive -target "$(uname -m)-apple-macos26.0" \
  "$ROOT"/Sources/NTFSCore/*.swift "$SRC" -o "$NEWFS" || { print "FAIL build"; exit 1; }
[[ -x "$CLI" ]] || (cd "$ROOT" && swift build -c release --product ntfscli >/dev/null) || { print "FAIL build ntfscli"; exit 1; }

# attach <image>: attaches without mounting; the whole-disk BSD name (diskN) is left in REPLY.
# Called directly (not in a command substitution, which would run it in a subshell), so the
# disk lands in `attached` and the EXIT trap detaches it even if the script is interrupted.
attach() {
  local out disk
  REPLY=""
  out="$(hdiutil attach -nomount -noverify -noautofsck "$1")" || return 1
  disk="$(print -r -- "$out" | awk 'NR==1 {sub("/dev/", "", $1); print $1}')"
  [[ "$disk" == disk<-> ]] || return 1
  attached+=("$disk")
  # Safety: only ever operate on a disk image.
  diskutil info "$disk" | grep -Eq 'Protocol: +Disk Image' || { detach "$disk"; return 1; }
  REPLY="$disk"
}
detach() { hdiutil detach -force "/dev/$1" >/dev/null 2>&1; attached=("${(@)attached:#$1}"); }

# Bytes at a device offset, as hex.
hexat() { dd if="/dev/$1" bs=512 skip=$(($2 / 512)) count=1 2>/dev/null | xxd -p -s $(($2 % 512)) -l "$3"; }

# Scenario: a GPT-partitioned whole disk is refused and keeps its partition map; its slice formats.
scenario_gpt() {
  local s=newfs_gpt_whole_disk_refused img="$WORK/gpt.dmg" d rc
  hdiutil create -quiet -size 64m -layout GPTSPUD -fs ExFAT -volname T "$img" || { failed $s "hdiutil create"; return; }
  attach "$img" || { failed $s attach; return; }; d=$REPLY
  "$NEWFS" -v X "/dev/$d" 2>"$WORK/err"; rc=$?
  if [[ $rc -eq 64 ]] && grep -q "has partitions" "$WORK/err" && [[ "$(hexat $d 512 8)" == "4546492050415254" ]] \
     && diskutil list "$d" | grep -q "${d}s1"; then pass $s; else failed $s "rc=$rc $(cat $WORK/err)"; fi
  "$NEWFS" -v X "/dev/r$d" 2>"$WORK/err"; rc=$?
  if [[ $rc -eq 64 && "$(hexat $d 512 8)" == "4546492050415254" ]]; then pass newfs_gpt_raw_whole_disk_refused
  else failed newfs_gpt_raw_whole_disk_refused "rc=$rc $(cat $WORK/err)"; fi
  s=newfs_gpt_slice_formats
  "$NEWFS" -v Slice "/dev/${d}s1" 2>"$WORK/err"; rc=$?
  if [[ $rc -eq 0 && "$(hexat ${d}s1 3 4)" == "4e544653" && "$(hexat $d 512 8)" == "4546492050415254" ]] \
     && "$CLI" "/dev/${d}s1" check | grep -q '^clean$' && "$CLI" "/dev/${d}s1" info | grep -q '^name: Slice$'
  then pass $s; else failed $s "rc=$rc $(cat $WORK/err)"; fi
  detach "$d"
}

# Scenario: an MBR-partitioned whole disk is refused too.
scenario_mbr() {
  local s=newfs_mbr_whole_disk_refused img="$WORK/mbr.dmg" d rc before
  hdiutil create -quiet -size 64m -layout MBRSPUD -fs ExFAT -volname T "$img" || { failed $s "hdiutil create"; return; }
  attach "$img" || { failed $s attach; return; }; d=$REPLY
  before="$(hexat $d 446 66)"
  "$NEWFS" -v X "/dev/$d" 2>"$WORK/err"; rc=$?
  if [[ $rc -eq 64 && "$(hexat $d 446 66)" == "$before" ]]; then pass $s; else failed $s "rc=$rc $(cat $WORK/err)"; fi
  detach "$d"
}

# Scenario: a whole disk without a partition map is still accepted.
scenario_unpartitioned() {
  local s=newfs_unpartitioned_whole_disk_formats img="$WORK/raw.dmg" d rc
  hdiutil create -quiet -size 64m -layout NONE -type UDIF "$img" || { failed $s "hdiutil create"; return; }
  attach "$img" || { failed $s attach; return; }; d=$REPLY
  "$NEWFS" -v Whole "/dev/$d" 2>"$WORK/err"; rc=$?
  if [[ $rc -eq 0 && "$(hexat $d 3 4)" == "4e544653" ]] && "$CLI" "/dev/$d" check | grep -q '^clean$'
  then pass $s; else failed $s "rc=$rc $(cat $WORK/err)"; fi

  # Labels are stored NFC and the 32-unit limit applies after normalisation: 32 decomposed
  # Hangul syllables (96 units in NFD) fit; 33 do not.
  s=newfs_label_nfc_normalised
  local nfd32 nfd33
  nfd32="$(python3 -c 'import unicodedata;print(unicodedata.normalize("NFD","한"*32),end="")')"
  nfd33="$(python3 -c 'import unicodedata;print(unicodedata.normalize("NFD","한"*33),end="")')"
  "$NEWFS" -v "$nfd32" "/dev/$d" 2>"$WORK/err"; rc=$?
  if [[ $rc -eq 0 ]] && "$CLI" "/dev/$d" info | grep -q "^name: $(python3 -c 'print("한"*32,end="")')\$" \
     && "$CLI" "/dev/$d" check | grep -q '^clean$'
  then pass $s; else failed $s "rc=$rc $(cat $WORK/err)"; fi
  s=newfs_label_too_long_refused
  "$NEWFS" -v "$nfd33" "/dev/$d" 2>"$WORK/err"; rc=$?
  if [[ $rc -eq 65 ]]; then pass $s; else failed $s "rc=$rc $(cat $WORK/err)"; fi
  detach "$d"
}

scenario_gpt
scenario_mbr
scenario_unpartitioned
(( failures == 0 )) && print "all newfs scenarios passed" || print "$failures newfs scenario(s) failed"
exit $(( failures > 0 ))
