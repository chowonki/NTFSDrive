#!/bin/sh
# Regression tests for the installer/uninstaller package scripts (FSExtension/Installer/scripts,
# FSExtension/Uninstaller/scripts). The scripts are NOT run against the system: a copy of each is
# rewritten so that every absolute command path (/usr/bin, /usr/sbin, /bin, /sbin, /usr/libexec,
# lsregister) and the state file (/var/run/ntfsdrive-remount) point into a scratch folder, where
# stub commands simulate mount/diskutil/launchctl/sudo over a fake volume table and log every
# call. Stubs that would change the system (rm outside the scratch folder, pkill, killall, open,
# osascript, pkgutil, lsregister, ...) only log. A rewritten script that still names a real
# absolute command is refused before it runs.
#
#   tools/pkgscripts_test.sh   (no root needed; PKGSCRIPTS_TEST_DIR picks the work folder,
#                               PKGSCRIPTS_DIR the FSExtension folder whose scripts are tested)
#
# Prints PASS/FAIL per scenario and exits non-zero if any failed.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC="${PKGSCRIPTS_DIR:-$ROOT/FSExtension}"
WORK=$(/usr/bin/mktemp -d "${PKGSCRIPTS_TEST_DIR:-${TMPDIR:-/tmp}}/pkgscripts_test.XXXXXX") || exit 1
trap '/bin/rm -rf "$WORK"' EXIT
failures=0
pass() { echo "PASS $1"; }
failed() { echo "FAIL $1: $2"; failures=$((failures + 1)); }

# --- Fake system ---------------------------------------------------------------------------
# $T/volumes: "dev bundle uuid busy" (uuid "-" = none, busy 1 = unmount fails)
# $T/mounted: mounted devs; $T/mount_failures: how many mount calls fail first; $T/log: calls.
setup() {
  T="$WORK/$1"
  /bin/mkdir -p "$T/bin" "$T/run"
  : > "$T/log"; : > "$T/mounted"; echo 0 > "$T/mount_failures"
  for c in awk grep cat sed tr; do   # sh: the finish job postinstall hands to launchd
    printf '#!/bin/sh\nexec /usr/bin/%s "$@"\n' "$c" > "$T/bin/$c"
  done
  printf '#!/bin/sh\nexec /bin/sh "$@"\n' > "$T/bin/sh"
  printf '#!/bin/sh\nexec /bin/cat "$@"\n' > "$T/bin/cat"
  # Commands that only log.
  for c in pkill killall osascript open PlistBuddy pkgutil lsregister chown chmod mv ditto sleep touch codesign; do
    printf '#!/bin/sh\necho "%s $*" >> "%s/log"\nexit 0\n' "$c" "$T" > "$T/bin/$c"
  done
  for c in pgrep kill; do   # nothing of these is running
    printf '#!/bin/sh\necho "%s $*" >> "%s/log"\nexit 1\n' "$c" "$T" > "$T/bin/$c"
  done
  cat > "$T/bin/rm" <<EOF
#!/bin/sh
echo "rm \$*" >> "$T/log"
for a in "\$@"; do case "\$a" in -*) ;; "$T"/*) ;; *) exit 0 ;; esac; done
exec /bin/rm "\$@"
EOF
  printf '#!/bin/sh\necho "NFSHomeDirectory: %s/Users/tester"\n' "$T" > "$T/bin/dscl"
  cat > "$T/bin/stat" <<EOF
#!/bin/sh
case "\$2" in %Su) echo tester ;; %u) echo 501 ;; *) exec /usr/bin/stat "\$@" ;; esac
EOF
  cat > "$T/bin/launchctl" <<EOF
#!/bin/sh
# bootstrap: launchd would start the finish job after Installer is done; run it right away.
if [ "\$1" = bootstrap ]; then echo "launchctl \$*" >> "$T/log"; exec /bin/sh "$T/run/ntfsdrive-finish.sh"; fi
[ "\$1" = asuser ] || { echo "launchctl \$*" >> "$T/log"; exit 0; }
shift 2; exec "\$@"
EOF
  cat > "$T/bin/sudo" <<EOF
#!/bin/sh
[ "\$1" = -u ] || { echo "sudo \$*" >> "$T/log"; exit 1; }
u=\$2; shift 2; SUDO_STUB_USER=\$u exec "\$@"
EOF
  cat > "$T/bin/mount" <<EOF
#!/bin/sh
while read -r d; do [ -n "\$d" ] && echo "/dev/\$d on /fake/\$d (fskit, local, nodev, nosuid)"; done < "$T/mounted"
exit 0
EOF
  cat > "$T/bin/diskutil" <<EOF
#!/bin/sh
V="$T/volumes"; M="$T/mounted"
echo "diskutil \$* as=\${SUDO_STUB_USER:-root}" >> "$T/log"
# Like diskutil, accept a device as "diskN" or "/dev/diskN".
cmd=\$1; dev=\${2#/dev/}; set -- "\$cmd" "\$dev"
case "\$1" in
info)
  line=\$(/usr/bin/grep "^\$2 " "\$V") || exit 1
  set -- \$line
  echo "   Device Identifier:         \$1"
  echo "   Type (Bundle):             \$2"
  [ "\$3" = - ] || echo "   Volume UUID:               \$3"
  exit 0 ;;
unmount)
  line=\$(/usr/bin/grep "^\$2 " "\$V") || exit 1
  set -- \$line
  [ "\$4" = 1 ] && exit 1
  /usr/bin/grep -v "^\$1\\\$" "\$M" > "\$M.new"; /bin/mv "\$M.new" "\$M"; exit 0 ;;
mount)
  n=\$(/bin/cat "$T/mount_failures")
  if [ "\$n" -gt 0 ]; then echo \$((n - 1)) > "$T/mount_failures"; exit 1; fi
  line=\$(/usr/bin/awk -v id="\$2" '\$1 == id || \$3 == id' "\$V") || exit 1
  [ -n "\$line" ] || exit 1
  set -- \$line
  /usr/bin/grep -q "^\$1\\\$" "\$M" || echo "\$1" >> "\$M"
  exit 0 ;;
esac
exit 1
EOF
  /bin/chmod +x "$T"/bin/*
}

# Copies a package script with every command redirected into $T/bin.
prepare() {   # prepare <script> <name>
  /usr/bin/sed -E \
    -e "s#/var/run/#$T/run/#g" \
    -e "s#/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister#$T/bin/lsregister#g" \
    -e "s#(^|[^A-Za-z0-9_./-])/(usr/bin|usr/sbin|usr/libexec|bin|sbin)/([A-Za-z_]+)#\\1$T/bin/\\3#g" \
    "$1" > "$T/$2"
  # Refuse to run anything that still names a real command.
  if /usr/bin/sed -e "s#$T/##g" "$T/$2" | /usr/bin/grep -nE '(^|[^A-Za-z0-9_./-])/(usr/bin|usr/sbin|usr/libexec|bin|sbin|System)/'; then
    echo "  unredirected command in $1"; return 1
  fi
}

run() {   # run <name>: runs the prepared script like Installer does (args: pkg, dest, dest-volume)
  /bin/sh "$T/$1" "$SRC/fake.pkg" / / > "$T/$1.out" 2>&1
}

volume_mounted() { /usr/bin/grep -q "^$1\$" "$T/mounted"; }

# --- Scenarios ------------------------------------------------------------------------------

# An update unmounts every NTFS Drive volume and must mount them again afterwards, as the
# logged-in user, retrying while the new extension registers; the state file is root-only.
s=install_remounts_volumes
setup $s
# disk94s1 is a clone of disk90s1 (same NTFS serial, so the same Volume UUID); disk92s1 has no
# Volume UUID. The mount stub prints devices as "/dev/diskN", like the real mount.
cat > "$T/volumes" <<EOF
disk90s1 ntfsdrive 11111111-AAAA-4BBB-8CCC-000000000001 0
disk91s1 exfat 22222222-AAAA-4BBB-8CCC-000000000002 0
disk92s1 ntfsdrive - 0
disk94s1 ntfsdrive 11111111-AAAA-4BBB-8CCC-000000000001 0
EOF
printf 'disk90s1\ndisk91s1\ndisk92s1\ndisk94s1\n' > "$T/mounted"
echo "stale-from-last-time" > "$T/run/ntfsdrive-remount"
if prepare "$SRC/Installer/scripts/preinstall" pre && prepare "$SRC/Installer/scripts/postinstall" post; then
  run pre; st=$?
  mode=$(/usr/bin/stat -f %Lp "$T/run/ntfsdrive-remount" 2>/dev/null)
  ids=$(/bin/cat "$T/run/ntfsdrive-remount" 2>/dev/null | /usr/bin/tr '\n' ' ')
  if [ $st != 0 ]; then failed $s "preinstall exit $st: $(/bin/cat "$T/pre.out")"
  elif volume_mounted disk90s1 || volume_mounted disk92s1 || volume_mounted disk94s1 || ! volume_mounted disk91s1; then failed $s "preinstall unmounted the wrong volumes"
  elif [ "$ids" != "11111111-AAAA-4BBB-8CCC-000000000001 disk92s1 disk94s1 " ]; then failed $s "state file has '$ids'"
  elif [ "$mode" != 600 ]; then failed $s "state file mode $mode"
  else
    echo 3 > "$T/mount_failures"   # the new extension is not registered yet
    run post; st=$?
    if [ $st != 0 ]; then failed $s "postinstall exit $st"
    elif ! volume_mounted disk90s1 || ! volume_mounted disk92s1 || ! volume_mounted disk94s1; then failed $s "postinstall did not mount the volumes again: $(/bin/cat "$T/mounted" | /usr/bin/tr '\n' ' ')"
    elif ! /usr/bin/grep -q "diskutil mount 11111111-AAAA-4BBB-8CCC-000000000001 as=tester" "$T/log"; then failed $s "not mounted as the console user"
    elif [ -e "$T/run/ntfsdrive-remount" ]; then failed $s "state file left behind"
    elif /usr/bin/grep -q "osascript" "$T/log"; then failed $s "reported a failure although all volumes came back"
    else pass $s; fi
  fi
else failed $s "prepare"; fi

# A volume that never comes back is reported; junk in the state file is never passed on.
s=install_remount_gives_up_and_reports
setup $s
echo "disk90s1 ntfsdrive 11111111-AAAA-4BBB-8CCC-000000000001 0" > "$T/volumes"
printf '11111111-AAAA-4BBB-8CCC-000000000001\n;touch %s/pwned\n' "$T" > "$T/run/ntfsdrive-remount"
/bin/chmod 600 "$T/run/ntfsdrive-remount"
echo 1000 > "$T/mount_failures"
if prepare "$SRC/Installer/scripts/postinstall" post; then
  run post; st=$?
  if [ $st != 0 ]; then failed $s "postinstall exit $st"
  elif [ -e "$T/pwned" ] || /usr/bin/grep -q "mount ;touch" "$T/log"; then failed $s "state file junk passed on"
  elif ! /usr/bin/grep -q "osascript" "$T/log"; then failed $s "failure not reported to the user"
  elif [ -e "$T/run/ntfsdrive-remount" ]; then failed $s "state file left behind"
  else pass $s; fi
else failed $s "prepare"; fi

# The installer stops when a volume is in use: volumes it already unmounted come back, and no
# remount list is left for a later install.
s=install_abort_remounts
setup $s
cat > "$T/volumes" <<EOF
disk90s1 ntfsdrive 11111111-AAAA-4BBB-8CCC-000000000001 0
disk93s1 ntfsdrive 33333333-AAAA-4BBB-8CCC-000000000003 1
EOF
printf 'disk90s1\ndisk93s1\n' > "$T/mounted"
if prepare "$SRC/Installer/scripts/preinstall" pre; then
  run pre; st=$?
  if [ $st = 0 ]; then failed $s "preinstall went on with a busy volume"
  elif ! volume_mounted disk90s1 || ! volume_mounted disk93s1; then failed $s "volumes left unmounted"
  elif [ -e "$T/run/ntfsdrive-remount" ]; then failed $s "state file written"
  elif /usr/bin/grep -q "^pkill" "$T/log"; then failed $s "app quit although nothing is installed"
  else pass $s; fi
else failed $s "prepare"; fi

# The uninstaller stops when a volume is in use: volumes it already unmounted come back (as the
# logged-in user), and nothing is removed or quit.
s=uninstall_abort_remounts
setup $s
cat > "$T/volumes" <<EOF
disk90s1 ntfsdrive 11111111-AAAA-4BBB-8CCC-000000000001 0
disk93s1 ntfsdrive 33333333-AAAA-4BBB-8CCC-000000000003 1
EOF
printf 'disk90s1\ndisk93s1\n' > "$T/mounted"
if prepare "$SRC/Uninstaller/scripts/postinstall" uninst; then
  run uninst; st=$?
  if [ $st = 0 ]; then failed $s "uninstaller went on with a busy volume"
  elif ! volume_mounted disk90s1; then failed $s "disk90s1 left unmounted"
  elif ! /usr/bin/grep -qE "diskutil mount (/dev/)?disk90s1 as=tester" "$T/log"; then failed $s "not mounted as the console user"
  elif /usr/bin/grep -qE "^(pkill|rm|pkgutil|lsregister)" "$T/log"; then failed $s "removed or quit something: $(/usr/bin/grep -E '^(pkill|rm|pkgutil|lsregister)' "$T/log" | /usr/bin/head -3)"
  else pass $s; fi
else failed $s "prepare"; fi

# The uninstaller has the app take back its "open at login" registration before removing it:
# as the logged-in user, only a copy whose signature checks out and that knows the argument,
# and never a copy in another user's home. The app paths are redirected into the scratch folder.
fake_app() {   # fake_app <folder> <knows the argument: 1|0>
  /bin/mkdir -p "$1/NTFS Drive.app/Contents/MacOS"
  : > "$1/NTFS Drive.app/Contents/Info.plist"
  {
    echo '#!/bin/sh'
    [ "$2" = 1 ] && echo '# --unregister-login-item'
    echo "echo \"app \$* as=\${SUDO_STUB_USER:-root}\" >> \"$T/log\""
  } > "$1/NTFS Drive.app/Contents/MacOS/NTFS Drive"
  /bin/chmod +x "$1/NTFS Drive.app/Contents/MacOS/NTFS Drive"
}
prepare_uninstall_apps() {   # the script's app locations, inside $T
  printf '#!/bin/sh\necho "PlistBuddy $*" >> "%s/log"\necho com.chowonki.NTFSDrive\n' "$T" > "$T/bin/PlistBuddy"
  # Through a placeholder, and before the commands are redirected: the scratch folder's own
  # path may contain /Users/.
  /usr/bin/sed -e 's#"/Applications/#"@APPROOT@/Applications/#g' -e 's#/Users/#@APPROOT@/Users/#g' \
    "$SRC/Uninstaller/scripts/postinstall" > "$T/uninst.src" || return 1
  if /usr/bin/grep -nE '(^|[^@])/(Applications|Users)/' "$T/uninst.src"; then echo "  unredirected app location"; return 1; fi
  prepare "$T/uninst.src" uninst || return 1
  /usr/bin/sed -e "s#@APPROOT@#$T#g" "$T/uninst" > "$T/uninst.new" && /bin/mv "$T/uninst.new" "$T/uninst"
}

s=uninstall_unregisters_login_item
setup $s
fake_app "$T/Applications" 1
fake_app "$T/Users/tester/Applications" 1
fake_app "$T/Users/other/Applications" 1
if prepare_uninstall_apps; then
  run uninst; st=$?
  n=$(/usr/bin/grep -c "^app --unregister-login-item as=tester$" "$T/log")
  if [ $st != 0 ]; then failed $s "exit $st: $(/bin/cat "$T/uninst.out")"
  elif [ "$n" != 2 ]; then failed $s "ran for $n apps as the console user, expected 2 (not the other user's): $(/usr/bin/grep '^app' "$T/log")"
  elif ! /usr/bin/grep -q "^codesign --verify" "$T/log"; then failed $s "signature not checked"
  elif [ "$(/usr/bin/grep -nE '^(app|rm) ' "$T/log" | /usr/bin/head -1 | /usr/bin/cut -d: -f2 | /usr/bin/cut -d' ' -f1)" != app ]; then failed $s "app removed before it was asked"
  elif [ -e "$T/Applications/NTFS Drive.app" ] || [ -e "$T/Users/other/Applications/NTFS Drive.app" ]; then failed $s "apps left behind"
  else pass $s; fi
else failed $s "prepare"; fi

# An older app does not know the argument and would open instead: it is not run (its signature
# is fine here, so only that guard stops it). Neither is a copy whose signature does not check
# out (it knows the argument, so only that guard stops it). The user is told both times.
s=uninstall_skips_login_item
setup $s
fake_app "$T/Applications" 0
fake_app "$T/Users/tester/Applications" 1
if prepare_uninstall_apps; then
  printf '#!/bin/sh\necho "codesign $*" >> "%s/log"\ncase "$*" in *"/Users/"*) exit 1 ;; esac\nexit 0\n' "$T" > "$T/bin/codesign"
  run uninst; st=$?
  if [ $st != 0 ]; then failed $s "exit $st: $(/bin/cat "$T/uninst.out")"
  elif /usr/bin/grep -q "^app" "$T/log"; then failed $s "ran an app it must not run: $(/usr/bin/grep '^app' "$T/log")"
  elif [ "$(/usr/bin/grep -c "^codesign --verify" "$T/log")" != 1 ]; then failed $s "signature checked for $(/usr/bin/grep -c '^codesign --verify' "$T/log") apps, expected only the one that knows the argument"
  elif [ "$(/usr/bin/grep -c "시스템 설정" "$T/uninst.out")" != 2 ]; then failed $s "user not told about both skipped apps: $(/bin/cat "$T/uninst.out")"
  elif [ -e "$T/Applications/NTFS Drive.app" ] || [ -e "$T/Users/tester/Applications/NTFS Drive.app" ]; then failed $s "apps left behind"
  else pass $s; fi
else failed $s "prepare"; fi

[ $failures = 0 ]
