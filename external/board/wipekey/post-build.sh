#!/bin/sh
# $1 = target dir
set -e
T="$1"
# A customer's RAID or LVM must never auto-assemble.
rm -f "$T"/usr/lib/udev/rules.d/*md-raid* "$T"/usr/lib/udev/rules.d/*lvm* \
      "$T"/lib/udev/rules.d/*md-raid* "$T"/lib/udev/rules.d/*lvm*
# Nothing in the image may start networking.
rm -f "$T"/etc/init.d/S40network "$T"/etc/init.d/S*dhcp* "$T"/etc/init.d/S*ntp* \
      "$T"/etc/init.d/S*telnet* "$T"/etc/init.d/S*crond* "$T"/usr/sbin/telnetd "$T"/sbin/telnetd
chmod 0755 "$T"/usr/bin/wipekey "$T"/etc/init.d/S99smoketest
date -u +%Y-%m-%dT%H:%M:%SZ > "$T"/etc/wipekey/build-date
echo "${WIPEKEY_BUILD_ID:-unknown}" > "$T"/etc/wipekey/build-id

# The orchestrator (Python, stdlib only). Ship .py next to .pyc so tracebacks are readable.
REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
rm -rf "$T"/usr/lib/wipekey
mkdir -p "$T"/usr/lib/wipekey
cp -r "$REPO"/orchestrator/wipekey "$T"/usr/lib/wipekey/
find "$T"/usr/lib/wipekey -name __pycache__ -prune -exec rm -rf {} +
"$HOST_DIR"/bin/python3 -m compileall -q "$T"/usr/lib/wipekey
install -m 0644 "$REPO"/orchestrator/autotest.answers "$T"/etc/wipekey/autotest.answers

# Every ELF in the image must find all of its shared libraries inside the image.
missing=$(
    find "$T"/usr/bin "$T"/usr/sbin "$T"/usr/lib "$T"/bin "$T"/sbin "$T"/lib -type f 2>/dev/null |
    while read -r f; do
        head -c 4 "$f" 2>/dev/null | grep -q "ELF" || continue
        readelf -d "$f" 2>/dev/null | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p' |
        while read -r lib; do
            [ -e "$T/usr/lib/$lib" ] || [ -e "$T/lib/$lib" ] || [ -e "$T/usr/lib64/$lib" ] ||
            [ -e "$T/lib64/$lib" ] || [ -n "$(find "$T/usr/lib" -maxdepth 3 -name "$lib" -print -quit)" ] ||
            echo "${f#$T} needs $lib"
        done
    done | sort -u)
if [ -n "$missing" ]; then
    echo "post-build: missing shared libraries:" >&2
    echo "$missing" >&2
    exit 1
fi
