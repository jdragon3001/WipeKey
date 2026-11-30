#!/usr/bin/env bash
# QEMU tests for the WipeKey image. All disks are throwaway files in a temp dir.
#
#   scripts/qemu-test.sh smoke        boot out/bzImage, run the in-image smoke test over serial
#   scripts/qemu-test.sh bios|uefi    boot the ISO, save screenshots of the menu and the console
#
# Env: MEM (MiB, default 2048), OUT_DIR (default out/qemu), ISO (default newest out/wipekey-*.iso)
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
MODE="${1:-smoke}"
MEM="${MEM:-2048}"
OUT_DIR="${OUT_DIR:-$REPO/out/qemu}"
SHARE="$( (brew --prefix 2>/dev/null || echo /usr) )/share/qemu"
mkdir -p "$OUT_DIR"
TMP=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$TMP"' EXIT

qemu-img create -q -f raw "$TMP/nvme.img" 256M
qemu-img create -q -f raw "$TMP/sata.img" 256M
qemu-img create -q -f raw "$TMP/scratch.img" 64M

# Only the virtio disk with serial WIPEKEY-SCRATCH-ONLY is ever written by the smoke test.
DISKS=(
    -drive file="$TMP/nvme.img",if=none,id=nv0,format=raw -device nvme,serial=WKNVME0001,drive=nv0
    -device ahci,id=ahci
    -drive file="$TMP/sata.img",if=none,id=sd0,format=raw -device ide-hd,drive=sd0,bus=ahci.0,serial=WKSATA0001
    -drive file="$TMP/scratch.img",if=none,id=s0,format=raw -device virtio-blk-pci,drive=s0,serial=WIPEKEY-SCRATCH-ONLY
)
BASE=(qemu-system-x86_64 -machine q35 -cpu max -smp 4 -m "$MEM" -nic none "${DISKS[@]}")

case "$MODE" in
smoke)
    LOG="$OUT_DIR/smoke-serial.log"
    "${BASE[@]}" -display none -no-reboot -serial file:"$LOG" \
        -kernel "$REPO/out/bzImage" \
        -append "console=ttyS0 loglevel=4 libata.allow_tpm=1 usbcore.autosuspend=-1 consoleblank=0 wipekey.smoketest=poweroff" &
    pid=$!
    for _ in $(seq 1 180); do  # up to 15 min under TCG
        grep -q "WIPEKEY-SMOKE: DONE" "$LOG" 2>/dev/null && break
        kill -0 $pid 2>/dev/null || break
        sleep 5
    done
    sleep 3; kill $pid 2>/dev/null || true
    grep "WIPEKEY-SMOKE\|^    " "$LOG" || { echo "no smoke output; see $LOG" >&2; exit 1; }
    grep -q "WIPEKEY-SMOKE: DONE pass=[0-9]* fail=0" "$LOG"
    ;;
bios|uefi)
    ISO="${ISO:-$(ls -t "$REPO"/out/wipekey-*.iso | head -1)}"
    FW=()
    if [ "$MODE" = uefi ]; then
        cp "$SHARE/edk2-i386-vars.fd" "$TMP/vars.fd"
        FW=(-drive if=pflash,format=raw,readonly=on,file="$SHARE/edk2-x86_64-code.fd"
            -drive if=pflash,format=raw,file="$TMP/vars.fd")
    fi
    MON="$TMP/mon.sock"
    "${BASE[@]}" ${FW[@]+"${FW[@]}"} -display none -vga std -monitor unix:"$MON",server,nowait \
        -drive file="$ISO",media=cdrom,if=none,id=cd0,readonly=on -device ide-cd,drive=cd0,bus=ahci.1 \
        -boot d &
    pid=$!
    shot() {  # shot <name>
        echo "screendump $TMP/$1.ppm" | nc -U -w 2 "$MON" >/dev/null 2>&1 || true
        sleep 1
        if [ -f "$TMP/$1.ppm" ]; then
            sips -s format png "$TMP/$1.ppm" --out "$OUT_DIR/$MODE-$1.png" >/dev/null && echo "saved $OUT_DIR/$MODE-$1.png"
        fi
    }
    sleep "${MENU_WAIT:-8}"; shot menu
    sleep "${BOOT_WAIT:-150}"; shot console
    kill $pid 2>/dev/null || true
    ;;
*) echo "usage: $0 smoke|bios|uefi" >&2; exit 2 ;;
esac
