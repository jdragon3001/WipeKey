#!/usr/bin/env bash
# QEMU tests for the WipeKey image. All disks are throwaway files in a temp dir.
#
#   scripts/qemu-test.sh smoke        boot out/bzImage, run the in-image smoke test over serial
#   scripts/qemu-test.sh e2e          run the real app end to end (scripted) and verify its certificates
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
    rm -f "$LOG"  # a stale DONE line from the last run would end the wait early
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
e2e)
    # The real app with scripted answers (orchestrator/autotest.answers), against QEMU's throwaway
    # disks, with a fake WipeKey stick on USB. Certificates are checked with verify-cert.py afterwards.
    LOG="$OUT_DIR/e2e-serial.log"
    rm -f "$LOG"  # a stale DONE line from the last run would end the wait early
    STICK="$OUT_DIR/e2e-stick.img"
    docker run --rm --platform linux/amd64 -v "$OUT_DIR":/o wipekey-build:1 bash -euo pipefail -c '
        rm -f /o/e2e-stick.img /tmp/certs.img
        truncate -s 192M /o/e2e-stick.img
        # Ventoy-shaped MBR: p1 @2048, p2 = 65536 sectors (VTOYEFI), p3 = CERTS (FAT32)
        printf "2048,65536,7\n,65536,ef\n,,c\n" | sfdisk -q /o/e2e-stick.img
        head -c 16 /dev/urandom | dd of=/o/e2e-stick.img bs=1 seek=384 conv=notrunc status=none
        start=$(sfdisk -d /o/e2e-stick.img | sed -n "s/.*img3 : start= *\([0-9]*\).*/\1/p")
        size=$(sfdisk -d /o/e2e-stick.img | sed -n "s/.*img3 : .*size= *\([0-9]*\).*/\1/p")
        mkfs.vfat -F 32 -n CERTS -C /tmp/certs.img $((size / 2)) >/dev/null
        dd if=/tmp/certs.img of=/o/e2e-stick.img bs=512 seek="$start" conv=notrunc status=none
        echo "$start" > /o/e2e-stick.certs-offset'
    "${BASE[@]}" -display none -no-reboot -serial file:"$LOG" -smbios type=1,serial=QEMUHOST1234 \
        -device qemu-xhci,id=xhci -drive file="$STICK",if=none,id=st0,format=raw \
        -device usb-storage,bus=xhci.0,drive=st0,serial=WKSTICK0001 \
        -kernel "$REPO/out/bzImage" \
        -append "console=ttyS0 loglevel=4 libata.allow_tpm=1 usbcore.autosuspend=-1 consoleblank=0 wipekey.autotest" &
    pid=$!
    for _ in $(seq 1 360); do  # up to 30 min under TCG
        grep -q "WIPEKEY-E2E: DONE" "$LOG" 2>/dev/null && break
        kill -0 $pid 2>/dev/null || break
        sleep 5
    done
    sleep 3; kill $pid 2>/dev/null || true
    sed -n '/WIPEKEY-E2E: BEGIN/,$p' "$LOG" | tail -60
    grep -q "WIPEKEY-E2E: EXIT 0" "$LOG" || { echo "e2e: app did not exit cleanly" >&2; exit 1; }
    off=$(cat "$OUT_DIR/e2e-stick.certs-offset")
    rm -rf "$OUT_DIR/e2e-certs"; mkdir -p "$OUT_DIR/e2e-certs"
    docker run --rm --platform linux/amd64 -v "$OUT_DIR":/o wipekey-build:1 \
        mcopy -s -n -i "/o/e2e-stick.img@@$((off * 512))" "::/*" /o/e2e-certs/
    python3 "$REPO/scripts/verify-cert.py" "$OUT_DIR/e2e-certs"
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
*) echo "usage: $0 smoke|e2e|bios|uefi" >&2; exit 2 ;;
esac
