#!/bin/bash
# Rename the ISO and check every boot config carries the required kernel arguments.
set -euo pipefail
VERSION=$(cat "$TARGET_DIR/etc/wipekey/version")
ISO="$BINARIES_DIR/wipekey-$VERSION.iso"
mv -f "$BINARIES_DIR/rootfs.iso9660" "$ISO"

REQUIRED="libata.allow_tpm=1 usbcore.autosuspend=-1 consoleblank=0"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
xorriso -osirrox on -indev "$ISO" -extract /isolinux/isolinux.cfg "$tmp/isolinux.cfg" \
        -extract /boot/grub/grub.cfg "$tmp/grub.cfg" >/dev/null 2>&1
for f in isolinux.cfg grub.cfg; do
    while read -r line; do
        for arg in $REQUIRED; do
            grep -q -- "$arg" <<<"$line" || { echo "post-image: $f kernel line lacks $arg: $line" >&2; exit 1; }
        done
    done < <(grep -E '^\s*(linux|append) ' "$tmp/$f")
done
grep -rqa "wipekey.id" "$BINARIES_DIR/efi-part" || echo "post-image: WARNING: wipekey ident not found as plain text in the EFI loader" >&2
xorriso -indev "$ISO" -find /boot/wipekey.id 2>/dev/null | grep -q wipekey.id \
    || { echo "post-image: ISO lacks /boot/wipekey.id" >&2; exit 1; }
echo ">>> WipeKey ISO: $ISO ($(du -h "$ISO" | cut -f1)), bzImage $(du -h "$BINARIES_DIR/bzImage" | cut -f1)"
