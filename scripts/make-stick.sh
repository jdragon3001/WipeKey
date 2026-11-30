#!/usr/bin/env bash
# Build a complete WipeKey stick as a raw disk image: Ventoy (MBR, Secure Boot support) plus a
# FAT32 "CERTS" partition in the reserved space at the end. Nothing touches a real disk here;
# the image is written to the USB stick afterwards with dd (see the message at the end).
#
#   scripts/make-stick.sh <stick-size-bytes> [reserve-MiB]
#
# Get the size on macOS with: diskutil info diskN | grep "Disk Size"   (the number in Bytes)
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
SIZE="${1:?usage: $0 <stick-size-bytes> [reserve-MiB]}"
RESERVE_MIB="${2:-1024}"
VENTOY_VER=1.1.18
VENTOY_SHA256=d86ff9de63d94c8b8f1f6b14d23c55af4b88e8207bf2893890892a6a97b1ad54
CACHE="$REPO/out/cache"
OUT="$REPO/out/stick-$SIZE.img"
mkdir -p "$CACHE"

TGZ="$CACHE/ventoy-$VENTOY_VER-linux.tar.gz"
if [ ! -f "$TGZ" ]; then
    curl -fsSL -o "$TGZ.part" "https://github.com/ventoy/Ventoy/releases/download/v$VENTOY_VER/ventoy-$VENTOY_VER-linux.tar.gz"
    mv "$TGZ.part" "$TGZ"
fi
echo "$VENTOY_SHA256  $TGZ" | shasum -a 256 -c - >/dev/null || { echo "Ventoy checksum mismatch" >&2; exit 1; }

IMAGE=wipekey-build:1
docker build --platform linux/amd64 -q -t "$IMAGE" "$REPO/docker" >/dev/null

# Privileged is needed for loop devices. The container only ever sees the image file.
docker run --rm --platform linux/amd64 --privileged -u 0 \
    -v "$CACHE":/cache:ro -v wipekey-stick:/img \
    -e SIZE="$SIZE" -e RESERVE_MIB="$RESERVE_MIB" -e VENTOY_VER="$VENTOY_VER" \
    "$IMAGE" bash -euo pipefail -c '
    # Partition device nodes (loopNp1..) only appear on a real devtmpfs.
    mount -t devtmpfs none /dev
    rm -f /img/stick.img
    truncate -s "$SIZE" /img/stick.img
    LOOP=$(losetup -f --show -P /img/stick.img)
    trap "umount /mnt 2>/dev/null || true; losetup -d $LOOP || true" EXIT

    tar -xzf /cache/ventoy-$VENTOY_VER-linux.tar.gz -C /tmp
    cd /tmp/ventoy-$VENTOY_VER
    printf "y\ny\n" | ./Ventoy2Disk.sh -i -s -r "$RESERVE_MIB" "$LOOP" | grep -v "^$"

    # Part3: FAT32 (type 0x0c) filling the reserved space after Ventoy part2.
    echo ",,c" | sfdisk --quiet --append "$LOOP"
    partx -u "$LOOP" 2>/dev/null || true
    sleep 1
    mkfs.vfat -F 32 -n CERTS "${LOOP}p3" >/dev/null
    mount "${LOOP}p3" /mnt
    mkdir -p /mnt/wipekey /mnt/keys /mnt/config /mnt/journal /mnt/reports
    umount /mnt

    # Stick ID: Ventoy writes a random disk UUID at MBR offset 0x180..0x18F.
    echo "ventoy-disk-uuid: $(dd if=$LOOP bs=1 skip=384 count=16 status=none | od -An -tx1 | tr -d " \n")"
    sfdisk -l "$LOOP" | sed -n "/^Device/,\$p"
'

# Copy out keeping the file sparse (it is mostly empty space).
docker run --rm --platform linux/amd64 -u 0 -v wipekey-stick:/img -v "$REPO/out":/out "$IMAGE" \
    cp --sparse=always /img/stick.img "/out/$(basename "$OUT")"
echo
echo "Stick image: $OUT"
echo "Write it (erases the stick!):  diskutil unmountDisk /dev/diskN && sudo dd if=$OUT of=/dev/rdiskN bs=4m status=progress && diskutil eject /dev/diskN"
