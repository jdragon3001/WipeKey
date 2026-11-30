#!/usr/bin/env bash
# Build the WipeKey ISO inside the pinned Docker container.
#
# The Mac (or Windows) checkout is copied into a Docker volume before building, because
# Buildroot breaks on case-insensitive host folders. Downloads and the Buildroot
# output dir also live on volumes so rebuilds are incremental. The finished ISO is copied
# back to ./out/.
#
#   scripts/build.sh            incremental build
#   scripts/build.sh clean      wipe the output volume first (keeps downloads)
#   scripts/build.sh shell      open a shell in the build container
#   REBUILD=linux scripts/build.sh   also rebuild the kernel (after editing kernel.fragment)
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE=wipekey-build:1
VOL=wipekey-work
JOBS="${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)}"
BUILD_ID="$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo nogit)"
git -C "$REPO" diff --quiet HEAD 2>/dev/null && [ -z "$(git -C "$REPO" ls-files --others --exclude-standard)" ] || BUILD_ID="$BUILD_ID-dirty"

docker build --platform linux/amd64 -q -t "$IMAGE" "$REPO/docker" >/dev/null

if [ ! -f "$REPO/shredos/Makefile" ]; then
    echo "shredos submodule missing: run 'git submodule update --init --depth 1'" >&2
    exit 1
fi

run() {
    docker run --rm --platform linux/amd64 \
        -v "$REPO":/host:ro -v "$VOL":/work \
        -e JOBS="$JOBS" -e WIPEKEY_BUILD_ID="$BUILD_ID" -e REBUILD="${REBUILD:-}" "$@"
}

# The volume is created root-owned; hand it to the build user once.
docker run --rm --platform linux/amd64 -u 0 -v "$VOL":/work "$IMAGE" \
    sh -c 'mkdir -p /work/src /work/dl /work/output && chown -R 1000:1000 /work' >/dev/null

case "${1:-build}" in
    shell) run -it "$IMAGE" bash; exit ;;
    clean) run "$IMAGE" sh -c 'rm -rf /work/output/*' ;;
    build) ;;
    *) echo "usage: $0 [build|clean|shell]" >&2; exit 2 ;;
esac

mkdir -p "$REPO/out"

run "$IMAGE" bash -euo pipefail -c '
    # Fresh copy of the repo every time; patches are applied to this copy only, so the
    # checkout on the host is never modified.
    rsync -a --delete --exclude /out/ --exclude /.git/ --exclude /shredos/.git /host/ /work/src/
    cd /work/src
    for p in patches/shredos/*.patch; do
        [ -e "$p" ] || continue
        echo ">> applying $p"
        patch -d shredos -p1 --forward --batch < "$p"
    done
    export BR2_DL_DIR=/work/dl
    make -C shredos O=/work/output BR2_EXTERNAL=/work/src/external wipekey_defconfig
    # REBUILD="linux foo": reconfigure and rebuild those packages, e.g. after editing kernel.fragment
    for pkg in ${REBUILD:-}; do
        echo ">> rebuilding $pkg"
        make -C shredos O=/work/output -j"$JOBS" "$pkg-reconfigure" > /work/output/rebuild.log 2>&1 ||
            { tail -40 /work/output/rebuild.log >&2; exit 1; }
    done
    set +e
    make -C shredos O=/work/output -j"$JOBS" 2>&1 | tee /work/output/build.log | grep --line-buffered "^>>> "
    rc=${PIPESTATUS[0]}
    set -e
    if [ "$rc" -ne 0 ]; then
        echo "!! build failed (exit $rc); last lines of build.log:" >&2
        tail -40 /work/output/build.log >&2
        exit "$rc"
    fi
'

# Copy artifacts back to the host.
docker run --rm --platform linux/amd64 -v "$VOL":/work -v "$REPO/out":/out "$IMAGE" \
    sh -c 'cp /work/output/images/wipekey-*.iso /work/output/images/bzImage /out/ && cp /work/output/build.log /out/'
ls -lh "$REPO/out"
