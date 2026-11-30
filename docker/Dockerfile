# Build container for the WipeKey image. Always run as linux/amd64 (Rosetta on Apple Silicon).
# Pinned by digest so every build starts from the same host tools.
FROM debian:trixie@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2

ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8

# Buildroot's mandatory host packages, plus rsync (repo sync), xorriso/mtools (ISO checks)
# and partitioning/FAT tools for scripts/make-stick.sh.
RUN apt-get update && apt-get install -y --no-install-recommends \
        bash bc binutils build-essential bzip2 ca-certificates cpio diffutils file findutils \
        gawk git gzip libncurses-dev make patch perl python3 rsync sed tar unzip wget which \
        xorriso mtools xz-utils locales fdisk dosfstools exfatprogs bsdextrautils \
    && rm -rf /var/lib/apt/lists/*

# Buildroot runs as an unprivileged user; root breaks some host-package configure steps.
RUN useradd -m -u 1000 builder && mkdir -p /work && chown builder:builder /work
USER builder
WORKDIR /work
