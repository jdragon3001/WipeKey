# WipeKey

A bootable USB drive-sanitization tool for refurbishing computers. Boot a laptop
from the stick, pick the drives, and WipeKey runs a NIST SP 800-88 Rev. 2 Clear or
Purge (ATA secure erase and sanitize, NVMe format and sanitize, Opal crypto erase,
or a verified overwrite as a fallback), checks the result, and writes a signed
certificate per drive (JSON and PDF) to the stick.

It is built as a Buildroot image on top of [ShredOS](https://github.com/PartialVolume/shredos.x86_64)
and [nwipe](https://github.com/martijnvanbrummelen/nwipe), packaged for a Ventoy
multi-boot stick, with a Python text-mode app (`orchestrator/wipekey`) on top.

## Status

Prototype, used internally on real hardware. The Python app has unit tests and a
QEMU end-to-end harness. The NVMe unfreeze path was tested on a real laptop; other
drive types were tested in QEMU and against saved command output only. Treat
certificates as a convenience, not as audited proof, until you have validated it
on your own hardware. Building the image needs Docker and a long first Buildroot run.

## Run it

```bash
git clone --recurse-submodules https://github.com/jdragon3001/WipeKey.git
cd WipeKey
(cd orchestrator && python3 -m unittest discover -s tests)  # unit tests, no hardware needed
scripts/build.sh                                      # builds the ISO into ./out/ (Docker)
scripts/qemu-test.sh e2e                              # end-to-end test in QEMU on throwaway disks
scripts/make-stick.sh <stick-size-bytes>              # makes a Ventoy stick image with a CERTS partition
scripts/verify-cert.py <certs-folder>                 # checks the signatures and hash chain of certificates
```

The design notes and decisions are in `HANDOFF.md`. `HANDOFF.v1.md` and
`HANDOFF.v2.md` are earlier drafts. `out/` (ISOs and stick images) is build output
and is not committed.

## Branding

The PDF certificates carry the BinaryHeart logo and colors, because the tool was
written for that nonprofit's refurbishing work, and BinaryHeart agreed to its
publication. To use your own, regenerate `orchestrator/wipekey/logo_data.py` with
`scripts/make-logo-asset.py your-logo.png`.

## Not affiliated

WipeKey is an independent project. It is not affiliated with, and does not use code
from, any commercial drive-wipe product.

## License

MIT for the original code (see `LICENSE`). Third-party components (ShredOS, Buildroot,
nwipe, sedutil, Ventoy, openSeaChest) keep their own licenses, mostly GPL.
