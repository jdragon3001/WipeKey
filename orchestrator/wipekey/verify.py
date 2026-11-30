"""Before/after comparison (HANDOFF §7), independent of what pattern the drive returns."""
import hashlib
import os
import random
import secrets

CHUNK = 1 << 20
EDGE = 1 << 30
MARKER_MAGIC = b"WIPEKEY-MARKER\x00\x00"
MAX_MARKERS = 1024


def sample_offsets(size, pct, seed):
    """First+last 1 GiB and pct% of capacity in random 1 MiB chunks; sorted chunk offsets."""
    nchunks = size // CHUNK
    if nchunks == 0:
        return []
    edge = min(EDGE // CHUNK, nchunks)
    chosen = set(range(edge)) | set(range(max(0, nchunks - edge), nchunks))
    want = int(nchunks * pct / 100.0)
    rng = random.Random(seed)
    middle = nchunks - len(chosen)
    if want >= middle:
        chosen = set(range(nchunks))
    else:
        target = len(chosen) + want
        while len(chosen) < target:
            chosen.add(rng.randrange(nchunks))
    return [c * CHUNK for c in sorted(chosen)]


def marker(tag, offset):
    body = MARKER_MAGIC + tag + offset.to_bytes(8, "little")
    return (body * (512 // len(body) + 1))[:512]


def drop_cache(runner, node):
    runner.run(["blockdev", "--flushbufs", node], timeout=60)
    try:
        with open("/proc/sys/vm/drop_caches", "w") as f:
            f.write("3\n")
    except OSError:
        pass


def _read(fd, off, n):
    try:
        os.posix_fadvise(fd, off, n, os.POSIX_FADV_DONTNEED)
    except (AttributeError, OSError):
        pass
    try:
        return os.pread(fd, n, off)
    except OSError:
        return None


def _h(b):
    return hashlib.sha256(b).digest()[:16]


class NodeSample:
    def __init__(self, node, size, pct, seed):
        self.node, self.size, self.pct, self.seed = node, size, pct, seed
        self.offsets = sample_offsets(size, pct, seed)
        self.tag = secrets.token_bytes(8)
        step = max(1, len(self.offsets) // MAX_MARKERS)
        self.marked = set(self.offsets[::step][:MAX_MARKERS])
        self.before = {}
        self.informative = set()


def before(runner, drive, node, size, pct, seed, progress=None):
    """Write markers into sampled chunks, then hash every sampled chunk."""
    s = NodeSample(node, size, pct, seed)
    fd = runner.open_for_write(drive, node)
    if fd is None:  # dry run
        return s
    try:
        for off in s.marked:
            os.pwrite(fd, marker(s.tag, off), off)
        os.fsync(fd)
    finally:
        os.close(fd)
    drop_cache(runner, node)
    fd = os.open(node, os.O_RDONLY)
    try:
        for i, off in enumerate(s.offsets):
            b = _read(fd, off, CHUNK)
            if b is None:
                continue
            s.before[off] = _h(b)
            if off in s.marked or b.count(0) != len(b):
                s.informative.add(off)
            if progress and i % 256 == 0:
                progress(i / max(1, len(s.offsets)))
    finally:
        os.close(fd)
    return s


def signatures(runner, node, size):
    found = []
    r = runner.run(["wipefs", "-n", "--noheadings", node], timeout=60)
    if r.ok and r.out.strip():
        found.append("wipefs: " + r.out.strip().replace("\n", "; ")[:300])
    r = runner.run(["blkid", "-p", "-o", "export", node], timeout=60)
    if r.rc == 0 and "TYPE=" in r.out:
        found.append("blkid: " + r.out.strip().replace("\n", " ")[:300])
    try:
        fd = os.open(node, os.O_RDONLY)
        try:
            head = _read(fd, 0, 8192) or b""
            tail = _read(fd, max(0, size - 8192), 8192) or b""
        finally:
            os.close(fd)
        if head[510:512] == b"\x55\xaa" and any(head[446 + 16 * i + 4] for i in range(4)):
            found.append("MBR partition table at LBA 0")
        if head[512:520] == b"EFI PART" or head[4096:4104] == b"EFI PART":
            found.append("GPT header at LBA 1")
        if b"EFI PART" in tail[-4096:] or tail[-512:-504] == b"EFI PART":
            found.append("backup GPT header at last LBA")
    except OSError as e:
        found.append(f"could not read head/tail: {e}")
    return found


def after(runner, s, progress=None):
    """Re-read the sample. Returns an assurance dict with pass/fail and the reasons."""
    drop_cache(runner, s.node)
    res = {"node": s.node, "sample_pct": s.pct, "seed": s.seed, "chunks": len(s.offsets),
           "markers_written": len(s.marked), "unchanged_chunks": 0, "markers_found": 0,
           "read_errors": 0, "pattern": {}, "signatures": []}
    if not s.before:
        res.update(passed=False, coverage_pct=0.0, failures=["no before-sample (dry run or unreadable)"])
        return res
    counts = {"zeros": 0, "ones": 0, "other": 0}
    ok_bytes = 0
    total = len(s.offsets) * CHUNK
    needle = MARKER_MAGIC + s.tag
    fd = os.open(s.node, os.O_RDONLY)
    try:
        for i, off in enumerate(s.offsets):
            b = _read(fd, off, CHUNK)
            if b is None or len(b) < CHUNK:
                res["read_errors"] += 1
                continue
            ok_bytes += CHUNK
            if needle in b:
                res["markers_found"] += 1
            if off in s.informative and s.before.get(off) == _h(b):
                res["unchanged_chunks"] += 1
            if b.count(0) == len(b):
                counts["zeros"] += 1
            elif b.count(255) == len(b):
                counts["ones"] += 1
            else:
                counts["other"] += 1
            if progress and i % 256 == 0:
                progress(i / max(1, len(s.offsets)))
    finally:
        os.close(fd)
    res["pattern"] = counts
    res["coverage_pct"] = round(100.0 * ok_bytes / total, 2) if total else 0.0
    res["signatures"] = signatures(runner, s.node, s.size)
    fails = []
    if res["unchanged_chunks"]:
        fails.append(f"{res['unchanged_chunks']} sampled chunks unchanged")
    if res["markers_found"]:
        fails.append(f"{res['markers_found']} markers still present")
    if res["signatures"]:
        fails.append("partition/filesystem signatures remain")
    if res["coverage_pct"] < 95.0:
        fails.append(f"only {res['coverage_pct']}% of the sample was readable")
    res["failures"] = fails
    res["passed"] = not fails
    res["low_coverage_only"] = fails == [f"only {res['coverage_pct']}% of the sample was readable"]
    return res


def observed_pattern(results):
    tot = {"zeros": 0, "ones": 0, "other": 0}
    for r in results:
        for k, v in (r.get("pattern") or {}).items():
            tot[k] += v
    n = sum(tot.values())
    if not n:
        return "unreadable"
    if tot["zeros"] == n:
        return "zeros"
    if tot["ones"] == n:
        return "0xFF"
    if tot["other"] == n:
        return "random/vendor"
    return "mixed " + ", ".join(f"{k}={v}" for k, v in tot.items() if v)
