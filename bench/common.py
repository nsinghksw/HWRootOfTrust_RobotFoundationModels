"""Shared helpers for the measurements."""
import hashlib
import json
import os
import platform
import subprocess
import time

ART = os.environ.get("HWROT_ARTIFACTS", "/opt/hwrot/artifacts")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
EXTRA_GGUF = os.environ.get("HWROT_GGUF_DIR", "/opt/raha/models")  # optional quantized artifacts

SETS = {
    "openvla-7b": os.path.join(ART, "openvla-7b"),
    "smolvla_base": os.path.join(ART, "smolvla_base"),
}
for f in ("qwen2.5-0.5b-instruct-q4_k_m.gguf", "qwen2.5-1.5b-instruct-q4_k_m.gguf",
          "qwen2.5-3b-instruct-q4_k_m.gguf"):
    if os.path.exists(os.path.join(EXTRA_GGUF, f)):
        SETS[f.replace("-instruct-q4_k_m.gguf", "-q4km")] = os.path.join(EXTRA_GGUF, f)

CHUNK = 8 * 2**20


def files_of(path):
    if os.path.isfile(path):
        return [path]
    out = []
    for root, _, fs in os.walk(path):
        for f in sorted(fs):
            if not f.endswith(".part"):
                out.append(os.path.join(root, f))
    return sorted(out)


def size_of(path):
    return sum(os.path.getsize(f) for f in files_of(path))


def drop_caches():
    """Evict the page cache so the next read comes from storage.  Returns True if it worked."""
    try:
        subprocess.run(["sync"], check=True)
        with open("/proc/sys/vm/drop_caches", "w") as f:
            f.write("3\n")
        return True
    except OSError:
        return False


def evict(paths):
    """Per-file eviction with posix_fadvise(DONTNEED); used when drop_caches is not permitted."""
    for p in paths:
        fd = os.open(p, os.O_RDONLY)
        try:
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        finally:
            os.close(fd)


def sha256_file(p, chunk=CHUNK):
    h = hashlib.sha256()
    with open(p, "rb", buffering=0) as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def env_meta():
    cpu = ""
    try:
        cpu = next(l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name"))
    except StopIteration:
        pass
    flags = open("/proc/cpuinfo").read()
    return {"host": platform.node(), "kernel": platform.release(), "cpu": cpu, "ncpu": os.cpu_count(),
            "sha_ni": " sha_ni " in flags, "avx2": " avx2 " in flags, "python": platform.python_version(),
            "mem_gb": round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30, 1),
            "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def write(name, rec):
    os.makedirs(DATA, exist_ok=True)
    with open(os.path.join(DATA, name + ".jsonl"), "a") as f:
        f.write(json.dumps(rec) + "\n")
