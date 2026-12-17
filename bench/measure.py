"""Measurements for the paper.  Each experiment appends JSON records to data/<exp>.jsonl.

  python bench/measure.py inventory   E1 file-by-file inventory of each release, checked against the publisher's hashes
  python bench/measure.py eager       E2 eager full-set SHA-256 verification, cold and warm page cache
  python bench/measure.py merkle      E3 fs-verity digest and dm-verity hash-tree construction (user space)
  python bench/measure.py blocks      E4 per-block read verification cost (sequential / random 4 KiB reads)
  python bench/measure.py signing     E5 OpenSSF model signing: sign/verify cost and a tamper matrix
  python bench/measure.py inmemory    E6 integrity after load: blind spot of load-time checks, cost of rescanning memory
  python bench/measure.py attest      E7 TPM quote over a model-set digest (software TPM) and appraisal
  python bench/measure.py all
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

import requests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (DATA, ROOT, SETS, drop_caches, env_meta, evict, files_of, sha256_file,  # noqa: E402
                    size_of, write)

REPS = int(os.environ.get("HWROT_REPS", "3"))
BIG = int(os.environ.get("HWROT_BIG_BYTES", str(64 * 2**30)))  # sets above this get one repetition in I/O-bound runs


def reps_for(nbytes):
    return 1 if nbytes > BIG else REPS
PY = sys.executable
BV = os.path.join(ROOT, "bench", "blockverify")
SCRATCH = os.environ.get("HWROT_SCRATCH", "/opt/hwrot/scratch")
UPSTREAM = {"openvla-7b": ("openvla/openvla-7b", "47a0ec7fc4ec123775a391911046cf33cf9ed83f"),
            "smolvla_base": ("lerobot/smolvla_base", "5e8d12a6e2975b0e5e5fce7c8caf47c371d257b6")}


def classify(name):
    n = name.lower()
    if n.endswith((".py",)):
        return "code"
    if n.endswith((".safetensors", ".gguf", ".bin", ".pt")):
        return "weights"
    if "token" in n or n.endswith(".model"):
        return "tokenizer"
    if n.endswith((".md", ".gif", ".ipynb")) or n == ".gitattributes":
        return "documentation"
    return "configuration"


def cold(paths):
    ok = drop_caches()
    if not ok:
        evict(paths)
    return "drop_caches" if ok else "fadvise"


# ------------------------------------------------------------------ E1
def e_inventory():
    for name, path in SETS.items():
        up = {}
        if name in UPSTREAM:
            repo, rev = UPSTREAM[name]
            try:
                r = requests.get(f"https://huggingface.co/api/models/{repo}/tree/{rev}", timeout=30)
                up = {x["path"]: x for x in r.json()}
            except Exception:
                up = {}
        for f in files_of(path):
            rel = os.path.relpath(f, path) if os.path.isdir(path) else os.path.basename(f)
            digest = sha256_file(f)
            u = up.get(rel, {})
            lfs = (u.get("lfs") or {}).get("oid")
            info = {"set": name, "file": rel, "bytes": os.path.getsize(f), "class": classify(rel),
                    "sha256": digest, "publisher_sha256": lfs,
                    "matches_publisher": (lfs == digest) if lfs else None}
            if rel == "config.json":
                try:
                    cfg = json.load(open(f))
                    info["has_norm_stats"] = "norm_stats" in cfg
                    info["norm_stats_keys"] = len(cfg.get("norm_stats", {}))
                    info["auto_map"] = cfg.get("auto_map")
                except Exception:
                    pass
            write("inventory", info)


# ------------------------------------------------------------------ E2
def e_eager():
    for name, path in SETS.items():
        fs = files_of(path)
        size = size_of(path)
        for rep in range(max(2, reps_for(size)) if size > BIG else REPS):
            for state in ("cold", "warm"):
                how = cold(fs) if state == "cold" else "none"
                t0 = time.monotonic()
                for f in fs:
                    sha256_file(f)
                dt = time.monotonic() - t0
                write("eager", {"set": name, "bytes": size, "files": len(fs), "rep": rep, "cache": state,
                                "evict": how, "seconds": dt, "mib_per_s": size / dt / 2**20})
        # raw read throughput (no hashing), cold, for reference
        for rep in range(reps_for(size)):
            how = cold(fs)
            t0 = time.monotonic()
            for f in fs:
                with open(f, "rb", buffering=0) as fh:
                    while fh.read(8 * 2**20):
                        pass
            dt = time.monotonic() - t0
            write("eager", {"set": name, "bytes": size, "files": len(fs), "rep": rep, "cache": "cold_read_only",
                            "evict": how, "seconds": dt, "mib_per_s": size / dt / 2**20})


# ------------------------------------------------------------------ E3
def merkle_tree_bytes(size, bs=4096, hs=32):
    """Size of an fs-verity style Merkle tree (all levels) for a file of `size` bytes."""
    n = (size + bs - 1) // bs
    total = 0
    per = bs // hs
    while n > 1:
        n = (n + per - 1) // per
        total += n * bs
    return total


def e_merkle():
    os.makedirs(SCRATCH, exist_ok=True)
    for name, path in SETS.items():
        for f in files_of(path):
            sz = os.path.getsize(f)
            if sz < 50 * 2**20:
                continue
            rel = os.path.relpath(f, path) if os.path.isdir(path) else os.path.basename(f)
            nrep = reps_for(size_of(path))
            for rep in range(nrep):
                how = cold([f])
                t0 = time.monotonic()
                p = subprocess.run(["fsverity", "digest", "--hash-alg=sha256", "--block-size=4096", f],
                                   capture_output=True, text=True)
                dt = time.monotonic() - t0
                write("merkle", {"set": name, "file": rel, "bytes": sz, "tool": "fsverity digest", "rep": rep,
                                 "evict": how, "seconds": dt, "mib_per_s": sz / dt / 2**20,
                                 "digest": p.stdout.split()[0] if p.returncode == 0 else None,
                                 "tree_bytes_computed": merkle_tree_bytes(sz), "rc": p.returncode})
            # dm-verity hash tree in a separate file (veritysetup format works on regular files)
            for rep in range(nrep):
                hashf = os.path.join(SCRATCH, "hash.img")
                if os.path.exists(hashf):
                    os.remove(hashf)
                how = cold([f])
                t0 = time.monotonic()
                p = subprocess.run(["veritysetup", "format", "--hash=sha256", "--data-block-size=4096",
                                    "--hash-block-size=4096", f, hashf], capture_output=True, text=True)
                dt = time.monotonic() - t0
                root = next((l.split(":", 1)[1].strip() for l in p.stdout.splitlines() if "Root hash" in l), None)
                hb = os.path.getsize(hashf) if os.path.exists(hashf) else None
                vt = None
                if p.returncode == 0:
                    cold([f, hashf])
                    t1 = time.monotonic()
                    v = subprocess.run(["veritysetup", "verify", f, hashf, root], capture_output=True, text=True)
                    vt = time.monotonic() - t1 if v.returncode == 0 else None
                write("merkle", {"set": name, "file": rel, "bytes": sz, "tool": "veritysetup format", "rep": rep,
                                 "evict": how, "seconds": dt, "mib_per_s": sz / dt / 2**20, "root": root,
                                 "hash_file_bytes": hb, "verify_seconds": vt, "rc": p.returncode,
                                 "stderr": p.stderr[-200:]})
                if os.path.exists(hashf):
                    os.remove(hashf)


# ------------------------------------------------------------------ E4
def e_blocks():
    targets = []
    for name, path in SETS.items():
        fs = [f for f in files_of(path) if os.path.getsize(f) > 500 * 2**20]
        if fs:
            targets.append((name, min(fs, key=os.path.getsize)))
    for name, f in targets:
        nb = os.path.getsize(f) // 4096
        for mode, n in (("seq", 0), ("rand", min(nb, 65536))):
            for verify in (0, 1):
                for rep in range(REPS):
                    cold([f])
                    p = subprocess.run([BV, f, mode, str(n), str(verify), str(rep + 1)], capture_output=True,
                                       text=True)
                    r = json.loads(p.stdout)
                    r.update({"set": name, "rep": rep})
                    write("blocks", r)


# ------------------------------------------------------------------ E5
def _keys(d):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    k = ec.generate_private_key(ec.SECP256R1())
    priv, pub = os.path.join(d, "key.pem"), os.path.join(d, "key.pub")
    open(priv, "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    open(pub, "wb").write(k.public_key().public_bytes(serialization.Encoding.PEM,
                                                      serialization.PublicFormat.SubjectPublicKeyInfo))
    return priv, pub


def _sign(model, sig, priv, workers=None):
    from model_signing import hashing, signing
    hc = hashing.Config().use_file_serialization(max_workers=workers)
    signing.Config().use_elliptic_key_signer(private_key=priv).set_hashing_config(hc).sign(model, sig)


def _verify(model, sig, pub, workers=None):
    from model_signing import hashing, verifying
    hc = hashing.Config().use_file_serialization(max_workers=workers)
    try:
        verifying.Config().use_elliptic_key_verifier(public_key=pub).set_hashing_config(hc).verify(model, sig)
        return True, ""
    except Exception as e:
        return False, f"{type(e).__name__}: {str(e)[:160]}"


def _clone(src, dst, copy=()):
    """Hard-link every file of a release into dst, except files in `copy`, which are real copies."""
    os.makedirs(dst, exist_ok=True)
    for f in files_of(src):
        rel = os.path.relpath(f, src)
        t = os.path.join(dst, rel)
        os.makedirs(os.path.dirname(t), exist_ok=True)
        if rel in copy:
            shutil.copyfile(f, t)
        else:
            os.link(f, t)
    return dst


def e_signing():
    os.makedirs(SCRATCH, exist_ok=True)
    kd = tempfile.mkdtemp(dir=SCRATCH)
    priv, pub = _keys(kd)
    for name in ("smolvla_base", "openvla-7b"):
        path = SETS.get(name)
        if not path:
            continue
        sig = os.path.join(kd, f"{name}.sig")
        for workers in (1, None):
            for rep in range(reps_for(size_of(path))):
                how = cold(files_of(path))
                t0 = time.monotonic()
                _sign(path, sig, priv, workers)
                ts = time.monotonic() - t0
                cold(files_of(path))
                t1 = time.monotonic()
                ok, err = _verify(path, sig, pub, workers)
                tv = time.monotonic() - t1
                write("signing", {"set": name, "bytes": size_of(path), "workers": workers or os.cpu_count(),
                                  "rep": rep, "evict": how, "sign_s": ts, "verify_s": tv, "verified": ok,
                                  "sig_bytes": os.path.getsize(sig)})
        # tamper matrix against the signature of the genuine release
        small_w = min((f for f in files_of(path) if f.endswith(".safetensors")), key=os.path.getsize)
        rel_small = os.path.relpath(small_w, path)
        code = next((os.path.relpath(f, path) for f in files_of(path) if f.endswith(".py")), None)

        def case(label, mutate, copy=()):
            d = tempfile.mkdtemp(dir=SCRATCH)
            m = _clone(path, os.path.join(d, "m"), copy)
            mutate(m)
            ok, err = _verify(m, sig, pub)
            write("signing", {"set": name, "tamper": label, "verified": ok, "error": err})
            shutil.rmtree(d)

        def flip(m):
            p = os.path.join(m, rel_small)
            with open(p, "r+b") as f:
                f.seek(os.path.getsize(p) // 2)
                b = f.read(1)
                f.seek(-1, 1)
                f.write(bytes([b[0] ^ 1]))
        case("flip one bit in a weight shard", flip, copy=(rel_small,))

        def cfg(m):
            p = os.path.join(m, "config.json")
            c = json.load(open(p))
            if "norm_stats" in c:
                k = next(iter(c["norm_stats"]))
                c["norm_stats"][k]["action"]["q99"][0] *= 1.5
            else:
                c["_tampered"] = True
            json.dump(c, open(p, "w"))
        case("change action normalization in config.json", cfg, copy=("config.json",))
        if code:
            case("modify a Python source file", lambda m: open(os.path.join(m, code), "a").write("\n# x\n"),
                 copy=(code,))
        case("add an unsigned adapter file", lambda m: open(os.path.join(m, "adapter.safetensors"), "wb").write(b"\0" * 4096))
        case("remove a file", lambda m: os.remove(os.path.join(m, rel_small)))
        # authentic-but-unsafe and rollback cases: the publisher's key signs whatever it is given
        d = tempfile.mkdtemp(dir=SCRATCH)
        m = _clone(path, os.path.join(d, "m"), copy=(rel_small,))
        flip(m)
        s2 = os.path.join(d, "v2.sig")
        _sign(m, s2, priv)
        ok, err = _verify(m, s2, pub)
        write("signing", {"set": name, "tamper": "modified weights re-signed with the publisher key",
                          "verified": ok, "error": err})
        ok, err = _verify(path, sig, pub)
        write("signing", {"set": name, "tamper": "rollback: older genuine release with its original signature",
                          "verified": ok, "error": err,
                          "note": "signature carries no release counter; rollback is not detected by verification"})
        shutil.rmtree(d)
    shutil.rmtree(kd)


# ------------------------------------------------------------------ E6
def e_inmemory():
    name, path = "smolvla_base", SETS.get("smolvla_base")
    f = max(files_of(path), key=os.path.getsize)
    data = bytearray(open(f, "rb").read())
    d0 = hashlib.sha256(data).hexdigest()
    file_d0 = sha256_file(f)
    i = len(data) // 3
    data[i] ^= 0x01                       # a single-bit change in the loaded copy
    file_d1 = sha256_file(f)
    d1 = hashlib.sha256(data).hexdigest()
    write("inmemory", {"set": name, "file": os.path.basename(f), "bytes": len(data),
                       "file_digest_before": file_d0, "file_digest_after": file_d1,
                       "file_check_detects": file_d0 != file_d1, "memory_digest_detects": d0 != d1})
    mv = memoryview(data)
    for algo in ("sha256", "blake2b", "sha512"):
        for rep in range(REPS):
            t0 = time.monotonic()
            h = hashlib.new(algo)
            for off in range(0, len(mv), 8 * 2**20):
                h.update(mv[off:off + 8 * 2**20])
            dt = time.monotonic() - t0
            write("inmemory", {"algo": algo, "rep": rep, "bytes": len(data), "seconds": dt,
                               "gib_per_s": len(data) / dt / 2**30})


# ------------------------------------------------------------------ E7
def e_attest(reps=30):
    d = tempfile.mkdtemp(dir=SCRATCH if os.path.isdir(SCRATCH) else None)
    state = os.path.join(d, "tpm")
    os.makedirs(state)
    subprocess.run(["swtpm_setup", "--tpm2", "--tpmstate", state, "--createek", "--create-ek-cert",
                    "--create-platform-cert", "--overwrite"], capture_output=True)
    sw = subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={state}",
                           "--server", "type=tcp,port=2321", "--ctrl", "type=tcp,port=2322", "--flags", "not-need-init,startup-clear"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    env = dict(os.environ, TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321")

    def t(cmd):
        t0 = time.monotonic()
        p = subprocess.run(cmd, cwd=d, env=env, capture_output=True, text=True)
        return time.monotonic() - t0, p
    try:
        t("tpm2_createek -c ek.ctx -G ecc -u ek.pub".split())
        ak_s, p = t("tpm2_createak -C ek.ctx -c ak.ctx -G ecc -g sha256 -s ecdsa -u ak.pub -f pem -n ak.name".split())
        write("attest", {"step": "createak", "seconds": ak_s, "rc": p.returncode, "err": p.stderr[-200:]})
        t(["tpm2_flushcontext", "-t"])  # no resource manager: free transient object slots
        # model-set digest = SHA-256 over the sorted per-file digests of the release (from E1 when available)
        inv = os.path.join(DATA, "inventory.jsonl")
        digests = sorted(json.loads(l)["sha256"] for l in open(inv) if json.loads(l)["set"] == "openvla-7b") \
            if os.path.exists(inv) else []
        mset = hashlib.sha256("".join(digests).encode()).hexdigest()
        for rep in range(reps):
            e_s, p1 = t(["tpm2_pcrextend", f"23:sha256={mset}"])
            nonce = os.urandom(16).hex()
            q_s, p2 = t(["tpm2_quote", "-c", "ak.ctx", "-l", "sha256:23", "-q", nonce, "-m", "quote.msg",
                         "-s", "quote.sig", "-o", "quote.pcrs", "-g", "sha256"])
            t(["tpm2_flushcontext", "-t"])
            v_s, p3 = t(["tpm2_checkquote", "-u", "ak.pub", "-m", "quote.msg", "-s", "quote.sig",
                         "-f", "quote.pcrs", "-g", "sha256", "-q", nonce])
            sizes = {k: os.path.getsize(os.path.join(d, k)) for k in ("quote.msg", "quote.sig", "quote.pcrs")
                     if os.path.exists(os.path.join(d, k))}
            write("attest", {"step": "extend_quote_check", "rep": rep, "extend_s": e_s, "quote_s": q_s,
                             "checkquote_s": v_s, "rc": [p1.returncode, p2.returncode, p3.returncode],
                             "evidence_bytes": sum(sizes.values()), "sizes": sizes, "model_set_digest": mset})
            t(["tpm2_pcrreset", "23"])
        # appraisal of a quote over a different (tampered) model-set digest must fail against the reference
        t(["tpm2_pcrextend", f"23:sha256={hashlib.sha256(b'tampered').hexdigest()}"])
        nonce = os.urandom(16).hex()
        t(["tpm2_quote", "-c", "ak.ctx", "-l", "sha256:23", "-q", nonce, "-m", "q2.msg", "-s", "q2.sig",
           "-o", "q2.pcrs", "-g", "sha256"])
        t(["tpm2_flushcontext", "-t"])
        ref = hashlib.sha256(b"\0" * 32 + bytes.fromhex(mset)).hexdigest()  # expected PCR23 after one extend
        pcr = subprocess.run(["tpm2_pcrread", "sha256:23"], env=env, capture_output=True, text=True).stdout
        got = pcr.split("0x")[-1].strip().lower() if "0x" in pcr else ""
        write("attest", {"step": "appraisal_tampered", "reference_pcr23": ref, "quoted_pcr23": got,
                         "appraisal_accepts": got == ref})
    finally:
        sw.terminate()
        shutil.rmtree(d, ignore_errors=True)


EXPS = {"inventory": e_inventory, "eager": e_eager, "merkle": e_merkle, "blocks": e_blocks,
        "signing": e_signing, "inmemory": e_inmemory, "attest": e_attest}

if __name__ == "__main__":
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    os.makedirs(DATA, exist_ok=True)
    write("environment", env_meta())
    for k, fn in EXPS.items():
        if which in ("all", k):
            print("running", k, flush=True)
            fn()
