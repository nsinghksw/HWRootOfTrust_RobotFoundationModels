"""Summarize the measurements into results/summary.json, CSV tables and figures.

  python analysis/analyze.py
"""
import csv
import json
import os
from collections import defaultdict

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA, RES = os.path.join(ROOT, "data"), os.path.join(ROOT, "results")


def load(n):
    p = os.path.join(DATA, n + ".jsonl")
    return [json.loads(l) for l in open(p)] if os.path.exists(p) else []


def med(x):
    return float(np.median(x)) if len(x) else None


def main():
    os.makedirs(RES, exist_ok=True)
    S = {"environment": load("environment")[-1:] or None}
    inv = load("inventory")
    by = defaultdict(lambda: defaultdict(lambda: [0, 0]))
    for r in inv:
        by[r["set"]][r["class"]][0] += 1
        by[r["set"]][r["class"]][1] += r["bytes"]
    S["inventory"] = {s: {c: {"files": v[0], "bytes": v[1]} for c, v in d.items()} for s, d in by.items()}
    S["inventory_publisher_match"] = {s: [sum(1 for r in inv if r["set"] == s and r.get("matches_publisher") is True),
                                          sum(1 for r in inv if r["set"] == s and r.get("publisher_sha256"))]
                                      for s in by}
    S["inventory_files"] = [{k: r.get(k) for k in ("set", "file", "bytes", "class", "matches_publisher",
                                                     "has_norm_stats", "auto_map")} for r in inv]
    with open(os.path.join(RES, "inventory.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["set", "file", "bytes", "class", "sha256", "matches_publisher"])
        for r in inv:
            w.writerow([r["set"], r["file"], r["bytes"], r["class"], r["sha256"], r.get("matches_publisher")])

    eg = load("eager")
    E = defaultdict(lambda: defaultdict(list))
    size = {}
    for r in eg:
        E[r["set"]][r["cache"]].append(r["seconds"])
        size[r["set"]] = r["bytes"]
    S["eager"] = {s: {c: {"median_s": med(v), "n": len(v), "mib_per_s": size[s] / med(v) / 2**20}
                      for c, v in d.items()} | {"bytes": size[s]} for s, d in E.items()}

    mk = load("merkle")
    M = defaultdict(list)
    for r in mk:
        M[(r["tool"], r["set"], r["file"])].append(r)
    S["merkle"] = []
    for (tool, s, f), rs in sorted(M.items()):
        d = {"tool": tool, "set": s, "file": f, "bytes": rs[0]["bytes"], "median_s": med([r["seconds"] for r in rs]),
             "rc": [r["rc"] for r in rs]}
        if tool == "fsverity digest":
            d["tree_bytes"] = rs[0]["tree_bytes_computed"]
        else:
            d["hash_file_bytes"] = rs[0].get("hash_file_bytes")
            vs = [r["verify_seconds"] for r in rs if r.get("verify_seconds")]
            d["verify_median_s"] = med(vs)
        d["overhead_pct"] = 100.0 * (d.get("tree_bytes") or d.get("hash_file_bytes") or 0) / d["bytes"]
        S["merkle"].append(d)

    bl = load("blocks")
    B = defaultdict(list)
    for r in bl:
        B[(r["set"], r["mode"], r["verify"])].append(r)
    S["blocks"] = []
    for (s, mode, v), rs in sorted(B.items()):
        S["blocks"].append({"set": s, "mode": mode, "verify": v, "blocks": rs[0]["blocks"],
                            "median_us_per_block": med([r["us_per_block"] for r in rs]),
                            "median_mib_per_s": med([r["mib_per_s"] for r in rs]),
                            "mismatch": sum(r["mismatch"] for r in rs),
                            "leaf_build_s": med([r["leaf_build_s"] for r in rs if r["leaf_build_s"]])})
    for s in {x["set"] for x in S["blocks"]}:
        for mode in ("seq", "rand"):
            a = next((x for x in S["blocks"] if x["set"] == s and x["mode"] == mode and x["verify"] == 0), None)
            b = next((x for x in S["blocks"] if x["set"] == s and x["mode"] == mode and x["verify"] == 1), None)
            if a and b:
                S.setdefault("block_overhead", []).append(
                    {"set": s, "mode": mode, "added_us_per_block": b["median_us_per_block"] - a["median_us_per_block"],
                     "slowdown_pct": 100 * (b["median_us_per_block"] / a["median_us_per_block"] - 1)})

    sg = load("signing")
    perf = defaultdict(list)
    for r in sg:
        if "sign_s" in r:
            perf[(r["set"], r["workers"])].append(r)
    S["signing"] = [{"set": s, "workers": w, "bytes": rs[0]["bytes"], "sign_median_s": med([r["sign_s"] for r in rs]),
                     "verify_median_s": med([r["verify_s"] for r in rs]), "verified": all(r["verified"] for r in rs),
                     "sig_bytes": rs[0]["sig_bytes"]} for (s, w), rs in sorted(perf.items())]
    S["tamper"] = [{"set": r["set"], "case": r["tamper"], "verified": r["verified"], "error": r.get("error", "")[:120]}
                   for r in sg if "tamper" in r]

    im = load("inmemory")
    S["inmemory_detection"] = [r for r in im if "file_check_detects" in r]
    H = defaultdict(list)
    for r in im:
        if "algo" in r:
            H[r["algo"]].append(r["gib_per_s"])
    S["inmemory_rehash_gib_per_s"] = {a: med(v) for a, v in H.items()}
    ov = S["eager"].get("openvla-7b", {}).get("bytes")
    if ov and "sha256" in S["inmemory_rehash_gib_per_s"]:
        g = S["inmemory_rehash_gib_per_s"]["sha256"]
        scan = ov / 2**30 / g
        S["inmemory_scan_openvla"] = {"scan_s_one_core": scan,
                                      "cpu_share_for_period_s": {p: min(1.0, scan / p) for p in (10, 60, 300, 3600)}}

    at = load("attest")
    q = [r for r in at if r.get("step") == "extend_quote_check" and r["rc"] == [0, 0, 0]]
    S["attest"] = {"n_ok": len(q), "n": sum(1 for r in at if r.get("step") == "extend_quote_check"),
                   "extend_median_ms": med([1000 * r["extend_s"] for r in q]),
                   "quote_median_ms": med([1000 * r["quote_s"] for r in q]),
                   "checkquote_median_ms": med([1000 * r["checkquote_s"] for r in q]),
                   "quote_p95_ms": float(np.percentile([1000 * r["quote_s"] for r in q], 95)) if q else None,
                   "evidence_bytes": q[0]["evidence_bytes"] if q else None,
                   "appraisal_tampered": next((r for r in at if r.get("step") == "appraisal_tampered"), None),
                   "createak_s": next((r["seconds"] for r in at if r.get("step") == "createak"), None)}
    json.dump(S, open(os.path.join(RES, "summary.json"), "w"), indent=1)

    # figure: verification time versus release size
    plt.rcParams.update({"font.size": 8, "font.family": "serif"})
    fig, ax = plt.subplots(figsize=(3.5, 2.3))
    pts = [(v["bytes"] / 2**30, v.get("cold", {}).get("median_s"), v.get("warm", {}).get("median_s"), s)
           for s, v in S["eager"].items()]
    pts.sort()
    ax.plot([p[0] for p in pts], [p[1] for p in pts], "o-", ms=3, lw=0.8, label="SHA-256, cold cache")
    ax.plot([p[0] for p in pts], [p[2] for p in pts], "s--", ms=3, lw=0.8, label="SHA-256, warm cache")
    for w, mk in ((1, "v:"), (2, "^:")):
        sg = sorted((x for x in S["signing"] if x["workers"] == w), key=lambda x: x["bytes"])
        if sg:
            ax.plot([x["bytes"] / 2**30 for x in sg], [x["verify_median_s"] for x in sg], mk, ms=3, lw=0.8,
                    label=f"model-signing verify, {w} worker{'s' if w > 1 else ''}")
    ax.set_ylim(0, max(p[1] for p in pts) * 1.15)
    big = max(pts)
    ax.annotate("OpenVLA-7B", (big[0], big[1]), fontsize=6, xytext=(-40, 4), textcoords="offset points")
    ax.set_xlabel("Release size (GiB)")
    ax.set_ylabel("Time before first use (s)")
    ax.legend(fontsize=6)
    fig.tight_layout()
    fig.savefig(os.path.join(RES, "fig_verification_time.png"), dpi=300)
    print(json.dumps({k: S[k] for k in ("eager", "signing", "attest") if k in S}, indent=1)[:3000])


if __name__ == "__main__":
    main()
