"""
latency_capture.py - end-to-end (three-layer) analysis latency.

Runs the full fusion pipeline (URL + behavior + visual) on a sample of URLs and
records the wall-clock ``latency_ms`` per analysis, then reports percentiles. This
is the "full pipeline" latency that section 9 of the report lists as untested; it
is separate from scripts/benchmark_latency.py (which compares the shared vs legacy
browser-session designs on a fixed demo set).

Per-URL rows (which contain live phishing URLs) are written to a gitignored path;
the committed JSON holds only aggregates.

Run from the project root:
    python -m scripts.latency_capture
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

from backend.fusion import analyze  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sample", default=os.path.join("data", "eval", "ablation", "sample.csv"))
    ap.add_argument("--n-phish", type=int, default=25)
    ap.add_argument("--n-legit", type=int, default=25)
    ap.add_argument("--timeout", type=int, default=8)
    ap.add_argument("--out", default=os.path.join("docs", "latency_full.json"))
    ap.add_argument("--rows-out", default=os.path.join(
        "data", "eval", "ablation", "latency_rows.json"))
    args = ap.parse_args()

    sample = pd.read_csv(args.sample)
    phish = sample[sample["label"] == 1].head(args.n_phish)
    legit = sample[sample["label"] == 0].head(args.n_legit)
    urls = phish["url"].tolist() + legit["url"].tolist()

    rows = []
    for url in urls:
        res = analyze(url, {"timeout": args.timeout, "include_whois": False})
        rows.append({"url": url, "latency_ms": res.get("latency_ms"),
                     "layers_used": res.get("layers_used"),
                     "partial_analysis": res.get("partial_analysis")})

    lat = np.array([r["latency_ms"] for r in rows if r["latency_ms"]], dtype=float)
    summary = {
        "n": int(len(lat)),
        "n_phish": int(len(phish)),
        "n_legit": int(len(legit)),
        "page_load_timeout_s": args.timeout,
        "latency_ms": {
            "p50": round(float(np.percentile(lat, 50)), 2),
            "p95": round(float(np.percentile(lat, 95)), 2),
            "mean": round(float(lat.mean()), 2),
            "min": round(float(lat.min()), 2),
            "max": round(float(lat.max()), 2),
        },
        "n_partial_analysis": int(sum(1 for r in rows if r["partial_analysis"])),
        "note": ("Full URL+behavior+visual pipeline, single shared browser session, "
                 "per-analysis wall clock. Per-URL rows kept locally (live URLs)."),
    }

    os.makedirs(os.path.dirname(os.path.abspath(args.rows_out)), exist_ok=True)
    with open(args.rows_out, "w", encoding="utf-8") as fh:
        json.dump(rows, fh, indent=2)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    print(json.dumps(summary, indent=2))
    print(f"\nwrote {args.out} (rows in {args.rows_out})")


if __name__ == "__main__":
    main()
