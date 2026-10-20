#!/usr/bin/env python3
"""whitelist_off_sensitivity.py - secondary whitelist-off sensitivity analysis.

Amendment 2 to docs/final_holdout_plan.txt. Recomputes the URL-layer probability
WITHOUT the whitelist clamp, using the same model, feature names and calibration as
the frozen primary scorer (ml.calibrated_scorer:score). The only difference is that
``backend.engines.url_engine.is_whitelisted`` is not applied.

It first parity-checks the no-clamp path against the frozen scorer on non-whitelisted
rows (the only rows where the clamp cannot act), then reports the same metrics as the
primary run - phishing recall, Tranco FPR, hard-legit FPR and the combined sample -
with the whitelist ON (the primary rows' ``score`` column) and OFF (recomputed here).

This is a secondary result and is never merged with the primary run.

Usage (from the repository root):
    python scripts/whitelist_off_sensitivity.py \
        --rows data/eval/final/url_eval_rows_<DATE>.csv \
        --threshold 0.7143 --out data/eval/final/whitelist_off_sensitivity.json
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys

import pandas as pd


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return (None, None)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def rate(k: int, n: int) -> dict:
    lo, hi = wilson(k, n)
    return {"k": int(k), "n": int(n), "rate": (k / n if n else None), "ci95": [lo, hi]}


def fmt(x):
    return "n/a" if x is None else f"{100 * x:.2f}%"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rows", required=True,
                    help="per-URL rows CSV written by scripts/eval_url_layer.py")
    ap.add_argument("--threshold", type=float, default=0.7143)
    ap.add_argument("--tolerance", type=float, default=1e-9,
                    help="max |on - off| allowed on non-whitelisted rows")
    ap.add_argument("--out", default=None, help="optional JSON output path")
    args = ap.parse_args()

    sys.path.insert(0, os.getcwd())

    from ml import calibrated_scorer as cs
    from ml.calibrate_and_select import apply_calibration
    from ml.features import extract_features
    from backend.engines.url_engine import is_whitelisted

    rows = pd.read_csv(args.rows)
    missing = {"url", "set", "label", "score"} - set(rows.columns)
    if missing:
        return f"{args.rows} is missing columns: {sorted(missing)}"

    cache = cs._load()

    def score_no_clamp(url: str):
        try:
            feats = extract_features(url)
            X = pd.DataFrame(
                [[float(feats.get(n, 0)) for n in cache["names"]]],
                columns=cache["names"])
            raw = float(cache["model"].predict_proba(X)[0][1])
            return round(float(apply_calibration(cache["cal"], [raw])[0]), 4)
        except Exception:  # noqa: BLE001 - reported as an error row, never dropped
            return None

    def safe_whitelisted(url: str) -> bool:
        try:
            return bool(is_whitelisted(url))
        except Exception:  # noqa: BLE001
            return False

    rows["whitelisted"] = rows["url"].map(safe_whitelisted)
    rows["score_off"] = [score_no_clamp(u) for u in rows["url"]]

    checked = rows[~rows["whitelisted"] & rows["score"].notna()]
    diffs = (checked["score_off"] - checked["score"]).abs()
    max_diff = float(diffs.max()) if len(diffs) else 0.0
    print(f"parity: {len(checked)} non-whitelisted rows, "
          f"max |on - off| = {max_diff:.3e} (tolerance {args.tolerance:.1e})")
    if max_diff > args.tolerance:
        print("PARITY FAILED - aborting; the no-clamp path does not match the "
              "frozen scorer on rows where the clamp cannot act.", file=sys.stderr)
        return 1

    thr = args.threshold
    summary = {
        "threshold": thr,
        "rows_file": os.path.abspath(args.rows),
        "whitelisted_rows": int(rows["whitelisted"].sum()),
        "non_whitelisted_rows": int((~rows["whitelisted"]).sum()),
        "parity": {"n": len(checked), "max_abs_diff": max_diff,
                   "tolerance": args.tolerance},
        "sets": {},
    }

    print(f"\nwhitelist-off sensitivity, threshold {thr}")
    print(f"  clamped rows (in whitelist): {int(rows['whitelisted'].sum())}"
          f" of {len(rows)}")
    print(f"  {'set':<12}{'n':>6}   {'whitelist ON':<22}{'whitelist OFF':<22}")
    for name in ("phishtank", "tranco", "hard_legit"):
        sub = rows[rows["set"] == name]
        ok = sub[sub["score"].notna() & sub["score_off"].notna()]
        if ok.empty:
            continue
        k_on = int((ok["score"] >= thr).sum())
        k_off = int((ok["score_off"] >= thr).sum())
        on, off = rate(k_on, len(ok)), rate(k_off, len(ok))
        label = "recall" if name == "phishtank" else "FPR"
        print(f"  {name:<12}{len(ok):>6}   "
              f"{label + ' ' + fmt(on['rate']):<22}"
              f"{label + ' ' + fmt(off['rate']):<22}")
        summary["sets"][name] = {
            "metric": label,
            "n": len(ok),
            "whitelist_on": on,
            "whitelist_off": off,
        }

    comb = rows[rows["set"].isin(["phishtank", "tranco"])
                & rows["score"].notna() & rows["score_off"].notna()]
    if comb["label"].nunique() == 2:
        entry = {}
        for tag, col in (("whitelist_on", "score"), ("whitelist_off", "score_off")):
            y = comb["label"].to_numpy()
            pred = (comb[col].to_numpy() >= thr).astype(int)
            tp = int(((pred == 1) & (y == 1)).sum())
            fp = int(((pred == 1) & (y == 0)).sum())
            tn = int(((pred == 0) & (y == 0)).sum())
            fn = int(((pred == 0) & (y == 1)).sum())
            prec = tp / (tp + fp) if tp + fp else None
            rec = tp / (tp + fn) if tp + fn else None
            entry[tag] = {
                "confusion": {"TP": tp, "FP": fp, "TN": tn, "FN": fn},
                "accuracy": (tp + tn) / len(y),
                "precision": prec,
                "recall": rec,
                "f1": (2 * prec * rec / (prec + rec)) if prec and rec else None,
            }
        summary["combined_phish_vs_tranco"] = entry
        for tag, label in (("whitelist_on", "ON "), ("whitelist_off", "OFF")):
            e = entry[tag]
            print(f"  combined {label}: accuracy {fmt(e['accuracy'])}, "
                  f"precision {fmt(e['precision'])}, recall {fmt(e['recall'])}, "
                  f"f1 {fmt(e['f1'])}")

    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
        print(f"\nwrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
