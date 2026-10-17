#!/usr/bin/env python3
"""
eval_url_layer.py - evaluate the URL (ML) layer on three held-out sets.

Sets
  1. Fresh PhishTank/OpenPhish export (phishing)      -> recall
  2. Fresh Tranco sample not in training (legitimate)  -> false-positive rate
  3. Hand-curated hard-legit set (legitimate, optional) -> false-positive rate (reported separately)
Sets 1 + 2 together give accuracy, precision, F1, ROC-AUC.

Only the URL layer is scored. Behavior and visual layers need live pages and are
not part of this script.

Example
  python eval_url_layer.py \
      --phishtank data/eval/verified_online.csv \
      --tranco data/eval/top-1m.csv \
      --hard-legit data/eval/hard_legit.csv \
      --train-csv data/processed/features.csv \
      --scorer backend.engines.url_engine:analyze_url \
      --threshold 0.5 --n-phish 1000 --n-legit 1000 --since 2026-10-01

Rules for honest numbers
  * Fix --threshold BEFORE running (pick it on a validation split, not on these sets).
  * Do not re-run with different thresholds and keep the best result.
  * Download the feed and run in the same sitting; record the date it prints.
"""
import argparse
import importlib
import json
import math
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import tldextract


# ----------------------------------------------------------------- helpers
def registered_domain(url: str) -> str:
    ext = tldextract.extract(str(url))
    if ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    return ext.domain.lower()  # bare hosts / IP addresses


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


def pct(x):
    return "n/a" if x is None else f"{100 * x:.2f}%"


def load_scorer(spec: str):
    mod_name, func_name = spec.split(":")
    sys.path.insert(0, str(Path.cwd()))
    return getattr(importlib.import_module(mod_name), func_name)


def score_one(fn, url: str):
    t0 = time.perf_counter()
    try:
        r = fn(url)
        s = float(r["url_score"]) if isinstance(r, dict) else float(r)
        return s, None, time.perf_counter() - t0
    except Exception as e:  # noqa: BLE001 - recorded, never silently dropped
        return None, f"{type(e).__name__}: {e}", time.perf_counter() - t0


# ----------------------------------------------------------------- loaders
def load_train_domains(args) -> set:
    df = pd.read_csv(args.train_csv)
    if "domain" not in df.columns:
        sys.exit(
            f"{args.train_csv} has no 'domain' column. Add the registered-domain "
            "column at build time (Problem 2 fix) so overlap can be removed."
        )
    return set(df["domain"].astype(str).str.lower())


def load_phish(args, train_domains):
    path = Path(args.phishtank)
    df = pd.read_csv(path)
    info = {"file": str(path), "file_mtime_utc": datetime.fromtimestamp(
        path.stat().st_mtime, tz=timezone.utc).isoformat(), "rows_in_file": len(df)}
    if args.since and "submission_time" in df.columns:
        t = pd.to_datetime(df["submission_time"], utc=True, errors="coerce")
        df = df[t >= pd.Timestamp(args.since, tz="UTC")]
    info["rows_after_since_filter"] = len(df)
    df = df.dropna(subset=["url"]).drop_duplicates("url").copy()
    df["domain"] = df["url"].map(registered_domain)
    before = len(df)
    df = df[~df["domain"].isin(train_domains)]
    info["removed_train_overlap"] = before - len(df)
    if args.dedupe_domain:
        df = df.drop_duplicates("domain")
    info["available"] = len(df)
    df = df.sample(n=min(args.n_phish, len(df)), random_state=args.seed)
    df["label"], df["set"], df["category"] = 1, "phishtank", ""
    info["sampled"] = len(df)
    return df[["url", "domain", "label", "set", "category"]], info


def load_tranco(args, train_domains):
    df = pd.read_csv(args.tranco, header=None, names=["rank", "domain"])
    info = {"file": args.tranco, "rows_in_file": len(df)}
    df = df[(df["rank"] >= args.min_rank) & (df["rank"] <= args.max_rank)].copy()
    df["domain"] = df["domain"].astype(str).str.lower().map(registered_domain)
    df = df.drop_duplicates("domain")
    before = len(df)
    df = df[~df["domain"].isin(train_domains)]
    info["removed_train_overlap"] = before - len(df)
    info["available"] = len(df)
    df = df.sample(n=min(args.n_legit, len(df)), random_state=args.seed)
    df["url"] = "https://" + df["domain"] + "/"
    df["label"], df["set"], df["category"] = 0, "tranco", ""
    info["sampled"] = len(df)
    info["note"] = ("Bare-homepage URLs: easier than real-world legitimate URLs, so "
                    "this FPR is optimistic. See the hard-legit set.")
    return df[["url", "domain", "label", "set", "category"]], info


def load_hard(args, train_domains):
    df = pd.read_csv(args.hard_legit)
    info = {"file": args.hard_legit, "rows_in_file": len(df)}
    df = df.dropna(subset=["url"]).drop_duplicates("url").copy()
    df["domain"] = df["url"].map(registered_domain)
    before = len(df)
    df = df[~df["domain"].isin(train_domains)]
    info["removed_train_overlap"] = before - len(df)
    if "category" not in df.columns:
        df["category"] = ""
    df["label"], df["set"] = 0, "hard_legit"
    info["sampled"] = len(df)
    return df[["url", "domain", "label", "set", "category"]], info


# ----------------------------------------------------------------- metrics
def summarize(res: pd.DataFrame, thr: float) -> dict:
    out = {"threshold": thr, "sets": {}}
    for name, sub in res.groupby("set"):
        ok = sub[sub["score"].notna()]
        err = len(sub) - len(ok)
        flagged = int((ok["score"] >= thr).sum())
        entry = {"n_scored": len(ok), "n_errors": int(err)}
        if name == "phishtank":
            entry["recall"] = rate(flagged, len(ok))
        else:
            entry["false_positive_rate"] = rate(flagged, len(ok))
            if flagged == 0 and len(ok):
                entry["rule_of_three_upper_bound"] = 3 / len(ok)
            if name == "hard_legit":
                per = {}
                for cat, g in ok.groupby("category"):
                    per[cat or "(none)"] = rate(int((g["score"] >= thr).sum()), len(g))
                entry["by_category"] = per
        out["sets"][name] = entry

    # combined phishing + normal legitimate sample
    comb = res[res["set"].isin(["phishtank", "tranco"]) & res["score"].notna()]
    if comb["label"].nunique() == 2:
        y, s = comb["label"].to_numpy(), comb["score"].to_numpy()
        pred = (s >= thr).astype(int)
        tp = int(((pred == 1) & (y == 1)).sum()); fp = int(((pred == 1) & (y == 0)).sum())
        tn = int(((pred == 0) & (y == 0)).sum()); fn = int(((pred == 0) & (y == 1)).sum())
        prec = tp / (tp + fp) if tp + fp else None
        rec = tp / (tp + fn) if tp + fn else None
        f1 = (2 * prec * rec / (prec + rec)) if prec and rec else None
        m = {"confusion": {"TP": tp, "FP": fp, "TN": tn, "FN": fn},
             "accuracy": (tp + tn) / len(y), "precision": prec, "recall": rec, "f1": f1,
             "n_phish": int((y == 1).sum()), "n_legit": int((y == 0).sum()),
             "note": "Precision depends on the phish:legit ratio of the samples."}
        try:
            from sklearn.metrics import roc_auc_score
            m["roc_auc"] = float(roc_auc_score(y, s))
        except Exception:  # noqa: BLE001
            m["roc_auc"] = None
        out["combined_phish_vs_tranco"] = m

    lat = res["seconds"].dropna()
    if len(lat):
        out["url_layer_latency_seconds"] = {
            "p50": float(lat.quantile(0.5)), "p95": float(lat.quantile(0.95)),
            "note": "Meaningful only with --workers 1."}
    return out


def print_report(summary: dict, infos: dict):
    print("\n=== URL-layer holdout evaluation ===")
    print(f"threshold: {summary['threshold']}  (fixed in advance, not tuned here)")
    for name, info in infos.items():
        print(f"[{name}] " + ", ".join(f"{k}={v}" for k, v in info.items() if k != "note"))
        if "note" in info:
            print(f"    note: {info['note']}")
    print()
    for name, e in summary["sets"].items():
        line = f"{name:<11} scored={e['n_scored']:<5} errors={e['n_errors']:<4}"
        if "recall" in e:
            r = e["recall"]
            line += f" recall={pct(r['rate'])}  95% CI [{pct(r['ci95'][0])}, {pct(r['ci95'][1])}]"
        if "false_positive_rate" in e:
            r = e["false_positive_rate"]
            line += f" FPR={pct(r['rate'])}  95% CI [{pct(r['ci95'][0])}, {pct(r['ci95'][1])}]"
            if "rule_of_three_upper_bound" in e:
                line += f"  (0 FP -> upper bound ~{pct(e['rule_of_three_upper_bound'])})"
        print(line)
        for cat, r in e.get("by_category", {}).items():
            print(f"      {cat:<20} FP {r['k']}/{r['n']}")
        if e["n_errors"] and e["n_errors"] / max(1, e["n_scored"] + e["n_errors"]) > 0.05:
            print("      WARNING: >5% scoring errors. Excluded rows can bias this result "
                  "(for example dead phishing domains failing DNS).")
    c = summary.get("combined_phish_vs_tranco")
    if c:
        print("\nCombined (phishtank + tranco):")
        print(f"  confusion: {c['confusion']}")
        print(f"  accuracy={pct(c['accuracy'])} precision={pct(c['precision'])} "
              f"recall={pct(c['recall'])} f1={c['f1'] if c['f1'] is None else round(c['f1'], 4)} "
              f"roc_auc={c['roc_auc'] if c['roc_auc'] is None else round(c['roc_auc'], 4)}")
        print(f"  n_phish={c['n_phish']} n_legit={c['n_legit']}  ({c['note']})")
    lat = summary.get("url_layer_latency_seconds")
    if lat:
        print(f"\nURL-layer latency: p50={lat['p50']:.3f}s p95={lat['p95']:.3f}s ({lat['note']})")


# ----------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--phishtank", required=True, help="CSV with a 'url' column (and optional 'submission_time')")
    ap.add_argument("--tranco", required=True, help="Tranco CSV: rank,domain (no header)")
    ap.add_argument("--hard-legit", help="CSV with columns url, category, source")
    ap.add_argument("--train-csv", default="data/processed/features.csv", help="training CSV with a 'domain' column")
    ap.add_argument("--scorer", default="backend.engines.url_engine:analyze_url",
                    help="module:function returning a float or a dict with 'url_score'")
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--n-phish", type=int, default=1000)
    ap.add_argument("--n-legit", type=int, default=1000)
    ap.add_argument("--min-rank", type=int, default=1000, help="skip the very top of Tranco (trivial homepages)")
    ap.add_argument("--max-rank", type=int, default=100000)
    ap.add_argument("--since", help="keep PhishTank rows submitted on/after this date (YYYY-MM-DD)")
    ap.add_argument("--dedupe-domain", action="store_true", help="one phishing URL per registered domain")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--out-dir", default="data/eval")
    args = ap.parse_args()

    random.seed(args.seed)
    train_domains = load_train_domains(args)
    scorer = load_scorer(args.scorer)

    parts, infos = [], {}
    for name, loader in (("phishtank", load_phish), ("tranco", load_tranco)):
        df, info = loader(args, train_domains)
        parts.append(df); infos[name] = info
    if args.hard_legit:
        df, info = load_hard(args, train_domains)
        parts.append(df); infos["hard_legit"] = info
    data = pd.concat(parts, ignore_index=True)

    print(f"Scoring {len(data)} URLs with {args.workers} worker(s)...")
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        results = list(ex.map(lambda u: score_one(scorer, u), data["url"]))
    data["score"] = [r[0] for r in results]
    data["error"] = [r[1] for r in results]
    data["seconds"] = [r[2] for r in results]

    summary = summarize(data, args.threshold)
    summary["run"] = {"utc": datetime.now(timezone.utc).isoformat(), "args": vars(args), "inputs": infos}

    out = Path(args.out_dir); out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    data.to_csv(out / f"url_eval_rows_{stamp}.csv", index=False)
    (out / f"url_eval_summary_{stamp}.json").write_text(json.dumps(summary, indent=2, default=str))

    print_report(summary, infos)
    print(f"\nSaved: {out / f'url_eval_rows_{stamp}.csv'}\n       {out / f'url_eval_summary_{stamp}.json'}")


if __name__ == "__main__":
    main()
