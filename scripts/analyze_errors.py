#!/usr/bin/env python3
"""
analyze_errors.py - error analysis on the rows CSV written by eval_url_layer.py.

Purpose: understand WHY the URL layer misses phishing and flags legitimate sites,
before changing anything. Everything here is EXPLORATORY. Operating points and
"recall at fixed FPR" are for diagnosis only. Do not report them as tuned results,
and do not choose a threshold from this file (choose it on a validation split, then
confirm on a new holdout).

Usage
  python analyze_errors.py --rows data/eval/url_eval_rows_20261017_055845.csv
  python analyze_errors.py --rows ... --features ml.features:extract_features --top 30

--features is optional. When given, URL features are recomputed for the worst cases and
the script compares feature values of false positives vs true negatives (and false
negatives vs true positives), and breaks FPR down by has_brand_kw if that feature exists.
"""
import argparse
import importlib
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import tldextract


def load_rows(path: str) -> pd.DataFrame:
    df = pd.read_csv(path)
    need = {"url", "label", "set", "score"}
    missing = need - set(df.columns)
    if missing:
        sys.exit(f"{path} is missing columns: {sorted(missing)}")
    n_all = len(df)
    df = df[df["score"].notna()].copy()
    if len(df) < n_all:
        print(f"note: dropped {n_all - len(df)} rows with no score (scoring errors)")
    df["tld"] = df["url"].map(lambda u: tldextract.extract(str(u)).suffix or "(ip/none)")
    return df


def section(title: str):
    print(f"\n=== {title} ===")


def score_distribution(df):
    section("Score distribution per set (is the model calibrated?)")
    qs = [0.05, 0.25, 0.5, 0.75, 0.95]
    rows = []
    for name, g in df.groupby("set"):
        rows.append([name, len(g)] + [round(g["score"].quantile(q), 3) for q in qs])
    print(pd.DataFrame(rows, columns=["set", "n"] + [f"p{int(q*100)}" for q in qs]).to_string(index=False))
    print("Read: legitimate sets with a high median mean the probabilities are not calibrated.")


def operating_points(df):
    section("Operating points (EXPLORATORY: do not pick a threshold from this)")
    ph = df[df["set"] == "phishtank"]["score"].to_numpy()
    tr = df[df["set"] == "tranco"]["score"].to_numpy()
    hd = df[df["set"] == "hard_legit"]["score"].to_numpy()
    rows = []
    for t in [0.3, 0.4, 0.5, 0.6, 0.7]:
        rows.append([t, f"{(ph >= t).mean():.1%}" if len(ph) else "n/a",
                     f"{(tr >= t).mean():.1%}" if len(tr) else "n/a",
                     f"{(hd >= t).mean():.1%}" if len(hd) else "n/a"])
    print(pd.DataFrame(rows, columns=["threshold", "phish recall", "tranco FPR", "hard-legit FPR"]).to_string(index=False))

    if len(ph) and len(tr):
        print("\nRecall at a fixed Tranco FPR (shows what calibration/threshold choice could buy):")
        rows = []
        for target in (0.03, 0.05, 0.10):
            thr = float(np.quantile(tr, 1 - target))
            rows.append([f"{target:.0%}", round(thr, 3), f"{(tr > thr).mean():.1%}",
                         f"{(ph > thr).mean():.1%}", f"{(hd > thr).mean():.1%}" if len(hd) else "n/a"])
        print(pd.DataFrame(rows, columns=["target FPR", "implied threshold", "actual tranco FPR",
                                           "phish recall", "hard-legit FPR"]).to_string(index=False))
        print("Caution: that threshold was derived from the same Tranco sample, so these numbers are\n"
              "optimistic. Re-derive it on a validation split and confirm on a fresh holdout.")


def prevalence_note(df, thr):
    section("Precision at realistic phishing prevalence")
    ph = df[df["set"] == "phishtank"]["score"].to_numpy()
    lg = df[df["set"].isin(["tranco"])]["score"].to_numpy()
    if not len(ph) or not len(lg):
        return
    rec, fpr = (ph >= thr).mean(), (lg >= thr).mean()
    for prev in (0.5, 0.1, 0.01, 0.001):
        tp, fp = rec * prev, fpr * (1 - prev)
        print(f"  prevalence {prev:>6.1%}: precision = {tp / (tp + fp):.1%}  "
              f"(about {fp / max(tp, 1e-12):.1f} false alerts per true alert)")


def worst_cases(df, top, thr, outdir):
    section(f"Top {top} false positives (legitimate, highest score)")
    legit = df[df["label"] == 0].sort_values("score", ascending=False)
    fp = legit[legit["score"] >= thr].head(top)
    print(fp[["score", "set", "category", "url"]].to_string(index=False, max_colwidth=70)
          if len(fp) else "none")
    section(f"Top {top} false negatives (phishing, lowest score)")
    fn = df[df["label"] == 1].sort_values("score").head(top)
    fn = fn[fn["score"] < thr]
    print(fn[["score", "url"]].to_string(index=False, max_colwidth=80) if len(fn) else "none")
    fp.to_csv(outdir / "worst_false_positives.csv", index=False)
    fn.to_csv(outdir / "worst_false_negatives.csv", index=False)
    return fp, fn


def by_tld(df, thr, min_n):
    section(f"Error rate by TLD (n >= {min_n})")
    rows = []
    for tld, g in df.groupby("tld"):
        ph, lg = g[g["label"] == 1], g[g["label"] == 0]
        if len(g) < min_n:
            continue
        rows.append([tld, len(ph), f"{(ph['score'] >= thr).mean():.0%}" if len(ph) else "-",
                     len(lg), f"{(lg['score'] >= thr).mean():.0%}" if len(lg) else "-"])
    if rows:
        out = pd.DataFrame(rows, columns=["tld", "n_phish", "phish recall", "n_legit", "legit FPR"])
        print(out.sort_values("n_legit", ascending=False).head(20).to_string(index=False))
    else:
        print("no TLD has enough rows")


def load_features(spec):
    mod, fn = spec.split(":")
    sys.path.insert(0, str(Path.cwd()))
    return getattr(importlib.import_module(mod), fn)


def feature_frame(df, extract):
    rows, keep = [], []
    for i, u in zip(df.index, df["url"]):
        try:
            f = extract(u)
            rows.append({k: float(v) for k, v in f.items()})
            keep.append(i)
        except Exception:  # noqa: BLE001
            pass
    return pd.DataFrame(rows, index=keep)


def smd(a: pd.Series, b: pd.Series) -> float:
    s = pd.concat([a, b]).std()
    return float((a.mean() - b.mean()) / s) if s and s > 1e-12 else 0.0


def feature_comparison(df, extract, thr, outdir):
    section("Feature comparison (standardised mean difference; |d| > 0.5 is a big gap)")
    F = feature_frame(df, extract)
    if F.empty:
        print("could not compute features")
        return
    d = df.loc[F.index]
    pred = d["score"] >= thr
    groups = {
        "FP": F[(d["label"] == 0) & pred],
        "TN": F[(d["label"] == 0) & ~pred],
        "FN": F[(d["label"] == 1) & ~pred],
        "TP": F[(d["label"] == 1) & pred],
    }
    print({k: len(v) for k, v in groups.items()})
    for a, b, why in (("FP", "TN", "what makes real sites look like phishing"),
                      ("FN", "TP", "what makes missed phishing look clean")):
        if len(groups[a]) < 5 or len(groups[b]) < 5:
            print(f"\n{a} vs {b}: not enough rows")
            continue
        diffs = {c: smd(groups[a][c], groups[b][c]) for c in F.columns}
        top = sorted(diffs.items(), key=lambda kv: abs(kv[1]), reverse=True)[:8]
        print(f"\n{a} vs {b} ({why}):")
        for c, v in top:
            print(f"  {c:<24} d={v:+.2f}   {a} mean={groups[a][c].mean():.3f}  {b} mean={groups[b][c].mean():.3f}")

    if "has_brand_kw" in F.columns:
        print("\nLegitimate-site FPR by has_brand_kw:")
        lg = d[d["label"] == 0]
        for val, g in lg.groupby(F.loc[lg.index, "has_brand_kw"]):
            print(f"  has_brand_kw={int(val)}: n={len(g):<5} FPR={(g['score'] >= thr).mean():.1%}")
        print("A big gap here means the brand-keyword feature is over-weighted for real sites.")
    F.join(d[["label", "set", "score"]]).to_csv(outdir / "features_with_scores.csv")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rows", required=True, help="url_eval_rows_*.csv from eval_url_layer.py")
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--top", type=int, default=25)
    ap.add_argument("--min-tld-n", type=int, default=15)
    ap.add_argument("--features", help="module:function returning a dict of numeric features")
    ap.add_argument("--out-dir", default="data/eval/error_analysis")
    args = ap.parse_args()

    outdir = Path(args.out_dir)
    outdir.mkdir(parents=True, exist_ok=True)
    df = load_rows(args.rows)
    print(f"{len(df)} scored rows | threshold {args.threshold} | exploratory analysis only")

    score_distribution(df)
    operating_points(df)
    prevalence_note(df, args.threshold)
    worst_cases(df, args.top, args.threshold, outdir)
    by_tld(df, args.threshold, args.min_tld_n)
    if args.features:
        feature_comparison(df, load_features(args.features), args.threshold, outdir)
    else:
        print("\n(Pass --features module:function to compare feature values and check has_brand_kw.)")
    print(f"\nSaved CSVs to {outdir}/")


if __name__ == "__main__":
    main()
