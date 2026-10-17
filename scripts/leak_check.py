"""
Leak check for the Layer 1 dataset (test plan Problem 2).

Zero-path parity between the classes shows that *one* construction artifact is
gone; it does not show that nothing leaks. This script trains a trivial
single-feature classifier on every feature and reports any that separate the
classes suspiciously well on their own.

A single feature scoring far above 60% on a balanced set is a red flag: it means
the model can lean on it rather than learn generalisable URL structure, and it
tends to collapse on real traffic. The two historical bugs here - `has_https`
and `path_length` - both show up as ~1.0 in this report.

It also runs the same test on a handful of small feature groups, and reprints
the model's top importances for inspection.

Run from the project root:
    python scripts/leak_check.py                       # default CSV
    python scripts/leak_check.py --csv data/processed/features.csv
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.tree import DecisionTreeClassifier  # noqa: E402

from ml.features import FEATURE_NAMES  # noqa: E402
from ml.train import select_feature_names  # noqa: E402

DEFAULT_CSV = os.path.join("data", "processed", "features.csv")

# A single feature above this balanced accuracy is suspicious.
SUSPICIOUS_SINGLE_FEATURE = 0.60

# Small groups worth checking explicitly (the plan names these).
CHECK_GROUPS = [
    ["path_length"],
    ["url_length"],
    ["num_dots"],
    ["entropy_url"],
    ["has_https"],
    ["num_hyphens", "domain_length"],
    ["entropy_host", "digit_letter_ratio"],
]


def _single_feature_accuracy(feature: pd.Series, y: pd.Series,
                             seed: int = 42) -> float:
    """Cross-validated accuracy of a depth-1 tree on one feature."""
    from sklearn.model_selection import cross_val_score

    clf = DecisionTreeClassifier(max_depth=1, random_state=seed)
    scores = cross_val_score(clf, feature.to_numpy().reshape(-1, 1), y, cv=3)
    return float(scores.mean())


def _group_accuracy(df: pd.DataFrame, columns: list[str], y: pd.Series,
                    seed: int = 42) -> float:
    from sklearn.model_selection import cross_val_score

    if not all(c in df.columns for c in columns):
        return float("nan")
    clf = DecisionTreeClassifier(max_depth=3, random_state=seed)
    scores = cross_val_score(clf, df[columns].to_numpy(), y, cv=3)
    return float(scores.mean())


def run(csv_path: str = DEFAULT_CSV) -> dict:
    if not os.path.exists(csv_path):
        raise SystemExit(f"[leak] dataset not found: {csv_path}")

    df = pd.read_csv(csv_path)
    y = df["label"].astype(int)
    feature_names = select_feature_names(df.columns)

    # Guard the invariant that matters: domain must never be a feature.
    assert "domain" not in feature_names, "domain leaked into the feature set"

    print(f"[leak] dataset: {len(df)} rows, {len(feature_names)} features")
    if "domain" in df.columns:
        print(f"[leak] distinct registrable domains: {df['domain'].nunique():,}")

    single = []
    for name in feature_names:
        acc = _single_feature_accuracy(df[name], y)
        single.append({"feature": name, "accuracy": round(acc, 4)})

    single.sort(key=lambda r: -r["accuracy"])
    suspects = [r for r in single if r["accuracy"] >= SUSPICIOUS_SINGLE_FEATURE]

    print(f"\n[leak] single-feature accuracy (threshold "
          f"{SUSPICIOUS_SINGLE_FEATURE:.2f}):")
    for row in single[:15]:
        flag = "  <== SUSPICIOUS" if row["accuracy"] >= SUSPICIOUS_SINGLE_FEATURE else ""
        print(f"[leak]   {row['feature']:<24} {row['accuracy']:.4f}{flag}")

    groups = []
    print("\n[leak] small feature groups:")
    for cols in CHECK_GROUPS:
        acc = _group_accuracy(df, cols, y)
        groups.append({"features": cols, "accuracy": round(acc, 4)})
        print(f"[leak]   {'+'.join(cols):<40} {acc:.4f}")

    verdict = "CLEAN" if not suspects else "SUSPICIOUS"
    print(f"\n[leak] result: {verdict} "
          f"({len(suspects)} single feature(s) >= {SUSPICIOUS_SINGLE_FEATURE:.2f})")

    return {
        "dataset": os.path.basename(csv_path),
        "rows": int(len(df)),
        "features": len(feature_names),
        "threshold": SUSPICIOUS_SINGLE_FEATURE,
        "single_feature": single,
        "suspicious_single_features": suspects,
        "groups": groups,
        "verdict": verdict,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Dataset leak check")
    parser.add_argument("--csv", default=DEFAULT_CSV)
    parser.add_argument("--json", default=None,
                        help="write the full report to this path")
    args = parser.parse_args()

    report = run(args.csv)
    if args.json:
        os.makedirs(os.path.dirname(os.path.abspath(args.json)), exist_ok=True)
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
        print(f"[leak] report -> {args.json}")


if __name__ == "__main__":
    main()
