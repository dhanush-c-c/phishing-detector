"""
Operating-point analysis for the Layer 1 classifier.

The README quotes recall 0.9478, but that is sklearn's default 0.5 decision
threshold. The production system never uses 0.5: fusion consumes ``url_score``
as a *continuous* probability and the verdict bands cut at 0.30 / 0.55 / 0.75.
A phishing URL scoring 0.42 is not "missed" - it lands in the suspicious band.

This script reports the numbers that actually govern the deployed system:

  * detection rate  - fraction of phishing URLs at or above each band
  * false alarm rate - fraction of legitimate URLs at or above each band

and sweeps the decision threshold so the precision/recall trade-off is a
measured curve rather than an assumption.

Usage:
    python scripts/threshold_analysis.py
    python scripts/threshold_analysis.py --json docs/operating_point.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend import config  # noqa: E402
from ml.train import DEFAULT_DATA  # noqa: E402

# The bands the fusion engine actually applies (config.VERDICT_BANDS), minus
# the terminal 1.00 sentinel.
BAND_EDGES = [bound for bound, *_ in config.VERDICT_BANDS if bound < 1.0]
BAND_NAMES = [verdict for _, verdict, *_ in config.VERDICT_BANDS]


def _reproduce_test_split(seed: int = 42, test_size: float = 0.2):
    """Rebuild the exact held-out split used by ml/train.py."""
    from sklearn.model_selection import train_test_split

    df = pd.read_csv(DEFAULT_DATA)
    feature_names = [c for c in df.columns if c != "label"]
    X = df[feature_names].fillna(0)
    y = df["label"].astype(int)

    _, X_test, _, y_test = train_test_split(
        X, y, test_size=test_size, stratify=y, random_state=seed
    )
    return X_test, y_test


def _sweep(y_test: pd.Series, proba: np.ndarray,
           thresholds: np.ndarray) -> list[dict]:
    """Detection / false-alarm rate at each candidate threshold."""
    phish = proba[y_test == 1]
    legit = proba[y_test == 0]

    rows = []
    for t in thresholds:
        tp = int((phish >= t).sum())
        fp = int((legit >= t).sum())
        detection = tp / len(phish) if len(phish) else 0.0
        false_alarm = fp / len(legit) if len(legit) else 0.0
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        rows.append({
            "threshold": round(float(t), 3),
            "detection_rate": round(detection, 4),
            "false_alarm_rate": round(false_alarm, 4),
            "missed_phishing": round(1.0 - detection, 4),
            "precision": round(precision, 4),
        })
    return rows


def _band_table(y_test: pd.Series, proba: np.ndarray) -> list[dict]:
    """Where each class actually lands, using the production band edges."""
    phish = proba[y_test == 1]
    legit = proba[y_test == 0]

    edges = [0.0] + BAND_EDGES + [1.0001]
    rows = []
    for i, name in enumerate(BAND_NAMES):
        lo, hi = edges[i], edges[i + 1]
        in_band_phish = int(((phish >= lo) & (phish < hi)).sum())
        in_band_legit = int(((legit >= lo) & (legit < hi)).sum())
        rows.append({
            "band": name,
            "range": f"{lo:.2f}-{min(hi, 1.0):.2f}",
            "phishing": in_band_phish,
            "phishing_pct": round(100.0 * in_band_phish / len(phish), 2),
            "legitimate": in_band_legit,
            "legitimate_pct": round(100.0 * in_band_legit / len(legit), 2),
        })
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Operating-point analysis for the URL classifier")
    parser.add_argument("--json", default=None,
                        help="also write the results to this JSON path")
    parser.add_argument("--thresholds", default="0.30,0.40,0.50,0.60,0.70",
                        help="comma-separated thresholds to sweep")
    args = parser.parse_args()

    import joblib

    if not os.path.exists(config.MODEL_PATH):
        raise SystemExit(f"[operating] model not found: {config.MODEL_PATH}\n"
                         "           run `python -m ml.train` first.")

    model = joblib.load(config.MODEL_PATH)
    X_test, y_test = _reproduce_test_split()
    proba = model.predict_proba(X_test)[:, 1]

    print(f"[operating] held-out test set: {len(y_test)} rows "
          f"({int((y_test == 1).sum())} phishing / "
          f"{int((y_test == 0).sum())} legitimate)")

    # ---- where each class lands under the production bands ---------------
    band_rows = _band_table(y_test, proba)
    print("\n" + "=" * 74)
    print("VERDICT BAND DISTRIBUTION (production bands from config.VERDICT_BANDS)")
    print("=" * 74)
    print(f"{'band':<18} {'range':<10} {'phishing':>18} {'legitimate':>18}")
    for r in band_rows:
        print(f"{r['band']:<18} {r['range']:<10} "
              f"{r['phishing']:>8} ({r['phishing_pct']:>5.2f}%) "
              f"{r['legitimate']:>8} ({r['legitimate_pct']:>5.2f}%)")

    # Anything at or above the first band edge is surfaced to the user as at
    # least "suspicious" - that is the operational definition of detected.
    surfaced = BAND_EDGES[0]
    detection = float((proba[y_test == 1] >= surfaced).mean())
    false_alarm = float((proba[y_test == 0] >= surfaced).mean())
    print(f"\nOperational cut at the '{BAND_NAMES[1]}' band edge ({surfaced:.2f}):")
    print(f"  Phishing surfaced    : {detection:.4f}  "
          f"(missed {1 - detection:.4f})")
    print(f"  Legitimate flagged   : {false_alarm:.4f}")

    # ---- threshold sweep -------------------------------------------------
    thresholds = np.array(
        [float(t) for t in args.thresholds.split(",")], dtype=float)
    sweep = _sweep(y_test, proba, thresholds)

    print("\n" + "=" * 74)
    print("THRESHOLD SWEEP")
    print("=" * 74)
    print(f"{'thresh':>8} {'detection':>11} {'missed':>9} "
          f"{'false_alarm':>13} {'precision':>11}")
    for r in sweep:
        print(f"{r['threshold']:>8.2f} {r['detection_rate']:>11.4f} "
              f"{r['missed_phishing']:>9.4f} {r['false_alarm_rate']:>13.4f} "
              f"{r['precision']:>11.4f}")

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "test_rows": int(len(y_test)),
        "test_phishing": int((y_test == 1).sum()),
        "test_legitimate": int((y_test == 0).sum()),
        "band_distribution": band_rows,
        "operational_cut": {
            "threshold": surfaced,
            "detection_rate": round(detection, 4),
            "false_alarm_rate": round(false_alarm, 4),
            "note": ("URL layer alone; behavioral and visual layers can only "
                     "raise a score, never lower it below this band."),
        },
        "threshold_sweep": sweep,
    }

    if args.json:
        os.makedirs(os.path.dirname(args.json) or ".", exist_ok=True)
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        print(f"\n[operating] wrote {args.json}")


if __name__ == "__main__":
    main()
