"""
Layer 1 evaluation harness - test plan Part 2, section 6.

Reproduces the *grouped* holdout split used by ml/train.py, scores the shipped
model on it, and reports accuracy / precision / recall / F1 / ROC-AUC /
false-positive rate, the confusion matrix, top feature importances, the leak
check from Problem 2, and URL-layer latency (P50/P95).

Why re-derive the split here instead of trusting metadata: the honest number is
the one measured on domains the model never saw. The split is deterministic
(same seed as training), so this reproduces exactly the training holdout.

Ablation (URL-only vs URL+behavior vs all three) needs per-sample layer scores
captured live (a real browser + network), which this offline script cannot
invent. Supply them with --layers CSV(url_score,behavior_score,visual_score,
label) and the script will score each fusion subset; otherwise it says so
plainly rather than fabricating numbers.

Run from the project root:
    python -m ml.evaluate
    python -m ml.evaluate --json docs/evaluation.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, train_test_split

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ml.features import extract_features  # noqa: E402
from ml.train import DEFAULT_DATA, MODEL_DIR, select_feature_names  # noqa: E402

TARGETS = {"accuracy": 0.95, "false_positive_rate": 0.03, "f1": 0.94}

# A spread of URL shapes for latency (not a detection set - just timing).
LATENCY_URLS = [
    "https://www.google.com/search?q=weather",
    "https://paypal.com.secure-login.xyz/account/verify",
    "http://192.168.10.5/login/verify.php",
    "https://bit.ly/abc123",
    "https://accounts.google.com/signin/v2/identifier",
    "http://user@evil.com/",
    "https://www.icicibank.com/personal-banking/accounts",
    "https://xn--pypal-4ve.com/",
    "https://www.amazon.in/gp/css/order-history",
    "https://login.microsoftonline.com/common/oauth2/authorize",
]


def _split(df: pd.DataFrame, test_size: float, seed: int):
    feature_names = select_feature_names(df.columns)
    X = df[feature_names].fillna(0)
    y = df["label"].astype(int)
    if "domain" in df.columns and df["domain"].nunique() > 1:
        groups = df["domain"].astype(str)
        gss = GroupShuffleSplit(n_splits=1, test_size=test_size,
                                random_state=seed)
        tr, te = next(gss.split(X, y, groups=groups))
        overlap = set(groups.iloc[tr]) & set(groups.iloc[te])
        assert not overlap, "grouped split leaked domains"
        return X.iloc[te], y.iloc[te], feature_names, "grouped"
    Xtr, Xte, ytr, yte = train_test_split(
        X, y, test_size=test_size, stratify=y, random_state=seed)
    return Xte, yte, feature_names, "stratified"


def _metrics(y_true, y_pred, y_proba) -> dict:
    cm = confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred)), 4),
        "recall": round(float(recall_score(y_true, y_pred)), 4),
        "f1": round(float(f1_score(y_true, y_pred)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_proba)), 4),
        "false_positive_rate": round(float(fpr), 4),
        "false_negative_rate": round(float(fnr), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp),
                             "fn": int(fn), "tp": int(tp)},
    }


def _latency_ms(model, feature_names, runs: int = 50) -> dict:
    """P50/P95 of extract_features + model.predict_proba (URL layer only)."""
    for url in LATENCY_URLS:
        extract_features(url)  # warm up / JIT-free
    times = []
    for i in range(runs):
        url = LATENCY_URLS[i % len(LATENCY_URLS)]
        start = time.perf_counter()
        feats = extract_features(url)
        row = [feats.get(name, 0) for name in feature_names]
        model.predict_proba([row])
        times.append((time.perf_counter() - start) * 1000.0)
    times.sort()
    return {
        "runs": runs,
        "p50_ms": round(float(np.percentile(times, 50)), 2),
        "p95_ms": round(float(np.percentile(times, 95)), 2),
        "note": "URL feature extraction + RF inference; excludes network and "
                "browser layers",
    }


def _fuse_scores(scores: dict) -> float:
    """Renormalised weighted fusion, mirroring backend.fusion.analyze()."""
    from backend import config

    weights = {k: v for k, v in config.WEIGHTS.items() if k in scores}
    total = sum(weights.values())
    if total <= 0:
        return 0.0
    return round(sum(weights[k] * scores[k] for k in weights) / total, 4)


def _ablation(layers_csv: str) -> dict | None:
    """Score each fusion subset from captured per-layer scores.

    Needs a CSV with columns url_score[, behavior_score][, visual_score] and
    label, captured live (real browser + network). Without it the honest answer
    is "not measured", so this returns None rather than inventing numbers.
    """
    if not layers_csv:
        return None
    if not os.path.exists(layers_csv):
        raise SystemExit(f"[eval] layers CSV not found: {layers_csv}")

    from backend.fusion import verdict_for

    df = pd.read_csv(layers_csv)
    label = df["label"].astype(int)
    subsets = {
        "url_only": ["url"],
        "url_behavior": ["url", "behavior"],
        "all_three": ["url", "behavior", "visual"],
    }
    flagged_tiers = {"phishing", "suspicious"}

    out: dict[str, dict] = {}
    for name, layers in subsets.items():
        cols = [f"{layer}_score" for layer in layers]
        if not all(c in df.columns for c in cols):
            continue
        preds = []
        for _, row in df.iterrows():
            scores = {layer: float(row[f"{layer}_score"]) for layer in layers}
            p = _fuse_scores(scores)
            preds.append(1 if verdict_for(p)["verdict"] in flagged_tiers else 0)
        y_pred = pd.Series(preds)
        out[name] = _metrics(label, y_pred, y_pred.to_numpy(dtype=float))
        print(f"[eval] ablation {name:<14} "
              f"acc={out[name]['accuracy']} f1={out[name]['f1']} "
              f"fpr={out[name]['false_positive_rate']}")
    return out or None


def run(data: str = DEFAULT_DATA, model_dir: str = MODEL_DIR,
        test_size: float = 0.2, seed: int = 42, layers_csv: str | None = None,
        do_latency: bool = True) -> dict:
    if not os.path.exists(data):
        raise SystemExit(f"[eval] dataset not found: {data}")
    model_path = os.path.join(model_dir, "rf_model.pkl")
    if not os.path.exists(model_path):
        raise SystemExit(f"[eval] model not found: {model_path} - train first")

    df = pd.read_csv(data)
    X_test, y_test, feature_names, split_kind = _split(df, test_size, seed)
    model = joblib.load(model_path)

    # The shipped model's own feature order must match; reorder if needed.
    saved_names = list(joblib.load(os.path.join(model_dir,
                                                "feature_names.pkl")))
    assert "domain" not in saved_names, "domain leaked into the model features"
    X_test = X_test[saved_names]

    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test)[:, 1]
    metrics = _metrics(y_test, y_pred, y_proba)

    importance = pd.DataFrame({
        "feature": saved_names,
        "importance": model.feature_importances_,
    }).sort_values("importance", ascending=False).head(10)

    print("=" * 62)
    print("LAYER 1 - GROUPED HOLDOUT EVALUATION")
    print("=" * 62)
    print(f"[eval] data: {data}  split: {split_kind}  test rows: {len(X_test)}")
    for key in ("accuracy", "precision", "recall", "f1", "roc_auc",
                "false_positive_rate"):
        target = TARGETS.get(key)
        mark = ""
        if target is not None:
            ok = metrics[key] >= target if key != "false_positive_rate" \
                else metrics[key] < target
            mark = f"  (target {'<' if key == 'false_positive_rate' else '>='}"
            mark += f" {target}  {'PASS' if ok else 'MISS'})"
        print(f"[eval]   {key:<20} {metrics[key]}{mark}")
    cm = metrics["confusion_matrix"]
    print(f"[eval]   confusion TN={cm['tn']} FP={cm['fp']} "
          f"FN={cm['fn']} TP={cm['tp']}")

    print("\n[eval] top 10 features")
    for _, r in importance.iterrows():
        print(f"[eval]   {r['feature']:<28} {r['importance']:.4f}")

    leak = None
    try:
        from scripts.leak_check import run as leak_run
        leak = leak_run(data)
    except Exception as exc:  # pragma: no cover - reported, not fatal
        print(f"[eval] leak check failed: {exc}")

    latency = _latency_ms(model, saved_names) if do_latency else None
    if latency:
        print(f"\n[eval] URL-layer latency: P50={latency['p50_ms']} ms "
              f"P95={latency['p95_ms']} ms over {latency['runs']} runs")

    ablation = _ablation(layers_csv) if layers_csv else None
    if layers_csv and ablation is None:
        print("[eval] ablation requested but no usable layer scores")

    report = {
        "split": split_kind,
        "test_rows": int(len(X_test)),
        "metrics": metrics,
        "targets": TARGETS,
        "top_features": importance.to_dict("records"),
        "leak_check": {
            "verdict": (leak or {}).get("verdict"),
            "suspicious_single_features": [
                s["feature"] for s in
                (leak or {}).get("suspicious_single_features", [])],
            "threshold": (leak or {}).get("threshold"),
        } if leak else None,
        "latency_url_layer": latency,
        "ablation": ablation,
    }
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate the Layer 1 model")
    parser.add_argument("--data", default=DEFAULT_DATA)
    parser.add_argument("--model-dir", default=MODEL_DIR)
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--layers", default=None,
                        help="CSV of captured layer scores for ablation")
    parser.add_argument("--no-latency", action="store_true")
    parser.add_argument("--json", default=None)
    args = parser.parse_args()

    report = run(data=args.data, model_dir=args.model_dir,
                 test_size=args.test_size, seed=args.seed,
                 layers_csv=args.layers, do_latency=not args.no_latency)

    if args.json:
        os.makedirs(os.path.dirname(os.path.abspath(args.json)), exist_ok=True)
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
        print(f"[eval] report -> {args.json}")


if __name__ == "__main__":
    main()
