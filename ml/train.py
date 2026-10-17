"""
Train the Layer 1 Random Forest phishing classifier.

Loads ``data/processed/features.csv``, trains a 200-tree Random Forest with a
stratified train/test split, prints the full evaluation report, and exports:

    ml/models/rf_model.pkl        - the fitted classifier
    ml/models/feature_names.pkl   - ordered feature names
    ml/models/model_metadata.json - version, training date, metrics
    ml/models/feature_importance.csv - ranked feature importances

Run from the project root:
    python -m ml.train
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, train_test_split

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

MODEL_DIR = os.path.join("ml", "models")
DEFAULT_DATA = os.path.join("data", "processed", "features.csv")

MODEL_VERSION = "rf-v1.0"

# Columns that are never model inputs. `domain` is metadata for the grouped
# split; `label` is the target.
NON_FEATURE_COLUMNS = ("label", "domain")


def select_feature_names(columns) -> list[str]:
    """Model feature columns: everything except label and domain metadata."""
    return [c for c in columns if c not in NON_FEATURE_COLUMNS]


def _save_feature_importance(model, feature_names, out_dir) -> pd.DataFrame:
    importance = pd.DataFrame({
        "feature": feature_names,
        "importance": model.feature_importances_,
    }).sort_values("importance", ascending=False).reset_index(drop=True)
    importance.to_csv(os.path.join(out_dir, "feature_importance.csv"), index=False)
    return importance


def _plot_importance(importance: pd.DataFrame, out_dir: str, top_n: int = 15) -> None:
    """Best-effort feature importance chart. Skipped if matplotlib is absent."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        top = importance.head(top_n).iloc[::-1]
        fig, ax = plt.subplots(figsize=(8, 6))
        ax.barh(top["feature"], top["importance"], color="#185FA5")
        ax.set_xlabel("Importance")
        ax.set_title(f"Top {top_n} phishing-detection features")
        fig.tight_layout()
        fig.savefig(os.path.join(out_dir, "feature_importance.png"), dpi=140)
        plt.close(fig)
        print(f"[train] feature importance chart -> "
              f"{os.path.join(out_dir, 'feature_importance.png')}")
    except ImportError:
        print("[train] matplotlib not installed - skipping chart")


def train(
    data_path: str = DEFAULT_DATA,
    out_dir: str = MODEL_DIR,
    n_estimators: int = 200,
    max_depth: int | None = None,
    min_samples_split: int = 5,
    test_size: float = 0.2,
    random_state: int = 42,
) -> dict:
    if not os.path.exists(data_path):
        raise SystemExit(
            f"[train] dataset not found: {data_path}\n"
            f"        run `python -m ml.build_dataset` first."
        )

    os.makedirs(out_dir, exist_ok=True)

    df = pd.read_csv(data_path)
    if "label" not in df.columns:
        raise SystemExit("[train] dataset has no 'label' column")

    # `domain` is metadata for the grouped split, never a model input. Excluded
    # explicitly (rather than relying on it being absent) so that adding the
    # column at build time can never silently become a feature.
    feature_names = select_feature_names(df.columns)
    X = df[feature_names].fillna(0)
    y = df["label"].astype(int)

    print(f"[train] dataset: {len(df)} rows x {len(feature_names)} features")
    print(f"[train] class balance: {y.mean():.1%} phishing")

    # Grouped split when a `domain` column is available: no registrable domain
    # may appear in both train and test. A plain stratified split lets the model
    # memorise a domain it saw in training and score it perfectly in test, which
    # inflates accuracy without generalising to unseen domains.
    if "domain" in df.columns and df["domain"].nunique() > 1:
        groups = df["domain"].astype(str)
        gss = GroupShuffleSplit(n_splits=1, test_size=test_size,
                                random_state=random_state)
        train_idx, test_idx = next(gss.split(X, y, groups=groups))
        X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
        y_train, y_test = y.iloc[train_idx], y.iloc[test_idx]
        split_kind = "grouped by registrable domain"
        overlap = set(groups.iloc[train_idx]) & set(groups.iloc[test_idx])
        assert not overlap, (
            f"grouped split leaked {len(overlap)} domains across train/test")
    else:
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, stratify=y, random_state=random_state
        )
        split_kind = "stratified (no domain column available)"
    print(f"[train] split: {split_kind}")

    model = RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        min_samples_split=min_samples_split,
        random_state=random_state,
        n_jobs=-1,
        class_weight="balanced",
    )
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test)[:, 1]

    print("\n" + "=" * 62)
    print("CLASSIFICATION REPORT")
    print("=" * 62)
    print(classification_report(y_test, y_pred,
                                target_names=["legitimate", "phishing"],
                                digits=4))

    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0

    print("CONFUSION MATRIX")
    print(f"  TN={tn:<6} FP={fp:<6}")
    print(f"  FN={fn:<6} TP={tp:<6}")
    print(f"\n  False Positive Rate: {fpr:.4f}   (target < 0.03)")
    print(f"  False Negative Rate: {fnr:.4f}")

    metrics = {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred)), 4),
        "recall": round(float(recall_score(y_test, y_pred)), 4),
        "f1": round(float(f1_score(y_test, y_pred)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, y_proba)), 4),
        "false_positive_rate": round(float(fpr), 4),
        "false_negative_rate": round(float(fnr), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp),
                             "fn": int(fn), "tp": int(tp)},
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
    }

    print("\nSUMMARY")
    for key in ("accuracy", "precision", "recall", "f1", "roc_auc"):
        print(f"  {key:<20} {metrics[key]}")

    # ---- export ---------------------------------------------------------
    model_path = os.path.join(out_dir, "rf_model.pkl")
    names_path = os.path.join(out_dir, "feature_names.pkl")
    joblib.dump(model, model_path)
    joblib.dump(feature_names, names_path)

    importance = _save_feature_importance(model, feature_names, out_dir)
    print("\nTOP 10 FEATURES")
    for _, row in importance.head(10).iterrows():
        print(f"  {row['feature']:<28} {row['importance']:.4f}")

    _plot_importance(importance, out_dir)

    metadata = {
        "model_version": MODEL_VERSION,
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "algorithm": "RandomForestClassifier",
        "hyperparameters": {
            "n_estimators": n_estimators,
            "max_depth": max_depth,
            "min_samples_split": min_samples_split,
            "class_weight": "balanced",
            "random_state": random_state,
        },
        "n_features": len(feature_names),
        "dataset": os.path.basename(data_path),
        "split": split_kind,
        # Where the training URLs actually came from. Without this the served
        # model gives no indication of whether its metrics reflect real-world
        # data or a synthetic stand-in.
        "dataset_provenance": _load_provenance(data_path),
        "metrics": metrics,
        # Per-feature baselines. The inference engine uses the legitimate
        # medians to decide which features are genuinely *unusual* for a safe
        # site, which produces far better explanations than raw importance.
        "feature_baselines": _feature_baselines(X, y, feature_names),
    }
    with open(os.path.join(out_dir, "model_metadata.json"), "w",
              encoding="utf-8") as fh:
        json.dump(metadata, fh, indent=2)

    print(f"\n[train] saved -> {model_path}")
    print(f"[train] saved -> {names_path}")
    print(f"[train] saved -> {os.path.join(out_dir, 'model_metadata.json')}")

    return metrics


def _load_provenance(data_path: str) -> dict:
    """Read the sidecar written by ml/build_dataset.py, if present."""
    sidecar = os.path.join(os.path.dirname(data_path),
                           "dataset_provenance.json")
    try:
        with open(sidecar, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {"mode": "unknown",
                "note": "no dataset_provenance.json next to the features CSV"}


def _feature_baselines(X: pd.DataFrame, y: pd.Series,
                       feature_names: list[str]) -> dict:
    """Median value of each feature per class, plus a lift ratio."""
    legit = X[y == 0]
    phish = X[y == 1]

    baselines: dict[str, dict] = {}
    for name in feature_names:
        legit_median = float(legit[name].median())
        phish_median = float(phish[name].median())
        # How much more prominent this feature is in phishing URLs.
        lift = (phish_median + 1e-6) / (legit_median + 1e-6)
        baselines[name] = {
            "legit_median": round(legit_median, 4),
            "phish_median": round(phish_median, 4),
            "lift": round(min(lift, 999.0), 4),
        }
    return baselines


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the RF phishing model")
    parser.add_argument("--data", default=DEFAULT_DATA)
    parser.add_argument("--out", default=MODEL_DIR)
    parser.add_argument("--trees", type=int, default=200)
    parser.add_argument("--max-depth", type=int, default=None)
    parser.add_argument("--min-samples-split", type=int, default=5)
    args = parser.parse_args()

    train(
        data_path=args.data,
        out_dir=args.out,
        n_estimators=args.trees,
        max_depth=args.max_depth,
        min_samples_split=args.min_samples_split,
    )


if __name__ == "__main__":
    main()
