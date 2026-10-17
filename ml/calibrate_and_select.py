"""
Compare feature variants, calibrate probabilities, and choose a threshold, all by
domain-grouped validation, then evaluate ONCE on the original grouped test split.

Put this file in ml/ next to train.py and run from the project root:

    python -m ml.calibrate_and_select
    python -m ml.calibrate_and_select --target-fpr 0.03 --save
    python -m ml.calibrate_and_select --variant "no_brand:has_brand_kw" \
        --variant "no_brand_len:has_brand_kw,hostname_length,domain_length"

Design (decide the rules BEFORE running; do not edit them after seeing results)
  1. Reproduce train.py's grouped split exactly -> train_full / test.
     The test split is touched once, at the end.
  2. Split train_full by domain -> fit / val (no domain in more than one part).
  3. Fit one RandomForest per variant on `fit`. Compare variants on `val`
     (ROC-AUC, PR-AUC, recall at the target false-positive rate). A variant replaces
     the baseline only if a domain-level paired bootstrap shows its recall gain has a
     95% CI above zero. Otherwise the baseline stays.
  4. For the chosen variant, calibrate with cross-fitting on `val` (GroupKFold, so the
     calibrator never scores domains it was fit on). Pick sigmoid or isotonic by
     lowest out-of-fold Brier score.
  5. Choose the threshold on out-of-fold calibrated val scores: the lowest threshold
     whose validation FPR is <= --target-fpr (that is the highest recall allowed).
  6. Fit the final calibrator on all of `val`, then evaluate on `test` once.

Caveats printed again at the end: calibrated probabilities are relative to the
TRAINING class balance, and the in-distribution test is not the fresh external
holdout, which is still the final check.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score
from sklearn.model_selection import GroupKFold, GroupShuffleSplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ml.train import DEFAULT_DATA, MODEL_DIR, select_feature_names  # noqa: E402

OUT_DIR = os.path.join("ml", "models_calibrated")


# --------------------------------------------------------------------- helpers
def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def logit(p, eps: float = 1e-4):
    p = np.clip(p, eps, 1 - eps)
    return np.log(p / (1 - p))


def fit_rf(X, y, trees: int, seed: int) -> RandomForestClassifier:
    # Same settings as ml/train.py so the comparison is like for like.
    m = RandomForestClassifier(n_estimators=trees, max_depth=None,
                               min_samples_split=5, random_state=seed,
                               n_jobs=-1, class_weight="balanced")
    return m.fit(X, y)


def pick_threshold(scores: np.ndarray, y: np.ndarray, target_fpr: float) -> float:
    """Lowest t such that the share of legitimate rows with score >= t is <= target."""
    legit = np.sort(scores[y == 0])
    cands = np.unique(scores)
    fpr = 1.0 - np.searchsorted(legit, cands, side="left") / len(legit)
    ok = np.where(fpr <= target_fpr)[0]
    return float(cands[ok[0]]) if len(ok) else float(np.nextafter(cands[-1], np.inf))


def op_point(scores: np.ndarray, y: np.ndarray, t: float) -> dict:
    pred = scores >= t
    tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum())
    tn = int((~pred & (y == 0)).sum()); fn = int((~pred & (y == 1)).sum())
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "recall": tp / (tp + fn) if tp + fn else float("nan"),
            "fpr": fp / (fp + tn) if fp + tn else float("nan"),
            "precision": tp / (tp + fp) if tp + fp else float("nan"),
            "accuracy": (tp + tn) / len(y)}


def fit_calibrator(kind: str, s: np.ndarray, y: np.ndarray) -> dict:
    if kind == "sigmoid":
        lr = LogisticRegression(C=1e6, max_iter=1000).fit(logit(s).reshape(-1, 1), y)
        return {"kind": "sigmoid", "coef": float(lr.coef_[0, 0]),
                "intercept": float(lr.intercept_[0])}
    iso = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip").fit(s, y)
    return {"kind": "isotonic", "x": iso.X_thresholds_.tolist(),
            "y": iso.y_thresholds_.tolist()}


def apply_calibration(cal: dict, s: np.ndarray) -> np.ndarray:
    """Also used by the inference engine: load calibration.json and call this."""
    s = np.asarray(s, dtype=float)
    if cal["kind"] == "raw":
        return s
    if cal["kind"] == "sigmoid":
        return 1.0 / (1.0 + np.exp(-(cal["coef"] * logit(s) + cal["intercept"])))
    return np.interp(s, cal["x"], cal["y"])


def oof_calibrate(kind: str, s, y, groups, folds: int) -> np.ndarray:
    out = np.zeros(len(s))
    for tr, te in GroupKFold(n_splits=folds).split(s, y, groups):
        if len(np.unique(y[tr])) < 2:
            raise SystemExit("a calibration fold has a single class; use fewer --folds")
        out[te] = apply_calibration(fit_calibrator(kind, s[tr], y[tr]), s[te])
    return out


def calib_table(p: np.ndarray, y: np.ndarray, bins: int = 10):
    chunks = [c for c in np.array_split(np.argsort(p), bins) if len(c)]
    rows = [(i + 1, len(c), float(p[c].mean()), float(y[c].mean()))
            for i, c in enumerate(chunks)]
    ece = sum(n / len(p) * abs(mp - my) for _, n, mp, my in rows)
    return pd.DataFrame(rows, columns=["bin", "n", "mean_pred", "observed"]), float(ece)


def paired_bootstrap(sa, sb, y, groups, target_fpr, reps, seed):
    """Domain-level bootstrap of recall@FPR(b) - recall@FPR(a) on the same rows."""
    rng = np.random.default_rng(seed)
    dom = pd.factorize(groups)[0]
    order = np.argsort(dom, kind="stable")
    bounds = np.searchsorted(dom[order], np.arange(dom.max() + 2))
    by_dom = [order[bounds[d]:bounds[d + 1]] for d in range(dom.max() + 1)]
    diffs = []
    for _ in range(reps):
        idx = np.concatenate([by_dom[d] for d in rng.integers(0, len(by_dom), len(by_dom))])
        yy = y[idx]
        if yy.min() == yy.max():
            continue
        ra = op_point(sa[idx], yy, pick_threshold(sa[idx], yy, target_fpr))["recall"]
        rb = op_point(sb[idx], yy, pick_threshold(sb[idx], yy, target_fpr))["recall"]
        diffs.append(rb - ra)
    d = np.array(diffs)
    return float(d.mean()), float(np.percentile(d, 2.5)), float(np.percentile(d, 97.5))


def pct(x) -> str:
    return "n/a" if x is None or (isinstance(x, float) and math.isnan(x)) else f"{100 * x:.2f}%"


def parse_variants(raw: list[str] | None, all_features: list[str]):
    variants = [("all", [])]
    specs = raw or ["no_has_brand_kw:has_brand_kw"]
    for spec in specs:
        name, _, drop = spec.partition(":")
        drop_list = [d.strip() for d in drop.split(",") if d.strip()]
        unknown = [d for d in drop_list if d not in all_features]
        if unknown:
            raise SystemExit(f"variant '{name}': unknown features {unknown}")
        variants.append((name, drop_list))
    return variants


# ------------------------------------------------------------------------ main
def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", default=DEFAULT_DATA)
    ap.add_argument("--target-fpr", type=float, default=0.03)
    ap.add_argument("--val-frac", type=float, default=0.2,
                    help="share of train_full held out (by domain) for validation")
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument("--bootstrap", type=int, default=300)
    ap.add_argument("--trees", type=int, default=200)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--variant", action="append",
                    help='"name:feat1,feat2" (repeatable). Keep to 2-3 variants in total.')
    ap.add_argument("--reference-model", default=os.path.join(MODEL_DIR, "rf_model.pkl"))
    ap.add_argument("--save", action="store_true", help=f"write artifacts to {OUT_DIR}")
    ap.add_argument("--out", default=OUT_DIR)
    args = ap.parse_args()

    df = pd.read_csv(args.data)
    if "domain" not in df.columns or "label" not in df.columns:
        sys.exit("features CSV needs 'label' and 'domain' columns")
    feature_names = select_feature_names(df.columns)
    X = df[feature_names].fillna(0)
    y = df["label"].astype(int).to_numpy()
    groups = df["domain"].astype(str).to_numpy()
    print(f"{len(df)} rows, {len(feature_names)} features, {y.mean():.1%} phishing, "
          f"{len(set(groups))} domains")

    # 1. reproduce train.py's split (same splitter, test_size and seed 42 as train.py)
    tf_idx, te_idx = next(GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
                          .split(X, y, groups=groups))
    meta_path = os.path.join(MODEL_DIR, "model_metadata.json")
    if os.path.exists(meta_path):
        want = json.load(open(meta_path, encoding="utf-8")).get("metrics", {}).get("test_rows")
        if want is not None and want != len(te_idx):
            print(f"WARNING: test split has {len(te_idx)} rows but model_metadata.json says "
                  f"{want}. The dataset or split changed since the model was trained.")

    # 2. fit / val split inside train_full
    f_rel, v_rel = next(GroupShuffleSplit(n_splits=1, test_size=args.val_frac,
                                          random_state=args.seed)
                        .split(tf_idx, y[tf_idx], groups=groups[tf_idx]))
    fit_idx, val_idx = tf_idx[f_rel], tf_idx[v_rel]
    for a, b, nm in ((fit_idx, val_idx, "fit/val"), (fit_idx, te_idx, "fit/test"),
                     (val_idx, te_idx, "val/test")):
        assert not (set(groups[a]) & set(groups[b])), f"domain leak between {nm}"
    print(f"split by domain: fit={len(fit_idx)} val={len(val_idx)} test={len(te_idx)} "
          "(no domain shared)")

    Xf, yf = X.iloc[fit_idx], y[fit_idx]
    Xv, yv, gv = X.iloc[val_idx], y[val_idx], groups[val_idx]
    Xt, yt = X.iloc[te_idx], y[te_idx]
    brand_v = (Xv["has_brand_kw"].to_numpy() == 1) if "has_brand_kw" in Xv else None
    brand_t = (Xt["has_brand_kw"].to_numpy() == 1) if "has_brand_kw" in Xt else None

    # 3. compare variants on val
    variants = parse_variants(args.variant, feature_names)
    fitted: dict[str, dict] = {}
    print("\n=== Variant comparison on validation (raw RF scores) ===")
    rows = []
    for name, drop in variants:
        feats = [f for f in feature_names if f not in drop]
        model = fit_rf(Xf[feats], yf, args.trees, args.seed)
        s = model.predict_proba(Xv[feats])[:, 1]
        t = pick_threshold(s, yv, args.target_fpr)
        op = op_point(s, yv, t)
        row = [name, len(feats), round(roc_auc_score(yv, s), 4),
               round(average_precision_score(yv, s), 4), pct(op["recall"]), pct(op["fpr"])]
        if brand_v is not None:
            m = (yv == 0) & brand_v
            k, n = int((s[m] >= t).sum()), int(m.sum())
            row.append(f"{k}/{n} ({pct(k / n) if n else 'n/a'})")
        rows.append(row)
        fitted[name] = {"model": model, "feats": feats, "val_scores": s, "recall": op["recall"]}
    cols = ["variant", "n_feat", "ROC-AUC", "PR-AUC", f"recall@FPR<={args.target_fpr:.0%}", "val FPR"]
    if brand_v is not None:
        cols.append("brand-kw legit FP")
    print(pd.DataFrame(rows, columns=cols).to_string(index=False))

    base = variants[0][0]
    chosen = base
    print(f"\nPaired domain-level bootstrap vs '{base}' ({args.bootstrap} reps):")
    passing = []
    for name, _ in variants[1:]:
        mean, lo, hi = paired_bootstrap(fitted[base]["val_scores"], fitted[name]["val_scores"],
                                        yv, gv, args.target_fpr, args.bootstrap, args.seed)
        verdict = "clearly better" if lo > 0 else ("clearly worse" if hi < 0 else "no clear difference")
        print(f"  {name}: recall diff {mean:+.3f}  95% CI [{lo:+.3f}, {hi:+.3f}]  -> {verdict}")
        if lo > 0:
            passing.append(name)
    if passing:
        chosen = max(passing, key=lambda n: fitted[n]["recall"])
    print(f"Selection rule: a variant must beat '{base}' with CI above 0. Chosen: '{chosen}'")

    model, feats, s_val = fitted[chosen]["model"], fitted[chosen]["feats"], fitted[chosen]["val_scores"]

    # 4. cross-fitted calibration on val
    print("\n=== Calibration (out-of-fold on validation, grouped by domain) ===")
    oof = {"raw": s_val}
    for kind in ("sigmoid", "isotonic"):
        if min((yv == 0).sum(), (yv == 1).sum()) >= 200 or kind == "sigmoid":
            oof[kind] = oof_calibrate(kind, s_val, yv, gv, args.folds)
    cal_rows = []
    for kind, p in oof.items():
        _, ece = calib_table(p, yv)
        cal_rows.append([kind, round(brier_score_loss(yv, p), 4), round(ece, 4)])
    print(pd.DataFrame(cal_rows, columns=["method", "Brier", "ECE"]).to_string(index=False))
    kind = min((k for k in oof if k != "raw"), key=lambda k: brier_score_loss(yv, oof[k]))
    print(f"Chosen method (lowest out-of-fold Brier): {kind}")

    # 5. threshold on out-of-fold calibrated val scores
    p_val = oof[kind]
    thr = pick_threshold(p_val, yv, args.target_fpr)
    opv = op_point(p_val, yv, thr)
    print(f"\nThreshold (calibrated scale) = {thr:.4f}  chosen so validation FPR <= {args.target_fpr:.0%}")
    print(f"  validation: recall={pct(opv['recall'])} FPR={pct(opv['fpr'])} precision={pct(opv['precision'])}")

    # 6. final calibrator on all of val, one evaluation on test
    cal = fit_calibrator(kind, s_val, yv)
    s_test = model.predict_proba(Xt[feats])[:, 1]
    p_test = apply_calibration(cal, s_test)
    opt = op_point(p_test, yt, thr)
    op_raw = op_point(s_test, yt, 0.5)
    lo, hi = wilson(opt["fp"], opt["fp"] + opt["tn"])

    print("\n=== Test (original grouped split, evaluated once) ===")
    out_rows = [["chosen: calibrated @ validation threshold", pct(opt["accuracy"]), pct(opt["recall"]),
                 pct(opt["fpr"]), pct(opt["precision"]), round(roc_auc_score(yt, s_test), 4),
                 round(brier_score_loss(yt, p_test), 4)],
                ["same model: raw score @ 0.5", pct(op_raw["accuracy"]), pct(op_raw["recall"]),
                 pct(op_raw["fpr"]), pct(op_raw["precision"]), round(roc_auc_score(yt, s_test), 4),
                 round(brier_score_loss(yt, s_test), 4)]]
    if os.path.exists(args.reference_model):
        try:
            ref = joblib.load(args.reference_model)
            ref_names = joblib.load(os.path.join(os.path.dirname(args.reference_model), "feature_names.pkl"))
            s_ref = ref.predict_proba(Xt[ref_names].fillna(0))[:, 1]
            o = op_point(s_ref, yt, 0.5)
            out_rows.append(["current deployed model: raw @ 0.5", pct(o["accuracy"]), pct(o["recall"]),
                             pct(o["fpr"]), pct(o["precision"]), round(roc_auc_score(yt, s_ref), 4),
                             round(brier_score_loss(yt, s_ref), 4)])
        except Exception as e:  # noqa: BLE001
            print(f"(reference model skipped: {e})")
    print(pd.DataFrame(out_rows, columns=["configuration", "accuracy", "recall", "FPR",
                                           "precision", "ROC-AUC", "Brier"]).to_string(index=False))
    print(f"Test FPR 95% CI for the chosen configuration: [{pct(lo)}, {pct(hi)}] "
          f"(n legitimate = {opt['fp'] + opt['tn']})")
    if brand_t is not None:
        m = (yt == 0) & brand_t
        k, n = int((p_test[m] >= thr).sum()), int(m.sum())
        print(f"Test legit rows with has_brand_kw=1 flagged: {k}/{n}"
              + (f" ({pct(k / n)})" if n else ""))

    tbl, ece = calib_table(p_test, yt)
    print(f"\nReliability on test (calibrated scores, ECE={ece:.4f}):")
    print(tbl.round(3).to_string(index=False))

    # 7. optional save (separate directory, existing model untouched)
    if args.save:
        os.makedirs(args.out, exist_ok=True)
        joblib.dump(model, os.path.join(args.out, "rf_model.pkl"))
        joblib.dump(feats, os.path.join(args.out, "feature_names.pkl"))
        with open(os.path.join(args.out, "calibration.json"), "w", encoding="utf-8") as fh:
            json.dump({"calibration": cal, "threshold": thr, "target_fpr": args.target_fpr}, fh)
        meta = {"created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "variant": chosen, "dropped_features": dict(variants).get(chosen, []),
                "calibration_method": kind, "threshold": thr, "target_fpr": args.target_fpr,
                "rows": {"fit": len(fit_idx), "val": len(val_idx), "test": len(te_idx)},
                "validation": opv, "test": opt, "seed": args.seed,
                "rule": "variant must beat baseline with bootstrap CI > 0; "
                        "threshold = lowest with validation FPR <= target"}
        with open(os.path.join(args.out, "calibration_metadata.json"), "w", encoding="utf-8") as fh:
            json.dump(meta, fh, indent=2)
        print(f"\nSaved to {args.out}/ (your existing ml/models/ is untouched)")

    print("\nRead before quoting any of this:")
    print(" * Calibrated probabilities reflect the TRAINING class balance, not real-world "
          "prevalence. 'P=0.92' is not a 92% chance a random URL is phishing.")
    print(" * Test here is the in-distribution grouped split. The fresh PhishTank/Tranco holdout "
          "is still the final check, using the saved threshold unchanged.")
    print(" * If you change the rules above after seeing these numbers, the test result is no "
          "longer an honest estimate.")


if __name__ == "__main__":
    main()
