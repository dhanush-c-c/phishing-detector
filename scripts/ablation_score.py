"""
ablation_score.py - offline scoring for the three-layer ablation.

Reads the artifacts written by scripts/ablation_collect.py and computes, with no
network access, the URL-layer, behavior and visual scores per URL, then ROC-AUC
(with bootstrap CIs) for the three frozen configurations:

  A. URL only
  B. URL + behavior        (weights renormalised over the available layers)
  C. URL + behavior + visual (full fusion; weights 0.40 / 0.40 / 0.20)

Fusion weights and the URL threshold (0.7143) are read from the frozen config and
are not tuned here. Behavior scoring is a pure function of the stored signals
(compute_behavior_score); visual scoring runs on the stored screenshot (no
re-fetch).

Run from the project root:
    python -m scripts.ablation_score
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.metrics import roc_auc_score  # noqa: E402

from backend import config  # noqa: E402
from backend.engines.behavior_engine import compute_behavior_score  # noqa: E402
from backend.engines.visual_engine import compute_visual_score  # noqa: E402
from backend.fusion import _resolve_visual_score  # noqa: E402
from ml import calibrated_scorer  # noqa: E402

THRESHOLD = 0.7143


def _fuse(scores: dict, avail: dict) -> float:
    eff = {k: config.WEIGHTS[k] for k, ok in avail.items() if ok}
    tot = sum(eff.values())
    if tot <= 0:
        return 0.0
    return round(min(max(sum(config.WEIGHTS[k] * scores[k] for k in eff) / tot,
                         0.0), 1.0), 4)


def load_rows(out_dir: str) -> list[dict]:
    sample = pd.read_csv(os.path.join(out_dir, "sample.csv"))
    rows = []
    for _, r in sample.iterrows():
        i = int(r["index"])
        sess = os.path.join(out_dir, "sessions", f"{i}.json")
        if not os.path.exists(sess):
            continue
        rec = json.load(open(sess, encoding="utf-8"))
        if not rec.get("done"):
            continue
        rows.append(rec)
    return rows


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out-dir", default=os.path.join("data", "eval", "ablation"))
    ap.add_argument("--result", default=os.path.join("docs", "ablation_result.json"))
    ap.add_argument("--bootstrap", type=int, default=10000)
    ap.add_argument("--seed", type=int, default=5)
    args = ap.parse_args()

    rows = load_rows(args.out_dir)
    if not rows:
        raise SystemExit("no collected rows found")

    y, a_list, b_list, c_list = [], [], [], []
    n_vis = n_browser = 0
    for rec in rows:
        url = rec["url"]
        merged = dict(rec.get("header_signals") or {})
        merged.update(rec.get("browser_signals") or {})
        avail_b = bool(rec.get("browser_signals"))
        shot = rec.get("screenshot_path")

        p_url = calibrated_scorer.score(url)["url_score"]
        p_beh = compute_behavior_score(merged)

        p_vis = 0.0
        avail_v = False
        if rec.get("screenshot") and shot and os.path.exists(shot):
            vr = compute_visual_score(shot)
            p_vis, _note = _resolve_visual_score(url, vr)
            avail_v = vr.get("status") == "ok"
        if avail_v:
            n_vis += 1
        if avail_b:
            n_browser += 1

        avail = {"url": True, "behavior": avail_b, "visual": avail_v}
        scores = {"url": p_url, "behavior": p_beh, "visual": p_vis}
        a_list.append(round(p_url, 4))
        b_list.append(_fuse(scores, {"url": True, "behavior": avail_b,
                                     "visual": False}))
        c_list.append(_fuse(scores, avail))
        y.append(int(rec["label"]))

    y = np.asarray(y)
    A, B, C = map(np.asarray, (a_list, b_list, c_list))

    def auc_ci(scores, rng):
        idx = np.arange(len(y))
        vals = []
        for _ in range(args.bootstrap):
            s = rng.choice(idx, size=len(idx), replace=True)
            if len(np.unique(y[s])) < 2:
                continue
            vals.append(roc_auc_score(y[s], scores[s]))
        return [round(float(np.percentile(vals, 2.5)), 4),
                round(float(np.percentile(vals, 97.5)), 4)]

    rng = np.random.default_rng(args.seed)
    ci_A, ci_B, ci_C = auc_ci(A, rng), auc_ci(B, rng), auc_ci(C, rng)

    # Paired bootstrap for B-A and C-A.
    idx = np.arange(len(y))
    diffs_ba, diffs_ca = [], []
    r2 = np.random.default_rng(args.seed)
    for _ in range(args.bootstrap):
        s = r2.choice(idx, size=len(idx), replace=True)
        if len(np.unique(y[s])) < 2:
            continue
        diffs_ba.append(roc_auc_score(y[s], B[s]) - roc_auc_score(y[s], A[s]))
        diffs_ca.append(roc_auc_score(y[s], C[s]) - roc_auc_score(y[s], A[s]))
    diffs_ba, diffs_ca = np.asarray(diffs_ba), np.asarray(diffs_ca)

    def desc(scores, thr):
        pred = scores >= thr
        pos, neg = y == 1, y == 0
        recall = float((pred[pos]).mean()) if pos.any() else 0.0
        fpr = float((pred[neg]).mean()) if neg.any() else 0.0
        return round(recall, 4), round(fpr, 4)

    # 0.7143 is the calibrated URL-layer operating point and is only meaningful for
    # the URL-only score. The fused B/C scores live on a different scale (weighted
    # average of layer scores), so they are reported at the app's fusion alert
    # boundary instead - the first VERDICT_BANDS edge ("proceed with caution").
    fusion_alert = config.VERDICT_BANDS[0][0]

    out = {
        "configs": ["url_only", "url+behavior", "url+behavior+visual"],
        "n": len(y), "n_phish": int((y == 1).sum()), "n_legit": int((y == 0).sum()),
        "n_with_browser_signals": n_browser, "n_with_visual": n_vis,
        "weights": config.WEIGHTS, "url_threshold": THRESHOLD,
        "roc_auc": {
            "url_only": round(float(roc_auc_score(y, A)), 4),
            "url+behavior": round(float(roc_auc_score(y, B)), 4),
            "url+behavior+visual": round(float(roc_auc_score(y, C)), 4),
        },
        "roc_auc_ci95": {"url_only": ci_A, "url+behavior": ci_B,
                         "url+behavior+visual": ci_C},
        "paired_diff_vs_url_only": {
            "url+behavior": {
                "mean": round(float(diffs_ba.mean()), 4),
                "ci95": [round(float(np.percentile(diffs_ba, 2.5)), 4),
                         round(float(np.percentile(diffs_ba, 97.5)), 4)],
                "p_gt_0": round(float((diffs_ba > 0).mean()), 4)},
            "url+behavior+visual": {
                "mean": round(float(diffs_ca.mean()), 4),
                "ci95": [round(float(np.percentile(diffs_ca, 2.5)), 4),
                         round(float(np.percentile(diffs_ca, 97.5)), 4)],
                "p_gt_0": round(float((diffs_ca > 0).mean()), 4)},
        },
        "descriptive_at_threshold": {
            "url_only": {"threshold": THRESHOLD, "recall": desc(A, THRESHOLD)[0],
                         "fpr": desc(A, THRESHOLD)[1]},
            "url+behavior": {"threshold": fusion_alert,
                             "recall": desc(B, fusion_alert)[0],
                             "fpr": desc(B, fusion_alert)[1]},
            "url+behavior+visual": {"threshold": fusion_alert,
                                    "recall": desc(C, fusion_alert)[0],
                                    "fpr": desc(C, fusion_alert)[1]},
            "note": ("0.7143 is the calibrated URL-layer operating point (URL-only "
                     "score only). Fused B/C scores are a different scale, so they "
                     "use the fusion alert boundary (VERDICT_BANDS first edge)."),
        },
        "seed": args.seed, "bootstrap_iters": args.bootstrap,
    }

    os.makedirs(os.path.dirname(os.path.abspath(args.result)), exist_ok=True)
    with open(args.result, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
    print(json.dumps(out, indent=2))
    print(f"\nwrote {args.result}")


if __name__ == "__main__":
    main()
