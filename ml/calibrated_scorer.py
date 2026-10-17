"""
Calibration-aware URL scorer for external holdout evaluation.

Loads the artifacts written by ``python -m ml.calibrate_and_select --save``
(the fit-subset model, its feature names, and isotonic calibration) and returns
a calibrated phishing probability. This is a thin, non-invasive adapter: it does
not touch the production model in ``ml/models/`` or the fusion verdict bands.

Mirrors production behaviour by also applying the URL engine's whitelist clamp,
so the external false-positive rate is comparable to the earlier run.

Use with eval_url_layer.py:
    --scorer ml.calibrated_scorer:score --threshold 0.7143
"""

from __future__ import annotations

import json
import os

import joblib
import pandas as pd

from ml.calibrate_and_select import apply_calibration
from ml.features import extract_features

MODEL_DIR = os.path.join("ml", "models_calibrated")
_CACHE: dict = {}


def _load() -> dict:
    if _CACHE:
        return _CACHE
    model = joblib.load(os.path.join(MODEL_DIR, "rf_model.pkl"))
    names = list(joblib.load(os.path.join(MODEL_DIR, "feature_names.pkl")))
    with open(os.path.join(MODEL_DIR, "calibration.json"), encoding="utf-8") as fh:
        cal = json.load(fh)["calibration"]
    _CACHE.update(model=model, names=names, cal=cal)
    return _CACHE


def score(url: str) -> dict:
    """Return {url_score (calibrated), raw_score} for one URL."""
    c = _load()
    feats = extract_features(url)
    X = pd.DataFrame(
        [[float(feats.get(n, 0)) for n in c["names"]]], columns=c["names"])
    raw = float(c["model"].predict_proba(X)[0][1])
    calibrated = float(apply_calibration(c["cal"], [raw])[0])

    try:
        from backend.engines.url_engine import is_whitelisted

        if is_whitelisted(url):
            calibrated = min(calibrated, 0.05)
    except Exception:
        pass

    return {"url_score": round(calibrated, 4), "raw_score": round(raw, 4)}
