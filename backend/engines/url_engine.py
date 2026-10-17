"""
Layer 1 - URL inference engine.

Wraps the trained Random Forest into a clean ``analyze_url(url) -> dict``
call returning a phishing probability plus the top contributing features
for explainability in the UI (PRD FR-02, FR-05).
"""

from __future__ import annotations

import json
import os
import threading
import time

import joblib
import numpy as np

from backend import config
from ml.features import FEATURE_NAMES, extract_features, extract_whois_features

# --------------------------------------------------------------------------
# Lazy, thread-safe model loading
# --------------------------------------------------------------------------

_lock = threading.Lock()
_model = None
_feature_names: list[str] | None = None
_metadata: dict = {}
_load_error: str | None = None


class ModelNotTrainedError(RuntimeError):
    """Raised when the RF model has not been trained yet."""


def load_model(force: bool = False):
    """Load the RF model + feature names once, then reuse.

    Raises ``ModelNotTrainedError`` with an actionable message if the
    artefacts are missing.
    """
    global _model, _feature_names, _metadata, _load_error

    with _lock:
        if _model is not None and not force:
            return _model

        if not os.path.exists(config.MODEL_PATH):
            _load_error = (
                "model not found at "
                f"{config.MODEL_PATH}. Train it first:\n"
                "  python -m ml.build_dataset\n"
                "  python -m ml.train"
            )
            raise ModelNotTrainedError(_load_error)

        _model = joblib.load(config.MODEL_PATH)

        if os.path.exists(config.FEATURE_NAMES_PATH):
            _feature_names = list(joblib.load(config.FEATURE_NAMES_PATH))
        else:
            _feature_names = list(FEATURE_NAMES)

        if os.path.exists(config.MODEL_METADATA_PATH):
            try:
                with open(config.MODEL_METADATA_PATH, "r", encoding="utf-8") as fh:
                    _metadata = json.load(fh)
            except Exception:
                _metadata = {}
        else:
            _metadata = {}

        _load_error = None
        return _model


def is_model_ready() -> bool:
    return os.path.exists(config.MODEL_PATH)


def model_info() -> dict:
    """Version / training metadata, surfaced in every API response."""
    if not _metadata:
        try:
            load_model()
        except ModelNotTrainedError:
            pass
    provenance = _metadata.get("dataset_provenance") or {}
    return {
        "model_version": _metadata.get("model_version", "untrained"),
        "trained_at": _metadata.get("trained_at"),
        "algorithm": _metadata.get("algorithm", "RandomForestClassifier"),
        "n_features": _metadata.get("n_features", len(FEATURE_NAMES)),
        "metrics": _metadata.get("metrics", {}),
        # Where the training URLs came from. A client cannot judge whether the
        # metrics above mean anything without this: 0.97 on real traffic and
        # 0.97 on a synthetic stand-in are very different claims.
        "dataset_provenance": provenance,
        "trained_on_real_data": provenance.get("mode") == "real",
    }


# --------------------------------------------------------------------------
# Whitelist (PRD risk mitigation: avoid false positives on top domains)
# --------------------------------------------------------------------------

_whitelist: set[str] | None = None


def _load_whitelist() -> set[str]:
    global _whitelist
    if _whitelist is not None:
        return _whitelist

    domains: set[str] = set()
    if os.path.exists(config.WHITELIST_FILE):
        try:
            with open(config.WHITELIST_FILE, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip().lower()
                    if line and not line.startswith("#"):
                        domains.add(line)
        except Exception:
            pass
    _whitelist = domains
    return domains


def is_whitelisted(url: str) -> bool:
    from urllib.parse import urlparse

    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        return False
    if not host:
        return False
    return any(host == d or host.endswith("." + d) for d in _load_whitelist())


# --------------------------------------------------------------------------
# Inference
# --------------------------------------------------------------------------

def _top_signals(features: dict, importances: np.ndarray,
                 names: list[str], top_n: int = 5) -> list[dict]:
    """Features that actually fired AND are unusual for a legitimate site.

    Ranking on model importance alone produces noise: a perfectly safe URL
    still has non-zero values for features like ``url_length``. Filtering by
    the legitimate median (recorded at training time) keeps only the values
    that genuinely look anomalous, which makes the UI explanations meaningful.
    """
    baselines = _metadata.get("feature_baselines", {}) or {}
    order = np.argsort(importances)[::-1]
    candidates: list[dict] = []

    for idx in order:
        name = names[idx]
        value = features.get(name, 0)
        if value in (0, 0.0, False):
            continue

        baseline = baselines.get(name) or {}
        legit_median = float(baseline.get("legit_median", 0.0))
        lift = float(baseline.get("lift", 1.0))

        # Skip values that are ordinary for a legitimate site.
        if float(value) <= legit_median:
            continue

        candidates.append({
            "feature": name,
            "value": int(value) if isinstance(value, int) else round(float(value), 4),
            "importance": round(float(importances[idx]), 6),
            "legit_median": round(legit_median, 4),
            "lift": round(lift, 3),
            "contribution": round(float(importances[idx]) * float(value), 6),
        })

    candidates.sort(key=lambda c: (c["importance"] * c["lift"]), reverse=True)
    return candidates[:top_n]


def analyze_url(url: str, include_features: bool = True,
                include_whois: bool = False) -> dict:
    """Score a URL with the ML engine.

    Returns:
        {
          "url_score": float,        # P_url in [0, 1]
          "features": dict,          # the 48 raw features
          "top_signals": list[dict], # top contributing signals
          "whitelisted": bool,
          "latency_ms": float,
          "error": str | None
        }
    """
    started = time.perf_counter()

    try:
        model = load_model()
    except ModelNotTrainedError as exc:
        return {
            "url_score": 0.0,
            "features": {},
            "top_signals": [],
            "whitelisted": False,
            "latency_ms": round((time.perf_counter() - started) * 1000, 2),
            "error": str(exc),
        }

    names = _feature_names or list(FEATURE_NAMES)

    features = extract_features(url)

    # Feed the model a DataFrame (not a bare array) so the feature names match
    # what it was fitted with - this also silences sklearn's
    # "X does not have valid feature names" warning.
    import pandas as pd

    vector = pd.DataFrame(
        [[float(features.get(n, 0)) for n in names]], columns=names)

    proba = model.predict_proba(vector)[0]
    phishing_score = float(proba[1]) if len(proba) > 1 else float(proba[0])

    # A whitelisted domain is authoritative: clamp the ML score hard.
    whitelisted = is_whitelisted(url)
    if whitelisted:
        phishing_score = min(phishing_score, 0.05)

    result = {
        "url_score": round(phishing_score, 4),
        "features": features if include_features else {},
        "top_signals": _top_signals(features, model.feature_importances_, names),
        "whitelisted": whitelisted,
        "latency_ms": round((time.perf_counter() - started) * 1000, 2),
        "error": None,
    }

    if include_whois:
        result["whois"] = extract_whois_features(url)

    return result


if __name__ == "__main__":
    for test_url in (
        "https://www.google.com",
        "http://paypal-verify-secure.xyz/login?account=confirm",
        "http://paypal.com.secure-login.tk/account/update",
        "http://203.0.113.45/paypal/login.php",
    ):
        out = analyze_url(test_url, include_features=False)
        print(f"{out['url_score']:.4f}  {test_url}")
        if out["error"]:
            print(f"          error: {out['error']}")
