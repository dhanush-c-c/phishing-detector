"""Shared fixtures for the phishing-detector test suite.

The suite is designed to run fully offline and **without launching Chrome**.
Anything that would touch the network or a browser is replaced with a stub, so
`pytest` is fast and safe in CI.
"""

from __future__ import annotations

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from backend import config  # noqa: E402


@pytest.fixture
def fake_session():
    """Factory for a browser-session dict shaped like run_browser_session()."""
    def _make(**overrides):
        session = {
            "signals": {},
            "screenshot": False,
            "screenshot_path": None,
            "errors": [],
            "timings": {
                "start_ms": 5000.0,
                "load_ms": 800.0,
                "settle_ms": 2000.0,
                "signals_ms": 150.0,
                "screenshot_ms": 90.0,
                "total_ms": 8100.0,
            },
            "driver_started": True,
            "timed_out": False,
            "load_error": None,
        }
        session.update(overrides)
        return session

    return _make


@pytest.fixture
def reference_dir(tmp_path, monkeypatch):
    """A tiny reference-screenshot database built from synthetic images.

    ``branda`` and ``brandb`` have distinctive, stable layouts; ``noise`` is
    random texture that should not match anything.
    """
    import cv2
    import numpy as np

    ref = tmp_path / "reference"
    ref.mkdir()

    base = np.full((480, 640, 3), 240, dtype=np.uint8)
    cv2.rectangle(base, (60, 60), (580, 160), (30, 30, 200), -1)
    cv2.circle(base, (320, 320), 90, (10, 10, 10), -1)
    cv2.putText(base, "BRANDA", (170, 440), cv2.FONT_HERSHEY_SIMPLEX, 1.8,
                (0, 0, 0), 4)
    cv2.imwrite(str(ref / "branda.png"), base)

    other = np.full((480, 640, 3), 235, dtype=np.uint8)
    cv2.rectangle(other, (40, 200), (600, 300), (120, 60, 20), -1)
    for i in range(6):
        cv2.line(other, (60, 340 + i * 14), (580, 340 + i * 14),
                 (80, 80, 80), 2)
    cv2.imwrite(str(ref / "brandb.png"), other)

    rng = np.random.default_rng(7)
    cv2.imwrite(str(ref / "noise.png"),
                rng.integers(0, 255, (480, 640, 3), dtype=np.uint8))

    cache = tmp_path / "cache"
    cache.mkdir()

    monkeypatch.setattr(config, "REFERENCE_DIR", str(ref))
    monkeypatch.setattr(config, "CACHE_DIR", str(cache))
    return str(ref)


@pytest.fixture
def make_png(tmp_path):
    """Write a synthetic 640x480 PNG and return its path."""
    import cv2
    import numpy as np

    counter = {"n": 0}

    def _make(fill=240, marks=True, name=None):
        counter["n"] += 1
        img = np.full((480, 640, 3), fill, dtype=np.uint8)
        if marks:
            cv2.rectangle(img, (60, 60), (580, 160), (30, 30, 200), -1)
            cv2.circle(img, (320, 320), 90, (10, 10, 10), -1)
            cv2.putText(img, "BRANDA", (170, 440), cv2.FONT_HERSHEY_SIMPLEX,
                        1.8, (0, 0, 0), 4)
        path = tmp_path / (name or f"img{counter['n']}.png")
        cv2.imwrite(str(path), img)
        return str(path)

    return _make


@pytest.fixture
def api_client(monkeypatch):
    """FastAPI TestClient with the ML model faked and DNS forced to a public IP.

    Keeps the API tests hermetic, but - importantly - it does **not** stub the
    SSRF gate away. It stubs the resolver so ``validate_target`` really runs and
    returns a globally-routable address. Stubbing ``check_domain_resolves``
    itself would hide bugs in the check, so the resolver below injects a public
    IPv4 (93.184.216.34, example.com) for every lookup.
    """
    import socket

    from fastapi.testclient import TestClient

    from backend import app as app_module
    from backend import security

    def _public_resolver(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
                 ("93.184.216.34", port or 443))]

    monkeypatch.setattr(security.socket, "getaddrinfo", _public_resolver)
    monkeypatch.setattr(app_module, "is_model_ready", lambda: True)

    def _fake_analyze(url, options=None):
        options = options or {}
        return {
            "url": url,
            "verdict": "legitimate",
            "verdict_label": "Safe to visit",
            "color": "green",
            "confidence": 0.05,
            "confidence_pct": "95% Legitimate",
            "confidence_label": "95% Legitimate",
            "scores": {"url_score": 0.05, "behavior_score": 0.0,
                       "visual_score": 0.0, "visual_raw_score": 0.0},
            "visual_note": "",
            "weights": dict(config.WEIGHTS),
            "effective_weights": dict(config.WEIGHTS),
            "layers_available": {"url": True, "behavior": True, "visual": True},
            "layer_errors": {},
            "url_signals": [],
            "url_features": {},
            "behavioral_signals": [],
            "behavioral_raw": {},
            "visual_match": {"status": "ok", "matched_brand": None,
                             "reference_count": 0, "matches": []},
            "explanations": ["URL structure shows no anomalous patterns"],
            "whitelisted": False,
            "model": {"version": "test"},
            "analyzed_at": "2026-01-01T00:00:00+00:00",
            "latency_ms": 1.0,
        }

    monkeypatch.setattr(app_module, "analyze", _fake_analyze)
    return TestClient(app_module.app)
