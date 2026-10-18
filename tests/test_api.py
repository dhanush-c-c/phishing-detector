"""REST API contract - endpoints, validation, and PRD error codes.

Uses FastAPI's TestClient with the ML model and DNS lookup stubbed, so these
tests are hermetic and never launch a browser.
"""

from __future__ import annotations

import pytest

from backend import app as app_module
from backend import config


# --------------------------------------------------------------------------
# System endpoints
# --------------------------------------------------------------------------

def test_health(api_client):
    response = api_client.get("/health")
    assert response.status_code == 200

    body = response.json()
    assert body["status"] == "ok"
    assert "model_ready" in body
    assert "visual_reference_db" in body
    assert "whitelist_entries" in body


def test_model_endpoint(api_client):
    response = api_client.get("/api/v1/model")
    assert response.status_code == 200
    body = response.json()
    assert body["model_ready"] is True
    assert "reference_brands" in body


# --------------------------------------------------------------------------
# Dataset provenance
#
# The accuracy number is meaningless without knowing what it was measured on.
# These pin the two branches: real data must be reported as such, and a
# missing/unknown provenance block must not be silently reported as "real".
# --------------------------------------------------------------------------

def _with_metadata(monkeypatch, metadata):
    from backend.engines import url_engine

    monkeypatch.setattr(url_engine, "_metadata", metadata)
    return url_engine.model_info()


def test_model_info_flags_real_data(monkeypatch):
    info = _with_metadata(monkeypatch, {
        "model_version": "rf-v1.0",
        "metrics": {"accuracy": 0.9703},
        "dataset_provenance": {
            "mode": "real",
            "legitimate": {"source_file": "top-1m.csv"},
            "phishing": {"unique_urls": 746289},
        },
    })
    assert info["trained_on_real_data"] is True
    assert info["dataset_provenance"]["mode"] == "real"
    assert info["dataset_provenance"]["phishing"]["unique_urls"] == 746289


def test_model_info_flags_synthetic_data(monkeypatch):
    info = _with_metadata(monkeypatch, {
        "model_version": "rf-v1.0",
        "dataset_provenance": {"mode": "synthetic"},
    })
    assert info["trained_on_real_data"] is False


def test_model_info_without_provenance_is_not_real(monkeypatch):
    """An older model with no sidecar must not be advertised as real data."""
    info = _with_metadata(monkeypatch, {"model_version": "rf-v1.0"})
    assert info["trained_on_real_data"] is False
    assert info["dataset_provenance"] == {}


def test_signals_endpoint_lists_twelve_signals(api_client):
    response = api_client.get("/api/v1/signals")
    assert response.status_code == 200

    body = response.json()
    assert len(body["signals"]) == 12
    assert body["total_weight"] == pytest.approx(1.0, abs=1e-6)
    assert all(s["label"] and s["weight"] > 0 for s in body["signals"])


# --------------------------------------------------------------------------
# POST /api/v1/analyze
# --------------------------------------------------------------------------

def test_analyze_happy_path(api_client):
    response = api_client.post("/api/v1/analyze",
                               json={"url": "https://example.com"})
    assert response.status_code == 200

    body = response.json()
    assert body["url"] == "https://example.com"
    assert body["verdict"] in {"legitimate", "suspicious",
                               "likely_phishing", "phishing"}
    assert body["dns_resolved"] is True


@pytest.mark.parametrize("url", [
    "",
    "   ",
    "not-a-url",
    "http://",
    "https://",
    "ftp://example.com",
])
def test_invalid_urls_return_400(api_client, url):
    response = api_client.post("/api/v1/analyze", json={"url": url})
    assert response.status_code == 400
    assert response.json()["detail"]["error_code"] == "INVALID_URL"


def test_missing_url_field_is_rejected(api_client):
    response = api_client.post("/api/v1/analyze", json={})
    assert response.status_code == 422


def test_scheme_is_added_when_missing(api_client):
    response = api_client.post("/api/v1/analyze", json={"url": "example.com"})
    assert response.status_code == 200
    assert response.json()["url"] == "https://example.com"


def test_whitespace_inside_url_is_rejected(api_client):
    response = api_client.post(
        "/api/v1/analyze", json={"url": "https://exa mple.com"})
    assert response.status_code == 400


def test_model_not_trained_returns_500(api_client, monkeypatch):
    monkeypatch.setattr(app_module, "is_model_ready", lambda: False)
    response = api_client.post("/api/v1/analyze",
                               json={"url": "https://example.com"})

    assert response.status_code == 500
    assert response.json()["detail"]["error_code"] == "ANALYSIS_FAILED"


def test_unresolvable_domain_degrades_instead_of_failing(api_client,
                                                         monkeypatch):
    """A dead domain is analysed structurally rather than refused (default)."""
    monkeypatch.setattr(app_module, "check_domain_resolves", lambda url: False)
    monkeypatch.setattr(config, "STRICT_DNS", False)

    response = api_client.post("/api/v1/analyze",
                               json={"url": "https://does-not-exist.test"})
    assert response.status_code == 200

    body = response.json()
    assert body["dns_resolved"] is False
    assert "dns" in body["layer_errors"]


def test_unresolvable_domain_returns_422_in_strict_mode(api_client,
                                                        monkeypatch):
    """PRD error code UNRESOLVABLE_DOMAIN, opt-in via PD_STRICT_DNS."""
    monkeypatch.setattr(config, "STRICT_DNS", True)

    def _strict(url):
        raise app_module.ApiError(
            422, "UNRESOLVABLE_DOMAIN", "DNS resolution failed")

    monkeypatch.setattr(app_module, "check_domain_resolves", _strict)

    response = api_client.post("/api/v1/analyze",
                               json={"url": "https://does-not-exist.test"})
    assert response.status_code == 422
    assert response.json()["detail"]["error_code"] == "UNRESOLVABLE_DOMAIN"


def _real_pipeline_client(monkeypatch, resolver):
    """A TestClient that uses the REAL fusion pipeline (app.analyze unstubbed).

    The resolver is injected so ``backend.security.validate_target`` really
    runs, and the three browser entry points are replaced with spies that raise,
    so the test fails loudly if a DNS failure ever lets a browser layer run.
    """
    from fastapi.testclient import TestClient

    from backend import fusion
    from backend import security

    calls = {"browser_session": 0, "analyze_behavior": 0, "analyze_visual": 0}

    def _spy(name):
        def _boom(*args, **kwargs):
            calls[name] += 1
            raise AssertionError(f"{name} must not run for an unresolved host")
        return _boom

    monkeypatch.setattr(security.socket, "getaddrinfo", resolver)
    monkeypatch.setattr(app_module, "is_model_ready", lambda: True)
    monkeypatch.setattr(fusion, "run_browser_session", _spy("browser_session"))
    monkeypatch.setattr(fusion, "analyze_behavior", _spy("analyze_behavior"))
    monkeypatch.setattr(fusion, "analyze_visual", _spy("analyze_visual"))
    return TestClient(app_module.app), calls


def test_dns_failure_is_url_only_and_never_starts_the_browser(monkeypatch):
    """gaierror at validation -> HTTP 200, ML-only, and no browser layer runs."""
    import socket

    def _nxdomain(host, port, *args, **kwargs):
        raise socket.gaierror(-2, "Name or service not known")

    monkeypatch.setattr(config, "STRICT_DNS", False)
    client, calls = _real_pipeline_client(monkeypatch, _nxdomain)

    response = client.post(
        "/api/v1/analyze",
        json={"url": "http://this-host-does-not-resolve.invalid/"})

    assert response.status_code == 200
    body = response.json()
    assert body["dns_resolved"] is False
    assert body["layers_used"] == 1
    assert body["layers_available"] == {
        "url": True, "behavior": False, "visual": False}
    assert "dns" in body["layer_errors"]
    assert calls == {"browser_session": 0, "analyze_behavior": 0,
                     "analyze_visual": 0}


def test_private_address_at_validation_returns_422(monkeypatch):
    """A resolver answering a private IP at validation is refused (HTTP 422).

    This is the submit-time check only. It cannot see a TOCTOU change where the
    validation lookup returns a public IP and the browser's later lookup returns
    a private one; DNS rebinding in that window is covered only by the
    network-layer egress rules (S-12), not by this function.
    """
    import socket

    def _private(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
                 ("10.0.0.5", port or 443))]

    client, calls = _real_pipeline_client(monkeypatch, _private)

    response = client.post(
        "/api/v1/analyze", json={"url": "http://internal.example.com/"})

    assert response.status_code == 422
    assert response.json()["detail"]["error_code"] == "BLOCKED_ADDRESS"
    assert calls == {"browser_session": 0, "analyze_behavior": 0,
                     "analyze_visual": 0}


def test_analyze_options_are_validated(api_client):
    response = api_client.post("/api/v1/analyze", json={
        "url": "https://example.com",
        "options": {"timeout": 9999},
    })
    assert response.status_code == 422


# --------------------------------------------------------------------------
# POST /api/v1/analyze/batch
# --------------------------------------------------------------------------

def test_batch_happy_path(api_client):
    response = api_client.post("/api/v1/analyze/batch",
                               json={"urls": ["https://a.com", "https://b.com"]})
    assert response.status_code == 200

    body = response.json()
    assert body["count"] == 2
    assert len(body["results"]) == 2


def test_batch_over_limit_returns_429(api_client):
    """PRD 429 RATE_LIMIT_EXCEEDED - not a pydantic 422."""
    urls = [f"https://example{i}.com"
            for i in range(config.MAX_BATCH_SIZE + 1)]

    response = api_client.post("/api/v1/analyze/batch", json={"urls": urls})
    assert response.status_code == 429
    assert response.json()["detail"]["error_code"] == "RATE_LIMIT_EXCEEDED"


def test_batch_at_limit_is_accepted(api_client):
    urls = [f"https://example{i}.com" for i in range(config.MAX_BATCH_SIZE)]
    response = api_client.post("/api/v1/analyze/batch", json={"urls": urls})
    assert response.status_code == 200
    assert response.json()["count"] == config.MAX_BATCH_SIZE


def test_empty_batch_is_rejected(api_client):
    response = api_client.post("/api/v1/analyze/batch", json={"urls": []})
    assert response.status_code == 422


def test_batch_validates_every_url(api_client):
    response = api_client.post("/api/v1/analyze/batch",
                               json={"urls": ["https://ok.com", "not a url"]})
    assert response.status_code == 400
    assert response.json()["detail"]["error_code"] == "INVALID_URL"


# --------------------------------------------------------------------------
# URL normalisation helper
# --------------------------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("example.com", "https://example.com"),
    ("  example.com  ", "https://example.com"),
    ("http://example.com", "http://example.com"),
    ("HTTPS://Example.com", "HTTPS://Example.com"),
])
def test_normalise_url(raw, expected):
    assert app_module.normalise_url(raw) == expected


@pytest.mark.parametrize("raw", ["", "   ", "nodot", "http://", "//x"])
def test_normalise_url_rejects_garbage(raw):
    with pytest.raises(app_module.ApiError) as exc:
        app_module.normalise_url(raw)
    assert exc.value.detail["error_code"] == "INVALID_URL"
