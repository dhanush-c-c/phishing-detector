"""Layer 2 - behavioral signals, scoring, and host-comparison heuristics.

No browser is launched here: the Selenium layer is exercised through a fake
session dict, and the DOM-free helpers are tested directly.
"""

from __future__ import annotations

import pytest

from backend.engines import behavior_engine as be


@pytest.fixture(autouse=True)
def _offline_checks(monkeypatch):
    """Stub the header/TLS probes so the suite never touches the network."""
    # A site that *does* send a CSP header, so `csp_absent` stays False and
    # tests only see the signals they set up themselves.
    monkeypatch.setattr(be, "_check_csp_and_headers", lambda *a, **k: {
        "csp_absent": False, "server": "test", "status_code": 200,
        "final_url": "https://example.com", "redirect_hops": 0,
    })
    monkeypatch.setattr(be, "_check_certificate", lambda *a, **k: {
        "cert_age_suspicious": False, "cert_age_days": 30,
        "cert_issuer": "Test CA", "cert_valid": True, "has_https": True,
    })


# --------------------------------------------------------------------------
# Signal catalogue
# --------------------------------------------------------------------------

def test_twelve_signals_defined():
    """PRD section 5.3 specifies 12 behavioral signals."""
    assert len(be.SIGNAL_WEIGHTS) == 12


def test_signal_weights_sum_to_one():
    assert sum(be.SIGNAL_WEIGHTS.values()) == pytest.approx(1.0, abs=1e-9)


def test_every_signal_has_ui_metadata():
    assert set(be.SIGNAL_WEIGHTS) == set(be.SIGNAL_META)
    for name, meta in be.SIGNAL_META.items():
        assert meta.get("label"), f"{name} has no label"
        assert meta.get("severity") in {"low", "medium", "high", "very_high"}


# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------

def test_score_is_zero_with_no_signals():
    assert be.compute_behavior_score({}) == 0.0


def test_score_of_all_signals_is_capped_at_one():
    all_on = {name: True for name in be.SIGNAL_WEIGHTS}
    assert be.compute_behavior_score(all_on) == 1.0


@pytest.mark.parametrize("signal", list(be.SIGNAL_WEIGHTS))
def test_single_signal_scores_its_own_weight(signal):
    assert be.compute_behavior_score({signal: True}) == pytest.approx(
        be.SIGNAL_WEIGHTS[signal], abs=1e-9)


def test_score_ignores_non_boolean_values():
    """Only an explicit True counts - 1, "yes" and None must not score."""
    assert be.compute_behavior_score({"has_login_form": 1}) == 0.0
    assert be.compute_behavior_score({"has_login_form": "yes"}) == 0.0
    assert be.compute_behavior_score({"has_login_form": None}) == 0.0
    assert be.compute_behavior_score({"has_login_form": True}) > 0.0


def test_signal_breakdown_covers_every_signal():
    breakdown = be.signal_breakdown({"has_login_form": True})
    assert len(breakdown) == 12

    by_name = {row["signal"]: row for row in breakdown}
    assert by_name["has_login_form"]["triggered"] is True
    assert by_name["hidden_iframe"]["triggered"] is False
    assert all("weight" in row and "label" in row for row in breakdown)


# --------------------------------------------------------------------------
# Host comparison - these heuristics are what keep false positives down
# --------------------------------------------------------------------------

@pytest.mark.parametrize("host,expected", [
    ("www.example.com", "example.com"),
    ("a.b.c.example.com", "example.com"),
    ("example.com", "example.com"),
    ("example.co.uk", "co.uk"),          # documented naive-suffix limitation
])
def test_registrable(host, expected):
    assert be._registrable(host) == expected


def test_same_site_ignores_subdomains():
    assert be._same_site("www.example.com", "example.com")
    assert be._same_site("login.example.com", "cdn.example.com")
    assert not be._same_site("example.com", "example.org")
    assert not be._same_site("paypal.com", "paypal-verify.xyz")


def test_unknown_hosts_are_treated_as_related():
    """Missing data must not manufacture a phishing signal."""
    assert be._same_site("", "example.com")
    assert be._related_host("", "evil.example")
    assert be._related_form_action("example.com", "")


def test_known_cdn_hosts_are_related():
    assert be._related_host("github.com", "github.githubassets.com")
    assert be._related_host("example.com", "cdn.jsdelivr.net")
    assert be._related_host("example.com", "fonts.gstatic.com")
    assert be._related_host("example.com", "www.google-analytics.com")


def test_unrelated_hosts_are_not_related():
    assert not be._related_host("example.com", "totally-different.ru")
    assert not be._related_host("example.com", "evil-collector.top")


def test_form_actions_are_held_to_a_stricter_standard():
    """A CDN is fine for assets, but not as a credential sink."""
    assert be._related_form_action("example.com", "example.com")
    assert be._related_form_action("shop.example.com", "checkout.stripe.com")
    assert be._related_form_action("example.com", "login.microsoftonline.com")
    # A CDN that is acceptable for <script src> must not be accepted for a form.
    assert not be._related_form_action("example.com", "cdn.jsdelivr.net")
    assert not be._related_form_action("example.com", "evil-collector.top")


# --------------------------------------------------------------------------
# Merging a shared browser session
# --------------------------------------------------------------------------

def test_session_signals_are_merged(fake_session):
    session = fake_session(signals={
        "has_login_form": True, "hidden_iframe": True,
        "external_form_action": True, "title": "PayPal - Sign in",
    })
    result = be.analyze_behavior("https://example.com", session=session)

    assert result["has_login_form"] is True
    assert result["hidden_iframe"] is True
    assert result["browser_shared"] is True
    assert result["behavior_score"] == pytest.approx(
        be.SIGNAL_WEIGHTS["has_login_form"]
        + be.SIGNAL_WEIGHTS["hidden_iframe"]
        + be.SIGNAL_WEIGHTS["external_form_action"], abs=1e-9)


def test_session_does_not_open_a_browser(fake_session, monkeypatch):
    """Passing a session must bypass create_driver entirely."""
    def _boom(*_a, **_kw):
        raise AssertionError("create_driver must not be called for a session")

    monkeypatch.setattr(be, "create_driver", _boom)
    result = be.analyze_behavior(
        "https://example.com", session=fake_session(signals={}))
    assert result["browser_shared"] is True


def test_session_failure_marks_layer_unavailable(fake_session):
    session = fake_session(driver_started=False,
                           errors=["selenium unavailable: no chrome"])
    result = be.analyze_behavior("https://example.com", session=session)

    assert result["browser_skipped"] is True
    assert "selenium unavailable" in result["browser_error"]
    assert result["behavior_score"] == 0.0


def test_session_timeout_is_reported(fake_session):
    session = fake_session(timed_out=True, driver_started=True, screenshot=False)
    result = be.analyze_behavior("https://example.com", session=session)
    assert "timed out" in result["browser_error"]


def test_session_errors_are_surfaced(fake_session):
    session = fake_session(errors=["load: TimeoutException"])
    result = be.analyze_behavior("https://example.com", session=session)
    assert "load: TimeoutException" in result["error"]


def test_session_timings_are_attached(fake_session):
    result = be.analyze_behavior(
        "https://example.com", session=fake_session())
    assert result["browser_timings_ms"]["start_ms"] == 5000.0


def test_triggered_signals_list(fake_session):
    session = fake_session(signals={"has_login_form": True,
                                    "hidden_iframe": True,
                                    "title": "x"})
    result = be.analyze_behavior("https://example.com", session=session)
    assert set(result["triggered_signals"]) == {"has_login_form",
                                                "hidden_iframe"}


def test_skip_browser_short_circuits():
    result = be.analyze_behavior("https://example.com", skip_browser=True)
    assert result["browser_skipped"] is True
    assert result["behavior_score"] == 0.0
    assert "disabled" in result["browser_error"]


def test_behavior_always_returns_a_dict(monkeypatch):
    """PRD FR-03: partial results rather than an exception."""
    monkeypatch.setattr(be, "_check_csp_and_headers",
                        lambda *a, **k: {"header_error": "boom"})
    monkeypatch.setattr(be, "_check_certificate", lambda *a, **k: {})
    result = be.analyze_behavior("https://example.com", skip_browser=True)
    assert isinstance(result, dict)
    assert "behavior_score" in result
    assert "headers: boom" in result["error"]


# --------------------------------------------------------------------------
# E-01/E-02 - title brand impersonation (no false positive on brand mentions)
# --------------------------------------------------------------------------

def test_E01_incidental_brand_mention_is_not_impersonation():
    assert be._title_impersonates_brand(
        "Google announces new feature", "127.0.0.1:8000") is False


def test_E02_login_title_on_foreign_host_is_impersonation():
    assert be._title_impersonates_brand(
        "PayPal - Log in", "127.0.0.1:8000") is True


def test_title_brand_on_its_own_host_is_not_impersonation():
    assert be._title_impersonates_brand(
        "PayPal - Log in", "www.paypal.com") is False


def test_title_with_different_brand_in_host_is_impersonation():
    assert be._title_impersonates_brand(
        "Welcome to PayPal", "amazon-login.xyz") is True


def test_long_help_article_mentioning_brand_is_not_impersonation():
    assert be._title_impersonates_brand(
        "How to log in to your Google account safely", "support.example.com"
    ) is False
