"""Fusion engine - verdict bands, weight maths, and brand-ownership logic.

The three layer functions are replaced with stubs so the fusion maths can be
asserted exactly, with no network, browser, or model involved.
"""

from __future__ import annotations

import pytest

from backend import config, fusion
from backend.engines.visual_engine import BRANDS


# --------------------------------------------------------------------------
# Layer stubs
# --------------------------------------------------------------------------

def stub_layers(monkeypatch, *, url_score=0.0, behavior_score=0.0,
                visual_score=0.0, matched_brand=None,
                behavior_ok=True, visual_ok=True, url_ok=True):
    """Replace all three layers with deterministic stubs."""
    def _url(u, include_features=True, include_whois=False):
        out = {"url_score": url_score, "features": {}, "top_signals": [],
               "whitelisted": False, "latency_ms": 1.0}
        if not url_ok:
            out["error"] = "model unavailable"
        return out

    def _session(*_a, **_kw):
        # A session that started cleanly and captured a screenshot - i.e. both
        # browser layers are usable unless a test says otherwise.
        return {"signals": {}, "screenshot": True, "errors": [],
                "timings": {}, "driver_started": True, "timed_out": False,
                "load_error": None}

    def _behavior(u, timeout=None, session=None):
        out = {"behavior_score": behavior_score, "triggered_signals": [],
               "latency_ms": 1.0}
        if not behavior_ok:
            out["browser_error"] = "selenium unavailable"
        return out

    def _visual(u, keep_screenshot=False, timeout=None, session=None):
        return {"visual_score": visual_score, "matched_brand": matched_brand,
                "status": "ok" if visual_ok else "capture_failed",
                "matches": [], "reference_count": 0}

    monkeypatch.setattr(fusion, "analyze_url", _url)
    monkeypatch.setattr(fusion, "run_browser_session", _session)
    monkeypatch.setattr(fusion, "analyze_behavior", _behavior)
    monkeypatch.setattr(fusion, "analyze_visual", _visual)


# --------------------------------------------------------------------------
# Verdict bands (PRD section 5.5)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("score,expected", [
    (0.00, "legitimate"),
    (0.15, "legitimate"),
    (0.30, "legitimate"),          # upper bound is inclusive
    (0.3001, "suspicious"),
    (0.40, "suspicious"),
    (0.55, "suspicious"),
    (0.5501, "likely_phishing"),
    (0.65, "likely_phishing"),
    (0.75, "likely_phishing"),
    (0.7501, "phishing"),
    (0.90, "phishing"),
    (1.00, "phishing"),
])
def test_verdict_bands(score, expected):
    assert fusion.verdict_for(score)["verdict"] == expected


def test_verdict_includes_label_and_colour():
    band = fusion.verdict_for(0.9)
    assert band["verdict_label"] == "Do not visit"
    assert band["color"] == "red"


def test_bands_cover_the_whole_unit_interval():
    """No score may fall through the band table."""
    for i in range(0, 101):
        assert fusion.verdict_for(i / 100)["verdict"] in {
            "legitimate", "suspicious", "likely_phishing", "phishing"}


def test_verdict_label_lookup():
    assert fusion.verdict_label_for("phishing") == "Do not visit"


# --------------------------------------------------------------------------
# The safe/legitimate band edge is the system's false-alarm boundary, so it
# must be operator-tunable without a code change (PD_SAFE_THRESHOLD).
# --------------------------------------------------------------------------

def test_default_safe_threshold_is_the_prd_value():
    """The PRD fixes the first edge at 0.30; a silent change would be a bug."""
    assert config.VERDICT_BANDS[0][0] == pytest.approx(0.30)


def test_fusion_reads_the_band_table_rather_than_hardcoding(monkeypatch):
    """verdict_for must follow config, not a baked-in 0.30.

    Raising the safe-band ceiling is deliberately more permissive: a score of
    0.35 becomes "legitimate" rather than "suspicious", which is what lowers
    the false-alarm rate.
    """
    original = list(config.VERDICT_BANDS)
    tightened = [(0.40, "legitimate", "Safe to visit", "green")] + original[1:]
    monkeypatch.setattr(config, "VERDICT_BANDS", tightened)

    # Same score, different verdict - proof the table is read, not hardcoded.
    assert fusion.verdict_for(0.35)["verdict"] == "legitimate"
    assert fusion.verdict_for(0.40)["verdict"] == "legitimate"
    assert fusion.verdict_for(0.4001)["verdict"] == "suspicious"
    assert fusion.verdict_for(0.05)["verdict"] == "legitimate"

    # Restore the PRD table and the same score flips back to suspicious.
    monkeypatch.setattr(config, "VERDICT_BANDS", original)
    assert fusion.verdict_for(0.35)["verdict"] == "suspicious"


def test_safe_threshold_env_var_moves_the_edge(monkeypatch):
    """PD_SAFE_THRESHOLD=0.40 must rebuild the band table at import time."""
    import importlib

    monkeypatch.setenv("PD_SAFE_THRESHOLD", "0.40")
    try:
        reloaded = importlib.reload(config)
        assert reloaded.VERDICT_BANDS[0][0] == pytest.approx(0.40)
        # The remaining PRD edges are untouched.
        assert [b[0] for b in reloaded.VERDICT_BANDS[1:]] == [0.55, 0.75, 1.00]
    finally:
        monkeypatch.delenv("PD_SAFE_THRESHOLD", raising=False)
        importlib.reload(config)

    assert config.VERDICT_BANDS[0][0] == pytest.approx(0.30)
    assert fusion.verdict_label_for("nonsense") == ""


def test_confidence_text_phrasing():
    assert "95%" in fusion._confidence_text(0.05, "legitimate")
    assert "Legitimate" in fusion._confidence_text(0.05, "legitimate")
    assert fusion._confidence_text(0.9, "phishing").startswith("90%")


# --------------------------------------------------------------------------
# Weighted fusion - the PRD formula
# --------------------------------------------------------------------------

def test_weights_match_the_prd(monkeypatch):
    assert config.WEIGHTS == {"url": 0.40, "behavior": 0.40, "visual": 0.20}


def test_url_layer_contributes_40_percent(monkeypatch):
    stub_layers(monkeypatch, url_score=1.0)
    result = fusion.analyze("https://example.com")
    assert result["confidence"] == pytest.approx(0.40, abs=1e-4)
    assert result["scores"]["url_score"] == 1.0


def test_behavior_layer_contributes_40_percent(monkeypatch):
    stub_layers(monkeypatch, behavior_score=1.0)
    result = fusion.analyze("https://example.com")
    assert result["confidence"] == pytest.approx(0.40, abs=1e-4)


def test_visual_layer_contributes_20_percent(monkeypatch):
    stub_layers(monkeypatch, visual_score=1.0)
    result = fusion.analyze("https://example.com")
    assert result["confidence"] == pytest.approx(0.20, abs=1e-4)


def test_all_layers_maxed_gives_one(monkeypatch):
    stub_layers(monkeypatch, url_score=1.0, behavior_score=1.0,
                visual_score=1.0)
    assert fusion.analyze("https://example.com")["confidence"] == 1.0


def test_confidence_is_clamped_to_unit_interval(monkeypatch):
    stub_layers(monkeypatch, url_score=1.0, behavior_score=1.0,
                visual_score=1.0)
    result = fusion.analyze("https://example.com")
    assert 0.0 <= result["confidence"] <= 1.0


# --------------------------------------------------------------------------
# Graceful degradation / weight renormalisation
# --------------------------------------------------------------------------

def test_missing_behavior_weight_is_redistributed(monkeypatch):
    """PRD: a failed layer must not silently drag the score toward zero."""
    stub_layers(monkeypatch, url_score=1.0, behavior_ok=False)
    result = fusion.analyze("https://example.com")

    # url 0.40 + visual 0.20 = 0.60 -> url gets 0.40/0.60 of the total
    assert result["effective_weights"]["url"] == pytest.approx(0.6667, abs=1e-3)
    assert "behavior" not in result["effective_weights"]
    assert result["confidence"] == pytest.approx(0.6667, abs=1e-3)
    assert result["layers_available"]["behavior"] is False
    assert "behavior" in result["layer_errors"]


def test_missing_visual_weight_is_redistributed(monkeypatch):
    stub_layers(monkeypatch, url_score=1.0, visual_ok=False)
    result = fusion.analyze("https://example.com")
    assert result["effective_weights"]["url"] == pytest.approx(0.5, abs=1e-3)
    assert result["effective_weights"]["behavior"] == pytest.approx(0.5, abs=1e-3)
    assert result["confidence"] == pytest.approx(0.5, abs=1e-3)


def test_no_layers_available_refuses_to_guess(monkeypatch):
    stub_layers(monkeypatch, behavior_ok=False, visual_ok=False, url_ok=False)
    result = fusion.analyze("https://example.com")
    assert result["confidence"] == 0.0
    assert not any(result["layers_available"].values())


# --------------------------------------------------------------------------
# F-07 / F-08 / F-09 - failure shapes that must not dilute the score
#
# The engines signal failure explicitly (behavior: browser_error /
# browser_skipped; visual: status != "ok"), so a failed layer is dropped and
# its weight is redistributed. The tests below pin that behaviour.
# --------------------------------------------------------------------------

def test_F07_single_layer_unavailable_does_not_dilute(monkeypatch):
    """P_url=1.0 with behavior+visual down must stay 1.0, not 0.40."""
    stub_layers(monkeypatch, url_score=1.0, behavior_ok=False, visual_ok=False)
    result = fusion.analyze("https://example.com")
    assert result["confidence"] == pytest.approx(1.0)
    assert result["verdict"] == "phishing"
    assert result["effective_weights"] == {"url": 1.0}


def test_F08_both_strong_remaining_layers_agree(monkeypatch):
    """Behavior down, url and visual 0.9 -> 0.9 (not the fixed-weight 0.54)."""
    stub_layers(monkeypatch, url_score=0.9, behavior_ok=False,
                visual_score=0.9)
    result = fusion.analyze("https://example.com")
    assert result["confidence"] == pytest.approx(0.9)
    assert result["layers_available"]["behavior"] is False
    assert result["partial_analysis"] is True
    assert "behavior" in result["analysis_note"]


def test_F09_all_layers_unavailable_is_not_legitimate(monkeypatch):
    """A dead pipeline must not read as 'safe to visit'."""
    stub_layers(monkeypatch, behavior_ok=False, visual_ok=False, url_ok=False)
    result = fusion.analyze("https://example.com")
    assert result["verdict"] == "unavailable"
    assert result["verdict"] != "legitimate"
    assert result["partial_analysis"] is True
    assert result["layers_used"] == 0
    assert result["analysis_note"]
    assert result["explanations"]



def test_a_raising_layer_does_not_break_the_request(monkeypatch):
    stub_layers(monkeypatch, url_score=0.3)

    def _explode(*_a, **_kw):
        raise RuntimeError("browser exploded")

    monkeypatch.setattr(fusion, "run_browser_session", _explode)
    result = fusion.analyze("https://example.com")

    assert isinstance(result, dict)
    assert result["verdict"] in {"legitimate", "suspicious",
                                 "likely_phishing", "phishing"}
    assert result["layers_available"]["behavior"] is False


def test_skip_flags_disable_layers(monkeypatch):
    stub_layers(monkeypatch, url_score=1.0)
    result = fusion.analyze("https://example.com",
                            {"skip_behavior": True, "skip_visual": True})

    assert result["layers_available"]["behavior"] is False
    assert result["layers_available"]["visual"] is False
    assert result["effective_weights"] == {"url": 1.0}
    assert result["confidence"] == 1.0


# --------------------------------------------------------------------------
# Response contract
# --------------------------------------------------------------------------

def test_response_has_the_documented_shape(monkeypatch):
    stub_layers(monkeypatch, url_score=0.2, behavior_score=0.1)
    result = fusion.analyze("https://example.com")

    for key in ("url", "verdict", "verdict_label", "color", "confidence",
                "confidence_pct", "scores", "weights", "effective_weights",
                "layers_available", "layer_errors", "url_signals",
                "behavioral_signals", "visual_match", "explanations",
                "whitelisted", "model", "analyzed_at", "latency_ms",
                "browser_session_ms"):
        assert key in result, f"missing response key: {key}"

    assert set(result["scores"]) >= {"url_score", "behavior_score",
                                     "visual_score", "visual_raw_score"}


def test_explanations_are_never_empty(monkeypatch):
    for verdict_score in (0.0, 0.4, 0.9):
        stub_layers(monkeypatch, url_score=verdict_score)
        result = fusion.analyze("https://example.com")
        assert result["explanations"], f"no explanations at {verdict_score}"


def test_legitimate_verdict_gets_reassuring_explanations(monkeypatch):
    stub_layers(monkeypatch, url_score=0.0, behavior_score=0.0,
                visual_score=0.0)
    result = fusion.analyze("https://example.com")
    assert result["verdict"] == "legitimate"
    assert any("no anomalous" in e for e in result["explanations"])


# --------------------------------------------------------------------------
# Brand ownership - guards against discarding real impersonation evidence
# --------------------------------------------------------------------------

@pytest.mark.parametrize("brand,ref_url", BRANDS)
def test_genuine_brand_domains_are_owned(brand, ref_url):
    """A page on the brand's own domain must never be treated as risk."""
    assert fusion._brand_owns_domain(brand, ref_url) is True


@pytest.mark.parametrize("brand,url", [
    ("paypal", "https://paypal-verify-secure.xyz/login"),
    ("paypal", "https://paypal.com.secure-login.tk/verify"),
    ("apple", "https://apple-id-verify.top/login"),
    ("apple", "https://apple.tk/login"),
    ("netflix", "https://netflix-login.tk/"),
    ("amazon", "https://amazon-security-update.com/ap/signin"),
    ("microsoft", "https://microsoftonline.secure-login.xyz/"),
    ("google", "https://accounts.google.com.evil.tk/"),
    ("github", "https://github-login.top/session"),
])
def test_typosquat_domains_are_not_owned(brand, url):
    """Prefix matching would wrongly accept every one of these."""
    assert fusion._brand_owns_domain(brand, url) is False


def test_unknown_brand_falls_back_to_exact_label():
    assert fusion._brand_owns_domain("brandnew", "https://brandnew.com/x")
    assert not fusion._brand_owns_domain("brandnew", "https://brandnew-x.com/x")


# --------------------------------------------------------------------------
# V-07 .. V-09 - country domains and brand-domain families
# --------------------------------------------------------------------------

@pytest.mark.parametrize("brand,url", [
    ("amazon", "https://www.amazon.in/ap/signin"),
    ("google", "https://accounts.google.co.in/"),
    ("paypal", "https://www.paypal.co.uk/signin"),
])
def test_V07_country_domains_are_owned(brand, url):
    """A country domain must be recognised as the brand's own - not flagged."""
    assert fusion._brand_owns_domain(brand, url) is True


@pytest.mark.parametrize("brand,url", [
    ("amazon", "https://amazon.xyz/login"),
    ("paypal", "https://paypal.com.evil.test/signin"),
])
def test_V08_lookalike_domains_are_not_owned(brand, url):
    """A brand-label lookalike on someone else's domain stays flagged."""
    assert fusion._brand_owns_domain(brand, url) is False


@pytest.mark.parametrize("brand,url", [
    ("microsoft", "https://login.microsoftonline.com/"),
    ("microsoft", "https://www.microsoft.com/en-us"),
    ("microsoft", "https://outlook.live.com/"),
    ("outlook", "https://outlook.live.com/owa"),
    ("outlook", "https://outlook.office.com/mail"),
])
def test_V09_microsoft_and_outlook_families_are_owned(brand, url):
    assert fusion._brand_owns_domain(brand, url) is True



def test_empty_inputs_are_not_owned():
    assert fusion._brand_owns_domain("", "https://example.com") is False
    assert fusion._brand_owns_domain("paypal", "") is False


# --------------------------------------------------------------------------
# _resolve_visual_score
# --------------------------------------------------------------------------

def test_own_brand_visual_match_is_not_risk():
    score, note = fusion._resolve_visual_score(
        "https://github.com/login",
        {"visual_score": 0.98, "matched_brand": "github"})
    assert score == 0.0
    assert "github" in note


def test_third_party_visual_match_keeps_its_score():
    score, note = fusion._resolve_visual_score(
        "https://evil-lookalike.xyz/login",
        {"visual_score": 0.98, "matched_brand": "paypal"})
    assert score == pytest.approx(0.98)
    assert note == ""


def test_no_visual_match_passes_the_score_through():
    score, note = fusion._resolve_visual_score(
        "https://example.com", {"visual_score": 0.12, "matched_brand": None})
    assert score == pytest.approx(0.12)
    assert note == ""


def test_raw_visual_score_is_preserved_in_the_response(monkeypatch):
    """The UI needs the raw similarity even when it is not counted as risk."""
    stub_layers(monkeypatch, visual_score=0.95, matched_brand="github")
    result = fusion.analyze("https://github.com/login")

    assert result["scores"]["visual_score"] == 0.0
    assert result["scores"]["visual_raw_score"] == 0.95
    assert result["visual_note"]


# --------------------------------------------------------------------------
# Batch
# --------------------------------------------------------------------------

def test_batch_rejects_oversized_requests(monkeypatch):
    stub_layers(monkeypatch)
    urls = [f"https://example{i}.com" for i in range(config.MAX_BATCH_SIZE + 1)]
    with pytest.raises(ValueError, match="exceeds the limit"):
        fusion.analyze_batch(urls)


def test_batch_returns_one_result_per_url(monkeypatch):
    stub_layers(monkeypatch, url_score=0.1)
    urls = ["https://a.com", "https://b.com", "https://c.com"]
    out = fusion.analyze_batch(urls)

    assert out["count"] == 3
    assert [r["url"] for r in out["results"]] == urls
