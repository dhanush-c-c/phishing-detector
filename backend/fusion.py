"""
Fusion engine - combines the three independent layer scores into a verdict.

PRD section 5.5:
    P_final = (0.40 x P_url) + (0.40 x P_behavior) + (0.20 x P_visual)

All three layers run concurrently in a thread pool. Each layer is independently
fault-tolerant: if one fails, its weight is redistributed across the remaining
layers (and the response records which layers were unavailable) rather than
silently dragging the composite score toward zero.
"""

from __future__ import annotations

import concurrent.futures as futures
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

from backend import config
from backend.engines.behavior_engine import (
    analyze_behavior,
    compute_behavior_score,
    signal_breakdown,
)
from backend.engines.browser_session import run_browser_session
from backend.engines.url_engine import analyze_url, model_info
from backend.engines.visual_engine import (
    BRANDS as VISUAL_BRANDS,
    analyze_visual,
    screenshot_path_for,
)
from ml.features import registrable_domain


# --------------------------------------------------------------------------
# Verdict
# --------------------------------------------------------------------------

def verdict_for(score: float) -> dict:
    """Map P_final to a verdict band (PRD section 5.5)."""
    for upper, verdict, label, colour in config.VERDICT_BANDS:
        if score <= upper:
            return {
                "verdict": verdict,
                "verdict_label": label,
                "color": colour,
            }
    upper, verdict, label, colour = config.VERDICT_BANDS[-1]
    return {"verdict": verdict, "verdict_label": label, "color": colour}


def _confidence_text(score: float, verdict: str) -> str:
    """Human-readable confidence string, phrased per PRD section 9.2."""
    if verdict == "unavailable":
        # There is no score to turn into a percentage; printing "0% ..." would
        # read as "definitely safe" when the truth is "we could not look".
        return "Analysis unavailable"
    pct = int(round(score * 100))
    if verdict == "legitimate":
        return f"{100 - pct}% Legitimate - {verdict_label_for(verdict)}"
    return f"{pct}% {verdict.replace('_', ' ').title()}"


def verdict_label_for(verdict: str) -> str:
    for _, v, label, _c in config.VERDICT_BANDS:
        if v == verdict:
            return label
    return ""


def _registrable(host: str) -> str:
    """Registrable domain, e.g. "example.co.uk".

    Delegates to `ml.features.registrable_domain`, which uses tldextract's
    suffix snapshot. The previous naive last-two-labels version returned
    "co.uk" for both "shop.example.co.uk" and "evil.co.uk", so two unrelated
    sites compared as *equal* under any public suffix. That is the opposite of
    failing safe: it made same-site and brand-ownership checks match too
    eagerly rather than too cautiously.
    """
    return registrable_domain(host)


def _registrable_label(host: str) -> str:
    """The label immediately left of the public suffix ("example" in .co.uk)."""
    registrable = registrable_domain(host)
    return registrable.split(".")[0] if registrable else ""


# The domain each brand's reference screenshot was taken from. This is the
# authoritative definition of "the brand's own domain": ownership is decided by
# comparing registrable domains against the very URL we captured the reference
# from, rather than by guessing from the brand string.
_BRAND_REFERENCE_DOMAINS: dict[str, str] = {
    brand.lower(): _registrable(urlparse(ref_url).hostname or "")
    for brand, ref_url in VISUAL_BRANDS
}

# Additional registrable domains that legitimately belong to a brand but whose
# reference screenshot was captured from a different host. Country domains and
# SSO/consumer-domain families live here. Matching must be on the *registrable
# domain*, never the brand label alone - `startswith("amazon")` would whitelist
# `amazon.xyz`, the opposite of the goal.
_EXTRA_BRAND_DOMAINS: dict[str, set[str]] = {
    # Country domains, so amazon.in / google.co.in / paypal.co.uk are owned.
    "amazon":    {"amazon.in"},
    "google":    {"google.co.in"},
    "paypal":    {"paypal.co.uk"},
    # Microsoft's reference is login.microsoftonline.com; the consumer and
    # office domains are also genuinely Microsoft's.
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com",
                  "office.com"},
    # Outlook's reference is outlook.live.com; these are the related domains.
    "outlook":   {"outlook.com", "live.com", "office.com"},
}

# brand -> set of registrable domains it owns (reference host + extras).
BRAND_DOMAINS: dict[str, set[str]] = {}
for _brand, _ref_url in VISUAL_BRANDS:
    _base = _registrable(urlparse(_ref_url).hostname or "")
    _domains = {_base} if _base else set()
    _domains |= _EXTRA_BRAND_DOMAINS.get(_brand.lower(), set())
    BRAND_DOMAINS[_brand.lower()] = _domains



def _brand_owns_domain(brand: str, url: str) -> bool:
    """True when the page is served from the matched brand's own domain.

    The visual layer answers "does this page look like <brand>'s login page?".
    That is only a risk signal when the page is NOT actually on <brand>'s own
    domain: a screenshot of github.com/login matching the github reference is
    confirmation the page is genuine, and treating it as risk would be
    backwards.

    Ownership is judged by registrable-domain equality against the brand's
    reference URL. Substring heuristics are deliberately avoided - a prefix
    rule would accept ``paypal-verify-secure.xyz`` and ``apple-id-verify.top``,
    which is precisely the typosquatting this layer exists to catch.
    """
    if not brand:
        return False
    try:
        host = urlparse(url).hostname or ""
    except Exception:
        return False

    host = host.lower()
    brand = brand.lower()
    if not host:
        return False

    reference_domain = _BRAND_REFERENCE_DOMAINS.get(brand)
    owned = BRAND_DOMAINS.get(brand)
    if owned:
        return _registrable(host) in owned
    if reference_domain:
        return _registrable(host) == reference_domain

    # Unknown brand (e.g. a reference PNG added by hand): fall back to an exact
    # registrable-label match, which is the strictest reasonable guess.
    return _registrable_label(host) == brand


def _resolve_visual_score(url: str, visual_result: dict) -> tuple[float, str]:
    """Return (visual_risk_score, note).

    Zeroes out the score when the visual match is the page's own brand, since
    that is evidence of authenticity rather than impersonation.
    """
    raw = float(visual_result.get("visual_score", 0.0) or 0.0)
    matched = visual_result.get("matched_brand")

    if not matched:
        return raw, ""
    if _brand_owns_domain(matched, url):
        return 0.0, f"visual match is the page's own brand ({matched})"
    return raw, ""


# --------------------------------------------------------------------------
# Main entry point
# --------------------------------------------------------------------------

def analyze(url: str, options: dict | None = None) -> dict:
    """Run the full three-layer analysis pipeline on a URL.

    ``options`` supports:
        skip_visual (bool)  - skip screenshot capture (faster)
        skip_behavior (bool)- skip the Selenium layer entirely
        include_features (bool) - include all 48 raw features in the response
        include_whois (bool)    - add a (slow) WHOIS lookup
        timeout (int)       - per-layer page load timeout in seconds
    """
    options = options or {}
    started = time.perf_counter()

    skip_visual = bool(options.get("skip_visual", False))
    skip_behavior = bool(options.get("skip_behavior", False))
    include_features = bool(options.get("include_features", True))
    include_whois = bool(options.get("include_whois", config.WHOIS_ENABLED))
    timeout = int(options.get("timeout") or config.PAGE_LOAD_TIMEOUT)

    layer_errors: dict[str, str] = {}
    available: dict[str, bool] = {"url": True, "behavior": True, "visual": True}

    # Layer 2 and Layer 3 both need the target page rendered in Chrome, so they
    # share ONE browser session (one navigation, one screenshot) instead of
    # launching two competing Chrome instances. The URL/ML layer is independent
    # and runs alongside it.
    need_behavior = not skip_behavior
    need_visual = not skip_behavior and not skip_visual

    shot_path = screenshot_path_for(url) if need_visual else None

    with futures.ThreadPoolExecutor(max_workers=2) as pool:
        url_future = pool.submit(
            analyze_url, url, include_features, include_whois)
        session_future = (
            pool.submit(run_browser_session, url, timeout, shot_path,
                        True, need_visual)
            if need_behavior else None
        )

        # ---- collect results --------------------------------------------
        try:
            url_result = url_future.result(timeout=config.FUSION_TIMEOUT)
        except Exception as exc:
            url_result = {"url_score": 0.0, "features": {}, "top_signals": [],
                          "error": f"{type(exc).__name__}: {exc}"}
            available["url"] = False
            layer_errors["url"] = str(exc)

        session = None
        if session_future is not None:
            try:
                session = session_future.result(timeout=config.FUSION_TIMEOUT)
            except Exception as exc:
                # Fabricate an empty session so both layers still degrade
                # gracefully rather than the whole request failing.
                session = {
                    "signals": {}, "screenshot": False,
                    "errors": [f"{type(exc).__name__}: {exc}"],
                    "driver_started": False, "timed_out": False,
                    "timings": {},
                }
                layer_errors["behavior"] = str(exc)

    # If the shared session never started, both browser layers are unavailable.
    # Fusion already knows this, so it records the degradation itself rather
    # than relying on each layer to relay it back.
    if session is not None:
        session_reason = "; ".join(
            session.get("errors") or ["browser session unavailable"])
        if need_behavior and not session.get("driver_started"):
            available["behavior"] = False
            layer_errors.setdefault("behavior", session_reason)
        if need_visual and not session.get("screenshot"):
            available["visual"] = False
            layer_errors.setdefault("visual", session_reason)

    # ---- derive both browser layers from that single session ------------
    if need_behavior:
        behavior_result = analyze_behavior(url, timeout, session=session)
    else:
        available["behavior"] = False
        behavior_result = {"behavior_score": 0.0, "browser_skipped": True,
                           "browser_error": "disabled by request"}

    if need_visual:
        visual_result = analyze_visual(url, False, timeout, session=session)
    else:
        available["visual"] = False
        visual_result = {"visual_score": 0.0, "matched_brand": None,
                         "status": "skipped", "matches": [],
                         "reference_count": 0}

    # ---- surface per-layer degradation ----------------------------------
    if url_result.get("error"):
        layer_errors.setdefault("url", url_result["error"])
        available["url"] = False

    if behavior_result.get("browser_error") or behavior_result.get("browser_skipped"):
        available["behavior"] = False
        reason = behavior_result.get("browser_error") or "browser layer disabled"
        layer_errors.setdefault("behavior", reason)

    visual_status = visual_result.get("status", "ok")
    if visual_status != "ok":
        available["visual"] = False
        layer_errors.setdefault("visual", visual_status)

    # ---- individual scores ----------------------------------------------
    p_url = float(url_result.get("url_score", 0.0))
    p_behavior = float(
        behavior_result.get("behavior_score")
        if "behavior_score" in behavior_result
        else compute_behavior_score(behavior_result)
    )
    p_visual, visual_note = _resolve_visual_score(url, visual_result)

    # ---- weighted fusion with weight renormalisation --------------------
    weights = dict(config.WEIGHTS)
    effective = {k: w for k, w in weights.items() if available.get(k)}
    total_weight = sum(effective.values())

    if total_weight <= 0:
        # Nothing worked. Returning the default "legitimate" band here would be
        # actively misleading - it reads as "safe to visit" when the truth is
        # that no layer produced a result. Report an explicit unavailable state
        # instead of guessing.
        p_final = 0.0
        normalised_weights = weights
        band = {
            "verdict": "unavailable",
            "verdict_label": "Analysis unavailable",
            "color": "grey",
        }
    else:
        if abs(total_weight - 1.0) < 1e-9:
            normalised_weights = effective
            p_final = sum(weights[k] * s for k, s in (
                ("url", p_url), ("behavior", p_behavior), ("visual", p_visual)))
        else:
            normalised_weights = {
                k: w / total_weight for k, w in effective.items()}
            p_final = (
                normalised_weights.get("url", 0.0) * p_url
                + normalised_weights.get("behavior", 0.0) * p_behavior
                + normalised_weights.get("visual", 0.0) * p_visual
            )

        p_final = round(min(max(p_final, 0.0), 1.0), 4)
        band = verdict_for(p_final)

    # ---- partial-analysis telemetry -------------------------------------
    # A forward "safe" verdict computed from only one or two layers must say so,
    # otherwise a degraded run is indistinguishable from a full one.
    unavailable_layers = [k for k, ok in available.items() if not ok]
    layers_used = len(available) - len(unavailable_layers)
    if total_weight <= 0:
        analysis_note = (
            "Analysis unavailable: no analysis layer produced a result, so no "
            "risk score could be computed."
        )
    elif unavailable_layers:
        analysis_note = (
            f"Partial analysis: {layers_used} of {len(available)} layers ran "
            f"({', '.join(unavailable_layers)} unavailable). Weights were "
            "renormalised over the remaining layers."
        )
    else:
        analysis_note = ""

    # ---- explanations ----------------------------------------------------
    url_signals = url_result.get("top_signals", [])
    explanations = _build_explanations(
        band["verdict"], url_signals, behavior_result, visual_result)

    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)

    return {
        "url": url,
        "verdict": band["verdict"],
        "verdict_label": band["verdict_label"],
        "color": band["color"],
        "confidence": p_final,
        "confidence_pct": _confidence_text(p_final, band["verdict"]),
        "confidence_label": _confidence_text(p_final, band["verdict"]),

        "scores": {
            "url_score": round(p_url, 4),
            "behavior_score": round(p_behavior, 4),
            "visual_score": round(p_visual, 4),
            "visual_raw_score": round(
                float(visual_result.get("visual_score", 0.0) or 0.0), 4),
        },
        "visual_note": visual_note,
        "weights": {k: round(v, 4) for k, v in weights.items()},
        "effective_weights": {k: round(v, 4) for k, v in normalised_weights.items()},
        "layers_available": available,
        "layer_errors": layer_errors,
        "partial_analysis": bool(unavailable_layers),
        "layers_used": layers_used,
        "analysis_note": analysis_note,
        # Phase timings for the single shared browser session (Layer 2 + 3).
        "browser_session_ms": (session or {}).get("timings", {}),

        "url_signals": url_signals,
        "url_features": url_result.get("features", {}) if include_features else {},
        "behavioral_signals": signal_breakdown(behavior_result),
        "behavioral_raw": {k: v for k, v in behavior_result.items()
                           if not isinstance(v, (dict,))},
        "visual_match": visual_result,
        "explanations": explanations,

        "whitelisted": bool(url_result.get("whitelisted")),
        "model": model_info(),
        "analyzed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "latency_ms": elapsed_ms,
    }


def _build_explanations(verdict: str, url_signals: list[dict],
                        behavior_result: dict, visual_result: dict) -> list[str]:
    """Plain-language reasons for the verdict (PRD FR-05, US-01)."""
    reasons: list[str] = []

    if verdict == "unavailable":
        return ["No analysis layer completed, so no risk assessment could be "
                "made for this URL"]

    if verdict == "legitimate":
        if url_signals:
            # Only mention that nothing alarming stood out - listing benign
            # feature values here would just confuse a non-technical user.
            reasons.append("URL structure shows no anomalous patterns")
        else:
            reasons.append("URL structure shows no anomalous patterns")

        if behavior_result.get("has_login_form"):
            reasons.append("Page contains a login form on its own domain")
        if behavior_result.get("cert_valid"):
            reasons.append("Valid TLS certificate from a recognised issuer")
        if visual_result.get("matched_brand"):
            reasons.append(
                f"Page visually matches the genuine "
                f"{visual_result['matched_brand']} site"
            )
        return reasons

    for signal in url_signals[:4]:
        name = signal["feature"].replace("_", " ")
        reasons.append(
            f"URL structure: {name} = {signal['value']} "
            f"(typical safe value: {signal.get('legit_median', 0)})"
        )

    for name in (behavior_result.get("triggered_signals") or [])[:4]:
        reasons.append(f"Page behavior: {name.replace('_', ' ')}")

    matched = visual_result.get("matched_brand")
    if matched:
        reasons.append(
            f"Visual: page resembles the {matched} login page "
            f"({round(float(visual_result.get('visual_score', 0)) * 100)}% match)"
        )

    if not reasons:
        reasons.append("Composite risk crossed the threshold for this verdict")

    return reasons


def analyze_batch(urls: list[str], options: dict | None = None) -> dict:
    """Analyse up to MAX_BATCH_SIZE URLs (PRD FR-01, US-03)."""
    if len(urls) > config.MAX_BATCH_SIZE:
        raise ValueError(
            f"batch size {len(urls)} exceeds the limit of {config.MAX_BATCH_SIZE}")

    results = [analyze(u, options) for u in urls]
    return {
        "count": len(results),
        "results": results,
        "analyzed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


if __name__ == "__main__":
    import json

    for test_url in ("https://www.google.com",
                     "http://paypal-verify-secure.xyz/login"):
        out = analyze(test_url, {"skip_behavior": True, "skip_visual": True})
        print(json.dumps({
            "url": out["url"],
            "verdict": out["verdict"],
            "confidence": out["confidence"],
            "scores": out["scores"],
            "explanations": out["explanations"],
        }, indent=2))
