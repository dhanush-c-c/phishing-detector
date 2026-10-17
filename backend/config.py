"""Central paths and tunables for the phishing detector backend."""

from __future__ import annotations

import os

# --------------------------------------------------------------------------
# Proxy hygiene
# --------------------------------------------------------------------------
# Selenium talks to ChromeDriver over HTTP on 127.0.0.1. If the machine has an
# HTTP_PROXY configured without a localhost exemption (common on corporate
# networks and in sandboxed CI), those WebDriver calls get routed through the
# proxy and fail with a confusing "unhandled request" error.
#
# Guarantee localhost always bypasses the proxy. Done at import time so it
# applies before any urllib3 PoolManager is constructed.
def _ensure_localhost_bypasses_proxy() -> None:
    bypass = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
    for var in ("NO_PROXY", "no_proxy"):
        current = os.environ.get(var, "")
        entries = {e.strip() for e in current.split(",") if e.strip()}
        merged = entries | bypass
        if merged != entries:
            os.environ[var] = ",".join(sorted(merged))


_ensure_localhost_bypasses_proxy()

# Project root = parent of the `backend` package.
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ---- model artefacts -------------------------------------------------------
MODEL_DIR = os.path.join(BASE_DIR, "ml", "models")
MODEL_PATH = os.path.join(MODEL_DIR, "rf_model.pkl")
FEATURE_NAMES_PATH = os.path.join(MODEL_DIR, "feature_names.pkl")
MODEL_METADATA_PATH = os.path.join(MODEL_DIR, "model_metadata.json")

# ---- data / screenshots ----------------------------------------------------
DATA_RAW_DIR = os.path.join(BASE_DIR, "data", "raw")
DATA_PROCESSED_DIR = os.path.join(BASE_DIR, "data", "processed")
FEATURES_CSV = os.path.join(DATA_PROCESSED_DIR, "features.csv")
SCREENSHOT_DIR = os.path.join(BASE_DIR, "screenshots")
REFERENCE_DIR = os.path.join(SCREENSHOT_DIR, "reference")
CACHE_DIR = os.path.join(SCREENSHOT_DIR, "cache")

# ---- fusion weights (PRD section 5.5) --------------------------------------
WEIGHTS = {"url": 0.40, "behavior": 0.40, "visual": 0.20}

# Verdict bands: (upper_bound_inclusive, verdict, label, colour)
#
# The PRD fixes these at 0.30 / 0.55 / 0.75. The first edge is the one that
# matters operationally: everything above it is shown to the user as at least
# "proceed with caution", so it is the system's false-alarm boundary.
#
# Measured on the real held-out set (scripts/threshold_analysis.py), the URL
# layer flags 16.4% of legitimate URLs at 0.30 - far over the PRD's 3% ceiling -
# and only reaches 2.3% at 0.60. The behavioral and visual layers can only add
# risk, never subtract it, so the end-to-end rate is at or above the URL-layer
# figure.
#
# There is no threshold that satisfies both the accuracy and false-alarm
# targets with this model. Default stays at the PRD value; moving to 0.60 would
# drop detection from 94.0% to 86.0%, which is a product decision rather than an
# implementation detail. See the Operating point section of the README.
_SAFE_THRESHOLD = float(os.environ.get("PD_SAFE_THRESHOLD", "0.30"))

VERDICT_BANDS = [
    (_SAFE_THRESHOLD, "legitimate", "Safe to visit", "green"),
    (0.55, "suspicious", "Proceed with caution", "amber"),
    (0.75, "likely_phishing", "High risk detected", "orange"),
    (1.00, "phishing", "Do not visit", "red"),
]

# ---- runtime tunables ------------------------------------------------------
PAGE_LOAD_TIMEOUT = int(os.environ.get("PD_PAGE_TIMEOUT", "8"))
VISUAL_TIMEOUT = int(os.environ.get("PD_VISUAL_TIMEOUT", "10"))

# Per-layer wait budget used by the fusion engine. The long pole is the single
# shared browser session (see engines/browser_session.py), whose own internal
# budget is `max(PAGE_LOAD_TIMEOUT + 20, 25)` seconds; this must stay above it
# so a genuinely slow page is reported by the session, not by a premature
# fusion timeout.
FUSION_TIMEOUT = int(os.environ.get("PD_FUSION_TIMEOUT", "45"))

# Seconds to let client-side JavaScript settle after DOMContentLoaded before
# inspecting the DOM and taking the screenshot. Both layers read the page at
# this same instant, so they always agree about what was on screen.
SETTLE_SECONDS = float(os.environ.get("PD_SETTLE", "2"))

MAX_BATCH_SIZE = int(os.environ.get("PD_MAX_BATCH", "10"))
WHOIS_ENABLED = os.environ.get("PD_WHOIS", "0") == "1"

# Set PD_HEADLESS=0 to watch the browser while debugging the behavior engine.
HEADLESS = os.environ.get("PD_HEADLESS", "1") != "0"

# Skip the Selenium layers entirely (useful in CI / offline demos).
SKIP_BROWSER = os.environ.get("PD_SKIP_BROWSER", "0") == "1"

# Domains that should never be flagged - the PRD's false-positive mitigation.
WHITELIST_FILE = os.path.join(BASE_DIR, "data", "whitelist.txt")

# DNS behaviour. When a domain does not resolve, the browser layers cannot
# run. By default we still analyse the URL structurally (a dead domain is
# itself informative, and blocking the user is unhelpful). Set PD_STRICT_DNS=1
# to return the PRD's 422 UNRESOLVABLE_DOMAIN error instead.
STRICT_DNS = os.environ.get("PD_STRICT_DNS", "0") == "1"

# ---- SSRF protection -------------------------------------------------------
# When true, the private/reserved address check in backend.security is skipped
# so localhost test pages can be analysed. This is a TEST/DEV escape hatch:
# it turns the SSRF guard off. Never set it in the demo image. The egress
# firewall (scripts/apply_egress_rules.sh) remains the primary control.
ALLOW_PRIVATE_TARGETS = os.environ.get("PD_ALLOW_PRIVATE_TARGETS", "0") == "1"


def ensure_dirs() -> None:
    for path in (MODEL_DIR, DATA_RAW_DIR, DATA_PROCESSED_DIR,
                 SCREENSHOT_DIR, REFERENCE_DIR, CACHE_DIR):
        os.makedirs(path, exist_ok=True)
