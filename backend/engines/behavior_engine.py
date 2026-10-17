"""
Layer 2 - Behavioral analysis engine.

Loads the target URL in a sandboxed headless Chrome instance and inspects the
12 behavioral signals defined in PRD section 5.3, then combines them into a
weighted risk score P_behavior in [0, 1].

Design notes
------------
* The engine NEVER raises on a bad/slow site - it returns whatever signals it
  managed to collect plus an ``error`` field (PRD FR-03: "partial results
  returned if timeout occurs").
* Header-based signals (CSP) and TLS certificate signals are collected with
  plain HTTP/socket calls rather than Selenium, because WebDriver does not
  expose response headers.
* When Selenium or Chrome is unavailable the engine degrades to the
  header-only signals instead of failing the whole pipeline.
"""

from __future__ import annotations

import concurrent.futures as futures
import os
import re
import socket
import ssl
import tempfile
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

from backend import config

# --------------------------------------------------------------------------
# Signal weights (must sum to 1.0)
# --------------------------------------------------------------------------

SIGNAL_WEIGHTS: dict[str, float] = {
    "external_form_action": 0.16,   # Very High
    "has_login_form": 0.09,         # High
    "excessive_dialogs": 0.09,      # High
    "hidden_iframe": 0.10,          # High
    "redirect_chain_long": 0.09,    # High
    "suspicious_js": 0.11,          # High
    "title_brand_mismatch": 0.06,   # Medium
    "favicon_domain_mismatch": 0.06,  # Medium
    "rightclick_disabled": 0.05,    # Medium
    "cert_age_suspicious": 0.06,    # Medium
    "external_resource_ratio": 0.07,  # Medium
    "csp_absent": 0.06,             # Low
}

# Human-readable metadata for the UI breakdown panel.
SIGNAL_META: dict[str, dict] = {
    "has_login_form": {"label": "Login form present", "severity": "high",
                       "detail": "Page contains a password input field"},
    "external_form_action": {"label": "Form posts to external domain",
                             "severity": "very_high",
                             "detail": "Credentials are submitted off-site"},
    "title_brand_mismatch": {"label": "Page title brand mismatch",
                             "severity": "medium",
                             "detail": "Title claims a brand the domain does not own"},
    "favicon_domain_mismatch": {"label": "Favicon domain mismatch",
                                "severity": "medium",
                                "detail": "Favicon is served from another domain"},
    "excessive_dialogs": {"label": "Excessive pop-ups / alerts",
                          "severity": "high",
                          "detail": "Page fires multiple JS dialogs"},
    "rightclick_disabled": {"label": "Right-click / copy disabled",
                            "severity": "medium",
                            "detail": "Context menu or copy events are blocked"},
    "hidden_iframe": {"label": "Hidden iframe",
                      "severity": "high",
                      "detail": "Invisible iframe found on the page"},
    "redirect_chain_long": {"label": "Long redirect chain",
                            "severity": "high",
                            "detail": "More than 3 navigation hops"},
    "csp_absent": {"label": "Content Security Policy absent",
                   "severity": "low",
                   "detail": "No CSP response header"},
    "cert_age_suspicious": {"label": "Suspicious certificate age",
                            "severity": "medium",
                            "detail": "TLS certificate issued very recently"},
    "suspicious_js": {"label": "Suspicious JS patterns",
                      "severity": "high",
                      "detail": "eval / atob / document.write detected"},
    "external_resource_ratio": {"label": "Brand assets hotlinked",
                                "severity": "medium",
                                "detail": "Page loads a brand's assets from an unrelated domain"},
}

BRANDS = [
    "paypal", "amazon", "google", "facebook", "apple", "netflix", "microsoft",
    "instagram", "whatsapp", "linkedin", "dropbox", "adobe", "ebay", "steam",
    "hdfc", "icici", "sbi", "axis", "paytm", "phonepe", "outlook", "icloud",
    "binance", "coinbase", "metamask", "roblox", "discord", "telegram",
    "wellsfargo", "chase", "citibank", "dhl", "fedex", "usps",
]

# A title only counts as brand impersonation when it reads like a login page.
# A bare "brand in title and brand not in host" check flags every news article
# and help page that merely mentions a brand, which was a real false positive.
_IMPERSONATION_WORDS = (
    "log in", "login", "log-in", "sign in", "signin", "sign-in", "sign on",
    "account", "verify", "verification", "secure", "security", "update",
    "password", "wallet", "confirm", "recover", "unlock", "billing",
    "payment", "authentication", "2fa", "otp",
)
# Impersonation titles are terse ("PayPal - Log in"), not article headlines.
_MAX_IMPERSONATION_TITLE_WORDS = 6


def _title_impersonates_brand(title: str, page_host: str) -> bool:
    """True only when the title claims to be a brand the host does not own.

    Requires the brand to appear in the title, the host to lack that brand, and
    the title to carry login/account vocabulary (or the host to contain a
    *different* brand, a typosquat tell). This deliberately does not fire for
    an article that merely mentions a brand.
    """
    title = (title or "").lower().strip()
    page_host = (page_host or "").lower()
    if not title:
        return False

    brand = next((b for b in BRANDS if b in title), None)
    if not brand or brand in page_host:
        return False

    if any(b in page_host for b in BRANDS if b != brand):
        return True

    if not any(word in title for word in _IMPERSONATION_WORDS):
        return False

    return (title.startswith(brand)
            or len(title.split()) <= _MAX_IMPERSONATION_TITLE_WORDS)

SUSPICIOUS_JS_PATTERNS = [
    r"\beval\s*\(",
    r"\batob\s*\(",
    r"document\.write\s*\(",
    r"String\.fromCharCode\s*\(",
    r"\bunescape\s*\(",
    r"window\.location\s*=\s*['\"]http",
]

# Strong indicator: an obfuscated payload being decoded and executed. This
# combination is what phishing kits actually use to hide their payload, and it
# is rare in normal production JavaScript.
OBFUSCATION_COMBOS = [
    r"eval\s*\(\s*atob\s*\(",
    r"eval\s*\(\s*unescape\s*\(",
    r"document\.write\s*\(\s*unescape\s*\(",
    r"String\.fromCharCode\s*\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*\d+",
    r"eval\s*\(\s*String\.fromCharCode",
]

# JS injected before any page script runs, so we can count dialogs and detect
# context-menu blocking that is installed at load time.
_INSTRUMENTATION_JS = """
window.__pd_dialogs = 0;
['alert','confirm','prompt'].forEach(function(fn){
  var orig = window[fn];
  window[fn] = function(){
    window.__pd_dialogs++;
    return fn === 'confirm' ? false : (fn === 'prompt' ? null : undefined);
  };
});
window.__pd_rc = false;
document.addEventListener('contextmenu', function(){ window.__pd_rc = true; }, true);
document.addEventListener('copy', function(){ window.__pd_copy = true; }, true);
"""


# --------------------------------------------------------------------------
# Selenium driver factory
# --------------------------------------------------------------------------

def selenium_available() -> tuple[bool, str]:
    """Check that selenium + a Chrome binary are usable."""
    try:
        import selenium  # noqa: F401
    except ImportError:
        return False, "selenium is not installed (pip install selenium)"
    try:
        from selenium.webdriver.chrome.options import Options  # noqa: F401
    except Exception as exc:
        return False, f"selenium chrome driver unavailable: {exc}"
    return True, ""


def create_driver(timeout: int = None):
    """Create a sandboxed headless Chrome WebDriver.

    Security flags follow PRD risk mitigation "Run browser in sandboxed
    container; no file download permissions".

    NOTE ON TIMEOUTS: ChromeDriver >= 152 rejects the W3C ``/timeouts``
    command that Selenium's ``set_page_load_timeout()`` sends, failing with
    "unhandled request". We therefore set ``page_load_strategy='eager'`` in the
    capabilities (which returns as soon as DOMContentLoaded fires) and enforce
    the wall-clock budget in ``analyze_behavior`` instead.
    """
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.chrome.service import Service

    opts = Options()

    # Containers often ship Chromium somewhere Selenium does not look by
    # default, so allow an explicit override.
    explicit_binary = os.environ.get("PD_CHROME_BINARY", "").strip()
    if explicit_binary:
        if not os.path.exists(explicit_binary):
            raise RuntimeError(
                f"PD_CHROME_BINARY={explicit_binary!r} does not exist")
        opts.binary_location = explicit_binary

    # Return control at DOMContentLoaded rather than waiting for every
    # sub-resource - phishing pages often load tracking assets that never
    # complete, which would otherwise stall the analysis.
    opts.page_load_strategy = "eager"

    if config.HEADLESS:
        opts.add_argument("--headless=new")
    opts.add_argument("--no-sandbox")
    opts.add_argument("--disable-dev-shm-usage")
    opts.add_argument("--disable-gpu")
    opts.add_argument("--window-size=1280,900")
    opts.add_argument("--disable-extensions")
    opts.add_argument("--disable-popup-blocking")
    opts.add_argument("--disable-notifications")
    opts.add_argument("--ignore-certificate-errors")
    opts.add_argument("--log-level=3")
    opts.add_argument("--silent")
    opts.add_argument(
        "--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
    )
    # Block file downloads - a malicious page must not drop files on disk.
    prefs = {
        "download.default_directory": os.path.join(
            tempfile.gettempdir(), "pd_quarantine"),
        "download.prompt_for_download": False,
        "profile.default_content_setting_values.automatic_downloads": 2,
        "safebrowsing.enabled": True,
    }
    opts.add_experimental_option("prefs", prefs)
    opts.add_experimental_option("excludeSwitches", ["enable-logging"])

    # Resolve the primary service before the try: a misconfigured
    # PD_CHROMEDRIVER must fail fast rather than be masked by the fallback.
    service = _build_service()
    try:
        driver = webdriver.Chrome(service=service, options=opts)
    except Exception:
        # The fast path (Selenium Manager) could not resolve a driver. Fall
        # back to webdriver-manager, which may consult the network - only pay
        # that cost when the primary path has already failed.
        fallback = _webdriver_manager_service()
        if fallback is None:
            raise
        driver = webdriver.Chrome(service=fallback, options=opts)

    # Best-effort: works on older ChromeDriver builds, ignored on newer ones.
    try:
        driver.set_page_load_timeout(timeout or config.PAGE_LOAD_TIMEOUT)
    except Exception:
        pass

    return driver


def _build_service():
    """Locate a usable ChromeDriver for the primary launch path.

    Resolution order:

    1. ``PD_CHROMEDRIVER`` - an explicit path. Containers install a
       version-matched driver and must never try to download one at runtime.
    2. Selenium Manager (ships with Selenium 4.6+). It resolves a
       version-matched driver from its own cache and only downloads when
       nothing matches.

    webdriver-manager is deliberately *not* consulted here: it performs an
    online version check on every call, which blocked for ~64s on a filtered
    network and blew the browser layer's wall-clock budget, silently degrading
    the analysis to URL-only. It is kept as a fallback via
    :func:`_webdriver_manager_service` for images that pre-cached it.
    """
    from selenium.webdriver.chrome.service import Service

    explicit = os.environ.get("PD_CHROMEDRIVER", "").strip()
    if explicit:
        if os.path.exists(explicit):
            return Service(explicit)
        # A configured-but-missing path is a deployment error worth surfacing
        # rather than silently falling back to a download attempt.
        raise RuntimeError(f"PD_CHROMEDRIVER={explicit!r} does not exist")

    return Service()


def _webdriver_manager_service():
    """Best-effort webdriver-manager driver, used only when Selenium Manager
    fails. Returns ``None`` (rather than raising) if no driver is available."""
    from selenium.webdriver.chrome.service import Service

    try:
        from webdriver_manager.chrome import ChromeDriverManager

        path = ChromeDriverManager().install()
        # webdriver-manager occasionally returns the wrong file; sanity-check.
        if path and path.lower().endswith((".exe", "chromedriver")):
            return Service(path)
    except Exception:
        pass
    return None


# --------------------------------------------------------------------------
# Non-browser signals: HTTP headers + TLS certificate
# --------------------------------------------------------------------------

def _check_csp_and_headers(url: str, timeout: int = 5) -> dict:
    """Fetch response headers with `requests` to inspect CSP."""
    out = {"csp_absent": True, "server": "", "status_code": None,
           "final_url": url}
    try:
        import requests

        resp = requests.get(
            url, timeout=timeout, allow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (compatible; PhishingDetector/1.0)"},
            stream=True,
        )
        headers = {k.lower(): v for k, v in resp.headers.items()}
        out["csp_absent"] = "content-security-policy" not in headers
        out["server"] = headers.get("server", "")
        out["status_code"] = resp.status_code
        out["final_url"] = resp.url
        out["redirect_hops"] = len(resp.history)
        resp.close()
    except Exception as exc:
        out["header_error"] = str(exc)
    return out


def _check_certificate(url: str, timeout: int = 5) -> dict:
    """Read the TLS certificate and compute its age in days.

    Uses a verifying context first, because `getpeercert()` only returns the
    parsed fields (including `notBefore`) when verification is enabled. Falls
    back to an unverified handshake so we can at least confirm TLS exists.
    """
    out = {"cert_age_suspicious": False, "cert_age_days": -1,
           "cert_issuer": "", "cert_valid": None,
           "has_https": url.lower().startswith("https")}

    if not out["has_https"]:
        # No TLS at all on a page that asks for credentials is itself a signal,
        # but it is not one of the 12 PRD signals - leave it to Layer 1.
        return out

    host = urlparse(url).hostname
    if not host:
        return out

    cert = None
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        out["cert_valid"] = True
    except ssl.SSLCertVerificationError as exc:
        # Invalid / self-signed / expired certificate.
        out["cert_valid"] = False
        out["cert_error"] = f"verification failed: {exc.verify_message}"
    except Exception as exc:
        out["cert_error"] = f"{type(exc).__name__}: {exc}"

    if not cert:
        return out

    not_before = cert.get("notBefore")
    if not_before:
        try:
            issued = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z")
            issued = issued.replace(tzinfo=timezone.utc)
            age_days = (datetime.now(timezone.utc) - issued).days
            out["cert_age_days"] = age_days
            # Free 90-day certs issued in the last 7 days on a brand-new
            # domain is the classic phishing signature.
            out["cert_age_suspicious"] = 0 <= age_days <= 7
        except ValueError:
            pass

    for rdn in cert.get("issuer", ()):
        for key, value in rdn:
            if key in ("organizationName", "commonName"):
                out["cert_issuer"] = value
                break
        if out["cert_issuer"]:
            break

    return out


# --------------------------------------------------------------------------
# Browser signals
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# Host comparison helpers
# --------------------------------------------------------------------------

# Legitimate sites routinely serve static assets from a separate registrable
# domain (github.githubassets.com, *.fbcdn.net, ...). Treating every such host
# as "external" produces false positives on exactly the sites we must not
# flag, so known CDN / asset / analytics hosts are treated as related.
KNOWN_ASSET_HOSTS = {
    # generic CDNs
    "cloudfront.net", "akamaized.net", "akamaihd.net", "fastly.net",
    "azureedge.net", "edgekey.net", "edgesuite.net", "llnwd.net",
    "cdn77.org", "bunnycdn.com", "stackpathdns.com", "hwcdn.net",
    "amazonaws.com", "cloudfront.com", "rsc.cdn77.org", "cachefly.net",
    # JS / CSS / font CDNs
    "googleapis.com", "gstatic.com", "jsdelivr.net", "unpkg.com",
    "cdnjs.cloudflare.com", "bootstrapcdn.com", "jquery.com",
    "fontawesome.com", "typekit.net", "fonts.net", "gravatar.com",
    # analytics / tag managers
    "googletagmanager.com", "google-analytics.com", "doubleclick.net",
    "hotjar.com", "segment.com", "mixpanel.com", "newrelic.com",
    "sentry.io", "sentry-cdn.com", "optimizely.com", "clarity.ms",
    "cloudflareinsights.com", "bugsnag.com", "datadoghq.com",
    # social / media embeds
    "fbcdn.net", "twimg.com", "ytimg.com", "ggpht.com", "licdn.com",
    "scdn.co", "pinimg.com", "redd.it", "tiktokcdn.com",
    # common first-party asset domains
    "githubassets.com", "githubusercontent.com", "wp.com", "w.org",
    "shopifycdn.com", "myshopify.com", "cloudinary.com", "imgix.net",
    "akamaized.net", "zendesk.com", "intercomcdn.com", "hubspot.com",
    "hs-scripts.com", "hsforms.net", "salesforce.com", "recaptcha.net",
    "hcaptcha.com", "stripe.com", "js.stripe.com", "paypalobjects.com",
}

# Payment / identity gateways that legitimate checkout and login pages
# legitimately POST to.
KNOWN_AUTH_GATEWAYS = {
    "stripe.com", "paypal.com", "adyen.com", "braintreegateway.com",
    "authorize.net", "worldpay.com", "razorpay.com", "billdesk.com",
    "okta.com", "auth0.com", "onelogin.com", "pingidentity.com",
    "microsoftonline.com", "google.com", "apple.com", "facebook.com",
    "salesforce.com", "amazoncognito.com", "auth0.com",
}


def _registrable(host: str) -> str:
    parts = (host or "").lower().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else (host or "").lower()


def _in_host_set(host: str, host_set: set[str]) -> bool:
    host = (host or "").lower()
    return any(host == h or host.endswith("." + h) for h in host_set)


def _same_site(host_a: str, host_b: str) -> bool:
    """Loose same-site comparison (ignores www / subdomain differences)."""
    if not host_a or not host_b:
        return True  # unknown -> don't flag
    return _registrable(host_a) == _registrable(host_b)


def _related_host(page_host: str, other_host: str) -> bool:
    """True if `other_host` is plausibly part of the same web property.

    Used for favicon and static-resource checks, where a legitimate site may
    legitimately pull assets from a sibling domain (github.githubassets.com)
    or a public CDN.
    """
    if not page_host or not other_host:
        return True

    other = other_host.lower()
    page = page_host.lower()

    if _same_site(page, other):
        return True

    if _in_host_set(other, KNOWN_ASSET_HOSTS):
        return True

    # Sibling asset domain: the page's brand label appears in the other host.
    # github.com -> github.githubassets.com ; paypal.com -> paypalobjects.com
    label = page.split(".")[0]
    if len(label) >= 4 and (label in other or label.rstrip("l") in other):
        return True

    return False


def _related_form_action(page_host: str, target_host: str) -> bool:
    """Form actions are held to a stricter standard than asset loads."""
    if not page_host or not target_host:
        return True
    if _same_site(page_host, target_host):
        return True
    return _in_host_set(target_host, KNOWN_AUTH_GATEWAYS)


def _collect_browser_signals(driver, url: str) -> dict:
    """Run all DOM/JS-based signal checks against an already-loaded page."""
    from selenium.webdriver.common.by import By

    signals: dict = {}
    page_host = urlparse(driver.current_url).netloc.lower()
    requested_host = urlparse(url).netloc.lower()

    # ---- 1. Login form present ------------------------------------------
    pwd_fields = driver.find_elements(By.CSS_SELECTOR, "input[type='password']")
    signals["has_login_form"] = len(pwd_fields) > 0
    signals["password_field_count"] = len(pwd_fields)

    # ---- 2. Form submits to an external domain --------------------------
    external_action = False
    external_action_targets: list[str] = []
    for form in driver.find_elements(By.TAG_NAME, "form"):
        action = (form.get_attribute("action") or "").strip()
        if not action or action.startswith(("#", "javascript:")):
            continue
        target_host = urlparse(action).netloc.lower()
        if target_host and not _related_form_action(page_host, target_host):
            external_action = True
            external_action_targets.append(action[:120])
    signals["external_form_action"] = external_action
    signals["external_action_targets"] = external_action_targets[:3]

    # ---- 3. Page title brand mismatch -----------------------------------
    title = (driver.title or "").lower()
    signals["title_brand_mismatch"] = _title_impersonates_brand(
        title, page_host)
    signals["title"] = (driver.title or "")[:150]

    # ---- 4. Favicon domain mismatch -------------------------------------
    favicon_mismatch = False
    favicon_host = ""
    try:
        icons = driver.find_elements(
            By.CSS_SELECTOR, "link[rel~='icon'], link[rel='shortcut icon']")
        for icon in icons:
            href = icon.get_attribute("href") or ""
            if href.startswith("http"):
                favicon_host = urlparse(href).netloc.lower()
                if not _related_host(page_host, favicon_host):
                    favicon_mismatch = True
                    break
    except Exception:
        pass
    signals["favicon_domain_mismatch"] = favicon_mismatch
    signals["favicon_host"] = favicon_host

    # ---- 5. Excessive pop-ups / alerts ----------------------------------
    dialog_count = 0
    try:
        dialog_count = int(
            driver.execute_script("return window.__pd_dialogs || 0") or 0)
    except Exception:
        pass
    signals["excessive_dialogs"] = dialog_count >= 2
    signals["dialog_count"] = dialog_count

    # ---- 6. Right-click / copy disabled ---------------------------------
    try:
        rc = driver.execute_script(
            "return !!(window.__pd_rc || document.oncontextmenu "
            "|| (document.body && document.body.oncontextmenu));"
        )
    except Exception:
        rc = False
    signals["rightclick_disabled"] = bool(rc)

    # ---- 7. Hidden iframes ----------------------------------------------
    hidden_iframe = False
    iframe_count = 0
    try:
        iframes = driver.find_elements(By.TAG_NAME, "iframe")
        iframe_count = len(iframes)
        hidden_iframe = bool(driver.execute_script("""
            var out = false;
            document.querySelectorAll('iframe').forEach(function(f){
              var s = window.getComputedStyle(f);
              var w = parseInt(f.getAttribute('width')  || s.width  || '0', 10);
              var h = parseInt(f.getAttribute('height') || s.height || '0', 10);
              if (s.display === 'none' || s.visibility === 'hidden'
                  || parseFloat(s.opacity) === 0
                  || w <= 1 || h <= 1) { out = true; }
            });
            return out;
        """))
    except Exception:
        pass
    signals["hidden_iframe"] = hidden_iframe
    signals["iframe_count"] = iframe_count

    # ---- 8. Redirect chain length ---------------------------------------
    hops = 0
    try:
        hops = int(driver.execute_script(
            "try { return performance.getEntriesByType('navigation')[0]"
            ".redirectCount; } catch(e) { return 0; }"
        ) or 0)
    except Exception:
        pass
    # Cross-host landing is an extra hop the browser does not always report.
    if not _same_site(requested_host, page_host):
        hops += 1
    signals["redirect_chain_long"] = hops > 3
    signals["redirect_hops"] = hops
    signals["final_url"] = driver.current_url

    # ---- 11. Suspicious JS patterns -------------------------------------
    try:
        html = driver.page_source or ""
    except Exception:
        html = ""

    combos = [p for p in OBFUSCATION_COMBOS if re.search(p, html, re.I)]
    hits = [p for p in SUSPICIOUS_JS_PATTERNS if re.search(p, html, re.I)]

    # An obfuscation combo is decisive on its own. A single generic keyword
    # (eval, atob, ...) is not - modern production JS uses these routinely,
    # so require at least three distinct indicators before flagging.
    signals["suspicious_js"] = bool(combos) or len(hits) >= 3
    signals["suspicious_js_hits"] = len(hits)
    signals["suspicious_js_combos"] = len(combos)
    signals["page_size_kb"] = round(len(html) / 1024, 1)

    # ---- 12. External resource ratio ------------------------------------
    # The real attack this detects: a fake page that hotlinks the genuine
    # brand's assets (images, CSS) from the brand's own domain so it looks
    # authentic, while the page itself lives somewhere unrelated.
    # A site merely using a CDN is NOT this signal.
    ratio = 0.0
    total_resources = 0
    brand_hotlink = False
    try:
        urls = driver.execute_script("""
            var out = [];
            document.querySelectorAll('script[src],img[src],link[href]')
              .forEach(function(n){
                var v = n.getAttribute('src') || n.getAttribute('href') || '';
                if (v.indexOf('http') === 0) out.push(v);
              });
            return out;
        """) or []
        total_resources = len(urls)
        if total_resources:
            external_hosts = [
                urlparse(u).netloc.lower() for u in urls
                if not _related_host(page_host, urlparse(u).netloc.lower())
            ]
            ratio = len(external_hosts) / total_resources
            brand_hotlink = any(
                b in host
                for host in external_hosts
                for b in BRANDS
                if b not in page_host
            )
    except Exception:
        pass

    signals["external_resource_ratio"] = ratio > 0.5 and brand_hotlink
    signals["external_resource_ratio_value"] = round(ratio, 4)
    signals["external_resource_count"] = total_resources
    signals["brand_asset_hotlink"] = brand_hotlink

    return signals


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------

def analyze_behavior(url: str, timeout: int = None,
                     skip_browser: bool = None, session: dict = None) -> dict:
    """Inspect all 12 behavioral signals for a URL.

    ``session`` is an optional already-collected browser session from
    :mod:`backend.engines.browser_session`. When supplied, the page is *not*
    loaded again - the DOM signals collected in that single shared load are
    reused. This is how Layer 2 and Layer 3 avoid opening two Chrome instances.

    Always returns a dict. On failure the offending step is recorded in
    ``error`` / ``browser_error`` and the remaining signals are still returned.
    """
    timeout = timeout or config.PAGE_LOAD_TIMEOUT
    if skip_browser is None:
        skip_browser = config.SKIP_BROWSER

    started = time.perf_counter()
    signals: dict = {}
    errors: list[str] = []

    # ---- non-browser signals first (cheap, and always available) --------
    header_info = _check_csp_and_headers(url, timeout=min(timeout, 6))
    cert_info = _check_certificate(url, timeout=min(timeout, 6))

    signals["csp_absent"] = bool(header_info.get("csp_absent", True))
    signals["server"] = header_info.get("server", "")
    signals["http_status"] = header_info.get("status_code")
    signals["cert_age_suspicious"] = bool(cert_info.get("cert_age_suspicious"))
    signals["cert_age_days"] = cert_info.get("cert_age_days", -1)
    signals["cert_issuer"] = cert_info.get("cert_issuer", "")
    signals["cert_valid"] = cert_info.get("cert_valid")
    signals["https"] = bool(cert_info.get("has_https"))

    if header_info.get("redirect_hops", 0) > 3:
        signals["redirect_chain_long"] = True

    if header_info.get("header_error"):
        errors.append(f"headers: {header_info['header_error']}")

    # ---- browser signals from a shared session (preferred path) ---------
    if session is not None:
        return _behavior_from_session(
            url, signals, errors, session, started)

    available, reason = selenium_available()
    if skip_browser or not available:
        signals["browser_skipped"] = True
        signals["browser_error"] = (
            "disabled via PD_SKIP_BROWSER" if skip_browser else reason
        )
        return _finalise(signals, errors, started)

    # Shared with the worker thread so a timeout can force-quit the driver.
    holder: dict = {}

    def _browser_worker() -> dict:
        """Load the page and collect DOM signals. Runs on a worker thread."""
        local_driver = create_driver(timeout)
        holder["driver"] = local_driver
        collected: dict = {}
        try:
            # Install dialog / context-menu instrumentation before any page JS.
            try:
                local_driver.execute_cdp_cmd(
                    "Page.addScriptToEvaluateOnNewDocument",
                    {"source": _INSTRUMENTATION_JS},
                )
            except Exception:
                pass

            try:
                local_driver.get(url)
            except Exception as exc:
                # A load timeout is expected for slow / hostile sites.
                collected["load_error"] = f"{type(exc).__name__}"

            # Give client-side JS a moment to render the real page.
            time.sleep(2)
            collected.update(_collect_browser_signals(local_driver, url))

            # Drain any real dialog so quit() does not block.
            try:
                local_driver.switch_to.alert.dismiss()
            except Exception:
                pass
        except Exception as exc:
            collected["browser_error"] = f"{type(exc).__name__}: {exc}"
        finally:
            try:
                local_driver.quit()
            except Exception:
                pass
        return collected

    # Hard wall-clock budget for the whole browser phase. If the page hangs we
    # quit the driver, which unblocks the worker thread.
    budget = max(timeout + 12, 15)
    pool = futures.ThreadPoolExecutor(max_workers=1)
    try:
        future = pool.submit(_browser_worker)
        try:
            signals.update(future.result(timeout=budget))
        except futures.TimeoutError:
            errors.append(f"browser phase exceeded {budget}s budget")
            signals["browser_error"] = f"timeout after {budget}s"
            _force_quit(holder.get("driver"))
    except Exception as exc:
        errors.append(f"driver: {type(exc).__name__}: {exc}")
        signals["browser_error"] = f"{type(exc).__name__}: {exc}"
        _force_quit(holder.get("driver"))
    finally:
        # Do not block the caller waiting for a wedged worker thread.
        pool.shutdown(wait=False)

    return _finalise(signals, errors, started)


def _behavior_from_session(url: str, signals: dict, errors: list[str],
                           session: dict, started: float) -> dict:
    """Finalise behavioral signals using a shared browser session's output.

    The session has already navigated the page and run ``_collect_browser_signals``;
    here we only merge its results and translate its failure modes into the
    ``browser_error`` / ``browser_skipped`` fields the rest of the system
    (and the UI) relies on.
    """
    signals.update(session.get("signals") or {})
    signals["browser_shared"] = True

    for err in session.get("errors") or []:
        errors.append(f"browser: {err}")

    if not session.get("driver_started"):
        # Selenium/Chrome unavailable, or the session never got off the ground.
        signals["browser_skipped"] = True
        signals["browser_error"] = "; ".join(
            session.get("errors") or ["browser session unavailable"])
    elif session.get("timed_out"):
        signals["browser_error"] = "shared browser session timed out"
    elif session.get("load_error") and not session.get("signals"):
        # The navigation failed *and* nothing was collected from the DOM.
        signals["browser_error"] = f"page load failed ({session['load_error']})"

    timings = session.get("timings") or {}
    if timings:
        signals["browser_timings_ms"] = timings

    return _finalise(signals, errors, started)


def _force_quit(driver) -> None:
    """Abort a wedged browser session. Never raises."""
    if driver is None:
        return
    try:
        driver.quit()
    except Exception:
        pass


def _finalise(signals: dict, errors: list[str], started: float) -> dict:
    signals["behavior_score"] = compute_behavior_score(signals)
    signals["triggered_signals"] = [
        s for s in SIGNAL_WEIGHTS
        if signals.get(s) is True
    ]
    signals["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
    if errors:
        signals["error"] = "; ".join(errors)
    return signals


def compute_behavior_score(signals: dict) -> float:
    """Weighted sum of the triggered behavioral signals, capped at 1.0."""
    score = 0.0
    for signal, weight in SIGNAL_WEIGHTS.items():
        if signals.get(signal) is True:
            score += weight
    return round(min(score, 1.0), 4)


def signal_breakdown(signals: dict) -> list[dict]:
    """Enrich triggered signals with UI metadata for the breakdown panel."""
    out: list[dict] = []
    for name, weight in SIGNAL_WEIGHTS.items():
        meta = SIGNAL_META.get(name, {})
        out.append({
            "signal": name,
            "label": meta.get("label", name.replace("_", " ").title()),
            "severity": meta.get("severity", "medium"),
            "detail": meta.get("detail", ""),
            "weight": weight,
            "triggered": signals.get(name) is True,
        })
    return out


if __name__ == "__main__":
    import json

    for test_url in ("https://example.com", "http://paypal-verify-secure.xyz/login"):
        print(f"\n=== {test_url} ===")
        res = analyze_behavior(test_url, timeout=8)
        print(json.dumps({k: v for k, v in res.items()
                          if not isinstance(v, list)}, indent=2, default=str))
