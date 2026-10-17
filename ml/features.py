"""
Layer 1 - URL feature extraction.

Extracts 48 purely lexical / structural features from a raw URL string.
No network calls are made here, so this module is deterministic and fast
(target: < 500ms per URL, per NFR-02 in the PRD).

WHOIS-derived features (domain age, expiry, registrar) are handled
separately by `extract_whois_features()` below. They are network-bound
(1-2s each) so they are NOT part of the model feature vector by default -
they are returned as optional enrichment in the API response.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlparse, unquote

try:
    import tldextract

    # Two settings matter here:
    #
    #   suffix_list_urls=()  - never fetch the public suffix list over the
    #       network. The bundled snapshot is used instead, which keeps feature
    #       extraction fully offline and deterministic.
    #   cache_dir=None       - disable tldextract's on-disk cache entirely.
    #       Otherwise every call takes a file lock under ~/.cache and unlinks
    #       it afterwards, which (a) writes to the user's home directory for a
    #       read-only operation, (b) serialises concurrent analyses in the
    #       fusion thread pool, and (c) fails outright in restricted
    #       environments where unlinking is not permitted.
    _TLD_EXTRACT = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())
except Exception:  # pragma: no cover - tldextract is a hard dependency
    _TLD_EXTRACT = None


# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "link",
    "country", "stream", "download", "loan", "racing", "review", "science",
    "win", "bid", "trade", "date", "party", "faith", "cricket", "accountant",
    "zip", "mov", "rest", "buzz", "monster", "sbs", "cyou", "icu",
}

BRAND_KEYWORDS = {
    "paypal", "amazon", "google", "facebook", "apple", "netflix", "microsoft",
    "instagram", "whatsapp", "linkedin", "twitter", "dropbox", "adobe", "ebay",
    "alibaba", "flipkart", "icicibank", "hdfcbank", "sbi", "axisbank", "paytm",
    "phonepe", "gpay", "steam", "spotify", "outlook", "office365", "icloud",
    "wellsfargo", "chase", "bankofamerica", "citibank", "dhl", "fedex", "usps",
    "binance", "coinbase", "metamask", "roblox", "discord", "telegram",
}

# Words that are heavily over-represented in phishing URLs.
SUSPICIOUS_WORDS = {
    "login", "signin", "sign-in", "verify", "verification", "secure", "security",
    "account", "update", "confirm", "validation", "authenticate", "auth",
    "password", "passwd", "credential", "billing", "invoice", "payment",
    "wallet", "recover", "unlock", "suspend", "alert", "warning", "limited",
    "urgent", "expire", "webscr", "cmd", "banking", "customer", "support",
    "refund", "gift", "bonus", "prize", "winner", "claim", "free",
}

REDIRECT_TOKENS = {
    "redirect", "url=", "goto", "return", "next=", "dest=", "target=",
    "continue", "forward", "link=", "out=", "redir",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "bit.do", "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly",
    "tiny.cc", "shorte.st", "clck.ru", "surl.li", "t.ly", "v.gd",
}

IP_PATTERN = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
HEX_ENCODING_PATTERN = re.compile(r"%[0-9a-fA-F]{2}")


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def _entropy(text: str) -> float:
    """Shannon entropy of a string - high values mean random-looking text."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _shannon_normalised(text: str) -> float:
    """Entropy normalised to [0, 1] by the theoretical maximum."""
    if not text:
        return 0.0
    max_entropy = math.log2(len(set(text))) if len(set(text)) > 1 else 1.0
    return min(_entropy(text) / max_entropy, 1.0) if max_entropy else 0.0


def _split_words(text: str) -> list[str]:
    return [w for w in re.split(r"[^A-Za-z0-9]+", text) if w]


def _normalise_url(url: str) -> str:
    url = (url or "").strip()
    if not url:
        return ""
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def _safe_extract(url: str):
    """Return (subdomain, domain, suffix) tolerating a missing tldextract."""
    if _TLD_EXTRACT is not None:
        ext = _TLD_EXTRACT(url)
        return ext.subdomain or "", ext.domain or "", ext.suffix or ""
    # Minimal fallback: crude split on the hostname.
    host = (urlparse(_normalise_url(url)).hostname or "").lower()
    parts = host.split(".")
    if len(parts) >= 2:
        return ".".join(parts[:-2]), parts[-2], parts[-1]
    return "", host, ""


def registrable_domain(host: str) -> str:
    """Registrable domain ("example.co.uk"), handling multi-part suffixes.

    The naive last-two-labels version of this - `".".join(parts[-2:])` - returns
    "co.uk" for "shop.example.co.uk" and "springloans.co.za" alike. That is not
    a cosmetic problem: two unrelated sites then compare as *equal*, so any
    check built on it silently matches everything under a public suffix.

    The project already depends on tldextract (which ships a suffix snapshot),
    so use it. Falls back to the naive split only if tldextract is unavailable.
    """
    host = (host or "").lower().strip(".")
    if not host:
        return ""

    if _TLD_EXTRACT is not None:
        ext = _TLD_EXTRACT(host)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}"
        # No recognised suffix (an IP literal, or a bare internal hostname):
        # fall through so the caller still gets something usable.
        return host

    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


# --------------------------------------------------------------------------
# Main extractor - 48 features
# --------------------------------------------------------------------------

FEATURE_NAMES: list[str] = [
    # -- Length features (8) ------------------------------------------------
    "url_length",
    "hostname_length",
    "domain_length",
    "path_length",
    "query_length",
    "num_subdomains",
    "longest_word_length",
    "avg_word_length",
    # -- Special character counts (14) --------------------------------------
    "num_dots",
    "num_hyphens",
    "num_at",
    "num_slashes",
    "num_question",
    "num_equal",
    "num_ampersand",
    "num_percent",
    "num_hash",
    "num_underscore",
    "num_tilde",
    "num_digits",
    "num_letters",
    "num_special_chars",
    # -- Domain / host structure (12) ---------------------------------------
    "is_ip",
    "has_https",
    "tld_suspicious",
    "tld_length",
    "dots_in_domain",
    "hyphens_in_domain",
    "digits_in_domain",
    "port_present",
    "is_shortened",
    "double_slash_in_path",
    "hostname_is_punycode",
    "domain_token_count",
    # -- Lexical / brand signals (10) ---------------------------------------
    "has_brand_kw",
    "num_brand_kw",
    "has_suspicious_word",
    "num_suspicious_words",
    "entropy_host",
    "entropy_url",
    "has_login_token",
    "brand_in_subdomain_or_path",
    "digit_letter_ratio",
    "special_char_ratio",
    # -- Redirect / obfuscation signals (4) ---------------------------------
    "has_redirect_token",
    "redirect_token_count",
    "has_hex_encoding",
    "shortener_in_path",
]

assert len(FEATURE_NAMES) == 48, f"expected 48 features, got {len(FEATURE_NAMES)}"


def extract_features(url: str) -> dict:
    """Extract the 48 model features from a raw URL string.

    Always returns a dict with exactly the keys in ``FEATURE_NAMES`` and
    numeric (int/float) values - safe to feed straight into numpy.
    """
    raw = _normalise_url(url)
    parsed = urlparse(raw)

    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    subdomain, domain, suffix = _safe_extract(raw)

    lowered = raw.lower()
    decoded = unquote(lowered)

    # ---- word / character statistics -------------------------------------
    words = _split_words(hostname + path)
    word_lengths = [len(w) for w in words] or [0]

    num_digits = sum(c.isdigit() for c in raw)
    num_letters = sum(c.isalpha() for c in raw)
    num_special = sum(not c.isalnum() for c in raw)

    # ---- brand / suspicious keyword hits ---------------------------------
    brand_hits = {b for b in BRAND_KEYWORDS if b in decoded}
    suspicious_hits = {w for w in SUSPICIOUS_WORDS if w in decoded}

    # Impersonation test: the brand appears in the URL, but the registrable
    # domain label is not exactly that brand.
    #   paypal.com                 -> "paypal" == brand   -> legitimate
    #   paypal-verify-secure.xyz   -> "paypal-verify-secure" != brand -> signal
    #   paypal.com.secure-login.tk -> brand only in subdomain        -> signal
    #   example.com/paypal/login   -> brand only in path             -> signal
    domain_label = domain.lower()
    brand_off_domain = any(b in decoded and domain_label != b for b in brand_hits)

    # ---- build the feature vector ----------------------------------------
    features: dict[str, float] = {
        # Length features
        "url_length": len(raw),
        "hostname_length": len(hostname),
        "domain_length": len(domain),
        "path_length": len(path),
        "query_length": len(query),
        "num_subdomains": len([p for p in subdomain.split(".") if p]),
        "longest_word_length": max(word_lengths),
        "avg_word_length": round(sum(word_lengths) / len(word_lengths), 4),

        # Special character counts
        "num_dots": raw.count("."),
        "num_hyphens": raw.count("-"),
        "num_at": raw.count("@"),
        "num_slashes": raw.count("/"),
        "num_question": raw.count("?"),
        "num_equal": raw.count("="),
        "num_ampersand": raw.count("&"),
        "num_percent": raw.count("%"),
        "num_hash": raw.count("#"),
        "num_underscore": raw.count("_"),
        "num_tilde": raw.count("~"),
        "num_digits": num_digits,
        "num_letters": num_letters,
        "num_special_chars": num_special,

        # Domain / host structure
        "is_ip": int(bool(IP_PATTERN.match(hostname))),
        "has_https": int(raw.startswith("https://")),
        "tld_suspicious": int(suffix.lower() in SUSPICIOUS_TLDS),
        "tld_length": len(suffix),
        "dots_in_domain": domain.count(".") + subdomain.count("."),
        "hyphens_in_domain": hostname.count("-"),
        "digits_in_domain": sum(c.isdigit() for c in hostname),
        "port_present": _port_present(parsed),
        "is_shortened": int(
            f"{domain}.{suffix}".lower() in URL_SHORTENERS
            or hostname in URL_SHORTENERS
        ),
        "double_slash_in_path": int("//" in path),
        "hostname_is_punycode": int("xn--" in hostname),
        "domain_token_count": len(_split_words(domain)) or 1,

        # Lexical / brand signals
        "has_brand_kw": int(bool(brand_hits)),
        "num_brand_kw": len(brand_hits),
        "has_suspicious_word": int(bool(suspicious_hits)),
        "num_suspicious_words": len(suspicious_hits),
        "entropy_host": round(_entropy(hostname), 4),
        "entropy_url": round(_entropy(raw), 4),
        "has_login_token": int(
            any(t in decoded for t in ("login", "signin", "sign-in", "logon"))
        ),
        "brand_in_subdomain_or_path": int(brand_off_domain),
        "digit_letter_ratio": round(
            num_digits / num_letters, 4) if num_letters else 0.0,
        "special_char_ratio": round(num_special / len(raw), 4) if raw else 0.0,

        # Redirect / obfuscation signals
        "has_redirect_token": int(any(t in decoded for t in REDIRECT_TOKENS)),
        "redirect_token_count": sum(t in decoded for t in REDIRECT_TOKENS),
        "has_hex_encoding": int(bool(HEX_ENCODING_PATTERN.search(raw))),
        "shortener_in_path": int(
            any(s in decoded for s in URL_SHORTENERS if s not in hostname)
        ),
    }

    # Guarantee the contract: exactly FEATURE_NAMES, all numeric.
    return {name: _as_number(features.get(name, 0)) for name in FEATURE_NAMES}


def _port_present(parsed) -> int:
    """1 when the URL carries an explicit port, else 0.

    ``parsed.port`` raises ``ValueError`` for a non-numeric or out-of-range
    port (``https://host:abc/``, ``https://host:99999/``). Unhandled, that
    would abort feature extraction - and therefore the whole analysis - for a
    single malformed URL. An unparseable port still means the authority had a
    port component, so it counts as present.
    """
    try:
        return int(parsed.port is not None)
    except ValueError:
        return 1


def _as_number(value) -> float:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return value
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def feature_vector(url: str) -> list[float]:
    """Ordered list matching FEATURE_NAMES - handy for direct model input.

    Always returns exactly 48 finite floats, in FEATURE_NAMES order.
    """
    feats = extract_features(url)
    return [float(feats[name]) for name in FEATURE_NAMES]


# --------------------------------------------------------------------------
# Optional WHOIS enrichment (network-bound, NOT part of the model vector)
# --------------------------------------------------------------------------

def extract_whois_features(url: str, timeout: int = 2) -> dict:
    """Best-effort WHOIS lookup. Never raises.

    Returns domain age / expiry in days. Falls back to
    ``{"whois_available": 0}`` when the lookup fails or times out, so the
    caller can degrade gracefully (PRD risk: "WHOIS lookup latency spikes").
    """
    result = {
        "whois_available": 0,
        "domain_age_days": -1,
        "days_to_expiry": -1,
        "registrar": "",
        "creation_date": "",
    }

    try:
        import whois  # python-whois
        from datetime import datetime, timezone

        _, domain, suffix = _safe_extract(url)
        if not domain or not suffix:
            return result

        w = whois.whois(f"{domain}.{suffix}")
        creation = w.creation_date
        expiry = w.expiration_date
        if isinstance(creation, list):
            creation = creation[0]
        if isinstance(expiry, list):
            expiry = expiry[0]

        now = datetime.now(timezone.utc)
        if creation is not None:
            if creation.tzinfo is None:
                creation = creation.replace(tzinfo=timezone.utc)
            result["domain_age_days"] = (now - creation).days
            result["creation_date"] = creation.date().isoformat()
        if expiry is not None:
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            result["days_to_expiry"] = (expiry - now).days
        result["registrar"] = str(w.registrar or "")
        result["whois_available"] = 1
    except Exception:
        # WHOIS is unreliable by nature - swallow and degrade.
        pass

    return result


if __name__ == "__main__":  # quick manual smoke test
    import json

    for sample in (
        "https://www.google.com",
        "http://paypal-verify-secure.xyz/login?account=confirm",
        "http://192.168.1.10/secure/update.php",
    ):
        print(sample)
        print(json.dumps(extract_features(sample), indent=2)[:400], "...\n")
