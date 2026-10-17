"""Layer 1 - the 48 URL features (PRD section 5.2)."""

from __future__ import annotations

import math

import pytest

from ml.features import (
    FEATURE_NAMES,
    _entropy,
    _shannon_normalised,
    extract_features,
    feature_vector,
    registrable_domain,
)


# --------------------------------------------------------------------------
# Registrable domain
#
# This is security-relevant: brand ownership is decided by comparing
# registrable domains. A naive last-two-labels split returns "co.uk" for every
# .co.uk site, so two unrelated sites compare as EQUAL - matching too eagerly,
# which is the dangerous direction.
# --------------------------------------------------------------------------

@pytest.mark.parametrize("host,expected", [
    # Multi-part public suffixes - the cases a naive split gets wrong.
    ("shop.example.co.uk", "example.co.uk"),
    ("www.alamonet.co.uk", "alamonet.co.uk"),
    ("springloans.co.za", "springloans.co.za"),
    ("desa.com.tr", "desa.com.tr"),
    ("dio.es.gov.br", "dio.es.gov.br"),
    ("proctors.com.au", "proctors.com.au"),
    ("honda.com.pk", "honda.com.pk"),
    ("hunau.edu.cn", "hunau.edu.cn"),
    ("sub.example.co.jp", "example.co.jp"),
    # Plain two-label domains.
    ("example.com", "example.com"),
    ("a.b.c.example.com", "example.com"),
    ("WWW.Example.COM", "example.com"),
    ("example.com.", "example.com"),
])
def test_registrable_domain_handles_multi_part_suffixes(host, expected):
    assert registrable_domain(host) == expected


def test_unrelated_sites_under_a_public_suffix_are_not_equal():
    """The bug: both used to collapse to "co.uk" and compare as equal."""
    assert registrable_domain("shop.example.co.uk") != \
        registrable_domain("evil.co.uk")
    assert registrable_domain("bank.co.za") != registrable_domain("phish.co.za")


def test_subdomains_of_the_same_site_are_equal():
    """The property the check actually relies on."""
    assert registrable_domain("www.example.com") == \
        registrable_domain("login.example.com")


def test_ip_literals_are_returned_unchanged():
    assert registrable_domain("203.0.113.45") == "203.0.113.45"


def test_single_label_host_is_returned_unchanged():
    assert registrable_domain("localhost") == "localhost"


def test_empty_host_is_empty():
    assert registrable_domain("") == ""
    assert registrable_domain(".") == ""

# --------------------------------------------------------------------------
# Contract: exactly 48 features, stable order
# --------------------------------------------------------------------------

def test_feature_count_is_48():
    """PRD section 5.2 specifies 48 handcrafted features."""
    assert len(FEATURE_NAMES) == 48


def test_feature_names_are_unique_strings():
    assert all(isinstance(n, str) and n for n in FEATURE_NAMES)
    assert len(set(FEATURE_NAMES)) == len(FEATURE_NAMES)


def test_extract_features_returns_every_feature():
    features = extract_features("https://example.com/login")
    missing = [n for n in FEATURE_NAMES if n not in features]
    assert not missing, f"missing features: {missing}"


def test_feature_vector_length_and_order():
    """feature_vector() must line up index-for-index with FEATURE_NAMES."""
    url = "http://paypal-verify-secure.xyz/login?id=7"
    vector = feature_vector(url)
    features = extract_features(url)

    assert len(vector) == 48
    assert all(isinstance(v, float) for v in vector)
    assert all(math.isfinite(v) for v in vector)
    for name, value in zip(FEATURE_NAMES, vector):
        assert value == float(features[name]), f"order mismatch at {name}"


# --------------------------------------------------------------------------
# Brand impersonation - the single most important Layer 1 signal
# --------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "http://paypal-verify-secure.xyz/login",   # brand in the domain label
    "http://paypal.com.secure-login.tk/x",     # brand only in the subdomain
    "http://example.com/paypal/login",         # brand only in the path
    "https://amazon-account-verify.top/ap/signin",
])
def test_brand_off_domain_is_flagged(url):
    assert extract_features(url)["brand_in_subdomain_or_path"] == 1


@pytest.mark.parametrize("url", [
    "https://www.paypal.com/signin",
    "https://paypal.com",
    "https://www.amazon.com/ap/signin",
    "https://example.com/login",
])
def test_brand_on_own_domain_is_not_flagged(url):
    """A brand appearing on its own registrable domain is not impersonation."""
    assert extract_features(url)["brand_in_subdomain_or_path"] == 0


# --------------------------------------------------------------------------
# Structural features
# --------------------------------------------------------------------------

def test_https_flag():
    assert extract_features("https://example.com")["has_https"] == 1
    assert extract_features("http://example.com")["has_https"] == 0


def test_ip_address_host():
    features = extract_features("http://192.168.1.1/login")
    assert features["is_ip"] == 1


def test_shortener_detection():
    assert extract_features("http://bit.ly/2xYz")["is_shortened"] == 1
    assert extract_features("https://example.com/2xYz")["is_shortened"] == 0


def test_punycode_host_detection():
    assert extract_features("https://xn--80ak6aa92e.com/login")[
        "hostname_is_punycode"] == 1
    assert extract_features("https://example.com/login")[
        "hostname_is_punycode"] == 0


def test_subdomain_count():
    assert extract_features("https://sub.deep.example.co.uk/p")[
        "num_subdomains"] == 2
    assert extract_features("https://example.com/p")["num_subdomains"] == 0


def test_suspicious_word_count_is_ordered():
    """Credential-themed bait words should raise the count."""
    benign = extract_features("https://example.com/about")["num_suspicious_words"]
    bait = extract_features(
        "https://example.com/account/verify/secure/update"
    )["num_suspicious_words"]
    assert bait > benign


def test_length_features_are_consistent():
    url = "https://example.com/path?query=1"
    f = extract_features(url)
    assert f["url_length"] == len(url)
    assert f["query_length"] == len("query=1")


# --------------------------------------------------------------------------
# Entropy helpers
# --------------------------------------------------------------------------

def test_entropy_of_uniform_string_is_zero():
    assert _entropy("aaaaaaaa") == pytest.approx(0.0, abs=1e-9)


def test_entropy_increases_with_variety():
    assert _entropy("abcdefgh") > _entropy("aabbccdd") > _entropy("aaaaaaaa")


def test_shannon_normalised_is_bounded():
    """Normalised entropy must stay in [0, 1] - it is a model input."""
    for text in ("", "a", "abc", "9f3a2b7c1d", "a" * 200):
        value = _shannon_normalised(text)
        assert 0.0 <= value <= 1.0


def test_random_host_has_higher_entropy_than_word_host():
    random_host = extract_features(
        "http://xk3j9f2b7q1z.example.com/login")["entropy_host"]
    word_host = extract_features(
        "http://login.example.com/login")["entropy_host"]
    assert random_host > word_host


# --------------------------------------------------------------------------
# Robustness - the API must never 500 because of a weird URL
# --------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "",
    "   ",
    "not a url at all",
    "ftp://example.com/file",
    "javascript:alert(1)",
    "https://" + "a" * 500 + ".com",
    "http://example.com/../../etc/passwd",
    "https://example.com/%00%01%02",
    "https://exämple.com/login",
    "https://[2001:db8::1]/login",
    "http://example.com:8080/x",
])
def test_malformed_urls_do_not_raise(url):
    features = extract_features(url)
    vector = feature_vector(url)

    assert len(vector) == 48
    assert all(math.isfinite(v) for v in vector)
    assert set(FEATURE_NAMES) <= set(features)
