"""
Synthetic URL dataset generator.

The PRD specifies PhishTank (phishing) + Alexa Top 1M (legitimate) as the
training sources. Both require manual download / registration, so this module
produces a realistic stand-in dataset that lets the whole pipeline be trained
and demoed immediately.

The generator models the actual structural patterns that separate phishing
URLs from legitimate ones - it is NOT random noise. Once you download the real
PhishTank and Alexa CSVs into ``data/raw/``, ``build_dataset.py`` will
automatically prefer them and this module becomes a fallback.

Replace this data with the real datasets before publishing accuracy numbers.
"""

from __future__ import annotations

import random

RANDOM_SEED = 42

# --------------------------------------------------------------------------
# Legitimate URL building blocks
# --------------------------------------------------------------------------

LEGIT_DOMAINS = [
    "google.com", "youtube.com", "facebook.com", "amazon.com", "wikipedia.org",
    "twitter.com", "instagram.com", "linkedin.com", "reddit.com", "netflix.com",
    "microsoft.com", "apple.com", "github.com", "stackoverflow.com", "medium.com",
    "nytimes.com", "bbc.co.uk", "cnn.com", "walmart.com", "target.com",
    "ebay.com", "paypal.com", "chase.com", "wellsfargo.com", "bankofamerica.com",
    "hdfcbank.com", "icicibank.com", "sbi.co.in", "axisbank.com", "kotak.com",
    "flipkart.com", "myntra.com", "zomato.com", "swiggy.com", "paytm.com",
    "irctc.co.in", "nptel.ac.in", "sjb-it.edu.in", "vit.ac.in", "iisc.ac.in",
    "dropbox.com", "adobe.com", "spotify.com", "steampowered.com", "discord.com",
    "zoom.us", "slack.com", "notion.so", "figma.com", "canva.com",
    "cloudflare.com", "digitalocean.com", "aws.amazon.com", "azure.microsoft.com",
    "python.org", "nodejs.org", "docker.com", "kubernetes.io", "npmjs.com",
    "mozilla.org", "w3.org", "ietf.org", "archive.org", "booking.com",
    "airbnb.com", "uber.com", "ola.cabs.in", "makemytrip.com", "indigo.in",
    "thehindu.com", "indianexpress.com", "timesofindia.indiatimes.com",
]

LEGIT_SUBDOMAINS = [
    "", "", "", "", "www", "www", "www", "mail", "docs", "api", "support",
    "help", "accounts", "cdn", "static", "blog", "news", "store", "shop",
    "developer", "community", "status", "login", "my", "portal",
]

LEGIT_PATHS = [
    "/", "/", "/", "/about", "/about-us", "/contact", "/products", "/services",
    "/pricing", "/blog", "/news", "/careers", "/faq", "/terms", "/privacy",
    "/login", "/signin", "/register", "/account", "/account/settings",
    "/dashboard", "/docs/getting-started", "/docs/api/v2/reference",
    "/en/us/help/article/12345", "/search", "/category/electronics",
    "/products/laptop-model-x1", "/products/1234567", "/user/profile",
    "/support/ticket/98765", "/static/images/logo.png", "/assets/app.min.js",
    "/wp-content/uploads/2024/01/report.pdf", "/index.html", "/home",
    "/v2/api/v1/users/42/details", "/collections/spring-sale",
]

LEGIT_QUERIES = [
    "", "", "", "", "", "", "", "?page=2", "?id=1024", "?q=wireless+headphones",
    "?category=books&sort=price", "?utm_source=newsletter", "?lang=en",
    "?ref=homepage", "?page=3&limit=25", "?q=python+tutorial",
]

LEGIT_SCHEMES = ["https://"] * 23 + ["http://"]

# Some perfectly legitimate sites use TLDs that "look" suspicious. Including
# them prevents the model from learning "unusual TLD => phishing", which is a
# classic overfitting trap on this problem.
LEGIT_ODD_TLDS = [
    "info", "net", "co", "online", "site", "store", "shop", "club", "live",
    "space", "website", "buzz", "icu", "top", "xyz", "dev", "app", "io",
]

# Messy-but-legitimate URL shapes: long CDN paths, tracking params, deep
# subdomains, hyphenated hostnames. Real Alexa traffic is full of these.
MESSY_SUBDOMAINS = [
    "cdn-assets", "static-prod", "api-v2", "images-01", "eu-west-1",
    "user-content", "media-cache", "edge-cache", "staging-preview",
]

MESSY_PATHS = [
    "/api/v2/users/8f3a2b1c-4d5e-6f70-8192-a3b4c5d6e7f8/orders",
    "/assets/2026/09/build-a7f3c9d2e1.min.js",
    "/shop/product/electronics/laptop/ultrabook-14-inch-16gb-512gb-ssd",
    "/search?q=best+wireless+headphones+under+5000&sort=price_desc&page=3",
    "/track?utm_source=google&utm_medium=cpc&utm_campaign=sep_sale_2026",
    "/blog/2026/09/11/how-to-configure-a-reverse-proxy-with-nginx",
    "/download/file?token=aB3xK9mQ2pL7&expires=1787000000",
    "/-/media/images/hero-banner-desktop-2x.png",
]

# --------------------------------------------------------------------------
# Phishing URL building blocks
# --------------------------------------------------------------------------

PHISH_BRANDS = [
    "paypal", "amazon", "google", "facebook", "apple", "netflix", "microsoft",
    "instagram", "whatsapp", "linkedin", "dropbox", "adobe", "ebay", "steam",
    "hdfcbank", "icicibank", "sbi", "axisbank", "paytm", "phonepe", "netbanking",
    "wellsfargo", "chase", "citibank", "binance", "coinbase", "metamask",
    "outlook", "office365", "icloud", "dhl", "fedex", "usps", "roblox",
]

PHISH_TLDS = [
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "link",
    "buzz", "icu", "cyou", "sbs", "monster", "rest", "zip", "mov", "live",
    "online", "site", "website", "space", "store", "shop", "club", "info",
    "net", "com", "org", "co", "in",
]

PHISH_KEYWORDS = [
    "login", "signin", "verify", "verification", "secure", "security",
    "account", "update", "confirm", "validation", "authenticate", "password",
    "billing", "invoice", "payment", "wallet", "recover", "unlock", "suspend",
    "alert", "limited", "urgent", "expire", "webscr", "banking", "customer",
    "support", "refund", "gift", "bonus", "prize", "claim",
]

PHISH_PATH_WORDS = [
    "login", "signin", "verify", "account", "update", "secure", "confirm",
    "billing", "payment", "auth", "webscr", "cmd", "session", "token",
    "validate", "recovery", "unlock", "verify-account", "myaccount",
]

PHISH_FREE_HOSTS = [
    "000webhostapp.com", "weebly.com", "wixsite.com", "blogspot.com",
    "github.io", "netlify.app", "vercel.app", "glitch.me", "repl.co",
    "hostinger.site", "infinityfreeapp.com", "byethost.com", "freehostia.com",
]

PHISH_SHORTENERS = [
    "bit.ly", "tinyurl.com", "is.gd", "cutt.ly", "rb.gy", "shorturl.at",
    "t.co", "ow.ly", "clck.ru", "surl.li",
]

TYPOSQUAT_MAP = {
    "a": ["4", "a"], "e": ["3", "e"], "i": ["1", "l", "i"], "o": ["0", "o"],
    "l": ["1", "l"], "s": ["5", "s"], "g": ["9", "g"], "b": ["6", "b"],
}


def _typosquat(brand: str, rng: random.Random) -> str:
    """Apply character substitutions to a brand name (paypal -> paypa1)."""
    out = []
    for ch in brand:
        choices = TYPOSQUAT_MAP.get(ch)
        out.append(rng.choice(choices) if choices else ch)
    return "".join(out)


def _random_token(rng: random.Random, min_len: int = 6, max_len: int = 22) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(min_len, max_len)))


def _random_ip(rng: random.Random) -> str:
    return ".".join(str(rng.randint(1, 254)) for _ in range(4))


# --------------------------------------------------------------------------
# Generators
# --------------------------------------------------------------------------

def generate_legitimate_urls(n: int, seed: int = RANDOM_SEED) -> list[str]:
    """Produce n realistic legitimate URLs.

    ~22% of them are deliberately "messy" - long hyphenated subdomains, deep
    CDN paths, tracking query strings, and less-common TLDs - so that the
    classifier cannot separate the classes on surface noise alone.
    """
    rng = random.Random(seed)
    urls: list[str] = []
    while len(urls) < n:
        if rng.random() < 0.22:
            # ---- messy but legitimate ----
            domain = rng.choice(LEGIT_DOMAINS)
            base = domain.split(".")[0]
            host = f"{rng.choice(MESSY_SUBDOMAINS)}.{base}.{domain.split('.', 1)[1]}"
            urls.append(
                rng.choice(LEGIT_SCHEMES) + host + rng.choice(MESSY_PATHS))
            continue

        domain = rng.choice(LEGIT_DOMAINS)
        # Occasionally swap in an unusual-but-legitimate TLD.
        if rng.random() < 0.08:
            domain = domain.split(".")[0] + "." + rng.choice(LEGIT_ODD_TLDS)

        sub = rng.choice(LEGIT_SUBDOMAINS)
        host = f"{sub}.{domain}" if sub else domain
        urls.append(
            rng.choice(LEGIT_SCHEMES)
            + host
            + rng.choice(LEGIT_PATHS)
            + rng.choice(LEGIT_QUERIES)
        )
    return urls


def generate_phishing_urls(n: int, seed: int = RANDOM_SEED + 1) -> list[str]:
    """Produce n phishing URLs spread across the real-world attack patterns.

    Two things keep this realistic rather than trivially separable:
      * ~70% of phishing URLs use HTTPS. Per PRD section 2.1, modern phishing
        kits ship with valid free TLS certificates precisely so that
        "is it https?" stops being a useful signal.
      * ~18% are "clean" phishing URLs - .com/.net host, short path, no
        suspicious keywords - which is what evades keyword heuristics.
    """
    rng = random.Random(seed)
    urls: list[str] = []

    # Weighted attack-pattern selection.
    patterns = [
        ("brand_keyword_tld", 24),   # paypal-secure-login.xyz/verify
        ("brand_subdomain", 15),     # paypal.com.secure-login.xyz/account
        ("typosquat", 12),           # paypa1-verify.top/login
        ("ip_host", 8),              # http://203.0.113.45/paypal/login.php
        ("free_host", 9),            # paypal-verify.000webhostapp.com
        ("long_random_path", 8),     # http://evil.xyz/a8f3.../login
        ("at_obfuscation", 5),       # http://paypal.com@evil.tk/login
        ("shortener_redirect", 6),   # bit.ly/3xK9pQ?redirect=paypal
        ("port_and_path", 4),        # http://185.44.12.9:8080/paypal/verify
        ("hex_encoded", 4),          # %70%61%79%70%61%6c in path
        ("clean_phish", 18),         # hard cases: looks almost legitimate
    ]
    pattern_names = [p for p, _ in patterns]
    weights = [w for _, w in patterns]

    while len(urls) < n:
        pattern = rng.choices(pattern_names, weights=weights, k=1)[0]
        brand = rng.choice(PHISH_BRANDS)
        tld = rng.choice(PHISH_TLDS)
        kw = rng.choice(PHISH_KEYWORDS)
        path_word = rng.choice(PHISH_PATH_WORDS)

        # Modern phishing kits are served over HTTPS.
        scheme = "https://" if rng.random() < 0.70 else "http://"

        if pattern == "brand_keyword_tld":
            sep = rng.choice(["-", "-", "", "."])
            extra = rng.choice(PHISH_KEYWORDS)
            host = f"{brand}{sep}{kw}{rng.choice(['-', ''])}{extra}.{tld}"
            path = rng.choice([f"/{path_word}", f"/{path_word}.php",
                               f"/{path_word}.html", f"/{path_word}/index.php",
                               f"/{path_word}?session={_random_token(rng, 8, 16)}"])

        elif pattern == "brand_subdomain":
            host = f"{brand}.com.{kw}-{rng.choice(PHISH_KEYWORDS)}.{tld}"
            path = f"/{path_word}"

        elif pattern == "typosquat":
            host = f"{_typosquat(brand, rng)}-{kw}.{tld}"
            path = rng.choice([f"/{path_word}", f"/{path_word}/login.php",
                               f"/{path_word}.aspx"])

        elif pattern == "ip_host":
            scheme = "http://"  # IP hosts essentially never have valid TLS
            host = _random_ip(rng)
            path = f"/{brand}/{path_word}.php"

        elif pattern == "free_host":
            host = f"{brand}-{kw}.{rng.choice(PHISH_FREE_HOSTS)}"
            path = f"/{path_word}"

        elif pattern == "long_random_path":
            host = f"{kw}-{_random_token(rng, 5, 10)}.{tld}"
            path = "/" + "/".join(
                _random_token(rng, 6, 14) for _ in range(rng.randint(2, 4)))
            path += f"/{path_word}.php"

        elif pattern == "at_obfuscation":
            scheme = "http://"
            host = f"{brand}.com@{kw}-{_random_token(rng, 4, 9)}.{tld}"
            path = f"/{path_word}"

        elif pattern == "shortener_redirect":
            host = rng.choice(PHISH_SHORTENERS)
            path = f"/{_random_token(rng, 6, 8)}?redirect={brand}.com/{path_word}"

        elif pattern == "port_and_path":
            scheme = "http://"
            host = f"{_random_ip(rng)}:{rng.choice([8080, 8443, 8000, 3000, 5000])}"
            path = f"/{brand}/{path_word}"

        elif pattern == "hex_encoded":
            host = f"{brand}-{kw}.{tld}"
            encoded = "".join(f"%{ord(c):02x}" for c in path_word)
            path = f"/{encoded}"

        else:  # clean_phish - the hard cases
            # A short, tidy URL on a mainstream TLD with no scary keywords.
            host = f"{_random_token(rng, 5, 9)}{rng.choice(['', '', '-', '.'])}{rng.choice(['com', 'net', 'org', 'co'])}"
            path = rng.choice([
                "/", "/index.html", "/home", "/portal", "/signin",
                f"/{_random_token(rng, 4, 7)}",
            ])

        urls.append(f"{scheme}{host}{path}")

    return urls


def build_sample_dataset(n_per_class: int = 10000) -> tuple[list[str], list[str]]:
    """Return (urls, labels) with a balanced 50/50 split."""
    legit = generate_legitimate_urls(n_per_class)
    phish = generate_phishing_urls(n_per_class)
    return legit + phish, [0] * len(legit) + [1] * len(phish)


if __name__ == "__main__":
    legit = generate_legitimate_urls(5)
    phish = generate_phishing_urls(12)
    print("LEGITIMATE")
    for u in legit:
        print("  ", u)
    print("\nPHISHING")
    for u in phish:
        print("  ", u)
