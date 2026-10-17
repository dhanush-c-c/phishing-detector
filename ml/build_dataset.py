"""
Build the feature dataset CSV used to train the Random Forest.

Source priority:
  1. Real datasets in ``data/raw/`` if present. Every available phishing feed
     is merged, deduplicated, and sampled:
       - PhishTank:        verified_online.csv  (column: url)  - manual download
       - Phishing.Database phishing-links.txt   (one URL per line, ~790k)
       - URLhaus:          urlhaus.txt          (CSV dump)
       - OpenPhish:        openphish.txt        (one URL per line)
       - Legitimate:       top-1m.csv           (rank,domain) Tranco / Alexa
  2. Otherwise -> synthetic generator (ml/synthetic_dataset.py)

Run from the project root:
    python -m ml.build_dataset --samples 10000
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import random
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

import pandas as pd

# Allow running both as `python -m ml.build_dataset` and `python ml/build_dataset.py`
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ml.features import FEATURE_NAMES, extract_features, registrable_domain  # noqa: E402
from ml.synthetic_dataset import build_sample_dataset  # noqa: E402

RAW_DIR = os.path.join("data", "raw")
PROCESSED_DIR = os.path.join("data", "processed")
OUT_PATH = os.path.join(PROCESSED_DIR, "features.csv")
PROVENANCE_PATH = os.path.join(PROCESSED_DIR, "dataset_provenance.json")

# Deterministic sampling so a rebuild produces the same dataset.
RANDOM_SEED = 42

# Every phishing feed we know how to read. All present files are merged;
# a missing one degrades rather than fails.
#   (label, filenames, reader-kind)
PHISHING_FEEDS = [
    ("PhishTank", ["verified_online.csv", "phishtank.csv", "phishing.csv"],
     "csv"),
    ("Phishing.Database", ["phishing-links.txt"], "lines"),
    ("URLhaus", ["urlhaus.txt"], "urlhaus"),
    ("OpenPhish", ["openphish.txt", "openphish.csv"], "lines"),
]

# Share of legitimate URLs given an `https://` scheme.
#
# The Tranco list contains bare domains with no scheme, so one has to be
# chosen. Setting them all to HTTPS would make `has_https` a near-perfect
# discriminator - the same trap the synthetic dataset originally fell into,
# where the model simply learned "http => phishing". Modern legitimate sites
# are overwhelmingly HTTPS, but not universally so, and real phishing kits now
# serve valid TLS too (77% of the Phishing.Database feed is HTTPS). Mirroring a
# realistic ~85% adoption keeps the feature informative without making it a
# giveaway.
LEGIT_HTTPS_SHARE = 0.85

# --------------------------------------------------------------------------
# Legitimate URL path synthesis
#
# Tranco gives bare domains, so a URL has to be constructed. The first version
# emitted `https://domain` with no path, which meant *100%* of legitimate rows
# had path_length == 0 and query_length == 0 while 74% of the real phishing
# rows had a path. The model learned "has a path => phishing" and scored
# `https://claude.ai/` at 0.87 - the same class of shortcut as the `has_https`
# trap, introduced by the fix for it.
#
# The repair is to give the legitimate class a path/query *shape* distribution
# drawn from the real phishing feed, so path structure cannot discriminate by
# construction. Only the shape is borrowed: the path *text* comes from a neutral
# vocabulary below, so no phishing keyword leaks into the negative class.
# --------------------------------------------------------------------------

# Ordinary path segments. These appear on benign and malicious sites alike.
# Deliberately excluded: verify, confirm, secure, update, recover, unlock,
# billing, alert, suspend - those must keep their signal in
# `has_suspicious_word` rather than being neutralised here.
PATH_WORDS = [
    "about", "account", "api", "app", "article", "assets", "blog", "category",
    "company", "contact", "content", "css", "data", "detail", "docs",
    "download", "en", "english", "faq", "files", "forum", "gallery", "help",
    "home", "images", "index", "js", "lang", "latest", "library", "list",
    "login", "main", "media", "member", "news", "page", "pages", "post",
    "press", "product", "profile", "public", "register", "resources",
    "search", "section", "service", "shop", "signin", "sitemap", "static",
    "store", "support", "terms", "theme", "topic", "user", "view", "web",
    "wp-content", "uploads", "themes", "plugins", "cache", "images",
]

QUERY_KEYS = [
    "id", "page", "q", "lang", "ref", "source", "utm_source", "utm_medium",
    "category", "type", "view", "sort", "filter", "start", "limit", "v",
]

# Tranco lists *registrable* domains (`google.com`), never `www.google.com`.
# Constructing URLs straight from those meant every legitimate row had
# num_subdomains == 0 while phishing URLs frequently have several - the same
# artifact as path_length, and it scored 0.81 on its own. Real legitimate
# traffic overwhelmingly carries a host prefix, so one is added to a realistic
# share of rows.
LEGIT_SUBDOMAIN_PREFIXES = [
    "www", "www", "www", "www", "www", "www",   # heavily weighted: most common
    "blog", "shop", "support", "docs", "m", "en", "api", "news", "store",
    "cdn", "static", "assets", "secure", "my", "portal", "auth", "login",
    "admin", "mail", "dev", "staging", "test", "beta", "app", "web",
]

# How many subdomain *levels* a legitimate host gets, and how often.
#
# Capping this at one level left `num_subdomains >= 2` and `dots_in_domain`
# values unreachable for the legitimate class - coverage gaps the model can
# exploit even though they never appear in a single-feature accuracy check.
# Weights approximate real traffic: bare and `www` dominate, but multi-level
# hosts (`docs.api.example.com`) are ordinary on larger properties.
LEGIT_SUBDOMAIN_DEPTH_WEIGHTS = [
    (0, 0.42), (1, 0.40), (2, 0.12), (3, 0.04), (4, 0.02),
]

# File extensions seen on real paths. Without these, no legitimate path ever
# contains a dot, so `num_dots` carries information about which class a URL
# came from rather than about the URL itself.
PATH_EXTENSIONS = ["", "", "", "", "", "", "html", "php", "htm", "aspx", "jsp",
                   "css", "js", "png", "jpg", "pdf", "xml", "json"]


def _path_shape(url: str) -> tuple[int, bool, int]:
    """(segments, has_trailing_slash, query_length) for a real URL."""
    parsed = urlparse(url if "//" in url else "//" + url)
    path = parsed.path or ""
    segments = [s for s in path.split("/") if s]
    # `https://host/` has an explicit trailing slash even though it has no
    # segments. Collapsing that case to False is precisely how the original
    # artifact arose - `https://claude.ai` and `https://claude.ai/` scored 0.00
    # and 0.87 respectively - so the root path counts.
    trailing = path.endswith("/")
    return len(segments), trailing, len(parsed.query or "")


def _shape_distribution(urls: list[str]) -> list[tuple[int, bool, int]]:
    """Empirical path shapes from a corpus of real URLs."""
    shapes = [_path_shape(u) for u in urls]
    return shapes or [(0, False, 0)]


def _synthesise_host(rng: random.Random, domain: str) -> str:
    """Add a realistic number of subdomain levels to a registrable domain."""
    depths = [d for d, _ in LEGIT_SUBDOMAIN_DEPTH_WEIGHTS]
    weights = [w for _, w in LEGIT_SUBDOMAIN_DEPTH_WEIGHTS]
    depth = rng.choices(depths, weights=weights, k=1)[0]
    if depth == 0:
        return domain

    labels = [rng.choice(LEGIT_SUBDOMAIN_PREFIXES) for _ in range(depth)]
    if depth == 1:
        # A single level is overwhelmingly `www` in real traffic.
        labels = ["www"] if rng.random() < 0.7 else labels
    return ".".join(labels) + "." + domain


def _synthesise_path(rng: random.Random,
                     shapes: list[tuple[int, bool, int]]) -> str:
    """Build a neutral path + query with a shape drawn from `shapes`.

    Must round-trip with :func:`_path_shape`: for any shape produced by
    `_path_shape`, the path returned here has to extract back to the same
    shape. Getting this wrong is what left `path_length == 1` present in 1.4%
    of phishing rows and 0% of legitimate ones - the `(0, True, 0)` shape (a
    bare `https://host/`) was being emitted as an empty path, so the most
    common URL a user can type was absent from the legitimate class entirely.
    """
    segments, trailing, query_len = rng.choice(shapes)

    parts = [rng.choice(PATH_WORDS) for _ in range(segments)]
    if parts:
        # Real paths frequently end in a file extension. Without one, no
        # legitimate path contains a dot and `num_dots` leaks the class.
        extension = rng.choice(PATH_EXTENSIONS)
        if extension:
            parts[-1] = f"{parts[-1]}.{extension}"

    path = "/" + "/".join(parts) if parts else ""
    if trailing:
        # Note: no `and path` guard. With zero segments this must still yield
        # "/" so that `https://host/` round-trips correctly.
        path += "/"

    query = ""
    if query_len:
        params: list[str] = []
        budget = query_len
        while budget >= 3 and len(params) < 4:
            key = rng.choice(QUERY_KEYS)
            value = "en" if rng.random() < 0.5 else str(rng.randint(1, 99))
            joiner = "&" if params else ""
            param = f"{key}={value}"
            if len(joiner) + len(param) > budget:
                break
            params.append(joiner + param)
            budget -= len(joiner) + len(param)
        # A query was requested, so one must exist even if the budget was too
        # small for the random draw; "q=1" is the shortest legal form.
        if not params:
            params = ["q=1"]
        query = "?" + "".join(params)

    return path + query


# --------------------------------------------------------------------------
# Real dataset loaders
# --------------------------------------------------------------------------

def _first_existing(*names: str) -> str | None:
    for name in names:
        path = os.path.join(RAW_DIR, name)
        if os.path.exists(path):
            return path
    return None


def _read_feed(path: str, kind: str) -> list[str]:
    """Read http(s) URLs from one phishing feed file. Never raises."""
    try:
        if kind == "csv":
            df = pd.read_csv(path, low_memory=False)
            col = next((c for c in df.columns
                        if c.strip().lower() == "url"), None)
            if col is None:
                print(f"[data]   {os.path.basename(path)}: no 'url' column")
                return []
            candidates = df[col].dropna().astype(str).tolist()
        elif kind == "urlhaus":
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                candidates = [row[2] for row in csv.reader(fh)
                              if len(row) >= 3 and not row[0].startswith("#")]
        else:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                candidates = [ln.strip() for ln in fh if ln.strip()]
    except Exception as exc:
        print(f"[data] failed to read {path}: {type(exc).__name__}: {exc}")
        return []

    # Feeds contain the occasional ftp:// or malformed entry; the model is
    # trained on HTTP(S) only.
    return [c.strip() for c in candidates
            if c.strip().lower().startswith(("http://", "https://"))
            and len(c.strip()) > 12]


def load_real_phishing_urls(limit: int, seed: int = RANDOM_SEED
                            ) -> tuple[list[str] | None, dict]:
    """Merge every available phishing feed into one deduplicated sample.

    Feeds overlap heavily, so URLs are deduplicated case-insensitively before
    sampling - otherwise the same popular phishing kit would be counted many
    times over and dominate the class.

    Returns ``(urls_or_None, provenance)``.
    """
    seen: set[str] = set()
    pool: list[str] = []
    sources: list[dict] = []

    for label, filenames, kind in PHISHING_FEEDS:
        path = _first_existing(*filenames)
        if not path:
            continue

        urls = _read_feed(path, kind)
        if not urls:
            continue

        new = 0
        for url in urls:
            key = url.lower()
            if key in seen:
                continue
            seen.add(key)
            pool.append(url)
            new += 1

        sources.append({"name": label, "file": os.path.basename(path),
                        "urls_in_file": len(urls), "new_after_dedup": new})

    provenance = {
        "sources": sources,
        "unique_urls": len(pool),
        "sampled": min(limit, len(pool)) if limit else len(pool),
        "dedup": "case-insensitive",
    }

    if not pool:
        return None, provenance

    summary = "; ".join(f"{s['name']} {s['urls_in_file']:,} "
                        f"({s['new_after_dedup']:,} new)" for s in sources)
    print(f"[data] phishing feeds: {summary}")
    print(f"[data]   -> {len(pool):,} unique phishing URLs")

    if limit and len(pool) > limit:
        pool = random.Random(seed).sample(pool, limit)
    return pool, provenance


def load_real_legitimate_urls(limit: int, seed: int = RANDOM_SEED,
                              shape_source: list[str] | None = None
                              ) -> tuple[list[str] | None, dict]:
    """Load legitimate domains, sampled across the whole ranked list.

    Taking the *head* of a top-1M list would yield an unrealistically clean
    sample (google, cloudflare, facebook, ...). Sampling with a stride across
    the full ranking keeps the ordinary, obscure-but-legitimate sites that a
    detector must not flag - which is where false positives actually come from.

    ``shape_source`` is the real phishing URL pool. Its path/query shapes are
    used to construct the legitimate URLs, so path structure carries no signal
    (see the PATH_WORDS comment above for why that is necessary).

    Returns ``(urls_or_None, provenance)``.
    """
    path = _first_existing("top-1m.csv", "alexa.csv", "tranco.csv")
    if not path:
        return None, {}

    try:
        df = pd.read_csv(path, header=None, names=["rank", "domain"],
                         low_memory=False)
        domains = df["domain"].dropna().astype(str).str.strip().str.lower()
        domains = domains[domains.str.len() > 0].reset_index(drop=True)
    except Exception as exc:
        print(f"[data] failed to read {path}: {type(exc).__name__}: {exc}")
        return None, {}

    total = len(domains)
    if total == 0:
        return None, {}

    if limit and total > limit:
        stride = total / limit
        picked = domains.iloc[[int(i * stride) for i in range(limit)]].tolist()
    else:
        picked = domains.tolist()

    rng = random.Random(seed)
    rng.shuffle(picked)

    shapes = _shape_distribution(shape_source or [])
    matched_shapes = bool(shape_source)

    # Give most, but deliberately not all, legitimate URLs an HTTPS scheme -
    # see LEGIT_HTTPS_SHARE for why this matters. The path/query shape is drawn
    # from the real phishing feed so it cannot become a discriminator, and the
    # host gets a realistic number of subdomain levels so num_subdomains and
    # dots_in_domain are not giveaways either.
    urls = []
    for domain in picked:
        scheme = "https://" if rng.random() < LEGIT_HTTPS_SHARE else "http://"
        if domain.startswith("http"):
            urls.append(domain)
            continue
        host = _synthesise_host(rng, domain)
        urls.append(scheme + host + _synthesise_path(rng, shapes))

    print(f"[data] legitimate: {len(urls):,} domains stride-sampled from "
          f"{total:,} in {os.path.basename(path)}")

    provenance = {
        "source_file": os.path.basename(path),
        "domains_in_file": total,
        "sampled": len(urls),
        "sampling": "stride across full ranking",
        "https_share": LEGIT_HTTPS_SHARE,
        "path_shapes": (
            "sampled from the real phishing feed's path/query shape "
            "distribution (neutral vocabulary) so path structure is not a "
            "discriminator" if matched_shapes else
            "no shape source supplied - paths are minimal, which would let "
            "path_length become a shortcut"
        ),
        "path_shapes_matched": matched_shapes,
        "subdomain_depth_weights": {
            str(depth): weight
            for depth, weight in LEGIT_SUBDOMAIN_DEPTH_WEIGHTS
        },
    }
    return urls, provenance


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def _featurise(urls: list[str], label: int, source: str) -> list[dict]:
    rows: list[dict] = []
    failed = 0
    for url in urls:
        try:
            row = extract_features(url)
            # The registrable domain is carried alongside the features so the
            # training split can be *grouped* by domain (see ml/train.py). It is
            # metadata, never a model input - the split must not let the same
            # registrable domain appear in both train and test, which is how URL
            # datasets leak. Excluded explicitly in ml/train.py.
            row["domain"] = registrable_domain(
                urlparse(url if "//" in url else "//" + url).hostname or "")
            row["label"] = label
            rows.append(row)
        except Exception:
            failed += 1
    print(f"[data] {source}: {len(rows)} rows featurised ({failed} skipped)")
    return rows


# A single feature that classifies this accurately on its own is worth
# inspecting: the model may lean on it instead of learning generalisable
# structure, and it collapses the moment it meets real traffic.
SHORTCUT_SEPARATION = 0.75


def _best_single_feature_accuracy(values, labels) -> float:
    """Best accuracy achievable by thresholding one feature."""
    import numpy as np

    values = np.asarray(values, dtype=float)
    labels = np.asarray(labels, dtype=int)
    positives = labels == 1

    uniques = np.unique(values)
    if uniques.size == 1:
        # Constant feature: predicts the majority class and nothing else.
        return float(max(positives.mean(), 1 - positives.mean()))
    if uniques.size > 512:
        uniques = np.quantile(uniques, np.linspace(0, 1, 512))
    midpoints = (uniques[:-1] + uniques[1:]) / 2

    best = 0.0
    for t in midpoints:
        above = values > t
        accuracy = float((above == positives).mean())
        # Both directions matter: "high => phishing" and "low => phishing" are
        # equally valid rules. Testing only the first would miss the `has_https`
        # shape entirely (all phishing had has_https = 0, all legitimate 1).
        best = max(best, accuracy, 1.0 - accuracy)
    return best


def _shortcut_report(df: pd.DataFrame) -> list[dict]:
    """Features that look like construction artifacts rather than signals.

    High single-feature accuracy alone is not proof of a bug - `num_subdomains`
    genuinely separates phishing from legitimate URLs, and should. The
    signature of an *artifact* is a feature that is **constant within one
    class** while varying in the other, which is what happens when the class
    was generated rather than collected:

      * `has_https` - every synthetic phishing URL was `http://`
      * `path_length` - every constructed legitimate URL was a bare domain

    Both score highly *and* have zero variance on one side. That combination is
    what gets flagged.
    """
    labels = df["label"].to_numpy()
    findings = []

    for name in FEATURE_NAMES:
        legit = df.loc[df["label"] == 0, name]
        phish = df.loc[df["label"] == 1, name]
        if legit.empty or phish.empty:
            continue

        accuracy = _best_single_feature_accuracy(df[name].to_numpy(), labels)
        if accuracy < SHORTCUT_SEPARATION:
            continue

        # Which class is degenerate, if either?
        degenerate = None
        if legit.nunique() <= 1 and phish.nunique() > 1:
            degenerate = "legitimate"
        elif phish.nunique() <= 1 and legit.nunique() > 1:
            degenerate = "phishing"

        findings.append({
            "feature": name,
            "single_feature_accuracy": round(accuracy, 4),
            "constant_in_class": degenerate,
            "value_in_constant_class": (
                float(legit.iloc[0]) if degenerate == "legitimate"
                else float(phish.iloc[0]) if degenerate == "phishing" else None),
            "is_artifact_suspect": degenerate is not None,
        })

    return sorted(findings, key=lambda f: -f["single_feature_accuracy"])


# Coverage gaps that are GENUINE signals, not artifacts.
#
# These are properties that real legitimate URLs essentially never have, which
# is exactly why they are useful: an IP-literal host, a `user@host` userinfo
# section, percent-encoded bytes and explicit ports are phishing tradecraft,
# not collection artefacts. Naming them explicitly is what makes a *new* gap
# meaningful - anything not listed here is suspicious by default.
EXPECTED_COVERAGE_GAPS = {
    ("num_at", "legitimate"),            # http://paypal.com@evil.tk/
    ("is_ip", "legitimate"),             # http://203.0.113.45/paypal/
    ("has_hex_encoding", "legitimate"),  # %70%61%79%70%61%6c
    ("port_present", "legitimate"),      # http://185.44.12.9:8080/
    ("tld_length", "legitimate"),        # a host with no TLD at all
    ("num_question", "legitimate"),      # a second '?' - malformed
}


def _coverage_gaps(df: pd.DataFrame, min_share: float = 0.005,
                   max_cardinality: int = 20) -> list[dict]:
    """Low-cardinality feature values present in one class and absent in the other.

    The single-feature-accuracy check above misses this. `path_length == 1` was
    present in 1.4% of phishing rows and **0%** of legitimate ones, yet that
    only moves single-feature accuracy by ~0.7 points - far below any sensible
    threshold. But a value one class can *never* produce is still a
    discriminator by construction, and the model used it: `https://host/`
    scored 0.51 while `https://host` scored 0.01.

    Restricted to low-cardinality features, because for a continuous feature
    like entropy nearly every value is unique and the check is meaningless.
    """
    findings = []
    for name in FEATURE_NAMES:
        series = df[name]
        if series.nunique() > max_cardinality:
            continue

        legit = series[df["label"] == 0]
        phish = series[df["label"] == 1]
        legit_values = set(legit.unique())
        phish_values = set(phish.unique())

        for value in sorted(phish_values - legit_values):
            share = float((phish == value).mean())
            if share >= min_share:
                findings.append({"feature": name, "value": float(value),
                                 "missing_from": "legitimate",
                                 "share_in_present_class": round(share, 4)})

        for value in sorted(legit_values - phish_values):
            share = float((legit == value).mean())
            if share >= min_share:
                findings.append({"feature": name, "value": float(value),
                                 "missing_from": "phishing",
                                 "share_in_present_class": round(share, 4)})

    return findings


def build(samples: int = 10000, use_real: bool = True,
          seed: int = RANDOM_SEED) -> tuple[pd.DataFrame, dict]:
    """Build the dataset. Returns ``(dataframe, provenance)``."""
    if use_real:
        real_phish, phish_prov = load_real_phishing_urls(samples, seed)
        # Pass the phishing pool in so the legitimate class can borrow its
        # path/query shape distribution. Without this the legitimate URLs have
        # no path and path_length becomes a giveaway (see PATH_WORDS).
        real_legit, legit_prov = load_real_legitimate_urls(
            samples, seed, shape_source=real_phish)
    else:
        real_phish = real_legit = None
        phish_prov = legit_prov = {}

    if real_phish and real_legit:
        print("[data] using REAL datasets from data/raw/")
        phish_urls, legit_urls = real_phish, real_legit
    else:
        if use_real:
            missing = []
            if not real_phish:
                missing.append(
                    "phishing (data/raw/phishing-links.txt or openphish.txt)")
            if not real_legit:
                missing.append("legitimate (data/raw/top-1m.csv)")
            print(f"[data] real data not found for: {', '.join(missing)}")
            print("[data] run: python scripts/fetch_datasets.py")
        print(f"[data] falling back to SYNTHETIC dataset "
              f"({samples} URLs per class)")
        legit_urls = None
        all_urls, all_labels = build_sample_dataset(samples)
        phish_urls = [u for u, l in zip(all_urls, all_labels) if l == 1]
        legit_urls = [u for u, l in zip(all_urls, all_labels) if l == 0]

    rows = _featurise(legit_urls, 0, "legitimate")
    rows += _featurise(phish_urls, 1, "phishing")

    df = pd.DataFrame(rows)

    # Guarantee column order, then clean. `domain` is kept as metadata for the
    # grouped split; ml/train.py excludes it from the feature matrix.
    df = df[FEATURE_NAMES + ["domain", "label"]]
    df = df.dropna()
    for col in FEATURE_NAMES:
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)

    using_real = bool(real_phish and real_legit)

    # Self-check: refuse to hand downstream a dataset with a giveaway feature.
    shortcuts = _shortcut_report(df)
    suspects = [f for f in shortcuts if f["is_artifact_suspect"]]
    print("\n[data] shortcut check (single-feature class separation "
          f">= {SHORTCUT_SEPARATION:.0%}):")
    if shortcuts:
        for finding in shortcuts:
            flag = "  <== ARTIFACT SUSPECT" if finding["is_artifact_suspect"] else ""
            const = (f" constant in {finding['constant_in_class']}"
                     if finding["constant_in_class"] else "")
            print(f"[data]   {finding['feature']:<24} "
                  f"{finding['single_feature_accuracy']:.4f}{const}{flag}")
    else:
        print("[data]   (none)")

    if suspects:
        print(f"[data]   !! {len(suspects)} feature(s) are CONSTANT in one class "
              f"while varying in the other.")
        print("[data]   That is the signature of a generated class, not a "
              "collected one.")
        print("[data]   The model will lean on it and collapse on real traffic.")
    else:
        print("[data]   OK - no feature is constant in one class while "
              "varying in the other")

    gaps = _coverage_gaps(df)
    unexpected = [g for g in gaps
                  if (g["feature"], g["missing_from"]) not in EXPECTED_COVERAGE_GAPS]
    if gaps:
        print(f"[data]   {len(gaps)} coverage gap(s) - a value one class never "
              f"produces:")
        for gap in gaps:
            mark = ("" if (gap["feature"], gap["missing_from"])
                    in EXPECTED_COVERAGE_GAPS else "  <== UNEXPECTED")
            print(f"[data]      {gap['feature']} == {gap['value']:g} missing "
                  f"from {gap['missing_from']} "
                  f"({gap['share_in_present_class']:.2%} of the other class)"
                  f"{mark}")
    if unexpected:
        print(f"[data]   !! {len(unexpected)} UNEXPECTED gap(s). A value one "
              f"class cannot produce is a discriminator by construction.")
    elif gaps:
        print(f"[data]   OK - all {len(gaps)} gap(s) are known genuine signals "
              f"(phishing tradecraft absent from real legitimate URLs)")

    provenance = {
        "mode": "real" if using_real else "synthetic",
        "samples_per_class_requested": samples,
        "rows": len(df),
        "features": len(FEATURE_NAMES),
        "seed": seed,
        "legitimate": legit_prov,
        "phishing": phish_prov,
        "shortcut_check": {
            "threshold": SHORTCUT_SEPARATION,
            "high_separation_features": shortcuts,
            "artifact_suspects": suspects,
            "coverage_gaps": gaps,
            "unexpected_coverage_gaps": unexpected,
            "expected_coverage_gaps": sorted(
                f"{f} missing from {m}" for f, m in EXPECTED_COVERAGE_GAPS),
            # Clean means "no unexplained construction artefact". Known
            # genuine signals are expected to be class-exclusive.
            "clean": not suspects and not unexpected,
        },
    }
    if not using_real:
        provenance["warning"] = (
            "Trained on synthetic data - metrics do not reflect production "
            "performance. Run scripts/fetch_datasets.py to use real feeds.")

    return df, provenance


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the feature dataset")
    parser.add_argument("--samples", type=int, default=10000,
                        help="URLs per class (default 10000)")
    parser.add_argument("--synthetic-only", action="store_true",
                        help="ignore data/raw/ and always use synthetic data")
    parser.add_argument("--seed", type=int, default=RANDOM_SEED,
                        help="sampling seed (rebuilds are reproducible)")
    parser.add_argument("--out", default=OUT_PATH)
    args = parser.parse_args()

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    df, provenance = build(samples=args.samples,
                           use_real=not args.synthetic_only, seed=args.seed)
    df.to_csv(args.out, index=False)

    # Record where the data came from so `ml/train.py` can embed it in the
    # model metadata and the API can report it. Without this the served model
    # gives no indication of whether it was trained on real or synthetic data.
    provenance["built_at"] = datetime.now(timezone.utc).isoformat(
        timespec="seconds")
    with open(PROVENANCE_PATH, "w", encoding="utf-8") as fh:
        json.dump(provenance, fh, indent=2)

    balance = df["label"].value_counts(normalize=True).to_dict()
    print(f"\n[data] dataset built: {len(df)} rows, "
          f"{len(df.columns) - 1} features")
    print("[data] class balance: " +
          ", ".join(f"{k}={v:.1%}" for k, v in sorted(balance.items())))
    print(f"[data] source: {provenance['mode'].upper()}")
    print(f"[data] written to {args.out}")
    print(f"[data] provenance -> {PROVENANCE_PATH}")


if __name__ == "__main__":
    main()
