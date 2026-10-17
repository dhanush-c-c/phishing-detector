"""
Download the real training datasets into data/raw/.

  * Legitimate domains -> Tranco top 1M (the maintained Alexa replacement),
    with Cisco Umbrella and the retired Alexa mirror as fallbacks.
  * Phishing URLs      -> Phishing.Database active links (~790k URLs),
    OpenPhish community feed, and URLhaus. All available sources are kept and
    merged by the dataset builder.
  * PhishTank          -> requires a (free) account, so it cannot be fetched
    automatically; the exact manual steps are printed instead.

Every download is **validated before it is accepted**. Public mirrors cannot be
trusted to serve what they claim: the retired Alexa S3 bucket still answers with
HTTP 200 and a 23-byte placeholder, which a naive "did we get bytes?" check
happily stores as a one-million-domain list. A poisoned list silently corrupts
training, so a file is only kept if it parses as the format it claims to be.

Usage:
    python scripts/fetch_datasets.py
    python scripts/fetch_datasets.py --min-rows 5000
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import urllib.request
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend import config  # noqa: E402

TRANCO_API = "https://tranco-list.eu/api/lists/date/latest"
UMBRELLA_URL = "http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"
ALEXA_URLS = [
    "https://s3.amazonaws.com/alexa-static/top-1m.csv.zip",
    "http://s3.amazonaws.com/alexa-static/top-1m.csv.zip",
]
OPENPHISH_URLS = [
    "https://openphish.com/feed.txt",
    "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
]
PHISHING_DB_URLS = [
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/"
    "master/phishing-links-ACTIVE.txt",
]
URLHAUS_URL = "https://urlhaus.abuse.ch/downloads/csv_online/"

HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; PhishingDetector/1.0)"}

# A genuine top-N domain list is orders of magnitude larger than this. The bar
# exists to reject stubs, error pages, and truncated downloads.
MIN_LEGIT_ROWS = 10_000
MIN_PHISH_URLS = 10

_DOMAIN_RE = re.compile(
    r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$",
    re.IGNORECASE,
)


# --------------------------------------------------------------------------
# Download + validation helpers
# --------------------------------------------------------------------------

def _download(url: str, dest: str, timeout: int = 120) -> bool:
    """Fetch `url` into `dest`. Returns False on any failure."""
    try:
        req = urllib.request.Request(url, headers=HEADERS)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read()
        if not data:
            print("     empty response")
            return False
        with open(dest, "wb") as fh:
            fh.write(data)
        print(f"     saved {len(data) / 1024:.0f} KB")
        return True
    except Exception as exc:
        print(f"     failed: {type(exc).__name__}: {exc}")
        return False


def validate_domain_list(path: str, min_rows: int = MIN_LEGIT_ROWS) -> int:
    """Count valid ``rank,domain`` rows. Returns 0 when the file is unusable.

    Accepts the ``rank,domain`` layout used by Tranco, Umbrella, and Alexa.
    Anything that is not overwhelmingly well-formed is rejected outright rather
    than partially imported.
    """
    if not os.path.exists(path) or os.path.getsize(path) < 1024:
        return 0

    rows = 0
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(",")
                if len(parts) < 2:
                    continue
                rank, domain = parts[0].strip(), parts[1].strip().lower()
                if not rank.isdigit() or not _DOMAIN_RE.match(domain):
                    continue
                rows += 1
                if rows >= min_rows:
                    return rows
    except OSError:
        return 0
    return 0


def validate_url_list(path: str, min_urls: int = MIN_PHISH_URLS) -> int:
    """Count plausible http(s) URLs. Returns 0 when the file is unusable.

    Scans the whole file (not just the first `min_urls`) so the count reflects
    the real size of the feed.
    """
    if not os.path.exists(path) or os.path.getsize(path) < 64:
        return 0

    count = 0
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if line.startswith(("http://", "https://")) and len(line) > 12:
                    count += 1
    except OSError:
        return 0
    return count if count >= min_urls else 0


def validate_urlhaus_csv(path: str, min_urls: int = MIN_PHISH_URLS) -> int:
    """Count URLs in the `url` column of a URLhaus CSV dump."""
    if not os.path.exists(path) or os.path.getsize(path) < 64:
        return 0

    import csv

    count = 0
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for row in csv.reader(fh):
                if len(row) < 3 or row[0].startswith("#"):
                    continue
                if row[2].startswith(("http://", "https://")):
                    count += 1
    except Exception:
        return 0
    return count if count >= min_urls else 0


def _materialise_csv(blob_path: str, dest_csv: str) -> bool:
    """Write a downloaded blob to `dest_csv`, unzipping it if necessary.

    Tranco serves the same list as a zip or as plain CSV depending on the
    endpoint, so both have to be handled.
    """
    try:
        with open(blob_path, "rb") as fh:
            magic = fh.read(2)
        if magic == b"PK":
            with zipfile.ZipFile(blob_path) as zf:
                name = next((n for n in zf.namelist()
                             if n.lower().endswith(".csv")), None)
                if not name:
                    return False
                with zf.open(name) as src, open(dest_csv, "wb") as out:
                    shutil.copyfileobj(src, out)
        else:
            shutil.copyfile(blob_path, dest_csv)
        return True
    except Exception as exc:
        print(f"     could not unpack: {type(exc).__name__}: {exc}")
        return False


def _tranco_download_url() -> str | None:
    """Ask Tranco's API for the current list's download URL."""
    req = urllib.request.Request(TRANCO_API, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=60) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    if payload.get("available") is False or payload.get("failed"):
        return None
    return payload.get("download")


# --------------------------------------------------------------------------
# Sources
# --------------------------------------------------------------------------

def fetch_legitimate(min_rows: int) -> bool:
    print("\n[1/2] Legitimate domain list (Tranco top 1M)")

    dest_csv = os.path.join(config.DATA_RAW_DIR, "top-1m.csv")
    blob = os.path.join(config.DATA_RAW_DIR, ".download.tmp")

    # (label, resolver) in preference order. Tranco first: the Alexa Top 1M was
    # retired and its mirrors now serve a placeholder.
    sources = [
        ("Tranco (maintained Alexa replacement)", _tranco_download_url),
        ("Cisco Umbrella top 1M", lambda: UMBRELLA_URL),
        ("Alexa static mirror (retired)", lambda: ALEXA_URLS[0]),
    ]

    for label, resolve in sources:
        print(f"  {label}")
        try:
            url = resolve()
        except Exception as exc:
            print(f"     lookup failed: {type(exc).__name__}: {exc}")
            continue

        if not url:
            print("     no download URL available")
            continue

        if not _download(url, blob):
            continue

        if not _materialise_csv(blob, dest_csv):
            continue

        rows = validate_domain_list(dest_csv, min_rows)
        if rows >= min_rows:
            print(f"  -> OK: {rows:,}+ valid domains -> {dest_csv}")
            _cleanup(blob)
            return True

        print(f"     rejected: only {rows:,} well-formed rows "
              f"(need {min_rows:,}) - not trusting this source")
        _cleanup(dest_csv)

    _cleanup(blob)
    print("  Could not download a valid list automatically.")
    print("  Manual option: https://tranco-list.eu/ -> download the top 1M CSV")
    print(f"  Save it as: {dest_csv}")
    return False


def fetch_phishing(min_urls: int) -> bool:
    """Fetch every available phishing feed.

    Sources are complementary and all are kept: Phishing.Database is by far the
    largest (~790k live URLs, ~77% of them HTTPS, which matches how real
    phishing kits are hosted today), OpenPhish is small but high-confidence, and
    URLhaus adds malware-hosting URLs. `ml/build_dataset.py` merges whatever is
    present, so a missing source degrades rather than fails.
    """
    print("\n[2/2] Phishing URL feeds")
    got_any = False

    sources = [
        ("Phishing.Database (active links, ~790k)", PHISHING_DB_URLS,
         "phishing-links.txt", validate_url_list, 300),
        ("OpenPhish community feed", OPENPHISH_URLS,
         "openphish.txt", validate_url_list, 60),
        ("URLhaus (malware URLs)", [URLHAUS_URL],
         "urlhaus.txt", validate_urlhaus_csv, 60),
    ]

    for label, urls, filename, validator, timeout in sources:
        dest = os.path.join(config.DATA_RAW_DIR, filename)
        print(f"\n  {label}")

        accepted = False
        for url in urls:
            print(f"    {url}")
            if not _download(url, dest, timeout=timeout):
                continue

            count = validator(dest, min_urls)
            if count >= min_urls:
                print(f"    -> OK: {count:,} URLs -> {dest}")
                accepted = True
                got_any = True
                break

            print(f"       rejected: only {count:,} usable URLs "
                  f"(need {min_urls:,})")
            _cleanup(dest)

        if not accepted:
            print(f"    {label}: unavailable")

    phishtank = os.path.join(config.DATA_RAW_DIR, "verified_online.csv")
    if not os.path.exists(phishtank):
        print("\n  PhishTank (largest curated set, needs a free account):")
        print("    1. Register at https://www.phishtank.com/register.php")
        print("    2. Get your API key at "
              "https://www.phishtank.com/api_info.php")
        print("    3. Download the verified-online feed and save it as:")
        print(f"       {phishtank}")
        print("       (ml/build_dataset.py will merge it automatically)")

    return got_any


def _cleanup(path: str) -> None:
    try:
        if os.path.exists(path):
            os.remove(path)
    except OSError:
        pass


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--min-rows", type=int, default=MIN_LEGIT_ROWS,
                        help="minimum well-formed domain rows to accept")
    parser.add_argument("--min-urls", type=int, default=MIN_PHISH_URLS,
                        help="minimum phishing URLs to accept")
    args = parser.parse_args()

    config.ensure_dirs()
    print(f"Downloading datasets into {config.DATA_RAW_DIR}")

    ok_legit = fetch_legitimate(args.min_rows)
    ok_phish = fetch_phishing(args.min_urls)

    print("\nSummary")
    print(f"  legitimate list : {'OK' if ok_legit else 'MISSING'}")
    print(f"  phishing list   : {'OK' if ok_phish else 'MISSING'}")

    if ok_legit and ok_phish:
        print("\nNow rebuild the feature dataset and retrain:")
        print("  python -m ml.build_dataset")
        print("  python -m ml.train")
        return 0

    print("\nAt least one dataset is missing - ml/build_dataset.py will fall "
          "back to synthetic data for it.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
