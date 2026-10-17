"""
Check whether "false positives" are actually label noise.

The end-to-end validation reports a 20.6% false-alarm rate over held-out
domains drawn from a ranked list. But a top-1M list is built from traffic, and
the obscure end of it contains parked domains, expired domains, SEO spam and
typosquats that receive traffic precisely *because* they are malicious. Several
flagged domains look like exactly that.

So the 20.6% figure may overstate the model's error rate: some of those are not
false positives at all, they are mislabelled negatives.

This script tests that directly. It cross-references the evaluated domains
against the full phishing feed corpus - 746,289 URLs from Phishing.Database,
URLhaus and OpenPhish - and splits the flagged set into:

  * **confirmed label noise** - the domain appears in a phishing feed
  * **unresolved** - it does not, so the flag is either a true false positive or
    the feeds simply have not seen it

Usage:
    python scripts/label_noise_audit.py docs/e2e_validation.json
    python scripts/label_noise_audit.py docs/e2e_validation.json --json docs/label_noise.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend import config  # noqa: E402
from ml.build_dataset import PHISHING_FEEDS, _first_existing, _read_feed  # noqa: E402
from ml.features import registrable_domain  # noqa: E402


def _registrable(host: str) -> str:
    """Registrable domain, e.g. "example.co.uk".

    Must use tldextract rather than a last-two-labels split. The naive version
    returned "co.za" for "springloans.co.za" and "co.uk" for "shop.example.co.uk",
    so every domain under a public suffix collapsed to the same key and the
    audit reported spurious matches against the phishing feeds.
    """
    return registrable_domain(host)


def load_feed_domains() -> tuple[set[str], dict]:
    """Registrable domains appearing anywhere in the phishing feeds."""
    domains: set[str] = set()
    sources = []
    for label, filenames, kind in PHISHING_FEEDS:
        path = _first_existing(*filenames)
        if not path:
            continue
        urls = _read_feed(path, kind)
        before = len(domains)
        for url in urls:
            host = urlparse(url if "//" in url else "//" + url).hostname
            if host:
                domains.add(_registrable(host))
        sources.append({"name": label, "urls": len(urls),
                        "new_domains": len(domains) - before})
    return domains, {"sources": sources, "unique_domains": len(domains)}


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Cross-reference evaluated domains against phishing feeds")
    parser.add_argument("results", nargs="?",
                        default=os.path.join("docs", "e2e_validation.json"))
    parser.add_argument("--json", default=None)
    args = parser.parse_args()

    if not os.path.exists(args.results):
        raise SystemExit(f"[audit] not found: {args.results}")

    with open(args.results, encoding="utf-8") as fh:
        payload = json.load(fh)

    records = payload.get("records") or []
    if not records:
        raise SystemExit("[audit] no records in the results file")

    feed_domains, feed_provenance = load_feed_domains()
    print(f"[audit] phishing feeds: {feed_provenance['unique_domains']:,} unique "
          f"registrable domains")

    flagged_hosts = {r["url"] for r in (payload.get("summary") or {})
                     .get("flagged_urls") or []}

    evaluated, in_feed_flagged, in_feed_clean = [], [], []
    for record in records:
        if not record.get("ok"):
            continue
        host = urlparse(record["url"]).hostname or ""
        domain = _registrable(host)
        flagged = record["url"] in flagged_hosts
        hit = domain in feed_domains
        evaluated.append((domain, flagged, hit))
        if hit and flagged:
            in_feed_flagged.append((domain, record["url"], record.get("confidence")))
        elif hit and not flagged:
            in_feed_clean.append((domain, record["url"]))

    total = len(evaluated)
    flagged = [e for e in evaluated if e[1]]
    clean = [e for e in evaluated if not e[1]]

    print(f"\n[eaudit] evaluated            : {total}")
    print(f"[audit] flagged              : {len(flagged)}")
    print(f"[audit] clean                : {len(clean)}")

    print("\n" + "=" * 72)
    print("FLAGGED DOMAINS THAT APPEAR IN A PHISHING FEED")
    print("=" * 72)
    if in_feed_flagged:
        for domain, url, conf in in_feed_flagged:
            print(f"  conf={conf:<8} {domain:<40} {url}")
    else:
        print("  (none)")

    print("\n" + "=" * 72)
    print("CLEAN DOMAINS THAT APPEAR IN A PHISHING FEED (missed detections)")
    print("=" * 72)
    if in_feed_clean:
        for domain, url in in_feed_clean:
            print(f"  {domain:<40} {url}")
    else:
        print("  (none)")

    confirmed = len(in_feed_flagged)
    if flagged:
        print(f"\n  Of the {len(flagged)} flagged domains, {confirmed} appear in a "
              f"phishing feed.")
        adjusted = (len(flagged) - confirmed) / total
        print(f"  Unresolved false-alarm rate: {adjusted:.4f} "
              f"({adjusted:.2%}) - down from "
              f"{len(flagged) / total:.4f} ({len(flagged) / total:.2%})")

    result = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "evaluated": total,
        "flagged": len(flagged),
        "clean": len(clean),
        "feed_provenance": feed_provenance,
        "flagged_in_feed": [
            {"domain": d, "url": u, "confidence": c} for d, u, c in in_feed_flagged
        ],
        "clean_in_feed": [{"domain": d, "url": u} for d, u in in_feed_clean],
        "observed_false_alarm_rate": round(len(flagged) / total, 4),
        "unresolved_false_alarm_rate": round(
            (len(flagged) - confirmed) / total, 4),
        "note": ("Domains present in a phishing feed are mislabelled negatives, "
                 "not false positives. The unresolved rate is an upper bound on "
                 "the model's true false-alarm rate, since feeds are incomplete."),
    }

    if args.json:
        os.makedirs(os.path.dirname(args.json) or ".", exist_ok=True)
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
        print(f"\n[audit] wrote {args.json}")


if __name__ == "__main__":
    main()
