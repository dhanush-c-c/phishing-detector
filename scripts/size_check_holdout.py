#!/usr/bin/env python3
"""size_check_holdout.py - pre-scoring size check for the later-day holdout.

Counts only: applies the frozen --since filter and the frozen exclusion list (by
registered domain), then prints three numbers. It never prints URLs and never reads
or prints scores. Run it only on the pulled feed, after that file's sha256, download
timestamp and raw row count have been recorded.

  python scripts/size_check_holdout.py ^
      --feed data/eval/final/verified_online_<DATE>.csv

The counts mirror scripts/eval_url_layer.py: drop rows before --since, drop null
URLs, deduplicate by URL, map to registered domain, then remove domains in the
frozen exclusion list.
"""

from __future__ import annotations

import argparse
import os

import pandas as pd
import tldextract


def registered_domain(url: str) -> str:
    ext = tldextract.extract(str(url))
    if ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    return ext.domain.lower()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--feed", required=True, help="downloaded PhishTank CSV")
    ap.add_argument("--since", default="2026-10-18",
                    help="keep rows submitted on/after this UTC date")
    ap.add_argument("--exclude", default=os.path.join(
        "data", "eval", "final", "exclude_domains.csv"))
    args = ap.parse_args()

    feed = pd.read_csv(args.feed)
    if "url" not in feed.columns or "submission_time" not in feed.columns:
        print("feed is missing 'url' or 'submission_time'")
        return 1

    t = pd.to_datetime(feed["submission_time"], utc=True, errors="coerce")
    since = pd.Timestamp(args.since, tz="UTC")
    after = feed[t >= since].dropna(subset=["url"]).drop_duplicates("url").copy()

    exclude = set(pd.read_csv(args.exclude, usecols=["domain"])["domain"]
                  .astype(str).str.lower())
    after["domain"] = after["url"].map(registered_domain)
    kept = after[~after["domain"].isin(exclude)]

    print(f"rows_after_since: {len(after)}")
    print(f"rows_after_exclusion: {len(kept)}")
    print(f"unique_domains: {int(kept['domain'].nunique())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
