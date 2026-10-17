"""
fetch_phishtank.py - download the PhishTank verified-online feed for the later-day holdout.

The PhishTank data URL embeds your application key, so this script

  * reads the key from the PHISHTANK_API_KEY environment variable (never an argument, so
    it does not land in shell history),
  * never prints the URL or the key,
  * streams the file to disk and records its sha256, size, download time (UTC) and row
    count in a sidecar provenance file BEFORE the CSV is opened for the size check.

Set the key for the current shell session only, for example:

    $env:PHISHTANK_API_KEY = "<key>"     # PowerShell; do not paste the key into any log
    python -m scripts.fetch_phishtank --date 2026-10-24

Output: data/eval/final/verified_online_<DATE>.csv plus a matching .provenance.txt.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from datetime import datetime, timezone

import pandas as pd
import requests

OUT_DIR = os.path.join("data", "eval", "final")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--date", required=True, help="pull date, YYYY-MM-DD")
    ap.add_argument("--out-dir", default=OUT_DIR)
    ap.add_argument("--timeout", type=int, default=120)
    args = ap.parse_args()

    key = os.environ.get("PHISHTANK_API_KEY", "").strip()
    if not key:
        sys.exit("PHISHTANK_API_KEY is not set. Set it for this session only; see the docstring.")

    os.makedirs(args.out_dir, exist_ok=True)
    csv_path = os.path.join(args.out_dir, f"verified_online_{args.date}.csv")
    prov_path = os.path.join(args.out_dir, f"verified_online_{args.date}.provenance.txt")

    url = f"https://data.phishtank.com/data/{key}/online-valid.csv"
    started = datetime.now(timezone.utc).isoformat()
    digest = hashlib.sha256()
    size = 0
    with requests.get(url, stream=True, timeout=args.timeout) as resp:
        resp.raise_for_status()
        with open(csv_path, "wb") as fh:
            for chunk in resp.iter_content(chunk_size=1 << 16):
                fh.write(chunk)
                digest.update(chunk)
                size += len(chunk)

    sha = digest.hexdigest()
    rows = len(pd.read_csv(csv_path))

    with open(prov_path, "w", encoding="utf-8") as fh:
        fh.write(f"source: PhishTank verified-online (online-valid.csv)\n"
                 f"pull_date: {args.date}\n"
                 f"downloaded_utc: {started}\n"
                 f"file: {csv_path}\n"
                 f"sha256: {sha}\n"
                 f"bytes: {size}\n"
                 f"rows: {rows}\n")

    print(f"[fetch] {csv_path}")
    print(f"[fetch] sha256 {sha}")
    print(f"[fetch] bytes {size}  rows {rows}")
    print(f"[fetch] provenance {prov_path}")


if __name__ == "__main__":
    main()
