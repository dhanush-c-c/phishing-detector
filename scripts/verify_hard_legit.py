"""
verify_hard_legit.py - reproduce the hard-legit URL verification (report section 14).

For each row of data/eval/hard_legit.csv (by default the hand-curated batch2 rows)
this checks that the URL

  (a) loads,
  (b) ends on its expected registered domain (no cross-domain redirect),
  (c) keeps a meaningful path (no redirect to a generic homepage),
  (d) is not present in the training data.

The HTTP pass uses a browser User-Agent. Several legitimate hosts block plain
HTTP/HEAD, so ``--chrome`` retries the URLs that did not return 2xx/3xx in a headless
Chrome instance (the same driver the browser layers use). One JSON is written per
pass so the check can be re-run and audited.

This is a point-in-time check - legitimate sites change - so pass ``--date`` and keep
it with the output.

Run from the project root:
    python -m scripts.verify_hard_legit
    python -m scripts.verify_hard_legit --all --chrome --date 2026-10-17
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pandas as pd  # noqa: E402
import requests  # noqa: E402

from ml.features import registrable_domain  # noqa: E402

DEFAULT_CSV = os.path.join("data", "eval", "hard_legit.csv")
TRAINING_CSV = os.path.join("data", "processed", "features.csv")
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36")
HEADERS = {"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9",
           "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}


def _reg(u: str) -> str:
    return registrable_domain(urlparse(u).hostname or "")


def _path(u: str) -> str:
    return urlparse(u).path or "/"


def _title(html: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""


def _training_domains() -> set[str]:
    if not os.path.exists(TRAINING_CSV):
        return set()
    df = pd.read_csv(TRAINING_CSV, usecols=["domain"])
    return set(df["domain"].dropna().astype(str).str.lower())


def http_check(url: str, timeout: int = 20) -> dict:
    try:
        r = requests.get(url, headers=HEADERS, allow_redirects=True, timeout=timeout)
        return {"http_status": r.status_code, "final_url": r.url,
                "title": _title(r.text), "http_err": None}
    except Exception as exc:  # noqa: BLE001 - reported, never fatal
        return {"http_status": None, "final_url": None, "title": "",
                "http_err": f"{type(exc).__name__}: {exc}"[:120]}


def chrome_check(rows: list[dict], settle: float = 1.5) -> list[dict]:
    """Retry ``rows`` (dicts with url/category/expected_domain/in_training) in Chrome."""
    from backend.engines.behavior_engine import create_driver

    driver = create_driver()
    out = []
    try:
        for row in rows:
            final, title, err = None, "", None
            try:
                driver.get(row["url"])
                time.sleep(settle)
                final, title = driver.current_url, (driver.title or "")[:120]
            except Exception as exc:  # noqa: BLE001
                err = type(exc).__name__
                try:
                    final, title = driver.current_url, (driver.title or "")[:120]
                except Exception:  # noqa: BLE001
                    pass
            out.append({"url": row["url"], "category": row["category"],
                        "expected_domain": row["expected_domain"],
                        "in_training": row["in_training"],
                        "final_url": final, "title": title, "err": err})
    finally:
        try:
            driver.quit()
        except Exception:  # noqa: BLE001
            pass
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csv", default=DEFAULT_CSV)
    ap.add_argument("--all", action="store_true",
                    help="verify every row, not just the 'batch2' rows")
    ap.add_argument("--chrome", action="store_true",
                    help="retry non-2xx URLs in headless Chrome")
    ap.add_argument("--date", default=None, help="run date recorded in the JSON")
    ap.add_argument("--json", default=os.path.join(
        "data", "eval", "hard_legit_verify_http.json"))
    ap.add_argument("--chrome-json", default=os.path.join(
        "data", "eval", "hard_legit_verify_selenium.json"))
    args = ap.parse_args()

    df = pd.read_csv(args.csv)
    if not args.all and "source" in df.columns:
        df = df[df["source"].astype(str).str.contains("batch2", na=False)]
    train = _training_domains()

    rows = []
    for _, row in df.iterrows():
        url = row["url"]
        expected = _reg(url)
        res = http_check(url)
        rows.append({
            "url": url, "category": row.get("category", ""),
            "expected_domain": expected, "in_training": expected in train,
            "http_status": res["http_status"], "final_url": res["final_url"],
            "final_domain": _reg(res["final_url"]) if res["final_url"] else None,
            "title": res["title"], "http_err": res["http_err"],
            "orig_path": _path(url),
            "final_path": _path(res["final_url"]) if res["final_url"] else None,
        })
        print(f"{res['http_status']}  {url}")

    with open(args.json, "w", encoding="utf-8") as fh:
        json.dump({"date": args.date, "kind": "http",
                   "method": "GET, browser UA, follow redirects", "checks": rows},
                  fh, indent=2)
    print(f"[verify] wrote {args.json}")

    if args.chrome:
        todo = [r for r in rows
                if not (r["http_status"] and 200 <= r["http_status"] < 400)]
        print(f"[verify] chrome retry: {len(todo)} URLs")
        chunk = chrome_check(todo)
        with open(args.chrome_json, "w", encoding="utf-8") as fh:
            json.dump({"date": args.date, "kind": "headless-chrome",
                       "method": "selenium get + current_url/title",
                       "checks": chunk}, fh, indent=2)
        print(f"[verify] wrote {args.chrome_json}")


if __name__ == "__main__":
    main()
