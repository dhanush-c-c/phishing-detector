"""
Hard-legitimate false-positive check - test plan Part 2, section 7.

Scores a hand-curated set of real, legitimate URLs that *look* risky (long
paths, query strings, hyphens, subdomains, bank/payment logins, .in/.co.in
domains) and reports the false-positive rate of the URL layer on them.

Two guards keep the number honest:

1. Overlap filter - any URL whose registrable domain appears in the training
   data is dropped. A hard set that the model already trained on proves nothing.
2. Optional --live - HEAD-checks each remaining URL and reports which ones did
   not load. "Belongs to the real organization" still needs a human eye; the
   checker can only confirm the host answers.

Run from the project root:
    python -m scripts.check_hard_legit
    python -m scripts.check_hard_legit --live
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pandas as pd  # noqa: E402

from backend.fusion import verdict_for  # noqa: E402
from ml.features import registrable_domain  # noqa: E402

DEFAULT_CSV = os.path.join("data", "eval", "hard_legit.csv")
TRAINING_CSV = os.path.join("data", "processed", "features.csv")
FLAGGED_TIERS = {"phishing", "suspicious"}


def _registrable_for_url(url: str) -> str:
    host = urlparse(url).hostname or ""
    return registrable_domain(host)


def _training_domains() -> set[str]:
    if not os.path.exists(TRAINING_CSV):
        return set()
    df = pd.read_csv(TRAINING_CSV, usecols=["domain"])
    return set(df["domain"].dropna().astype(str))


def run(csv_path: str = DEFAULT_CSV, live: bool = False) -> dict:
    if not os.path.exists(csv_path):
        raise SystemExit(f"[hardlegit] set not found: {csv_path}")

    entries = pd.read_csv(csv_path).to_dict("records")
    known = _training_domains()

    kept, dropped = [], []
    for row in entries:
        dom = _registrable_for_url(row["url"])
        if dom and dom in known:
            dropped.append({**row, "domain": dom})
        else:
            kept.append({**row, "domain": dom})

    print(f"[hardlegit] seed entries: {len(entries)}  "
          f"kept: {len(kept)}  dropped (domain in training): {len(dropped)}")

    from backend.engines.url_engine import analyze_url

    results = []
    for row in kept:
        try:
            res = analyze_url(row["url"])
            score = float(res.get("url_score", 0.0))
            err = res.get("error")
        except Exception as exc:  # pragma: no cover - reported, not fatal
            score, err = 0.0, f"{type(exc).__name__}: {exc}"
        tier = verdict_for(score)["verdict"]
        results.append({**row, "url_score": round(score, 4),
                        "verdict": tier, "flagged": tier in FLAGGED_TIERS,
                        "error": err})

    flagged = [r for r in results if r["flagged"]]
    n = len(results)
    fpr = (len(flagged) / n) if n else 0.0

    print(f"[hardlegit] false-positive rate: {fpr:.2%} on {n} sites")
    if flagged:
        print("[hardlegit] flagged (false positives):")
        for r in sorted(flagged, key=lambda r: -r["url_score"]):
            print(f"[hardlegit]   {r['url_score']:.3f}  {r['url']}")

    live_report = None
    if live:
        live_report = _check_live(results)
        print(f"[hardlegit] live check: {live_report['alive']}/"
              f"{live_report['checked']} answered")

    return {
        "entries": len(entries),
        "kept": n,
        "dropped_training_overlap": [
            {"url": d["url"], "domain": d["domain"]} for d in dropped],
        "false_positive_rate": round(fpr, 4),
        "flagged": [{"url": r["url"], "url_score": r["url_score"]}
                    for r in flagged],
        "results": results,
        "live": live_report,
        "note": "seed set; expand to 100+ entries and hand-verify ownership "
                "before quoting the FPR as final",
    }


def _check_live(results: list[dict], timeout: int = 8) -> dict:
    import requests

    checked = alive = 0
    dead = []
    for r in results:
        checked += 1
        try:
            resp = requests.head(r["url"], timeout=timeout, allow_redirects=True)
            if resp.status_code < 400:
                alive += 1
            else:
                dead.append({"url": r["url"], "status": resp.status_code})
        except Exception as exc:
            dead.append({"url": r["url"], "status": f"{type(exc).__name__}"})
    return {"checked": checked, "alive": alive, "unreachable": dead}


def main() -> None:
    parser = argparse.ArgumentParser(description="Hard legit FPR check")
    parser.add_argument("--csv", default=DEFAULT_CSV)
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--json", default=None)
    args = parser.parse_args()

    report = run(args.csv, live=args.live)
    if args.json:
        os.makedirs(os.path.dirname(os.path.abspath(args.json)), exist_ok=True)
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
        print(f"[hardlegit] report -> {args.json}")


if __name__ == "__main__":
    main()
