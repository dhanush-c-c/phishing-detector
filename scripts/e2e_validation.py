"""
End-to-end validation against genuinely held-out legitimate domains.

Why this exists
---------------
Every accuracy figure in the README that involves the browser layers comes from
a 40-URL hand-picked list. The 50,000-row real-data table only exercises Layer 1,
because behavioral and visual analysis need a live browser.

That leaves one number unmeasured: the **end-to-end false-alarm rate**. The
operating-point analysis puts the URL layer at 3.22% at the 0.30 band edge, but
the behavioral and visual layers can only *add* risk, so the real figure is at
or above that. This script measures it directly.

The sample is genuinely held out
--------------------------------
``ml/build_dataset.py`` stride-samples the ranked list with
``stride = total / samples``, so the training domains sit at indices that are
exact multiples of that stride. Every other index is a domain the model has
never seen in any form. We sample only from those.

Safety
------
Only **legitimate** domains are browsed here (Tranco top-1M). Live phishing URLs
are deliberately not fetched: they are frequently still hostile, and the point
of this measurement is the false-alarm rate, which needs reachable pages.

Usage
-----
    python scripts/e2e_validation.py --count 40
    python scripts/e2e_validation.py --count 40 --json docs/e2e_validation.json
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
from datetime import datetime, timezone

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend import config  # noqa: E402

DEFAULT_API = "http://127.0.0.1:8000"
TRAIN_SAMPLES = 25_000  # what ml/build_dataset.py was run with
DEFAULT_SEED = 20260911

# URL shapes as a user actually submits them.
#
# The first version of this script built every URL as a bare `https://{domain}`
# with no path. That happened to match a training artifact exactly - the
# legitimate class had been constructed as bare domains too - so the measured
# false-alarm rate was far better than reality. Real submissions carry trailing
# slashes, paths, `www.` prefixes and query strings, and the trailing slash
# alone was enough to flip `https://claude.ai/` to "suspicious".
#
# Each sampled domain gets one pattern, and results are reported per pattern so
# a shape that behaves badly cannot hide inside an average.
USER_URL_PATTERNS = [
    "https://{d}",                 # bare domain
    "https://{d}/",                # homepage with an explicit trailing slash
    "https://www.{d}",
    "https://www.{d}/",
    "https://{d}/login",
    "https://{d}/about",
    "https://{d}/contact",
    "https://{d}/docs",
    "https://{d}/index.html",
    "https://{d}/en/",
    "https://{d}/blog",
    "https://{d}/products/list",
    "https://{d}/search?q=test",
    "https://{d}/?page=2",
]


def _url_for(domain: str, rng: random.Random) -> tuple[str, str]:
    """Return ``(url, pattern_label)`` for a domain."""
    pattern = rng.choice(USER_URL_PATTERNS)
    label = (pattern.replace("https://", "").replace("{d}", "DOMAIN"))
    return pattern.format(d=domain), label


def held_out_domains(count: int, seed: int = DEFAULT_SEED,
                     raw_dir: str = None) -> tuple[list[str], dict]:
    """Sample legitimate domains the model was never trained on.

    Returns ``(domains, provenance)``.
    """
    raw_dir = raw_dir or config.DATA_RAW_DIR
    path = None
    for name in ("top-1m.csv", "alexa.csv", "tranco.csv"):
        candidate = os.path.join(raw_dir, name)
        if os.path.exists(candidate):
            path = candidate
            break
    if not path:
        raise SystemExit(f"[e2e] no ranked domain list found in {raw_dir}")

    df = pd.read_csv(path, header=None, names=["rank", "domain"],
                     low_memory=False)
    domains = df["domain"].dropna().astype(str).str.strip().str.lower()
    domains = domains[domains.str.len() > 0].reset_index(drop=True)
    total = len(domains)
    if total == 0:
        raise SystemExit(f"[e2e] no usable domains in {path}")

    # ml/build_dataset.py sampled with stride = total / TRAIN_SAMPLES and
    # consumed indices 0, stride, 2*stride, ... So a domain is a training row
    # exactly when its index is a multiple of the stride.
    stride = max(1, int(round(total / TRAIN_SAMPLES)))
    if stride <= 1:
        raise SystemExit(
            f"[e2e] {os.path.basename(path)} has only {total:,} domains, which "
            f"is <= the {TRAIN_SAMPLES:,} used for training - there is no "
            f"held-out set to sample from."
        )

    rng = random.Random(seed)
    picked: list[str] = []
    seen: set[str] = set()
    attempts = 0
    max_attempts = count * 500
    while len(picked) < count and attempts < max_attempts:
        attempts += 1
        idx = rng.randrange(total)
        if idx % stride == 0:
            continue  # consumed by the training run
        domain = domains.iloc[idx]
        if domain in seen:
            continue
        seen.add(domain)
        picked.append(domain)

    if len(picked) < count:
        raise SystemExit(
            f"[e2e] could only find {len(picked)} held-out domains after "
            f"{max_attempts:,} draws (asked for {count})."
        )

    provenance = {
        "source_file": os.path.basename(path),
        "domains_in_file": total,
        "training_stride": stride,
        "training_indices": f"multiples of {stride} (0, {stride}, ...)",
        "excluded": "every domain used to train the model",
        "sampled": len(picked),
        "seed": seed,
    }
    return picked, provenance


def analyse(api: str, url: str, timeout: float = 120.0) -> dict:
    """POST one URL to the live API. Never raises; returns an error record."""
    import requests

    started = time.perf_counter()
    try:
        response = requests.post(f"{api}/api/v1/analyze",
                                 json={"url": url}, timeout=timeout)
    except Exception as exc:
        return {"url": url, "ok": False,
                "error": f"{type(exc).__name__}: {exc}",
                "wall_ms": round((time.perf_counter() - started) * 1000, 1)}

    wall_ms = round((time.perf_counter() - started) * 1000, 1)
    if response.status_code != 200:
        return {"url": url, "ok": False,
                "error": f"HTTP {response.status_code}",
                "wall_ms": wall_ms}

    body = response.json()
    return {
        "url": url,
        "ok": True,
        "wall_ms": wall_ms,
        "verdict": body.get("verdict"),
        "verdict_label": body.get("verdict_label"),
        "confidence": body.get("confidence"),
        "url_score": (body.get("scores") or {}).get("url_score"),
        "behavior_score": (body.get("scores") or {}).get("behavior_score"),
        "visual_score": (body.get("scores") or {}).get("visual_score"),
        "layers_available": body.get("layers_available") or {},
        "layer_errors": body.get("layer_errors") or {},
        "latency_ms": body.get("latency_ms"),
    }


def _upper_bound(observed: int, n: int, confidence: float = 0.95) -> float | None:
    """Exact one-sided upper bound on a rate, given `observed` out of `n`.

    A 0/n result is not evidence of a 0% rate. The honest statement is "at most
    X%", where X is this bound. Used so the false-alarm figure is never
    reported as a bare point estimate.

    For k = 0 this reduces to ``1 - (1 - confidence) ** (1 / n)`` - e.g. 0/40
    gives a 95% upper bound of 7.2%, which is why 40 domains cannot distinguish
    a 0% rate from the 3.2% the URL layer alone suggests.
    """
    if n <= 0:
        return None
    if observed == 0:
        return 1.0 - (1.0 - confidence) ** (1.0 / n)

    # General case: solve for p such that P(X <= observed) = 1 - confidence
    # via a bisection on the binomial CDF.
    from math import comb

    def cdf(p: float) -> float:
        return sum(comb(n, k) * p ** k * (1 - p) ** (n - k)
                   for k in range(observed + 1))

    lo, hi = 0.0, 1.0
    for _ in range(80):
        mid = (lo + hi) / 2
        if cdf(mid) > 1.0 - confidence:
            lo = mid
        else:
            hi = mid
    return hi


def summarise(records: list[dict], safe_threshold: float) -> dict:
    """Aggregate the run into the numbers that matter."""
    ok = [r for r in records if r.get("ok")]
    failed = [r for r in records if not r.get("ok")]

    bands: dict[str, int] = {}
    for r in ok:
        bands[r["verdict"]] = bands.get(r["verdict"], 0) + 1

    flagged = [r for r in ok if r["verdict"] != "legitimate"]
    false_alarm_rate = len(flagged) / len(ok) if ok else None
    upper = _upper_bound(len(flagged), len(ok)) if ok else None

    fully_instrumented = [
        r for r in ok
        if all((r.get("layers_available") or {}).get(k)
               for k in ("url", "behavior", "visual"))
    ]

    def _pct(values, q):
        if not values:
            return None
        ordered = sorted(values)
        idx = min(int(q * len(ordered)), len(ordered) - 1)
        return round(ordered[idx], 1)

    walls = [r["wall_ms"] for r in ok]

    # Per-pattern breakdown. A single URL shape that is systematically flagged
    # would otherwise vanish inside the aggregate rate - which is exactly how
    # the bare-domain artifact stayed hidden.
    by_pattern: dict[str, dict] = {}
    for r in ok:
        label = r.get("pattern") or "unknown"
        bucket = by_pattern.setdefault(label, {"total": 0, "flagged": 0})
        bucket["total"] += 1
        if r["verdict"] != "legitimate":
            bucket["flagged"] += 1
    for label, bucket in by_pattern.items():
        bucket["false_alarm_rate"] = round(bucket["flagged"] / bucket["total"], 4)

    return {
        "attempted": len(records),
        "analysed": len(ok),
        "request_failures": len(failed),
        "band_distribution": bands,
        "flagged": len(flagged),
        "false_alarm_rate": (round(false_alarm_rate, 4)
                             if false_alarm_rate is not None else None),
        # Never report a bare 0/n as "0%". This is the number to quote.
        "false_alarm_rate_upper95": (round(upper, 4)
                                     if upper is not None else None),
        "fully_instrumented": len(fully_instrumented),
        "fully_instrumented_rate": (round(len(fully_instrumented) / len(ok), 4)
                                    if ok else None),
        "wall_ms_p50": _pct(walls, 0.50),
        "wall_ms_p90": _pct(walls, 0.90),
        "wall_ms_max": round(max(walls), 1) if walls else None,
        "safe_threshold": safe_threshold,
        "by_pattern": by_pattern,
        "flagged_urls": [
            {"url": r["url"], "verdict": r["verdict"],
             "confidence": r["confidence"], "url_score": r["url_score"]}
            for r in flagged
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="End-to-end false-alarm measurement on held-out domains")
    parser.add_argument("--api", default=DEFAULT_API)
    parser.add_argument("--count", type=int, default=40)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--json", default=None)
    args = parser.parse_args()

    domains, provenance = held_out_domains(args.count, args.seed)
    print(f"[e2e] {len(domains)} held-out legitimate domains "
          f"(training stride {provenance['training_stride']}, "
          f"source {provenance['source_file']})")

    records: list[dict] = []
    url_rng = random.Random(args.seed + 1)
    for i, domain in enumerate(domains, 1):
        url, pattern = _url_for(domain, url_rng)
        record = analyse(args.api, url)
        record["pattern"] = pattern
        records.append(record)

        if record.get("ok"):
            layers = record.get("layers_available") or {}
            degraded = [k for k, v in layers.items() if not v]
            note = f" [degraded: {','.join(degraded)}]" if degraded else ""
            print(f"  {i:>3}/{len(domains)}  {record['verdict']:<15} "
                  f"conf={record['confidence']:<5} "
                  f"{record['wall_ms']:>7.0f}ms  {url}{note}")
        else:
            print(f"  {i:>3}/{len(domains)}  FAILED: {record['error']}  {url}")

    summary = summarise(records, config.VERDICT_BANDS[0][0])

    print("\n" + "=" * 74)
    print("END-TO-END FALSE-ALARM MEASUREMENT (real held-out legitimate domains)")
    print("=" * 74)
    print(f"  Analysed              : {summary['analysed']}"
          f" (request failures: {summary['request_failures']})")
    print(f"  All three layers ran  : {summary['fully_instrumented']}"
          f" ({summary['fully_instrumented_rate']:.1%})")
    print(f"  Verdict distribution  : {summary['band_distribution']}")
    print(f"  Flagged (not 'safe')  : {summary['flagged']}")
    rate = summary["false_alarm_rate"]
    print(f"  FALSE-ALARM RATE      : "
          f"{rate if rate is None else f'{rate:.4f} ({rate:.2%})'}")
    ub = summary["false_alarm_rate_upper95"]
    if ub is not None:
        print(f"  ...95% upper bound    : {ub:.4f} ({ub:.2%})"
              f"  <- quote this, not the point estimate")
        print(f"  (n={summary['analysed']}; a 0/n result cannot prove a 0% rate)")
    print(f"  Wall clock  p50/p90   : "
          f"{summary['wall_ms_p50']}ms / {summary['wall_ms_p90']}ms")
    if summary["flagged_urls"]:
        print("\n  Flagged domains:")
        for f in summary["flagged_urls"]:
            print(f"    - {f['verdict']:<15} conf={f['confidence']} "
                  f"url_score={f['url_score']}  {f['url']}")

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "method": ("full three-layer pipeline over genuinely held-out "
                   "legitimate domains; no live phishing URLs are fetched"),
        "sample_provenance": provenance,
        "summary": summary,
        "records": records,
    }
    if args.json:
        os.makedirs(os.path.dirname(args.json) or ".", exist_ok=True)
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        print(f"\n[e2e] wrote {args.json}")


if __name__ == "__main__":
    main()
