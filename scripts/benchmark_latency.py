"""
Latency benchmark for the three-layer pipeline.

Run from the project root:

    venv/Scripts/python.exe scripts/benchmark_latency.py
    venv/Scripts/python.exe scripts/benchmark_latency.py --urls https://example.com

Two modes are measured on the same URLs:

  * ``legacy``  - Layer 2 and Layer 3 each open their own headless Chrome
                  session and run concurrently (the original design).
  * ``shared``  - both layers share one session / one page load (current design).

The ``legacy`` mode exists only to quantify the improvement; it is not used by
the application. Results are printed as a table and written to
``docs/latency.json`` so the README numbers stay reproducible.
"""

from __future__ import annotations

import argparse
import concurrent.futures as futures
import json
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend import config                                    # noqa: E402
from backend.engines.behavior_engine import analyze_behavior  # noqa: E402
from backend.engines.browser_session import run_browser_session  # noqa: E402
from backend.engines.url_engine import analyze_url            # noqa: E402
from backend.engines.visual_engine import (                   # noqa: E402
    analyze_visual,
    screenshot_path_for,
    warm_reference_cache,
)

DEFAULT_URLS = [
    "https://github.com/login",
    "https://www.paypal.com/signin",
    "https://example.com",
]


def _ms(since: float) -> float:
    return round((time.perf_counter() - since) * 1000, 2)


# --------------------------------------------------------------------------
# Legacy: two independent browser sessions, run concurrently
# --------------------------------------------------------------------------

def measure_legacy(url: str, timeout: int) -> dict:
    """Reproduce the original two-session design for comparison."""
    started = time.perf_counter()
    with futures.ThreadPoolExecutor(max_workers=3) as pool:
        url_f = pool.submit(analyze_url, url, True, False)
        beh_f = pool.submit(analyze_behavior, url, timeout)
        vis_f = pool.submit(analyze_visual, url, False, timeout)

        url_r = url_f.result(timeout=config.FUSION_TIMEOUT)
        beh_r = beh_f.result(timeout=config.FUSION_TIMEOUT)
        vis_r = vis_f.result(timeout=config.FUSION_TIMEOUT)

    return {
        "url": url,
        "mode": "legacy",
        "total_ms": _ms(started),
        "behavior_ms": beh_r.get("latency_ms"),
        "visual_ms": vis_r.get("latency_ms"),
        "url_ms": url_r.get("latency_ms"),
        "behavior_score": beh_r.get("behavior_score"),
        "visual_score": vis_r.get("visual_score"),
    }


# --------------------------------------------------------------------------
# Shared: one browser session feeding both layers
# --------------------------------------------------------------------------

def measure_shared(url: str, timeout: int) -> dict:
    started = time.perf_counter()
    shot = screenshot_path_for(url)

    with futures.ThreadPoolExecutor(max_workers=2) as pool:
        url_f = pool.submit(analyze_url, url, True, False)
        ses_f = pool.submit(run_browser_session, url, timeout, shot, True, True)

        url_r = url_f.result(timeout=config.FUSION_TIMEOUT)
        session = ses_f.result(timeout=config.FUSION_TIMEOUT)

    t_derive = time.perf_counter()
    beh_r = analyze_behavior(url, timeout, session=session)
    vis_r = analyze_visual(url, False, timeout, session=session)
    derive_ms = _ms(t_derive)

    return {
        "url": url,
        "mode": "shared",
        "total_ms": _ms(started),
        "session_ms": (session.get("timings") or {}).get("total_ms"),
        "session_phases": session.get("timings"),
        "derive_ms": derive_ms,
        "url_ms": url_r.get("latency_ms"),
        "behavior_score": beh_r.get("behavior_score"),
        "visual_score": vis_r.get("visual_score"),
        "visual_status": vis_r.get("status"),
        "screenshot": session.get("screenshot"),
        "errors": session.get("errors"),
    }


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------

def _fmt(value) -> str:
    if value is None:
        return "-"
    return f"{value:,.0f}"


def report(rows: list[dict]) -> None:
    by_url: dict[str, dict[str, dict]] = {}
    for row in rows:
        by_url.setdefault(row["url"], {})[row["mode"]] = row

    header = (f"{'url':<34} {'legacy':>9} {'shared':>9} "
              f"{'saved':>8} {'speedup':>8}")
    print()
    print(header)
    print("-" * len(header))

    speedups = []
    for url, modes in by_url.items():
        legacy = modes.get("legacy")
        shared = modes.get("shared")
        if not legacy or not shared:
            continue
        saved = legacy["total_ms"] - shared["total_ms"]
        speedup = legacy["total_ms"] / shared["total_ms"] if shared["total_ms"] else 0
        speedups.append(speedup)
        print(f"{url[:34]:<34} {_fmt(legacy['total_ms']):>9} "
              f"{_fmt(shared['total_ms']):>9} {_fmt(saved):>8} "
              f"{speedup:>7.2f}x")

    if speedups:
        print("-" * len(header))
        print(f"{'mean speedup':<34} {'':>9} {'':>9} {'':>8} "
              f"{statistics.mean(speedups):>7.2f}x")

    # Phase breakdown of the shared session - shows where the time actually goes.
    print()
    print("shared session phase breakdown (ms)")
    print(f"  {'url':<34} {'start':>7} {'load':>7} {'settle':>7} "
          f"{'signals':>8} {'shot':>6} {'total':>8}")
    for url, modes in by_url.items():
        shared = modes.get("shared")
        if not shared:
            continue
        ph = shared.get("session_phases") or {}
        print(f"  {url[:34]:<34} {_fmt(ph.get('start_ms')):>7} "
              f"{_fmt(ph.get('load_ms')):>7} {_fmt(ph.get('settle_ms')):>7} "
              f"{_fmt(ph.get('signals_ms')):>8} "
              f"{_fmt(ph.get('screenshot_ms')):>6} "
              f"{_fmt(ph.get('total_ms')):>8}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--urls", nargs="*", default=None)
    parser.add_argument("--timeout", type=int,
                        default=config.PAGE_LOAD_TIMEOUT)
    parser.add_argument("--skip-legacy", action="store_true",
                        help="only measure the shared design")
    args = parser.parse_args()

    urls = args.urls or DEFAULT_URLS

    print("warming reference cache ...")
    print(f"  {warm_reference_cache()} reference entries")

    rows: list[dict] = []
    for url in urls:
        if not args.skip_legacy:
            print(f"\n[legacy] {url}")
            try:
                row = measure_legacy(url, args.timeout)
                print(f"         {row['total_ms']:,.0f} ms "
                      f"(behavior {_fmt(row['behavior_ms'])}, "
                      f"visual {_fmt(row['visual_ms'])})")
                rows.append(row)
            except Exception as exc:
                print(f"         failed: {type(exc).__name__}: {exc}")

        print(f"[shared] {url}")
        try:
            row = measure_shared(url, args.timeout)
            print(f"         {row['total_ms']:,.0f} ms "
                  f"(session {_fmt(row['session_ms'])}, "
                  f"derive {_fmt(row['derive_ms'])})")
            rows.append(row)
        except Exception as exc:
            print(f"         failed: {type(exc).__name__}: {exc}")

    report(rows)

    out_path = os.path.join(config.BASE_DIR, "docs", "latency.json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump({"generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                   "page_load_timeout_s": args.timeout,
                   "rows": rows}, fh, indent=2)
    print(f"\nwrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
