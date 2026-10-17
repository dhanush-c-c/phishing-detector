"""
Capture the reference screenshot database for the visual engine.

Screenshots the login / landing page of the most-impersonated brands and stores
them in ``screenshots/reference/<brand>.png``. The script is resumable - brands
that already have a screenshot are skipped - so it is safe to re-run after an
interruption (PRD FR-04: "top 200 most-impersonated websites").

Usage:
    python scripts/build_reference_db.py                 # all brands
    python scripts/build_reference_db.py --limit 25      # first 25
    python scripts/build_reference_db.py --force         # re-capture all
"""

from __future__ import annotations

import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend import config  # noqa: E402
from backend.engines.visual_engine import BRANDS, capture_screenshot  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the reference DB")
    parser.add_argument("--limit", type=int, default=0,
                        help="capture only the first N brands (0 = all)")
    parser.add_argument("--force", action="store_true",
                        help="re-capture screenshots that already exist")
    parser.add_argument("--delay", type=float, default=1.0,
                        help="seconds to wait between sites (be polite)")
    parser.add_argument("--timeout", type=int, default=12)
    args = parser.parse_args()

    os.makedirs(config.REFERENCE_DIR, exist_ok=True)
    brands = BRANDS[:args.limit] if args.limit else BRANDS

    print(f"[refdb] capturing {len(brands)} reference screenshots -> "
          f"{config.REFERENCE_DIR}\n")

    ok = skipped = failed = 0
    failures: list[str] = []

    for index, (name, url) in enumerate(brands, start=1):
        out_path = os.path.join(config.REFERENCE_DIR, f"{name}.png")

        if os.path.exists(out_path) and os.path.getsize(out_path) > 0 \
                and not args.force:
            skipped += 1
            print(f"[{index:>3}/{len(brands)}] SKIP  {name} (exists)")
            continue

        success = capture_screenshot(url, out_path, timeout=args.timeout)
        if success:
            ok += 1
            size_kb = os.path.getsize(out_path) / 1024
            print(f"[{index:>3}/{len(brands)}] OK    {name:<12} {size_kb:6.1f} KB")
        else:
            failed += 1
            failures.append(name)
            print(f"[{index:>3}/{len(brands)}] FAIL  {name}")

        time.sleep(args.delay)

    print(f"\n[refdb] done: {ok} captured, {skipped} skipped, {failed} failed")
    if failures:
        print(f"[refdb] failed brands: {', '.join(failures)}")
        print("[refdb] re-run the script to retry only the missing ones.")


if __name__ == "__main__":
    main()
