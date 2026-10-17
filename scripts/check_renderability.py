"""
Check whether a site renders in headless Chrome, or serves a bot challenge.

Why this exists
---------------
`scripts/e2e_validation.py` measured that ~24% of real legitimate sites produce
no usable browser data, so Layers 2 and 3 silently degrade to the ML layer on
roughly a quarter of traffic. That measurement said *how often* it happens but
not *why*.

Running it against two well-known sites gave the answer: both `chatgpt.com` and
`claude.ai` redirect headless Chrome to a Cloudflare interstitial
(`?__cf_chl_rt_tk=...`, title "Just a moment...") and return zero body text.
Bot management, not a broken page, is the dominant cause.

This is not a bug to fix - it is a property of the modern web that any
browser-based analyser has to live with. The point of this script is to make the
failure legible: to say "this site challenged us" rather than leaving a silent
zero score that looks like a clean page.

Usage:
    python scripts/check_renderability.py https://claude.ai/login
    python scripts/check_renderability.py https://a.com https://b.com --json out.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend import config  # noqa: E402

# Cloudflare's challenge interstitial, plus the common equivalents.
CHALLENGE_TITLES = {
    "just a moment...": "Cloudflare bot challenge",
    "attention required! | cloudflare": "Cloudflare block page",
    "access denied": "access denied",
    "checking your browser": "bot challenge",
    "are you a robot": "bot challenge",
    "verifying you are human": "bot challenge",
}

# URL and script markers, kept deliberately specific.
#
# An earlier version also matched the bare words "challenge" and "captcha",
# which would have misclassified any legitimate URL containing them - a
# `/challenge-cup-2026` path or a `/captcha-docs` help page. A false
# "bot_challenge" is worse than a plain "empty_body": it attributes the failure
# to a deliberate block when the cause was something else entirely.
CHALLENGE_URL_MARKERS = (
    "__cf_chl_rt_tk",
    "__cf_chl_",
    "/cdn-cgi/challenge-platform",
)


def classify(url: str, final_url: str, title: str, text_len: int,
             page_source: str) -> tuple[str, str]:
    """Return ``(status, reason)`` for a rendered page."""
    lowered_title = (title or "").strip().lower()
    lowered_url = (final_url or "").lower()

    for marker, label in CHALLENGE_TITLES.items():
        if marker in lowered_title:
            return "bot_challenge", f"{label} (title: {title!r})"

    for marker in CHALLENGE_URL_MARKERS:
        if marker in lowered_url:
            return "bot_challenge", f"redirected to a challenge URL ({marker})"

    if "challenge-platform" in (page_source or ""):
        return "bot_challenge", "Cloudflare challenge platform script present"

    if text_len == 0:
        return "empty_body", (
            "page loaded but produced no visible text - likely a client-side "
            "app that never hydrated, or a soft block")

    return "ok", f"{text_len} chars of visible text"


def probe(url: str, timeout: int = 20) -> dict:
    """Render `url` headlessly and classify the outcome. Never raises."""
    record = {"url": url, "status": "unknown", "reason": ""}
    driver = None
    try:
        from selenium import webdriver
        from selenium.webdriver.chrome.options import Options

        opts = Options()
        opts.add_argument("--headless=new")
        opts.add_argument("--no-sandbox")
        opts.add_argument("--disable-dev-shm-usage")
        opts.add_argument("--window-size=1280,900")
        opts.page_load_strategy = "eager"

        binary = os.environ.get("PD_CHROME_BINARY", "").strip()
        if binary:
            opts.binary_location = binary

        driver = webdriver.Chrome(options=opts)
        driver.set_page_load_timeout(timeout)
        driver.get(url)

        final_url = driver.current_url
        title = driver.title
        text = driver.find_element("tag name", "body").text
        source = driver.page_source

        record.update({
            "final_url": final_url,
            "title": title,
            "text_len": len(text),
            "text_sample": text[:400],
        })
        record["status"], record["reason"] = classify(
            url, final_url, title, len(text), source)
    except BaseException as exc:  # noqa: BLE001
        record["status"] = "error"
        record["reason"] = f"{type(exc).__name__}: {exc}"
    finally:
        if driver is not None:
            try:
                driver.quit()
            except BaseException:  # noqa: BLE001
                pass
    return record


def main() -> None:
    # A page's visible text can contain characters the console codepage cannot
    # encode (e.g. CJK or emoji); without this a print() would raise
    # UnicodeEncodeError and abort the run mid-report.
    try:
        sys.stdout.reconfigure(errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Check whether sites render in headless Chrome")
    parser.add_argument("urls", nargs="+")
    parser.add_argument("--timeout", type=int, default=20)
    parser.add_argument("--json", default=None)
    args = parser.parse_args()

    records = []
    for url in args.urls:
        record = probe(url, args.timeout)
        records.append(record)
        print(f"{record['status']:<15} {url}")
        print(f"                -> {record['reason']}")
        if record.get("final_url") and record["final_url"] != url:
            print(f"                final: {record['final_url']}")
        if record.get("text_sample"):
            print(f"                text: "
                  f"{record['text_sample'][:160].replace(chr(10), ' | ')}")
        print()

    renderable = sum(1 for r in records if r["status"] == "ok")
    print(f"{renderable}/{len(records)} rendered with usable content")

    if args.json:
        os.makedirs(os.path.dirname(args.json) or ".", exist_ok=True)
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({
                "generated_at": datetime.now(timezone.utc).isoformat(
                    timespec="seconds"),
                "note": ("Layers 2 and 3 need a renderable page. A "
                         "bot_challenge result means the site served an "
                         "interstitial, not that it is malicious."),
                "results": records,
            }, fh, indent=2)
        print(f"wrote {args.json}")


if __name__ == "__main__":
    main()
