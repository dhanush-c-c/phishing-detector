"""
ablation_collect.py - collect browser + non-browser artifacts for the three-layer
ablation (see docs/ablation_plan.txt).

Runs as the restricted user inside the throwaway WSL2 distro. For each sampled URL
it performs ONE headless-Chrome session and writes, per URL:

  data/eval/ablation/sessions/<i>.json   browser + header/cert signals, timings, errors
  data/eval/ablation/html/<i>.html.gz    rendered DOM (gzip)
  data/eval/ablation/shots/<i>.png       full-page screenshot

Scoring is done later and offline by scripts/ablation_score.py from these files.

The sample is deterministic (seeded) and never includes submissions after
--since-max. Collection is resumable: URLs whose session JSON already has
"done": true are skipped, so the job can be split across several runs.

Run from the project root:
    python -m scripts.ablation_collect
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import sys
import time
from concurrent import futures

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pandas as pd  # noqa: E402

from backend.engines.behavior_engine import (  # noqa: E402
    _INSTRUMENTATION_JS,
    _check_certificate,
    _check_csp_and_headers,
    _collect_browser_signals,
    _force_quit,
    create_driver,
)
from ml.features import registrable_domain  # noqa: E402

SETTLE_SECONDS = 2.0
SINCE_MAX_DEFAULT = "2026-10-17"


def _ms(since: float) -> float:
    return round((time.perf_counter() - since) * 1000, 2)


def build_sample(args) -> pd.DataFrame:
    train = set(
        pd.read_csv(args.train_csv, usecols=["domain"])["domain"]
        .astype(str).str.lower())

    ph = pd.read_csv(args.phishtank, usecols=["url", "submission_time"])
    ph["submission_time"] = pd.to_datetime(
        ph["submission_time"], utc=True, errors="coerce")
    ph = ph[ph["submission_time"].notna()]
    ph = ph[ph["submission_time"] <= pd.Timestamp(args.since_max, tz="UTC")]
    ph = ph.drop_duplicates("url")
    ph["domain"] = ph["url"].map(registrable_domain)
    ph = ph[~ph["domain"].isin(train)]
    ph = ph.sample(n=min(args.n_phish, len(ph)), random_state=args.seed)

    tr = pd.read_csv(args.tranco, header=None, names=["rank", "domain"])
    tr = tr[(tr["rank"] >= args.min_rank) & (tr["rank"] <= args.max_rank)]
    tr["domain"] = tr["domain"].astype(str).str.lower().map(registrable_domain)
    tr = tr.drop_duplicates("domain")
    tr = tr[~tr["domain"].isin(train)]
    tr = tr.sample(n=min(args.n_legit, len(tr)), random_state=args.seed)

    rows = []
    for i, u in enumerate(ph["url"].tolist()):
        rows.append({"set": "phish", "index": i, "url": u, "label": 1,
                     "domain": registrable_domain(u)})
    for j, d in enumerate(tr["domain"].tolist()):
        rows.append({"set": "legit", "index": args.n_phish + j,
                     "url": "https://" + d + "/", "label": 0, "domain": d})
    return pd.DataFrame(rows)


def _capture(url: str, timeout: int, shot_path: str) -> dict:
    """One headless-Chrome session; returns browser signals + HTML + shot flag."""
    holder: dict = {}
    res: dict = {"browser_signals": {}, "html": None, "screenshot": False,
                 "errors": [], "timings": {}}

    def worker() -> None:
        t = time.perf_counter()
        driver = create_driver(timeout)
        holder["driver"] = driver
        res["timings"]["start_ms"] = _ms(t)
        try:
            try:
                driver.execute_cdp_cmd(
                    "Page.addScriptToEvaluateOnNewDocument",
                    {"source": _INSTRUMENTATION_JS})
            except Exception:
                pass
            t = time.perf_counter()
            try:
                driver.get(url)
            except Exception as exc:
                res["errors"].append(f"load: {type(exc).__name__}")
            res["timings"]["load_ms"] = _ms(t)

            t = time.perf_counter()
            time.sleep(SETTLE_SECONDS)
            res["timings"]["settle_ms"] = _ms(t)

            t = time.perf_counter()
            try:
                res["browser_signals"] = _collect_browser_signals(driver, url)
            except Exception as exc:
                res["errors"].append(f"signals: {type(exc).__name__}: {exc}")
            res["timings"]["signals_ms"] = _ms(t)

            t = time.perf_counter()
            try:
                res["html"] = driver.page_source
            except Exception as exc:
                res["errors"].append(f"html: {type(exc).__name__}: {exc}")
            res["timings"]["html_ms"] = _ms(t)

            t = time.perf_counter()
            try:
                ok = driver.save_screenshot(shot_path)
                res["screenshot"] = bool(
                    ok and os.path.exists(shot_path)
                    and os.path.getsize(shot_path) > 0)
            except Exception as exc:
                res["errors"].append(f"shot: {type(exc).__name__}: {exc}")
            res["timings"]["shot_ms"] = _ms(t)

            try:
                driver.switch_to.alert.dismiss()
            except Exception:
                pass
        except Exception as exc:
            res["errors"].append(f"session: {type(exc).__name__}: {exc}")
        finally:
            try:
                driver.quit()
            except Exception:
                pass

    budget = max(timeout + 20, 25)
    pool = futures.ThreadPoolExecutor(max_workers=1)
    try:
        fut = pool.submit(worker)
        try:
            fut.result(timeout=budget)
        except futures.TimeoutError:
            res["errors"].append(f"budget: exceeded {budget}s")
            _force_quit(holder.get("driver"))
    finally:
        pool.shutdown(wait=False)
    return res


def non_browser_signals(url: str, timeout: int) -> dict:
    header = _check_csp_and_headers(url, timeout=min(timeout, 6))
    cert = _check_certificate(url, timeout=min(timeout, 6))
    sig = {
        "csp_absent": bool(header.get("csp_absent", True)),
        "server": header.get("server", ""),
        "http_status": header.get("status_code"),
        "cert_age_suspicious": bool(cert.get("cert_age_suspicious")),
        "cert_age_days": cert.get("cert_age_days", -1),
        "cert_issuer": cert.get("cert_issuer", ""),
        "cert_valid": cert.get("cert_valid"),
        "https": bool(cert.get("has_https")),
    }
    if header.get("redirect_hops", 0) > 3:
        sig["redirect_chain_long"] = True
    return sig


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--phishtank", default=os.path.join("data", "eval", "verified_online.csv"))
    ap.add_argument("--tranco", default=os.path.join("data", "eval", "top-1m.csv"))
    ap.add_argument("--train-csv", default=os.path.join("data", "processed", "features.csv"))
    ap.add_argument("--out-dir", default=os.path.join("data", "eval", "ablation"))
    ap.add_argument("--n-phish", type=int, default=120)
    ap.add_argument("--n-legit", type=int, default=120)
    ap.add_argument("--seed", type=int, default=5)
    ap.add_argument("--min-rank", type=int, default=1000)
    ap.add_argument("--max-rank", type=int, default=100000)
    ap.add_argument("--since-max", default=SINCE_MAX_DEFAULT)
    ap.add_argument("--timeout", type=int, default=8)
    ap.add_argument("--limit", type=int, default=0,
                    help="process at most this many pending URLs this run")
    args = ap.parse_args()

    sample_path = os.path.join(args.out_dir, "sample.csv")
    os.makedirs(os.path.join(args.out_dir, "sessions"), exist_ok=True)
    os.makedirs(os.path.join(args.out_dir, "html"), exist_ok=True)
    os.makedirs(os.path.join(args.out_dir, "shots"), exist_ok=True)

    if os.path.exists(sample_path):
        sample = pd.read_csv(sample_path)
    else:
        sample = build_sample(args)
        sample.to_csv(sample_path, index=False)
        print(f"[collect] sample written: {len(sample)} rows "
              f"({int((sample.label == 1).sum())} phish, "
              f"{int((sample.label == 0).sum())} legit)")

    processed = 0
    for _, row in sample.iterrows():
        i = int(row["index"])
        sess_path = os.path.join(args.out_dir, "sessions", f"{i}.json")
        if os.path.exists(sess_path):
            try:
                if json.load(open(sess_path, encoding="utf-8")).get("done"):
                    continue
            except Exception:
                pass
        if args.limit and processed >= args.limit:
            break

        url = row["url"]
        shot_path = os.path.join(args.out_dir, "shots", f"{i}.png")
        cap = _capture(url, args.timeout, shot_path)
        non_browser = non_browser_signals(url, args.timeout)

        html = cap["html"]
        html_bytes = len(html.encode("utf-8", "ignore")) if html else 0
        html_sha = (hashlib.sha256(html.encode("utf-8", "ignore")).hexdigest()
                    if html else None)
        if html:
            with gzip.open(os.path.join(args.out_dir, "html", f"{i}.html.gz"),
                           "wt", encoding="utf-8") as fh:
                fh.write(html)

        record = {
            "index": i, "set": row["set"], "url": url, "label": int(row["label"]),
            "domain": row["domain"],
            "browser_signals": cap["browser_signals"],
            "header_signals": non_browser,
            "screenshot": cap["screenshot"],
            "screenshot_path": shot_path if cap["screenshot"] else None,
            "html_bytes": html_bytes, "html_sha256": html_sha,
            "errors": cap["errors"], "timings": cap["timings"],
            "done": True,
        }
        with open(sess_path, "w", encoding="utf-8") as fh:
            json.dump(record, fh)
        processed += 1
        print(f"[collect] {i:>4} {row['set']:<5} "
              f"shot={int(cap['screenshot'])} html={html_bytes}b {url[:70]}")

    print(f"[collect] processed {processed} this run")


if __name__ == "__main__":
    main()
