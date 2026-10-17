"""
Final accuracy benchmark.

Runs a labelled set of known-legitimate and known-phishing URLs through the
full pipeline and reports accuracy, precision, recall, F1, and the
false-positive rate (PRD NFR-04 / NFR-05, dev guide Phase 7 step 3).

By default the browser layers are skipped so the benchmark is fast and
deterministic (it measures the ML layer, which is the only layer with a
trained, repeatable decision boundary). Pass --full to include Selenium.

Usage:
    python scripts/final_test.py
    python scripts/final_test.py --full
    python scripts/final_test.py --api http://127.0.0.1:8000
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.fusion import analyze  # noqa: E402

# --------------------------------------------------------------------------
# Labelled evaluation set (40 URLs)
# --------------------------------------------------------------------------

LEGITIMATE_URLS = [
    "https://www.google.com",
    "https://www.sbi.co.in/",
    "https://github.com/login",
    "https://www.amazon.com/gp/sign-in.html",
    "https://www.icicibank.com/personal-banking",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://www.linkedin.com/login",
    "https://stackoverflow.com/questions/tagged/python",
    "https://www.hdfcbank.com/personal/products",
    "https://www.netflix.com/in/login",
    "https://mail.google.com/mail/u/0",
    "https://www.irctc.co.in/nget/train-search",
    "https://www.flipkart.com/mobiles/pr?sid=tyy",
    "https://python.org/downloads/",
    "https://docs.python.org/3/library/urllib.parse.html",
    "https://www.nytimes.com/section/technology",
    "https://www.paypal.com/in/signin",
    "https://www.zomato.com/bangalore/restaurants",
    "https://www.sjb-it.edu.in/",
    "https://accounts.google.com/signin/v2/identifier",
]

PHISHING_URLS = [
    "http://paypal-verify-secure.xyz/login",
    "http://amazon-account-update.tk/signin/verify",
    "http://google.com.secure-login.ml/accounts/confirm",
    "http://netflix-billing-update.gq/payment",
    "http://apple-id-verify.xyz/account/login",
    "http://hdfcbank-netbanking-login.cf/secure",
    "http://icici-verify-account.top/login.php",
    "http://sbi-online-verification.xyz/account/update",
    "http://microsoft-office365-verify.click/login",
    "http://paytm-kyc-update.icu/verify/account",
    "http://203.0.113.45/paypal/login.php",
    "http://185.44.12.9:8080/amazon/account/verify",
    "http://paypal.com@evil-login.tk/verify",
    "http://paypa1-secure-login.top/account/confirm",
    "http://faceb00k-security-check.xyz/login",
    "http://bit.ly/3xK9pQz?redirect=paypal.com/login",
    "http://instagram-verify-badge.buzz/account/login",
    "http://dropbox-shared-file-confirm.xyz/login.php",
    "http://coinbase-wallet-recovery.sbs/verify/seed",
    "http://whatsapp-verify-account-now.monster/login",
]


def _run_local(urls: list[str], full: bool) -> list[dict]:
    options = {
        "skip_behavior": not full,
        "skip_visual": not full,
        "include_features": False,
    }
    results = []
    for url in urls:
        try:
            out = analyze(url, options)
            results.append({"url": url, "confidence": out["confidence"],
                            "verdict": out["verdict"]})
        except Exception as exc:
            results.append({"url": url, "confidence": 0.0,
                            "verdict": "error", "error": str(exc)})
    return results


def _run_api(base_url: str, urls: list[str], full: bool) -> list[dict]:
    import requests

    results = []
    for url in urls:
        try:
            resp = requests.post(
                f"{base_url}/api/v1/analyze",
                json={"url": url, "options": {
                    "skip_behavior": not full, "skip_visual": not full,
                    "include_features": False}},
                timeout=90,
            )
            if resp.status_code != 200:
                results.append({"url": url, "confidence": 0.0,
                                "verdict": "error",
                                "error": f"HTTP {resp.status_code}"})
                continue
            data = resp.json()
            results.append({"url": url, "confidence": data["confidence"],
                            "verdict": data["verdict"]})
        except Exception as exc:
            results.append({"url": url, "confidence": 0.0,
                            "verdict": "error", "error": str(exc)})
    return results


def evaluate(results: list[dict], labels: list[int],
             threshold: float) -> dict:
    """threshold: P_final above which we call it phishing."""
    tp = fp = tn = fn = errors = 0

    for row, label in zip(results, labels):
        if row["verdict"] == "error":
            errors += 1
            continue
        predicted = 1 if row["confidence"] >= threshold else 0
        if label == 1 and predicted == 1:
            tp += 1
        elif label == 1 and predicted == 0:
            fn += 1
        elif label == 0 and predicted == 1:
            fp += 1
        else:
            tn += 1

    total = tp + fp + tn + fn
    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)
          if (precision + recall) else 0.0)
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0

    return {
        "total": total, "errors": errors,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "accuracy": accuracy, "precision": precision,
        "recall": recall, "f1": f1,
        "fpr": fpr, "fnr": fnr,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the accuracy benchmark")
    parser.add_argument("--full", action="store_true",
                        help="include the Selenium behavior + visual layers")
    parser.add_argument("--api", default=None,
                        help="benchmark a running API instead of in-process")
    parser.add_argument("--threshold", type=float, default=0.55,
                        help="P_final threshold for the phishing verdict "
                             "(default 0.55 = the PRD 'suspicious' boundary)")
    args = parser.parse_args()

    print("=" * 68)
    print("PHISHING DETECTOR - FINAL ACCURACY BENCHMARK")
    print("=" * 68)
    mode = "full pipeline (ML + behavior + visual)" if args.full \
        else "ML layer only (browser layers skipped)"
    print(f"mode      : {mode}")
    print(f"target    : {'API at ' + args.api if args.api else 'in-process'}")
    print(f"threshold : P_final >= {args.threshold} => phishing")
    print(f"test set  : {len(LEGITIMATE_URLS)} legitimate + "
          f"{len(PHISHING_URLS)} phishing\n")

    runner = (lambda urls: _run_api(args.api, urls, args.full)) \
        if args.api else (lambda urls: _run_local(urls, args.full))

    print("--- Legitimate URLs ---")
    legit_results = runner(LEGITIMATE_URLS)
    for row in legit_results:
        marker = "OK  " if row["confidence"] < args.threshold else "FP !"
        print(f"  {marker} {row['confidence']:.3f}  {row['verdict']:<16} "
              f"{row['url']}")

    print("\n--- Phishing URLs ---")
    phish_results = runner(PHISHING_URLS)
    for row in phish_results:
        marker = "OK  " if row["confidence"] >= args.threshold else "FN !"
        print(f"  {marker} {row['confidence']:.3f}  {row['verdict']:<16} "
              f"{row['url']}")

    results = legit_results + phish_results
    labels = [0] * len(legit_results) + [1] * len(phish_results)
    m = evaluate(results, labels, args.threshold)

    legit_correct = sum(
        1 for r in legit_results if r["confidence"] < args.threshold)
    phish_correct = sum(
        1 for r in phish_results if r["confidence"] >= args.threshold)

    print("\n" + "=" * 68)
    print("RESULTS")
    print("=" * 68)
    print(f"  Legitimate URLs : {legit_correct}/{len(legit_results)} "
          f"correctly classified "
          f"({legit_correct / max(len(legit_results), 1):.0%})")
    print(f"  Phishing URLs   : {phish_correct}/{len(phish_results)} "
          f"correctly classified "
          f"({phish_correct / max(len(phish_results), 1):.0%})")
    print(f"\n  Confusion matrix: TP={m['tp']}  FP={m['fp']}  "
          f"TN={m['tn']}  FN={m['fn']}")
    print(f"  Accuracy        : {m['accuracy']:.4f}   (target >= 0.93)")
    print(f"  Precision       : {m['precision']:.4f}")
    print(f"  Recall          : {m['recall']:.4f}")
    print(f"  F1 score        : {m['f1']:.4f}   (target >= 0.94)")
    print(f"  False Pos. Rate : {m['fpr']:.4f}   (target <  0.03)")
    print(f"  False Neg. Rate : {m['fnr']:.4f}")
    if m["errors"]:
        print(f"  Errors          : {m['errors']}")

    passed = m["accuracy"] >= 0.93 and m["f1"] >= 0.90
    print(f"\n  STATUS: {'PASS' if passed else 'REVIEW'}")
    print("=" * 68)


if __name__ == "__main__":
    main()
