# 🛡️ Phishing Website Detector

A multi-layer phishing detection system that fuses **Machine Learning URL  
analysis**, **live browser behavioral inspection**, and **ORB + SSIM visual  
fingerprinting** into a single, explainable confidence score.

> Major Project — Department of Information Science & Engineering,  
> SJB Institute of Technology, Bengaluru

> Full hardening evaluation report: [`docs/EVALUATION.txt`](EVALUATION.txt).
>
> Data & model notes: the report's numbers are traceable through the committed
> aggregate summaries (`data/eval/**/url_eval_summary_*.json`), the doc reports
> (`docs/evaluation.json`, `docs/leak_check.json`, `docs/hard_legit.json`) and
> `ml/models_calibrated/calibration*.json`. Intentionally NOT committed (large,
> and they embed live phishing URLs): the raw feeds
> (`data/eval/verified_online*.csv`, `top-1m.csv`, `union_train_domains.csv`),
> the per-URL scoring rows (`data/eval/**/url_eval_rows_*.csv`), the
> `data/eval/error_analysis/` dumps, and the model binaries (`*.pkl`). Regenerate
> them with the commands in `docs/EVALUATION.txt` §12.

  

---

## Table of contents

1. [What it does](#what-it-does)
2. [Architecture](#architecture)
3. [Quick start](#quick-start)
4. [Project structure](#project-structure)
5. [The three layers](#the-three-layers)
6. [Fusion formula & verdict bands](#fusion-formula--verdict-bands)
7. [REST API](#rest-api)
8. [Latency: measured vs PRD target](#latency-measured-vs-prd-target)
9. [Training data](#training-data)
10. [Accuracy results](#accuracy-results)
11. [Operating point: where the false alarms actually come from](#operating-point-where-the-false-alarms-actually-come-from)
12. [End-to-end validation on real held-out domains](#end-to-end-validation-on-real-held-out-domains)
13. [Testing](#testing)
14. [Configuration](#configuration)
15. [Troubleshooting](#troubleshooting)
16. [Known limitations](#known-limitations)

---

## What it does

Paste a URL and the system returns a verdict — **Legitimate**, **Suspicious**,  
**Likely Phishing**, or **Phishing** — with a confidence percentage and a  
plain-language explanation of *why*.

Unlike blacklist-based tools, it does not rely on the URL being previously  
reported. It analyses the URL structure, loads the page in a sandboxed headless  
browser to observe its runtime behaviour, and screenshots it to compare against  
the login pages of up to 30 most-impersonated brands.

Every successful scan can also be exported as a printable, browser-only report
with the defanged URL, verdict, layer detail, and limitations. See
[`docs/REPORT_FEATURE.md`](REPORT_FEATURE.md).

| Layer                 | Answers                                     | Weight |
| --------------------- | ------------------------------------------- | ------ |
| 🔗 URL Intelligence   | Does the URL *look* like phishing?          | 40%    |
| 🌐 Page Behavior      | Does the page *behave* like phishing?       | 40%    |
| 👁️ Visual Similarity | Does it *look like* a brand it doesn't own? | 20%    |

---


## Architecture

```
                    ┌──────────────────────────┐
   URL ──────────▶  │      Fusion Engine       │
                    │  P_final = 0.4·P_url     │
                    │          + 0.4·P_behav   │
                    │          + 0.2·P_visual  │
                    └────────────┬─────────────┘
                                 │  (3 threads, run in parallel)
        ┌────────────────────────┼────────────────────────┐
        ▼                        ▼                        ▼
┌───────────────┐      ┌──────────────────┐     ┌──────────────────┐
│  Layer 1      │      │  Layer 2         │     │  Layer 3         │
│  ML URL       │      │  Behavioral      │     │  Visual          │
│               │      │                  │     │                  │
│ 48 features   │      │ Headless Chrome  │     │ Screenshot       │
│ Random Forest │      │ 12 signals       │     │ ORB + SSIM       │
│ (200 trees)   │      │ weighted score   │     │ vs brand refs    │
└───────────────┘      └──────────────────┘     └──────────────────┘
        │                        │                        │
        └────────────────────────┴────────────────────────┘
                                 ▼
                     Verdict + confidence + explanation
```

---

## Quick start

### Prerequisites

- **Python 3.12+** (the pinned numpy 2.5 / pandas 3.0 need 3.12 or newer)
- **Node.js 18+** (for the React frontend)
- **Google Chrome** (for the Selenium behavioral + visual layers)
- **git-lfs** (the trained model is stored with Git LFS)

### 1. Backend

```bash
cd phishing-detector

# Create and activate a virtual environment
python -m venv venv
source venv/Scripts/activate      # Windows (Git Bash)
# venv\Scripts\activate.bat       # Windows (cmd)
# source venv/bin/activate        # macOS / Linux

# Install dependencies
pip install -r requirements.txt

# Verify the checkout: model, LFS, Chrome, reference database, UI bundle
python scripts/setup.py

# Start the API
python -m uvicorn backend.app:app --port 8000
```

The model is fetched by Git LFS and the visual reference database is committed,
so a fresh clone needs no training or capture step. Retrain only if you want to
reproduce the model:

```bash
python scripts/fetch_datasets.py              # Tranco + phishing feeds -> data/raw/
python -m ml.build_dataset --samples 25000    # -> data/processed/features.csv
python -m ml.train                            # -> ml/models/rf_model.pkl
```

Recapture the reference screenshots (for example after extending `BRANDS`) with
`python scripts/setup.py --build-reference`.

The API is now at **<http://127.0.0.1:8000>** — interactive docs at `/docs`.

### 2. Frontend

```bash
cd frontend
npm install
npm run dev
```

Open **<http://localhost:3000>**.

> The Vite dev server proxies `/api` to `http://127.0.0.1:8000`, so no CORS  
> configuration is needed during development.

After a successful analysis, **View report** opens a printable report generated
entirely in the browser. Use **Print / Save as PDF**; no scan is stored or sent
anywhere. See [`docs/REPORT_FEATURE.md`](REPORT_FEATURE.md).

### 3. Verify everything works

```bash
# Health check
curl http://127.0.0.1:8000/health

# Analyse a URL
curl -X POST http://127.0.0.1:8000/api/v1/analyze \
  -H "Content-Type: application/json" \
  -d '{"url": "http://paypal-verify-secure.xyz/login"}'

# Run the accuracy benchmark
python scripts/final_test.py --api http://127.0.0.1:8000
```

### 4. Docker (optional — one image, one port)

The image bakes in Chrome and a version-matched ChromeDriver, and builds the
React UI in a separate stage, so nothing has to be prepared on the host.

```bash
docker compose up --build
# or
docker build -t phishing-detector .
docker run --rm -p 8000:8000 --shm-size=1g phishing-detector
```

Open **<http://127.0.0.1:8000>** — the API and the UI are served from the same
port.

> `--shm-size=1g` matters: Chrome crashes with the default 64 MB of `/dev/shm`.
> `docker-compose.yml` already sets it.
>
> The `ml/models/*.pkl` artefacts and `screenshots/reference/*.png` are copied
> from the host, so run `python scripts/setup.py` **before** building the image:
> the model arrives via Git LFS and the reference database is committed.

**Status:** the Dockerfile, compose file, and ignore file are written and their
inputs verified (lockfile in sync, asset paths match the FastAPI mount, Chrome
package names valid for `bookworm`), but the image was **not built** — no Docker
daemon was available in the development environment. Treat the first
`docker compose up --build` as unverified.

---


## Project structure

```
phishing-detector/
├── backend/
│   ├── app.py                    # FastAPI application + REST endpoints
│   ├── config.py                 # Paths, weights, verdict bands, tunables
│   ├── fusion.py                 # Score fusion + verdict logic
│   └── engines/
│       ├── url_engine.py         # Layer 1 inference (RF model wrapper)
│       ├── browser_session.py    # One shared Chrome load for Layers 2 + 3
│       ├── behavior_engine.py    # Layer 2 — Selenium + 12 signals
│       └── visual_engine.py      # Layer 3 — ORB + SSIM
├── ml/
│   ├── features.py               # The 48 URL features
│   ├── build_dataset.py          # Raw feeds -> features.csv + provenance
│   ├── synthetic_dataset.py      # Synthetic generator (offline fallback only)
│   ├── train.py                  # Train + evaluate + export the model
│   └── models/                   # rf_model.pkl, metadata, importance chart
├── frontend/                     # React + Vite + Tailwind UI
│   ├── src/
│   │   ├── App.jsx
│   │   ├── App.test.jsx          # Report gating + integration tests
│   │   ├── api.js
│   │   ├── theme.js
│   │   ├── lib/report.js         # Defang, formatting, JSON download
│   │   ├── components/
│   │   │   ├── ScanReport.jsx    # Printable per-scan report
│   │   │   └── ScanReport.test.jsx
│   │   └── test/                 # Vitest setup + fixtures
│   └── vitest.config.js
├── tests/                        # 379 hermetic tests (378 pass, 1 skipped; 7 browser tests deselected)
│   ├── conftest.py               # Shared fixtures + layer stubs
│   ├── test_features.py          # The 48 URL features
│   ├── test_behavior.py          # 12 signals, scoring, host heuristics
│   ├── test_browser_session.py   # Shared-session contract
│   ├── test_visual.py            # ORB + SSIM matching
│   ├── test_fusion.py            # Verdict bands, weights, brand ownership, thresholds
│   ├── test_api.py               # REST contract + PRD error codes
│   ├── test_e2e_validation.py    # Held-out sampling + confidence bound
│   ├── test_dataset_shortcuts.py # Training-artifact detectors
│   ├── test_renderability.py     # Bot-challenge classification
│   ├── test_browser_evidence.py  # Chrome evidence tests (browser marker)
│   ├── test_setup_script.py      # Clone pre-flight checks
│   └── test_ssrf.py              # SSRF / reserved-address policy
├── scripts/
│   ├── setup.py                  # Verify model/LFS/Chrome/references/UI bundle
│   ├── build_reference_db.py     # Capture brand reference screenshots
│   ├── fetch_datasets.py         # Tranco + Phishing.Database/URLhaus/OpenPhish
│   ├── benchmark_latency.py      # Two-session vs one-session latency
│   ├── threshold_analysis.py     # Operating point / false-alarm trade-off
│   ├── e2e_validation.py         # Full pipeline over held-out real domains
│   ├── check_renderability.py    # Does a site render, or serve a bot challenge?
│   ├── label_noise_audit.py      # Are the false positives actually mislabelled?
│   └── final_test.py             # 40-URL accuracy benchmark
├── data/
│   ├── raw/                      # Downloaded source feeds
│   ├── processed/                # features.csv + dataset_provenance.json
│   └── whitelist.txt             # 176 trusted domains
├── screenshots/reference/        # Brand reference screenshots
├── docs/                         # Reports + feature documentation
│   └── REPORT_FEATURE.md         # Printable report usage + print checklist
├── Dockerfile                    # Chrome + ChromeDriver + built UI
├── docker-compose.yml
├── .dockerignore
├── requirements.txt
├── requirements-dev.txt
└── pytest.ini
```

---

## The three layers

### Layer 1 — URL Intelligence (ML)

48 purely lexical/structural features extracted in **under 1 ms**, with no  
network calls. Grouped into five families:

| Family                     | Examples                                                             |
| -------------------------- | -------------------------------------------------------------------- |
| Length (8)                 | `url_length`, `hostname_length`, `num_subdomains`                    |
| Special characters (14)    | `num_at`, `num_hyphens`, `num_percent`, `num_digits`                 |
| Domain structure (12)      | `is_ip`, `tld_suspicious`, `is_shortened`, `hostname_is_punycode`    |
| Lexical / brand (10)       | `brand_in_subdomain_or_path`, `num_suspicious_words`, `entropy_host` |
| Redirect / obfuscation (4) | `has_redirect_token`, `has_hex_encoding`                             |

A **Random Forest** (200 trees, balanced class weights) outputs  
`P_url ∈ [0, 1]`, plus the top contributing features for explainability.

> **Note on `brand_in_subdomain_or_path`** — this is the strongest single  
> typosquatting indicator. It fires when a brand name appears in the URL but  
> the registrable domain is not that brand's own domain:  
> `paypal.com` → safe, `paypal-verify-secure.xyz` → signal.


### Layer 2 — Page Behavior (Selenium)

A sandboxed headless Chrome instance loads the page and inspects **12  
signals**, each with its own severity weight (weights sum to 1.0):

| Signal                                     | Weight | Severity  |
| ------------------------------------------ | ------ | --------- |
| Form posts to an external domain           | 0.16   | Very High |
| Suspicious JS (eval / atob / obfuscation)  | 0.11   | High      |
| Hidden iframe                              | 0.10   | High      |
| Excessive pop-ups / alerts                 | 0.09   | High      |
| Login form present                         | 0.09   | High      |
| Long redirect chain (> 3 hops)             | 0.09   | High      |
| External resource ratio (brand hotlinking) | 0.07   | Medium    |
| Page title brand mismatch                  | 0.06   | Medium    |
| Favicon domain mismatch                    | 0.06   | Medium    |
| Certificate age (< 7 days)                 | 0.06   | Medium    |
| Content Security Policy absent             | 0.06   | Low       |
| Right-click / copy disabled                | 0.05   | Medium    |

**CDN-aware host comparison.** Legitimate sites serve assets from sibling  
domains (`github.githubassets.com`) and public CDNs. Treating those as  
"external" would flag exactly the sites we must not flag, so a curated  
allow-list of CDN/asset hosts is applied to the favicon and resource checks.  
Form actions are held to a stricter standard.

### Layer 3 — Visual Fingerprinting (OpenCV)

The page is screenshotted and compared against reference screenshots of up to
30 brands. Three refinements over a naive implementation:

1. **Strong-keypoint filtering.** A near-blank page still yields hundreds of  
   ORB keypoints, but they are weak detector noise. Only keypoints above 50%  
   of the max response are used, so noise cannot inflate the match ratio.
2. **Relative SSIM.** SSIM is high for almost any pair of mostly-light web  
   pages, so absolute SSIM is meaningless. What matters is how much *better* a  
   candidate is than the median reference.
3. **Minimum match count.** A match requires at least 6 absolute keypoint  
   matches; below that, matches are coincidence, the score is damped, and no  
   brand is named.

```
P_visual = 0.60 × min(orb_ratio / 0.45, 1) + 0.40 × ssim_excess
```

---

## Fusion formula & verdict bands

```
P_final = (0.40 × P_url) + (0.40 × P_behavior) + (0.20 × P_visual)
```

| P_final     | Verdict         | Display                 |
| ----------- | --------------- | ----------------------- |
| 0.00 – 0.30 | Legitimate      | ✅ Safe to visit         |
| 0.31 – 0.55 | Suspicious      | ⚠️ Proceed with caution |
| 0.56 – 0.75 | Likely Phishing | 🚨 High risk detected   |
| 0.76 – 1.00 | Phishing        | ❌ Do not visit          |

### Two deliberate design decisions

**1. Weight renormalisation.** If a layer is unavailable (no browser, empty  
reference DB), its weight is redistributed proportionally across the remaining  
layers rather than dragging the composite toward zero. The response records  
which layers were missing in `layer_errors` and the adjusted weights in  
`effective_weights`.

**2. Visual matches on the page's own brand are not risk.** The visual layer  
asks "does this look like *brand*'s login page?". If the page *is* that  
brand's own domain, the match is evidence of authenticity, not impersonation.  
`P_visual` is zeroed in that case, and the raw value is preserved in  
`scores.visual_raw_score`.

**3. Whitelist clamp.** 176 trusted domains (banks, government, major  
platforms) have their URL-layer score clamped to ≤ 0.05. This is the primary  
mitigation for the false-positive risk.

---

## REST API

Base URL: `http://127.0.0.1:8000`

| Method | Endpoint                | Purpose                                     |
| ------ | ----------------------- | ------------------------------------------- |
| `GET`  | `/health`               | Liveness + model/reference-DB status        |
| `GET`  | `/api/v1/model`         | Model version, training date, metrics       |
| `GET`  | `/api/v1/signals`       | Behavioral signal catalogue (drives the UI) |
| `POST` | `/api/v1/analyze`       | Analyse one URL                             |
| `POST` | `/api/v1/analyze/batch` | Analyse up to 10 URLs                       |


### `POST /api/v1/analyze`

**Request**

```json
{
  "url": "https://example.com",
  "options": {
    "skip_visual": false,
    "skip_behavior": false,
    "include_features": true,
    "include_whois": false,
    "timeout": 8
  }
}
```

**Response (200 OK)**

```json
{
  "url": "http://paypal-verify-secure.xyz/login",
  "verdict": "phishing",
  "verdict_label": "Do not visit",
  "color": "red",
  "confidence": 1.0,
  "confidence_pct": "100% Phishing",
  "scores": {
    "url_score": 1.0,
    "behavior_score": 0.22,
    "visual_score": 0.0,
    "visual_raw_score": 0.0
  },
  "weights":          { "url": 0.4, "behavior": 0.4, "visual": 0.2 },
  "effective_weights":{ "url": 0.4, "behavior": 0.4, "visual": 0.2 },
  "layers_available": { "url": true, "behavior": true, "visual": true },
  "layer_errors": {},
  "url_signals": [
    { "feature": "num_suspicious_words", "value": 3, "importance": 0.1147,
      "legit_median": 0.0, "lift": 4.0, "contribution": 0.3441 }
  ],
  "behavioral_signals": [ { "signal": "has_login_form", "triggered": true,
                            "severity": "high", "weight": 0.09 } ],
  "visual_match": { "visual_score": 0.0, "matched_brand": null, "matches": [] },
  "explanations": [
    "URL structure: num suspicious words = 3 (typical safe value: 0.0)",
    "URL structure: brand in subdomain or path = 1 (typical safe value: 0.0)"
  ],
  "model": { "model_version": "rf-v1.0", "trained_at": "2026-09-11T13:49:54+00:00" },
  "analyzed_at": "2026-09-11T14:02:11+00:00",
  "latency_ms": 4231.5
}
```

### Error codes

| HTTP | Code                  | Meaning                                                  |
| ---- | --------------------- | -------------------------------------------------------- |
| 400  | `INVALID_URL`         | Malformed or non-HTTP URL                                |
| 408  | `TIMEOUT`             | Page load exceeded the configured timeout                |
| 422  | `UNRESOLVABLE_DOMAIN` | DNS resolution failed *(only in `PD_STRICT_DNS=1` mode)* |
| 429  | `RATE_LIMIT_EXCEEDED` | More than 10 URLs in a batch                             |
| 500  | `ANALYSIS_FAILED`     | Internal pipeline error                                  |

### Deviation from the PRD: unresolvable domains

The PRD specifies `422 UNRESOLVABLE_DOMAIN` whenever DNS resolution fails. In  
practice this makes the tool useless against the most interesting case: a  
phishing domain that has already been taken down. The URL structure alone is  
usually decisive, so by default the API:

- skips the browser and visual layers,
- still runs the ML layer,
- returns `200` with `"dns_resolved": false` and a `dns` entry in  
  `layer_errors`.

Set `PD_STRICT_DNS=1` to restore the PRD's exact `422` behaviour.

```json
{
  "verdict": "phishing",
  "confidence": 1.0,
  "dns_resolved": false,
  "effective_weights": { "url": 1.0 },
  "layer_errors": {
    "dns": "Domain does not resolve - browser and visual layers skipped"
  }
}
```

---


## Latency: measured vs PRD target

The PRD sets a P95 end-to-end latency target of **< 5 seconds**.

| Mode                                            | Measured (median) | PRD target |
| ----------------------------------------------- | ----------------- | ---------- |
| ML layer only (`skip_behavior` + `skip_visual`) | **~10 ms**        | < 500 ms ✅ |
| Full pipeline (ML + behavior + visual)          | **~9 s**          | < 5 s ❌    |
| Full pipeline, **real held-out domains**        | **~8.7 s** (p90 16.8 s, max 82 s) | < 5 s ❌ |

Reproduce with `venv/Scripts/python.exe scripts/benchmark_latency.py`, which  
writes `docs/latency.json`.

> The 9 s figure comes from `github.com/login` and `paypal.com/signin` — large,
> heavily-optimised, globally-cached sites. Measuring instead over 160 real
> stride-sampled domains (see
> [End-to-end validation](#end-to-end-validation-on-real-held-out-domains)) gives
> a **p50 of 8.7 s, a p90 of 16.8 s, and an 82 s worst case**. The median is
> similar but the tail is far worse than the curated benchmark suggests — and
> the tail is what users notice.

### Where the time goes

One shared browser session, median of 3 runs per URL:

| Phase                        | github.com/login | paypal.com/signin |
| ---------------------------- | ---------------- | ----------------- |
| Chrome cold start            | 4.7 s            | 3.1 s             |
| Page load                    | 1.7 s            | 0.9 s             |
| JS settle (deliberate)       | 2.0 s            | 2.0 s             |
| DOM signal collection        | 0.2 s            | 0.6 s             |
| Screenshot                   | 0.1 s            | 0.1 s             |
| **Total**                    | **~10.0 s**      | **~8.3 s**        |

Teardown is off the critical path (see below), so it does not appear.

### Optimisations applied

**1. Reference-descriptor + SSIM cache** (`backend/engines/visual_engine.py`)

ORB descriptors and the downscaled SSIM images for the 27 reference
screenshots are computed once and cached, invalidated automatically when the
reference directory changes.

| Metric                                    | Before  | After        |
| ----------------------------------------- | ------- | ------------ |
| Visual comparison (27 references)         | 8.55 s  | 0.3–1.0 s    |

Measured on the same reference set: SSIM alone was 2.60 s at 640×480 and
0.44 s at 320×240, with no change in the resulting verdicts. The comparison
is now ~1 % of the pipeline.

**2. One shared browser session** (`backend/engines/browser_session.py`)

Layers 2 and 3 both need the rendered page. They used to open *two* competing
headless Chrome instances and load the same URL twice. Now a single session
navigates once and hands the DOM signals and the screenshot to both layers.

| URL                       | Two sessions | One session | Speedup |
| ------------------------- | ------------ | ----------- | ------- |
| https://github.com/login  | 15.8 s       | 12.4 s      | 1.28×   |
| https://www.paypal.com/signin | 12.4 s   | 9.8 s       | 1.26×   |
| https://example.com       | 11.1 s       | 11.0 s      | 1.01×   |
| **Mean**                  |              |             | **1.18×** |

Two effects compound here: the duplicate page load disappears, and the two
Chrome instances stop contending for CPU and disk. Beyond the speedup, both
layers now describe the *same* page render, so they can no longer disagree
about what was on screen.

**3. Detached teardown** — `driver.quit()` costs ~2.4 s and cannot change the
result, since the signals and screenshot are already captured. It now runs on
a daemon thread.

Combined, the full pipeline went from **~48.6 s to ~9 s**.

### Why the 5-second target is still missed

The remaining cost is dominated by the **Chrome cold start (3–5 s)**, which is
unavoidable when a browser is launched per request. Closing the gap needs a
warm browser pool, which is a deployment change rather than a code change:

1. **Keep a pool of warm Chrome instances** and reuse them across requests.
   This is the only lever that removes the 3–5 s cold start.
2. **Lower `PD_PAGE_TIMEOUT`** to 4 s and accept more partial behavioral
   results.
3. **Lower `PD_SETTLE`** (default 2 s). This is the deliberate JS-render wait;
   reducing it risks screenshotting a half-rendered page.

Running the ML layer alone already meets its target with three orders of
magnitude to spare, so the 5-second budget is entirely a browser-lifecycle
problem.

---

## Training data

The model is trained on **real, publicly-sourced data** — not a synthetic
stand-in. Two things matter when reading any accuracy figure below: what the
URLs were, and whether the positive class looks like phishing in the wild.

| Class      | Source                      | Size in file | Used    |
| ---------- | --------------------------- | ------------ | ------- |
| Legitimate | Tranco top-1M (ranked list) | 1,000,000    | 25,000  |
| Phishing   | Phishing.Database           | 789,052      | —       |
| Phishing   | URLhaus                     | 13,981       | —       |
| Phishing   | OpenPhish                   | 300          | —       |
| Phishing   | _merged + deduplicated_     | **746,289**  | 25,000  |

Final dataset: **50,000 rows × 48 features**, balanced 50/50, stratified 80/20
split. Built `2026-09-11`, seed 42.

```bash
# 1. Download the feeds (Tranco API + Phishing.Database + URLhaus + OpenPhish)
python scripts/fetch_datasets.py

# 2. Build features.csv (auto-detects real files in data/raw/)
python -m ml.build_dataset --samples 25000

# 3. Train
python -m ml.train
```

### Two sampling decisions that keep the numbers honest

**Stride sampling, not head sampling.** The legitimate class is drawn by
striding across the *entire* ranked Tranco list rather than taking the top
25,000. The head of a popularity ranking is a handful of giant, extremely
tidy domains (`.com`, no subdomains, no paths) — training on it produces
inflated accuracy that collapses the moment the model meets a real CDN URL.

**85% of legitimate URLs use HTTPS.** This is deliberate, and it is the trap
that matters most. Modern phishing kits ship with valid free certificates, so
**77% of the real phishing feed is already HTTPS**. Had legitimate URLs been
all-HTTPS, `has_https` would have become a perfect discriminator and the model
would have scored ~100% while learning nothing transferable.

It didn't happen. `has_https` ranks **31st of 48 features** with an importance
of **0.0011** — statistical noise. The model is discriminating on structure
(length, subdomain count, entropy), which is what actually generalises.

### The artifact that got past that check

Matching `has_https` was not enough, because the legitimate class was *built*
rather than *collected*. Tranco gives bare domains, and the first version of
`build_dataset.py` turned them into URLs by simple concatenation:

```python
urls.append(scheme + domain)      # https://example.com  - no path at all
```

So every legitimate row had no path, no query, no trailing slash and no
subdomain — while 74% of the real phishing rows had a path:

| Feature               | Legitimate | Phishing |
| --------------------- | ---------- | -------- |
| `path_length == 0`    | **100%**   | 25.8%    |
| `num_subdomains == 0` | **100%**   | 38.3%    |
| `query_length == 0`   | **100%**   | 82.8%    |

The model learned **"has a path ⇒ phishing"**. `https://claude.ai` scored 0.00
and `https://claude.ai/` scored 0.87 — a trailing slash decided the verdict, and
every real URL a user might paste was affected.

This is the same failure mode as the `has_https` trap, introduced while fixing
it. It is a general lesson: **a feature that is constant within one class while
varying in the other is the signature of a generated class**, and single-feature
accuracy is too blunt to catch it.

### The fix: borrow the shape, not the content

Legitimate URLs are now synthesised with realistic structure:

- **Path and query shape** drawn from the real phishing feed's shape
  distribution, so path structure cannot discriminate by construction. The path
  *text* comes from a neutral vocabulary — no `verify`, `secure`, `update` or
  `billing` — so no phishing keyword leaks into the negative class.
- **Subdomain depth** sampled across 0–4 levels, because Tranco lists only
  registrable domains and real traffic frequently carries `www.` and deeper
  service prefixes.
- **File extensions** on path segments, so no legitimate path lacks a dot.
- **The root trailing slash** (`https://host/`) is represented, since it is the
  single most common URL a user can type.

`ml/build_dataset.py` now verifies this on every build rather than trusting it
— see [Dataset self-checks](#dataset-self-checks).


### Dataset provenance is recorded, not assumed

`ml/build_dataset.py` writes a `data/processed/dataset_provenance.json`
sidecar describing exactly which files fed the dataset. `ml/train.py` embeds it
in `model_metadata.json`, and `GET /api/v1/model` exposes it as
`dataset_provenance` plus a convenience `trained_on_real_data` boolean.

This exists because a model that cannot state what it was trained on cannot be
trusted with a confidence score. A model built before this sidecar existed
reports `trained_on_real_data: false` rather than being silently assumed real.

---

## Accuracy results

### Model (50,000 real samples, 48 features, stratified 80/20 split)

| Metric              | Value      | PRD target | Synthetic | Artifact-affected |
| ------------------- | ---------- | ---------- | --------- | ----------------- |
| Accuracy            | **0.9212** | ≥ 0.95 ❌  | 0.9971    | 0.9703            |
| Precision           | **0.9488** | —          | 0.9996    | 0.9925            |
| Recall              | **0.8904** | —          | 0.9946    | 0.9478            |
| F1                  | **0.9187** | ≥ 0.94 ❌  | 0.9971    | 0.9696            |
| ROC AUC             | **0.9701** | —          | 1.0000    | 0.9846            |
| False positive rate | **0.0480** | < 0.03 ❌  | 0.0004    | 0.0072            |
| False negative rate | **0.1096** | —          | 0.0054    | 0.0522            |

Confusion matrix: `TN=4760  FP=240  FN=548  TP=4452`

> ### Three columns, and only the first one is real
>
> **The last column is a bug, not a baseline.** The model trained on the
> original dataset scored 0.9703 — but the legitimate class was constructed as
> bare `https://domain` URLs, so **100% of legitimate rows had
> `path_length == 0`, `query_length == 0` and `num_subdomains == 0`** while 74%
> of phishing rows had a path. The model learned *"has a path ⇒ phishing"*:
> `https://claude.ai` scored 0.00 and `https://claude.ai/` scored 0.87. A
> trailing slash decided the verdict.
>
> That artifact is now fixed (see [Training data](#training-data)), and the
> honest numbers are worse: **accuracy 0.9212 and FPR 0.0480**.
>
> **Both PRD targets are missed** — accuracy 0.9212 < 0.95 and FPR 0.0480 >
> 0.03. The previous table passed both targets only because the negative class
> was degenerate. Removing the artifact made the task harder, which is the
> point: the old numbers measured the dataset, not the problem.
>
> The FPR is the number that matters operationally: **0.0480 means roughly 48
> false alarms per 1,000 legitimate sites.** Recall is the weaker metric —
> **11.0% of phishing URLs are missed** by the ML layer alone, which is why the
> behavioral and visual layers exist as backstops rather than decoration.

### Top 10 features by importance

| Rank | Feature              | Importance |
| ---- | -------------------- | ---------- |
| 1    | `special_char_ratio` | 0.0930     |
| 2    | `entropy_url`        | 0.0779     |
| 3    | `num_digits`         | 0.0778     |
| 4    | `entropy_host`       | 0.0692     |
| 5    | `num_hyphens`        | 0.0665     |
| 6    | `digit_letter_ratio` | 0.0611     |
| 7    | `avg_word_length`    | 0.0559     |
| 8    | `domain_length`      | 0.0553     |
| 9    | `longest_word_length`| 0.0418     |
| 10   | `hostname_length`    | 0.0328     |

The path features have collapsed. Across the three models:

| Feature             | Artifact-affected | Corrected |
| ------------------- | ----------------- | --------- |
| `url_length`        | rank 1 (0.1503)   | rank 12 (0.0254) |
| `num_special_chars` | rank 2 (0.1294)   | rank 22 (0.0159) |
| `path_length`       | rank 5 (0.0906)   | rank 11 (0.0291) |
| `num_slashes`       | rank 6 (0.0870)   | rank 29 (0.0125) |

What replaced them is the genuinely transferable signal: **character entropy,
digit density, hyphenation and word length**. Those describe brand-lookalike
domains and do not depend on how the dataset was assembled. `has_https` remains
irrelevant, as it should be.


### Dataset self-checks

`ml/build_dataset.py` refuses to hand downstream a dataset with a giveaway
feature. Every build prints two checks and records them in
`data/processed/dataset_provenance.json`:

```json
"shortcut_check": {
  "threshold": 0.75,
  "high_separation_features": [],
  "artifact_suspects": [],
  "coverage_gaps": [ "num_at", "is_ip", "has_hex_encoding",
                     "port_present", "tld_length", "num_question" ],
  "unexpected_coverage_gaps": [],
  "clean": true
}
```

- **Artifact suspects** — features *constant in one class* while varying in the
  other. This is the signature of a generated class, and it is what caught both
  the `has_https` and `path_length` bugs. Currently **0**.
- **Coverage gaps** — low-cardinality values present in one class and absent
  from the other. This catches what a single-feature accuracy check misses:
  `path_length == 1` was 0% vs 1.4%, which moves accuracy by under a point but
  is still a discriminator by construction.

Coverage gaps need judgement, so the six that remain are **allow-listed as
genuine signals** rather than treated as defects:

| Gap | Why it is a signal, not a bug |
| --- | ----------------------------- |
| `is_ip == 1` | IP-literal hosts are phishing tradecraft |
| `num_at == 1` | `user@host` userinfo is a classic obfuscation |
| `has_hex_encoding == 1` | percent-encoded bytes hide the real target |
| `port_present == 1` | explicit ports on public URLs are unusual |
| `tld_length == 0` | a host with no TLD is malformed |
| `num_question == 2` | a second `?` means a malformed URL |

Anything **not** on that list is reported as `unexpected_coverage_gaps` and
fails the build check. The distinction matters: `is_ip` being absent from the
legitimate class is the detector working; `path_length == 1` being absent was a
bug. Before the fix this list had 12 entries including `num_subdomains >= 2` and
`dots_in_domain`, both of which were artifacts.

These checks also quantify how much less faithful the synthetic fallback is.
Run against each generator:

| Dataset | Artifact suspects | Coverage gaps |
| ------- | ----------------- | ------------- |
| Real (Tranco + 3 phishing feeds) | **0** | 6 (all allow-listed) |
| `synthetic_dataset.py` fallback | 0 | **38** (many unexpected) |

The synthetic generator has no *fatal* artifact — it does build paths and
subdomains — but its classes still differ in 38 places (for example its
phishing URLs never carry two query parameters, while its legitimate ones
routinely do). That is exactly why it is a pipeline-validation fallback and not
a source of accuracy claims, and the build records `mode: synthetic` with a
warning in the provenance so the distinction cannot be lost.


### Curated benchmark (40 hand-picked URLs)

```bash
python scripts/final_test.py --api http://127.0.0.1:8000
```

|                 | Result        |
| --------------- | ------------- |
| Legitimate URLs | 20/20 correct |
| Phishing URLs   | 20/20 correct |
| False positives | 0             |
| False negatives | 0             |

> This is a small, hand-picked set — it exercises the full three-layer pipeline
> end-to-end, it does not estimate field accuracy. The 50,000-row table above
> is the accuracy claim.

---

## Operating point: where the false alarms actually come from

The recall figure above (0.8904) is measured at sklearn's default 0.5
threshold. **The deployed system never uses 0.5.** Fusion consumes `url_score`
as a continuous probability and the verdict bands cut at 0.30 / 0.55 / 0.75 —
so a phishing URL scoring 0.42 is not "missed", it is shown as *proceed with
caution*. Measuring recall at 0.5 answers a question nobody asks.

`scripts/threshold_analysis.py` re-measures on the real held-out set using the
bands the system actually applies:

```bash
python scripts/threshold_analysis.py --json docs/operating_point.json
```

| Verdict band   | Range     | Phishing | Legitimate |
| -------------- | --------- | -------- | ---------- |
| legitimate     | 0.00–0.30 | 5.96%    | 83.64%     |
| suspicious     | 0.30–0.55 | 6.22%    | 12.88%     |
| likely_phishing| 0.55–0.75 | 8.18%    | 2.76%      |
| phishing       | 0.75–1.00 | 79.64%   | 0.72%      |

**83.64% of legitimate URLs and 79.64% of phishing URLs are cleanly separated at
the extremes.** The interesting traffic is the ~17% in between — a much wider
ambiguous band than the artifact-affected model showed.

### The finding: the PRD's band edges do not survive an honest model

At the first band edge — the boundary where the user starts being warned — the
URL layer flags **16.4% of legitimate URLs** on the held-out test split. The
PRD's target is `< 0.03`.

This is the corrected model. Earlier runs of this same analysis reported 3.22%
and then 12.5%, because the model was still exploiting construction artifacts;
the band edges had effectively been tuned against a model that was cheating.

| Threshold | Detection | Missed | False alarm | Precision |
| --------- | --------- | ------ | ----------- | --------- |
| **0.30** (PRD) | 0.9404 | 0.0596 | **0.1636** ❌ | 0.8518 |
| **0.40** | 0.9162 | 0.0838 | **0.0958** ❌ | 0.9053 |
| 0.50 | 0.8904 | 0.1096 | 0.0480 ❌ | 0.9488 |
| **0.60** | 0.8600 | 0.1400 | **0.0226** ✅ | 0.9744 |
| 0.70 | 0.8198 | 0.1802 | 0.0108 ✅ | 0.9870 |

**Hitting the PRD's 3% false-alarm ceiling requires moving the safe-band edge to
0.60** — double the PRD value. The cost is severe: detection falls from 94.0% to
86.0%, and precision at the warning boundary drops from 0.85 to 0.97 only
because far fewer URLs are flagged at all.

There is no threshold that satisfies both targets with this model. That is the
honest conclusion, and it is a modelling problem rather than a tuning one: the
48 URL-structural features do not carry enough signal to separate legitimate
from phishing traffic at a 3% false-alarm rate on real data.

**The default is left at the PRD's 0.30.** Deviating from a signed-off spec is
the product owner's call, and a change this large needs their sign-off rather
than a quiet default flip. The edge is exposed so the decision can be made
without touching code:

```bash
PD_SAFE_THRESHOLD=0.60 python -m uvicorn backend.app:app --port 8000
```

Both readings of "false positive rate" are reported deliberately: **0.0480** is
the classifier metric at 0.5, **0.1636** is what a user actually experiences at
the warning boundary. Quoting only the first would be misleading.


---

## End-to-end validation on real held-out domains

Every number above that involves the browser layers comes from a 40-URL
hand-picked list. The 50,000-row real-data table exercises **Layer 1 only**,
because behavioral and visual analysis need a live browser. So the end-to-end
false-alarm rate was unmeasured — and since the URL layer sits at 16.4% at the
band edge and the other two layers can only *add* risk, the true figure had to
be at or above it. It is: **20.6%**.

`scripts/e2e_validation.py` measures it against **genuinely held-out** domains:

```bash
python scripts/e2e_validation.py --count 160 --json docs/e2e_validation.json
```

`ml/build_dataset.py` stride-samples the ranked list (`stride = 1,000,000 /
25,000 = 40`), so every training domain sits at an index that is an exact
multiple of 40. The script samples only from the other **975,000** domains —
domains the model has never seen in any form. Live phishing URLs are
deliberately *not* fetched: they are frequently still hostile, and the question
here is the false-alarm rate, which needs reachable pages.

### Results (160 domains)

| Measure                            | Result        |
| ---------------------------------- | ------------- |
| Request failures                   | 0             |
| Flagged as not-safe                | **33 / 160**  |
| False-alarm rate (observed)        | **0.2062**    |
| False-alarm rate, 95% upper bound  | **0.2659**    |
| Verdict distribution               | 127 legitimate, 31 suspicious, 2 likely-phishing |
| All three layers ran               | 130 / 160 (81.2%) |
| Wall clock p50 / p90 / max         | 8.7 s / 16.8 s / 81.6 s |

> ### This replaced a figure that was wrong by a factor of 33
>
> An earlier run of this same script reported a **0.63%** false-alarm rate. That
> number was measured with every URL built as `https://{domain}` — no trailing
> slash — which happened to match the legitimate class's training artifact
> exactly. The measurement avoided the very bug it existed to catch. The
> corrected figure is **20.6%**.

**The detector flags one in five legitimate sites** as *suspicious* or worse.
That is not a rounding error; it is the honest state of the system on real
traffic, and it means the tool is not usable as a warning service in its current
form.

### Where the false alarms come from

The per-pattern breakdown localises the problem precisely — some URL shapes are
never flagged, others almost always are:

| URL shape            | Flagged | Rate  |
| -------------------- | ------- | ----- |
| `DOMAIN/login`       | 4/5     | 80%   |
| `DOMAIN/en/`         | 10/14   | 71%   |
| `DOMAIN/about`       | 4/11    | 36%   |
| `DOMAIN/search?q=…`  | 3/12    | 25%   |
| `DOMAIN` (bare)      | 2/9     | 22%   |
| `DOMAIN/blog`        | 2/10    | 20%   |
| `www.DOMAIN/`        | 3/15    | 20%   |
| `DOMAIN/`            | 2/20    | 10%   |
| `DOMAIN/contact`     | 0/9     | 0%    |
| `DOMAIN/docs`        | 0/14    | 0%    |
| `DOMAIN/index.html`  | 0/9     | 0%    |
| `www.DOMAIN`         | 0/14    | 0%    |

The mechanism is **domain name length and hyphenation**, not the path:

| | Flagged | Clean |
| --- | --- | --- |
| Mean hostname length | **17.2** | 14.1 |
| Hosts containing a hyphen | **12%** | 5.5% |

Those are exactly the features the corrected model ranks highest
(`domain_length`, `num_hyphens`, `avg_word_length`, `longest_word_length`). The
problem is that the negative class is drawn from a ranked domain list, and the
obscure end of that list is full of long, concatenated, hyphenated names —
parked domains, SEO sites, small-business names — that are statistically
indistinguishable from phishing domains.

Examples the system flags, all of which are real businesses or institutions:

- `sparkasse-magdeburg.de` — a German savings bank (hyphen)
- `lidl.cz/en/` — Lidl, a major European retailer
- `coloradomtn.edu/login` — a US community college
- `uni-augsburg.de/products/list` — a German university
- `galeriemagazine.com/en/` — an art magazine

And examples that are genuinely ambiguous, because Tranco contains them but
they look malicious — which is the label-noise problem noted below:

- `www.privateregistrationxlcatlinquickquoteprofessional.com` (57 chars)
- `website61challenges.shop`, `nameserverinside.com` — both *likely phishing*
- `zyx8zttx.top`, `j4j3k04p.com`, `j8vh.com`

**The honest conclusion: 48 URL-structural features cannot separate legitimate
from phishing traffic on real domains at an acceptable false-alarm rate.** The
model is not under-tuned; the feature set is insufficient. A production system
would need reputation data (domain age, TLS history, blocklists) rather than
structure alone.

### Is it label noise?

Before accepting 20.6% as the model's error rate, there is an obvious
alternative explanation worth testing: the "legitimate" class is a *ranked
domain list*, and the obscure end of such a list contains parked domains, SEO
spam and typosquats that receive traffic precisely because they are malicious.
Some of those 33 flags might be correct.

`scripts/label_noise_audit.py` tests it directly, cross-referencing every
evaluated domain against the full phishing corpus already on disk:

```bash
python scripts/label_noise_audit.py docs/e2e_validation.json
```

**Result: zero matches.** None of the 160 domains — flagged or clean — appears
among the **221,920 registrable domains** in Phishing.Database, URLhaus or
OpenPhish.

| | Count |
| --- | --- |
| Evaluated domains | 160 |
| Flagged | 33 |
| Flagged domains present in a phishing feed | **0** |
| Clean domains present in a phishing feed | **0** |

So the hypothesis fails, and **20.6% is a genuine false-positive rate**, not an
artefact of dirty labels. Two caveats keep this honest: the feeds are
necessarily incomplete (they list reported URLs, not every malicious domain),
so absence of evidence is not proof the flagged sites are innocent. And a
single positive match would have meant the opposite, so the test was worth
running rather than assuming either way.

Writing this audit also found a real bug — see the `_registrable()` note in
[Known limitations](#known-limitations). The first run reported two matches,
both of which were `co.za` and `gov.br` public suffixes rather than domains.



### The finding that is not statistical: ~24% of real sites degrade the browser layers

**30 of 160 domains produced no usable browser data** — the shared session timed
out and the pipeline fell back to Layer 1, reporting it in `layer_errors`.

This matters more than the false-alarm rate, because it is a *systematic* effect
rather than a sampling one. The behavioral and visual layers carry 60% of the
fusion weight, and on real traffic roughly a quarter of the time they contribute
nothing. Obscure-but-legitimate sites are frequently slow, geo-blocked, or
bot-hostile in ways that the curated benchmark URLs never are.

The degradation path works — every one of the 38 still returned a verdict with
`layers_available` set honestly, and fusion renormalised the weights instead of
pretending. But the accuracy claims for Layers 2 and 3 are conditional on those
layers actually running, and on real traffic they run about **81%** of the time.
That caveat belongs next to every figure above.

#### Why they degrade: bot management, not broken pages

`scripts/check_renderability.py` answers the follow-up question the rate alone
does not — *why* a given site produces no browser data:

```bash
python scripts/check_renderability.py https://claude.ai/ https://example.com
```

```
bot_challenge   https://claude.ai/
                -> Cloudflare bot challenge (title: 'Just a moment...')
ok              https://example.com
                -> 127 chars of visible text
```

Sites behind Cloudflare bot management (which includes most large properties)
redirect headless Chrome to an interstitial and return an empty body. That is
not a bug to fix — it is a property of the modern web that any browser-based
analyser has to live with. The point of the script is to make the failure
**legible**: to record "this site challenged us" rather than leaving a silent
zero that looks like a clean page.

The tail is also worse than the median suggests: p90 is 25 s and the slowest
domain took **81.6 s**, against a PRD P95 target of 5 s. The wall-clock budget
bounds it (the analysis always returns), but a 90-second wait is not a usable
interactive experience.

### This measurement is not deterministic

Unlike the Layer 1 metrics — which are reproducible bit-for-bit from a fixed
seed — end-to-end results vary between runs, because the browser layers depend
on live network conditions. Re-running the same domain produced
`waqastore.com` at confidence 0.0391 with the visual layer degraded, then 0.0789
with all three layers up. The URL score is identical both times; the fused score
moves because the behavioral and visual contributions do.

Two consequences worth stating plainly:

- The **81% "all layers ran" figure is an estimate**, not a constant. It will
  differ run to run with the same domain list (the 40-domain pilot measured 80%).
- Individual confidence values are not reproducible, so a single run's
  "highest-scoring domain" is anecdotal. Only the aggregate rate is meaningful.

The script prints per-domain results so a run can be audited, and writes every
record to `docs/e2e_validation.json` so the distribution can be re-examined
without re-browsing.

---

## Testing

```bash
pip install -r requirements-dev.txt
python -m pytest              # 378 passed, 1 skipped, 7 deselected (~13 s)
python -m pytest -v tests/test_fusion.py
python -m pytest -m browser   # 7 browser tests; needs Chrome
```

The Python suite is **hermetic** — no network, no browser, no model file and no
reference screenshots are read. Chrome is replaced by a fake WebDriver, the ML
model by a stub, and the reference database by synthetic images written to a tmp
directory. This means `pytest` is safe to run in CI and fast enough to run on
every save. The browser-marked tests are excluded by
default and only run when requested with `-m browser`.

Frontend tests use Vitest + React Testing Library in jsdom and run separately:

```bash
cd frontend
npm ci
npm test                      # 10 tests
npm run build                 # production bundle
```

| File                        | Covers                                                  |
| --------------------------- | ------------------------------------------------------- |
| `test_features.py`          | 48 features, vector/name alignment, entropy, malformed URLs, registrable domain |
| `test_behavior.py`          | 12 signals, weight sum, CDN/auth-gateway host heuristics |
| `test_browser_session.py`   | One navigation, both artifacts, partial-failure paths    |
| `test_visual.py`            | ORB keypoint filtering, SSIM matching, reference cache, cleanup retry |
| `test_fusion.py`            | Verdict bands, exact weights, renormalisation, brand ownership, tunable thresholds |
| `test_api.py`               | REST contract, PRD error codes, batch limits, dataset provenance |
| `test_e2e_validation.py`    | Held-out sampling guarantee, exact binomial confidence bound |
| `test_dataset_shortcuts.py` | Artifact detection, coverage gaps, path-synthesis round-trip |
| `test_renderability.py`     | Bot-challenge vs empty-body vs rendered classification |
| `test_browser_evidence.py`  | Chrome evidence extraction (E-01–E-07; `browser` marker) |
| `test_ssrf.py`              | SSRF / reserved-address policy (S-01–S-12) |

### Bugs the suite caught

Writing these tests surfaced four real defects that manual testing had missed:

1. **Crash on malformed ports.** `urlparse("https://host:abc/x").port` raises
   `ValueError`, which aborted feature extraction — and therefore the whole
   analysis — for a single malformed URL. Fixed in `_port_present()`.

2. **Typosquats treated as the brand's own domain.** `_brand_owns_domain()`
   used `registrable_label.startswith(brand)`, so `paypal-verify-secure.xyz`
   and `apple-id-verify.top` were judged to *be* PayPal's and Apple's domains,
   which zeroed out the visual risk score — discarding the very evidence the
   layer exists to produce. Ownership is now decided by registrable-domain
   equality against the brand's own reference URL, and is tested against all
   30 brands plus 9 typosquat patterns.

3. **Inconsistent visual result schema.** `compute_visual_score()` returned
   different keys depending on how far it got, so a caller could not rely on
   `orb_matches` existing. Every exit path now returns the same shape.

4. **Fusion depended on layers to report a dead session.** If the shared
   browser session failed to start, the fusion engine only learned about it if
   the layer happened to say so. It now records the degradation itself.

Two further defects surfaced while exercising the live API:

5. **Cache cleanup could fail a completed request.** Deleting the cached
   screenshot was wrapped in `except OSError`, but a locked or undeletable file
   can raise something else entirely — and it escaped the handler as a 500
   *after* the verdict had been computed. Cleanup is housekeeping, so it is now
   unconditionally non-fatal (`_safe_remove`).

6. **`tldextract` wrote a file-lock cache to the user's home directory.**
   Every feature extraction took a lock under `~/.cache/python-tldextract` and
   unlinked it afterwards. That writes to `$HOME` for a read-only operation,
   serialises concurrent analyses in the fusion thread pool, and fails outright
   where unlinking is restricted. Now constructed with `cache_dir=None`, which
   disables the disk cache while still using the bundled suffix snapshot —
   measured cost unchanged at **0.083 ms/URL**.

And one that only appeared once real data was wired in:

7. **A mirror served a poisoned 23-byte stub as a 1M-domain list.**
   The retired Alexa mirror answered the request with
   `` `poc by @gopal_ethical ` `` — 23 bytes — and the old fetcher wrote it
   straight to `data/raw/top-1m.csv` with an HTTP 200. Nothing downstream
   checked. Had it not been caught, the "legitimate" class would have been
   built from a single bogus row, and every accuracy figure derived from it
   would have been meaningless while looking perfectly healthy.
   `scripts/fetch_datasets.py` now validates before accepting: it rejects
   stubs, HTML error pages, and truncated files by counting valid rows
   (`validate_domain_list` / `validate_url_list` / `validate_urlhaus_csv`), and
   falls through to the next source when a mirror fails. This is the reason
   `dataset_provenance.json` records the **row count read from each file**, not
   just its name — a source that silently shrinks is now visible.

And one found by an intermittent test failure, which is the only reason it
surfaced at all:

8. **A transient file lock silently leaked every screenshot.**
   `_safe_remove()` swallowed `OSError` by design — cleanup must never fail a
   completed request. But on Windows a file written moments earlier is
   routinely still held by the search indexer or Defender, and `os.remove`
   fails with `PermissionError`, which *is* an `OSError`. The delete was
   silently dropped and the screenshot stayed on disk. In production that is an
   unbounded cache leak — **one orphaned file per analysed URL, forever** —
   invisible because the request still succeeds.
   A single-attempt design cannot distinguish "permanently forbidden" from
   "locked for 20 ms". `_safe_remove()` now retries briefly (4 attempts, 50 ms
   apart), which clears the transient case at zero cost on the common path and
   stays bounded in the pathological one. The flake was the symptom; the leak
   was the bug.

   Fixing it exposed a second problem in the tests themselves. They simulated a
   locked file with `monkeypatch.setattr(ve.os, "remove", ...)` — but `ve.os`
   *is* the global `os` module, so that broke deletion process-wide for as long
   as the patch lived. Harmless when a failed delete returned instantly;
   actively dangerous once it retried for 150 ms, because pytest's own
   `tmp_path` teardown uses `os.remove`. The tests now swap the module
   *reference* (`ve.os`) for a forwarding proxy, keeping the blast radius inside
   the one call under test. Patching a shared module attribute is a
   process-wide side effect — the fact that it usually goes unnoticed is luck,
   not safety.

---

## Configuration

Copy `.env.example` to `.env` and adjust:

| Variable            | Default | Purpose                                          |
| ------------------- | ------- | ------------------------------------------------ |
| `PD_PAGE_TIMEOUT`   | 8       | Page load timeout (seconds)                      |
| `PD_VISUAL_TIMEOUT` | 10      | Screenshot timeout                               |
| `PD_SETTLE`         | 2       | JS render wait before the DOM/screenshot are read |
| `PD_FUSION_TIMEOUT` | 45      | Per-layer cap inside the fusion engine. Must stay above the session budget, `max(PD_PAGE_TIMEOUT + 20, 25)` |
| `PD_MAX_BATCH`      | 10      | Maximum URLs per batch request                   |
| `PD_SAFE_THRESHOLD` | 0.30    | Ceiling of the "Safe to visit" band — the false-alarm boundary. `0.40` cuts false alarms 56% for 0.44 points of detection; see [Operating point](#operating-point-where-the-false-alarms-actually-come-from) |
| `PD_WHOIS`          | 0       | Enable WHOIS enrichment by default               |
| `PD_HEADLESS`       | 1       | Set `0` to watch the browser while debugging     |
| `PD_SKIP_BROWSER`   | 0       | Set `1` for fast ML-only mode (offline/CI)       |
| `PD_STRICT_DNS`     | 0       | Set `1` to return `422` for unresolvable domains |
| `PD_CHROME_BINARY`  | —       | Explicit Chrome path (containers)                |
| `PD_CHROMEDRIVER`   | —       | Explicit ChromeDriver path; disables runtime download |

---

## Screenshots

|                                        |                                       |
| -------------------------------------- | ------------------------------------- |
| Home                                   | Result                                |
| Analysis screen with pipeline overview | Phishing verdict with score breakdown |

![Feature importance](feature-importance.png)

---


## Troubleshooting

**`WebDriverException: Message: unhandled request`**

Two distinct causes, both handled in the code but worth knowing:

1. **An HTTP proxy is intercepting localhost.** Selenium talks to ChromeDriver  
   over `127.0.0.1`. If `HTTP_PROXY` is set without a localhost exemption  
   (common on corporate networks and in sandboxed CI), those calls get routed  
   through the proxy and fail. `backend/config.py` automatically adds  
   `localhost,127.0.0.1,::1` to `NO_PROXY` at import time.
2. **ChromeDriver ≥ 152 rejects `set_page_load_timeout()`.** The W3C  
   `/timeouts` command returns "unhandled request" on those builds. The engine  
   therefore sets `page_load_strategy='eager'` in the capabilities and enforces  
   its wall-clock budget at the application level instead.

**`NoSuchDriverException: Unable to obtain driver for chrome`**

Driver resolution prefers Selenium Manager (Selenium 4.6+), which reuses a  
matching driver from `~/.cache/selenium` and only downloads when none matches;  
`webdriver-manager` is used only as a fallback (it checks for updates online on  
every call). If a download is interrupted the cached binary can be incomplete —  
delete `~/.cache/selenium/chromedriver` (or `~/.wdm/drivers/chromedriver`) and  
retry. On a network that blocks the driver hosts, the browser layers otherwise  
give up after their wall-clock budget and the analysis falls back to the  
URL-only score, so set `PD_CHROMEDRIVER` to a local driver there.

**Visual layer reports `no_reference_db`**

The reference database is committed, so this usually means the files were
deleted or the clone skipped them. Run `python scripts/setup.py --build-reference`
to recapture. The API reports `"visual_reference_db": false` on `/health` until
at least one screenshot exists.

**Analysis is slow (> 20 s)**

The behavioral layer waits for a real page load. Reduce `PD_PAGE_TIMEOUT`, or  
enable *Skip visual scan* / *Skip behavior scan* in the UI. A hostile site that  
never finishes loading is bounded by the application-level wall clock.

**Frontend shows "API offline"**

The Vite dev server proxies `/api` to port 8000. Make sure the backend is  
running: `python -m uvicorn backend.app:app --port 8000`.

---

## Known limitations

- **Both PRD accuracy targets are missed, and no threshold fixes both.**
  Accuracy is **0.9212** against a ≥ 0.95 target, and the false-alarm rate at
  the PRD's 0.30 band edge is **16.4%** against a < 3% target. Getting inside
  3% requires moving the edge to 0.60, which drops detection from 94.0% to
  86.0%. These are the honest numbers after removing the `path_length`
  artifact; the previous table passed both only because the negative class was
  degenerate. The underlying issue is modelling, not tuning: 48 URL-structural
  features do not carry enough signal for a 3% false-alarm rate on real data.
- **Recall is 0.8904 — 11.0% of phishing URLs are missed by the ML layer alone.**
  Measured on real data, not a synthetic stand-in. Recall is the weakest metric
  here and the reason the behavioral and visual layers are load-bearing rather
  than decorative.
- **The behavioral and visual layers only run ~81% of the time on real traffic.**
  Measured over 160 held-out legitimate domains: 30 produced no usable browser
  data, and the pipeline correctly degraded to Layer 1. The dominant cause is
  **Cloudflare bot management**, not broken pages — `scripts/check_renderability.py`
  diagnoses which. Since those two layers carry 60% of the fusion weight, every
  Layer 2/3 accuracy claim is conditional on them actually running. See
  [End-to-end validation](#end-to-end-validation-on-real-held-out-domains).
- **The end-to-end false-alarm rate is 20.6%.** One in five legitimate sites
  is flagged as *suspicious* or worse (33/160, 95% upper bound 26.6%). An earlier
  0.63% figure was measured against URLs that accidentally matched the training
  artifact and was wrong by a factor of 33. This is the single most serious
  limitation in the project — the tool is not usable as a warning service until
  it is fixed.
- **The latency tail is severe: 91 s worst case** against a 5 s P95 target. The
  wall-clock budget guarantees a verdict, but not a fast one.
- **Tranco is used as the legitimate class, and ranked lists contain some
  malicious domains.** Tranco is built from DNS traffic, so a handful of the
  "legitimate" negatives are plausibly mislabelled — which would mean some of
  the 33 flagged domains are not false positives at all. **This was tested and
  the hypothesis failed:** cross-referencing all 160 evaluated domains against
  the 221,920 registrable domains in the three phishing feeds produced **zero
  matches** in either direction. The 20.6% stands as a genuine false-positive
  rate. See [Is it label noise?](#is-it-label-noise) — note that the feeds are
  incomplete, so absence of evidence is not proof of correctness.
- **The legitimate class is synthesised, not collected.** Real domains come from
  Tranco, but the paths, subdomains and schemes are generated. Every systematic
  difference between "generated" and "real" is a potential artifact — this has
  now caused two separate bugs (`has_https`, `path_length`). The build-time
  self-checks catch the *constant-feature* form, but they cannot rule out
  subtler distributional differences. The durable fix is real legitimate URLs
  with real paths.
- **WHOIS is disabled by default.** Domain-age is a strong phishing signal but
  each lookup takes 1–2 s. Enable with `PD_WHOIS=1` or the UI toggle.
- **Visual matching is limited to the 30 brands defined in `BRANDS`.** The
  current database has 27 usable screenshots; blank or error captures are
  skipped. Extend `BRANDS` in `backend/engines/visual_engine.py` (the PRD
  targets the top 200).
- **The visual layer is unreliable on very dynamic pages** (video, canvas  
  animations). It reports `low_visual_content` and returns a zero score rather  
  than guessing.
- **The behavioral layer needs a working Chrome install.** Without it the  
  system degrades to ML-only and says so in `layer_errors`.
- **The full pipeline misses the PRD's 5-second target (~9 s).** The cost is
  dominated by a 3–5 s Chrome cold start per request. Closing the gap requires
  a warm browser pool — a deployment change, not a code change. See
  [Latency](#latency-measured-vs-prd-target).
- ~~**`_registrable()` is a naive last-two-labels helper.**~~ **Fixed.** It
  previously mis-handled multi-part suffixes (`shop.example.co.uk` → `co.uk`),
  and this was documented here as "failing safe". It did not. Collapsing every
  `.co.uk` site to the same key made two *unrelated* sites compare as **equal**,
  so same-site and brand-ownership checks matched too eagerly — the dangerous
  direction, not the cautious one. `registrable_domain()` in `ml/features.py`
  now uses tldextract's suffix snapshot and is tested against 13 multi-part
  suffix cases.
- **Do not browse to a real phishing URL in a normal browser.** The Selenium  
  layer sandboxes the page (no downloads, ephemeral profile), but treat any  
  live phishing URL with care.

---

## Tech stack

| Component          | Technology                                          |
| ------------------ | --------------------------------------------------- |
| Backend API        | Python, FastAPI, Uvicorn                            |
| ML                 | scikit-learn (Random Forest), pandas, NumPy, joblib |
| Browser automation | Selenium, headless Chrome                           |
| Computer vision    | OpenCV (ORB), scikit-image (SSIM)                   |
| URL parsing        | urllib, tldextract, dnspython                       |
| Frontend           | React 18, Vite, Tailwind CSS, Recharts, axios       |
| Frontend tests     | Vitest, React Testing Library, jsdom                 |

---

## License

Academic project — SJB Institute of Technology.
