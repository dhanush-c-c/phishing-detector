# Phishing Website Detector

A three-layer phishing detector that judges a URL by how it *looks*, how it
*behaves*, and what it *renders* — not by whether someone already reported it.

Paste a URL and get a verdict (**Legitimate**, **Suspicious**, **Likely
Phishing**, **Phishing**) with a confidence score and a plain-language reason.
Every scan can be exported as a printable, browser-only report.

> Full technical write-up, evaluation and design notes:
> [`docs/README_DETAILED.md`](docs/README_DETAILED.md).

---

## How it works

| Layer | Answers | Weight |
| ----- | ------- | ------ |
| **URL intelligence** — Random Forest over 48 structural features | Does the URL *look* like phishing? | 40% |
| **Page behavior** — headless Chrome, 12 runtime signals | Does it *behave* like phishing? | 40% |
| **Visual similarity** — ORB + SSIM against brand references | Does it *imitate* a brand it doesn't own? | 20% |

The layers are fused into one score; layers that cannot run are dropped from
the fusion and reported in `layer_errors`, so the pipeline degrades instead of
failing. Scan results are always shown with the caveats that produced them.

---

## Quick start

**Prerequisites:** Python 3.12+, Node.js 18+, Google Chrome, and `git-lfs`
(the trained model is stored with Git LFS).

```bash
git lfs install
git clone https://github.com/dhanush-c-c/phishing-detector.git
cd phishing-detector
```

### Backend

```bash
python -m venv venv
source venv/Scripts/activate        # Windows (Git Bash)
# venv\Scripts\activate.bat         # Windows (cmd)
# source venv/bin/activate          # macOS / Linux

pip install -r requirements.txt
python scripts/setup.py             # pre-flight: model, LFS, Chrome, references
python -m uvicorn backend.app:app --port 8000
```

The trained model and the visual reference database both ship with the repo, so
a clone runs all three layers with no extra setup. `scripts/setup.py` verifies
that before you start; it explains exactly what to fix if a check fails.
Dependencies are pinned to the versions the model was built with, and numpy
2.5 requires Python 3.12 or newer.

To rebuild the reference database (or extend `BRANDS`), run
`python scripts/setup.py --build-reference`. To retrain instead of using the
shipped model, run `python scripts/fetch_datasets.py`, then
`python -m ml.build_dataset --samples 25000`, then `python -m ml.train`.

### Frontend

```bash
cd frontend
npm ci
npm run dev          # http://127.0.0.1:3000, proxies /api to :8000
```

For a single-port deployment, run `npm run build` and **restart the API** —
`frontend/dist` is mounted at startup, so a build made while the server is
running is not picked up. FastAPI then serves the bundle at
http://127.0.0.1:8000.

---

## REST API

| Method | Endpoint | Purpose |
| ------ | -------- | ------- |
| `GET` | `/health` | Liveness + model/reference-DB status |
| `GET` | `/api/v1/model` | Model version and metrics |
| `GET` | `/api/v1/signals` | Behavioral signal catalogue |
| `POST` | `/api/v1/analyze` | Analyze one URL |
| `POST` | `/api/v1/analyze/batch` | Analyze up to 10 URLs |

Full request/response schemas and error codes:
[`docs/README_DETAILED.md`](docs/README_DETAILED.md#rest-api).

---

## Results (honest ones)

| Measure | Value | Target |
| ------- | ----- | ------ |
| ML accuracy, 50k real samples | **0.9212** | ≥ 0.95 ❌ |
| ML false-positive rate | **0.0480** | < 0.03 ❌ |
| False-alarm rate at the PRD band edge | **16.4%** | < 3% ❌ |
| End-to-end false-alarm rate, 160 held-out domains | **20.6%** | — |
| End-to-end latency, p50 / p90 | **8.7 s / 16.8 s** | < 5 s ❌ |
| Curated 40-URL benchmark, full pipeline | 40/40 | — |

These replaced earlier numbers that passed the targets only because the
training data had a `path_length` artifact. The artifact is fixed and the
honest figures are worse. The details — including why the false alarms are
concentrated on long, hyphenated hostnames — are in
[`docs/README_DETAILED.md`](docs/README_DETAILED.md#accuracy-results).

---

## Known limitations

- **The end-to-end false-alarm rate is 20.6%.** One in five legitimate sites is
  flagged *suspicious* or worse, so the tool is not yet usable as a warning
  service. This is the most serious limitation in the project.
- **Both PRD accuracy targets are missed, and no threshold fixes both.** Hitting
  a 3% false-alarm rate would cut detection from 94% to 86%.
- **The ML layer alone misses 11% of phishing URLs.** That is why the other two
  layers are load-bearing rather than decorative.
- **Behavioral and visual layers only run on ~81% of real traffic** — mostly
  Cloudflare bot management, not broken pages. They carry 60% of the weight.
- **Latency misses the 5 s target** (~9 s median, 82 s worst case) because each
  scan pays a 3–5 s Chrome cold start. It needs a warm browser pool.
- **The visual layer covers 27 usable brand references** out of the 30 defined,
  and is unreliable on canvas/video-heavy pages.
- **WHOIS is off by default** (1–2 s per lookup); enable with `PD_WHOIS=1`.

---

## Project structure

```
backend/      FastAPI app, fusion, engines (URL, behavior, visual)
ml/           Features, dataset builder, training, shipped model
frontend/     React + Vite + Tailwind UI, printable report
tests/        379 hermetic Python tests
scripts/      Setup check, dataset fetch, reference capture, benchmarks, reports
data/         Allow-list and aggregate evaluation summaries
docs/         Detailed guide, evaluation, feature docs
```

---

## Testing

```bash
pip install -r requirements-dev.txt
python -m pytest              # 378 passed, 1 skipped, 7 deselected
python -m pytest -m browser   # 7 Chrome-dependent tests

cd frontend && npm test       # 10 Vitest tests
```

The Python suite is hermetic: no network, no browser, no trained model, no
reference screenshots — Chrome, the model, and the reference DB are stubbed.

---

## Documentation

| Document | Contents |
| -------- | -------- |
| [`docs/README_DETAILED.md`](docs/README_DETAILED.md) | Architecture, fusion math, training data, full evaluation, troubleshooting |
| [`docs/EVALUATION.txt`](docs/EVALUATION.txt) | Hardening evaluation report |
| [`docs/REPORT_FEATURE.md`](docs/REPORT_FEATURE.md) | Printable per-scan report and print checklist |
| [`docs/feature-importance.png`](docs/feature-importance.png) | Feature-importance chart |

---

## Tech stack

Python, FastAPI, scikit-learn, pandas, NumPy, Selenium + headless Chrome,
OpenCV + scikit-image, React 18 + Vite + Tailwind CSS, Vitest.

---

## License

Academic project — SJB Institute of Technology.
