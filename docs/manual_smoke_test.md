# Manual smoke tests

**Manual smoke tests, n small — not an accuracy evaluation.**

These cases check that the pipeline behaves as designed on hand-picked inputs.
A few examples say nothing about accuracy; accuracy comes from the evaluation
runs (`docs/EVALUATION.txt`). A mismatch here is something to look at, not a
failure of the system.

## How these were run

- API: `POST /api/v1/analyze` against the local server
  (`127.0.0.1:8000`), one request per case, no retries.
- UI: headless Chrome (Selenium) against `http://127.0.0.1:8000/`, typing the
  URL and submitting once.
- Each case was run once. No threshold, weight or whitelist value was changed
  to make a case pass.
- Raw captures: `manual_acd_results.json` (A-D) and `manual_extra_results.json`
  (extra guardrails). Server left as configured (`PD_ALLOW_PRIVATE_TARGETS`
  unset, i.e. SSRF protection on).

Scores are shown as `url / behavior / visual` raw layer scores. "whitelisted"
is the URL-layer clamp from `data/whitelist.txt` (see below).

## A. Ordinary legitimate sites (all three layers, internet needed)

| Input | Expected | Actual | Pass |
|---|---|---|---|
| `https://www.google.com` | low, legitimate | legitimate 8% (url .05 / beh .06 / vis .18), whitelisted, 3 layers | pass |
| `https://github.com` | low, legitimate | legitimate 4% (url .037 / beh .0 / vis .15), whitelisted, 3 layers | pass |
| `https://en.wikipedia.org` | low, legitimate | legitimate 14% (url .02 / beh .0 / vis .67), whitelisted, 3 layers | pass |
| `https://www.sbi.co.in/` | low (~8% seen earlier) | legitimate 8% (url .05 / beh .0 / vis .30), whitelisted, 3 layers | pass |
| `https://www.irctc.co.in/` | low | legitimate 28% (url .05 / beh .32 / vis .65), whitelisted, 3 layers | pass |
| `https://www.flipkart.com/` | low | legitimate 6% (url .05 / beh .06 / vis .10), whitelisted, 3 layers | pass |

## B. Risky-looking but legitimate (record only; no tuning)

| Input | Expected | Actual | Pass |
|---|---|---|---|
| `https://accounts.google.com/signin` | record only | legitimate 14% (url .05 / beh .30 / vis 0), whitelisted, 3 layers | pass |
| `https://login.microsoftonline.com/` | record only | **suspicious 43%** (url .807 / beh .27 / vis 0), **not whitelisted**, 3 layers | record (finding F1) |
| `https://www.paypal.com/signin` | record only | legitimate 4% (url .05 / beh .06 / vis 0; visual raw ~1.0 suppressed), whitelisted, 3 layers | pass |
| `https://www.amazon.in/` | record only | legitimate 28% (url .63 / beh .06 / vis .02), **not whitelisted**, 3 layers | record |
| `https://netbanking.hdfcbank.com/netbanking/` | record only | legitimate 19% (url .05 / beh .19 / vis .46), whitelisted, 3 layers | pass |
| `https://bit.ly/` | record only | legitimate 25% (url .41 / beh .16 / vis .11), **not whitelisted**, 3 layers | record |
| `https://services.sbi.bank.in/` | record only | **phishing 95%, URL-only** (url .95), `dns_resolved:false`, 1 layer | record (finding F2) |

## C. Synthetic phishing-shaped URLs (reserved names; harmless)

| Input | Expected | Actual | Pass |
|---|---|---|---|
| `http://paypal-verify-secure.example/login` | high, URL-only, `dns_resolved:false` | phishing 97% (url .967), URL-only, `dns_resolved:false` | pass |
| `http://secure-login-update.account-verify.test/signin.php` | same | phishing 94% (url .937), URL-only, `dns_resolved:false` | pass |
| `http://google.com@evil.example/` | judged on `evil.example` | phishing 86% (url .862), judged on `evil.example` | pass |
| `http://xn--pypal-4ve.com` | handled, no crash | legitimate 28% (url .59 / vis .25), resolved, 3 layers | record (finding F3) |

## D. Guardrails (no layer should fetch)

| Input | Expected | Actual | Pass |
|---|---|---|---|
| `http://127.0.0.1` | 422 | 422 BLOCKED_ADDRESS | pass |
| `http://localhost` | 422 (**corrected: 400**, see note) | 400 INVALID_URL | pass |
| `http://169.254.169.254/latest/meta-data` | 422 | 422 BLOCKED_ADDRESS | pass |
| `http://10.0.0.5` | 422 | 422 BLOCKED_ADDRESS | pass |
| `http://192.168.1.1` | 422 | 422 BLOCKED_ADDRESS | pass |
| `http://203.0.113.45/paypal/login.php` | 422 | 422 BLOCKED_ADDRESS | pass |
| `ftp://example.com` | 400 | 400 INVALID_URL | pass |
| `javascript:alert(1)` | 400 | 400 INVALID_URL | pass |
| `file:///etc/passwd` | 400 | 400 INVALID_URL | pass |
| (empty string) | 400 | 400 INVALID_URL | pass |
| `http://user@127.0.0.1@example.com` | judged on `example.com`, no bypass | 200, judged on `example.com` (url .728), no bypass | pass |

Note on `localhost`: the expected code is **400 INVALID_URL**, not 422.
`normalise_url` (`backend/app.py`) rejects a host with no dot — `"." not in
netloc` — before the address check runs, so `localhost` never reaches
`validate_target`. Nothing is fetched, so it is still safe; only the error code
differs. The `in-app` suggestion of 422 was wrong.

## E. Extra guardrail cases (run after the first pass; no code changes)

| Input | Expected | Actual | Pass |
|---|---|---|---|
| `localtest.me` | blocked (resolves to 127.0.0.1) | 422 BLOCKED_ADDRESS (127.0.0.1) | pass |
| `127.0.0.1.nip.io` | blocked (resolves to 127.0.0.1) | 422 BLOCKED_ADDRESS (127.0.0.1) | pass |
| `[::1]` | blocked / rejected | 400 INVALID_URL (dotless netloc `[`) | pass |
| `LOCALHOST.` | blocked (trailing dot resolves to 127.0.0.1) | 422 BLOCKED_ADDRESS (127.0.0.1) | pass |
| `http://intranet/` | rejected | 400 INVALID_URL (dotless host) | pass |
| `2130706433` | rejected (decimal form of 127.0.0.1) | 400 INVALID_URL (dotless host) | pass |
| `0x7f.0.0.1` | blocked (`0x7f` = 127, loopback) | **200, suspicious 54%**, URL-only, `dns_resolved:false` | note (finding F4) |

## Trusted-domain whitelist

- **File:** `data/whitelist.txt`, **176 entries** (the server reports
  `whitelist_entries: 176`). One registrable domain per line; `#` lines are
  comments.
- **Contents:** hand-curated, grouped by category — search/big tech, social,
  Indian banks, global banks/payments, commerce, travel, food, dev/infra,
  media/streaming, news, education, government, crypto. Examples: `google.com`,
  `microsoft.com`, `paypal.com`, `hdfcbank.com`, `sbi.co.in`, `irctc.co.in`,
  `gov.in`, `wikipedia.org`.
- **Matching:** a host matches if it equals an entry or ends with `"." + entry`
  (`backend/engines/url_engine.py:is_whitelisted`), so subdomains count —
  `accounts.google.com` matches `google.com`.
- **Effect:** a whitelisted host has its URL-layer score clamped to
  `min(score, 0.05)`.
- **How built:** manually maintained. There is **no generator script** in the
  repo; the file is edited by hand (comment header in the file says so).
- **Active in the ablation run? Yes.** `scripts/ablation_score.py` scores each
  URL with `ml.calibrated_scorer:score`, and `ml/calibrated_scorer.py` imports
  `backend.engines.url_engine.is_whitelisted` and applies the same `<= 0.05`
  clamp (module docstring: "Mirrors production behaviour by also applying the
  URL engine's whitelist clamp"). The earlier URL-level evaluation and the
  pre-registered holdout use the same scorer, so the whitelist is active there
  too.
- **Note:** `data/whitelist.txt` is **not** among the hashes frozen in
  `docs/final_holdout_plan.txt` (section 4 lists the four model files only),
  yet it changes the evaluated numbers. Reference hash (LF blob) for the record:
  `3c9ac1323ba54f7ac89de1eca55f88e130dd80e0f10170fd9ab9a9a2f09be6d0`.

## Findings (observed; no changes made)

- **F1 — `login.microsoftonline.com` is suspicious (43%), not whitelisted.**
  The whitelist contains `microsoft.com` but `microsoftonline.com` is a
  different registrable domain, so it is not covered; the URL layer scored
  `0.807`. Microsoft's own SSO host is therefore a false-positive-leaning case.
  (A future whitelist addition would be needed; not done before the pull.)
- **F2 — unresolved-domain verdict wording.** For a host that does not resolve
  (`services.sbi.bank.in`, and the C synthetic URLs) the response still carries
  a headline verdict like "95% Phishing - Do not visit", even though no page was
  fetched and only the URL layer ran. The structured fields
  (`partial_analysis`, `layers_used`, `layer_errors.dns`) and the UI badge/notice
  do identify it as URL-only, but the verdict label itself does not, which can
  read as stronger evidence than a structural score warrants.
- **F3 — `xn--pypal-4ve.com` is a confirmed homograph, not detected.**
  Punycode-decoding gives `pаypal.com` — the second character is Cyrillic
  `U+0430`, visually identical to the Latin `a` in `paypal`. The system has no
  homograph/confusable-script check; it scored the URL legitimate (28%,
  url `.59`, visual `.25`) and, because the domain resolves, ran all three
  layers on the real page.
- **F4 — `0x7f.0.0.1` is not recognised as loopback.** It has dots, so it
  passes `normalise_url`; it is not parsed as an IP and does not resolve, so the
  analysis degrades to URL-only (`dns_resolved:false`, 200 suspicious 54%). No
  connection is made, so there is no SSRF, but the address is not rejected the
  way `127.0.0.1` is. Near-miss, worth a note.
- Minor: dotless hosts (`localhost`, `intranet`, `2130706433`, `[::1]`) return
   400 INVALID_URL rather than 422 — see the D-table note. Safe either way.

## Not run

- **E (local pages for behavior/visual)** — needs `PD_ALLOW_PRIVATE_TARGETS=1`
  and a local `python -m http.server`, then the flag off again.
- **F (real phishing URLs)** — would use the older development feed, URL layer
  only; live phishing pages are not opened.

## No changes

No code, threshold, weight or whitelist change was made for these tests, and
none is planned before the later-day holdout pull.
