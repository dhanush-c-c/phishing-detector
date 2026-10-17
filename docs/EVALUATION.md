# Hardening evaluation report

Implementation of the v2 hardening and test plan for the Phishing Website
Detector. Every number below was produced by the commands shown and is
reproducible from the repo.

- Host: Windows, Python 3.13, headless Chrome for the browser layer.
- Commands: `venv\Scripts\python.exe -m pytest -q` (hermetic),
  `... -m pytest -m browser tests\test_browser_evidence.py` (browser),
  `... -m ml.evaluate`, `... -m scripts.check_hard_legit`, `... -m scripts.leak_check`.

---

## 1. Layer 1 model - grouped holdout (Problem 2)

Dataset rebuilt with a `domain` (registrable domain) column and split by it, so
no registrable domain appears in both train and test. 50,000 rows, 48 features,
37,932 distinct registrable domains.

| Metric | Before (plain stratified) | After (grouped by domain) | Target | Status |
|---|---|---|---|---|
| Accuracy | 0.9212 | **0.9166** | >= 0.95 | MISS |
| Precision | 0.9480 | 0.9491 | - | - |
| Recall | 0.8995 | 0.8952 | - | - |
| F1 | 0.9187 | **0.9213** | >= 0.94 | MISS |
| ROC-AUC | (not previously recorded) | 0.9706 | - | - |
| False-positive rate | 0.0480 | **0.0576** | < 0.03 | MISS |

Confusion matrix (grouped): TN=4744, FP=290, FN=633, TP=5405 (test rows 11072).

**Honest reading.** Grouping by domain costs ~0.5 percentage points of accuracy
(92.12% -> 91.66%), which is the leakage that the stratified split was hiding.
The model does **not** meet the plan's targets (95% accuracy / F1 0.94 / FPR
3%). This is a real result, not a ringing endorsement: the feature set is
largely lexical, and `xn--`/country-domain traffic is hard. Reported as-is.

Top features: `special_char_ratio` 0.096, `entropy_url` 0.080, `num_digits`
0.075, `entropy_host` 0.070, `num_hyphens` 0.067.

Artifacts: `docs/evaluation.json`, `ml/models/model_metadata.json`.

---

## 2. Leak check (Problem 2)

`scripts/leak_check.py` trains a depth-1 tree on each single feature (3-fold CV)
and runs the same probe on small groups. Threshold 0.60 on a balanced set.

Result: **SUSPICIOUS - 13 single features >= 0.60.** Highest: `special_char_ratio`
0.703, `entropy_url` 0.696, `num_hyphens` 0.693, `num_digits` 0.691. Groups:
`entropy_host+digit_letter_ratio` 0.741.

Interpretation: these are the genuine lexical signals the model is *supposed* to
use, and they sit at 0.60-0.74, not the ~1.0 that the historical construction
artifacts (`has_https`, `path_length`) produced. The dataset shortcut check is
clean ("no feature is constant in one class while varying in the other"), and
`domain` is excluded from the feature matrix. The threshold flags anything above
0.60 as "worth reviewing", not "definitely broken"; here the review passes. A
residual concern (not a leak): a lexical-only model can be evaded by URL
construction, which is why the behavior and visual layers exist.

Artifacts: `docs/leak_check.json`.

---

## 3. Behavior layer evidence (Problem 3, E-01..E-07)

Real headless Chrome against local pages (`tests/test_browser_evidence.py`,
`pytest -m browser`). E-01/E-02/E-03/E-06 assert; E-04/E-05/E-07 are RECORD.

| Case | Scenario | Expected | Observed |
|---|---|---|---|
| E-01 | Title "Google announces new feature" on localhost | does NOT fire | fires -> **defect, fixed** (see below) |
| E-02 | Title "PayPal - Log in" on non-PayPal host | fires | fires |
| E-03 | Same-origin 302 chain x3 | 3 hops | 3 hops |
| E-04 | Cross-origin hop chain | RECORD | `redirect_hops=0`; final URL reached (Navigation Timing reports 0 for cross-origin hops without Timing-Allow-Origin) |
| E-05 | JavaScript `window.location` redirect | RECORD | `redirect_hops=0` (counted as a new navigation, as expected) |
| E-06 | Iframes hidden display:none / visibility:hidden / opacity:0 / 0x0 | fires | `hidden_iframe=True`, 4 iframes |
| E-07 | Iframe `position:absolute; left:-9999px` | RECORD | `hidden_iframe=False` (still "visible" to `getComputedStyle`) |

All 7 pass after the fix below.

### Defect found and fixed: title brand false positive

The plan (Problem 3) states the code must *not* use a bare
"brand in title and brand not in host" test, because it "flags almost every
legitimate page whose title mentions a brand". E-01 proved that the shipped
`behavior_engine` did exactly that: `title_brand_mismatch` fired for a news
headline merely containing the word "Google".

Fix (`backend/engines/behavior_engine.py`): a new
`_title_impersonates_brand(title, host)` fires only when the brand is in the
title, the host does not own that brand, and the title reads like a login page
(leading brand or <= 6 words) with credential vocabulary - or the host contains a
*different* brand (a typosquat tell). A news article or a long help page that
mentions a brand no longer fires. E-01 (news mention) stays False, E-02
("PayPal - Log in") stays True. Covered by hermetic unit tests in
`tests/test_behavior.py` and by the browser evidence above.

---

## 4. SSRF protection (Problem 4)

`backend/security.py::validate_target` allows only http/https, resolves A+AAAA
via `getaddrinfo`, and rejects if **any** address is non-global or multicast;
fails closed on DNS error. Wired into `app.py` before any engine runs, with an
`ALLOW_PRIVATE_TARGETS` env flag (default false) and a loud startup warning when
enabled. Primary control for redirects/subresources/DNS-rebinding is a network
egress firewall (`scripts/apply_egress_rules.sh`, iptables `DOCKER-USER`).

`tests/test_ssrf.py`: **19 passed, 1 skipped**. S-01..S-11 and the API
integration tests pass.

- **S-12 skipped**: needs a Linux scanner container with iptables; Docker is not
  available on this host. The rule script is written and ready.
- On Windows, `getaddrinfo` fails for `2130706433` / `0x7f.0.0.1`, so they are
  blocked as `UNRESOLVABLE_DOMAIN`; both codes return 422 and the tests accept
  either. The numeric `BLOCKED_ADDRESS` path is only exercised on Linux.

Warning: `ALLOW_PRIVATE_TARGETS` must never be set in the demo image.

---

## 5. Fusion and API

Unavailable-layer handling (Problem 1 of the earlier run): when no layer
produces a result, the verdict is `unavailable` (not `legitimate`), and partial
results carry `partial_analysis`, `layers_used` and an `analysis_note`. F-07/F-08
confirmed weight renormalisation. Full hermetic suite: **359 passed, 1 skipped,
7 deselected**.

Country-domain brand mappings (Problem 1) added: `amazon.in`, `google.co.in`,
`paypal.co.uk`, and the microsoft/outlook families; `amazon.xyz` and
`paypal.com.evil.test` remain flagged.

---

## 6. Latency

URL layer (feature extraction + RF inference): **P50 = 41.7 ms, P95 = 51.1 ms**
over 50 runs (measured by `ml.evaluate`; excludes network and browser).

The browser (behavior + visual) layer is **not measured here**. It shares one
navigation and typically takes several seconds per page; a P50/P95 over 50 runs
needs a live network and a container with the egress rules. Documented
limitation, not claimed coverage.

---

## 7. Ablation

**Not measured.** Fusion ablation (URL-only vs URL+behavior vs all three)
requires per-sample layer scores captured live (real browser + network).
`ml/evaluate.py --layers <csv>` implements the scoring for all three subsets the
moment such a capture exists (columns `url_score`, `behavior_score`,
`visual_score`, `label`); it is not fabricated here.

---

## 8. Hard legitimate set (false positives)

Seed set `data/eval/hard_legit.csv`: 41 hand-curated real, risky-looking URLs
(bank/payment logins, government portals, e-commerce account and checkout pages,
shorteners, `.in`/`.co.in` domains, long tracking-heavy URLs). 3 were dropped
because their registrable domain appears in training data, leaving 38.

**Hard legitimate set: FPR 15.8% on 38 sites.** Flagged:

| URL | url_score |
|---|---|
| https://services.sbi.bank.in/ | 0.950 |
| https://www.sbigeneral.in/ | 0.837 |
| https://login.microsoftonline.com/ | 0.807 |
| https://www.google.co.in/search?q=weather&oq=weather | 0.462 |
| https://bit.ly/ | 0.411 |
| https://tinyurl.com/ | 0.316 |

Live check (`--live`, HEAD): 22/38 hosts answered. Many Indian bank/government
hosts block HEAD, are geo-restricted, or are slow, and "belongs to the real
organization" still needs a human eye - the checker can only confirm the host
answers. **This set is a seed**: the plan calls for 100+ verified entries; expand
and re-verify ownership before quoting the FPR as final.

The 15.8% FPR on this deliberately adversarial set is the honest, uncomfortable
number. It is much worse than the 5.76% on the random legitimate slice, which is
exactly why the hard set exists.

Artifacts: `docs/hard_legit.json`.

---

## 9. Plan section 8 items (before submission)

- **Cache by domain + trusted whitelist**: the URL engine already has a
  whitelist short-circuit (`is_whitelisted`); domain-result caching is not yet
  implemented.
- **Calibration**: Random Forest probabilities are not calibrated. Either wrap
  the model in `CalibratedClassifierCV` or label the output a "risk score"
  (currently a risk score). Not yet changed.
- **Demo fallback JSON**: 5 pre-analysed results as a fallback are not yet
  saved.
- **Log model version + training date with every prediction**: version and
  `trained_at` are in `model_metadata.json`; wiring them into each prediction
  response is not yet done.
- **Stated limits**: brand-new phishing kits, CAPTCHA-protected pages, sites
  that fingerprint headless browsers, and DNS rebinding (handled at the network
  layer, not in code).
