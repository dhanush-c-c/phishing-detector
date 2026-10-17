# Demo & viva preparation

A 5-minute demo flow plus the questions you are most likely to be asked.

---

## Pre-demo checklist

Run these **before** the demo, not during it:

```bash
# 1. Backend up
cd phishing-detector
python -m uvicorn backend.app:app --port 8000

# 2. Confirm everything is ready
curl http://127.0.0.1:8000/health
# Expect: {"status":"ok","model_ready":true,"visual_reference_db":true,...}
```

Warm the browser once so the first analysis is not slow:

```bash
curl -X POST http://127.0.0.1:8000/api/v1/analyze \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'
```

Open **http://127.0.0.1:8000** in a tab and leave it there.

---

## 5-minute demo script

### 1. The problem (30 s)

> "Phishing causes over 80% of reported security incidents. Modern phishing
> sites use valid HTTPS certificates and are pixel-perfect clones, so 'look for
> the padlock' no longer works. Blacklists only catch URLs that have already
> been reported — and these sites are often live for just a few hours."

### 2. Architecture (60 s)

Point at the three cards on the home screen.

> "The system runs three independent analyses in parallel and fuses them:
> a Random Forest over 48 URL features, a headless Chrome that inspects 12
> runtime behaviours, and an OpenCV comparison against brand login pages.
> The weights are 40/40/20 — URL structure and behaviour are weighted equally
> because each catches what the other misses."

### 3. Live demo — legitimate URL (60 s)

Enter `https://www.sbi.co.in/` and click **Analyze**.

> "Watch the three stages — URL analysis, page behaviour, visual fingerprint.
> Verdict: Legitimate, low risk. Notice the breakdown shows each layer's
> individual score, and the visual layer correctly recognises this as the
> bank's own domain rather than a clone."

### 4. Live demo — phishing URL (90 s)

Enter `http://paypal-verify-secure.xyz/login`.

> "100% Phishing. Look at *why*: three suspicious keywords, a brand name
> outside the real domain, hyphens in the domain. This is the typosquatting
> pattern — `paypal` appears in the URL, but the registrable domain is
> `paypal-verify-secure.xyz`, not `paypal.com`."

> "This domain doesn't actually resolve, so the browser layers were skipped and
> the weights were renormalised — the ML layer alone was conclusive. That's the
> graceful-degradation path."

### 5. API (30 s)

```bash
curl -X POST http://127.0.0.1:8000/api/v1/analyze \
  -H "Content-Type: application/json" \
  -d '{"url": "https://github.com/login"}' | python -m json.tool
```

> "Everything the UI shows is available programmatically, including the full
> 48-feature dump, all 12 behavioural signals, and the model version."

### 6. Results (30 s)

```bash
python scripts/final_test.py --api http://127.0.0.1:8000
```

> "40-URL benchmark: 20/20 legitimate and 20/20 phishing correctly classified,
> zero false positives. The model reports 92.1% accuracy on 50,000 rows of
> **real** data — the Tranco top-1M for legitimate sites and 746,289
> deduplicated phishing URLs from Phishing.Database, URLhaus and OpenPhish."

---

## Likely viva questions

### "Why Random Forest and not a neural network?"

Three reasons. **Interpretability** — the system must *explain* its verdict, and
feature importances give a direct answer; a deep model would need SHAP or LIME.
**Speed** — inference is under a millisecond on CPU, and the PRD's budget is
dominated by the browser layer, so spending it on a GPU model would be
wasteful. **Data size** — 48 tabular features and tens of thousands of rows is
exactly the regime where gradient boosting and random forests beat deep
learning. A neural network would also need GPU infrastructure we don't have.

### "How do you prevent false positives?"

Four layers of defence:

1. **A 176-domain whitelist** clamps the URL score to ≤ 0.05 for banks,
   government portals, and major platforms.
2. **CDN-aware host comparison** — legitimate sites serve assets from sibling
   domains and public CDNs. Naively flagging those as "external" flagged
   GitHub and Amazon. A curated asset-host allow-list fixed that.
3. **Conservative signal thresholds** — `suspicious_js` needs either an
   obfuscation combo (`eval(atob(...))`) or three distinct indicators, because
   production JavaScript uses `eval` and `atob` routinely.
4. **Relative visual scoring** — SSIM is high for any two light-coloured pages,
   so we score against the median reference and require at least 6 absolute
   ORB keypoint matches before naming a brand.

Measured result: the false-positive rate on the held-out test split is 0.04%.

### "How would you scale this?"

- **Browser pooling** — cold-starting Chrome per request is the bottleneck.
  A pool of warm browser instances would cut latency from ~17 s to ~5 s.
- **Single session for both browser layers** — the behaviour and visual layers
  currently load the page twice. Reusing one session is the single biggest win.
- **Redis cache** — cache verdicts by registrable domain with a short TTL, plus
  WHOIS lookups keyed by domain.
- **Horizontal workers** — the analysis is stateless; put a queue (Celery/SQS)
  in front of N workers, each with its own browser pool.
- **Model retraining pipeline** — log verdicts, mine disagreements, retrain
  monthly (PRD NFR-10).

### "What are the limitations?"

Be honest here — it scores better than pretending there are none.

1. **One in five legitimate sites is flagged (20.6%).** Measured end-to-end over
   160 genuinely held-out real domains: 33 were reported as *suspicious* or
   worse. The mechanism is domain length and hyphenation — the model's strongest
   features — so real businesses like `sparkasse-magdeburg.de` and `lidl.cz` get
   caught. This is the most serious limitation: **48 URL-structural features
   cannot separate legitimate from phishing traffic at an acceptable
   false-alarm rate.** Fixing it needs reputation data (domain age, TLS
   history, blocklists), not better tuning. An earlier measurement of this same
   quantity reported 0.63% — it was wrong by a factor of 33 because the test
   URLs accidentally matched a training artifact.
2. **Both PRD accuracy targets are missed.** Accuracy is 92.1% against a ≥ 0.95
   target, and the URL layer flags 16.4% of legitimate URLs at the PRD's 0.30
   band edge against a < 3% target. Getting inside 3% needs the edge at 0.60,
   which drops detection from 94.0% to 86.0%.
3. **Recall is 0.8904 — 11.0% of phishing URLs are missed** by the ML layer
   alone, which is precisely why the behavioral and visual layers are
   load-bearing rather than decorative.
4. **The browser layers only run ~81% of the time on real traffic.** 30 of 160
   real domains produced no usable browser data. The dominant cause is
   **Cloudflare bot management** — `scripts/check_renderability.py` shows both
   `claude.ai` and `chatgpt.com` redirect headless Chrome to a "Just a moment…"
   interstitial. It degrades correctly and says so, but 60% of the fusion weight
   contributed nothing on a fifth of the sample.
5. **Latency misses the PRD's 5-second target** — ~8.7 s median on real domains,
   and an 82 s worst case. The architectural reason is above.
6. **Visual matching covers 30 brands**, not the PRD's 200.
7. **The visual layer is unreliable on very dynamic pages** — it reports
   `low_visual_content` and returns zero rather than guessing.
8. **Tranco is used as the legitimate class, and ranked lists contain some
   malicious domains.** I tested whether that explains the false positives by
   cross-referencing all 160 evaluated domains against the 221,920 registrable
   domains in the three phishing feeds. **Zero matches.** So 20.6% is a genuine
   false-positive rate, not dirty labels — though the feeds are incomplete, so
   that is not proof the flagged sites are innocent.
9. **The legitimate class is synthesised, not collected** — real domains from
   Tranco, but generated paths and subdomains. That has now caused two separate
   training artifacts. The build-time self-checks catch the constant-feature
   form, but the durable fix is real legitimate URLs.
10. **It's a URL checker, not a browser extension.** The PRD defers the
    extension to v2.0, which is the right call: this is where users actually
    need the protection.

### "Why three layers instead of one?"

Because they fail differently. A URL-only model cannot see that a page renders
a convincing clone. A behavioural-only system cannot judge a URL before loading
it. A visual-only system is fooled by a page that hotlinks the real brand's
assets. Fusion means an attacker must defeat all three — and the weights are
tunable per deployment. Layer 1 also gives an instant answer (~10 ms) that can
be shown while the browser layers are still running.

### "What happens if a layer fails?"

The fusion engine renormalises the remaining weights proportionally rather than
letting the missing layer drag the score toward zero, and records the failure
in `layer_errors`. The UI surfaces it. This is why a dead phishing domain still
returns a correct verdict from the ML layer alone.

### "Walk me through the fusion formula."

```
P_final = 0.40 × P_url + 0.40 × P_behavior + 0.20 × P_visual
```

URL and behaviour get equal weight because they are complementary and equally
reliable. Visual gets 20% because it is the most brittle — dynamic pages,
A/B-tested layouts, and responsive breakpoints all reduce its reliability. With
three layers live the weights sum to 1.0; with fewer, they are renormalised.
Verdict bands are 0.30 / 0.55 / 0.75, matching the PRD — the first edge is
operator-tunable via `PD_SAFE_THRESHOLD` because it is the system's false-alarm
boundary.

### "How do you know the model isn't overfitting?"

The first training run scored **100% accuracy**, which I treated as a bug, not a
success. The cause was a data artifact: phishing URLs were all `http://` while
legitimate ones were mostly `https://`, so the model learned `has_https` as its
top feature — a rule that is useless in production, since real phishing kits
ship with valid certificates.

I then checked that on **real** data, and it was worse than I expected: **77% of
the 746,289 real phishing URLs are already HTTPS.** Had I forced legitimate URLs
to be all-HTTPS, `has_https` would have been a perfect discriminator and the
model would have scored ~100% while learning nothing transferable. So I capped
the legitimate HTTPS share at 85% and verified the shortcut did not reappear —
`has_https` now ranks **31st of 48 features** at an importance of 0.0011, which
is noise. The top features are all structural: `url_length`, `num_special_chars`,
`num_subdomains`, `num_letters`, `path_length`.

That is the general method: after training, look for any feature that could act
as a free shortcut, and prove it did not become one. On real data the model
settled at 92.1% accuracy — lower than the synthetic 99.7%, and actually
meaningful.

**Then the same bug happened again, in a form I had not anticipated.** The
legitimate class was built by concatenating a scheme onto a bare Tranco domain,
so every legitimate row had no path, no query and no subdomain, while 74% of
the real phishing rows had a path. The model learned "has a path ⇒ phishing":
`https://claude.ai` scored 0.00 and `https://claude.ai/` scored 0.87. A
trailing slash decided the verdict.

The fix was to stop inventing the legitimate URLs' structure and instead borrow
its *shape* distribution from the real phishing feed — same path depths, same
query presence, same subdomain depth — while keeping the path text neutral so no
phishing keyword leaks in. Accuracy fell to 92.1% and the FPR rose to 4.8%,
which is the honest cost.

The lesson is now encoded rather than remembered: `build_dataset.py` refuses to
emit a dataset where any feature is **constant within one class while varying
in the other**, and it also reports low-cardinality values that one class can
never produce. Both checks run on every build and are recorded in the dataset
provenance.

---

## If the demo breaks

| Symptom | Fix |
|---|---|
| "API offline" in the header | Restart the backend on port 8000 |
| "The ML model is not trained yet" | `python -m ml.build_dataset && python -m ml.train` |
| "Reference screenshot DB not built" | `python scripts/build_reference_db.py --limit 30` |
| Analysis hangs > 30 s | Enable *Skip visual scan* in Analysis options |
| Anything browser-related | Enable *Skip behavior scan* — the ML layer still gives a verdict |
