"""
Layer 3 - Visual fingerprinting engine.

Captures a screenshot of the target page and compares it against a database of
known legitimate website screenshots using two complementary algorithms
(PRD section 5.4):

  * ORB  - keypoint / descriptor matching (BFMatcher, Hamming distance)
  * SSIM - structural similarity on grayscale, resized images

The combined score is ``0.5 * orb_ratio + 0.5 * ssim`` and P_visual is the best
match across the whole reference database.
"""

from __future__ import annotations

import os
import threading
import time

from backend import config

# --------------------------------------------------------------------------
# Top impersonated brands -> reference login pages
# --------------------------------------------------------------------------

BRANDS: list[tuple[str, str]] = [
    ("paypal",    "https://www.paypal.com/signin"),
    ("google",    "https://accounts.google.com"),
    ("amazon",    "https://www.amazon.com"),
    ("facebook",  "https://www.facebook.com/login"),
    ("apple",     "https://appleid.apple.com"),
    ("netflix",   "https://www.netflix.com/login"),
    ("microsoft", "https://login.microsoftonline.com"),
    ("instagram", "https://www.instagram.com/accounts/login"),
    ("linkedin",  "https://www.linkedin.com/login"),
    ("dropbox",   "https://www.dropbox.com/login"),
    ("adobe",     "https://auth.services.adobe.com"),
    ("ebay",      "https://signin.ebay.com"),
    ("github",    "https://github.com/login"),
    ("twitter",   "https://twitter.com/i/flow/login"),
    ("steam",     "https://store.steampowered.com/login"),
    ("spotify",   "https://accounts.spotify.com/login"),
    ("outlook",   "https://outlook.live.com/owa"),
    ("icloud",    "https://www.icloud.com"),
    ("discord",   "https://discord.com/login"),
    ("zoom",      "https://zoom.us/signin"),
    ("slack",     "https://slack.com/signin"),
    ("binance",   "https://accounts.binance.com/login"),
    ("coinbase",  "https://login.coinbase.com"),
    ("hdfcbank",  "https://netbanking.hdfcbank.com"),
    ("icicibank", "https://www.icicibank.com"),
    ("sbi",       "https://retail.onlinesbi.sbi"),
    ("paytm",     "https://accounts.paytm.com"),
    ("dhl",       "https://www.dhl.com"),
    ("fedex",     "https://www.fedex.com"),
    ("usps",      "https://www.usps.com"),
]

# Comparison geometry - comparing the above-the-fold region only, because
# footers change constantly and hurt similarity scores (PRD risk mitigation).
COMPARE_WIDTH = 640
COMPARE_HEIGHT = 480

# SSIM is computed on a smaller pair of images. Measured on a 27-entry
# reference set: 2.60s at 640x480 vs 0.44s at 320x240, with no change in the
# resulting verdicts. Structural similarity is scale-tolerant, and the score
# is normalised against the median reference anyway.
SSIM_WIDTH = 320
SSIM_HEIGHT = 240

ORB_FEATURES = 500
ORB_GOOD_MATCH_DISTANCE = 40
MATCH_THRESHOLD = 0.35

# A page this visually uniform has no visual fingerprint worth matching -
# SSIM would report a misleadingly high score against every reference. Kept
# low because clean, minimal login pages are legitimately low-contrast
# (measured std for real brand pages ranges from ~6 to ~90).
MIN_IMAGE_STD = 6.0

# ORB match ratios rarely exceed ~0.6 even for a true clone; treat 0.45 as
# "essentially a full match" when normalising.
ORB_FULL_MATCH_RATIO = 0.45

# Minimum absolute number of keypoint matches before a visual match is
# trusted. Below this, matches are coincidence rather than similarity.
MIN_ORB_MATCHES = 6

# Blend: ORB keypoints are far more discriminative than SSIM, which is
# dominated by the page background.
W_ORB = 0.60
W_SSIM = 0.40


# --------------------------------------------------------------------------
# Screenshot capture
# --------------------------------------------------------------------------

def capture_screenshot(url: str, out_path: str, timeout: int = None,
                       full_page: bool = False) -> bool:
    """Load ``url`` in headless Chrome and save a PNG to ``out_path``.

    Returns True on success, False on any failure - never raises.
    """
    from backend.engines.behavior_engine import create_driver

    timeout = timeout or config.VISUAL_TIMEOUT
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)

    driver = None
    try:
        driver = create_driver(timeout)
        try:
            driver.get(url)
        except Exception:
            # A page-load timeout still often renders something useful.
            pass
        time.sleep(2)
        if full_page:
            try:
                height = driver.execute_script(
                    "return Math.min(document.body.scrollHeight, 4000);")
                driver.set_window_size(1280, max(900, int(height)))
                time.sleep(0.5)
            except Exception:
                pass
        ok = driver.save_screenshot(out_path)
        return bool(ok) and os.path.exists(out_path) \
            and os.path.getsize(out_path) > 0
    except Exception:
        return False
    finally:
        if driver is not None:
            try:
                driver.quit()
            except Exception:
                pass


# --------------------------------------------------------------------------
# Comparison
# --------------------------------------------------------------------------

def _load_gray(path: str, size: tuple[int, int]):
    """Load an image as a resized grayscale array, or None on failure."""
    import cv2

    img = cv2.imread(path)
    if img is None:
        return None
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    return cv2.resize(gray, size)


def _strong_keypoints(keypoints, keep_fraction: float = 0.5):
    """Keep only the most distinctive keypoints.

    A near-blank or low-contrast page still yields hundreds of ORB keypoints,
    but they are weak corner-detector noise that matches almost anything. A
    real page has a handful of high-response keypoints (logos, form borders,
    headings). Filtering by response is what separates a genuine visual match
    from coincidence.
    """
    if not keypoints:
        return []
    max_response = max(k.response for k in keypoints)
    if max_response <= 0:
        return list(keypoints)
    threshold = keep_fraction * max_response
    strong = [k for k in keypoints if k.response >= threshold]
    return strong or list(keypoints)


def _orb_ratio(orb, ref_entry, target_pts, target_desc, strong_pts):
    """Match strong target keypoints against a cached reference entry.

    Returns ``(ratio, good_match_count)``. Only matches anchored on a strong
    target keypoint count, so noise keypoints cannot inflate the score.
    """
    import cv2

    des_ref = ref_entry["descriptors"]
    if target_desc is None or des_ref is None or not strong_pts:
        return 0.0, 0

    matcher = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=True)
    matches = matcher.match(target_desc, des_ref)

    good = 0
    for m in matches:
        if m.distance >= ORB_GOOD_MATCH_DISTANCE:
            continue
        if target_pts[m.queryIdx] in strong_pts:
            good += 1

    return good / max(len(strong_pts), 1), good


def _ssim_score(target_gray, ref_gray) -> float:
    from skimage.metrics import structural_similarity

    try:
        return float(structural_similarity(target_gray, ref_gray,
                                           data_range=255))
    except TypeError:
        # Older scikit-image signature
        return float(structural_similarity(target_gray, ref_gray))


def reference_database_ready() -> bool:
    if not os.path.isdir(config.REFERENCE_DIR):
        return False
    return any(f.lower().endswith(".png")
               for f in os.listdir(config.REFERENCE_DIR))


def screenshot_path_for(url: str) -> str:
    """Canonical cache path for a URL's screenshot.

    Shared with the fusion engine, which asks the browser session to write the
    screenshot here so the visual layer can pick it up without a second load.
    """
    os.makedirs(config.CACHE_DIR, exist_ok=True)
    safe_name = "".join(c if c.isalnum() else "_" for c in url)[:80]
    return os.path.join(config.CACHE_DIR, f"{safe_name}.png")


# --------------------------------------------------------------------------
# Reference cache
# --------------------------------------------------------------------------
# ORB descriptor extraction for the reference set costs ~8s per call when done
# naively (28 images x detectAndCompute). The reference screenshots never
# change during a run, so compute them once and reuse. The cache is
# invalidated automatically if the directory contents change.

_ref_cache: dict = {"signature": None, "entries": []}
_ref_cache_lock = threading.Lock()


def _reference_signature(reference_dir: str) -> tuple:
    """Cheap fingerprint of the reference directory, used for invalidation."""
    files = sorted(f for f in os.listdir(reference_dir)
                   if f.lower().endswith(".png"))
    parts = []
    for name in files:
        try:
            parts.append((name, os.path.getmtime(os.path.join(reference_dir, name)),
                          os.path.getsize(os.path.join(reference_dir, name))))
        except OSError:
            continue
    return tuple(parts)


def _get_reference_entries(reference_dir: str, orb) -> list[dict]:
    """Return cached reference entries, recomputing only when files change."""
    import cv2

    signature = _reference_signature(reference_dir)

    with _ref_cache_lock:
        if _ref_cache["signature"] == signature and _ref_cache["entries"]:
            return _ref_cache["entries"]

        size = (COMPARE_WIDTH, COMPARE_HEIGHT)
        ssim_size = (SSIM_WIDTH, SSIM_HEIGHT)
        entries: list[dict] = []
        for name, _mtime, _size in signature:
            brand = os.path.splitext(name)[0]
            gray = _load_gray(os.path.join(reference_dir, name), size)
            if gray is None:
                continue
            keypoints, descriptors = orb.detectAndCompute(gray, None)
            if descriptors is None or len(keypoints) < 5:
                continue
            entries.append({
                "brand": brand,
                "gray": gray,
                "ssim_gray": cv2.resize(gray, ssim_size),
                "keypoints": keypoints,
                "descriptors": descriptors,
            })

        _ref_cache["signature"] = signature
        _ref_cache["entries"] = entries
        return entries


def warm_reference_cache() -> int:
    """Precompute the reference cache. Call at startup to avoid a cold first
    request. Returns the number of usable reference entries."""
    if not reference_database_ready():
        return 0
    try:
        import cv2

        orb = cv2.ORB_create(nfeatures=ORB_FEATURES)
        return len(_get_reference_entries(config.REFERENCE_DIR, orb))
    except ImportError:
        return 0


def _blank_result(status: str = "ok") -> dict:
    """Uniform result shape for every exit path.

    Callers and the frontend must never have to branch on which keys happen to
    exist depending on how far the comparison got before bailing out.
    """
    return {
        "visual_score": 0.0,
        "matched_brand": None,
        "orb_ratio": 0.0,
        "orb_matches": 0,
        "ssim": 0.0,
        "median_ssim": 0.0,
        "matches": [],
        "reference_count": 0,
        "status": status,
        "latency_ms": 0.0,
    }


def _finish(result: dict, status: str, started: float) -> dict:
    """Stamp a terminal status + latency onto a result and return it."""
    result["status"] = status
    result["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
    return result


def compute_visual_score(target_path: str, reference_dir: str = None,
                         top_n: int = 5) -> dict:
    """Compare a screenshot against every reference image.

    Returns the best combined score, the matched brand, and a ranked list of
    the top matches for the UI.
    """
    reference_dir = reference_dir or config.REFERENCE_DIR
    started = time.perf_counter()

    result = _blank_result()

    if not os.path.exists(target_path):
        return _finish(result, "screenshot_missing", started)

    if not os.path.isdir(reference_dir) or not reference_database_ready():
        return _finish(result, "no_reference_db", started)

    try:
        import cv2
    except ImportError:
        return _finish(result, "opencv_unavailable", started)

    size = (COMPARE_WIDTH, COMPARE_HEIGHT)
    target_gray = _load_gray(target_path, size)
    if target_gray is None:
        return _finish(result, "screenshot_unreadable", started)

    # Guard: a near-blank page has no visual fingerprint to match.
    target_std = float(target_gray.std())
    result["target_contrast"] = round(target_std, 2)
    if target_std < MIN_IMAGE_STD:
        return _finish(result, "low_visual_content", started)

    orb = cv2.ORB_create(nfeatures=ORB_FEATURES)
    kp_target, target_desc = orb.detectAndCompute(target_gray, None)
    kp_target = kp_target or []
    strong_kps = _strong_keypoints(kp_target)
    strong_pts = {k.pt for k in strong_kps}
    target_pts = [k.pt for k in kp_target]

    result["target_keypoints"] = len(kp_target)
    result["target_strong_keypoints"] = len(strong_kps)

    # Reference descriptors are computed once and cached across requests.
    ref_entries = _get_reference_entries(reference_dir, orb)
    result["reference_count"] = len(ref_entries)

    if not ref_entries:
        return _finish(result, "reference_db_unreadable", started)

    # ---- pass 1: raw scores against every reference ----------------------
    target_ssim = cv2.resize(target_gray, (SSIM_WIDTH, SSIM_HEIGHT))

    raw: list[dict] = []
    for entry in ref_entries:
        # ORB is unreliable on very dynamic pages - fall back to SSIM only.
        orb_r, orb_matches = (
            _orb_ratio(orb, entry, target_pts, target_desc, strong_pts)
            if len(strong_kps) >= 5 else (0.0, 0))
        ssim_s = _ssim_score(target_ssim, entry["ssim_gray"])
        raw.append({"brand": entry["brand"], "orb_ratio": orb_r,
                    "ssim": ssim_s, "orb_matches": orb_matches})

    # ---- pass 2: score relative to the reference distribution -----------
    # SSIM is high for almost any pair of mostly-light web pages, so an
    # absolute SSIM tells us little. What matters is how much *better* a
    # candidate is than the typical reference.
    ssim_values = sorted(r["ssim"] for r in raw)
    median_ssim = ssim_values[len(ssim_values) // 2]
    headroom = max(1.0 - median_ssim, 1e-6)

    scores: list[dict] = []
    for r in raw:
        orb_norm = min(r["orb_ratio"] / ORB_FULL_MATCH_RATIO, 1.0)
        ssim_excess = max(0.0, (r["ssim"] - median_ssim) / headroom)
        combined = W_ORB * orb_norm + W_SSIM * min(ssim_excess, 1.0)

        # A handful of keypoint matches is coincidence, not similarity. Real
        # clones share many keypoints; a minimal page that happens to be
        # mostly white can produce 2-3 spurious matches. Without enough
        # absolute evidence the visual score is damped and no brand is named.
        enough_evidence = r["orb_matches"] >= MIN_ORB_MATCHES
        if not enough_evidence:
            combined *= 0.6

        scores.append({
            "brand": r["brand"],
            "combined": round(combined, 4),
            "orb_ratio": round(r["orb_ratio"], 4),
            "orb_matches": r["orb_matches"],
            "ssim": round(r["ssim"], 4),
        })

    scores.sort(key=lambda s: s["combined"], reverse=True)
    best = scores[0]
    result.update({
        "visual_score": best["combined"],
        "orb_ratio": best["orb_ratio"],
        "orb_matches": best["orb_matches"],
        "ssim": best["ssim"],
        "median_ssim": round(median_ssim, 4),
        "matched_brand": (
            best["brand"]
            if best["combined"] > MATCH_THRESHOLD
            and best["orb_matches"] >= MIN_ORB_MATCHES
            else None
        ),
        "matches": scores[:top_n],
    })

    return _finish(result, "ok", started)


def analyze_visual(url: str, keep_screenshot: bool = False,
                   timeout: int = None, session: dict = None) -> dict:
    """Compare the page's screenshot against the reference database.

    ``session`` is an optional already-collected browser session from
    :mod:`backend.engines.browser_session`. When supplied, the screenshot taken
    during that single shared page load is used and no second Chrome instance is
    started.
    """
    from backend.engines.behavior_engine import selenium_available

    started = time.perf_counter()

    if config.SKIP_BROWSER:
        return {"visual_score": 0.0, "matched_brand": None,
                "status": "browser_disabled", "matches": [],
                "reference_count": 0}

    shot_path = screenshot_path_for(url)

    if session is not None:
        if not session.get("screenshot"):
            status = ("session_timeout" if session.get("timed_out")
                      else "capture_failed")
            return {"visual_score": 0.0, "matched_brand": None,
                    "status": status, "matches": [],
                    "reference_count": 0,
                    "errors": session.get("errors") or []}
        # The screenshot was taken during the shared session, so only the
        # comparison cost belongs to this layer.
        capture_ms = float(
            (session.get("timings") or {}).get("screenshot_ms") or 0.0)
        return _score_and_cleanup(shot_path, keep_screenshot, capture_ms,
                                  started)

    available, reason = selenium_available()
    if not available:
        return {"visual_score": 0.0, "matched_brand": None,
                "status": f"browser_unavailable: {reason}", "matches": [],
                "reference_count": 0}

    t_capture = time.perf_counter()
    captured = capture_screenshot(url, shot_path, timeout=timeout)
    capture_ms = round((time.perf_counter() - t_capture) * 1000, 2)

    if not captured:
        return {"visual_score": 0.0, "matched_brand": None,
                "status": "capture_failed", "matches": [],
                "reference_count": 0,
                "capture_ms": capture_ms,
                "latency_ms": round((time.perf_counter() - started) * 1000, 2)}

    return _score_and_cleanup(shot_path, keep_screenshot, capture_ms, started)


def _score_and_cleanup(shot_path: str, keep_screenshot: bool,
                       capture_ms: float, started: float) -> dict:
    """Score a captured screenshot and delete it unless the caller wants it.

    ``compute_visual_score`` reports the comparison cost in ``latency_ms``;
    here it is renamed to ``compare_ms`` and ``latency_ms`` becomes the true
    end-to-end cost of this layer (capture + comparison).
    """
    result = compute_visual_score(shot_path)
    result["compare_ms"] = result.pop("latency_ms", 0.0)
    result["capture_ms"] = round(capture_ms, 2)
    result["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)

    if keep_screenshot:
        result["screenshot_path"] = shot_path
    else:
        _safe_remove(shot_path)
    return result


def _safe_remove(path: str, attempts: int = 4, delay: float = 0.05) -> None:
    """Best-effort delete of a cache file. Never raises.

    By the time this runs the screenshot has already been scored, so failing to
    delete it - permissions, an antivirus holding the file open, or a sandbox
    that forbids unlinking - must not turn a completed analysis into a 500.
    Cleanup is housekeeping, not part of the result.

    The delete is retried briefly because on Windows a file written moments ago
    is routinely still held by the search indexer or Defender, and ``os.remove``
    fails with ``PermissionError``. That is an ``OSError``, so a single attempt
    would be swallowed silently and the screenshot would leak - the cache
    directory growing without bound, one file per analysed URL. The lock is
    transient by nature, so a few short retries clear it. The retry costs
    nothing on the common path (the first attempt succeeds) and is bounded at
    ``(attempts - 1) * delay`` in the pathological case.
    """
    for attempt in range(attempts):
        try:
            os.remove(path)
            return
        except FileNotFoundError:
            return  # already gone - that is success
        except OSError:
            if attempt + 1 < attempts:
                time.sleep(delay)
        except BaseException:  # pragma: no cover - e.g. SystemExit from a sandbox
            return


if __name__ == "__main__":
    db_ready = reference_database_ready()
    print(f"reference database ready: {db_ready} "
          f"({config.REFERENCE_DIR})")
    print("opencv available: ", end="")
    try:
        import cv2  # noqa: F401
        print("yes")
    except ImportError:
        print("no")
