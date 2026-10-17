"""Layer 3 - ORB + SSIM visual fingerprinting (PRD section 5.4).

All images are synthetic and generated in a tmp dir, so these tests need no
network access and no reference-screenshot database checked into the repo.
"""

from __future__ import annotations

import os

import numpy as np

from backend import config
from backend.engines import visual_engine as ve

# Every key a caller may rely on, regardless of how the comparison ended.
EXPECTED_KEYS = {
    "visual_score", "matched_brand", "orb_ratio", "orb_matches", "ssim",
    "median_ssim", "matches", "reference_count", "status", "latency_ms",
}


# --------------------------------------------------------------------------
# Keypoint filtering
# --------------------------------------------------------------------------

class _KP:
    """Minimal stand-in for cv2.KeyPoint (only `.response` is used)."""

    def __init__(self, response):
        self.response = response


def test_strong_keypoints_filters_low_response():
    kps = [_KP(100), _KP(90), _KP(10), _KP(5)]
    strong = ve._strong_keypoints(kps, keep_fraction=0.5)
    assert len(strong) == 2
    assert all(k.response >= 50 for k in strong)


def test_strong_keypoints_handles_empty_and_zero_response():
    assert ve._strong_keypoints([]) == []
    zeroed = [_KP(0), _KP(0)]
    # Must not divide by zero or drop everything.
    assert len(ve._strong_keypoints(zeroed)) == 2


def test_strong_keypoints_never_returns_empty_for_nonempty_input():
    """If the threshold is too aggressive we still keep the best keypoints."""
    kps = [_KP(1e-9), _KP(1e-12)]
    assert len(ve._strong_keypoints(kps, keep_fraction=0.99)) >= 1


# --------------------------------------------------------------------------
# Screenshot cache path
# --------------------------------------------------------------------------

def test_screenshot_path_is_filesystem_safe(reference_dir):
    path = ve.screenshot_path_for("https://exa mple.com/a?b=c&d=/../x#f")
    name = os.path.basename(path)
    assert os.path.sep not in name
    assert "/" not in name and "\\" not in name
    assert name.endswith(".png")


def test_screenshot_path_is_stable_and_distinct(reference_dir):
    a = ve.screenshot_path_for("https://example.com/login")
    b = ve.screenshot_path_for("https://example.com/login")
    c = ve.screenshot_path_for("https://example.org/login")
    assert a == b
    assert a != c


def test_screenshot_path_is_length_bounded(reference_dir):
    path = ve.screenshot_path_for("https://example.com/" + "a" * 4000)
    assert len(os.path.basename(path)) <= 84


# --------------------------------------------------------------------------
# Reference database
# --------------------------------------------------------------------------

def test_reference_database_ready(reference_dir):
    assert ve.reference_database_ready() is True


def test_reference_database_not_ready_when_empty(tmp_path, monkeypatch):
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setattr(config, "REFERENCE_DIR", str(empty))
    assert ve.reference_database_ready() is False


def test_warm_reference_cache_counts_entries(reference_dir):
    count = ve.warm_reference_cache()
    assert count >= 2


# --------------------------------------------------------------------------
# compute_visual_score - every exit path returns the same schema
# --------------------------------------------------------------------------

def test_missing_screenshot(reference_dir):
    result = ve.compute_visual_score(str(reference_dir) + "/nope.png")
    assert result["status"] == "screenshot_missing"
    assert EXPECTED_KEYS <= set(result)


def test_no_reference_database(make_png, tmp_path, monkeypatch):
    empty = tmp_path / "empty_ref"
    empty.mkdir()
    monkeypatch.setattr(config, "REFERENCE_DIR", str(empty))

    result = ve.compute_visual_score(make_png())
    assert result["status"] == "no_reference_db"
    assert EXPECTED_KEYS <= set(result)


def test_low_contrast_page_is_rejected(make_png, reference_dir):
    """A near-blank page has no fingerprint - SSIM would match anything."""
    result = ve.compute_visual_score(make_png(fill=250, marks=False))
    assert result["status"] == "low_visual_content"
    assert result["visual_score"] == 0.0
    assert EXPECTED_KEYS <= set(result)


def test_unreadable_screenshot(reference_dir, tmp_path):
    bad = tmp_path / "broken.png"
    bad.write_bytes(b"this is not a png")
    result = ve.compute_visual_score(str(bad))
    assert result["status"] == "screenshot_unreadable"
    assert EXPECTED_KEYS <= set(result)


# --------------------------------------------------------------------------
# compute_visual_score - actual matching
# --------------------------------------------------------------------------

def test_identical_page_matches_its_brand(make_png, reference_dir):
    """A pixel-identical copy of a reference must score as a full match."""
    result = ve.compute_visual_score(make_png(name="clone.png"))

    assert result["status"] == "ok"
    assert result["matched_brand"] == "branda"
    assert result["visual_score"] > 0.9
    assert result["orb_matches"] >= ve.MIN_ORB_MATCHES


def test_unrelated_page_matches_nothing(reference_dir, tmp_path):
    """Random texture must not be named as any brand."""
    import cv2

    rng = np.random.default_rng(4242)
    noise = rng.integers(0, 255, (480, 640, 3), dtype=np.uint8)
    path = tmp_path / "unrelated.png"
    cv2.imwrite(str(path), noise)

    result = ve.compute_visual_score(str(path))
    assert result["status"] == "ok"
    assert result["matched_brand"] is None
    assert result["visual_score"] < ve.MATCH_THRESHOLD


def test_matches_are_ranked_and_capped(make_png, reference_dir):
    result = ve.compute_visual_score(make_png(), top_n=2)
    matches = result["matches"]

    assert 0 < len(matches) <= 2
    scores = [m["combined"] for m in matches]
    assert scores == sorted(scores, reverse=True)
    assert matches[0]["brand"] == "branda"


def test_reference_count_reported(make_png, reference_dir):
    result = ve.compute_visual_score(make_png())
    assert result["reference_count"] == 3


def test_reference_cache_is_reused(reference_dir):
    """Descriptors must be computed once, not per call."""
    orb = __import__("cv2").ORB_create(nfeatures=ve.ORB_FEATURES)
    first = ve._get_reference_entries(reference_dir, orb)
    second = ve._get_reference_entries(reference_dir, orb)
    assert first is second, "reference cache was rebuilt on the second call"


def test_reference_cache_invalidated_on_new_file(make_png, reference_dir):
    import cv2

    orb = cv2.ORB_create(nfeatures=ve.ORB_FEATURES)
    before = ve._get_reference_entries(reference_dir, orb)

    extra = np.full((480, 640, 3), 200, dtype=np.uint8)
    cv2.rectangle(extra, (100, 100), (500, 400), (10, 10, 10), -1)
    cv2.imwrite(os.path.join(reference_dir, "brandc.png"), extra)

    after = ve._get_reference_entries(reference_dir, orb)
    assert len(after) == len(before) + 1
    assert {e["brand"] for e in after} == {"branda", "brandb", "noise", "brandc"}


# --------------------------------------------------------------------------
# analyze_visual - shared-session integration
# --------------------------------------------------------------------------

def test_analyze_visual_without_screenshot_fails_cleanly(reference_dir,
                                                         fake_session):
    result = ve.analyze_visual("https://example.com", session=fake_session())
    assert result["status"] == "capture_failed"
    assert result["visual_score"] == 0.0


def test_analyze_visual_reports_session_timeout(reference_dir, fake_session):
    result = ve.analyze_visual(
        "https://example.com",
        session=fake_session(timed_out=True, driver_started=True))
    assert result["status"] == "session_timeout"


def test_analyze_visual_scores_the_shared_screenshot(reference_dir,
                                                     fake_session, make_png):
    """The screenshot written by the browser session must be the one scored."""
    import shutil

    url = "https://example.com/login"
    shot = ve.screenshot_path_for(url)
    shutil.copyfile(make_png(), shot)

    session = fake_session(screenshot=True, screenshot_path=shot,
                           timings={"screenshot_ms": 42.0})

    result = ve.analyze_visual(url, session=session)
    assert result["matched_brand"] == "branda"
    assert result["capture_ms"] == 42.0
    assert result["compare_ms"] >= 0.0
    assert result["latency_ms"] >= result["compare_ms"]


def test_analyze_visual_deletes_the_screenshot_by_default(reference_dir,
                                                          fake_session,
                                                          make_png):
    import shutil

    url = "https://example.com/login"
    shot = ve.screenshot_path_for(url)
    shutil.copyfile(make_png(), shot)

    ve.analyze_visual(url, session=fake_session(screenshot=True))
    assert not os.path.exists(shot), "cache file should be cleaned up"


def test_analyze_visual_keeps_the_screenshot_on_request(reference_dir,
                                                        fake_session,
                                                        make_png):
    import shutil

    url = "https://example.com/login"
    shot = ve.screenshot_path_for(url)
    shutil.copyfile(make_png(), shot)

    result = ve.analyze_visual(url, keep_screenshot=True,
                               session=fake_session(screenshot=True))
    assert result["screenshot_path"] == shot
    assert os.path.exists(shot)


def test_analyze_visual_never_raises_when_browser_disabled(
        reference_dir, monkeypatch):
    monkeypatch.setattr(config, "SKIP_BROWSER", True)
    result = ve.analyze_visual("https://example.com")
    assert result["status"] == "browser_disabled"


# --------------------------------------------------------------------------
# Cache cleanup must never fail a request
#
# These tests swap `visual_engine.os` for a local proxy rather than patching
# `os.remove` directly. `ve.os` IS the global `os` module, so patching its
# attribute would break deletion process-wide - including for pytest's own
# tmp_path teardown - for as long as the patch is live. That was harmless when
# a failed delete returned immediately, but _safe_remove now retries, so a
# failing patch can hold the global in a broken state for ~150 ms. Replacing
# the module reference keeps the blast radius inside this one call.
# --------------------------------------------------------------------------

def _patch_remover(monkeypatch, remover):
    """Make visual_engine see `remover` as os.remove, without touching os.

    Everything else is forwarded to the real module, because the code under
    test also calls os.makedirs / os.path while the patch is live.
    """
    real_os = ve.os

    class _OsProxy:
        remove = staticmethod(remover)

        def __getattr__(self, name):
            return getattr(real_os, name)

    monkeypatch.setattr(ve, "os", _OsProxy())


def test_safe_remove_swallows_os_errors(tmp_path, monkeypatch):
    """Permissions / file locks are common on Windows; cleanup is best-effort."""
    def _denied(_path):
        raise PermissionError("file is in use by another process")

    _patch_remover(monkeypatch, _denied)
    ve._safe_remove(str(tmp_path / "whatever.png"), delay=0.0)  # must not raise


def test_safe_remove_swallows_sandbox_systemexit(tmp_path, monkeypatch):
    """A restricted environment may forbid unlinking entirely.

    SystemExit derives from BaseException, so `except OSError` would not have
    caught it - and it would have escaped the request handler as a 500.
    """
    def _blocked(_path):
        raise SystemExit(1)

    _patch_remover(monkeypatch, _blocked)
    ve._safe_remove(str(tmp_path / "whatever.png"))  # must not raise


def test_safe_remove_retries_a_transient_lock(tmp_path, monkeypatch):
    """A file written moments ago is briefly locked on Windows.

    os.remove then raises PermissionError (an OSError). A single attempt would
    swallow it silently and leak the screenshot, so the delete must be retried
    until the lock clears.
    """
    target = tmp_path / "shot.png"
    target.write_bytes(b"not really a png")

    real_remove = os.remove
    calls = {"n": 0}

    def _flaky(path):
        calls["n"] += 1
        if calls["n"] < 3:  # locked for the first two attempts
            raise PermissionError("file is in use by another process")
        return real_remove(path)

    _patch_remover(monkeypatch, _flaky)
    ve._safe_remove(str(target), delay=0.0)

    assert calls["n"] == 3, "should have retried until the lock cleared"
    assert not target.exists(), "file must actually be gone once unlocked"


def test_safe_remove_gives_up_without_raising(tmp_path, monkeypatch):
    """A permanently undeletable file must not raise or loop forever."""
    calls = {"n": 0}

    def _always_denied(_path):
        calls["n"] += 1
        raise PermissionError("permanently locked")

    _patch_remover(monkeypatch, _always_denied)
    ve._safe_remove(str(tmp_path / "stuck.png"), attempts=3, delay=0.0)

    assert calls["n"] == 3, "must stop after the attempt budget is spent"


def test_safe_remove_treats_missing_file_as_success(tmp_path, monkeypatch):
    """FileNotFoundError is not a failure - nothing to retry."""
    calls = {"n": 0}

    def _missing(_path):
        calls["n"] += 1
        raise FileNotFoundError("already gone")

    _patch_remover(monkeypatch, _missing)
    ve._safe_remove(str(tmp_path / "absent.png"), delay=0.0)

    assert calls["n"] == 1, "a missing file must not be retried"


def test_analysis_survives_a_failing_cleanup(reference_dir, fake_session,
                                             make_png, monkeypatch):
    """The verdict is already computed, so cleanup cannot break the response."""
    import shutil

    url = "https://example.com/login"
    shot = ve.screenshot_path_for(url)
    shutil.copyfile(make_png(), shot)

    def _blocked(_path):
        raise SystemExit(1)

    _patch_remover(monkeypatch, _blocked)

    result = ve.analyze_visual(url, session=fake_session(screenshot=True))
    assert result["status"] == "ok"
    assert result["matched_brand"] == "branda"
