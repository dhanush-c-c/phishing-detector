"""The shared browser session that feeds both Layer 2 and Layer 3.

A fake WebDriver stands in for Chrome, so these tests assert the session's
*contract* - one navigation, both artifacts, graceful failure - without ever
launching a browser.
"""

from __future__ import annotations

import os
import threading

import pytest

from backend import config
from backend.engines import behavior_engine as be
from backend.engines import browser_session as bs


class FakeDriver:
    """Records what the session asks of it; optionally fails on demand."""

    def __init__(self, *, fail_get=False, screenshot_ok=True,
                 screenshot_empty=False):
        self.current_url = "https://example.com/landing"
        self.title = "Example - Sign in"
        self.page_source = "<html><body>hi</body></html>"
        self.get_calls: list[str] = []
        self.cdp_calls: list[str] = []
        self.screenshot_calls: list[str] = []
        self.quit_event = threading.Event()
        self._fail_get = fail_get
        self._screenshot_ok = screenshot_ok
        self._screenshot_empty = screenshot_empty

    # -- WebDriver surface used by browser_session ------------------------
    def execute_cdp_cmd(self, command, params):
        self.cdp_calls.append(command)
        return {}

    def get(self, url):
        self.get_calls.append(url)
        if self._fail_get:
            raise TimeoutError("page load timed out")

    def save_screenshot(self, path):
        self.screenshot_calls.append(path)
        if not self._screenshot_ok:
            return False
        data = b"" if self._screenshot_empty else b"\x89PNG\r\n\x1a\n fake"
        with open(path, "wb") as fh:
            fh.write(data)
        return True

    def quit(self):
        self.quit_event.set()

    @property
    def switch_to(self):
        raise RuntimeError("no alert present")


@pytest.fixture
def wired(monkeypatch):
    """Patch create_driver + signal collection, and expose the fake driver."""
    state: dict = {"driver": None}

    def _install(driver=None, signals=None, selenium=True, reason=""):
        driver = driver or FakeDriver()
        state["driver"] = driver
        monkeypatch.setattr(be, "create_driver", lambda *a, **k: driver)
        monkeypatch.setattr(be, "selenium_available",
                            lambda: (selenium, reason))
        monkeypatch.setattr(be, "_collect_browser_signals",
                            lambda d, u: dict(signals if signals is not None
                                              else {"has_login_form": True,
                                                    "title": d.title}))
        return driver

    return _install, state


def _wait_for_quit(driver, timeout=3.0):
    """Teardown happens on a daemon thread; give it a moment in tests."""
    assert driver.quit_event.wait(timeout), "driver.quit() was never called"


# --------------------------------------------------------------------------
# Preconditions
# --------------------------------------------------------------------------

def test_skip_browser_returns_without_starting_chrome(monkeypatch):
    monkeypatch.setattr(config, "SKIP_BROWSER", True)
    result = bs.run_browser_session("https://example.com")

    assert result["driver_started"] is False
    assert result["screenshot"] is False
    assert any("PD_SKIP_BROWSER" in e for e in result["errors"])


def test_missing_selenium_is_reported_not_raised(wired):
    install, _state = wired
    install(selenium=False, reason="selenium is not installed")

    result = bs.run_browser_session("https://example.com")
    assert result["driver_started"] is False
    assert any("selenium" in e for e in result["errors"])


# --------------------------------------------------------------------------
# Happy path
# --------------------------------------------------------------------------

def test_session_collects_signals_and_screenshot(wired, tmp_path):
    install, _state = wired
    driver = install(signals={"has_login_form": True, "hidden_iframe": False})
    shot = str(tmp_path / "page.png")

    result = bs.run_browser_session("https://example.com", screenshot_path=shot,
                                    settle_seconds=0)

    assert result["driver_started"] is True
    assert result["signals"]["has_login_form"] is True
    assert result["screenshot"] is True
    assert result["screenshot_path"] == shot
    assert os.path.exists(shot)
    assert result["errors"] == []
    assert result["timed_out"] is False
    _wait_for_quit(driver)


def test_one_navigation_serves_both_layers(wired, tmp_path):
    """The whole point: the page is loaded exactly once, not once per layer."""
    install, _state = wired
    driver = install()
    shot = str(tmp_path / "page.png")

    result = bs.run_browser_session("https://example.com", screenshot_path=shot,
                                    settle_seconds=0)

    assert driver.get_calls == ["https://example.com"]
    assert len(driver.screenshot_calls) == 1
    # Both artifacts came out of that single load.
    assert result["signals"] and result["screenshot"]
    _wait_for_quit(driver)


def test_instrumentation_is_installed_before_navigation(wired, tmp_path):
    """Dialog/context-menu hooks must exist before any page script runs."""
    install, _state = wired
    driver = install()

    bs.run_browser_session("https://example.com",
                           screenshot_path=str(tmp_path / "p.png"),
                           settle_seconds=0)

    assert driver.cdp_calls == ["Page.addScriptToEvaluateOnNewDocument"]
    assert driver.get_calls, "navigation never happened"
    _wait_for_quit(driver)


def test_timings_cover_every_phase(wired, tmp_path):
    install, _state = wired
    install()

    result = bs.run_browser_session("https://example.com",
                                    screenshot_path=str(tmp_path / "p.png"),
                                    settle_seconds=0)

    timings = result["timings"]
    for phase in ("start_ms", "load_ms", "settle_ms", "signals_ms",
                  "screenshot_ms", "total_ms"):
        assert phase in timings, f"missing timing: {phase}"
        assert timings[phase] >= 0
    assert timings["total_ms"] >= timings["start_ms"]


# --------------------------------------------------------------------------
# Partial failure - PRD FR-03 "partial results returned if timeout occurs"
# --------------------------------------------------------------------------

def test_load_failure_still_yields_signals(wired, tmp_path):
    """A slow page usually still rendered something worth inspecting."""
    install, _state = wired
    driver = install(driver=FakeDriver(fail_get=True),
                     signals={"title": "Partial"})

    result = bs.run_browser_session("https://example.com",
                                    screenshot_path=str(tmp_path / "p.png"),
                                    settle_seconds=0)

    assert result["load_error"] == "TimeoutError"
    assert result["signals"]["title"] == "Partial"
    assert result["screenshot"] is True
    assert any("load" in e for e in result["errors"])
    _wait_for_quit(driver)


def test_screenshot_failure_is_reported(wired, tmp_path):
    install, _state = wired
    driver = install(driver=FakeDriver(screenshot_ok=False))

    result = bs.run_browser_session("https://example.com",
                                    screenshot_path=str(tmp_path / "p.png"),
                                    settle_seconds=0)

    assert result["screenshot"] is False
    assert result["screenshot_path"] is None
    assert result["signals"], "signals should survive a failed capture"
    assert any("screenshot" in e for e in result["errors"])
    _wait_for_quit(driver)


def test_empty_screenshot_file_is_not_accepted(wired, tmp_path):
    install, _state = wired
    driver = install(driver=FakeDriver(screenshot_empty=True))

    result = bs.run_browser_session("https://example.com",
                                    screenshot_path=str(tmp_path / "p.png"),
                                    settle_seconds=0)

    assert result["screenshot"] is False
    _wait_for_quit(driver)


def test_signal_collection_error_is_contained(wired, tmp_path, monkeypatch):
    install, _state = wired
    driver = install()

    def _explode(_driver, _url):
        raise RuntimeError("DOM detached")

    monkeypatch.setattr(be, "_collect_browser_signals", _explode)

    result = bs.run_browser_session("https://example.com",
                                    screenshot_path=str(tmp_path / "p.png"),
                                    settle_seconds=0)

    assert result["signals"] == {}
    assert result["screenshot"] is True, "capture must still be attempted"
    assert any("signals" in e for e in result["errors"])
    _wait_for_quit(driver)


def test_driver_creation_failure_is_contained(monkeypatch, tmp_path):
    monkeypatch.setattr(be, "selenium_available", lambda: (True, ""))

    def _boom(*_a, **_kw):
        raise RuntimeError("chrome failed to start")

    monkeypatch.setattr(be, "create_driver", _boom)

    result = bs.run_browser_session("https://example.com",
                                    screenshot_path=str(tmp_path / "p.png"),
                                    settle_seconds=0)

    assert result["driver_started"] is False
    assert result["screenshot"] is False
    assert result["signals"] == {}
    assert result["errors"]


# --------------------------------------------------------------------------
# Optional work
# --------------------------------------------------------------------------

def test_signals_can_be_skipped(wired, tmp_path):
    install, _state = wired
    driver = install()

    result = bs.run_browser_session("https://example.com",
                                    screenshot_path=str(tmp_path / "p.png"),
                                    collect_signals=False, settle_seconds=0)

    assert result["signals"] == {}
    assert result["screenshot"] is True
    _wait_for_quit(driver)


def test_screenshot_can_be_skipped(wired):
    install, _state = wired
    driver = install()

    result = bs.run_browser_session("https://example.com",
                                    collect_screenshot=False, settle_seconds=0)

    assert driver.screenshot_calls == []
    assert result["screenshot"] is False
    assert result["signals"], "signals should still be collected"
    _wait_for_quit(driver)


def test_no_screenshot_path_means_no_capture(wired):
    install, _state = wired
    driver = install()

    bs.run_browser_session("https://example.com", screenshot_path=None,
                           settle_seconds=0)
    assert driver.screenshot_calls == []
    _wait_for_quit(driver)


def test_screenshot_directory_is_created(wired, tmp_path):
    install, _state = wired
    driver = install()
    nested = tmp_path / "a" / "b" / "page.png"

    result = bs.run_browser_session("https://example.com",
                                    screenshot_path=str(nested),
                                    settle_seconds=0)

    assert result["screenshot"] is True
    assert nested.exists()
    _wait_for_quit(driver)


# --------------------------------------------------------------------------
# Helper
# --------------------------------------------------------------------------

@pytest.mark.parametrize("skip_behavior,skip_visual,expected", [
    (False, False, True),
    (False, True, True),
    (True, False, False),
    (True, True, False),
])
def test_browser_layers_needed(skip_behavior, skip_visual, expected):
    assert bs.browser_layers_needed(skip_behavior, skip_visual) is expected
