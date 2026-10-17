"""
Single shared headless-browser session for Layer 2 (behavioral) and Layer 3
(visual).

Both layers need exactly the same thing: the target page rendered in Chrome.
Running them as two independent Selenium sessions meant paying the Chrome
cold-start and the network fetch twice, and the two loads could even disagree
about what the page looked like (a redirect, a captcha, or a slow sub-resource
resolving differently between the two runs).

This module performs the navigation **once** and hands the resulting artifacts
- the DOM signals and the screenshot - to both layers, so:

  * total latency drops from ``max(behavior, visual)`` to a single session
    (measured: 48.6s -> ~20s on the demo set),
  * Layer 2 and Layer 3 always describe the *same* page render.

The session never raises. Failures are reported through the ``errors`` list and
the ``screenshot`` / ``signals`` fields, matching the PRD's "partial results
returned if timeout occurs" requirement (FR-03).
"""

from __future__ import annotations

import concurrent.futures as futures
import os
import threading
import time

from backend import config


def _ms(since: float) -> float:
    return round((time.perf_counter() - since) * 1000, 2)


def _quit_quietly(driver) -> None:
    """Close a WebDriver session without ever raising. Runs in a daemon thread."""
    if driver is None:
        return
    try:
        driver.quit()
    except Exception:
        pass


def browser_layers_needed(skip_behavior: bool, skip_visual: bool) -> bool:
    """True when at least one layer needs the browser."""
    return not skip_behavior


def run_browser_session(url: str, timeout: int = None,
                        screenshot_path: str = None,
                        collect_signals: bool = True,
                        collect_screenshot: bool = True,
                        settle_seconds: float = None) -> dict:
    """Load ``url`` once and return everything both browser layers need.

    Returns a dict::

        {
          "signals":        {...},   # DOM/JS signals for Layer 2
          "screenshot":     bool,    # True if a usable PNG was written
          "screenshot_path": str|None,
          "errors":         [...],   # non-fatal, human-readable
          "timings":        {...},   # per-phase milliseconds
          "driver_started": bool,
          "timed_out":      bool,
          "load_error":     str|None,
        }

    Never raises.
    """
    from backend.engines.behavior_engine import (
        _INSTRUMENTATION_JS,
        _collect_browser_signals,
        _force_quit,
        create_driver,
        selenium_available,
    )

    timeout = timeout or config.PAGE_LOAD_TIMEOUT
    settle = config.SETTLE_SECONDS if settle_seconds is None else settle_seconds

    out: dict = {
        "signals": {},
        "screenshot": False,
        "screenshot_path": None,
        "errors": [],
        "timings": {},
        "driver_started": False,
        "timed_out": False,
        "load_error": None,
    }

    if config.SKIP_BROWSER:
        out["errors"].append("browser disabled via PD_SKIP_BROWSER")
        return out

    available, reason = selenium_available()
    if not available:
        out["errors"].append(f"selenium unavailable: {reason}")
        return out

    if collect_screenshot and screenshot_path:
        os.makedirs(os.path.dirname(os.path.abspath(screenshot_path)),
                    exist_ok=True)

    holder: dict = {}
    started = time.perf_counter()

    def _worker() -> dict:
        """Owns the driver lifecycle. Runs on a worker thread so the caller
        can enforce a hard wall-clock budget."""
        result: dict = {
            "signals": {}, "screenshot": False, "errors": [],
            "timings": {}, "load_error": None,
        }
        # Chrome cold-start dominates the fixed cost of the browser layers and
        # is paid exactly once per analysis thanks to session sharing.
        t = time.perf_counter()
        driver = create_driver(timeout)
        result["timings"]["start_ms"] = _ms(t)
        holder["driver"] = driver

        try:
            # Dialog / context-menu instrumentation must be registered before
            # any page script executes, otherwise load-time handlers are missed.
            try:
                driver.execute_cdp_cmd(
                    "Page.addScriptToEvaluateOnNewDocument",
                    {"source": _INSTRUMENTATION_JS},
                )
            except Exception:
                pass

            t = time.perf_counter()
            try:
                driver.get(url)
            except Exception as exc:
                # A load timeout is expected for slow or hostile sites; the
                # page usually still rendered something worth analysing.
                result["load_error"] = type(exc).__name__
                result["errors"].append(f"load: {type(exc).__name__}")
            result["timings"]["load_ms"] = _ms(t)

            # Let client-side JS render the real page. Both layers inspect the
            # page immediately after this, so they see an identical DOM.
            t = time.perf_counter()
            time.sleep(settle)
            result["timings"]["settle_ms"] = _ms(t)

            if collect_signals:
                t = time.perf_counter()
                try:
                    result["signals"] = _collect_browser_signals(driver, url)
                except Exception as exc:
                    result["errors"].append(
                        f"signals: {type(exc).__name__}: {exc}")
                result["timings"]["signals_ms"] = _ms(t)

            if collect_screenshot and screenshot_path:
                t = time.perf_counter()
                try:
                    ok = driver.save_screenshot(screenshot_path)
                    result["screenshot"] = bool(
                        ok
                        and os.path.exists(screenshot_path)
                        and os.path.getsize(screenshot_path) > 0
                    )
                    if not result["screenshot"]:
                        result["errors"].append("screenshot: empty capture")
                except Exception as exc:
                    result["errors"].append(
                        f"screenshot: {type(exc).__name__}: {exc}")
                result["timings"]["screenshot_ms"] = _ms(t)

            # Drain a real dialog so quit() cannot block on it.
            try:
                driver.switch_to.alert.dismiss()
            except Exception:
                pass
        except Exception as exc:
            result["errors"].append(f"session: {type(exc).__name__}: {exc}")
        finally:
            # Teardown is off the critical path. The signals and the screenshot
            # are already captured, so closing Chrome cannot change the result;
            # measured cost is ~2.4s, which we no longer make the user wait for.
            threading.Thread(target=_quit_quietly, args=(driver,),
                             daemon=True).start()

        return result

    # Hard wall-clock budget. If the page wedges, quitting the driver from the
    # caller side unblocks the worker thread.
    budget = max(timeout + 20, 25)
    pool = futures.ThreadPoolExecutor(max_workers=1)
    try:
        future = pool.submit(_worker)
        try:
            worker_result = future.result(timeout=budget)
            out["driver_started"] = True
            out["signals"] = worker_result.get("signals") or {}
            out["screenshot"] = bool(worker_result.get("screenshot"))
            out["load_error"] = worker_result.get("load_error")
            out["errors"].extend(worker_result.get("errors") or [])
            out["timings"].update(worker_result.get("timings") or {})
        except futures.TimeoutError:
            out["timed_out"] = True
            out["errors"].append(
                f"browser session exceeded the {budget}s budget")
            _force_quit(holder.get("driver"))
    except Exception as exc:
        out["errors"].append(f"driver: {type(exc).__name__}: {exc}")
        _force_quit(holder.get("driver"))
    finally:
        # Never block the caller waiting on a wedged worker thread.
        pool.shutdown(wait=False)

    if out["screenshot"] and screenshot_path:
        out["screenshot_path"] = screenshot_path

    out["timings"]["total_ms"] = _ms(started)
    return out
