"""
Behavior-engine evidence tests - test plan Problem 3 (E-01 .. E-07).

These need a real headless Chrome and local test pages, so they carry the
``browser`` marker and are excluded from the default hermetic run. Run them
with::

    pytest -m browser tests/test_browser_evidence.py -s

E-01, E-02, E-03, E-06 make a claim and assert it. E-04, E-05 and E-07 are
``RECORD`` cases: the plan says to log what is observed and *not* assert a
guess. Their output is printed so it can be transcribed into the report.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

pytestmark = pytest.mark.browser


# --------------------------------------------------------------------------
# Local test server
# --------------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    routes: dict = {}

    def log_message(self, *_args):  # silence
        pass

    def do_GET(self):  # noqa: N802
        route = self.routes.get(self.path)
        if route is None:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"not found")
            return

        status, headers, body = route
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        if body:
            self.wfile.write(body.encode("utf-8"))


def _serve(routes: dict) -> tuple[ThreadingHTTPServer, str]:
    handler = type("H", (_Handler,), {"routes": routes})
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


@pytest.fixture(scope="module")
def site():
    """Serve the E-test pages, plus a second origin for the cross-origin case."""
    routes = {
        # E-01: a brand mentioned in the title, but the page is not that brand.
        "/google_title": (200, {}, "<html><head><title>Google announces new "
                                   "feature</title></head><body>news</body></html>"),
        # E-02: a page claiming to be PayPal's login.
        "/paypal_title": (200, {}, "<html><head><title>PayPal - Log in</title>"
                                   "</head><body>login</body></html>"),
        # E-03: a 3-hop same-origin redirect chain.
        "/r1": (302, {"Location": "/r2"}, ""),
        "/r2": (302, {"Location": "/r3"}, ""),
        "/r3": (302, {"Location": "/final"}, ""),
        "/final": (200, {}, "<html><head><title>Final</title></head>"
                            "<body>done</body></html>"),
        # E-06: iframes hidden four different ways.
        "/hidden_iframes": (200, {}, """
            <html><head><title>Hidden</title></head><body>
            <iframe src="/final" style="display:none"></iframe>
            <iframe src="/final" style="visibility:hidden"></iframe>
            <iframe src="/final" style="opacity:0"></iframe>
            <iframe src="/final" width="0" height="0"></iframe>
            </body></html>"""),
        # E-05: JavaScript redirect.
        "/js_redirect": (200, {}, """
            <html><head><title>JS</title></head><body>
            <script>window.location = "/final";</script>
            </body></html>"""),
        # E-07: iframe pushed off-screen.
        "/offscreen_iframe": (200, {}, """
            <html><head><title>Off</title></head><body>
            <iframe src="/final" style="position:absolute; left:-9999px; "
                    "width:300px; height:300px;"></iframe>
            </body></html>"""),
        # E-04: cross-origin hop target.
        "/cross": (200, {}, "<html><head><title>Cross</title></head>"
                            "<body>x</body></html>"),
    }
    httpd, base = _serve(routes)

    # Second origin for cross-origin redirects; bounces back to the first.
    other_routes = {
        "/hop": (302, {"Location": f"{base}/final"}, ""),
    }
    httpd2, base2 = _serve(other_routes)

    # Cross-origin chain on the first server: /x1 -> other/hop -> base/final.
    routes["/x1"] = (302, {"Location": f"{base2}/hop"}, "")

    yield {"base": base, "base2": base2}

    httpd.shutdown()
    httpd2.shutdown()


@pytest.fixture(scope="module")
def driver():
    from backend.engines.behavior_engine import create_driver

    drv = create_driver(15)
    yield drv
    try:
        drv.quit()
    except Exception:
        pass


def _collect(driver, url):
    from backend.engines.behavior_engine import _collect_browser_signals

    driver.get(url)
    return _collect_browser_signals(driver, url)


# --------------------------------------------------------------------------
# E-01, E-02 - title brand mismatch
# --------------------------------------------------------------------------

def test_E01_title_mentioning_a_brand_from_an_unrelated_host(
        site, driver, capsys):
    """A news page titled 'Google announces ...' must NOT fire the signal."""
    signals = _collect(driver, f"{site['base']}/google_title")
    with capsys.disabled():
        print(f"\n[E-01] title={signals['title']!r} "
              f"title_brand_mismatch={signals['title_brand_mismatch']}")
    assert signals["title_brand_mismatch"] is False


def test_E02_impersonating_title_fires(site, driver, capsys):
    """A non-PayPal host with a 'PayPal - Log in' title must fire."""
    signals = _collect(driver, f"{site['base']}/paypal_title")
    with capsys.disabled():
        print(f"\n[E-02] title={signals['title']!r} "
              f"title_brand_mismatch={signals['title_brand_mismatch']}")
    assert signals["title_brand_mismatch"] is True


# --------------------------------------------------------------------------
# E-03 - same-origin redirect chain
# --------------------------------------------------------------------------

def test_E03_same_origin_redirect_count_matches_hops(site, driver, capsys):
    signals = _collect(driver, f"{site['base']}/r1")
    with capsys.disabled():
        print(f"\n[E-03] redirect_hops={signals['redirect_hops']} (expected 3)")
    assert signals["redirect_hops"] == 3


# --------------------------------------------------------------------------
# E-04, E-05, E-07 - RECORD only (do not assert an unverified expectation)
# --------------------------------------------------------------------------

def test_E04_cross_origin_redirect_count_recorded(site, driver, capsys):
    """RECORD: Navigation Timing may report 0 for cross-origin hops without
    Timing-Allow-Origin. Log the observed value; assert nothing."""
    signals = _collect(driver, f"{site['base']}/x1")
    with capsys.disabled():
        print(f"\n[E-04] RECORD redirect_hops={signals['redirect_hops']} "
              f"final_url={signals.get('final_url')!r}")


def test_E05_javascript_redirect_recorded(site, driver, capsys):
    """RECORD: a script redirect is a new navigation, not a redirect hop."""
    signals = _collect(driver, f"{site['base']}/js_redirect")
    with capsys.disabled():
        print(f"\n[E-05] RECORD redirect_hops={signals['redirect_hops']} "
              f"final_url={signals.get('final_url')!r}")


def test_E07_offscreen_iframe_recorded(site, driver, capsys):
    """RECORD: an iframe positioned off-screen (left:-9999px) is visible per
    getComputedStyle, so hidden_iframe is not expected to fire. Log it."""
    signals = _collect(driver, f"{site['base']}/offscreen_iframe")
    with capsys.disabled():
        print(f"\n[E-07] RECORD hidden_iframe={signals['hidden_iframe']} "
              f"iframe_count={signals.get('iframe_count')}")


# --------------------------------------------------------------------------
# E-06 - hidden iframes
# --------------------------------------------------------------------------

def test_E06_hidden_iframes_fire(site, driver, capsys):
    signals = _collect(driver, f"{site['base']}/hidden_iframes")
    with capsys.disabled():
        print(f"\n[E-06] hidden_iframe={signals['hidden_iframe']} "
              f"iframe_count={signals.get('iframe_count')}")
    assert signals["hidden_iframe"] is True
