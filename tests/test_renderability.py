"""Classification of headless-render outcomes.

`scripts/check_renderability.py` decides whether a site rendered or served a bot
challenge. That distinction is load-bearing: it is the difference between
"Layers 2 and 3 have no data because the page is empty" and "the site
deliberately refused an automated browser". Getting it wrong would turn a
deliberate block into a silent zero score that looks like a clean page.

`classify` is pure, so these tests need no browser.
"""

from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.check_renderability import (  # noqa: E402
    CHALLENGE_TITLES,
    classify,
)

URL = "https://example.com"


# --------------------------------------------------------------------------
# Rendered successfully
# --------------------------------------------------------------------------

def test_normal_page_is_ok():
    status, reason = classify(URL, URL, "Example Domain", 127, "<html></html>")
    assert status == "ok"
    assert "127" in reason


def test_ok_requires_visible_text():
    """A page with a title but no body text is not usable by Layers 2/3."""
    status, _ = classify(URL, URL, "Example Domain", 0, "<html></html>")
    assert status == "empty_body"


# --------------------------------------------------------------------------
# Bot challenges
# --------------------------------------------------------------------------

@pytest.mark.parametrize("title", [
    "Just a moment...",
    "just a moment...",
    "  Just A Moment...  ",
    "Attention Required! | Cloudflare",
    "Checking your browser",
    "Verifying you are human",
])
def test_challenge_titles_are_detected(title):
    status, reason = classify(URL, URL, title, 0, "")
    assert status == "bot_challenge"
    assert title.strip() in reason


def test_cloudflare_challenge_token_in_url_is_detected():
    """The real signature seen on both chatgpt.com and claude.ai."""
    final = (URL + "/?__cf_chl_rt_tk=abc123-1789278304-1.0.1.1-xyz")
    status, reason = classify(URL, final, "", 0, "")
    assert status == "bot_challenge"
    assert "__cf_chl_rt_tk" in reason


def test_challenge_platform_script_is_detected():
    source = '<html><script src="/cdn-cgi/challenge-platform/h/b/orchestrate"></script>'
    status, reason = classify(URL, URL, "", 0, source)
    assert status == "bot_challenge"
    assert "challenge" in reason.lower()


def test_challenge_detection_takes_priority_over_empty_body():
    """A challenge that renders text must still be reported as a challenge."""
    status, _ = classify(URL, URL, "Just a moment...", 42, "")
    assert status == "bot_challenge"


def test_challenge_is_not_reported_as_ok_even_with_content():
    """Some interstitials render copy; they are still not the real page."""
    status, _ = classify(URL, URL, "Just a moment...", 900,
                         "<html>Verifying you are human</html>")
    assert status == "bot_challenge"


# --------------------------------------------------------------------------
# Ordinary empty pages must not be mislabelled as challenges
# --------------------------------------------------------------------------

def test_blank_page_without_challenge_markers_is_empty_body():
    """The distinction the whole script exists to make."""
    status, reason = classify(URL, URL, "", 0, "<html><body></body></html>")
    assert status == "empty_body"
    assert "no visible text" in reason


def test_title_containing_the_word_challenge_alone_is_not_enough():
    """A blog post about challenges is not a bot challenge.

    Guards against a naive substring match on "challenge" catching ordinary
    page titles.
    """
    status, _ = classify(URL, URL, "How we handle the challenge of scale",
                         1200, "<html>content</html>")
    assert status == "ok"


@pytest.mark.parametrize("path", [
    "/challenge-cup-2026",
    "/captcha-docs",
    "/products/challenge-coin",
    "/blog/how-captchas-work",
])
def test_ordinary_urls_containing_challenge_words_are_not_challenges(path):
    """A false `bot_challenge` misattributes the cause of a failure.

    The URL markers must be Cloudflare-specific. Matching the bare words
    "challenge" or "captcha" would flag legitimate pages and report a
    deliberate block where there was none.
    """
    status, _ = classify(URL, URL + path, "Challenge Cup 2026", 800,
                         "<html>content</html>")
    assert status == "ok", f"{path} was misclassified"


def test_all_challenge_titles_map_to_a_label():
    for marker, label in CHALLENGE_TITLES.items():
        assert marker == marker.lower()
        assert label
