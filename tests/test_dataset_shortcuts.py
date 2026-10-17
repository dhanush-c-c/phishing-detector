"""Guards against construction artifacts in the training dataset.

Two bugs in this project had the same shape, and both produced a model that
scored well in validation and failed on real input:

* `has_https` - every synthetic phishing URL was `http://`, so the feature was
  constant in the phishing class and separated the classes perfectly.
* `path_length` - every constructed legitimate URL was a bare `https://domain`,
  so the feature was constant in the legitimate class. The model learned "has a
  path => phishing" and scored `https://claude.ai/` at 0.87.

The lesson is that a feature which is **constant within one class while varying
in the other** is the signature of how the data was *generated* rather than
collected. These tests pin the detector for that signature, and pin the URL
synthesis that prevents the second bug from recurring.
"""

from __future__ import annotations

import os
import random
import sys

import pandas as pd
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ml.build_dataset import (  # noqa: E402
    PATH_WORDS,
    SHORTCUT_SEPARATION,
    _best_single_feature_accuracy,
    _path_shape,
    _shape_distribution,
    _shortcut_report,
    _synthesise_path,
)
from ml.features import FEATURE_NAMES  # noqa: E402

SUSPICIOUS_WORDS = [
    "verify", "confirm", "secure", "update", "recover", "unlock", "billing",
    "alert", "suspend", "account-update", "signin-verify",
]


# --------------------------------------------------------------------------
# Path shape extraction
# --------------------------------------------------------------------------

@pytest.mark.parametrize("url,expected", [
    ("https://example.com", (0, False, 0)),
    # The root path DOES count as a trailing slash. Collapsing it to False is
    # how the original artifact arose: `https://claude.ai` and
    # `https://claude.ai/` scored 0.00 and 0.87 respectively.
    ("https://example.com/", (0, True, 0)),
    ("https://example.com/a", (1, False, 0)),
    ("https://example.com/a/b", (2, False, 0)),
    ("https://example.com/a/b/", (2, True, 0)),
    ("https://example.com/a?x=1", (1, False, 3)),
    ("https://example.com/a/b/?q=hello&p=2", (2, True, 11)),
])
def test_path_shape_extraction(url, expected):
    assert _path_shape(url) == expected


def test_bare_domain_and_trailing_slash_are_distinct_shapes():
    """The exact distinction that produced the bug."""
    assert _path_shape("https://claude.ai") != _path_shape("https://claude.ai/")


def test_shape_distribution_of_empty_corpus_is_the_bare_domain():
    """No source corpus must degrade to a bare URL, not crash."""
    assert _shape_distribution([]) == [(0, False, 0)]


# --------------------------------------------------------------------------
# Path synthesis
# --------------------------------------------------------------------------

def test_synthesised_paths_match_the_requested_shape():
    rng = random.Random(0)
    for _ in range(200):
        path = _synthesise_path(rng, [(3, False, 0)])
        assert path.count("/") == 3
        assert not path.endswith("/")
        assert "?" not in path


def test_synthesised_path_can_be_empty():
    """A bare-domain shape must produce no path at all."""
    assert _synthesise_path(random.Random(0), [(0, False, 0)]) == ""


def test_root_trailing_slash_shape_produces_a_bare_slash():
    """`https://host/` must synthesise as `/`, not as an empty path.

    Emitting "" here is what left `path_length == 1` present in 1.4% of
    phishing rows and 0% of legitimate ones - so the single most common URL a
    user can type was missing from the negative class.
    """
    assert _synthesise_path(random.Random(0), [(0, True, 0)]) == "/"


def test_synthesis_round_trips_path_structure_and_query_presence():
    """The invariant that was broken.

    Path segment count and trailing slash must round-trip *exactly* - a failure
    there silently biases one class. Query length is matched as closely as the
    budget allows, but the meaningful property is whether a query exists at
    all, since a shape asking for a 2-character query is not representable.
    """
    rng = random.Random(7)
    corpus = [
        "https://a.com", "https://a.com/", "https://a.com/x",
        "https://a.com/x/", "https://a.com/x/y", "https://a.com/x/y/",
        "https://a.com/x?q=1", "https://a.com/x/y/?q=hello&p=2",
        "https://a.com/x/y/z/deep/", "https://a.com/a/b/c/d/e?k=v",
    ]
    for url in corpus:
        segments, trailing, query_len = _path_shape(url)
        for _ in range(20):
            path = _synthesise_path(rng, [(segments, trailing, query_len)])
            got_segments, got_trailing, got_query = _path_shape(
                "https://a.com" + path)
            assert (got_segments, got_trailing) == (segments, trailing), (
                f"shape {(segments, trailing, query_len)} synthesised to "
                f"{path!r} which extracts back as "
                f"{(got_segments, got_trailing, got_query)}")
            assert (got_query > 0) == (query_len > 0), (
                f"query presence changed: {path!r}")


def test_root_trailing_slash_round_trips():
    """The specific case that broke: `https://host/`."""
    path = _synthesise_path(random.Random(0), [(0, True, 0)])
    assert _path_shape("https://a.com" + path) == (0, True, 0)


def test_synthesised_query_never_exceeds_the_requested_length():
    rng = random.Random(5)
    for target in (3, 8, 12, 20, 40):
        for _ in range(30):
            path = _synthesise_path(rng, [(1, False, target)])
            query = path.split("?", 1)[1] if "?" in path else ""
            assert len(query) <= max(target, 3), (
                f"query {query!r} exceeds requested length {target}")


def test_synthesised_path_honours_trailing_slash():
    rng = random.Random(1)
    for _ in range(100):
        path = _synthesise_path(rng, [(2, True, 0)])
        assert path.startswith("/") and path.endswith("/")
        assert path.count("/") == 3  # leading + 2 segments + trailing


def test_synthesised_path_adds_a_query_when_the_shape_asks_for_one():
    rng = random.Random(2)
    paths = [_synthesise_path(rng, [(1, False, 12)]) for _ in range(50)]
    assert all("?" in p for p in paths)


def test_synthesised_path_omits_the_query_for_a_zero_length_shape():
    rng = random.Random(3)
    paths = [_synthesise_path(rng, [(2, False, 0)]) for _ in range(50)]
    assert all("?" not in p for p in paths)


def test_path_vocabulary_carries_no_phishing_keywords():
    """The negative class must not be seeded with phishing vocabulary.

    If it were, `has_suspicious_word` would lose its signal and legitimate rows
    would look malicious for the wrong reason.
    """
    joined = " ".join(PATH_WORDS).lower()
    for word in SUSPICIOUS_WORDS:
        assert word not in joined, f"{word!r} leaked into the path vocabulary"


def test_path_vocabulary_is_lowercase_and_url_safe():
    for word in PATH_WORDS:
        assert word == word.lower()
        assert " " not in word
        assert "?" not in word and "&" not in word


# --------------------------------------------------------------------------
# Single-feature separation
# --------------------------------------------------------------------------

def test_perfectly_separable_feature_scores_one():
    values = [0] * 50 + [1] * 50
    labels = [0] * 50 + [1] * 50
    assert _best_single_feature_accuracy(values, labels) == pytest.approx(1.0)


def test_constant_feature_scores_the_majority_rate():
    values = [0] * 50 + [0] * 50
    labels = [0] * 50 + [1] * 50
    assert _best_single_feature_accuracy(values, labels) == pytest.approx(0.5)


def test_uninformative_feature_scores_about_chance():
    rng = random.Random(0)
    values = [rng.random() for _ in range(400)]
    labels = [rng.randint(0, 1) for _ in range(400)]
    assert _best_single_feature_accuracy(values, labels) < 0.65


# --------------------------------------------------------------------------
# The shortcut detector
# --------------------------------------------------------------------------

def _frame(**overrides):
    """A minimal dataset: every feature constant except the ones overridden."""
    rows = 400
    data = {name: [0.0] * rows for name in FEATURE_NAMES}
    data["label"] = [0] * (rows // 2) + [1] * (rows // 2)
    for name, values in overrides.items():
        data[name] = values
    return pd.DataFrame(data)


def test_detector_flags_the_path_length_artifact():
    """The exact bug: legitimate rows all zero, phishing rows spread."""
    half = 200
    values = [0.0] * half + [float(i % 40) for i in range(half)]
    report = _shortcut_report(_frame(path_length=values))

    flagged = {f["feature"]: f for f in report}
    assert "path_length" in flagged, "the artifact must be detected"
    assert flagged["path_length"]["is_artifact_suspect"] is True
    assert flagged["path_length"]["constant_in_class"] == "legitimate"
    assert flagged["path_length"]["value_in_constant_class"] == 0.0


def test_detector_flags_a_constant_phishing_class_too():
    """The `has_https` shape, mirrored onto the other class."""
    half = 200
    values = [float(i % 2) for i in range(half)] + [0.0] * half
    report = _shortcut_report(_frame(has_https=values))

    flagged = {f["feature"]: f for f in report}
    assert "has_https" in flagged
    assert flagged["has_https"]["constant_in_class"] == "phishing"


def test_detector_does_not_flag_a_genuine_signal():
    """Overlapping distributions are a real signal, not an artifact.

    `num_subdomains` genuinely differs between the classes; that is the model
    working, not cheating. A high-separation feature may still be *reported*
    (that is useful visibility), but it must not be marked as an artifact.
    """
    half = 200
    rng = random.Random(0)
    values = ([rng.randint(0, 1) for _ in range(half)] +
              [rng.randint(1, 3) for _ in range(half)])
    report = _shortcut_report(_frame(num_subdomains=[float(v) for v in values]))

    flagged = {f["feature"]: f for f in report}
    if "num_subdomains" in flagged:
        assert flagged["num_subdomains"]["is_artifact_suspect"] is False
        assert flagged["num_subdomains"]["constant_in_class"] is None


def test_artifact_suspects_are_a_subset_of_reported_features():
    half = 200
    report = _shortcut_report(_frame(
        path_length=[0.0] * half + [float(i % 40) for i in range(half)],
        num_dots=[float(i % 5) for i in range(half)] +
                 [float(i % 7) for i in range(half)],
    ))
    suspects = [f for f in report if f["is_artifact_suspect"]]
    assert suspects, "path_length must be flagged"
    assert all(s in report for s in suspects)
    assert len(suspects) <= len(report)


def test_detector_ignores_weak_features():
    """A feature below the threshold must not appear at all."""
    half = 200
    rng = random.Random(1)
    values = ([rng.randint(0, 1) for _ in range(half)] +
              [rng.randint(0, 1) for _ in range(half)])
    report = _shortcut_report(_frame(path_length=[float(v) for v in values]))
    assert report == [] or all(
        f["single_feature_accuracy"] >= SHORTCUT_SEPARATION for f in report)


def test_detector_returns_empty_on_a_clean_dataset():
    """All-constant features carry no separation, so nothing is flagged."""
    assert _shortcut_report(_frame()) == []


def test_detector_reports_are_sorted_by_severity():
    half = 200
    report = _shortcut_report(_frame(
        path_length=[0.0] * half + [float(i % 40) for i in range(half)],
        num_slashes=[2.0] * half + [float(i % 9) for i in range(half)],
    ))
    accuracies = [f["single_feature_accuracy"] for f in report]
    assert accuracies == sorted(accuracies, reverse=True)


# --------------------------------------------------------------------------
# The built dataset must match the code that claims to have built it
#
# This exists because the mistake actually happened: the generation logic was
# changed (subdomain depth, path extensions) and the dataset was *not* rebuilt,
# so the model kept training on the old distribution while the code and the
# provenance disagreed. Nothing failed - the numbers just quietly described a
# dataset that no longer matched the source.
# --------------------------------------------------------------------------

PROVENANCE = os.path.join("data", "processed", "dataset_provenance.json")


@pytest.mark.skipif(not os.path.exists(PROVENANCE),
                    reason="dataset not built yet")
def test_provenance_records_the_current_generation_constants():
    import json

    from ml.build_dataset import (
        LEGIT_HTTPS_SHARE,
        LEGIT_SUBDOMAIN_DEPTH_WEIGHTS,
        SHORTCUT_SEPARATION,
    )

    with open(PROVENANCE, encoding="utf-8") as fh:
        provenance = json.load(fh)

    if provenance.get("mode") != "real":
        pytest.skip("synthetic build - generation constants differ")

    legit = provenance["legitimate"]
    assert legit["https_share"] == LEGIT_HTTPS_SHARE, (
        "LEGIT_HTTPS_SHARE changed since the dataset was built - "
        "rebuild with `python -m ml.build_dataset`")

    assert legit.get("subdomain_depth_weights") == {
        str(depth): weight for depth, weight in LEGIT_SUBDOMAIN_DEPTH_WEIGHTS
    }, ("subdomain depth weights changed since the dataset was built - "
        "rebuild with `python -m ml.build_dataset`")

    assert legit.get("path_shapes_matched") is True, (
        "the dataset was built without a phishing shape source, so "
        "path_length is a giveaway - rebuild")

    assert provenance["shortcut_check"]["threshold"] == SHORTCUT_SEPARATION


@pytest.mark.skipif(not os.path.exists(PROVENANCE),
                    reason="dataset not built yet")
def test_built_dataset_is_free_of_artifact_suspects():
    """The shipped dataset must pass the check that guards the model."""
    import json

    with open(PROVENANCE, encoding="utf-8") as fh:
        provenance = json.load(fh)

    check = provenance.get("shortcut_check") or {}
    assert check.get("artifact_suspects") == [], (
        "the built dataset contains a feature that is constant in one class")
    assert check.get("unexpected_coverage_gaps") == [], (
        "the built dataset has a value one class can never produce")
    assert check.get("clean") is True


@pytest.mark.skipif(not os.path.exists(PROVENANCE),
                    reason="dataset not built yet")
def test_every_coverage_gap_is_a_known_genuine_signal():
    """Class-exclusive values must be phishing tradecraft, not construction.

    The distinction matters: `is_ip == 1` absent from the legitimate class is
    the detector working. `path_length == 1` absent from the legitimate class
    was a bug. Anything not on the allow-list is treated as the latter.
    """
    import json

    from ml.build_dataset import EXPECTED_COVERAGE_GAPS

    with open(PROVENANCE, encoding="utf-8") as fh:
        provenance = json.load(fh)

    gaps = (provenance.get("shortcut_check") or {}).get("coverage_gaps") or []
    for gap in gaps:
        key = (gap["feature"], gap["missing_from"])
        assert key in EXPECTED_COVERAGE_GAPS, (
            f"unexplained coverage gap {key} - either it is a construction "
            f"artefact, or it belongs in EXPECTED_COVERAGE_GAPS with a reason")


# --------------------------------------------------------------------------
# U-11 / Problem 2 - the grouped split must never treat `domain` as a feature
# --------------------------------------------------------------------------

def test_U11_domain_is_not_a_model_feature():
    from ml.train import select_feature_names

    names = select_feature_names(
        ["url_length", "has_https", "domain", "label"])
    assert "domain" not in names
    assert "label" not in names
    assert "url_length" in names and "has_https" in names


def test_U11_real_feature_names_pickle_excludes_domain():
    """The shipped model's feature list must not contain `domain`."""
    import joblib

    path = os.path.join("ml", "models", "feature_names.pkl")
    if not os.path.exists(path):
        pytest.skip("model not trained yet")
    names = list(joblib.load(path))
    assert "domain" not in names
    assert "label" not in names


def test_leak_check_flags_a_leaky_feature_and_clears_a_clean_one():
    """The leak check's single-feature probe must separate the two cases."""
    from scripts.leak_check import _single_feature_accuracy

    half = 300
    y = pd.Series([0] * half + [1] * half)
    leaky = pd.Series([0.0] * half + [float(i % 7) for i in range(half)])
    rng = random.Random(0)
    clean = pd.Series([rng.random() for _ in range(2 * half)])

    assert _single_feature_accuracy(leaky, y) > 0.9
    assert _single_feature_accuracy(clean, y) < 0.65



