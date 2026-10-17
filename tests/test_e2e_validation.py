"""Sampling and statistics for the end-to-end validation script.

Two things in `scripts/e2e_validation.py` carry the weight of a claim and are
easy to get subtly wrong:

1. **The held-out guarantee.** The script asserts that the domains it browses
   were never used in training. That claim rests entirely on reproducing
   `ml/build_dataset.py`'s stride arithmetic, so it is tested directly.
2. **The confidence bound.** Reporting "0/40 false alarms" as a 0% rate would
   be the exact overclaiming this project spent effort removing, so the bound
   is tested against known values.

Neither test needs a browser, a model, or the network.
"""

from __future__ import annotations

import sys
import os

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.e2e_validation import (  # noqa: E402
    TRAIN_SAMPLES,
    _upper_bound,
    held_out_domains,
)


# --------------------------------------------------------------------------
# Confidence bound
# --------------------------------------------------------------------------

def test_zero_observations_uses_the_exact_formula():
    """0/n has a closed form: 1 - (1 - confidence) ** (1 / n)."""
    assert _upper_bound(0, 40) == pytest.approx(1 - 0.05 ** (1 / 40), abs=1e-9)
    assert _upper_bound(0, 40) == pytest.approx(0.0722, abs=5e-4)
    assert _upper_bound(0, 160) == pytest.approx(0.0185, abs=5e-4)


def test_more_samples_tighten_the_bound():
    bounds = [_upper_bound(0, n) for n in (10, 40, 160, 500)]
    assert bounds == sorted(bounds, reverse=True), "bound must shrink with n"
    assert bounds[-1] < 0.01


def test_zero_out_of_one_is_almost_uninformative():
    """The degenerate case: one sample proves nearly nothing."""
    assert _upper_bound(0, 1) == pytest.approx(0.95, abs=1e-9)


def test_bound_exceeds_the_point_estimate():
    """An upper bound below the observed rate would be incoherent."""
    for observed, n in ((1, 40), (2, 40), (5, 40), (10, 100)):
        assert _upper_bound(observed, n) > observed / n


def test_bound_is_monotonic_in_observations():
    """More observed failures cannot lower the upper bound."""
    bounds = [_upper_bound(k, 100) for k in range(0, 6)]
    assert bounds == sorted(bounds)


def test_empty_sample_returns_none():
    assert _upper_bound(0, 0) is None


def test_bound_stays_within_the_unit_interval():
    for observed, n in ((0, 5), (1, 2), (49, 50), (100, 100)):
        bound = _upper_bound(observed, n)
        assert bound is None or 0.0 <= bound <= 1.0


# --------------------------------------------------------------------------
# Held-out sampling
# --------------------------------------------------------------------------

def _write_ranked_list(path, n):
    """Write an n-row `rank,domain` CSV, matching the real file's shape."""
    with open(path, "w", encoding="utf-8") as fh:
        for i in range(n):
            fh.write(f"{i + 1},domain{i}.example\n")


def test_sampled_domains_are_never_training_rows(tmp_path):
    """The core guarantee: no sampled index may be a multiple of the stride."""
    total = TRAIN_SAMPLES * 4  # stride 4
    _write_ranked_list(tmp_path / "top-1m.csv", total)

    domains, provenance = held_out_domains(50, seed=1, raw_dir=str(tmp_path))
    assert len(domains) == 50
    assert provenance["training_stride"] == 4

    stride = provenance["training_stride"]
    for domain in domains:
        index = int(domain.removeprefix("domain").split(".")[0])
        assert index % stride != 0, f"{domain} (index {index}) is a training row"


def test_sampling_is_deterministic_for_a_seed(tmp_path):
    _write_ranked_list(tmp_path / "top-1m.csv", TRAIN_SAMPLES * 4)
    first, _ = held_out_domains(25, seed=7, raw_dir=str(tmp_path))
    second, _ = held_out_domains(25, seed=7, raw_dir=str(tmp_path))
    assert first == second


def test_different_seeds_give_different_samples(tmp_path):
    _write_ranked_list(tmp_path / "top-1m.csv", TRAIN_SAMPLES * 4)
    first, _ = held_out_domains(25, seed=1, raw_dir=str(tmp_path))
    second, _ = held_out_domains(25, seed=2, raw_dir=str(tmp_path))
    assert first != second


def test_samples_are_unique(tmp_path):
    _write_ranked_list(tmp_path / "top-1m.csv", TRAIN_SAMPLES * 4)
    domains, _ = held_out_domains(60, seed=3, raw_dir=str(tmp_path))
    assert len(set(domains)) == len(domains)


def test_a_list_too_small_to_hold_anything_out_is_rejected(tmp_path):
    """If the file is no bigger than the training run, there is no held-out set.

    Silently returning an empty sample would let the script "measure" a
    false-alarm rate over zero domains.
    """
    _write_ranked_list(tmp_path / "top-1m.csv", TRAIN_SAMPLES)
    with pytest.raises(SystemExit, match="no held-out set"):
        held_out_domains(10, seed=1, raw_dir=str(tmp_path))


def test_missing_source_file_is_reported(tmp_path):
    with pytest.raises(SystemExit, match="no ranked domain list"):
        held_out_domains(10, seed=1, raw_dir=str(tmp_path))


def test_empty_source_file_is_reported(tmp_path):
    (tmp_path / "top-1m.csv").write_text("", encoding="utf-8")
    with pytest.raises(SystemExit, match="no usable domains"):
        held_out_domains(10, seed=1, raw_dir=str(tmp_path))
