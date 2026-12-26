"""Pure statistical tests — no I/O, only scipy/numpy."""

import numpy as np
import pytest

from laghound.analysis import (
    Sample,
    PoolStats,
    analyse_discovery,
    classify_candidate,
    cliffs_delta,
    decision_threshold,
    trim_outliers,
)


def _samples(user, values):
    return [Sample(user, float(v)) for v in values]


def _normal(user, mean, *, n=15, sd=5.0, seed=0):
    rng = np.random.default_rng(seed)
    return _samples(user, rng.normal(mean, sd, n).clip(1.0))


def test_poolstats_trims_single_outlier():
    stats = PoolStats.from_values([75, 76, 74, 75, 77, 76, 75, 74, 5000])
    assert stats.n == 9
    assert stats.n_trimmed_away == 1
    assert stats.mean_ms < 100
    assert not hasattr(stats, "trimmed_mean_ms")


def test_poolstats_no_trim_keeps_outlier():
    stats = PoolStats.from_values([75, 76, 74, 75, 77, 76, 75, 74, 5000], trim=False)
    assert stats.n_trimmed_away == 0
    assert stats.mean_ms > 500


def test_poolstats_small_pool_not_trimmed():
    stats = PoolStats.from_values([1, 2, 3, 1000])
    assert stats.n_trimmed_away == 0


def test_poolstats_empty_raises():
    with pytest.raises(ValueError):
        PoolStats.from_values([])


def test_trim_outliers_zero_iqr_is_noop():
    arr = np.array([5.0] * 12)
    assert trim_outliers(arr).size == 12


def test_cliffs_delta_bounds():
    assert cliffs_delta([10, 11, 12], [1, 2, 3]) == 1.0
    assert cliffs_delta([1, 2, 3], [10, 11, 12]) == -1.0
    assert abs(cliffs_delta([1, 2, 3, 4], [1, 2, 3, 4])) < 1e-9


def test_analyse_detects_clear_signal():
    result = analyse_discovery(_normal("r", 140, seed=1), _normal("f", 70, seed=2))
    assert result.enumeration_likely
    assert result.direction == "valid_slower"
    assert result.p_value < 0.05


def test_analyse_null_case():
    result = analyse_discovery(_normal("a", 80, seed=3), _normal("b", 80, seed=4))
    assert not result.enumeration_likely


def test_analyse_significant_but_tiny_is_not_exploitable():
    result = analyse_discovery(
        _normal("a", 90, n=40, seed=5), _normal("b", 80, n=40, seed=6)
    )
    assert not result.enumeration_likely
    assert any("practical" in w for w in result.warnings)


def test_trim_changes_the_test():
    real = _samples("r", list(np.random.default_rng(7).normal(70, 4, 14)) + [700.0])
    fake = _samples("f", np.random.default_rng(8).normal(69, 4, 15))
    trimmed = analyse_discovery(real, fake, trim=True).p_value
    untrimmed = analyse_discovery(real, fake, trim=False).p_value
    assert trimmed != untrimmed


def test_classify_valid_and_invalid():
    fake = _normal("f", 70, seed=9)
    valid = classify_candidate(
        _normal("c", 140, seed=10), fake, user="c",
        threshold_ms=105.0, direction="valid_slower",
    )
    invalid = classify_candidate(
        _normal("d", 70, seed=11), fake, user="d",
        threshold_ms=105.0, direction="valid_slower",
    )
    assert valid.classification == "likely-valid"
    assert invalid.classification == "likely-invalid"


def test_classify_borderline_is_inconclusive():
    fake = _normal("f", 70, seed=12)
    # Significantly slower than fake, but below the (high) threshold.
    verdict = classify_candidate(
        _normal("c", 100, seed=13), fake, user="c",
        threshold_ms=130.0, direction="valid_slower",
    )
    assert verdict.classification == "inconclusive"


def test_classify_valid_faster_direction():
    # Mirror of the slower case: valid users are faster, so below the threshold
    # and significantly less than the fake pool reads likely-valid.
    fake = _normal("f", 70, seed=15)
    valid = classify_candidate(
        _normal("c", 30, seed=16), fake, user="c",
        threshold_ms=50.0, direction="valid_faster",
    )
    invalid = classify_candidate(
        _normal("d", 70, seed=17), fake, user="d",
        threshold_ms=50.0, direction="valid_faster",
    )
    assert valid.classification == "likely-valid"
    assert invalid.classification == "likely-invalid"


def test_analyse_no_variance_is_handled():
    # Identical values make Mann-Whitney U undefined; scipy returns NaN here,
    # so the verdict stays unlikely and confidence is indeterminate.
    result = analyse_discovery(_samples("r", [5.0] * 6), _samples("f", [5.0] * 6))
    assert np.isnan(result.p_value)
    assert not result.enumeration_likely
    assert result.confidence == "indeterminate"


def test_classify_empty_is_inconclusive_by_name():
    verdict = classify_candidate(
        [], _normal("f", 70, seed=14), user="ghost",
        threshold_ms=105.0, direction="valid_slower",
    )
    assert verdict.classification == "inconclusive"
    assert verdict.user == "ghost"


def test_decision_threshold_is_midpoint():
    assert decision_threshold(140.0, 60.0) == 100.0


def _multi_user(prefix, mean, seed, users=3, n=5):
    out = []
    for i in range(users):
        rng = np.random.default_rng(seed + i)
        out += [Sample(f"{prefix}{i}", float(v)) for v in rng.normal(mean, 5, n).clip(1)]

    return out


def test_few_users_warns_about_pseudoreplication():
    # Each _normal pool is one distinct user, so the warning must fire.
    result = analyse_discovery(_normal("r", 140, seed=1), _normal("f", 70, seed=2))
    assert any("distinct known users" in w for w in result.warnings)


def test_enough_users_no_pseudoreplication_warning():
    result = analyse_discovery(_multi_user("r", 140, 10), _multi_user("f", 70, 20))
    assert not any("distinct known users" in w for w in result.warnings)
