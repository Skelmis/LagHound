"""Statistical analysis for time-based user enumeration.

Free of HTTP/CLI concerns so it can be unit-tested on its own. Turns raw
per-user timing samples (milliseconds) into a defensible verdict.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field, asdict
from typing import Any, Literal

import numpy as np
from scipy import stats

Direction = Literal["valid_slower", "valid_faster", "none"]
Classification = Literal["likely-valid", "likely-invalid", "inconclusive"]


@dataclass
class Sample:
    """A single timing observation for one request."""

    user: str
    value_ms: float
    status: int | None = None
    ok: bool = True


@dataclass
class UserTiming:
    """Per-user median, so the operator can sanity-check a known account."""

    user: str
    label: str  # "real", "fake" or "candidate"
    n: int
    median_ms: float


@dataclass
class PoolStats:
    """Robust summary statistics for a pool of samples."""

    n: int
    n_trimmed_away: int
    median_ms: float
    mean_ms: float
    stdev_ms: float
    p25_ms: float
    p75_ms: float
    p95_ms: float
    min_ms: float
    max_ms: float

    @classmethod
    def from_values(cls, values_ms: list[float], trim: bool = True) -> "PoolStats":
        raw = clean_array(values_ms)
        if raw.size == 0:
            raise ValueError("Cannot summarise an empty sample pool.")

        kept = trim_outliers(raw) if trim else raw

        return cls(
            n=int(raw.size),
            n_trimmed_away=int(raw.size - kept.size),
            median_ms=float(np.median(kept)),
            mean_ms=float(kept.mean()),
            stdev_ms=float(kept.std(ddof=1)) if kept.size > 1 else 0.0,
            p25_ms=float(np.percentile(kept, 25)),
            p75_ms=float(np.percentile(kept, 75)),
            p95_ms=float(np.percentile(kept, 95)),
            min_ms=float(kept.min()),
            max_ms=float(kept.max()),
        )


@dataclass
class DiscoveryResult:
    """Outcome of a discovery run: is timing-based enumeration present?"""

    real: PoolStats
    fake: PoolStats
    p_value: float
    u_statistic: float
    cliffs_delta: float
    median_delta_ms: float  # real - fake
    direction: Direction
    enumeration_likely: bool
    confidence: str
    alpha: float
    min_delta_ms: float
    warnings: list[str] = field(default_factory=list)
    samples: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    per_user: list["UserTiming"] = field(default_factory=list)
    status_counts: dict[int, int] = field(default_factory=dict)
    target_url: str = ""
    config: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CandidateVerdict:
    """Per-candidate classification produced by exploit mode."""

    user: str
    n: int
    median_ms: float
    classification: Classification
    p_value: float
    confidence: str


@dataclass
class ExploitResult:
    """Outcome of an exploit run: how each candidate was classified."""

    threshold_ms: float
    direction: Direction
    real_median_ms: float
    fake_median_ms: float
    candidates: list[CandidateVerdict]
    alpha: float
    warnings: list[str] = field(default_factory=list)
    samples: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    baseline_per_user: list["UserTiming"] = field(default_factory=list)
    status_counts: dict[int, int] = field(default_factory=dict)
    target_url: str = ""
    config: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def clean_array(values_ms: list[float]) -> np.ndarray:
    """A float array of the values with NaNs removed."""

    raw = np.asarray(values_ms, dtype=float)
    return raw[~np.isnan(raw)]


def trim_outliers(values: np.ndarray) -> np.ndarray:
    """Drop points outside the 1.5*IQR Tukey fence; keep small pools intact."""

    if values.size < 8:
        # The fence is unstable on tiny pools, so leave them alone.
        return values

    q1, q3 = np.percentile(values, [25, 75])
    iqr = q3 - q1
    if iqr == 0:
        return values

    low, high = q1 - 1.5 * iqr, q3 + 1.5 * iqr
    kept = values[(values >= low) & (values <= high)]

    if not kept.size:
        # Never trim everything away.
        return values

    return kept


def trimmed_values(values_ms: list[float], trim: bool = True) -> list[float]:
    """The values the summary and the test both run on (trimmed if enabled)."""

    raw = clean_array(values_ms)
    kept = trim_outliers(raw) if trim else raw
    return kept.tolist()


def cliffs_delta(a: list[float], b: list[float]) -> float:
    """Cliff's delta in [-1, 1]; positive means a tends to exceed b."""

    arr_a = np.asarray(a, dtype=float)[:, None]
    arr_b = np.asarray(b, dtype=float)[None, :]
    greater = int(np.sum(arr_a > arr_b))
    less = int(np.sum(arr_a < arr_b))
    total = arr_a.shape[0] * arr_b.shape[1]
    if total == 0:
        return 0.0

    return (greater - less) / total


def delta_magnitude(delta: float) -> str:
    """Romano et al. thresholds for Cliff's delta."""

    d = abs(delta)
    if d < 0.147:
        return "negligible"

    if d < 0.33:
        return "small"

    if d < 0.474:
        return "medium"

    return "large"


def confidence_label(p_value: float, delta: float) -> str:
    """Blend statistical significance with practical effect size."""

    if math.isnan(p_value):
        return "indeterminate"

    magnitude = delta_magnitude(delta)
    if p_value < 0.001 and magnitude in ("medium", "large"):
        return "very high"

    if p_value < 0.01 and magnitude != "negligible":
        return "high"

    if p_value < 0.05 and magnitude != "negligible":
        return "moderate"

    if p_value < 0.05:
        return "low (significant but tiny effect)"

    return "none"


def analyse_discovery(
    real_samples: list[Sample],
    fake_samples: list[Sample],
    *,
    alpha: float = 0.05,
    min_delta_ms: float = 35.0,
    trim: bool = True,
    warnings: list[str] | None = None,
) -> DiscoveryResult:
    """Decide whether valid and invalid users are distinguishable by timing.

    The test treats every request as an independent sample. Repeated requests
    to the same user are correlated, so with few distinct users the p-value and
    confidence are optimistic; a warning flags that case.
    """

    warnings = list(warnings or [])

    real_values = [
        s.value_ms for s in real_samples if s.ok and not math.isnan(s.value_ms)
    ]
    fake_values = [
        s.value_ms for s in fake_samples if s.ok and not math.isnan(s.value_ms)
    ]

    if not real_values or not fake_values:
        raise ValueError(
            "Need at least one usable sample for both real and fake users."
        )

    if len(real_values) < 5 or len(fake_values) < 5:
        warnings.append(
            "Fewer than 5 usable samples in a pool; the significance test is "
            "weak. Raise --requests and/or supply more known users."
        )

    real_user_n = len({s.user for s in real_samples if s.ok})
    fake_user_n = len({s.user for s in fake_samples if s.ok})
    if real_user_n < 3 or fake_user_n < 3:
        # The test counts each request as independent, so repeated requests to
        # one user inflate significance; few users means an optimistic p-value.
        warnings.append(
            "Fewer than 3 distinct known users in a pool; the test treats "
            "repeated requests to one user as independent, so the p-value and "
            "confidence are optimistic. Confirm against more known accounts."
        )

    real_stats = PoolStats.from_values(real_values, trim=trim)
    fake_stats = PoolStats.from_values(fake_values, trim=trim)

    # Run the test and effect size on the same kept values the medians come
    # from, so trimming is applied consistently and --no-trim has real effect.
    real_kept = trimmed_values(real_values, trim)
    fake_kept = trimmed_values(fake_values, trim)

    median_delta = real_stats.median_ms - fake_stats.median_ms
    delta = cliffs_delta(real_kept, fake_kept)

    try:
        u_stat, p_value = stats.mannwhitneyu(
            real_kept, fake_kept, alternative="two-sided"
        )
        u_stat, p_value = float(u_stat), float(p_value)

    except ValueError:
        # Raised when every value is identical across both pools.
        u_stat, p_value = float("nan"), 1.0
        warnings.append("Mann-Whitney U could not be computed (no variance).")

    if median_delta > 0:
        direction: Direction = "valid_slower"

    elif median_delta < 0:
        direction = "valid_faster"

    else:
        direction = "none"

    significant = (not math.isnan(p_value)) and p_value < alpha
    practically_meaningful = abs(median_delta) >= min_delta_ms
    enumeration_likely = significant and practically_meaningful and direction != "none"

    if significant and not practically_meaningful:
        warnings.append(
            f"Difference is statistically significant but only "
            f"{abs(median_delta):.1f} ms (below the {min_delta_ms:.0f} ms "
            f"practical threshold); treat as noise unless you can tighten the "
            f"measurement."
        )

    return DiscoveryResult(
        real=real_stats,
        fake=fake_stats,
        p_value=p_value,
        u_statistic=u_stat,
        cliffs_delta=delta,
        median_delta_ms=median_delta,
        direction=direction,
        enumeration_likely=enumeration_likely,
        confidence=confidence_label(p_value, delta),
        alpha=alpha,
        min_delta_ms=min_delta_ms,
        warnings=warnings,
    )


def classify_candidate(
    candidate_samples: list[Sample],
    fake_baseline: list[Sample],
    *,
    user: str,
    threshold_ms: float | None,
    direction: Direction,
    alpha: float = 0.05,
    trim: bool = True,
) -> CandidateVerdict:
    """Classify one candidate against the discovered baseline and threshold.

    ``threshold_ms=None`` means there is no known-real anchor (midpoint),
    so the call rests on the one-sided test versus the fake pool alone.
    """

    values = [
        s.value_ms for s in candidate_samples if s.ok and not math.isnan(s.value_ms)
    ]
    fake_values = [
        s.value_ms for s in fake_baseline if s.ok and not math.isnan(s.value_ms)
    ]

    if not values:
        return CandidateVerdict(
            user, 0, float("nan"), "inconclusive", float("nan"), "none"
        )

    pool = PoolStats.from_values(values, trim=trim)
    median = pool.median_ms
    cand_kept = trimmed_values(values, trim)
    fake_kept = trimmed_values(fake_values, trim)

    if direction == "valid_slower":
        alt = "greater"
        above_threshold = threshold_ms is None or median >= threshold_ms

    elif direction == "valid_faster":
        alt = "less"
        above_threshold = threshold_ms is None or median <= threshold_ms

    else:
        return CandidateVerdict(
            user, pool.n, median, "inconclusive", float("nan"), "none"
        )

    try:
        _, p_value = stats.mannwhitneyu(cand_kept, fake_kept, alternative=alt)
        p_value = float(p_value)

    except ValueError:
        p_value = 1.0

    significant = p_value < alpha
    if threshold_ms is None:
        # No real anchor, so no midpoint to cross: the one-sided test versus
        # the fake pool is the whole call. Weaker, so more false positives.
        classification: Classification = (
            "likely-valid" if significant else "likely-invalid"
        )

    # With an anchor, both signals must agree for a confident call; a
    # disagreement (significant but below the threshold, or above it but not
    # significant) is reported inconclusive rather than forced either way.
    elif significant and above_threshold:
        classification = "likely-valid"

    elif not significant and not above_threshold:
        classification = "likely-invalid"

    else:
        classification = "inconclusive"

    delta_vs_fake = cliffs_delta(cand_kept, fake_kept)
    return CandidateVerdict(
        user=user,
        n=pool.n,
        median_ms=median,
        classification=classification,
        p_value=p_value,
        confidence=confidence_label(p_value, delta_vs_fake),
    )


def decision_threshold(real_median_ms: float, fake_median_ms: float) -> float:
    """Midpoint between the known-valid and known-invalid medians."""

    return (real_median_ms + fake_median_ms) / 2.0
