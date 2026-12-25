"""Discovery: decide whether a target leaks valid usernames via timing.

Also holds the collection/analysis helpers shared with :mod:`laghound.exploit`.
"""

from __future__ import annotations

import math
import statistics
from pathlib import Path
from typing import Sequence

from laghound import collector
from laghound.analysis import (
    DiscoveryResult,
    Sample,
    UserTiming,
    analyse_discovery,
)
from laghound.collector import ParsedRequest
from laghound.timing import ProgressCallback, make_client


def samples_to_json(
    samples_by_user: dict[str, list[Sample]],
) -> dict[str, list[dict]]:
    """Flatten per-user samples into JSON-friendly dicts for the report."""

    return {
        user: [
            {"value_ms": s.value_ms, "status": s.status, "ok": s.ok}
            for s in samples
        ]
        for user, samples in samples_by_user.items()
    }


def labels_for(
    real_users: Sequence[str], fake_users: Sequence[str]
) -> dict[str, str]:
    """Map each known username to its role."""

    return {
        **{u: "real" for u in real_users},
        **{u: "fake" for u in fake_users},
    }


def user_summaries(
    samples_by_user: dict[str, list[Sample]],
    labels: dict[str, str],
) -> list[UserTiming]:
    """Per-user median of usable samples, for sanity-checking known accounts."""

    summaries: list[UserTiming] = []
    for user, samples in samples_by_user.items():
        usable = [
            s.value_ms
            for s in samples
            if s.ok
            and not math.isnan(s.value_ms)
            and not collector.is_contaminating(s.status)
        ]

        if usable:
            median = float(statistics.median(usable))

        else:
            median = float("nan")

        summaries.append(UserTiming(user, labels.get(user, "?"), len(usable), median))

    return summaries


def pool_samples(
    samples_by_user: dict[str, list[Sample]], users: Sequence[str]
) -> list[Sample]:
    """Gather samples for a set of users, dropping throttle/error responses."""

    return [
        s
        for user in users
        for s in samples_by_user.get(user, [])
        if not collector.is_contaminating(s.status)
    ]


def status_warnings(counts: dict[int, int]) -> list[str]:
    """Warn about throttle/error responses that were excluded from timing."""

    contaminating = {
        code: n for code, n in counts.items() if collector.is_contaminating(code)
    }
    if not contaminating:
        return []

    detail = ", ".join(f"{n}x{code}" for code, n in sorted(contaminating.items()))
    return [
        f"Saw throttle/error responses ({detail}); these were excluded from "
        f"timing. If there are many, raise --delay or lower --requests."
    ]


def collection_warnings(
    all_samples: list[Sample], counts: dict[int, int]
) -> list[str]:
    """All warnings derived from a batch of collected samples."""

    warnings = status_warnings(counts)

    failed = sum(1 for s in all_samples if not s.ok)
    if failed:
        warnings.append(f"{failed} request(s) failed and were excluded.")

    return warnings


def collect_pools(
    client,
    parsed: ParsedRequest,
    real_users: Sequence[str],
    fake_users: Sequence[str],
    **collect_opts,
) -> tuple[dict[str, list[Sample]], list[Sample], list[Sample], dict[int, int]]:
    """Sample the known users and split them into clean real/fake pools."""

    known = list(real_users) + list(fake_users)
    per_user = collector.collect(client, parsed, known, **collect_opts)
    real_samples = pool_samples(per_user, real_users)
    fake_samples = pool_samples(per_user, fake_users)

    all_samples = [s for samples in per_user.values() for s in samples]
    counts = collector.status_counts(all_samples)

    return per_user, real_samples, fake_samples, counts


def base_config(
    request_file: Path,
    *,
    warmup: int,
    delay_s: float,
    jitter: float,
    protocol: str,
    verify: bool,
    http2: bool,
    trim: bool,
    real_users: Sequence[str],
    fake_users: Sequence[str],
) -> dict:
    """The run settings common to both modes, for the JSON report."""

    return {
        "request_file": str(request_file),
        "warmup": warmup,
        "delay_s": delay_s,
        "jitter": jitter,
        "protocol": protocol,
        "verify": verify,
        "http2": http2,
        "trim": trim,
        "real_users": list(real_users),
        "fake_users": list(fake_users),
    }


def run_discovery(
    request_file: Path,
    real_users: Sequence[str],
    fake_users: Sequence[str],
    *,
    requests_count: int = 10,
    warmup: int = 1,
    delay_s: float = 5.0,
    jitter: float = 0.1,
    placeholder: str = "$USER",
    protocol: str = "https",
    alpha: float = 0.05,
    min_delta_ms: float = 35.0,
    verify: bool = False,
    timeout: float = 30.0,
    http2: bool = False,
    trim: bool = True,
    rate_limit_abort: int = 3,
    progress_cb: ProgressCallback | None = None,
) -> DiscoveryResult:
    """Collect timing for known real/fake users and analyse the difference."""

    parsed = collector.parse_request_file(
        request_file, placeholder=placeholder, protocol=protocol
    )

    with make_client(verify=verify, timeout=timeout, http2=http2) as client:
        per_user, real_samples, fake_samples, counts = collect_pools(
            client,
            parsed,
            real_users,
            fake_users,
            requests_count=requests_count,
            warmup=warmup,
            delay_s=delay_s,
            jitter=jitter,
            rate_limit_abort=rate_limit_abort,
            progress_cb=progress_cb,
        )

    all_samples = [s for samples in per_user.values() for s in samples]
    warnings = collection_warnings(all_samples, counts)

    result = analyse_discovery(
        real_samples,
        fake_samples,
        alpha=alpha,
        min_delta_ms=min_delta_ms,
        trim=trim,
        warnings=warnings,
    )
    result.samples = samples_to_json(per_user)
    result.per_user = user_summaries(per_user, labels_for(real_users, fake_users))
    result.status_counts = counts
    result.target_url = parsed.url
    result.config = base_config(
        request_file,
        warmup=warmup,
        delay_s=delay_s,
        jitter=jitter,
        protocol=protocol,
        verify=verify,
        http2=http2,
        trim=trim,
        real_users=real_users,
        fake_users=fake_users,
    ) | {"requests_count": requests_count}

    return result
