"""HTTP timing primitives built on httpx2.

Kept free of ``idox`` so the measurement logic can be run against a local
server in tests. Request construction lives in :mod:`laghound.collector`.
"""

from __future__ import annotations

import random
import time
from typing import Any, Callable

import httpx2

from laghound.analysis import Sample

# Statuses that mean "throttled/overloaded", not a normal login response.
RATE_LIMIT_STATUSES = frozenset({429, 503})

# Called as progress_cb(user, done, total) after each request.
ProgressCallback = Callable[[str, int, int], None]


class RateLimitError(RuntimeError):
    """Raised when the target appears to be rate limiting us."""


def make_client(
    *,
    verify: bool = False,
    timeout: float = 30.0,
    http2: bool = False,
) -> httpx2.Client:
    """A client tuned for timing: no redirects, HTTP/1.1, keep-alive reuse."""

    try:
        return httpx2.Client(
            verify=verify,
            timeout=timeout,
            http2=http2,
            follow_redirects=False,
        )

    except ImportError as exc:
        # http2=True needs the optional h2 package.
        raise ValueError(
            "HTTP/2 was requested but the 'h2' package isn't installed. "
            "Install httpx2[http2] or drop --http2."
        ) from exc


def measure_once(
    client: httpx2.Client,
    request_kwargs: dict[str, Any],
    *,
    user: str,
) -> Sample:
    """Issue one request and return a Sample; failures become an un-ok Sample."""

    try:
        response = client.request(**request_kwargs)

    except httpx2.HTTPError:
        # A single flaky request must not abort the whole run.
        return Sample(user=user, value_ms=float("nan"), status=None, ok=False)

    return Sample(
        user=user,
        value_ms=response.elapsed.total_seconds() * 1000.0,
        status=response.status_code,
        ok=True,
    )


def collect_interleaved(
    client: httpx2.Client,
    jobs: list[tuple[str, dict[str, Any]]],
    *,
    requests_count: int,
    warmup: int = 1,
    delay_s: float = 5.0,
    jitter: float = 0.1,
    rate_limit_abort: int = 3,
    progress_cb: ProgressCallback | None = None,
) -> dict[str, list[Sample]]:
    """Round-robin sampling across users so slow drift hits every pool equally.

    Each round issues one request per user in turn, so a user's samples are
    spread across the whole run rather than bunched together. ``warmup`` leading
    rounds are discarded; requests are spaced by ``delay_s`` (± ``jitter``
    fraction). Aborts with RateLimitError after ``rate_limit_abort`` consecutive
    429/503 responses (0 disables the abort).
    """

    samples: dict[str, list[Sample]] = {user: [] for user, _ in jobs}
    total_rounds = warmup + requests_count
    consecutive_limited = 0
    first = True

    for round_index in range(total_rounds):
        for user, request_kwargs in jobs:
            if not first and delay_s > 0:
                # Jitter the cadence so it can't alias with periodic server work.
                factor = 1.0 + random.uniform(-jitter, jitter) if jitter else 1.0
                time.sleep(delay_s * factor)

            first = False
            sample = measure_once(client, request_kwargs, user=user)

            if round_index >= warmup:
                samples[user].append(sample)

            if sample.status in RATE_LIMIT_STATUSES:
                consecutive_limited += 1
                if rate_limit_abort and consecutive_limited >= rate_limit_abort:
                    raise RateLimitError(
                        f"Aborted after {consecutive_limited} consecutive "
                        f"rate-limited responses (status {sample.status}). "
                        f"Raise --delay or lower --requests."
                    )

            else:
                consecutive_limited = 0

            if progress_cb is not None:
                progress_cb(user, round_index + 1, total_rounds)

    return samples
