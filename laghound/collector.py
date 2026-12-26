"""Turn a raw HTTP request file into per-user, per-request timing samples.

Request parsing and the injection-point model come from ``idox``; this module
substitutes each username and drives :mod:`laghound.timing`.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import idox
from idox.idox import InjectionPoint

from laghound import timing
from laghound.analysis import Sample
from laghound.timing import ProgressCallback


@dataclass
class ParsedRequest:
    """A parsed request plus where the username placeholder was found."""

    method: str
    url: str
    headers: dict[str, Any]
    cookies: dict[str, Any]
    body: Any  # str | bytes | dict | None
    injection_point: InjectionPoint
    placeholder: str


def inject_placeholder(value: Any, placeholder: str, user: str) -> Any:
    """Recursively replace the placeholder in strings, dicts and lists."""

    if isinstance(value, str):
        return value.replace(placeholder, user)

    if isinstance(value, bytes):
        return value.replace(placeholder.encode(), user.encode())

    if isinstance(value, dict):
        return {
            inject_placeholder(k, placeholder, user): inject_placeholder(
                v, placeholder, user
            )
            for k, v in value.items()
        }

    if isinstance(value, (list, tuple)):
        return type(value)(inject_placeholder(v, placeholder, user) for v in value)

    return value


def parse_request_file(
    request_file: Path,
    *,
    placeholder: str = "$USER",
    protocol: str = "https",
) -> ParsedRequest:
    """Read a raw HTTP request file and locate the injection point."""

    file_data = Path(request_file).read_text()
    base = idox.Idox.split_request(file_data)

    if placeholder in base.url:
        injection_point = InjectionPoint.URL

    elif placeholder in str(base.cookies):
        # idox leaves the Cookie header in headers too, so check cookies first
        # or a cookie placeholder is mistaken for a header one and lost.
        injection_point = InjectionPoint.COOKIES

    elif placeholder in str(base.headers):
        injection_point = InjectionPoint.HEADERS

    elif base.body and placeholder in str(base.body):
        injection_point = InjectionPoint.BODY

    else:
        raise ValueError(
            f"Could not find the placeholder {placeholder!r} anywhere in the "
            f"request (URL, headers, cookies or body). Check the request file."
        )

    headers = dict(base.headers)
    # Let httpx2 recompute the length after the username is substituted.
    headers.pop("Content-Length", None)
    headers.pop("content-length", None)

    cookies = dict(base.cookies) if base.cookies else {}
    if cookies:
        # idox hands cookies back separately; drop the raw header so the two
        # don't both get sent.
        headers.pop("Cookie", None)
        headers.pop("cookie", None)

    url = base.url
    if not url.startswith(("http://", "https://")):
        # A bare host like "httpbin.org" has no scheme even though it starts
        # with "http", so match the scheme separators, not the prefix.
        url = f"{protocol}://{url}"

    body = base.body
    if isinstance(body, str):
        # Editors end files with a newline that isn't part of the real body.
        body = body.removesuffix("\n")

    return ParsedRequest(
        method=base.method,
        url=url,
        headers=headers,
        cookies=cookies,
        body=body,
        injection_point=injection_point,
        placeholder=placeholder,
    )


def build_request_kwargs(parsed: ParsedRequest, user: str) -> dict[str, Any]:
    """Produce the httpx2 request kwargs for a single username."""

    placeholder = parsed.placeholder
    url = parsed.url
    headers = parsed.headers
    cookies = parsed.cookies

    if parsed.injection_point is InjectionPoint.URL:
        url = url.replace(placeholder, user)

    elif parsed.injection_point is InjectionPoint.HEADERS:
        headers = inject_placeholder(headers, placeholder, user)

    elif parsed.injection_point is InjectionPoint.COOKIES:
        cookies = inject_placeholder(cookies, placeholder, user)

    content: Any = None
    json_body: Any = None

    if parsed.body:
        if isinstance(parsed.body, dict):
            body = parsed.body
            if parsed.injection_point is InjectionPoint.BODY:
                body = inject_placeholder(body, placeholder, user)

            json_body = body

        else:
            body = parsed.body
            if parsed.injection_point is InjectionPoint.BODY:
                body = inject_placeholder(body, placeholder, user)

            content = body

    kwargs: dict[str, Any] = {
        "method": parsed.method,
        "url": url,
        "headers": headers,
        "cookies": cookies,
    }

    if json_body is not None:
        # Exactly one body form, so httpx2 sets the right encoding.
        kwargs["json"] = json_body

    else:
        kwargs["content"] = content

    return kwargs


def collect(
    client,
    parsed: ParsedRequest,
    users: list[str],
    *,
    requests_count: int,
    warmup: int = 1,
    delay_s: float = 5.0,
    jitter: float = 0.1,
    rate_limit_abort: int = 3,
    progress_cb: ProgressCallback | None = None,
) -> dict[str, list[Sample]]:
    """Build each user's request once, then sample them round-robin."""

    jobs = [(user, build_request_kwargs(parsed, user)) for user in users]
    return timing.collect_interleaved(
        client,
        jobs,
        requests_count=requests_count,
        warmup=warmup,
        delay_s=delay_s,
        jitter=jitter,
        rate_limit_abort=rate_limit_abort,
        progress_cb=progress_cb,
    )


def is_contaminating(status: int | None) -> bool:
    """True for throttle/overload/error responses that skew timing."""

    if status is None:
        return False

    return status in timing.RATE_LIMIT_STATUSES or status >= 500


def status_counts(samples: list[Sample]) -> dict[int, int]:
    """Count responses by HTTP status (failed requests have no status)."""

    counts: dict[int, int] = {}
    for sample in samples:
        if sample.status is None:
            continue

        counts[sample.status] = counts.get(sample.status, 0) + 1

    return counts
