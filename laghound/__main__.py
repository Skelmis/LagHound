"""LagHound command-line interface (cyclopts)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Callable, Literal

from cyclopts import App, Parameter
from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
)

from laghound import reporting
from laghound.analysis import DiscoveryResult, ExploitResult
from laghound.discovery import run_discovery
from laghound.exploit import run_exploit
from laghound.timing import ProgressCallback, RateLimitError

app = App(
    name="laghound",
    help="Automate discovery & exploitation of time-based user enumeration.",
)
console = Console()


@Parameter(name="*")
@dataclass
class CommonOptions:
    """Options shared by every command (flattened to top-level flags)."""

    warmup: Annotated[
        int, Parameter(help="Warmup requests per user (discarded).", group="Sampling")
    ] = 1
    delay: Annotated[
        float,
        Parameter(
            name="--delay",
            alias="-d",
            help="Seconds between requests.",
            group="Sampling",
        ),
    ] = 5.0
    jitter: Annotated[
        float,
        Parameter(
            help="Randomise the delay by +/- this fraction (0 disables).",
            group="Sampling",
        ),
    ] = 0.1
    placeholder: Annotated[
        str,
        Parameter(
            help="String in the request to substitute with usernames.",
            group="Sampling",
        ),
    ] = "$USER"
    protocol: Annotated[
        str,
        Parameter(
            help="Scheme to use if the request file omits one.", group="Sampling"
        ),
    ] = "https"
    alpha: Annotated[
        float, Parameter(help="Significance level for the test.", group="Analysis")
    ] = 0.05
    min_delta_ms: Annotated[
        float,
        Parameter(
            name="--min-delta-ms",
            help="Smallest median gap (ms) treated as practically meaningful.",
            group="Analysis",
        ),
    ] = 35.0
    trim: Annotated[
        bool,
        Parameter(
            help="IQR outlier trimming (use --no-trim to disable).", group="Analysis"
        ),
    ] = True
    verify: Annotated[
        bool,
        Parameter(
            help="Verify TLS certs (off by default for test targets).",
            group="Connection",
        ),
    ] = False
    timeout: Annotated[
        float, Parameter(help="Per-request timeout in seconds.", group="Connection")
    ] = 30.0
    http2: Annotated[
        bool,
        Parameter(
            name="--http2",
            help="Use HTTP/2 (needs httpx2[http2]); off is better for timing.",
            group="Connection",
        ),
    ] = False
    rate_limit_abort: Annotated[
        int,
        Parameter(
            name="--rate-limit-abort",
            help="Stop after this many consecutive 429/503 responses (0 = never).",
            group="Connection",
        ),
    ] = 3
    json_report: Annotated[
        Path | None,
        Parameter(
            name="--json", help="Write a JSON report to this path.", group="Output"
        ),
    ] = None
    samples: Annotated[
        bool,
        Parameter(
            name="--samples",
            help="Include raw per-request samples in the JSON (--no-samples to omit).",
            group="Output",
        ),
    ] = True


def require_file(path: Path, flag: str) -> None:
    """Exit with a clear message if a required input file is missing."""

    if not path.exists():
        console.print(f"[red]error:[/red] {flag} path does not exist: {path}")
        raise SystemExit(2)


def estimate_seconds(
    users: int, requests_per_user: int, warmup: int, delay: float
) -> float:
    """Rough wall-clock estimate from the per-user request count and delay."""

    # One delay precedes every request in a run except the first.
    total_requests = users * (warmup + requests_per_user)
    return max(total_requests - 1, 0) * delay


def format_duration(seconds: float) -> str:
    """Render a duration as ``45s`` / ``3m 10s`` / ``1h 5m``."""

    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"

    minutes, secs = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {secs}s"

    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m {secs}s"


def sample_with_progress(
    total_requests: int, run: Callable[[ProgressCallback], object]
):
    """Run a collection with a single aggregate progress bar."""

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("sampling", total=total_requests)
        counter = {"done": 0}

        def cb(user: str, done: int, total: int) -> None:
            counter["done"] += 1
            progress.update(
                task, completed=counter["done"], description=f"sampling {user}"
            )

        return run(cb)


def emit_report(
    result: DiscoveryResult | ExploitResult,
    json_report: Path | None,
    mode: str,
    include_samples: bool,
) -> None:
    """Write the optional JSON report and note where it went."""

    if json_report is not None:
        reporting.write_json(
            result, json_report, mode=mode, include_samples=include_samples
        )
        console.print(f"[dim]JSON report written to {json_report}[/dim]")


@app.command
def discover(
    *,
    request: Annotated[
        Path,
        Parameter(
            name="--request",
            alias="-R",
            help="Raw HTTP request file containing the username placeholder.",
            group="Target",
        ),
    ],
    real: Annotated[
        list[str],
        Parameter(
            name="--real",
            alias="-r",
            help="A known real username on the target. Repeatable.",
            group="Target",
        ),
    ],
    fake: Annotated[
        list[str],
        Parameter(
            name="--fake",
            alias="-k",
            help="A known fake username on the target. Repeatable.",
            group="Target",
        ),
    ],
    requests: Annotated[
        int,
        Parameter(
            name="--requests",
            alias="-n",
            help="Measured requests per user.",
            group="Sampling",
        ),
    ] = 10,
    common: CommonOptions | None = None,
):
    """Determine whether the target leaks valid usernames through timing.

    Supply a raw HTTP request file with a placeholder (default ``$USER``) where
    the username goes, plus at least one known-real and one known-fake account.
    """

    opts = common or CommonOptions()
    require_file(request, "--request")
    reporting.print_banner(console, "Discovery")

    estimate = estimate_seconds(
        len(real) + len(fake), requests, opts.warmup, opts.delay
    )
    console.print(f"[dim]Estimated runtime: ~{format_duration(estimate)}[/dim]")

    total = (len(real) + len(fake)) * (opts.warmup + requests)

    try:
        result = sample_with_progress(
            total,
            lambda cb: run_discovery(
                request,
                real,
                fake,
                requests_count=requests,
                warmup=opts.warmup,
                delay_s=opts.delay,
                jitter=opts.jitter,
                placeholder=opts.placeholder,
                protocol=opts.protocol,
                alpha=opts.alpha,
                min_delta_ms=opts.min_delta_ms,
                verify=opts.verify,
                timeout=opts.timeout,
                http2=opts.http2,
                trim=opts.trim,
                rate_limit_abort=opts.rate_limit_abort,
                progress_cb=cb,
            ),
        )

    except RateLimitError as exc:
        console.print(f"[red]rate limited:[/red] {exc}")
        raise SystemExit(1)

    except ValueError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise SystemExit(1)

    reporting.render_discovery(console, result)
    emit_report(result, opts.json_report, "discovery", opts.samples)


@app.command
def exploit(
    *,
    request: Annotated[
        Path,
        Parameter(
            name="--request",
            alias="-R",
            help="Raw HTTP request file with the placeholder.",
            group="Target",
        ),
    ],
    wordlist: Annotated[
        Path | None,
        Parameter(
            name="--wordlist",
            alias="-w",
            help="File of unknown usernames to classify, one per line.",
            group="Target",
        ),
    ] = None,
    unknown: Annotated[
        list[str] | None,
        Parameter(
            name="--unknown",
            alias="-u",
            help="An unknown username to classify, inline. Repeatable.",
            group="Target",
        ),
    ] = None,
    real: Annotated[
        list[str] | None,
        Parameter(
            name="--real",
            alias="-r",
            help="A known real username (baseline). Repeatable. Optional: with "
            "none, --assume-direction is used instead of a learned threshold.",
            group="Target",
        ),
    ] = None,
    fake: Annotated[
        list[str] | None,
        Parameter(
            name="--fake",
            alias="-k",
            help="A known fake username (baseline). Repeatable. Optional: with "
            "none, random non-existent usernames are generated.",
            group="Target",
        ),
    ] = None,
    assume_direction: Annotated[
        Literal["valid-slower", "valid-faster"],
        Parameter(
            name="--assume-direction",
            help="Signal direction to assume when no --real baseline is given.",
            group="Analysis",
        ),
    ] = "valid-slower",
    requests: Annotated[
        int,
        Parameter(
            name="--requests",
            alias="-n",
            help="Requests per candidate.",
            group="Sampling",
        ),
    ] = 8,
    baseline_requests: Annotated[
        int,
        Parameter(
            name="--baseline-requests",
            help="Requests per known baseline user.",
            group="Sampling",
        ),
    ] = 10,
    common: CommonOptions | None = None,
):
    """Guess whether each unknown username is real against a timing baseline.

    Pass unknowns with --unknown (inline, repeatable) and/or --wordlist. Known
    accounts are optional: without --real the direction comes from
    --assume-direction and candidates are judged on significance alone; without
    --fake a random invalid baseline is generated. Run ``discover`` first with
    both to confirm the signal. Each unknown is sorted into likely-valid,
    likely-invalid or inconclusive.
    """

    opts = common or CommonOptions()
    require_file(request, "--request")

    # Candidates come from --unknown (inline) and/or --wordlist, deduped in order.
    candidates: list[str] = []
    for name in unknown or []:
        if name and name not in candidates:
            candidates.append(name)

    if wordlist is not None:
        require_file(wordlist, "--wordlist")
        for line in Path(wordlist).read_text().splitlines():
            name = line.strip()
            if name and not name.startswith("#") and name not in candidates:
                candidates.append(name)

    if not candidates:
        console.print(
            "[red]error:[/red] provide usernames via --unknown and/or --wordlist."
        )
        raise SystemExit(2)

    reporting.print_banner(console, "Exploitation")

    real = real or []
    fake = fake or []
    # No --fake means run_exploit generates 3 random fakes; count them so the
    # runtime estimate and progress total match what is actually sampled.
    baseline_users = len(real) + (len(fake) or 3)
    estimate = estimate_seconds(
        baseline_users, baseline_requests, opts.warmup, opts.delay
    )
    estimate += estimate_seconds(len(candidates), requests, opts.warmup, opts.delay)
    console.print(
        f"[dim]{len(candidates)} candidate(s); estimated runtime: "
        f"~{format_duration(estimate)}[/dim]"
    )

    total = baseline_users * (opts.warmup + baseline_requests)
    total += len(candidates) * (opts.warmup + requests)

    try:
        result = sample_with_progress(
            total,
            lambda cb: run_exploit(
                request,
                real,
                fake,
                candidates,
                assume_direction=assume_direction.replace("-", "_"),
                baseline_requests=baseline_requests,
                candidate_requests=requests,
                warmup=opts.warmup,
                delay_s=opts.delay,
                jitter=opts.jitter,
                placeholder=opts.placeholder,
                protocol=opts.protocol,
                alpha=opts.alpha,
                min_delta_ms=opts.min_delta_ms,
                verify=opts.verify,
                timeout=opts.timeout,
                http2=opts.http2,
                trim=opts.trim,
                rate_limit_abort=opts.rate_limit_abort,
                progress_cb=cb,
            ),
        )

    except RateLimitError as exc:
        console.print(f"[red]rate limited:[/red] {exc}")
        raise SystemExit(1)

    except ValueError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise SystemExit(1)

    reporting.render_exploit(console, result)
    emit_report(result, opts.json_report, "exploit", opts.samples)


if __name__ == "__main__":
    app()
