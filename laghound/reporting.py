"""Terminal and JSON rendering of discovery/exploit results."""

from __future__ import annotations

import json
import math
import shlex
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from laghound import __version__
from laghound.analysis import DiscoveryResult, ExploitResult, UserTiming

CLASS_STYLE = {
    "likely-valid": "bold green",
    "likely-invalid": "dim",
    "inconclusive": "yellow",
}


def direction_phrase(direction: str, delta_ms: float) -> str:
    """Human phrasing of the timing signal's direction and size."""

    magnitude = f"{abs(delta_ms):.1f} ms"
    if direction == "valid_slower":
        return f"valid users respond [bold]slower[/bold] (~{magnitude})"

    if direction == "valid_faster":
        return f"valid users respond [bold]faster[/bold] (~{magnitude})"

    return "no directional difference"


def suggested_exploit_command(result: DiscoveryResult) -> str:
    """An exploit command reusing this run's request file and known accounts."""

    cfg = result.config
    parts = [
        "laghound exploit",
        f"--request {shlex.quote(str(cfg['request_file']))}",
        f"--protocol {cfg.get('protocol', 'https')}",
    ]
    parts += [f"-r {shlex.quote(u)}" for u in cfg.get("real_users", [])]
    parts += [f"-k {shlex.quote(u)}" for u in cfg.get("fake_users", [])]
    parts.append(f"--delay {cfg.get('delay_s', 5.0)}")
    parts.append("--wordlist <YOUR_WORDLIST>")
    return " ".join(parts)


def print_warnings(console: Console, warnings: list[str]) -> None:
    for warning in warnings:
        console.print(f"[yellow]![/yellow] {warning}")


def print_banner(console: Console, mode: str) -> None:
    console.print(
        Panel.fit(
            "[bold green]LagHound[/bold green]\n"
            "[dim]Automating discovery & exploitation of "
            "time-based user enumeration[/dim]\n"
            f"Mode: [yellow]{mode}[/yellow]",
            border_style="green",
        )
    )


def stats_table(result: DiscoveryResult) -> Table:
    table = Table(title="Timing summary (ms)", title_style="bold")
    table.add_column("Pool")

    for col in ("n", "trimmed", "median", "mean", "p25", "p75", "p95", "stdev"):
        table.add_column(col, justify="right")

    for label, pool in (("real", result.real), ("fake", result.fake)):
        table.add_row(
            label,
            str(pool.n),
            str(pool.n_trimmed_away),
            f"{pool.median_ms:.1f}",
            f"{pool.mean_ms:.1f}",
            f"{pool.p25_ms:.1f}",
            f"{pool.p75_ms:.1f}",
            f"{pool.p95_ms:.1f}",
            f"{pool.stdev_ms:.1f}",
        )

    return table


def per_user_table(rows: list[UserTiming]) -> Table:
    table = Table(title="Per-user medians (ms)", title_style="bold")
    table.add_column("username")
    table.add_column("role")
    table.add_column("n", justify="right")
    table.add_column("median", justify="right")

    for row in rows:
        median = "-" if row.median_ms != row.median_ms else f"{row.median_ms:.1f}"
        table.add_row(row.user, row.label, str(row.n), median)

    return table


def render_discovery(console: Console, result: DiscoveryResult) -> None:
    console.print(stats_table(result))

    if result.per_user:
        console.print(per_user_table(result.per_user))

    if result.enumeration_likely:
        verdict = "[bold green]LIKELY[/bold green]"

    else:
        verdict = "[bold]unlikely[/bold]"

    lines = [
        f"Enumeration: {verdict}",
        f"Signal: {direction_phrase(result.direction, result.median_delta_ms)}",
        f"Mann-Whitney U p-value: {result.p_value:.3g} (alpha={result.alpha})",
        f"Cliff's delta: {result.cliffs_delta:+.3f}",
        f"Confidence: [bold]{result.confidence}[/bold]",
    ]
    console.print(
        Panel("\n".join(lines), title="Verdict", border_style="cyan", expand=False)
    )

    if result.enumeration_likely and result.config:
        console.print(
            "[dim]Next, classify unknown usernames "
            "(swap in your wordlist):[/dim]"
        )
        console.print(f"  [cyan]{suggested_exploit_command(result)}[/cyan]")

    print_warnings(console, result.warnings)
    console.print(
        "[dim]A verdict is a probabilistic guide, not proof. "
        "Confirm against known accounts before reporting.[/dim]"
    )


def render_exploit(console: Console, result: ExploitResult) -> None:
    def ms(value: float) -> str:
        # NaN real_median/threshold means no known-real anchor was given.
        return "n/a" if value != value else f"{value:.1f} ms"

    baseline = (
        f"direction=[bold]{result.direction}[/bold]  "
        f"real_median={ms(result.real_median_ms)}  "
        f"fake_median={ms(result.fake_median_ms)}  "
        f"threshold={ms(result.threshold_ms)}"
    )
    console.print(Panel(baseline, title="Baseline", border_style="cyan", expand=False))

    if result.baseline_per_user:
        console.print(per_user_table(result.baseline_per_user))

    table = Table(title="Candidate classifications", title_style="bold")
    table.add_column("username")
    table.add_column("n", justify="right")
    table.add_column("median (ms)", justify="right")
    table.add_column("verdict")
    table.add_column("p-value", justify="right")
    table.add_column("confidence")

    order = {"likely-valid": 0, "inconclusive": 1, "likely-invalid": 2}
    ranked = sorted(
        result.candidates,
        key=lambda v: (order.get(v.classification, 3), v.median_ms),
    )

    for verdict in ranked:
        style = CLASS_STYLE.get(verdict.classification, "")
        if style:
            shown = f"[{style}]{verdict.classification}[/{style}]"

        else:
            shown = verdict.classification

        table.add_row(
            verdict.user,
            str(verdict.n),
            f"{verdict.median_ms:.1f}",
            shown,
            f"{verdict.p_value:.3g}",
            verdict.confidence,
        )

    console.print(table)

    valid = [v.user for v in result.candidates if v.classification == "likely-valid"]
    if valid:
        console.print(
            f"[bold green]Likely-valid users:[/bold green] {', '.join(valid)}"
        )

    print_warnings(console, result.warnings)


def json_safe(value: Any) -> Any:
    """Replace non-finite floats with null so the report is valid JSON."""

    if isinstance(value, float):
        return value if math.isfinite(value) else None

    if isinstance(value, dict):
        return {k: json_safe(v) for k, v in value.items()}

    if isinstance(value, list):
        return [json_safe(v) for v in value]

    return value


def write_json(
    result: DiscoveryResult | ExploitResult,
    path: Path,
    *,
    mode: str,
    include_samples: bool = True,
) -> None:
    """Write a machine-readable, spec-valid report for attaching to findings."""

    data = result.to_dict()
    if not include_samples:
        # Raw per-request samples can be large; drop them on request.
        data.pop("samples", None)

    payload: dict[str, Any] = {
        "tool": "laghound",
        "version": __version__,
        "mode": mode,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "result": data,
    }
    Path(path).write_text(json.dumps(json_safe(payload), indent=2, allow_nan=False))
