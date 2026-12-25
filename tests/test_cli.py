"""CLI tests (uses cyclopts). The flag-flatten check is the key one.

These invoke the module as a subprocess so cyclopts parses a real argv.
"""

import json
import os
import subprocess
import sys

from laghound.__main__ import estimate_seconds, format_duration

# rich prints box-drawing characters; force UTF-8 so a subprocess whose
# locale is cp1252 (Windows) doesn't crash while encoding them.
ENV = {**os.environ, "PYTHONIOENCODING": "utf-8"}


def test_estimate_seconds_counts_gaps_between_requests():
    # 2 users x (1 warmup + 2 measured) = 6 requests, so 5 gaps of 10s.
    assert estimate_seconds(2, 2, 1, 10.0) == 50.0


def test_format_duration_keeps_seconds_past_an_hour():
    assert format_duration(3725) == "1h 2m 5s"


def _run(*args):
    return subprocess.run(
        [sys.executable, "-m", "laghound", *args],
        capture_output=True,
        text=True,
        env=ENV,
    )


def _help(command):
    result = _run(command, "--help")
    return result.stdout + result.stderr


def test_discover_help_flags_are_flat():
    out = _help("discover")
    assert "--delay" in out
    assert "--warmup" in out
    # CommonOptions must flatten to top-level, not --common.delay.
    assert "--common" not in out


def test_exploit_help_has_unknown_and_wordlist():
    out = _help("exploit")
    assert "--unknown" in out
    assert "--wordlist" in out


def test_missing_required_request_errors():
    result = _run("discover", "--real", "a", "--fake", "b")
    assert result.returncode != 0


def test_discover_runs_end_to_end(req_file, tmp_path):
    out = tmp_path / "report.json"
    result = _run(
        "discover",
        "--request",
        str(req_file),
        "--real",
        "rcurry",
        "--fake",
        "nope",
        "--protocol",
        "http",
        "--requests",
        "8",
        "--delay",
        "0",
        "--json",
        str(out),
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(out.read_text())["result"]["enumeration_likely"] is True


def test_exploit_runs_end_to_end(req_file, tmp_path):
    out = tmp_path / "report.json"
    result = _run(
        "exploit",
        "--request",
        str(req_file),
        "--real",
        "rcurry",
        "--fake",
        "nope",
        "--unknown",
        "andradedonna",
        "--protocol",
        "http",
        "--requests",
        "8",
        "--baseline-requests",
        "8",
        "--delay",
        "0",
        "--json",
        str(out),
    )
    assert result.returncode == 0, result.stderr
    candidates = json.loads(out.read_text())["result"]["candidates"]
    assert any(c["user"] == "andradedonna" for c in candidates)


def test_exploit_runs_with_no_known_users(req_file, tmp_path):
    # No --real and no --fake: assume direction, generate a fake baseline.
    out = tmp_path / "report.json"
    result = _run(
        "exploit",
        "--request",
        str(req_file),
        "--unknown",
        "andradedonna",
        "--protocol",
        "http",
        "--requests",
        "8",
        "--baseline-requests",
        "8",
        "--delay",
        "0",
        "--json",
        str(out),
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(out.read_text())["result"]
    verdict = next(c for c in report["candidates"] if c["user"] == "andradedonna")
    assert verdict["classification"] == "likely-valid"
    assert report["real_median_ms"] is None  # no anchor
