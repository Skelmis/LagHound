"""CLI tests (uses cyclopts). The flag-flatten check is the key one.

These invoke the module as a subprocess so cyclopts parses a real argv.
"""

import subprocess
import sys


def _help(command):
    result = subprocess.run(
        [sys.executable, "-m", "laghound", command, "--help"],
        capture_output=True,
        text=True,
    )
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


def test_missing_required_file_errors():
    result = subprocess.run(
        [sys.executable, "-m", "laghound", "discover", "--real", "a", "--fake", "b"],
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
