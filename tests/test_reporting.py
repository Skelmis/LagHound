"""Reporting tests (uses rich)."""

import io
import json

from rich.console import Console

from laghound.analysis import DiscoveryResult, PoolStats, UserTiming
from laghound.reporting import (
    json_safe,
    render_discovery,
    suggested_exploit_command,
    write_json,
)


def _reject(token):
    raise ValueError(f"non-finite JSON token: {token}")


def _pool(median):
    return PoolStats(
        n=10, n_trimmed_away=0, median_ms=median, mean_ms=median, stdev_ms=5.0,
        p25_ms=median - 5, p75_ms=median + 5, p95_ms=median + 10,
        min_ms=median - 10, max_ms=median + 20,
    )


def _discovery():
    return DiscoveryResult(
        real=_pool(140.0), fake=_pool(70.0), p_value=1e-6, u_statistic=90.0,
        cliffs_delta=0.9, median_delta_ms=70.0, direction="valid_slower",
        enumeration_likely=True, confidence="very high", alpha=0.05,
        min_delta_ms=35.0,
        per_user=[
            UserTiming("rcurry", "real", 10, 140.0),
            UserTiming("nope", "fake", 10, 70.0),
        ],
    )


def test_json_safe_replaces_non_finite():
    data = {"a": float("nan"), "b": [1.0, float("inf")], "c": 2.0}
    assert json_safe(data) == {"a": None, "b": [1.0, None], "c": 2.0}


def test_write_json_is_valid_even_with_failures(tmp_path):
    result = _discovery()
    result.samples = {
        "rcurry": [{"value_ms": float("nan"), "status": None, "ok": False}]
    }
    path = tmp_path / "out.json"
    write_json(result, path, mode="discovery")

    # Must parse with non-finite tokens rejected (i.e. there are none).
    payload = json.loads(path.read_text(), parse_constant=_reject)
    assert payload["result"]["enumeration_likely"] is True


def test_write_json_can_drop_samples(tmp_path):
    result = _discovery()
    result.samples = {"rcurry": [{"value_ms": 1.0, "status": 200, "ok": True}]}
    path = tmp_path / "out.json"
    write_json(result, path, mode="discovery", include_samples=False)
    assert "samples" not in json.loads(path.read_text())["result"]


def test_render_discovery_does_not_raise():
    console = Console(file=io.StringIO())
    render_discovery(console, _discovery())
    assert "rcurry" in console.file.getvalue()


def test_suggested_exploit_command_reuses_known_accounts():
    result = _discovery()
    result.config = {
        "request_file": "login.txt",
        "protocol": "http",
        "real_users": ["rcurry"],
        "fake_users": ["nope"],
        "delay_s": 0,
    }
    cmd = suggested_exploit_command(result)
    assert cmd.startswith("laghound exploit --request login.txt --protocol http")
    assert "-r rcurry" in cmd and "-k nope" in cmd
    assert "--delay 0" in cmd and "--wordlist <YOUR_WORDLIST>" in cmd
