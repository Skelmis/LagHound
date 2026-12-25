"""Quick local harness. For real use prefer the CLI: `laghound discover ...`."""

from pathlib import Path

from rich.console import Console

from laghound import reporting
from laghound.discovery import run_discovery

if __name__ == "__main__":
    result = run_discovery(
        Path("examples/request_1.txt"),
        real_users=["rcurry", "andradedonna"],
        fake_users=["fake", "users"],
        protocol="http",
        requests_count=10,
        delay_s=1.0,
    )
    reporting.render_discovery(Console(), result)
