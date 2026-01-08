from pathlib import Path

from laghound.discovery import run_discovery

run_discovery(
    Path("examples/request_1.txt"),
    ["rcurry", "andradedonna"],
    ["fake", "users"],
    protocol="http",
)
