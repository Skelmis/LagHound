"""Request parsing / injection tests (uses idox)."""

import pytest
from idox.idox import InjectionPoint

from laghound.analysis import Sample
from laghound.collector import (
    build_request_kwargs,
    inject_placeholder,
    is_contaminating,
    parse_request_file,
    status_counts,
)


def _write(tmp_path, body="username=$USER&password=p"):
    text = (
        "POST /login HTTP/1.1\r\n"
        "Host: example.test\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: 99\r\n"
        "Cookie: csrftoken=abc\r\n"
        "\r\n"
        f"{body}\r\n"
    )
    path = tmp_path / "req.txt"
    path.write_text(text, newline="")
    return path


def test_parse_finds_body_injection(tmp_path):
    parsed = parse_request_file(_write(tmp_path), protocol="https")
    assert parsed.injection_point is InjectionPoint.BODY
    assert parsed.url.startswith("https://example.test/login")
    assert "Content-Length" not in parsed.headers
    assert parsed.cookies.get("csrftoken") == "abc"
    assert "Cookie" not in parsed.headers


def test_parse_missing_placeholder_raises(tmp_path):
    with pytest.raises(ValueError):
        parse_request_file(_write(tmp_path, body="username=bob&password=p"))


def test_build_request_kwargs_substitutes_body(tmp_path):
    parsed = parse_request_file(_write(tmp_path), protocol="https")
    kwargs = build_request_kwargs(parsed, "rcurry")
    assert kwargs["content"] == "username=rcurry&password=p"
    assert "Content-Length" not in kwargs["headers"]


def test_inject_placeholder_recurses():
    assert inject_placeholder("a-$USER", "$USER", "bob") == "a-bob"
    assert inject_placeholder(b"a-$USER", "$USER", "bob") == b"a-bob"
    assert inject_placeholder({"u": "$USER"}, "$USER", "bob") == {"u": "bob"}
    assert inject_placeholder(["$USER"], "$USER", "bob") == ["bob"]


def test_is_contaminating():
    assert is_contaminating(429)
    assert is_contaminating(503)
    assert is_contaminating(500)
    assert not is_contaminating(200)
    assert not is_contaminating(401)
    assert not is_contaminating(403)
    assert not is_contaminating(None)


def test_status_counts_skips_failures():
    samples = [
        Sample("a", 1.0, status=200),
        Sample("a", 1.0, status=200),
        Sample("a", float("nan"), status=None, ok=False),
    ]
    assert status_counts(samples) == {200: 2}
