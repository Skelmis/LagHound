"""Timing-layer tests against a local stdlib HTTP server."""

import math
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from laghound.timing import (
    RateLimitError,
    collect_interleaved,
    make_client,
    measure_once,
)


def _serve(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _kwargs(host, user):
    return {
        "method": "POST",
        "url": f"{host}/login",
        "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        "cookies": {},
        "content": f"username={user}&password=x",
    }


def test_interleaved_order_and_warmup():
    order = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0) or 0)
            body = self.rfile.read(n).decode()
            order.append(body.split("username=", 1)[1].split("&", 1)[0])
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    srv = _serve(Handler)
    host = f"http://127.0.0.1:{srv.server_address[1]}"

    try:
        with make_client(timeout=10) as client:
            jobs = [("A", _kwargs(host, "A")), ("B", _kwargs(host, "B"))]
            samples = collect_interleaved(
                client, jobs, requests_count=3, warmup=1, delay_s=0, jitter=0
            )

        # Round-robin across 4 rounds, with the warmup round discarded.
        assert order[:8] == ["A", "B"] * 4
        assert len(samples["A"]) == 3
        assert len(samples["B"]) == 3

    finally:
        srv.shutdown()


def test_measure_once_success_and_failure():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    srv = _serve(Handler)
    host = f"http://127.0.0.1:{srv.server_address[1]}"

    try:
        with make_client(timeout=10) as client:
            ok = measure_once(client, _kwargs(host, "x"), user="x")
            assert ok.ok and ok.status == 200 and ok.value_ms > 0

            # Nothing listening on port 1 -> transport error -> un-ok sample.
            dead = measure_once(client, _kwargs("http://127.0.0.1:1", "x"), user="x")
            assert not dead.ok and math.isnan(dead.value_ms)

    finally:
        srv.shutdown()


def test_rate_limit_abort():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.send_response(429)
            self.send_header("Content-Length", "0")
            self.end_headers()

    srv = _serve(Handler)
    host = f"http://127.0.0.1:{srv.server_address[1]}"

    try:
        with make_client(timeout=10) as client:
            jobs = [("A", _kwargs(host, "A"))]
            with pytest.raises(RateLimitError):
                collect_interleaved(
                    client, jobs, requests_count=10, warmup=0, delay_s=0,
                    jitter=0, rate_limit_abort=3,
                )

    finally:
        srv.shutdown()
