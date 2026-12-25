"""Shared local HTTP server and request file for engine and CLI tests.

The server binds 127.0.0.1 on a free port, so tests stay offline and fast.
"""

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

VALID = {"rcurry", "andradedonna"}


def _username(body):
    for kv in body.split("&"):
        if kv.startswith("username="):
            return kv.split("=", 1)[1]

    return ""


class _AppHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        user = _username(self.rfile.read(n).decode())

        if user == "throttled":
            self.send_response(429)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        # Valid users do the expensive work (e.g. password hashing).
        time.sleep(0.12 if user in VALID else 0.03)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")


@pytest.fixture
def app():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _AppHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture
def req_file(tmp_path, app):
    # newline="" keeps the \r\n line endings Windows would otherwise double.
    path = tmp_path / "req.txt"
    path.write_text(
        "POST /login HTTP/1.1\r\n"
        f"Host: {app}\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "\r\n"
        "username=$USER&password=password\r\n",
        newline="",
    )
    return path
