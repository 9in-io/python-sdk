"""The default urllib transport against a real local HTTP server: no redirects, timeouts, errors."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

import nine
from nine import NineError, UrllibHttpClient

SEEN: list[dict[str, Any]] = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args: Any) -> None:
        pass

    def _send(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        SEEN.append({"method": "GET", "path": self.path, "headers": dict(self.headers)})
        if self.path == "/json":
            self._send(200, b'{"ok": true}', {"Content-Type": "application/json", "X-Thing": "1"})
        elif self.path == "/redirect":
            self._send(302, b"", {"Location": "http://127.0.0.1:1/elsewhere"})
        elif self.path == "/slow":
            time.sleep(1.0)
            self._send(200, b"late")
        elif self.path == "/huge":
            self._send(200, b"x" * (nine.http.MAX_RESPONSE_BYTES + 10))
        else:
            self._send(404, b'{"error":"not_found"}', {"Content-Type": "application/json"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        SEEN.append({"method": "POST", "path": self.path, "headers": dict(self.headers), "body": body})
        if self.path == "/redirect":
            self._send(307, b"", {"Location": "http://127.0.0.1:1/token"})
        else:
            self._send(
                400, json.dumps({"error": "invalid_grant", "error_description": "nope"}).encode(), {"Content-Type": "application/json"}
            )


@pytest.fixture(scope="module")
def server() -> Iterator[str]:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def test_get_json_and_headers(server: str) -> None:
    client = UrllibHttpClient()
    response = client.request("GET", server + "/json", {"Accept": "application/json"})
    assert response.ok and response.status == 200
    assert response.json() == {"ok": True}
    assert response.header("x-thing") == "1" and response.headers["content-type"] == "application/json"
    assert SEEN[-1]["headers"]["User-Agent"] == f"9in-python/{nine.__version__}"
    assert isinstance(client, nine.HttpClient)


def test_error_statuses_come_back_as_responses(server: str) -> None:
    client = UrllibHttpClient()
    missing = client.request("GET", server + "/missing")
    assert (missing.status, missing.ok, missing.json()) == (404, False, {"error": "not_found"})
    refused = client.request("POST", server + "/token", {"Content-Type": "application/x-www-form-urlencoded"}, b"a=1")
    assert refused.status == 400 and refused.json()["error"] == "invalid_grant"
    assert SEEN[-1]["body"] == b"a=1"


def test_redirects_are_never_followed(server: str) -> None:
    client = UrllibHttpClient()
    before = len(SEEN)
    response = client.request("GET", server + "/redirect", {"Authorization": "Bearer secret"})
    assert response.status == 302
    assert response.header("location") == "http://127.0.0.1:1/elsewhere"
    posted = client.request("POST", server + "/redirect", {"Authorization": "Basic x"}, b"code=1")
    assert posted.status == 307
    assert len(SEEN) == before + 2  # nothing was sent anywhere else


def test_timeouts_and_network_errors(server: str) -> None:
    with pytest.raises(NineError) as caught:
        UrllibHttpClient(timeout=0.2).request("GET", server + "/slow")
    assert caught.value.error == "network_error"
    assert "timed out" in str(caught.value.description)
    with pytest.raises(NineError) as caught:
        UrllibHttpClient(timeout=1).request("GET", "http://127.0.0.1:1/x?token=secret")
    assert caught.value.error == "network_error"
    assert "secret" not in str(caught.value)  # no query strings in messages
    with pytest.raises(NineError) as caught:
        UrllibHttpClient().request("GET", "file:///etc/passwd")
    assert caught.value.error == "invalid_request"


def test_huge_responses_are_refused(server: str) -> None:
    with pytest.raises(NineError):
        UrllibHttpClient().request("GET", server + "/huge")


def test_json_of_odd_bodies() -> None:
    assert nine.HttpResponse(200, {}, b"").json() is None
    assert nine.HttpResponse(200, {}, b"<html>").json() is None
    assert nine.HttpResponse(200, {}, b"\xff").json() is None
