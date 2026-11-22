"""HTTP transport.

The SDK talks to 9in through an :class:`HttpClient`. The default, :class:`UrllibHttpClient`,
uses the standard library, times out after 10 seconds and never follows redirects (a redirect
comes back as the 3xx response it is, so credentials are never re-sent to another origin).
Pass your own client (``http=``) to use a proxy, another timeout, or a fake in tests.
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from ._version import __version__
from .errors import NineError

__all__ = ["HttpClient", "HttpResponse", "UrllibHttpClient"]

#: Responses larger than this are refused (9in's responses are a few kilobytes).
MAX_RESPONSE_BYTES = 8 * 1024 * 1024


@dataclass
class HttpResponse:
    """A response: status, headers (lower-case names) and the raw body."""

    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def json(self) -> Any:
        """The body parsed as JSON, or ``None`` when it is empty or not JSON."""
        if not self.body:
            return None
        try:
            return json.loads(self.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())


@runtime_checkable
class HttpClient(Protocol):
    """Sends one HTTP request and returns the response, whatever its status.

    Raise :class:`nine.NineError` (``network_error``) when no response arrives. Must not
    follow redirects.
    """

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
    ) -> HttpResponse: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None  # urllib then raises HTTPError with the 3xx response


class UrllibHttpClient:
    """Default transport on :mod:`urllib.request`: TLS verified, ``timeout`` seconds, no redirects."""

    def __init__(
        self,
        timeout: float = 10.0,
        *,
        user_agent: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.timeout = timeout
        self.user_agent = user_agent or f"9in-python/{__version__}"
        handlers: list[urllib.request.BaseHandler] = [_NoRedirect()]
        if ssl_context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=ssl_context))
        self._opener = urllib.request.build_opener(*handlers)

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
    ) -> HttpResponse:
        if not url.lower().startswith(("https://", "http://")):
            raise NineError("invalid_request", "only http(s) URLs can be requested")
        all_headers = {"User-Agent": self.user_agent, **(dict(headers) if headers else {})}
        request = urllib.request.Request(url, data=body, headers=all_headers, method=method.upper())  # noqa: S310 (http(s) only)
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                return HttpResponse(response.status, _headers(response.headers), _read(response))
        except urllib.error.HTTPError as error:
            try:
                return HttpResponse(error.code, _headers(error.headers), _read(error))
            finally:
                error.close()
        except TimeoutError:
            raise NineError("network_error", f"{method.upper()} {_origin(url)} timed out after {self.timeout:g} s") from None
        except urllib.error.URLError as error:
            raise NineError("network_error", f"{method.upper()} {_origin(url)} failed: {error.reason}") from None
        except OSError as error:
            raise NineError("network_error", f"{method.upper()} {_origin(url)} failed: {error}") from None


def _headers(message: Any) -> dict[str, str]:
    if message is None:
        return {}
    return {str(k).lower(): str(v) for k, v in message.items()}


def _read(response: Any) -> bytes:
    data = response.read(MAX_RESPONSE_BYTES + 1) or b""
    if len(data) > MAX_RESPONSE_BYTES:
        raise NineError("network_error", "response too large")
    return bytes(data)


def _origin(url: str) -> str:
    # Never put paths or query strings (which may carry tokens) into error messages.
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.hostname or ''}{':' + str(parts.port) if parts.port else ''}"
