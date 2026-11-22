"""Live end-to-end support: settings of the test tenants, a cookie-jar browser for the hosted pages,
and the receiver Worker's records.

Settings come from the file named by ``NINE_E2E_ENV`` (``KEY=value`` lines, the format of 9in's
``e2e/.env.e2e``) and ``E2E_<KEY>`` environment variables, which win. Values are never printed.
"""

from __future__ import annotations

import html
import json
import os
import re
import secrets
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit

_values: dict[str, str] | None = None
RUN = "py" + format(int(time.time()), "x")[-6:] + secrets.token_hex(2)


def _load() -> dict[str, str]:
    global _values
    if _values is None:
        values: dict[str, str] = {}
        path = os.environ.get("NINE_E2E_ENV")
        if path and os.path.isfile(path):
            with open(path, encoding="utf-8") as handle:
                for line in handle:
                    match = re.match(r"^([A-Z0-9_]+)=(.*)$", line.strip())
                    if match:
                        values[match.group(1)] = match.group(2)
        for key, value in os.environ.items():
            if key.startswith("E2E_"):
                values[key[4:]] = value
        _values = values
    return _values


def setting(name: str) -> str:
    value = _load().get(name, "")
    if not value:
        raise RuntimeError(f"E2E setting {name} is missing (NINE_E2E_ENV or E2E_{name})")
    return value


def has(name: str) -> bool:
    return bool(_load().get(name))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class Browser:
    """A cookie jar per host and manual redirects: enough to drive 9in's hosted pages."""

    def __init__(self) -> None:
        self.cookies: dict[str, dict[str, str]] = {}
        self._opener = urllib.request.build_opener(_NoRedirect())

    def request(
        self, method: str, url: str, form: dict[str, str] | None = None, headers: dict[str, str] | None = None
    ) -> tuple[int, dict[str, list[str]], str]:
        host = urlsplit(url).netloc
        sent = {"User-Agent": "9in-e2e-python/1.0", **(headers or {})}
        jar = self.cookies.get(host, {})
        if jar:
            sent["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
        data = urlencode(form).encode() if form is not None else None
        if data is not None:
            sent["Content-Type"] = "application/x-www-form-urlencoded"
        request = urllib.request.Request(url, data=data, headers=sent, method=method)
        try:
            response = self._opener.open(request, timeout=30)
            status, message, body = response.status, response.headers, response.read()
        except urllib.error.HTTPError as error:
            status, message, body = error.code, error.headers, error.read()
        received: dict[str, list[str]] = {}
        for key, value in message.items():
            received.setdefault(key.lower(), []).append(value)
        for cookie in message.get_all("Set-Cookie") or []:
            pair, _, attributes = cookie.partition(";")
            name, _, value = pair.partition("=")
            name, value = name.strip(), value.strip()
            expired = re.search(r"max-age=0\b", attributes, re.I) is not None
            if expired or not value:
                self.cookies.setdefault(host, {}).pop(name, None)
            else:
                self.cookies.setdefault(host, {})[name] = value
        return status, received, body.decode("utf-8", "replace")

    def follow(self, url: str, stop_at: str | None = None) -> tuple[str, int, str | None]:
        """Follows redirects until one points at ``stop_at`` (returned with no page) or a page is reached."""
        for _ in range(20):
            if stop_at and url.startswith(stop_at):
                return url, 302, None
            status, headers, body = self.request("GET", url)
            location = (headers.get("location") or [None])[0]
            if 300 <= status < 400 and location:
                url = urljoin(url, location)
                continue
            return url, status, body
        raise RuntimeError("too many redirects")


def _form(page: str, page_url: str, marker: str | None = None) -> tuple[str, dict[str, str]]:
    forms = [f.split("</form>", 1)[0] for f in page.split("<form")[1:]]
    form = next((f for f in forms if marker is None or marker in f), "")
    action = re.search(r'action="([^"]*)"', form)
    fields: dict[str, str] = {}
    for tag in re.findall(r"<input\b[^>]*>", form):
        if 'type="hidden"' not in tag:
            continue
        name = re.search(r'name="([^"]+)"', tag)
        value = re.search(r'value="([^"]*)"', tag)
        if name:
            fields[name.group(1)] = html.unescape(value.group(1) if value else "")
    return urljoin(page_url, html.unescape(action.group(1)) if action and action.group(1) else page_url), fields


def page_text(page: str) -> str:
    page = re.sub(r"<script[\s\S]*?</script>|<style[\s\S]*?</style>", " ", page)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page))).strip()


class SignIn:
    def __init__(self, callback: str | None, status: int, page: str | None) -> None:
        self.callback, self.status, self.page = callback, status, page

    @property
    def query(self) -> dict[str, str]:
        assert self.callback is not None, page_text(self.page or "")[:300]
        return {k: v[0] for k, v in parse_qs(urlsplit(self.callback).query).items()}


def sign_in(authorize_url: str, redirect_uri: str, identifier: str, password: str, browser: Browser | None = None) -> SignIn:
    """Signs in on the hosted login page from an authorization URL and stops at the redirect URI."""
    browser = browser or Browser()
    url, status, page = browser.follow(authorize_url, redirect_uri)
    if page is None:
        return SignIn(url, 302, None)
    if 'name="identifier"' not in page:
        return SignIn(None, status, page)
    action, fields = _form(page, url)
    origin = "{0.scheme}://{0.netloc}".format(urlsplit(action))
    posted, headers, body = browser.request(
        "POST", action, {**fields, "identifier": identifier, "password": password, "action": "password"}, {"Origin": origin, "Referer": url}
    )
    location = (headers.get("location") or [None])[0]
    if not location:
        return SignIn(None, posted, body)
    url, status, page = browser.follow(urljoin(url, location), redirect_uri)
    return SignIn(url, 302, None) if page is None else SignIn(None, status, page)


def open_login_link(link: str, redirect_uri: str, browser: Browser | None = None) -> SignIn:
    """Opens a login link like a browser: the page's script posts the token back, then redirects."""
    browser = browser or Browser()
    status, _, page = browser.request("GET", link)
    if status != 200 or "data-autosubmit" not in page:
        return SignIn(None, status, page)
    action, fields = _form(page, link)
    origin = "{0.scheme}://{0.netloc}".format(urlsplit(action))
    posted, headers, body = browser.request("POST", action, fields, {"Origin": origin, "Referer": link})
    location = (headers.get("location") or [None])[0]
    if not location:
        return SignIn(None, posted, body)
    url, status, page = browser.follow(urljoin(link, location), redirect_uri)
    return SignIn(url, 302, None) if page is None else SignIn(None, status, page)


def records(kind: str) -> list[dict[str, Any]]:
    url = f"{setting('RECEIVER_URL')}/records?" + urlencode({"kind": kind, "t": setting("RECEIVER_TOKEN")})
    status, _, body = Browser().request("GET", url)
    if status != 200:
        raise RuntimeError(f"receiver answered {status}")  # never the URL: it carries the read token
    data = json.loads(body)
    assert isinstance(data, list)
    return data


def wait_for(kind: str, match: Callable[[dict[str, Any]], bool], timeout: float = 60) -> dict[str, Any]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        for record in records(kind):
            if match(record):
                return record
        time.sleep(1.5)
    raise TimeoutError(f"no matching {kind} record within {timeout:g} s")
