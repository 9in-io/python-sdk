"""Small internal helpers (base64url, randomness, JSON, forms, issuers, discovery)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import logging
import re
import secrets
import threading
import time
from collections.abc import Mapping
from typing import Any, TypeGuard
from urllib.parse import urlencode, urlsplit

from . import env
from .cache import Cache
from .errors import NineError
from .http import HttpClient, HttpResponse, UrllibHttpClient

_B64URL = re.compile(r"^[A-Za-z0-9_-]*$")


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    """Strict base64url (no padding, no other characters)."""
    if not isinstance(value, str) or not _B64URL.match(value) or len(value) % 4 == 1:
        raise ValueError("not base64url")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError) as error:
        raise ValueError("not base64url") from error


def random_string(nbytes: int = 32) -> str:
    return b64url_encode(secrets.token_bytes(nbytes))


def sha256_hex(value: str | bytes) -> str:
    return hashlib.sha256(value.encode("utf-8") if isinstance(value, str) else value).hexdigest()


def safe_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def compact_json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def form_body(form: Mapping[str, str]) -> bytes:
    return urlencode(form).encode("ascii")


def add_query(url: str, params: Mapping[str, str]) -> str:
    if not params:
        return url
    return url + ("&" if "?" in url else "?") + urlencode(params)


def basic_auth(client_id: str, client_secret: str) -> str:
    # RFC 6749 §2.3.1: form-urlencode both parts before joining them.
    from urllib.parse import quote_plus

    raw = f"{quote_plus(client_id)}:{quote_plus(client_secret)}".encode()
    return "Basic " + base64.b64encode(raw).decode("ascii")


def error_from_response(response: HttpResponse, default: str) -> NineError:
    body = response.json()
    if isinstance(body, dict):
        code = str(body.get("error") or default)
        description = body.get("error_description") or body.get("message")
        return NineError(code, str(description) if description else f"HTTP {response.status}", response.status, body=body)
    return NineError(default, f"HTTP {response.status}", response.status)


def json_object(response: HttpResponse, default_error: str) -> dict[str, Any]:
    """The JSON object of a successful response, or the error it carries."""
    if not response.ok:
        raise error_from_response(response, default_error)
    body = response.json()
    if not isinstance(body, dict):
        raise NineError(default_error, "the response is not a JSON object", response.status)
    return body


def default_http(http: HttpClient | None) -> HttpClient:
    return http if http is not None else UrllibHttpClient()


log = logging.getLogger("nine")


def numeric(value: Any) -> TypeGuard[int | float]:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


# ---------------------------------------------------------------------------
# Issuers


def is_local_host(host: str) -> bool:
    host = host.lower().strip("[]")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def normalize_issuer(issuer: str, allow_insecure: bool = False) -> str:
    """Validates an issuer URL and drops a trailing slash.

    Issuers must use https. Plain http is accepted for ``localhost``, ``*.localhost`` and
    loopback addresses, with ``allow_insecure``, or with ``NINE_ALLOW_INSECURE_ISSUER=true``.
    Query strings, fragments and credentials are refused (``invalid_issuer``).
    """
    if not isinstance(issuer, str) or not issuer.strip():
        raise NineError("invalid_issuer", "an issuer URL is required (NINE_ISSUER)")
    issuer = issuer.strip()
    try:
        parts = urlsplit(issuer)
        hostname = parts.hostname
        _ = parts.port
    except ValueError:
        raise NineError("invalid_issuer", f"not a URL: {issuer}") from None
    if not parts.scheme or not hostname:
        raise NineError("invalid_issuer", f"not a URL: {issuer}")
    if parts.query or parts.fragment or "?" in issuer or "#" in issuer or parts.username is not None or parts.password is not None:
        raise NineError("invalid_issuer", "an issuer has no query, fragment or credentials")
    scheme = parts.scheme.lower()
    secure = scheme == "https" or (
        scheme == "http" and (allow_insecure or is_local_host(hostname) or env.get_bool("ALLOW_INSECURE_ISSUER"))
    )
    if not secure:
        raise NineError(
            "insecure_issuer",
            f"issuer must use https (got {scheme}://{parts.netloc}); plain http is only accepted for localhost",
        )
    # Scheme and host are case-insensitive and the default port is implied; 9in names itself by origin.
    netloc = parts.netloc.lower()
    if (scheme, parts.port) in (("https", 443), ("http", 80)):
        netloc = netloc.rsplit(":", 1)[0]
    return f"{scheme}://{netloc}{parts.path}".rstrip("/")


def same_issuer(a: Any, b: str) -> bool:
    return isinstance(a, str) and a.rstrip("/") == b.rstrip("/")


# ---------------------------------------------------------------------------
# Return-to paths


def safe_return_to(value: Any) -> str | None:
    """``value`` when it is a same-site relative path (``/dashboard?tab=1``), else None.

    Refuses absolute URLs, scheme-relative ``//host`` and ``/\\host``, backslashes and
    control characters, so a crafted ``return_to`` cannot send the user to another site.
    """
    if not isinstance(value, str) or not value.startswith("/") or len(value) > 2048:
        return None
    if value.startswith("//") or "\\" in value or any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        return None
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    if parts.scheme or parts.netloc:
        return None
    return value


# ---------------------------------------------------------------------------
# Discovery

DISCOVERY_TTL = 3600
_discovery: dict[str, tuple[dict[str, Any], float]] = {}
_discovery_lock = threading.Lock()


def discover(issuer: str, http: HttpClient, cache: Cache | None = None) -> dict[str, Any]:
    """The issuer's OpenID configuration, cached for an hour per process (and 5 minutes in ``cache``)."""
    now = time.monotonic()
    with _discovery_lock:
        hit = _discovery.get(issuer)
        if hit and now - hit[1] < DISCOVERY_TTL:
            return hit[0]
    cache_key = "nine:discovery:" + issuer
    if cache is not None:
        cached = _safe_get(cache, cache_key)
        if isinstance(cached, dict) and cached.get("token_endpoint") and cached.get("jwks_uri"):
            with _discovery_lock:
                _discovery[issuer] = (cached, now)
            return cached
    response = http.request("GET", issuer + "/.well-known/openid-configuration", {"Accept": "application/json"})
    if not response.ok:
        raise NineError("discovery_failed", f"HTTP {response.status}", response.status)
    config = response.json()
    if not isinstance(config, dict) or not config.get("token_endpoint") or not config.get("jwks_uri"):
        raise NineError("discovery_failed", "incomplete discovery document")
    if not same_issuer(config.get("issuer"), issuer):
        # OpenID Connect Discovery §4.3: the document must name the issuer it was fetched for.
        raise NineError("discovery_failed", f"the discovery document names another issuer ({config.get('issuer')})")
    with _discovery_lock:
        _discovery[issuer] = (config, now)
    if cache is not None:
        _safe_set(cache, cache_key, config, 300)
    return config


def clear_discovery() -> None:
    with _discovery_lock:
        _discovery.clear()


def _safe_get(cache: Cache, key: str) -> Any:
    try:
        return cache.get(key)
    except Exception as error:  # a shared cache being down must not break sign-in or verification
        log.warning("nine: could not read from the cache (%s)", type(error).__name__)
        return None


def _safe_set(cache: Cache, key: str, value: Any, ttl: int) -> None:
    try:
        cache.set(key, value, ttl)
    except Exception as error:
        log.warning("nine: could not write to the cache (%s)", type(error).__name__)
