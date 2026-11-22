"""9in request signatures (adapter protocol v2 and webhooks).

    9in-signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<METHOD>.<path>.<raw body>")>

The timestamp is signed and checked against a tolerance (300 s by default), so a captured
request can't be replayed later. Several ``v1=`` values and several secrets are accepted, for
secret rotation. Adapter responses are signed the same way over ``<request path>#<9in-request-id>``
so a response can't be replayed for another request.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass

from .errors import SignatureError

__all__ = [
    "SIGNATURE_HEADER",
    "REQUEST_ID_HEADER",
    "DEFAULT_TOLERANCE",
    "SignatureCheck",
    "sign_payload",
    "verify_signature",
    "check_signature",
    "assert_signature",
    "parse_signature_header",
]

SIGNATURE_HEADER = "9in-signature"
REQUEST_ID_HEADER = "9in-request-id"
DEFAULT_TOLERANCE = 300

_T = re.compile(r"^\d{1,12}$")
_V1 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class SignatureCheck:
    """The outcome of :func:`check_signature`. ``reason``: missing, malformed, expired or mismatch."""

    ok: bool
    reason: str | None = None
    timestamp: int | None = None

    def __bool__(self) -> bool:
        return self.ok


def _bytes(value: bytes | str) -> bytes:
    return value.encode("utf-8") if isinstance(value, str) else bytes(value)


def _mac(secret: str, timestamp: int, method: str, path: str, body: bytes | str) -> str:
    message = f"{timestamp}.{method.upper()}.{path}.".encode() + _bytes(body)
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def _secrets(secret: str | Sequence[str] | None) -> list[str]:
    if secret is None:
        return []
    candidates = [secret] if isinstance(secret, str) else list(secret)
    return [s for s in candidates if isinstance(s, str) and s]


def sign_payload(secret: str, method: str, path: str, body: bytes | str, timestamp: int | None = None) -> str:
    """The ``9in-signature`` header value for a request (or an adapter response) at ``timestamp`` (now)."""
    if not secret:
        raise ValueError("a signing secret is required")
    ts = int(time.time()) if timestamp is None else int(timestamp)
    return f"t={ts},v1={_mac(secret, ts, method, path, body)}"


def parse_signature_header(header: str) -> tuple[int, list[str]] | None:
    """``(timestamp, [v1, …])``, or None when the header is malformed (strict, like 9in's own parser)."""
    timestamp: int | None = None
    v1: list[str] = []
    for part in header.split(","):
        index = part.find("=")
        if index < 1:
            return None
        name, value = part[:index].strip(), part[index + 1 :].strip()
        if name == "t":
            if not _T.match(value):
                return None
            timestamp = int(value)
        elif name == "v1":
            if not _V1.match(value):
                return None
            v1.append(value)
    if timestamp is None or not v1:
        return None
    return timestamp, v1


def check_signature(
    secret: str | Sequence[str],
    header: str | None,
    method: str,
    path: str,
    body: bytes | str,
    *,
    tolerance: int = DEFAULT_TOLERANCE,
    now: int | None = None,
) -> SignatureCheck:
    """Checks a ``9in-signature`` header and says why it failed."""
    if not header:
        return SignatureCheck(False, "missing")
    parsed = parse_signature_header(header)
    if parsed is None:
        return SignatureCheck(False, "malformed")
    timestamp, candidates = parsed
    current = int(time.time()) if now is None else int(now)
    if abs(current - timestamp) > tolerance:
        return SignatureCheck(False, "expired", timestamp)
    for candidate_secret in _secrets(secret):
        expected = _mac(candidate_secret, timestamp, method, path, body)
        for candidate in candidates:
            if hmac.compare_digest(expected, candidate):
                return SignatureCheck(True, None, timestamp)
    return SignatureCheck(False, "mismatch", timestamp)


def verify_signature(
    secret: str | Sequence[str],
    header: str | None,
    method: str,
    path: str,
    body: bytes | str,
    *,
    tolerance: int = DEFAULT_TOLERANCE,
) -> bool:
    """True when ``header`` is a valid, recent signature of ``METHOD path body`` by one of the secrets."""
    return check_signature(secret, header, method, path, body, tolerance=tolerance).ok


def assert_signature(
    secret: str | Sequence[str],
    header: str | None,
    method: str,
    path: str,
    body: bytes | str,
    *,
    tolerance: int = DEFAULT_TOLERANCE,
    now: int | None = None,
) -> int:
    """Like :func:`verify_signature` but raises :class:`SignatureError`; returns the timestamp."""
    result = check_signature(secret, header, method, path, body, tolerance=tolerance, now=now)
    if not result.ok:
        raise SignatureError(result.reason or "mismatch")
    assert result.timestamp is not None
    return result.timestamp
