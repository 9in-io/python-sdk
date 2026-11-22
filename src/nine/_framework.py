"""Shared pieces of the framework helpers (no framework imports here)."""

from __future__ import annotations

import threading
from typing import Any

from ._util import log
from .errors import InsufficientScopeError, InvalidTokenError, NineError
from .tokens import HybridTokenVerifier, create_token_verifier

_default_verifier: HybridTokenVerifier | None = None
_lock = threading.Lock()


def default_verifier() -> HybridTokenVerifier:
    """One verifier per process, from the environment (``create_token_verifier()``)."""
    global _default_verifier
    with _lock:
        if _default_verifier is None:
            _default_verifier = create_token_verifier()
            if not _default_verifier.local.audience:
                log.warning(
                    "nine: NINE_AUDIENCE is not set, so access tokens issued for any API of the tenant are accepted; "
                    "set it to your API's identifier"
                )
        return _default_verifier


def reset_default_verifier() -> None:
    global _default_verifier
    with _lock:
        _default_verifier = None


def status_for(error: NineError) -> int:
    """401 for invalid tokens, 403 for missing scopes, 503 when 9in or the keys can't be reached."""
    if isinstance(error, InsufficientScopeError):
        return 403
    if isinstance(error, InvalidTokenError):
        return 401
    return 503


def error_body(error: NineError) -> dict[str, Any]:
    if status_for(error) == 503:
        return {"error": "temporarily_unavailable", "error_description": "token verification is unavailable"}
    body: dict[str, Any] = {"error": error.error}
    if error.description:
        body["error_description"] = error.description
    return body


def www_authenticate(error: NineError, scope: str | None = None) -> str | None:
    """The ``WWW-Authenticate`` header (RFC 6750) for a 401 or 403."""
    if status_for(error) == 503:
        return None
    parts = [f'error="{error.error}"']
    if error.description:
        parts.append('error_description="' + error.description.replace("\\", "").replace('"', "'") + '"')
    if isinstance(error, InsufficientScopeError) and scope:
        parts.append(f'scope="{scope}"')
    return "Bearer " + ", ".join(parts)


def scope_text(scope: str | list[str] | tuple[str, ...] | None) -> str | None:
    if scope is None:
        return None
    return scope if isinstance(scope, str) else " ".join(scope)
