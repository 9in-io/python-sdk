"""Errors raised by the SDK.

Every error is a :class:`NineError` with an OAuth-style machine-readable code in ``.error``
(``invalid_token``, ``invalid_grant``, ``not_found``…), a human-readable ``.description``
and, when the error came from (or maps to) an HTTP response, the HTTP ``.status``.
"""

from __future__ import annotations

from typing import Any

__all__ = [
    "NineError",
    "InvalidTokenError",
    "InsufficientScopeError",
    "InvalidStateError",
    "SignatureError",
]


class NineError(Exception):
    """Base class of every error the SDK raises.

    ``error`` is the code (``invalid_token``, ``access_denied``, ``invalid_grant``,
    ``not_found``, ``network_error``…), ``description`` the explanation and ``status`` the
    HTTP status when there is one.
    """

    def __init__(
        self,
        error: str,
        description: str | None = None,
        status: int | None = None,
        *,
        body: Any = None,
    ) -> None:
        super().__init__(f"{error}: {description}" if description else error)
        self.error = error
        self.description = description
        self.status = status
        #: The parsed JSON error body of an API response, when there was one (``details``,
        #: ``field``, ``issues``…).
        self.body = body

    def __repr__(self) -> str:
        return f"{type(self).__name__}(error={self.error!r}, description={self.description!r}, status={self.status!r})"


class InvalidTokenError(NineError):
    """A token is missing, malformed, expired, revoked or not for this API (HTTP 401)."""

    def __init__(self, description: str | None = None, *, error: str = "invalid_token") -> None:
        super().__init__(error, description, 401)


class InsufficientScopeError(NineError):
    """A valid token lacks a required scope (HTTP 403)."""

    def __init__(self, description: str | None = None, *, missing: list[str] | None = None) -> None:
        super().__init__("insufficient_scope", description, 403)
        #: The scopes the token did not have.
        self.missing = list(missing or [])


class InvalidStateError(NineError):
    """The callback's ``state`` does not belong to a sign-in in progress (HTTP 400).

    It is missing, does not match, was already used, or the sign-in took too long.
    """

    def __init__(self, description: str | None = None) -> None:
        super().__init__("invalid_state", description or "state mismatch", 400)


class SignatureError(NineError):
    """A ``9in-signature`` header is missing, malformed, expired or does not match (HTTP 401).

    ``reason`` is ``"missing"``, ``"malformed"``, ``"expired"`` or ``"mismatch"``.
    """

    def __init__(self, reason: str = "mismatch", description: str | None = None) -> None:
        super().__init__("invalid_signature", f"{description or 'signature verification failed'} ({reason})", 401)
        self.reason = reason
