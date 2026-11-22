"""Management API (``https://<tenant>/api/v1/*``) for one tenant environment.

Authenticates with a client-credentials token of a confidential application granted
``management:*`` scopes in the console. Each call asks for the one scope it needs
(``management:users:read``, ``management:users:write`` or ``management:sessions:write``), so
an application granted only some of them works; tokens are cached until shortly before they
expire.

Users, sessions and inputs use the API's snake_case names (``email_verified``,
``phone_number``, ``password_hash``), the same going in and coming out; times are ISO 8601 UTC
strings.

    nine = ManagementClient.from_env()
    user = nine.create_user({"email": "jane@acme.com", "password": "…", "email_verified": True})
    link = nine.create_login_link(user["id"], return_to="https://app.acme.com/nine/callback")
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import quote, urlencode

from . import env
from ._util import basic_auth, default_http, discover, error_from_response, form_body, normalize_issuer, numeric
from .cache import Cache
from .errors import NineError
from .http import HttpClient

__all__ = ["ManagementClient", "MANAGEMENT_SCOPES"]

MANAGEMENT_SCOPES = ("management:users:read", "management:users:write", "management:sessions:write")
LOOKUP_FIELDS = ("email", "phone_number", "username")


def _user(body: dict[str, Any]) -> dict[str, Any]:
    user = body.get("user")
    if not isinstance(user, dict):
        raise NineError("request_failed", "the response has no user")
    return user


def _seg(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise NineError("invalid_request", "an id is required")
    return quote(value, safe="")


class ManagementClient:
    """Users and sessions of one tenant environment (production or sandbox: the issuer decides)."""

    def __init__(
        self,
        issuer: str,
        client_id: str,
        client_secret: str,
        *,
        http: HttpClient | None = None,
        cache: Cache | None = None,
        allow_insecure_issuer: bool = False,
        scope: str | None = None,
    ) -> None:
        if not client_id or not client_secret:
            raise NineError("invalid_options", "client_id and client_secret are required (NINE_CLIENT_ID, NINE_CLIENT_SECRET)")
        self.issuer = normalize_issuer(issuer, allow_insecure_issuer)
        self.client_id = client_id
        self._client_secret = client_secret
        self.http = default_http(http)
        self.cache = cache
        #: A fixed scope for every call, when your application should only ever ask for that.
        self.scope = scope
        self._tokens: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    @classmethod
    def from_env(cls, **overrides: Any) -> ManagementClient:
        """Configured from ``NINE_ISSUER``, ``NINE_CLIENT_ID`` and ``NINE_CLIENT_SECRET``; keyword arguments win."""
        issuer = overrides.pop("issuer", None) or env.get("ISSUER")
        client_id = overrides.pop("client_id", None) or env.get("CLIENT_ID")
        client_secret = overrides.pop("client_secret", None) or env.get("CLIENT_SECRET")
        if not issuer:
            raise NineError("invalid_options", "issuer is required (NINE_ISSUER)")
        return cls(issuer, client_id or "", client_secret or "", **overrides)

    # -- users ---------------------------------------------------------------

    def list_users(self, *, limit: int | None = None, cursor: str | None = None, query: str | None = None) -> dict[str, Any]:
        """A page of users: ``{"users": [...], "next_cursor": str | None, "total": int}``.

        ``query`` searches email, phone number, username and name; pass ``next_cursor`` back as
        ``cursor`` for the next page.
        """
        params: dict[str, str] = {}
        if query:
            params["q"] = query
        if cursor:
            params["cursor"] = cursor
        if limit:
            params["limit"] = str(int(limit))
        return self._request("GET", "/users" + ("?" + urlencode(params) if params else ""))

    def iter_users(self, *, query: str | None = None, page_size: int = 100) -> Any:
        """Every user, following the cursor page by page (a generator)."""
        cursor: str | None = None
        while True:
            page = self.list_users(limit=page_size, cursor=cursor, query=query)
            yield from page.get("users") or []
            cursor = page.get("next_cursor")
            if not cursor:
                return

    def get_user(self, user_id: str) -> dict[str, Any]:
        """The user with their identities, active sessions and two-factor state:
        ``{"user": {...}, "identities": [...], "sessions": [...], "has_password": bool, "mfa": {...}}``.
        Raises ``not_found`` (404) for an unknown id."""
        return self._request("GET", "/users/" + _seg(user_id))

    def find_user(self, field: str, value: str) -> dict[str, Any] | None:
        """The user whose ``email``, ``phone_number`` (E.164) or ``username`` is ``value``, or None.

        Emails and usernames match case-insensitively.
        """
        if field not in LOOKUP_FIELDS:
            raise NineError("invalid_request", "field is email, phone_number or username")
        try:
            return _user(self._request("GET", "/users/lookup?" + urlencode({field: value})))
        except NineError as error:
            if error.status == 404:
                return None
            raise

    def find_user_by_email(self, email: str) -> dict[str, Any] | None:
        """The user with this email (case-insensitive), or None."""
        return self.find_user("email", email)

    def create_user(self, user: Mapping[str, Any]) -> dict[str, Any]:
        """Creates a user and returns it. Fields: ``email``, ``email_verified``, ``phone_number``,
        ``phone_number_verified``, ``username``, ``name``, ``given_name``, ``family_name``,
        ``picture``, ``locale``, ``zoneinfo``, ``birthdate``, ``metadata``, ``blocked``,
        ``password`` or ``password_hash``. Unknown keys are refused (``invalid_user``); an
        existing email is ``409``."""
        return _user(self._request("POST", "/users", dict(user)))

    def import_users(self, users: Sequence[Mapping[str, Any]], **options: Any) -> dict[str, Any]:
        """Bulk import, up to 500 users per call: ``{"results": [{"index", "ok", "status", "id"…}]}``.

        Records may keep their old ``id``, carry ``password_hash`` (bcrypt, argon2, PBKDF2,
        Firebase scrypt), ``identities`` and the original ``created_at`` / ``last_login_at``.
        Options: ``on_conflict="skip"`` (default) or ``"update"``, and ``source`` (recorded on
        the ``user.imported`` events). One bad record does not stop the others.
        """
        body: dict[str, Any] = {"users": [dict(u) for u in users]}
        conflict = options.pop("on_conflict", None) or options.pop("onConflict", None)
        if conflict:
            body["on_conflict"] = str(conflict)
        source = options.pop("source", None)
        if source:
            body["source"] = str(source)
        if options:
            raise NineError("invalid_request", f"unknown import options: {', '.join(sorted(options))}")
        return self._request("POST", "/users/import", body)

    def update_user(self, user_id: str, changes: Mapping[str, Any]) -> dict[str, Any]:
        """Changes the fields you send (``metadata`` is replaced as a whole) and returns the user."""
        return _user(self._request("PATCH", "/users/" + _seg(user_id), dict(changes)))

    def delete_user(self, user_id: str) -> None:
        """Deletes the user (a ``user.deleted`` webhook follows)."""
        self._request("DELETE", "/users/" + _seg(user_id))

    def block_user(self, user_id: str) -> dict[str, Any]:
        """Blocks sign-in (and ends the user's sessions); returns the user."""
        return self.update_user(user_id, {"blocked": True})

    def unblock_user(self, user_id: str) -> dict[str, Any]:
        """Allows sign-in again; returns the user."""
        return self.update_user(user_id, {"blocked": False})

    def create_login_link(
        self,
        user_id: str,
        *,
        return_to: str | None = None,
        ttl_seconds: int | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        """A single-use URL that signs the user in: ``{"url": ..., "expires_at": ...}``.

        ``return_to`` must be a registered redirect URL of one of your applications or a path
        on the login domain. Two-factor authentication still applies. A GET alone (a mail
        scanner) does not use the link up.
        """
        body: dict[str, Any] = dict(extra)
        if return_to:
            body["return_to"] = return_to
        if ttl_seconds:
            body["ttl_seconds"] = int(ttl_seconds)
        return self._request("POST", f"/users/{_seg(user_id)}/login-link", body)

    # -- sessions ------------------------------------------------------------

    def list_user_sessions(self, user_id: str) -> list[dict[str, Any]]:
        """The user's active sessions, most recently used first
        (``sid``, ``user_id``, ``auth_time``, ``amr``, ``ip``, ``user_agent``, ``created_at``,
        ``last_seen_at``, ``expires_at``)."""
        sessions = self._request("GET", f"/users/{_seg(user_id)}/sessions").get("sessions")
        return list(sessions) if isinstance(sessions, list) else []

    def revoke_user_sessions(self, user_id: str) -> int:
        """Signs the user out everywhere; returns how many sessions ended."""
        revoked = self._request("DELETE", f"/users/{_seg(user_id)}/sessions").get("revoked")
        return int(revoked) if numeric(revoked) else 0

    def revoke_session(self, sid: str) -> None:
        """Ends one session (its ``sid``) and every token issued under it."""
        self._request("DELETE", "/sessions/" + _seg(sid))

    # -- internals -----------------------------------------------------------

    def _scope_for(self, method: str, path: str) -> str:
        if self.scope:
            return self.scope
        if method == "GET":
            return "management:users:read"
        return "management:sessions:write" if "/sessions" in path else "management:users:write"

    def _access_token(self, scope: str) -> str:
        with self._lock:
            cached = self._tokens.get(scope)
            if cached and cached[1] - 30 > time.time():
                return cached[0]
            config = discover(self.issuer, self.http, self.cache)
            response = self.http.request(
                "POST",
                str(config["token_endpoint"]),
                {
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                    "Authorization": basic_auth(self.client_id, self._client_secret),
                },
                form_body({"grant_type": "client_credentials", "scope": scope}),
            )
            body = response.json()
            if not response.ok or not isinstance(body, dict) or not isinstance(body.get("access_token"), str):
                raise error_from_response(response, "request_failed")
            expires_in = body.get("expires_in")
            self._tokens[scope] = (body["access_token"], time.time() + (expires_in if numeric(expires_in) else 300))
            return str(body["access_token"])

    def _request(self, method: str, path: str, body: Any = None) -> dict[str, Any]:
        scope = self._scope_for(method, path)
        headers = {"Authorization": "Bearer " + self._access_token(scope), "Accept": "application/json"}
        payload = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        response = self.http.request(method, f"{self.issuer}/api/v1{path}", headers, payload)
        if response.status == 204:
            return {}
        if not response.ok:
            if response.status == 401:
                with self._lock:  # revoked token or rotated secret: get a new token next time
                    self._tokens.pop(scope, None)
            raise error_from_response(response, "request_failed")
        data = response.json()
        if not isinstance(data, dict):
            raise NineError("request_failed", "the response is not a JSON object", response.status)
        return data
