"""Adapter protocol v2: keep users in your own database and let 9in sign them in.

9in POSTs to ``<base>/authenticate`` (check a password), ``<base>/user`` (look a user up) and
``<base>/event`` (notifications such as ``otp.requested``). :class:`AdapterHandler` verifies
each request's ``9in-signature``, routes it to your :class:`Adapter` and signs the answer.

    class MyUsers(Adapter):
        def authenticate(self, identifier, password):
            user = db.find_by_login(identifier["type"], identifier["value"])
            if user is None or not check_password(password, user.hash):
                return self.INVALID
            return self.BLOCKED if user.disabled else AdapterUser(id=str(user.id), email=user.email)

        def find_user(self, query):
            user = db.get(query["id"]) if "id" in query else db.find_by_login(**query["identifier"])
            return AdapterUser(id=str(user.id), email=user.email) if user else None

    handler = AdapterHandler(nine.env.get("ADAPTER_SECRET"), MyUsers())
    response = handler.handle(request.method, request.path, request.headers, request.body)
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar, Protocol, runtime_checkable

from ._util import compact_json
from .signature import DEFAULT_TOLERANCE, REQUEST_ID_HEADER, SIGNATURE_HEADER, sign_payload, verify_signature

__all__ = ["Adapter", "AdapterUser", "AdapterHandler", "AdapterResponse", "INVALID", "BLOCKED"]

INVALID = "invalid"
BLOCKED = "blocked"
IDENTIFIER_TYPES = ("email", "username", "phone")


class AdapterUser:
    """A user from your database in the shape 9in expects (snake_case OIDC claim names).

    ``id`` (your id, required), ``email``, ``email_verified``, ``phone_number``,
    ``phone_number_verified``, ``username``, ``name``, ``given_name``, ``family_name``,
    ``picture``, ``locale``, ``zoneinfo``, ``birthdate``, ``blocked`` and ``metadata`` (passed
    through to tokens under the ``app`` claim). Unknown keys are dropped.

        AdapterUser(id="42", email="jane@acme.com", email_verified=True, name="Jane")
        AdapterUser({"id": "42", "email": "jane@acme.com"})
    """

    FIELDS: ClassVar[tuple[str, ...]] = (
        "id",
        "email",
        "email_verified",
        "phone_number",
        "phone_number_verified",
        "username",
        "name",
        "given_name",
        "family_name",
        "picture",
        "locale",
        "zoneinfo",
        "birthdate",
        "blocked",
        "metadata",
    )
    _FLAGS: ClassVar[tuple[str, ...]] = ("email_verified", "phone_number_verified", "blocked")

    def __init__(self, data: Mapping[str, Any] | None = None, **fields: Any) -> None:
        merged = {**(dict(data) if data else {}), **fields}
        if merged.get("id") is None or str(merged["id"]) == "":
            raise ValueError("an adapter user needs an id")
        clean = {k: merged[k] for k in self.FIELDS if k in merged}
        clean["id"] = str(clean["id"])
        for flag in self._FLAGS:
            if clean.get(flag) is not None:
                clean[flag] = bool(clean[flag])
        if "metadata" in clean and clean["metadata"] is not None and not isinstance(clean["metadata"], Mapping):
            clean["metadata"] = None
        if isinstance(clean.get("metadata"), Mapping):
            clean["metadata"] = dict(clean["metadata"])
        self._data = clean

    @property
    def id(self) -> str:
        return str(self._data["id"])

    @property
    def blocked(self) -> bool:
        return bool(self._data.get("blocked"))

    def get(self, name: str, default: Any = None) -> Any:
        return self._data.get(name, default)

    def to_dict(self) -> dict[str, Any]:
        """The JSON object sent to 9in."""
        return dict(self._data)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, AdapterUser) and other._data == self._data

    def __repr__(self) -> str:
        return f"AdapterUser({self._data!r})"


@runtime_checkable
class Adapter(Protocol):
    """Your user database, as 9in sees it. Subclass it (or match its methods).

    Identifiers are ``{"type": "email" | "username" | "phone", "value": "…"}``.
    """

    INVALID: ClassVar[str] = INVALID
    BLOCKED: ClassVar[str] = BLOCKED

    def authenticate(self, identifier: Mapping[str, str], password: str) -> AdapterUser | str:
        """Checks a password: the user, ``INVALID`` (unknown user or wrong password; 9in does not
        tell them apart) or ``BLOCKED``. A user with ``blocked=True`` counts as blocked."""
        ...

    def find_user(self, query: Mapping[str, Any]) -> AdapterUser | None:
        """The user for ``{"id": "…"}`` or ``{"identifier": {"type": …, "value": …}}``, or None."""
        ...

    def on_event(self, event: Mapping[str, Any]) -> None:
        """Notifications: ``otp.requested`` (deliver ``data.code`` to ``data.to`` over
        ``data.channel``), ``user.created``, ``user.updated``, ``user.password_changed``,
        ``session.revoked``. ``data.user_id`` is your id."""
        return None


@dataclass
class AdapterResponse:
    """The signed answer to send back to 9in."""

    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""

    def json(self) -> Any:
        return json.loads(self.body) if self.body else None


def _header(headers: Mapping[str, Any] | Sequence[tuple[str, str]], name: str) -> str | None:
    items = headers.items() if isinstance(headers, Mapping) else headers
    for key, value in items:
        if str(key).lower().replace("_", "-") == name:
            if isinstance(value, (list, tuple)):
                value = value[0] if value else None
            return None if value is None else str(value)
    return None


def _identifier(value: Any) -> dict[str, str] | None:
    if not isinstance(value, Mapping):
        return None
    kind, text = value.get("type"), value.get("value")
    if kind not in IDENTIFIER_TYPES or not isinstance(text, str) or text == "":
        return None
    return {"type": str(kind), "value": text}


def _as_user(value: Any) -> AdapterUser | None:
    if isinstance(value, AdapterUser):
        return value
    if isinstance(value, Mapping):
        return AdapterUser(value)
    return None


class AdapterHandler:
    """Serves adapter protocol v2 for any framework.

    ``secret``: the adapter secret from the console (Connections → User database); pass
    several during rotation (responses are signed with the first). ``path`` given to
    :meth:`handle` is the request path exactly as 9in called it (no query string), ending in
    ``/authenticate``, ``/user`` or ``/event``.

    Status codes: 200 with ``{"user": …}``, 401 ``invalid_credentials``, 403 ``blocked``, 404
    ``not_found``, 204 for events, 400 ``invalid_json`` / ``invalid_request``, 401
    ``invalid_signature``, 405 for other methods. Errors raised by your adapter propagate
    (answer 500; 9in then shows "temporarily unavailable").
    """

    def __init__(self, secret: str | Sequence[str], adapter: Adapter, *, tolerance: int = DEFAULT_TOLERANCE) -> None:
        secrets = [secret] if isinstance(secret, str) else list(secret or [])
        self._secrets = [s for s in secrets if isinstance(s, str) and s]
        if not self._secrets:
            raise ValueError("an adapter secret is required (NINE_ADAPTER_SECRET)")
        self.adapter = adapter
        self.tolerance = int(tolerance)

    def handle(
        self,
        method: str,
        path: str,
        headers: Mapping[str, Any] | Sequence[tuple[str, str]],
        body: bytes | str,
    ) -> AdapterResponse:
        raw = body.encode("utf-8") if isinstance(body, str) else bytes(body or b"")
        path = path.split("?", 1)[0]
        if method.upper() != "POST":
            return AdapterResponse(405, {"Allow": "POST", "Content-Type": "text/plain"}, b"Method not allowed")
        if not verify_signature(self._secrets, _header(headers, SIGNATURE_HEADER), "POST", path, raw, tolerance=self.tolerance):
            return AdapterResponse(401, {"Content-Type": "application/json"}, b'{"error":"invalid_signature"}')
        request_id = _header(headers, REQUEST_ID_HEADER) or ""

        def respond(status: int, payload: Any) -> AdapterResponse:
            text = b"" if payload is None else compact_json(payload).encode("utf-8")
            out = {SIGNATURE_HEADER: sign_payload(self._secrets[0], "POST", f"{path}#{request_id}", text)}
            if text:
                out["Content-Type"] = "application/json"
            return AdapterResponse(status, out, text)

        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeDecodeError, RecursionError):
            return respond(400, {"error": "invalid_json"})
        if not isinstance(data, dict):
            return respond(400, {"error": "invalid_json"})

        route = path.rsplit("/", 1)[-1]
        if route == "authenticate":
            identifier = _identifier(data.get("identifier"))
            password = data.get("password")
            if identifier is None or not isinstance(password, str):
                return respond(400, {"error": "invalid_request"})
            result = self.adapter.authenticate(identifier, password)
            user = _as_user(result)
            if result == BLOCKED or (user is not None and user.blocked):
                return respond(403, {"error": "blocked"})
            if user is None:
                return respond(401, {"error": "invalid_credentials"})
            return respond(200, {"user": user.to_dict()})

        if route == "user":
            query: dict[str, Any]
            raw_id = data.get("id")
            if isinstance(raw_id, (str, int)) and not isinstance(raw_id, bool) and str(raw_id) != "":
                query = {"id": str(raw_id)}
            else:
                identifier = _identifier(data.get("identifier"))
                if identifier is None:
                    return respond(400, {"error": "invalid_request"})
                query = {"identifier": identifier}
            found = _as_user(self.adapter.find_user(query))
            return respond(200, {"user": found.to_dict()}) if found is not None else respond(404, {"error": "not_found"})

        if route == "event":
            if not isinstance(data.get("event_type"), str):
                return respond(400, {"error": "invalid_request"})
            if not isinstance(data.get("data"), dict):
                data["data"] = {}
            on_event = getattr(self.adapter, "on_event", None)
            if callable(on_event):
                on_event(data)
            return respond(204, None)

        return respond(404, {"error": "not_found"})
