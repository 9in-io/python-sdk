"""Webhooks from 9in: signature verification and processing each event once.

    event = verify_webhook(nine.env.get("WEBHOOK_SECRET"), request_body, request.headers.get("9in-signature"), "/nine/webhook")
    outcome = dedupe.process(event["id"], lambda: handle(event))
    return 409 if outcome == EventDeduplicator.IN_PROGRESS else 204

An event is ``{id, event_type, created_at, tenant, environment, data}`` (snake_case, ISO 8601
UTC times); ``data["user"]`` is the user it is about, or None. Its ``id`` stays the same on
every retry and redelivery.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from typing import Any, ClassVar

from .cache import Cache
from .errors import NineError, SignatureError
from .signature import DEFAULT_TOLERANCE, assert_signature

__all__ = ["verify_webhook", "EventDeduplicator", "EVENTS", "EVENT_ID_HEADER", "EVENT_TYPE_HEADER", "DELIVERY_ID_HEADER"]

EVENTS = (
    "user.created",
    "user.updated",
    "user.deleted",
    "user.login",
    "user.login_failed",
    "user.password_changed",
    "user.mfa_enabled",
    "user.mfa_disabled",
    "user.sessions_revoked",
    "session.revoked",
    "token.revoked",
    "webhook.test",
)
EVENT_ID_HEADER = "9in-event-id"
EVENT_TYPE_HEADER = "9in-event-type"
DELIVERY_ID_HEADER = "9in-delivery-id"


def verify_webhook(
    secret: str | Sequence[str],
    body: bytes | str,
    signature: str | None,
    path: str,
    *,
    method: str = "POST",
    tolerance: int = DEFAULT_TOLERANCE,
) -> dict[str, Any]:
    """Verifies a webhook request and returns the event.

    ``body`` is the raw request body (before any JSON parsing), ``signature`` the
    ``9in-signature`` header, ``path`` the path 9in posted to (as in your endpoint URL, without
    the query string). Several secrets are accepted while you rotate them.

    Raises :class:`SignatureError` (401; ``.reason`` says why) or :class:`NineError`
    ``invalid_payload`` (400) when the body is not a JSON event.
    """
    if method.upper() != "POST":
        raise SignatureError("mismatch", "webhooks are POST requests")
    assert_signature(secret, signature, "POST", path, body, tolerance=tolerance)
    try:
        event = json.loads(body.decode("utf-8") if isinstance(body, (bytes, bytearray)) else body)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise NineError("invalid_payload", "webhook body is not JSON", 400) from None
    if not isinstance(event, dict) or not isinstance(event.get("id"), str) or not isinstance(event.get("event_type"), str):
        raise NineError("invalid_payload", "webhook body is not a 9in event", 400)
    if not isinstance(event.get("data"), dict):
        event["data"] = {}
    return event


class EventDeduplicator:
    """Runs a handler at most once per event id. 9in retries until it gets a 2xx (about a day).

    - ``processed``: first delivery, the handler succeeded → answer 2xx.
    - ``duplicate``: already processed → answer 2xx so 9in stops retrying.
    - ``in_progress``: another delivery of the same event is running → answer 409 so 9in tries
      again later.
    - The handler raised: the id is released and the error re-raised → answer 5xx so 9in retries.

    The cache's ``add`` must be atomic across your processes (Redis ``SET NX``, Django's
    ``cache.add`` on Redis or memcached, a database with a unique key). :class:`nine.MemoryCache`
    covers one process.
    """

    PROCESSED: ClassVar[str] = "processed"
    DUPLICATE: ClassVar[str] = "duplicate"
    IN_PROGRESS: ClassVar[str] = "in_progress"

    def __init__(self, cache: Cache, *, ttl: int = 7 * 24 * 3600, claim_ttl: int = 300, prefix: str = "nine:event:") -> None:
        self.cache = cache
        self.ttl = int(ttl)
        self.claim_ttl = int(claim_ttl)
        self.prefix = prefix

    def process(self, event_id: str, handler: Callable[[], Any]) -> str:
        """``processed``, ``duplicate`` or ``in_progress``; re-raises the handler's error after releasing the claim."""
        if not isinstance(event_id, str) or not event_id:
            raise NineError("invalid_event", "an event id is required")
        key = self.prefix + event_id
        if not self.cache.add(key, "processing", self.claim_ttl):
            return self.DUPLICATE if self.cache.get(key) == "done" else self.IN_PROGRESS
        try:
            handler()
        except BaseException:
            self.cache.delete(key)
            raise
        self.cache.set(key, "done", self.ttl)
        return self.PROCESSED
