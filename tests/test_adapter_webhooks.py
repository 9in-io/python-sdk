"""Adapter protocol v2 handler and webhooks: routes, status codes, signatures, process-once."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Mapping
from typing import Any

import pytest

from nine import (
    Adapter,
    AdapterHandler,
    AdapterUser,
    EventDeduplicator,
    MemoryCache,
    NineError,
    SignatureError,
    sign_payload,
    verify_signature,
    verify_webhook,
)

SECRET = "adapter-secret"
BASE = "/nine"


class Users(Adapter):
    def __init__(self) -> None:
        self.events: list[Mapping[str, Any]] = []
        self.queries: list[Mapping[str, Any]] = []

    def authenticate(self, identifier: Mapping[str, str], password: str) -> AdapterUser | str:
        value = identifier["value"].lower()
        if value == "bob@acme.test":
            return self.BLOCKED
        if value == "carol@acme.test" and password == "pw":
            return AdapterUser(id="3", email="carol@acme.test", blocked=True)
        if value == "dict@acme.test" and password == "pw":
            return {"id": 4, "email": "dict@acme.test", "extra": "dropped"}  # type: ignore[return-value]
        if value == "jane@acme.test" and password == "hunter2":
            return AdapterUser(id=42, email="jane@acme.test", email_verified=1, name="Jane", metadata={"plan": "pro"})
        return self.INVALID

    def find_user(self, query: Mapping[str, Any]) -> AdapterUser | None:
        self.queries.append(query)
        if query.get("id") == "42" or query.get("identifier", {}).get("value") == "jane@acme.test":
            return AdapterUser({"id": "42", "email": "jane@acme.test"})
        return None

    def on_event(self, event: Mapping[str, Any]) -> None:
        self.events.append(event)


def call(
    handler: AdapterHandler,
    route: str,
    payload: Any,
    *,
    secret: str = SECRET,
    method: str = "POST",
    path: str | None = None,
    request_id: str = "req_1",
    signed_path: str | None = None,
    timestamp: int | None = None,
    headers: dict[str, str] | None = None,
) -> Any:
    body = payload if isinstance(payload, (str, bytes)) else json.dumps(payload)
    path = path or f"{BASE}/{route}"
    sig = sign_payload(secret, "POST", signed_path or path, body, timestamp)
    sent = headers if headers is not None else {"9in-Signature": sig, "9in-Request-Id": request_id}
    return handler.handle(method, path, sent, body)


@pytest.fixture
def users() -> Users:
    return Users()


@pytest.fixture
def handler(users: Users) -> AdapterHandler:
    return AdapterHandler(SECRET, users)


def test_authenticate(handler: AdapterHandler) -> None:
    ok = call(handler, "authenticate", {"identifier": {"type": "email", "value": "jane@acme.test"}, "password": "hunter2"})
    assert ok.status == 200
    assert ok.json() == {
        "user": {"id": "42", "email": "jane@acme.test", "email_verified": True, "name": "Jane", "metadata": {"plan": "pro"}}
    }
    assert ok.headers["Content-Type"] == "application/json"
    # The response is signed over path#request-id and the exact body bytes.
    assert verify_signature(SECRET, ok.headers["9in-signature"], "POST", "/nine/authenticate#req_1", ok.body)
    assert not verify_signature(SECRET, ok.headers["9in-signature"], "POST", "/nine/authenticate#req_2", ok.body)

    wrong = call(handler, "authenticate", {"identifier": {"type": "email", "value": "jane@acme.test"}, "password": "nope"})
    assert (wrong.status, wrong.json()) == (401, {"error": "invalid_credentials"})
    assert verify_signature(SECRET, wrong.headers["9in-signature"], "POST", "/nine/authenticate#req_1", wrong.body)
    blocked = call(handler, "authenticate", {"identifier": {"type": "email", "value": "bob@acme.test"}, "password": "x"})
    assert (blocked.status, blocked.json()) == (403, {"error": "blocked"})
    flagged = call(handler, "authenticate", {"identifier": {"type": "email", "value": "carol@acme.test"}, "password": "pw"})
    assert flagged.status == 403
    as_dict = call(handler, "authenticate", {"identifier": {"type": "email", "value": "dict@acme.test"}, "password": "pw"})
    assert as_dict.json() == {"user": {"id": "4", "email": "dict@acme.test"}}


@pytest.mark.parametrize(
    "payload",
    [
        {"identifier": {"type": "email", "value": "jane@acme.test"}},
        {"identifier": {"type": "email", "value": "jane@acme.test"}, "password": 123},
        {"identifier": {"type": "fax", "value": "1"}, "password": "x"},
        {"identifier": {"type": "email", "value": ""}, "password": "x"},
        {"identifier": "jane@acme.test", "password": "x"},
        {"password": "x"},
    ],
)
def test_authenticate_bad_requests(payload: Any, handler: AdapterHandler) -> None:
    result = call(handler, "authenticate", payload)
    assert (result.status, result.json()) == (400, {"error": "invalid_request"})


def test_user_lookup(handler: AdapterHandler, users: Users) -> None:
    assert call(handler, "user", {"id": "42"}).json()["user"]["id"] == "42"
    assert call(handler, "user", {"id": 42}).status == 200
    assert users.queries[-1] == {"id": "42"}
    assert call(handler, "user", {"identifier": {"type": "email", "value": "jane@acme.test"}}).status == 200
    assert users.queries[-1] == {"identifier": {"type": "email", "value": "jane@acme.test"}}
    missing = call(handler, "user", {"id": "7"})
    assert (missing.status, missing.json()) == (404, {"error": "not_found"})
    for bad in [{}, {"id": ""}, {"id": True}, {"identifier": {"type": "x", "value": "y"}}]:
        assert call(handler, "user", bad).status == 400


def test_events(handler: AdapterHandler, users: Users) -> None:
    event = {
        "id": "evt_1",
        "event_type": "otp.requested",
        "created_at": "2026-11-09T08:00:00.000Z",
        "data": {"user_id": "42", "channel": "email", "to": "jane@acme.test", "code": "482913"},
    }
    result = call(handler, "event", event)
    assert (result.status, result.body) == (204, b"")
    assert "Content-Type" not in result.headers
    assert verify_signature(SECRET, result.headers["9in-signature"], "POST", "/nine/event#req_1", b"")
    assert users.events == [event]
    call(handler, "event", {"event_type": "user.updated", "data": "oops"})
    assert users.events[-1]["data"] == {}
    assert call(handler, "event", {"data": {}}).status == 400

    class Minimal(Adapter):
        def authenticate(self, identifier: Mapping[str, str], password: str) -> str:
            return self.INVALID

        def find_user(self, query: Mapping[str, Any]) -> None:
            return None

    assert call(AdapterHandler(SECRET, Minimal()), "event", {"event_type": "user.created"}).status == 204


def test_signature_checks(handler: AdapterHandler) -> None:
    payload = {"id": "42"}
    for kwargs in [
        {"secret": "wrong"},
        {"signed_path": "/elsewhere/user"},
        {"timestamp": int(time.time()) - 301},
        {"timestamp": int(time.time()) + 301},
        {"headers": {}},
        {"headers": {"9in-signature": "garbage"}},
    ]:
        result = call(handler, "user", payload, **kwargs)
        assert (result.status, result.json()) == (401, {"error": "invalid_signature"})
        assert "9in-signature" not in result.headers
    # A body changed after signing.
    body = json.dumps(payload)
    sig = sign_payload(SECRET, "POST", "/nine/user", body)
    assert handler.handle("POST", "/nine/user", {"9in-signature": sig}, body.replace("42", "43")).status == 401


def test_secret_rotation_and_header_forms(users: Users) -> None:
    handler = AdapterHandler(["new-secret", "old-secret"], users)
    result = call(handler, "user", {"id": "42"}, secret="old-secret")
    assert result.status == 200
    # Responses are signed with the first secret.
    assert verify_signature("new-secret", result.headers["9in-signature"], "POST", "/nine/user#req_1", result.body)
    body = '{"id":"42"}'
    sig = sign_payload("new-secret", "POST", "/nine/user", body)
    for headers in [{"9IN-SIGNATURE": sig}, [("9in-signature", sig)], {"9in-signature": [sig]}]:
        assert handler.handle("post", "/nine/user?x=1", headers, body.encode()).status == 200
    with pytest.raises(ValueError):
        AdapterHandler("", users)
    with pytest.raises(ValueError):
        AdapterHandler(["", None], users)  # type: ignore[list-item]


def test_methods_json_and_routes(handler: AdapterHandler) -> None:
    get = call(handler, "user", {"id": "42"}, method="GET")
    assert (get.status, get.headers["Allow"]) == (405, "POST")
    for body in ["not json", "[1,2]", '"text"', b"\xff\xfe"]:
        result = call(handler, "user", body)
        assert (result.status, result.json()) == (400, {"error": "invalid_json"})
        assert "9in-signature" in result.headers
    assert call(handler, "user", "").status == 400  # an empty object: no id or identifier
    unknown = call(handler, "unknown", {})
    assert (unknown.status, unknown.json()) == (404, {"error": "not_found"})


def test_adapter_errors_propagate(users: Users) -> None:
    class Broken(Users):
        def find_user(self, query: Mapping[str, Any]) -> AdapterUser | None:
            raise RuntimeError("database down")

    with pytest.raises(RuntimeError):
        call(AdapterHandler(SECRET, Broken()), "user", {"id": "42"})


def test_adapter_user() -> None:
    user = AdapterUser({"id": 7, "email": "x@acme.test"}, name="X", blocked=0, metadata={"a": 1}, password="never-sent")
    assert user.to_dict() == {"id": "7", "email": "x@acme.test", "name": "X", "blocked": False, "metadata": {"a": 1}}
    assert user.id == "7" and not user.blocked and user.get("email") == "x@acme.test" and user.get("nope", 1) == 1
    assert AdapterUser(id="1", metadata="bad").to_dict() == {"id": "1", "metadata": None}
    assert AdapterUser(id="1", email_verified=None).to_dict() == {"id": "1", "email_verified": None}
    assert AdapterUser(id="1") == AdapterUser({"id": 1})
    assert "x@acme.test" in repr(user)
    for bad in [{}, {"id": ""}, {"id": None}]:
        with pytest.raises(ValueError):
            AdapterUser(bad)


# ---------------------------------------------------------------------------
# Webhooks

WEBHOOK_SECRET = "whsec_test"
EVENT = {
    "id": "evt_1",
    "event_type": "user.created",
    "created_at": "2026-11-09T08:00:00.000Z",
    "tenant": "tnt_1",
    "environment": "production",
    "data": {"user": {"id": "usr_1"}},
}


def signed(
    event: Any = EVENT, *, secret: str = WEBHOOK_SECRET, path: str = "/nine/webhook", timestamp: int | None = None
) -> tuple[bytes, str]:
    body = (event if isinstance(event, str) else json.dumps(event)).encode()
    return body, sign_payload(secret, "POST", path, body, timestamp)


def test_verify_webhook() -> None:
    body, sig = signed()
    assert verify_webhook(WEBHOOK_SECRET, body, sig, "/nine/webhook") == EVENT
    assert verify_webhook(WEBHOOK_SECRET, body.decode(), sig, "/nine/webhook") == EVENT
    assert verify_webhook(["whsec_new", WEBHOOK_SECRET], body, sig, "/nine/webhook")["id"] == "evt_1"
    late_body, late_sig = signed(timestamp=int(time.time()) - 400)
    assert verify_webhook(WEBHOOK_SECRET, late_body, late_sig, "/nine/webhook", tolerance=600)["id"] == "evt_1"


@pytest.mark.parametrize(
    ("case", "reason"),
    [
        ("wrong secret", "mismatch"),
        ("altered body", "mismatch"),
        ("other path", "mismatch"),
        ("no signature", "missing"),
        ("too old", "expired"),
        ("not a POST", "mismatch"),
        ("garbled", "malformed"),
    ],
)
def test_webhook_refusals(case: str, reason: str) -> None:
    body, sig = signed()
    args: dict[str, Any] = {"secret": WEBHOOK_SECRET, "body": body, "signature": sig, "path": "/nine/webhook"}
    if case == "wrong secret":
        args["secret"] = "whsec_wrong"
    elif case == "altered body":
        args["body"] = body.replace(b"user.created", b"user.deleted")
    elif case == "other path":
        args["path"] = "/elsewhere"
    elif case == "no signature":
        args["signature"] = None
    elif case == "too old":
        args["body"], args["signature"] = signed(timestamp=int(time.time()) - 301)
    elif case == "not a POST":
        args["method"] = "PUT"
    elif case == "garbled":
        args["signature"] = "t=now,v1=xyz"
    with pytest.raises(SignatureError) as caught:
        verify_webhook(**args)
    assert caught.value.status == 401
    assert caught.value.reason == reason


@pytest.mark.parametrize("payload", ["not json", "[1]", '{"id": 1, "event_type": "x"}', '{"event_type": "user.created"}', '{"id": "evt"}'])
def test_webhook_bad_payloads(payload: str) -> None:
    body, sig = signed(payload)
    with pytest.raises(NineError) as caught:
        verify_webhook(WEBHOOK_SECRET, body, sig, "/nine/webhook")
    assert (caught.value.error, caught.value.status) == ("invalid_payload", 400)
    assert not isinstance(caught.value, SignatureError)


def test_webhook_data_defaults_to_an_object() -> None:
    body, sig = signed({"id": "evt_2", "event_type": "webhook.test"})
    assert verify_webhook(WEBHOOK_SECRET, body, sig, "/nine/webhook")["data"] == {}


def test_deduplicator_outcomes() -> None:
    cache = MemoryCache()
    dedupe = EventDeduplicator(cache)
    runs: list[str] = []
    assert dedupe.process("evt_1", lambda: runs.append("a")) == EventDeduplicator.PROCESSED == "processed"
    assert dedupe.process("evt_1", lambda: runs.append("b")) == EventDeduplicator.DUPLICATE == "duplicate"
    assert runs == ["a"]
    assert cache.get("nine:event:evt_1") == "done"

    def boom() -> None:
        raise RuntimeError("handler failed")

    with pytest.raises(RuntimeError):
        dedupe.process("evt_2", boom)
    assert cache.get("nine:event:evt_2") is None  # released: 9in's retry runs it
    assert dedupe.process("evt_2", lambda: runs.append("retry")) == "processed"
    with pytest.raises(NineError):
        dedupe.process("", lambda: None)


def test_deduplicator_in_progress_and_concurrency() -> None:
    cache = MemoryCache()
    dedupe = EventDeduplicator(cache, claim_ttl=60)
    started, release = threading.Event(), threading.Event()
    outcomes: list[str] = []

    def slow() -> None:
        started.set()
        release.wait(5)

    first = threading.Thread(target=lambda: outcomes.append(dedupe.process("evt_slow", slow)))
    first.start()
    started.wait(5)
    assert dedupe.process("evt_slow", lambda: None) == EventDeduplicator.IN_PROGRESS == "in_progress"
    release.set()
    first.join()
    assert outcomes == ["processed"]

    runs: list[int] = []
    lock = threading.Lock()
    barrier = threading.Barrier(10)

    def deliver(i: int) -> None:
        barrier.wait()

        def handle() -> None:
            with lock:
                runs.append(i)
            time.sleep(0.05)

        dedupe.process("evt_race", handle)

    threads = [threading.Thread(target=deliver, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(runs) == 1


def test_deduplicator_claim_expires(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [100.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    cache = MemoryCache()
    cache.add("nine:event:evt_stuck", "processing", 300)  # a worker died mid-handler
    dedupe = EventDeduplicator(cache)
    assert dedupe.process("evt_stuck", lambda: None) == "in_progress"
    clock[0] += 301
    assert dedupe.process("evt_stuck", lambda: None) == "processed"
