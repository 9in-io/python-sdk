"""Hybrid (revocation-aware) verification: modes, introspection, caching, eviction by webhook events."""

from __future__ import annotations

import threading
import time
from typing import Any

import pytest

import nine
from nine import HybridTokenVerifier, InsufficientScopeError, InvalidTokenError, MemoryCache, NineError, create_token_verifier
from support import AUDIENCE, CLIENT_ID, CLIENT_SECRET, ISSUER, FakeTenant, access_token, response


def hybrid(tenant: FakeTenant, **kw: Any) -> HybridTokenVerifier:
    options: dict[str, Any] = {"audience": AUDIENCE, "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET, "http": tenant.http}
    options.update(kw)
    return HybridTokenVerifier(ISSUER, **options)


class Live:
    """Introspection answers: active unless revoked; counts calls."""

    def __init__(self, tenant: FakeTenant) -> None:
        self.revoked: set[str] = set()
        self.calls = 0
        self.opaque: dict[str, dict[str, Any]] = {}
        tenant.introspection = self

    def __call__(self, token: str) -> dict[str, Any]:
        self.calls += 1
        if token in self.revoked:
            return {"active": False}
        if token in self.opaque:
            return {"active": True, "token_type": "access_token", **self.opaque[token]}
        if token.startswith("9in_at_"):
            return {"active": False}
        claims = nine._jwt.unverified_claims(token)
        return {"active": True, "token_type": "access_token", **claims}


def test_default_mode_depends_on_credentials(tenant: FakeTenant) -> None:
    assert HybridTokenVerifier(ISSUER, http=tenant.http).mode == "local"
    assert hybrid(tenant).mode == "hybrid"
    assert hybrid(tenant, mode="introspect").mode == "introspect"
    for mode in ["hybrid", "introspect"]:
        with pytest.raises(NineError) as caught:
            HybridTokenVerifier(ISSUER, mode=mode, client_id=CLIENT_ID)
        assert caught.value.error == "invalid_options"
    with pytest.raises(NineError):
        hybrid(tenant, mode="remote")


def test_local_mode_never_introspects(tenant: FakeTenant) -> None:
    live = Live(tenant)
    token = access_token(tenant.signing)  # type: ignore[arg-type]
    v = HybridTokenVerifier(ISSUER, audience=AUDIENCE, http=tenant.http)
    live.revoked.add(token)
    assert v.verify(token)["sub"] == "usr_123"  # revoked, but local mode can't know
    assert live.calls == 0
    with pytest.raises(InvalidTokenError) as caught:
        v.verify("9in_at_opaque")
    assert caught.value.description == "opaque tokens need hybrid or introspect mode"


def test_hybrid_introspects_once_and_caches(tenant: FakeTenant) -> None:
    live = Live(tenant)
    token = access_token(tenant.signing)  # type: ignore[arg-type]
    v = hybrid(tenant)
    for _ in range(3):
        assert v.verify(f"Bearer {token}", scope="orders:read")["sub"] == "usr_123"
    assert live.calls == 1
    request = next(r for r in tenant.http.requests if r.path.endswith("/introspect"))
    assert request.header(
        "Authorization",
    ).startswith("Basic ")  # type: ignore[union-attr]
    assert request.form == {"token": token}
    # The local check still runs every time: scope and audience apply per call.
    with pytest.raises(InsufficientScopeError):
        v.verify(token, scope="admin")
    with pytest.raises(InvalidTokenError):
        v.verify(token, audience="https://other")
    assert live.calls == 1


def test_introspect_mode_asks_every_time(tenant: FakeTenant) -> None:
    live = Live(tenant)
    token = access_token(tenant.signing)  # type: ignore[arg-type]
    v = hybrid(tenant, mode="introspect")
    v.verify(token)
    v.verify(token)
    assert live.calls == 2
    live.revoked.add(token)
    with pytest.raises(InvalidTokenError) as caught:
        v.verify(token)
    assert caught.value.description == "token revoked"


def test_local_check_runs_before_introspection(tenant: FakeTenant) -> None:
    live = Live(tenant)
    v = hybrid(tenant)
    with pytest.raises(InvalidTokenError):
        v.verify(access_token(tenant.signing, exp=1))  # type: ignore[arg-type]
    with pytest.raises(InvalidTokenError):
        v.verify("not-a-token")
    assert live.calls == 0


def test_cached_answer_lifetime(monkeypatch: pytest.MonkeyPatch, tenant: FakeTenant) -> None:
    clock = [1_800_000_000.0]
    monkeypatch.setattr(time, "time", lambda: clock[0])
    live = Live(tenant)
    long_lived = access_token(tenant.signing, iat=int(clock[0]), exp=int(clock[0]) + 3600)  # type: ignore[arg-type]
    v = hybrid(tenant, cache_ttl=300)
    v.verify(long_lived)
    clock[0] += 299
    v.verify(long_lived)
    assert live.calls == 1
    clock[0] += 2  # past cache_ttl: ask again
    v.verify(long_lived)
    assert live.calls == 2

    # Never past the token's own expiry: one second after exp (still inside the local check's
    # 30 s leeway) the cached answer is gone and 9in is asked again.
    short = access_token(tenant.signing, iat=int(clock[0]), exp=int(clock[0]) + 60, jti="short")  # type: ignore[arg-type]
    v.verify(short)
    calls = live.calls
    clock[0] += 59
    v.verify(short)
    assert live.calls == calls
    clock[0] += 2
    live.revoked.add(short)  # 9in reports expired tokens as inactive
    with pytest.raises(InvalidTokenError):
        v.verify(short)
    assert live.calls == calls + 1


def test_refusals_are_cached_until_expiry(monkeypatch: pytest.MonkeyPatch, tenant: FakeTenant) -> None:
    clock = [1_800_000_000.0]
    monkeypatch.setattr(time, "time", lambda: clock[0])
    live = Live(tenant)
    token = access_token(tenant.signing, iat=int(clock[0]), exp=int(clock[0]) + 3600)  # type: ignore[arg-type]
    live.revoked.add(token)
    v = hybrid(tenant, cache_ttl=300)
    for _ in range(3):
        with pytest.raises(InvalidTokenError):
            v.verify(token)
    assert live.calls == 1
    clock[0] += 3000  # far past cache_ttl, still before exp: a revoked token never comes back
    with pytest.raises(InvalidTokenError):
        v.verify(token)
    assert live.calls == 1


def test_opaque_tokens(monkeypatch: pytest.MonkeyPatch, tenant: FakeTenant) -> None:
    clock = [1_800_000_000.0]
    monkeypatch.setattr(time, "time", lambda: clock[0])
    live = Live(tenant)
    now = int(clock[0])
    live.opaque["9in_at_good"] = {
        "iss": ISSUER,
        "sub": "usr_9",
        "aud": AUDIENCE,
        "scope": "orders:read",
        "exp": now + 600,
        "jti": "j9",
        "sid": "s9",
        "client_id": CLIENT_ID,
    }
    live.opaque["9in_at_other_api"] = {**live.opaque["9in_at_good"], "aud": "https://other"}
    live.opaque["9in_at_foreign"] = {**live.opaque["9in_at_good"], "iss": "https://evil.example"}
    v = hybrid(tenant)
    assert v.verify("9in_at_good", scope="orders:read")["sub"] == "usr_9"
    assert v.verify("Bearer 9in_at_good")["jti"] == "j9"
    assert live.calls == 1
    with pytest.raises(InsufficientScopeError):
        v.verify("9in_at_good", scope="orders:write")
    with pytest.raises(InvalidTokenError) as caught:
        v.verify("9in_at_other_api")
    assert caught.value.description == "audience mismatch"
    with pytest.raises(InvalidTokenError):
        v.verify("9in_at_foreign")
    # An unknown opaque token: refused, and the refusal remembered for a minute.
    calls = live.calls
    for _ in range(2):
        with pytest.raises(InvalidTokenError) as caught:
            v.verify("9in_at_unknown")
        assert caught.value.description == "token is not active"
    assert live.calls == calls + 1
    clock[0] += 61
    with pytest.raises(InvalidTokenError):
        v.verify("9in_at_unknown")
    assert live.calls == calls + 2


def test_refresh_tokens_are_not_access_tokens(tenant: FakeTenant) -> None:
    tenant.introspection = lambda token: {"active": True, "token_type": "refresh_token", "iss": ISSUER, "exp": int(time.time()) + 60}
    with pytest.raises(InvalidTokenError):
        hybrid(tenant).verify("9in_at_looks_opaque")


def test_introspection_failures_raise(tenant: FakeTenant) -> None:
    token = access_token(tenant.signing)  # type: ignore[arg-type]
    v = hybrid(tenant, client_secret="wrong")
    with pytest.raises(NineError) as caught:
        v.verify(token)
    assert caught.value.error == "invalid_client"
    assert caught.value.status == 401
    assert not isinstance(caught.value, InvalidTokenError)
    tenant.http.on("POST", ISSUER + "/oauth/introspect", response(200, b"not json"))
    with pytest.raises(NineError) as caught:
        hybrid(tenant).verify(token)
    assert caught.value.error == "introspection_failed"


def test_handle_event_evicts(tenant: FakeTenant) -> None:
    live = Live(tenant)
    a = access_token(tenant.signing, jti="ja", sid="sa", sub="usr_a")  # type: ignore[arg-type]
    b = access_token(tenant.signing, jti="jb", sid="sb", sub="usr_b")  # type: ignore[arg-type]
    v = hybrid(tenant)

    def warm() -> None:
        v.verify(a)
        v.verify(b)

    warm()
    assert live.calls == 2
    live.revoked.add(a)
    assert v.verify(a)  # cached until 9in tells us
    assert v.handle_event({"event_type": "token.revoked", "data": {"token_type": "refresh_token", "jti": "ja"}}) == 0
    assert v.handle_event({"event_type": "token.revoked", "data": {"token_type": "access_token", "jti": "ja"}}) == 1
    with pytest.raises(InvalidTokenError):
        v.verify(a)
    live.revoked.clear()
    v.clear()

    warm()
    assert v.handle_event({"event_type": "session.revoked", "data": {"sid": "sb"}}) == 1
    for event_type in ["user.sessions_revoked", "user.deleted", "user.updated", "user.password_changed"]:
        warm()
        assert v.handle_event({"event_type": event_type, "data": {"user": {"id": "usr_a"}}}) == 1
    # Events that don't make anything stale.
    for event in [
        {"event_type": "user.created", "data": {"user": {"id": "usr_a"}}},
        {"event_type": "user.login", "data": {"user": {"id": "usr_a"}}},
        {"event_type": "user.updated", "data": {"user": None}},
        {"event_type": "session.revoked", "data": {}},
        {"event_type": "webhook.test"},
        {},
    ]:
        assert v.handle_event(event) == 0


def test_shared_cache_answers_and_eviction(tenant: FakeTenant) -> None:
    live = Live(tenant)
    shared = MemoryCache()
    token = access_token(tenant.signing, jti="jx", sid="sx", sub="usr_x")  # type: ignore[arg-type]
    worker_1 = hybrid(tenant, cache=shared)
    worker_2 = hybrid(tenant, cache=shared)
    worker_1.verify(token)
    worker_2.verify(token)
    assert live.calls == 1  # the second worker used the first one's answer
    live.revoked.add(token)
    # The webhook reached worker 2 only; worker 1 sees the eviction through the shared cache.
    assert worker_2.handle_event({"event_type": "user.deleted", "data": {"user": {"id": "usr_x"}}}) == 1
    with pytest.raises(InvalidTokenError):
        worker_1.verify(token)
    assert live.calls == 2
    # clear() starts a new generation of keys.
    worker_1.clear()
    with pytest.raises(InvalidTokenError):
        worker_2.verify(token)  # worker 2 still remembers the refusal under the old generation…
    fresh = hybrid(tenant, cache=shared)
    with pytest.raises(InvalidTokenError):
        fresh.verify(token)
    assert live.calls == 3  # …a new worker reads the new generation and asks again


def test_concurrent_identical_introspections_are_shared(tenant: FakeTenant) -> None:
    calls: list[str] = []
    lock = threading.Lock()

    def slow(token: str) -> dict[str, Any]:
        with lock:
            calls.append(token)
        time.sleep(0.1)
        return {"active": True, "token_type": "access_token", **nine._jwt.unverified_claims(token)}

    tenant.introspection = slow
    token = access_token(tenant.signing)  # type: ignore[arg-type]
    v = hybrid(tenant, mode="introspect")
    results: list[dict[str, Any]] = []
    threads = [threading.Thread(target=lambda: results.append(v.verify(token))) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(results) == 8
    assert len(calls) == 1


def test_create_token_verifier_from_env(monkeypatch: pytest.MonkeyPatch, tenant: FakeTenant) -> None:
    with pytest.raises(NineError):
        create_token_verifier()
    monkeypatch.setenv("NINE_ISSUER", ISSUER)
    monkeypatch.setenv("NINE_AUDIENCE", AUDIENCE)
    assert create_token_verifier(http=tenant.http).mode == "local"
    monkeypatch.setenv("NINE_CLIENT_ID", CLIENT_ID)
    monkeypatch.setenv("NINE_CLIENT_SECRET", CLIENT_SECRET)
    v = create_token_verifier(http=tenant.http)
    assert v.mode == "hybrid"
    assert v.local.audience == AUDIENCE
    monkeypatch.setenv("NINE_API_AUDIENCE", "https://api2")
    monkeypatch.setenv("NINE_TOKEN_MODE", "introspect")
    v = create_token_verifier(http=tenant.http)
    assert (v.mode, v.local.audience) == ("introspect", "https://api2")
    assert create_token_verifier(mode="local", audience="x").mode == "local"


def test_clear_in_one_worker_reaches_the_others(monkeypatch: pytest.MonkeyPatch, tenant: FakeTenant) -> None:
    clock = [50_000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    live = Live(tenant)
    shared = MemoryCache()
    token = access_token(tenant.signing)  # type: ignore[arg-type]
    worker_1, worker_2 = hybrid(tenant, cache=shared), hybrid(tenant, cache=shared)
    worker_2.verify(token)
    live.revoked.add(token)
    worker_1.clear()
    assert worker_2.verify(token)  # still its cached generation for a few seconds…
    clock[0] += 6
    with pytest.raises(InvalidTokenError):
        worker_2.verify(token)  # …then it reads the new one and asks 9in again


def test_waiters_get_their_own_error(tenant: FakeTenant) -> None:
    def failing(token: str) -> dict[str, Any]:
        time.sleep(0.1)
        raise NineError("network_error", "timed out")

    original = tenant.http.routes[("POST", ISSUER + "/oauth/introspect")]

    def endpoint(req: Any) -> Any:
        failing("x")
        return original(req)

    tenant.http.on("POST", ISSUER + "/oauth/introspect", endpoint)
    v = hybrid(tenant, mode="introspect")
    token = access_token(tenant.signing)  # type: ignore[arg-type]
    errors: list[BaseException] = []

    def run() -> None:
        try:
            v.verify(token)
        except NineError as error:
            errors.append(error)

    threads = [threading.Thread(target=run) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(errors) == 4 and all(e.error == "network_error" for e in errors)
    assert len({id(e) for e in errors}) == 4
