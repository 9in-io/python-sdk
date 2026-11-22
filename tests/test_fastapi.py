"""nine.fastapi: the require_auth and webhook_event dependencies."""

from __future__ import annotations

import json
import time
from typing import Any

import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from nine import HybridTokenVerifier, TokenVerifier, sign_payload  # noqa: E402
from nine.fastapi import require_auth, webhook_event  # noqa: E402
from support import AUDIENCE, ISSUER, FakeTenant, access_token, response  # noqa: E402

SECRET = "whsec_fastapi"


def make_app(tenant: FakeTenant) -> Any:
    app = fastapi.FastAPI()
    verifier = TokenVerifier(ISSUER, audience=AUDIENCE, http=tenant.http)
    seen: list[dict[str, Any]] = []
    app.state.seen = seen

    @app.get("/api/orders")
    def orders(claims: dict = fastapi.Depends(require_auth(scope="orders:read", verifier=verifier))) -> Any:  # noqa: B008
        return {"sub": claims["sub"]}

    @app.get("/api/admin")
    def admin(claims: dict = fastapi.Depends(require_auth(scope="admin", verifier=verifier))) -> Any:  # noqa: B008
        return {"ok": True}

    @app.post("/nine/webhook")
    def webhook(event: dict = fastapi.Depends(webhook_event(SECRET))) -> fastapi.Response:  # noqa: B008
        seen.append(event)
        return fastapi.Response(status_code=204)

    @app.post("/proxied")
    def proxied(event: dict = fastapi.Depends(webhook_event(SECRET, path="/nine/webhook"))) -> fastapi.Response:  # noqa: B008
        seen.append(event)
        return fastapi.Response(status_code=204)

    return app


def test_require_auth(tenant: FakeTenant) -> None:
    client = TestClient(make_app(tenant))
    token = access_token(tenant.signing)  # type: ignore[arg-type]
    assert client.get("/api/orders", headers={"Authorization": f"Bearer {token}"}).json() == {"sub": "usr_123"}
    missing = client.get("/api/orders")
    assert missing.status_code == 401
    assert missing.json() == {"detail": {"error": "invalid_token", "error_description": "missing token"}}
    assert missing.headers["www-authenticate"].startswith('Bearer error="invalid_token"')
    bad = client.get("/api/orders", headers={"Authorization": "Bearer abc.def.ghi"})
    assert bad.status_code == 401
    forbidden = client.get("/api/admin", headers={"Authorization": f"Bearer {token}"})
    assert forbidden.status_code == 403 and forbidden.json()["detail"]["error"] == "insufficient_scope"
    assert 'scope="admin"' in forbidden.headers["www-authenticate"]


def test_unavailable_keys_are_503(tenant: FakeTenant) -> None:
    tenant.http.on("GET", ISSUER + "/.well-known/jwks.json", response(500))
    client = TestClient(make_app(tenant))
    result = client.get("/api/orders", headers={"Authorization": f"Bearer {access_token(tenant.signing)}"})  # type: ignore[arg-type]
    assert result.status_code == 503
    assert "www-authenticate" not in result.headers


def test_default_verifier(monkeypatch: pytest.MonkeyPatch, tenant: FakeTenant) -> None:
    import nine._framework as fw

    monkeypatch.setattr(fw, "create_token_verifier", lambda: HybridTokenVerifier(ISSUER, http=tenant.http))
    app = fastapi.FastAPI()

    @app.get("/x")
    def x(claims: dict = fastapi.Depends(require_auth())) -> Any:  # noqa: B008
        return {"sub": claims["sub"]}

    token = access_token(tenant.signing)  # type: ignore[arg-type]
    assert TestClient(app).get("/x", headers={"Authorization": f"Bearer {token}"}).json() == {"sub": "usr_123"}


def test_webhook_event(tenant: FakeTenant) -> None:
    app = make_app(tenant)
    client = TestClient(app)
    event = {
        "id": "evt_1",
        "event_type": "user.created",
        "created_at": "2026-11-09T08:00:00.000Z",
        "tenant": "tnt",
        "environment": "production",
        "data": {},
    }
    body = json.dumps(event).encode()
    ok = client.post("/nine/webhook", content=body, headers={"9in-signature": sign_payload(SECRET, "POST", "/nine/webhook", body)})
    assert ok.status_code == 204
    assert app.state.seen == [event]
    proxied = client.post("/proxied", content=body, headers={"9in-signature": sign_payload(SECRET, "POST", "/nine/webhook", body)})
    assert proxied.status_code == 204
    wrong_path = client.post("/proxied", content=body, headers={"9in-signature": sign_payload(SECRET, "POST", "/proxied", body)})
    assert wrong_path.status_code == 401
    bad = client.post("/nine/webhook", content=body, headers={"9in-signature": sign_payload("other", "POST", "/nine/webhook", body)})
    assert (bad.status_code, bad.json()) == (401, {"detail": {"error": "invalid_signature"}})
    old = client.post(
        "/nine/webhook",
        content=body,
        headers={"9in-signature": sign_payload(SECRET, "POST", "/nine/webhook", body, int(time.time()) - 400)},
    )
    assert old.status_code == 401
    junk = b"not json"
    invalid = client.post("/nine/webhook", content=junk, headers={"9in-signature": sign_payload(SECRET, "POST", "/nine/webhook", junk)})
    assert (invalid.status_code, invalid.json()) == (400, {"detail": {"error": "invalid_payload"}})


def test_webhook_secret_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    app = fastapi.FastAPI()

    @app.post("/hook")
    def hook(event: dict = fastapi.Depends(webhook_event())) -> fastapi.Response:  # noqa: B008
        return fastapi.Response(status_code=204)

    body = b'{"id":"e","event_type":"webhook.test","data":{}}'
    client = TestClient(app)
    assert client.post("/hook", content=body).status_code == 500
    monkeypatch.setenv("NINE_WEBHOOK_SECRET", "new,old")
    assert client.post("/hook", content=body, headers={"9in-signature": sign_payload("old", "POST", "/hook", body)}).status_code == 204
