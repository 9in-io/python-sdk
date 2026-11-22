"""nine.flask: the require_auth decorator and the sign-in blueprint."""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

flask = pytest.importorskip("flask")

from nine import HybridTokenVerifier, TokenVerifier, WebAppAuth  # noqa: E402
from nine.flask import (  # noqa: E402
    TOKENS_KEY,
    create_blueprint,
    current_claims,
    current_user,
    get_access_token,
    login_required,
    require_auth,
)
from support import AUDIENCE, CLIENT_ID, CLIENT_SECRET, ISSUER, FakeTenant, access_token, response  # noqa: E402


def make_app(tenant: FakeTenant, **blueprint: Any) -> Any:
    app = flask.Flask(__name__)
    app.secret_key = "test-secret"
    auth = WebAppAuth(ISSUER, CLIENT_ID, client_secret=CLIENT_SECRET, http=tenant.http)
    verifier = TokenVerifier(ISSUER, audience=AUDIENCE, http=tenant.http)
    app.register_blueprint(create_blueprint(auth, **blueprint))

    @app.get("/api/orders")
    @require_auth(scope="orders:read", verifier=verifier)
    def orders() -> Any:
        return {"sub": current_claims()["sub"]}  # type: ignore[index]

    @app.get("/api/admin")
    @require_auth(scope=["admin"], verifier=verifier)
    def admin() -> Any:
        return {"ok": True}

    @app.get("/dashboard")
    @login_required
    def dashboard() -> Any:
        return {"user": current_user(), "token": get_access_token()}

    return app


def test_require_auth(tenant: FakeTenant) -> None:
    client = make_app(tenant).test_client()
    token = access_token(tenant.signing)  # type: ignore[arg-type]
    ok = client.get("/api/orders", headers={"Authorization": f"Bearer {token}"})
    assert ok.status_code == 200 and ok.json == {"sub": "usr_123"}

    missing = client.get("/api/orders")
    assert missing.status_code == 401
    assert missing.json == {"error": "invalid_token", "error_description": "missing token"}
    assert missing.headers["WWW-Authenticate"] == 'Bearer error="invalid_token", error_description="missing token"'

    expired = client.get("/api/orders", headers={"Authorization": f"Bearer {access_token(tenant.signing, exp=1)}"})  # type: ignore[arg-type]
    assert expired.status_code == 401

    forbidden = client.get("/api/admin", headers={"Authorization": f"Bearer {token}"})
    assert forbidden.status_code == 403
    assert forbidden.json["error"] == "insufficient_scope"
    assert 'scope="admin"' in forbidden.headers["WWW-Authenticate"]


def test_require_auth_when_9in_is_unreachable(tenant: FakeTenant) -> None:
    tenant.http.on("GET", ISSUER + "/.well-known/jwks.json", response(503))
    client = make_app(tenant).test_client()
    result = client.get("/api/orders", headers={"Authorization": f"Bearer {access_token(tenant.signing)}"})  # type: ignore[arg-type]
    assert result.status_code == 503
    assert result.json == {"error": "temporarily_unavailable", "error_description": "token verification is unavailable"}
    assert "WWW-Authenticate" not in result.headers


def test_require_auth_default_verifier_from_env(monkeypatch: pytest.MonkeyPatch, tenant: FakeTenant) -> None:
    monkeypatch.setenv("NINE_ISSUER", ISSUER)
    import nine._framework as fw

    monkeypatch.setattr(fw, "create_token_verifier", lambda: HybridTokenVerifier(ISSUER, http=tenant.http))
    app = flask.Flask(__name__)

    @app.get("/x")
    @require_auth()
    def x() -> Any:
        return {"sub": flask.g.nine_claims["sub"]}

    token = access_token(tenant.signing)  # type: ignore[arg-type]
    assert app.test_client().get("/x", headers={"Authorization": token}).json == {"sub": "usr_123"}


def sign_in(client: Any, tenant: FakeTenant, path: str = "/nine/login?return_to=/dashboard") -> Any:
    start = client.get(path)
    assert start.status_code == 302
    location = start.headers["Location"]
    callback = tenant.authorize(location)
    return client.get("/nine/callback", query_string=callback), location


def test_sign_in_flow(tenant: FakeTenant) -> None:
    app = make_app(tenant)
    client = app.test_client()
    # Signed out: the protected page sends the browser to the sign-in, keeping where it was going.
    gate = client.get("/dashboard?tab=2")
    assert gate.status_code == 302 and gate.headers["Location"].startswith("/nine/login?return_to=")
    assert parse_qs(urlsplit(gate.headers["Location"]).query)["return_to"] == ["/dashboard?tab=2"]

    done, location = sign_in(client, tenant)
    q = parse_qs(urlsplit(location).query)
    assert q["redirect_uri"] == ["http://localhost/nine/callback"]  # from url_for when none is configured
    assert done.status_code == 302 and done.headers["Location"] == "/dashboard"
    page = client.get("/dashboard")
    assert page.status_code == 200
    assert page.json["user"]["sub"] == "usr_123"
    assert page.json["token"] in tenant.issued_access
    with client.session_transaction() as session:
        assert session[TOKENS_KEY]["id_token"] is None
        assert "nine_login" not in session


def test_signup_and_return_to_filtering(tenant: FakeTenant) -> None:
    client = make_app(tenant, after_login="/home").test_client()
    start = client.get("/nine/signup?return_to=https://evil.example/")
    q = parse_qs(urlsplit(start.headers["Location"]).query)
    assert q["prompt"] == ["create"]
    callback = tenant.authorize(start.headers["Location"])
    done = client.get("/nine/callback", query_string=callback)
    assert done.headers["Location"] == "/home"


def test_callback_failures(tenant: FakeTenant) -> None:
    client = make_app(tenant).test_client()
    no_login = client.get("/nine/callback?code=x&state=y")
    assert no_login.status_code == 400 and b"invalid_state" in no_login.data
    client.get("/nine/login")
    denied = client.get("/nine/callback?error=access_denied&error_description=%3Cscript%3E")
    assert denied.status_code == 400
    assert denied.mimetype == "text/plain" and b"<script>" not in denied.data


def test_refresh_rotation_and_sign_out_on_refused_refresh(tenant: FakeTenant) -> None:
    app = make_app(tenant)
    client = app.test_client()
    sign_in(client, tenant)
    with client.session_transaction() as session:
        first_refresh = session[TOKENS_KEY]["refresh_token"]
        session[TOKENS_KEY] = {**session[TOKENS_KEY], "expires_at": int(time.time()) + 10}
    page = client.get("/dashboard")
    with client.session_transaction() as session:
        assert session[TOKENS_KEY]["refresh_token"] != first_refresh  # rotated and saved
    assert page.json["token"] == tenant.issued_access[-1]

    with client.session_transaction() as session:
        session[TOKENS_KEY] = {**session[TOKENS_KEY], "expires_at": int(time.time()) + 10}
    tenant.refresh_tokens.clear()  # revoked at 9in
    page = client.get("/dashboard")
    assert page.json["token"] is None
    assert client.get("/dashboard").status_code == 302  # signed out locally


def test_logout(tenant: FakeTenant) -> None:
    client = make_app(tenant, after_logout="/bye").test_client()
    sign_in(client, tenant)
    with client.session_transaction() as session:
        refresh = session[TOKENS_KEY]["refresh_token"]
    out = client.get("/nine/logout")
    assert out.status_code == 302
    target = urlsplit(out.headers["Location"])
    assert f"{target.scheme}://{target.netloc}{target.path}" == ISSUER + "/oauth/logout"
    assert parse_qs(target.query) == {"client_id": [CLIENT_ID], "post_logout_redirect_uri": ["http://localhost/bye"]}
    assert (refresh, "refresh_token") in tenant.revoked
    assert client.get("/dashboard").status_code == 302
    # Logging out while signed out still works (and POST is accepted).
    assert client.post("/nine/logout").status_code == 302


def test_helpers_outside_a_sign_in(tenant: FakeTenant) -> None:
    app = make_app(tenant)
    with app.test_request_context("/"):
        assert current_user() is None and get_access_token() is None and current_claims() is None
    bare = flask.Flask(__name__)
    bare.secret_key = "x"
    with bare.test_request_context("/"):
        flask.session[TOKENS_KEY] = {"access_token": "a", "expires_at": 1, "refresh_token": "r"}
        with pytest.raises(RuntimeError):
            get_access_token()
        flask.session[TOKENS_KEY] = {"broken": True}
        assert current_user() is None


def test_default_verifier_warns_without_an_audience(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, tenant: FakeTenant
) -> None:
    import nine._framework as fw

    monkeypatch.setattr(fw, "create_token_verifier", lambda: HybridTokenVerifier(ISSUER, http=tenant.http))
    with caplog.at_level("WARNING", logger="nine"):
        fw.default_verifier()
    assert "NINE_AUDIENCE is not set" in caplog.text
