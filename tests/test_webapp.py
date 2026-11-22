"""Sign-in for web apps against a fake tenant: PKCE, state, nonce, iss, ID token, refresh rotation, logout."""

from __future__ import annotations

import base64
import json
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

import nine
from nine import InvalidStateError, InvalidTokenError, MemoryCache, NineError, TokenSet, WebAppAuth, code_challenge
from support import AUDIENCE, CLIENT_ID, CLIENT_SECRET, ISSUER, REDIRECT, FakeTenant, id_token, make_key, response


def auth(tenant: FakeTenant, **kw: Any) -> WebAppAuth:
    options: dict[str, Any] = {"client_secret": CLIENT_SECRET, "redirect_uri": REDIRECT, "http": tenant.http}
    options.update(kw)
    return WebAppAuth(ISSUER, CLIENT_ID, **options)


def params(url: str) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


def sign_in(tenant: FakeTenant, client: WebAppAuth, **login: Any) -> tuple[TokenSet, dict[str, Any]]:
    started = client.create_login(**login)
    callback = tenant.authorize(started.url)
    return client.handle_callback(
        f"{REDIRECT}?code={callback['code']}&state={callback['state']}&iss={callback['iss']}", started.pending
    ), started.pending


def test_authorization_url(tenant: FakeTenant) -> None:
    client = auth(tenant, audience=AUDIENCE, locale="de")
    login = client.create_login(return_to="/dashboard?tab=2", login_hint="jane@acme.test")
    assert login.url.startswith(ISSUER + "/oauth/authorize?")
    q = params(login.url)
    assert q["response_type"] == "code"
    assert q["client_id"] == CLIENT_ID
    assert q["redirect_uri"] == REDIRECT
    assert q["scope"] == "openid profile email offline_access"
    assert q["code_challenge_method"] == "S256"
    assert q["code_challenge"] == code_challenge(login.pending["verifier"])
    assert q["state"] == login.pending["state"] and len(q["state"]) >= 32
    assert q["nonce"] == login.pending["nonce"] and q["nonce"] != q["state"]
    assert q["audience"] == AUDIENCE
    assert q["ui_locales"] == "de"
    assert q["login_hint"] == "jane@acme.test"
    assert "prompt" not in q
    assert login.pending["return_to"] == "/dashboard?tab=2"
    assert login.pending["redirect_uri"] == REDIRECT
    assert json.loads(json.dumps(login.pending)) == login.pending
    # Every login is new.
    assert client.create_login().pending["state"] != login.pending["state"]
    assert 43 <= len(login.pending["verifier"]) <= 128


def test_signup_prompt_and_extra_params(tenant: FakeTenant) -> None:
    client = auth(tenant)
    assert params(client.create_login(screen="signup").url)["prompt"] == "create"
    assert params(client.create_login(screen="signup", prompt="login").url)["prompt"] == "create"
    assert params(client.create_login(prompt="none").url)["prompt"] == "none"
    assert "prompt" not in params(client.create_login(screen="login").url)
    with pytest.raises(NineError):
        client.create_login(screen="register")
    login = client.create_login(
        extra={"state": "forced", "code_challenge": "x", "scope": "admin", "acr_values": "mfa", "prompt": "consent"}
    )
    q = params(login.url)
    assert q["state"] == login.pending["state"] != "forced"
    assert q["code_challenge"] != "x"
    assert q["scope"] == "openid profile email offline_access"
    assert q["acr_values"] == "mfa"
    assert q["prompt"] == "consent"
    assert params(client.create_login(extra={"prompt": "consent"}, prompt="login").url)["prompt"] == "login"


@pytest.mark.parametrize("bad", ["https://evil.example/", "//evil.example", "/\\evil.example", "javascript:alert(1)", "dashboard"])
def test_return_to_only_keeps_same_site_paths(bad: str, tenant: FakeTenant) -> None:
    client = auth(tenant)
    assert client.create_login(return_to=bad).pending["return_to"] is None
    tokens, _ = sign_in(tenant, client, return_to=bad)
    assert tokens.return_to is None
    # A tampered pending login is filtered again on the way out.
    started = client.create_login()
    pending = {**started.pending, "return_to": bad}
    cb = tenant.authorize(started.url)
    assert client.handle_callback(cb, pending).return_to is None


def test_redirect_uri_is_required(tenant: FakeTenant) -> None:
    with pytest.raises(NineError) as caught:
        WebAppAuth(ISSUER, CLIENT_ID, http=tenant.http).create_login()
    assert caught.value.error == "invalid_options"
    login = WebAppAuth(ISSUER, CLIENT_ID, http=tenant.http).create_login(redirect_uri="https://x.test/cb")
    assert params(login.url)["redirect_uri"] == "https://x.test/cb"
    with pytest.raises(NineError):
        WebAppAuth(ISSUER, "", http=tenant.http)


def test_confidential_sign_in(tenant: FakeTenant) -> None:
    client = auth(tenant)
    tokens, pending = sign_in(tenant, client, return_to="/after")
    assert tokens.claims["sub"] == "usr_123"
    assert tokens.claims["nonce"] == pending["nonce"]
    assert tokens.return_to == "/after"
    assert tokens.refresh_token and tokens.id_token and tokens.access_token
    assert tokens.token_type == "Bearer"
    assert tokens.scope == "openid profile email offline_access"
    assert not tokens.expired() and tokens.expires_at and tokens.expires_at > time.time() + 3500
    exchange = next(r for r in tenant.http.requests if r.path.endswith("/oauth/token"))
    assert exchange.form["grant_type"] == "authorization_code"
    assert exchange.form["code_verifier"] == pending["verifier"]
    assert exchange.form["redirect_uri"] == REDIRECT
    assert "client_id" not in exchange.form  # client_secret_basic
    basic = exchange.header("Authorization")
    assert basic and base64.b64decode(basic[6:]).decode() == f"{CLIENT_ID}:{CLIENT_SECRET}"


def test_basic_auth_form_encodes_credentials() -> None:
    from nine._util import basic_auth

    assert base64.b64decode(basic_auth("app:1", "p@ss w/rd")[6:]).decode() == "app%3A1:p%40ss+w%2Frd"


def test_public_client_sign_in(tenant: FakeTenant) -> None:
    client = auth(tenant, client_secret=None)
    assert not client.confidential
    tokens, _ = sign_in(tenant, client)
    exchange = next(r for r in tenant.http.requests if r.path.endswith("/oauth/token"))
    assert exchange.form["client_id"] == CLIENT_ID
    assert exchange.header("Authorization") is None
    assert tokens.claims["sub"] == "usr_123"


def test_callback_forms(tenant: FakeTenant) -> None:
    client = auth(tenant)
    for shape in ["url", "query", "mapping", "lists", "querydict"]:
        started = client.create_login()
        cb = tenant.authorize(started.url)
        callback: Any
        if shape == "url":
            callback = f"{REDIRECT}?code={cb['code']}&state={cb['state']}&iss={cb['iss']}#frag"
        elif shape == "query":
            callback = f"?code={cb['code']}&state={cb['state']}&iss={cb['iss']}"
        elif shape == "mapping":
            callback = cb
        elif shape == "lists":
            callback = {k: [v] for k, v in cb.items()}
        else:

            class QueryDict(dict):  # like Django's: [] gives the last value, getlist() all of them
                def getlist(self, key: str) -> list[str]:
                    return [dict.__getitem__(self, key)]

            callback = QueryDict(cb)
        assert client.handle_callback(callback, started.pending).claims["sub"] == "usr_123"


def test_repeated_parameters_are_refused(tenant: FakeTenant) -> None:
    client = auth(tenant)
    started = client.create_login()
    cb = tenant.authorize(started.url)
    for repeated in ["state", "code", "iss"]:
        url = f"{REDIRECT}?code={cb['code']}&state={cb['state']}&iss={cb['iss']}&{repeated}=other"
        with pytest.raises(NineError) as caught:
            client.handle_callback(url, started.pending)
        assert caught.value.error == "invalid_request"
    with pytest.raises(NineError):
        client.handle_callback({"code": [cb["code"], "x"], "state": cb["state"]}, started.pending)
    # The refusals did not spend the sign-in.
    assert client.handle_callback(cb, started.pending).access_token


def test_state_checks(tenant: FakeTenant) -> None:
    client = auth(tenant)
    started = client.create_login()
    cb = tenant.authorize(started.url)
    for pending in [None, {}, {"state": ""}, {"state": 123}, "not a mapping"]:
        with pytest.raises(InvalidStateError) as caught:
            client.handle_callback(cb, pending)  # type: ignore[arg-type]
        assert caught.value.status == 400
    for state in ["forged", "", cb["state"] + "x", cb["state"][:-1]]:
        with pytest.raises(InvalidStateError) as caught:
            client.handle_callback({**cb, "state": state}, started.pending)
        assert caught.value.description == "state mismatch"
    without_state = {k: v for k, v in cb.items() if k != "state"}
    with pytest.raises(InvalidStateError):
        client.handle_callback(without_state, started.pending)
    # The refused attempts did not spend the code: the real callback still works…
    assert client.handle_callback(cb, started.pending).access_token
    # …once.
    with pytest.raises(InvalidStateError) as caught:
        client.handle_callback(cb, started.pending)
    assert caught.value.description == "this sign-in was already completed"
    assert tenant.http.count("POST", "/oauth/token") == 1


def test_state_is_single_use_across_workers_with_a_shared_cache(tenant: FakeTenant) -> None:
    shared = MemoryCache()
    worker_1, worker_2 = auth(tenant, cache=shared), auth(tenant, cache=shared)
    started = worker_1.create_login()
    cb = tenant.authorize(started.url)
    worker_1.handle_callback(cb, started.pending)
    with pytest.raises(InvalidStateError):
        worker_2.handle_callback(cb, started.pending)


def test_expired_sign_in(tenant: FakeTenant) -> None:
    client = auth(tenant, login_timeout=60)
    started = client.create_login()
    cb = tenant.authorize(started.url)
    for created_at in [int(time.time()) - 61, None, "yesterday"]:
        with pytest.raises(InvalidStateError) as caught:
            client.handle_callback(cb, {**started.pending, "created_at": created_at})
        assert "too long" in str(caught.value.description)


def test_errors_from_9in(tenant: FakeTenant) -> None:
    client = auth(tenant)
    started = client.create_login()
    with pytest.raises(NineError) as caught:
        client.handle_callback(
            {"error": "access_denied", "error_description": "The user said no", "state": started.pending["state"]}, started.pending
        )
    assert (caught.value.error, caught.value.description, caught.value.status) == ("access_denied", "The user said no", 400)
    with pytest.raises(NineError) as caught:
        client.handle_callback(f"{REDIRECT}?error=login_required&state=x", started.pending)
    assert caught.value.error == "login_required"
    with pytest.raises(NineError) as caught:
        client.handle_callback({"state": started.pending["state"]}, started.pending)
    assert caught.value.error == "missing_code"


def test_issuer_parameter(tenant: FakeTenant) -> None:
    client = auth(tenant)
    started = client.create_login()
    cb = tenant.authorize(started.url)
    for iss in ["https://evil.example", "https://acme.9in.test.evil", ""]:
        with pytest.raises(NineError) as caught:
            client.handle_callback({**cb, "iss": iss}, started.pending)
        assert caught.value.error == "invalid_issuer"
    # 9in advertises RFC 9207, so a response without iss is refused…
    with pytest.raises(NineError) as caught:
        client.handle_callback({k: v for k, v in cb.items() if k != "iss"}, started.pending)
    assert caught.value.error == "invalid_issuer"
    assert client.handle_callback({**cb, "iss": ISSUER + "/"}, started.pending).access_token

    # …and accepted from an issuer that doesn't advertise it.
    nine.clear_caches()
    plain = FakeTenant(iss_supported=False)
    client = auth(plain)
    started = client.create_login()
    cb = plain.authorize(started.url)
    assert client.handle_callback({k: v for k, v in cb.items() if k != "iss"}, started.pending).access_token


def test_id_token_checks(tenant: FakeTenant) -> None:
    client = auth(tenant)

    def callback_with(make: Any) -> Any:
        started = client.create_login()
        cb = tenant.authorize(started.url)
        original = tenant.http.routes[("POST", ISSUER + "/oauth/token")]

        def token_endpoint(req: Any) -> Any:
            body = original(req).json()
            if make is None:
                body.pop("id_token")
            else:
                body["id_token"] = make(started.pending["nonce"])
            return response(200, body)

        tenant.http.on("POST", ISSUER + "/oauth/token", token_endpoint)
        try:
            return client.handle_callback(cb, started.pending)
        finally:
            tenant.http.on("POST", ISSUER + "/oauth/token", original)

    key = tenant.signing
    assert key is not None
    other_key = make_key("RS256", "main", fresh=True)
    assert callback_with(lambda n: id_token(key, nonce=n)).claims["sub"] == "usr_123"
    for bad, expected in [
        (lambda n: id_token(key, nonce="other"), "nonce mismatch"),
        (lambda n: id_token(key), "nonce mismatch"),
        (lambda n: id_token(key, nonce=n, aud="app_other"), "audience mismatch"),
        (lambda n: id_token(key, nonce=n, iss="https://evil.example"), "issuer mismatch"),
        (lambda n: id_token(key, nonce=n, exp=1), "token expired"),
        (lambda n: id_token(other_key, nonce=n), "bad signature"),
        (None, "no ID token in the token response"),
    ]:
        with pytest.raises(InvalidTokenError) as caught:
            callback_with(bad)
        assert caught.value.description == expected
    # Without the openid scope there is no ID token to check.
    client = auth(tenant, scopes=["orders:read"])
    tokens, _ = sign_in(tenant, client)
    assert tokens.claims == {} and tokens.id_token is None


def test_token_endpoint_errors(tenant: FakeTenant) -> None:
    client = auth(tenant)
    started = client.create_login()
    cb = tenant.authorize(started.url)
    tenant.token_error = {"error": "invalid_grant", "error_description": "code expired"}
    with pytest.raises(NineError) as caught:
        client.handle_callback(cb, started.pending)
    assert (caught.value.error, caught.value.description, caught.value.status) == ("invalid_grant", "code expired", 400)
    tenant.token_error = None
    with pytest.raises(NineError) as caught:
        auth(tenant, client_secret="wrong").client_credentials()
    assert (caught.value.error, caught.value.status) == ("invalid_client", 401)
    tenant.http.on("POST", ISSUER + "/oauth/token", response(200, {"token_type": "Bearer"}))
    with pytest.raises(NineError):
        auth(tenant).client_credentials()
    tenant.http.on("POST", ISSUER + "/oauth/token", response(502, b"<html>bad gateway</html>"))
    with pytest.raises(NineError) as caught:
        auth(tenant).client_credentials()
    assert (caught.value.error, caught.value.status) == ("request_failed", 502)


def test_refresh_rotates(tenant: FakeTenant) -> None:
    client = auth(tenant)
    first, _ = sign_in(tenant, client, return_to="/kept")
    second = client.refresh(first)
    assert second.refresh_token and second.refresh_token != first.refresh_token
    assert second.access_token != first.access_token
    assert second.claims["sub"] == "usr_123"
    assert second.return_to == "/kept"
    refresh = [r for r in tenant.http.requests if r.form.get("grant_type") == "refresh_token"][-1]
    assert refresh.form["refresh_token"] == first.refresh_token
    # The old one is gone at the fake tenant (like 9in after the 30 s grace).
    with pytest.raises(NineError) as caught:
        client.refresh(first)
    assert caught.value.error == "invalid_grant"
    # A bare refresh token works too.
    assert client.refresh(str(second.refresh_token)).access_token
    with pytest.raises(NineError) as caught:
        client.refresh(TokenSet(access_token="a"))
    assert caught.value.error == "login_required"


def test_refresh_keeps_what_9in_does_not_resend(tenant: FakeTenant) -> None:
    client = auth(tenant)
    first, _ = sign_in(tenant, client)
    tenant.rotate_refresh = False
    tenant.return_id_token_on_refresh = False
    second = client.refresh(first)
    assert second.refresh_token == first.refresh_token
    assert second.id_token == first.id_token
    assert second.claims == first.claims


def test_refreshed_id_token_must_be_the_same_user(tenant: FakeTenant) -> None:
    client = auth(tenant)
    first, _ = sign_in(tenant, client)
    assert first.refresh_token
    tenant.refresh_tokens[first.refresh_token]["sub"] = "usr_other"
    with pytest.raises(InvalidTokenError) as caught:
        client.refresh(first)
    assert "another user" in str(caught.value.description)


def test_ensure_fresh(tenant: FakeTenant) -> None:
    client = auth(tenant)
    tokens, _ = sign_in(tenant, client)
    assert client.ensure_fresh(tokens) is tokens
    tokens.expires_at = int(time.time()) + 30
    fresh = client.ensure_fresh(tokens)
    assert fresh is not tokens and fresh.refresh_token != tokens.refresh_token
    assert client.ensure_fresh(fresh, leeway=4000) is not fresh


def test_userinfo(tenant: FakeTenant) -> None:
    client = auth(tenant)
    tokens, _ = sign_in(tenant, client)
    assert client.userinfo(tokens.access_token) == {"sub": "usr_123", "email": "jane@acme.test"}
    with pytest.raises(NineError) as caught:
        client.userinfo("not-a-token")
    assert (caught.value.error, caught.value.status) == ("invalid_token", 401)


def test_revoke_and_logout(tenant: FakeTenant) -> None:
    client = auth(tenant)
    tokens, _ = sign_in(tenant, client)
    client.revoke(str(tokens.refresh_token))
    assert tenant.revoked[-1] == (tokens.refresh_token, "refresh_token")
    client.revoke(tokens.access_token, "access_token")
    assert tenant.revoked[-1] == (tokens.access_token, "access_token")
    with pytest.raises(NineError) as caught:
        client.refresh(tokens)
    assert caught.value.error == "invalid_grant"
    with pytest.raises(NineError) as caught:
        auth(tenant, client_secret="wrong").revoke("x")
    assert caught.value.error == "invalid_client"

    url = client.logout_url(id_token_hint=tokens.id_token, post_logout_redirect_uri="https://app.acme.test/", state="s1")
    assert url.startswith(ISSUER + "/oauth/logout?")
    assert params(url) == {
        "client_id": CLIENT_ID,
        "id_token_hint": str(tokens.id_token),
        "post_logout_redirect_uri": "https://app.acme.test/",
        "state": "s1",
    }
    assert params(client.logout_url()) == {"client_id": CLIENT_ID}


def test_client_credentials(tenant: FakeTenant) -> None:
    client = auth(tenant)
    result = client.client_credentials(audience=AUDIENCE, scope="orders:read")
    assert result["access_token"] and result["expires_in"] == 600
    assert result["expires_at"] >= int(time.time()) + 599
    request = tenant.http.requests[-1]
    assert request.form == {"grant_type": "client_credentials", "scope": "orders:read", "audience": AUDIENCE}
    with pytest.raises(NineError) as caught:
        auth(tenant, client_secret=None).client_credentials()
    assert caught.value.error == "invalid_options"


def test_from_env(monkeypatch: pytest.MonkeyPatch, tenant: FakeTenant) -> None:
    with pytest.raises(NineError):
        WebAppAuth.from_env()
    monkeypatch.setenv("NINE_ISSUER", ISSUER + "/")
    with pytest.raises(NineError):
        WebAppAuth.from_env()
    monkeypatch.setenv("NINE_CLIENT_ID", CLIENT_ID)
    monkeypatch.setenv("NINE_CLIENT_SECRET", CLIENT_SECRET)
    monkeypatch.setenv("NINE_REDIRECT_URI", REDIRECT)
    monkeypatch.setenv("NINE_AUDIENCE", AUDIENCE)
    client = WebAppAuth.from_env(http=tenant.http)
    assert (client.issuer, client.client_id, client.redirect_uri, client.audience, client.confidential) == (
        ISSUER,
        CLIENT_ID,
        REDIRECT,
        AUDIENCE,
        True,
    )
    other = WebAppAuth.from_env(http=tenant.http, redirect_uri="https://other/cb", client_secret=None, scopes="openid email")
    assert other.redirect_uri == "https://other/cb" and not other.confidential and other.scopes == ("openid", "email")


def test_token_set_round_trip(tenant: FakeTenant) -> None:
    client = auth(tenant)
    tokens, _ = sign_in(tenant, client, return_to="/x")
    saved = json.loads(json.dumps(tokens.to_dict()))
    restored = TokenSet.from_dict(saved)
    assert restored == tokens
    assert "access_token" not in repr(tokens) and tokens.access_token not in repr(tokens)
    assert str(tokens.refresh_token) not in repr(tokens)
    assert TokenSet(access_token="a").expired() is False
    assert TokenSet(access_token="a", expires_at=int(time.time()) - 1).expired()
    assert TokenSet(access_token="a", expires_at=int(time.time()) + 30).expired(leeway=60)
    for bad in [{}, {"access_token": 1}, "x", None]:
        with pytest.raises(NineError):
            TokenSet.from_dict(bad)  # type: ignore[arg-type]
    assert TokenSet.from_dict({"access_token": "a", "return_to": "//evil", "expires_at": "x", "claims": "no"}) == TokenSet(access_token="a")


def test_a_code_exchange_that_never_reached_9in_can_be_retried(tenant: FakeTenant) -> None:
    client = auth(tenant)
    started = client.create_login()
    cb = tenant.authorize(started.url)
    original = tenant.http.routes[("POST", ISSUER + "/oauth/token")]

    def down(req: Any) -> Any:
        raise NineError("network_error", "timed out")

    tenant.http.on("POST", ISSUER + "/oauth/token", down)
    with pytest.raises(NineError) as caught:
        client.handle_callback(cb, started.pending)
    assert caught.value.error == "network_error"
    tenant.http.on("POST", ISSUER + "/oauth/token", original)
    assert client.handle_callback(cb, started.pending).access_token
    # An answer from 9in (here invalid_grant: the code is spent) keeps the state used.
    with pytest.raises(InvalidStateError):
        client.handle_callback(cb, started.pending)
