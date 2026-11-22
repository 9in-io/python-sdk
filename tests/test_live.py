"""The SDK against live 9in (production test tenants): real sign-ins through the hosted pages, real
tokens, real webhook deliveries and real adapter calls.

Opt-in: ``NINE_E2E=1`` and ``NINE_E2E_ENV=/path/to/.env.e2e`` (or ``E2E_*`` variables). The
confidential tests also need ``SERVER_CLIENT_SECRET``. Users this suite creates are deleted at
the end: ``py-<run>@sandbox.e2e.test`` in the sandbox, ``managed-py-<run>@e2e.9in.test`` in
production.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Iterator, Mapping
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

if os.environ.get("NINE_E2E") != "1":
    pytest.skip("live tests run with NINE_E2E=1", allow_module_level=True)

import live_support as live
import nine
from nine import (
    Adapter,
    AdapterHandler,
    AdapterUser,
    EventDeduplicator,
    HybridTokenVerifier,
    InsufficientScopeError,
    InvalidStateError,
    InvalidTokenError,
    ManagementClient,
    MemoryCache,
    NineError,
    SignatureError,
    TokenSet,
    TokenVerifier,
    WebAppAuth,
    check_signature,
    verify_id_token,
    verify_signature,
    verify_webhook,
)

pytestmark = pytest.mark.live
RUN = live.RUN
SANDBOX_EMAIL = f"py-{RUN}@sandbox.e2e.test"
MANAGED_EMAIL = f"managed-py-{RUN}@e2e.9in.test"
MANAGED_PASSWORD = f"Py-{RUN}-Password!"
needs_secret = pytest.mark.skipif(not live.has("SERVER_CLIENT_SECRET"), reason="SERVER_CLIENT_SECRET is not set")


def sandbox_auth(**extra: Any) -> WebAppAuth:
    options: dict[str, Any] = {
        "redirect_uri": live.setting("SPA_REDIRECT_URI"),
        "audience": live.setting("API_AUDIENCE"),
        "scopes": ["openid", "profile", "email", "offline_access", "read:things"],
    }
    options.update(extra)
    return WebAppAuth(live.setting("SANDBOX_ISSUER"), live.setting("SPA_CLIENT_ID"), **options)


def server_auth(**extra: Any) -> WebAppAuth:
    options: dict[str, Any] = {"client_secret": live.setting("SERVER_CLIENT_SECRET"), "redirect_uri": live.setting("SERVER_REDIRECT_URI")}
    options.update(extra)
    return WebAppAuth(live.setting("ISSUER"), live.setting("SERVER_CLIENT_ID"), **options)


def management(issuer_key: str = "ISSUER") -> ManagementClient:
    return ManagementClient(live.setting(issuer_key), live.setting("SERVER_CLIENT_ID"), live.setting("SERVER_CLIENT_SECRET"))


@pytest.fixture(scope="module", autouse=True)
def cleanup() -> Iterator[None]:
    """Deletes this run's sandbox users at the end (the managed user deletes itself)."""
    yield
    if not live.has("SERVER_CLIENT_SECRET"):
        return
    client = management("SANDBOX_ISSUER")
    for user in client.iter_users(query=RUN, page_size=100):
        email = user.get("email") or ""
        if email.endswith("@sandbox.e2e.test") and RUN in email:
            try:
                client.delete_user(user["id"])
            except NineError as error:
                if error.status != 404:
                    raise


@pytest.fixture(scope="module")
def session() -> dict[str, Any]:
    """One sandbox sign-in through the hosted page, shared by the tests that read its tokens."""
    auth = sandbox_auth()
    login = auth.create_login(return_to="/py-after")
    result = live.sign_in(login.url, live.setting("SPA_REDIRECT_URI"), SANDBOX_EMAIL, "any-password")
    assert result.callback, live.page_text(result.page or "")[:300]
    assert result.query["iss"] == live.setting("SANDBOX_ISSUER")
    tokens = auth.handle_callback(result.callback, login.pending)
    return {"auth": auth, "tokens": tokens, "started": time.time()}


def test_discovery() -> None:
    config = sandbox_auth().discovery()
    issuer = live.setting("SANDBOX_ISSUER")
    assert config["issuer"] == issuer
    assert config["authorization_endpoint"] == issuer + "/oauth/authorize"
    assert config["authorization_response_iss_parameter_supported"] is True
    assert "S256" in config["code_challenge_methods_supported"]


def test_sign_in_with_pkce(session: dict[str, Any]) -> None:
    auth: WebAppAuth = session["auth"]
    tokens: TokenSet = session["tokens"]
    assert tokens.return_to == "/py-after"
    assert tokens.refresh_token and tokens.id_token and not tokens.expired()
    assert tokens.claims["email"] == SANDBOX_EMAIL
    assert tokens.claims["aud"] == live.setting("SPA_CLIENT_ID")
    info = auth.userinfo(tokens.access_token)
    assert info["sub"] == tokens.claims["sub"] and info["email"] == SANDBOX_EMAIL
    assert TokenSet.from_dict(json.loads(json.dumps(tokens.to_dict()))) == tokens


def test_verifies_the_access_token_locally(session: dict[str, Any]) -> None:
    tokens: TokenSet = session["tokens"]
    verifier = TokenVerifier(live.setting("SANDBOX_ISSUER"), audience=live.setting("API_AUDIENCE"))
    claims = verifier.verify("Bearer " + tokens.access_token, scope="read:things")
    assert claims["sub"] == tokens.claims["sub"]
    assert claims["client_id"] == live.setting("SPA_CLIENT_ID")
    with pytest.raises(InsufficientScopeError):
        verifier.verify(tokens.access_token, scope="write:things")
    for bad, audience in [
        (tokens.access_token, "https://other.e2e.9in.test"),
        (tokens.access_token[:-4] + "AAAA", None),
        (str(tokens.id_token), None),
    ]:
        with pytest.raises(InvalidTokenError):
            verifier.verify(bad, audience=audience)
    # The production issuer does not accept sandbox tokens.
    with pytest.raises(InvalidTokenError):
        TokenVerifier(live.setting("ISSUER")).verify(tokens.access_token)


def test_refresh_rotates_and_revocation_sticks(session: dict[str, Any]) -> None:
    auth: WebAppAuth = session["auth"]
    first: TokenSet = session["tokens"]
    rotated = auth.refresh(first)
    assert rotated.refresh_token != first.refresh_token and rotated.access_token != first.access_token
    assert rotated.claims["sub"] == first.claims["sub"]
    assert auth.ensure_fresh(rotated) is rotated
    # Within 30 seconds a repeat is a race, not reuse: the same new refresh token comes back.
    assert auth.refresh(first).refresh_token == rotated.refresh_token

    again = sandbox_auth()
    login = again.create_login()
    tokens = again.handle_callback(live.sign_in(login.url, live.setting("SPA_REDIRECT_URI"), SANDBOX_EMAIL, "x").callback, login.pending)  # type: ignore[arg-type]
    again.revoke(str(tokens.refresh_token))
    with pytest.raises(NineError) as caught:
        again.refresh(tokens)
    assert caught.value.error == "invalid_grant"
    url = again.logout_url(id_token_hint=tokens.id_token, post_logout_redirect_uri="http://127.0.0.1:8931/")
    assert url.startswith(live.setting("SANDBOX_ISSUER") + "/oauth/logout?")
    assert parse_qs(urlsplit(url).query)["id_token_hint"] == [tokens.id_token]
    # 9in accepts the logout URL (it validates the hint and the redirect).
    status, _, _ = live.Browser().request("GET", url)
    assert status in (200, 302, 303), status


def test_refuses_bad_callbacks() -> None:
    auth = sandbox_auth()
    login = auth.create_login()
    result = live.sign_in(login.url, live.setting("SPA_REDIRECT_URI"), SANDBOX_EMAIL, "x")
    query = result.query
    with pytest.raises(InvalidStateError):
        auth.handle_callback({**query, "state": "forged"}, login.pending)
    with pytest.raises(NineError) as caught:
        auth.handle_callback({**query, "iss": "https://evil.example"}, login.pending)
    assert caught.value.error == "invalid_issuer"
    with pytest.raises(NineError) as caught:
        auth.handle_callback({"error": "access_denied", "state": login.pending["state"]}, login.pending)
    assert caught.value.error == "access_denied"
    # The refused attempts did not spend the code: the real callback still works, once.
    assert auth.handle_callback(query, login.pending).access_token
    with pytest.raises(InvalidStateError):
        auth.handle_callback(query, login.pending)


def test_verifies_real_webhook_deliveries(session: dict[str, Any]) -> None:
    sub = session["tokens"].claims["sub"]
    secret = live.setting("WEBHOOK_SECRET")
    created = live.wait_for("webhooks", lambda r: r.get("type") == "user.created" and r.get("userId") == sub)
    login = live.wait_for("webhooks", lambda r: r.get("type") == "user.login" and r.get("userId") == sub)

    # Replayed a little later than 9in sent them: the tolerance is widened for the replay only.
    event = verify_webhook(secret, created["raw"], created["signature"], created["path"], tolerance=3600)
    assert event["event_type"] == "user.created"
    assert event["data"]["user"]["id"] == sub and event["data"]["user"]["email"] == SANDBOX_EMAIL
    assert event["tenant"] == live.setting("TENANT_ID") and event["environment"] == "sandbox"
    assert (
        verify_webhook(["whsec_old", secret], login["raw"].encode(), login["signature"], login["path"], tolerance=3600)["id"] == login["id"]
    )

    refusals = {
        "wrong secret": lambda: verify_webhook("whsec_wrong", login["raw"], login["signature"], login["path"], tolerance=3600),
        "altered body": lambda: verify_webhook(
            secret, login["raw"].replace("user.login", "user.deleted"), login["signature"], login["path"], tolerance=3600
        ),
        "other path": lambda: verify_webhook(secret, login["raw"], login["signature"], "/elsewhere", tolerance=3600),
        "no signature": lambda: verify_webhook(secret, login["raw"], None, login["path"], tolerance=3600),
        "not a POST": lambda: verify_webhook(secret, login["raw"], login["signature"], login["path"], method="PUT", tolerance=3600),
    }
    for case, attempt in refusals.items():
        with pytest.raises(SignatureError):
            attempt()
        assert case
    timestamp = int(login["signature"].split(",")[0][2:])
    assert (
        check_signature(secret, login["signature"], "POST", login["path"], login["raw"], tolerance=60, now=timestamp + 61).reason
        == "expired"
    )
    assert check_signature(secret, login["signature"], "POST", login["path"], login["raw"], tolerance=60, now=timestamp + 59).ok

    dedupe = EventDeduplicator(MemoryCache())
    runs: list[int] = []
    assert dedupe.process(event["id"], lambda: runs.append(1)) == "processed"
    assert dedupe.process(event["id"], lambda: runs.append(2)) == "duplicate"
    assert runs == [1]


class AliceAdapter(Adapter):
    def authenticate(self, identifier: Mapping[str, str], password: str) -> AdapterUser | str:
        if identifier["value"].lower() != "alice@adapter.e2e.test":
            return self.INVALID
        return (
            AdapterUser(id="ext_alice", email="alice@adapter.e2e.test", name="Alice Adapter")
            if password == "Alice-Password-1"
            else self.INVALID
        )

    def find_user(self, query: Mapping[str, Any]) -> AdapterUser | None:
        return None


def test_adapter_sign_in_and_real_adapter_requests() -> None:
    since = int(time.time() * 1000) - 5000
    auth = WebAppAuth(
        live.setting("ADAPTER_ISSUER"), live.setting("ADAPTER_SPA_CLIENT_ID"), redirect_uri=live.setting("ADAPTER_SPA_REDIRECT_URI")
    )
    login = auth.create_login()
    result = live.sign_in(login.url, live.setting("ADAPTER_SPA_REDIRECT_URI"), "alice@adapter.e2e.test", "Alice-Password-1")
    assert result.callback, live.page_text(result.page or "")[:300]
    tokens = auth.handle_callback(result.callback, login.pending)
    assert tokens.claims["email"] == "alice@adapter.e2e.test" and tokens.claims["name"] == "Alice Adapter"

    wrong = live.sign_in(auth.create_login().url, live.setting("ADAPTER_SPA_REDIRECT_URI"), "alice@adapter.e2e.test", "py-wrong-password")
    assert wrong.callback is None and wrong.status == 401
    blocked = live.sign_in(auth.create_login().url, live.setting("ADAPTER_SPA_REDIRECT_URI"), "bob@adapter.e2e.test", "Bob-Password-1")
    assert blocked.callback is None

    def raw(needle: str) -> dict[str, Any]:
        return live.wait_for("adapter-raw", lambda r: r["at"] >= since and r["path"].endswith("/authenticate") and needle in r["body"])

    ok, refused = raw("Alice-Password-1"), raw("py-wrong-password")
    secret = live.setting("ADAPTER_SECRET")
    handler = AdapterHandler(secret, AliceAdapter())

    def headers(record: dict[str, Any]) -> dict[str, str]:
        return {"9in-Signature": record["signature"], "9in-Request-Id": record["requestId"]}

    response = handler.handle("POST", ok["path"], headers(ok), ok["body"].encode())
    assert response.status == 200, response.body
    assert json.loads(response.body)["user"]["id"] == "ext_alice"
    assert verify_signature(secret, response.headers["9in-signature"], "POST", f"{ok['path']}#{ok['requestId']}", response.body)
    assert handler.handle("POST", refused["path"], headers(refused), refused["body"]).status == 401
    assert handler.handle("POST", ok["path"], headers(ok), ok["body"].replace("alice@", "bob@")).status == 401
    assert handler.handle("POST", "/elsewhere/authenticate", headers(ok), ok["body"]).status == 401
    assert handler.handle("GET", ok["path"], headers(ok), ok["body"]).status == 405
    assert AdapterHandler("not-the-secret", AliceAdapter()).handle("POST", ok["path"], headers(ok), ok["body"]).status == 401


# ---------------------------------------------------------------------------
# Confidential application (the "E2E Server" client) on production


@pytest.fixture(scope="module")
def managed() -> Iterator[dict[str, Any]]:
    client = management()
    user = client.create_user(
        {"email": MANAGED_EMAIL, "password": MANAGED_PASSWORD, "name": "Managed Py", "email_verified": True, "metadata": {"run": RUN}}
    )
    try:
        yield user
    finally:
        try:
            client.delete_user(user["id"])
        except NineError:
            pass


def server_sign_in(auth: WebAppAuth, browser: live.Browser | None = None, **login: Any) -> TokenSet:
    started = auth.create_login(return_to="/account", **login)
    result = live.sign_in(started.url, live.setting("SERVER_REDIRECT_URI"), MANAGED_EMAIL, MANAGED_PASSWORD, browser)
    assert result.callback, live.page_text(result.page or "")[:300]
    return auth.handle_callback(result.callback, started.pending)


@needs_secret
def test_management_round_trip(managed: dict[str, Any]) -> None:
    client = management()
    assert managed["email"] == MANAGED_EMAIL and managed["email_verified"] is True and managed["blocked"] is False
    assert managed["metadata"] == {"run": RUN}
    detail = client.get_user(managed["id"])
    assert detail["user"]["email"] == MANAGED_EMAIL and detail["has_password"] is True
    assert client.find_user_by_email(MANAGED_EMAIL.upper())["id"] == managed["id"]  # type: ignore[index]
    assert managed["id"] in [u["id"] for u in client.list_users(query=RUN, limit=5)["users"]]
    assert client.update_user(managed["id"], {"name": "Renamed Py"})["name"] == "Renamed Py"
    with pytest.raises(NineError) as caught:
        client.create_user({"email": MANAGED_EMAIL, "password": MANAGED_PASSWORD})
    assert caught.value.status == 409
    with pytest.raises(NineError) as caught:
        client.get_user("usr_doesnotexist000000")
    assert caught.value.status == 404
    assert client.find_user_by_email(f"nobody-{RUN}@e2e.9in.test") is None
    assert client.find_user("username", f"nobody_{RUN}") is None
    with pytest.raises(NineError) as caught:
        client.create_user({"email": f"bad-{RUN}@e2e.9in.test", "emailVerified": True})
    assert caught.value.error == "invalid_user" and caught.value.status == 400


@needs_secret
def test_blocks_and_unblocks_sign_in(managed: dict[str, Any]) -> None:
    client = management()
    assert client.block_user(managed["id"])["blocked"] is True
    try:
        refused = live.sign_in(server_auth().create_login().url, live.setting("SERVER_REDIRECT_URI"), MANAGED_EMAIL, MANAGED_PASSWORD)
        assert refused.callback is None
        assert "blocked" in live.page_text(refused.page or "").lower()
    finally:
        assert client.unblock_user(managed["id"])["blocked"] is False


@needs_secret
def test_server_sign_in_refresh_and_revoke(managed: dict[str, Any]) -> None:
    audience = live.setting("API_AUDIENCE")
    auth = server_auth(audience=audience, scopes=["openid", "profile", "email", "offline_access", "read:things"])
    tokens = server_sign_in(auth)
    assert tokens.return_to == "/account"
    assert tokens.claims["sub"] == managed["id"] and tokens.claims["email"] == MANAGED_EMAIL
    assert tokens.claims["aud"] == live.setting("SERVER_CLIENT_ID")
    assert (
        verify_id_token(tokens.id_token, issuer=live.setting("ISSUER"), client_id=live.setting("SERVER_CLIENT_ID"))["sub"] == managed["id"]
    )
    with pytest.raises(InvalidTokenError):
        verify_id_token(tokens.id_token, issuer=live.setting("ISSUER"), client_id="app_someoneelse")
    assert auth.userinfo(tokens.access_token)["email"] == MANAGED_EMAIL
    assert (
        nine.verify_access_token(tokens.access_token, issuer=live.setting("ISSUER"), audience=audience, scope="read:things")["sub"]
        == managed["id"]
    )

    assert auth.ensure_fresh(tokens) is tokens
    stale = TokenSet.from_dict({**tokens.to_dict(), "expires_at": int(time.time())})
    refreshed = auth.ensure_fresh(stale)
    assert refreshed.refresh_token != tokens.refresh_token
    assert auth.refresh(tokens).refresh_token == refreshed.refresh_token  # the 30 s grace
    auth.revoke(str(refreshed.refresh_token))
    for spent in [refreshed, tokens]:  # revoking the family ends the grace too
        with pytest.raises(NineError) as caught:
            auth.refresh(spent)
        assert caught.value.error == "invalid_grant"
    logout = urlsplit(auth.logout_url(id_token_hint=refreshed.id_token))
    assert f"{logout.scheme}://{logout.netloc}{logout.path}" == live.setting("ISSUER") + "/oauth/logout"


@needs_secret
def test_client_credentials() -> None:
    audience = live.setting("API_AUDIENCE")
    result = server_auth().client_credentials(audience=audience, scope="read:things")
    assert "refresh_token" not in result and result["expires_at"] > time.time()
    claims = nine.verify_access_token(result["access_token"], issuer=live.setting("ISSUER"), audience=audience, scope="read:things")
    assert claims["client_id"] == live.setting("SERVER_CLIENT_ID") == claims["sub"]


@needs_secret
def test_login_links_and_silent_sign_in(managed: dict[str, Any]) -> None:
    client = management()
    redirect = live.setting("SERVER_REDIRECT_URI")
    link = client.create_login_link(managed["id"], return_to=redirect, ttl_seconds=300)
    assert link["url"].startswith(live.setting("ISSUER") + "/")
    assert link["expires_at"].endswith("Z")
    assert live.Browser().request("GET", link["url"])[0] == 200  # a GET alone does not use it up
    browser = live.Browser()
    landed = live.open_login_link(link["url"], redirect, browser)
    assert landed.callback and landed.callback.startswith(redirect), live.page_text(landed.page or "")[:300]
    reused = live.open_login_link(link["url"], redirect)
    assert reused.callback is None and reused.status == 400

    auth = server_auth()
    started = auth.create_login(prompt="none")
    url, _, _ = browser.follow(started.url, redirect)
    assert parse_qs(urlsplit(url).query).get("code")
    assert auth.handle_callback(url, started.pending).claims["sub"] == managed["id"]

    assert client.revoke_user_sessions(managed["id"]) >= 1
    after = auth.create_login(prompt="none")
    denied, _, _ = browser.follow(after.url, redirect)
    assert parse_qs(urlsplit(denied).query)["error"] == ["login_required"]
    with pytest.raises(NineError) as caught:
        auth.handle_callback(denied, after.pending)
    assert caught.value.error == "login_required"


@needs_secret
def test_sessions_and_introspection(managed: dict[str, Any]) -> None:
    client = management()
    audience = live.setting("API_AUDIENCE")
    auth = server_auth(audience=audience, scopes=["openid", "email", "offline_access", "read:things"])
    tokens = server_sign_in(auth)
    sid = tokens.claims["sid"]
    mine = next(s for s in client.list_user_sessions(managed["id"]) if s["sid"] == sid)
    assert mine["user_id"] == managed["id"] and mine["amr"] == ["pwd"] and mine["auth_time"].endswith("Z")
    introspect = HybridTokenVerifier(
        live.setting("ISSUER"),
        audience=audience,
        client_id=live.setting("SERVER_CLIENT_ID"),
        client_secret=live.setting("SERVER_CLIENT_SECRET"),
        mode="introspect",
    )
    assert introspect.verify(tokens.access_token)["sid"] == sid
    client.revoke_session(sid)
    assert sid not in [s["sid"] for s in client.list_user_sessions(managed["id"])]
    with pytest.raises(InvalidTokenError):
        introspect.verify(tokens.access_token)
    with pytest.raises(NineError) as caught:
        auth.refresh(tokens)
    assert caught.value.error == "invalid_grant"
    with pytest.raises(NineError) as caught:
        client.revoke_session(sid)
    assert caught.value.status == 404


@needs_secret
def test_import_users() -> None:
    client = management()
    user_id = f"e2e|{RUN}"
    email = f"imported-py-{RUN}@e2e.9in.test"
    password = f"Imp-{RUN}-Password!"
    try:
        first = client.import_users(
            [
                {
                    "id": user_id,
                    "email": email,
                    "email_verified": True,
                    "name": "Imported Py",
                    "password": password,
                    "created_at": "2020-01-02T04:04:05+01:00",
                },
                {"email": f"broken-py-{RUN}@e2e.9in.test", "password_hash": "md5:not-supported"},
            ],
            source="e2e-python",
        )
        assert first["results"][0] == {"index": 0, "ok": True, "status": "created", "id": user_id}
        assert first["results"][1]["ok"] is False and first["results"][1]["error"] == "unsupported_password_hash"
        assert client.import_users([{"id": user_id, "email": email, "name": "Changed"}])["results"][0]["status"] == "skipped"
        assert (
            client.import_users([{"id": user_id, "email": email, "name": "Changed"}], on_conflict="update")["results"][0]["status"]
            == "updated"
        )
        found = client.get_user(user_id)["user"]
        assert found["name"] == "Changed" and found["created_at"] == "2020-01-02T03:04:05.000Z"
        auth = server_auth()
        started = auth.create_login()
        result = live.sign_in(started.url, live.setting("SERVER_REDIRECT_URI"), email, password)
        assert result.callback, live.page_text(result.page or "")[:300]
        assert auth.handle_callback(result.callback, started.pending).claims["sub"] == user_id
    finally:
        try:
            client.delete_user(user_id)
        except NineError:
            pass


@needs_secret
def test_hybrid_drops_a_revoked_token_when_the_webhook_arrives(managed: dict[str, Any]) -> None:
    audience = live.setting("API_AUDIENCE")
    auth = server_auth(audience=audience, scopes=["openid", "email", "offline_access", "read:things"])
    tokens = server_sign_in(auth)
    credentials = {"client_id": live.setting("SERVER_CLIENT_ID"), "client_secret": live.setting("SERVER_CLIENT_SECRET")}
    shared = MemoryCache()
    hybrid = HybridTokenVerifier(live.setting("ISSUER"), audience=audience, cache=shared, **credentials)
    introspect = HybridTokenVerifier(live.setting("ISSUER"), audience=audience, mode="introspect", **credentials)
    local = HybridTokenVerifier(live.setting("ISSUER"), audience=audience)
    assert hybrid.mode == "hybrid" and local.mode == "local"
    claims = hybrid.verify(tokens.access_token, scope="read:things")
    assert claims["sub"] == managed["id"]
    with pytest.raises(InsufficientScopeError):
        hybrid.verify(tokens.access_token, scope="write:things")

    auth.revoke(tokens.access_token, "access_token")
    with pytest.raises(InvalidTokenError):
        introspect.verify(tokens.access_token)
    assert local.verify(tokens.access_token)["sub"] == managed["id"]  # local: valid until it expires
    assert hybrid.verify(tokens.access_token)["sub"] == managed["id"]  # cached until 9in tells us

    revoked = live.wait_for(
        "webhooks",
        lambda r: (
            r.get("type") == "token.revoked"
            and r.get("environment") == "production"
            and json.loads(r["raw"]).get("data", {}).get("jti") == claims["jti"]
        ),
    )
    event = verify_webhook(live.setting("WEBHOOK_SECRET"), revoked["raw"], revoked["signature"], revoked["path"], tolerance=3600)
    assert hybrid.handle_event(event) == 1
    with pytest.raises(InvalidTokenError):
        hybrid.verify(tokens.access_token)


@needs_secret
def test_opaque_access_tokens(managed: dict[str, Any]) -> None:
    opaque = live.setting("OPAQUE_API_AUDIENCE")
    auth = server_auth(audience=opaque, scopes=["openid", "offline_access"])
    tokens = server_sign_in(auth)
    assert tokens.access_token.startswith("9in_at_")
    credentials = {"client_id": live.setting("SERVER_CLIENT_ID"), "client_secret": live.setting("SERVER_CLIENT_SECRET")}
    hybrid = HybridTokenVerifier(live.setting("ISSUER"), audience=opaque, **credentials)
    assert hybrid.verify(tokens.access_token)["sub"] == managed["id"]
    assert hybrid.verify(tokens.access_token)["sub"] == managed["id"]  # cached
    with pytest.raises(InvalidTokenError):
        HybridTokenVerifier(live.setting("ISSUER"), audience=opaque).verify(tokens.access_token)
    with pytest.raises(InvalidTokenError):
        HybridTokenVerifier(live.setting("ISSUER"), audience=live.setting("API_AUDIENCE"), **credentials).verify(tokens.access_token)
    with pytest.raises(InvalidTokenError):
        nine.verify_access_token(tokens.access_token, issuer=live.setting("ISSUER"))


@needs_secret
def test_refuses_a_wrong_client_secret() -> None:
    wrong = ManagementClient(live.setting("ISSUER"), live.setting("SERVER_CLIENT_ID"), "not-the-secret")
    with pytest.raises(NineError) as caught:
        wrong.list_users()
    assert caught.value.error == "invalid_client"
    with pytest.raises(NineError) as caught:
        server_auth(client_secret="not-the-secret").client_credentials()
    assert caught.value.error == "invalid_client"
