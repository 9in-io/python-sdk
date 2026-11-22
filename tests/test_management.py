"""Management API client: routes, bodies, scopes, token cache, errors."""

from __future__ import annotations

import threading
import time
from typing import Any

import pytest

from nine import ManagementClient, NineError
from support import CLIENT_ID, CLIENT_SECRET, ISSUER, FakeHttp, FakeTenant, Request, response

USER = {"id": "usr_1", "email": "jane@acme.test", "email_verified": True, "blocked": False, "metadata": {}}


class Api:
    """A fake Management API on a fake tenant, recording (method, path, body, scope)."""

    def __init__(self, tenant: FakeTenant) -> None:
        self.tenant = tenant
        self.calls: list[tuple[str, str, Any, str]] = []
        self.tokens: dict[str, str] = {}
        self.token_requests = 0
        self.reject_next = False
        http, base = tenant.http, ISSUER + "/api/v1"
        original_token = http.routes[("POST", ISSUER + "/oauth/token")]

        def token(req: Request) -> Any:
            if req.form.get("grant_type") == "client_credentials":
                if tenant.client_ok(req, req.form) is None:
                    return response(401, {"error": "invalid_client", "error_description": "bad secret"})
                self.token_requests += 1
                value = f"mgmt_{self.token_requests}"
                self.tokens[value] = req.form["scope"]
                return response(200, {"access_token": value, "token_type": "Bearer", "expires_in": 120, "scope": req.form["scope"]})
            return original_token(req)

        http.on("POST", ISSUER + "/oauth/token", token)
        routes = {
            ("GET", "/users"): lambda r: response(200, {"users": [USER], "next_cursor": None, "total": 1}),
            ("GET", "/users/usr_1"): lambda r: response(
                200, {"user": USER, "identities": [], "sessions": [], "has_password": True, "mfa": {"enabled": False}}
            ),
            ("GET", "/users/lookup"): self._lookup,
            ("POST", "/users"): lambda r: (
                response(201, {"user": {**USER, **r.json()}})
                if r.json().get("email") != "taken@acme.test"
                else response(409, {"error": "user_exists", "error_description": "email taken"})
            ),
            ("POST", "/users/import"): lambda r: response(200, {"results": [{"index": 0, "ok": True, "status": "created", "id": "imp_1"}]}),
            ("PATCH", "/users/usr_1"): lambda r: response(200, {"user": {**USER, **r.json()}}),
            ("DELETE", "/users/usr_1"): lambda r: response(204),
            ("POST", "/users/usr_1/login-link"): lambda r: response(
                200, {"url": f"{ISSUER}/login-link/abc", "expires_at": "2026-11-22T10:00:00.000Z"}
            ),
            ("GET", "/users/usr_1/sessions"): lambda r: response(200, {"sessions": [{"sid": "sid_1", "user_id": "usr_1"}]}),
            ("DELETE", "/users/usr_1/sessions"): lambda r: response(200, {"revoked": 2}),
            ("DELETE", "/sessions/sid_1"): lambda r: response(204),
            ("GET", "/users/a%2Fb%20c"): lambda r: response(200, {"user": {"id": "a/b c"}}),
        }
        for (method, path), handler in routes.items():
            http.on(method, base + path, self._wrap(handler))

    def _wrap(self, handler: Any) -> Any:
        def run(req: Request) -> Any:
            auth = req.header("Authorization") or ""
            token = auth.removeprefix("Bearer ")
            if self.reject_next:
                self.reject_next = False
                return response(401, {"error": "invalid_token", "error_description": "revoked"})
            if token not in self.tokens:
                return response(401, {"error": "invalid_token"})
            self.calls.append((req.method, req.url.removeprefix(ISSUER + "/api/v1"), req.json() if req.body else None, self.tokens[token]))
            return handler(req)

        return run

    def _lookup(self, req: Request) -> Any:
        q = req.query
        if q.get("email", "").lower() == "jane@acme.test" or q.get("phone_number") == "+447700900000" or q.get("username") == "jane":
            return response(200, {"user": USER})
        return response(404, {"error": "not_found", "error_description": "no such user"})


@pytest.fixture
def api(tenant: FakeTenant) -> Api:
    return Api(tenant)


@pytest.fixture
def client(tenant: FakeTenant, api: Api) -> ManagementClient:
    return ManagementClient(ISSUER, CLIENT_ID, CLIENT_SECRET, http=tenant.http)


def test_users(client: ManagementClient, api: Api) -> None:
    assert client.list_users(limit=5, cursor="c1", query="jane")["users"] == [USER]
    assert api.calls[-1][:2] == ("GET", "/users?q=jane&cursor=c1&limit=5")
    assert client.list_users()["total"] == 1
    assert api.calls[-1][1] == "/users"
    assert client.get_user("usr_1")["user"] == USER
    assert client.find_user_by_email("JANE@acme.test") == USER
    assert api.calls[-1][1] == "/users/lookup?email=JANE%40acme.test"
    assert client.find_user("phone_number", "+447700900000") == USER
    assert api.calls[-1][1] == "/users/lookup?phone_number=%2B447700900000"
    assert client.find_user("username", "jane") == USER
    assert client.find_user_by_email("nobody@acme.test") is None
    with pytest.raises(NineError):
        client.find_user("name", "Jane")
    created = client.create_user({"email": "new@acme.test", "password": "pw", "email_verified": True, "metadata": {"plan": "pro"}})
    assert created["email"] == "new@acme.test"
    assert api.calls[-1][:3] == (
        "POST",
        "/users",
        {"email": "new@acme.test", "password": "pw", "email_verified": True, "metadata": {"plan": "pro"}},
    )
    assert client.update_user("usr_1", {"name": "Jane D"})["name"] == "Jane D"
    assert api.calls[-1][:3] == ("PATCH", "/users/usr_1", {"name": "Jane D"})
    assert client.block_user("usr_1")["blocked"] is True
    assert api.calls[-1][2] == {"blocked": True}
    assert client.unblock_user("usr_1")["blocked"] is False
    assert api.calls[-1][2] == {"blocked": False}
    assert client.delete_user("usr_1") is None
    assert api.calls[-1][:2] == ("DELETE", "/users/usr_1")
    assert client.get_user("a/b c")["user"]["id"] == "a/b c"
    assert api.calls[-1][1] == "/users/a%2Fb%20c"
    with pytest.raises(NineError):
        client.get_user("")


def test_import_and_login_links(client: ManagementClient, api: Api) -> None:
    result = client.import_users(
        [{"id": "imp_1", "email": "x@acme.test", "password_hash": "$2b$..."}], on_conflict="update", source="legacy"
    )
    assert result["results"][0]["status"] == "created"
    assert api.calls[-1][2] == {
        "users": [{"id": "imp_1", "email": "x@acme.test", "password_hash": "$2b$..."}],
        "on_conflict": "update",
        "source": "legacy",
    }
    client.import_users([{"email": "y@acme.test"}])
    assert api.calls[-1][2] == {"users": [{"email": "y@acme.test"}]}
    with pytest.raises(NineError):
        client.import_users([], conflict="update")
    link = client.create_login_link("usr_1", return_to="https://app.acme.test/nine/callback", ttl_seconds=300)
    assert link["url"].startswith(ISSUER)
    assert api.calls[-1][2] == {"return_to": "https://app.acme.test/nine/callback", "ttl_seconds": 300}
    client.create_login_link("usr_1")
    assert api.calls[-1][2] == {}


def test_sessions(client: ManagementClient, api: Api) -> None:
    assert client.list_user_sessions("usr_1") == [{"sid": "sid_1", "user_id": "usr_1"}]
    assert client.revoke_user_sessions("usr_1") == 2
    assert api.calls[-1][:2] == ("DELETE", "/users/usr_1/sessions")
    assert client.revoke_session("sid_1") is None
    assert api.calls[-1][:2] == ("DELETE", "/sessions/sid_1")


def test_each_call_asks_for_the_scope_it_needs_and_tokens_are_cached(client: ManagementClient, api: Api) -> None:
    client.list_users()
    client.get_user("usr_1")
    client.update_user("usr_1", {"name": "x"})
    client.create_user({"email": "a@acme.test"})
    client.revoke_user_sessions("usr_1")
    client.revoke_session("sid_1")
    client.list_user_sessions("usr_1")
    scopes = [call[3] for call in api.calls]
    assert scopes == [
        "management:users:read",
        "management:users:read",
        "management:users:write",
        "management:users:write",
        "management:sessions:write",
        "management:sessions:write",
        "management:users:read",
    ]
    assert api.token_requests == 3
    fixed = ManagementClient(ISSUER, CLIENT_ID, CLIENT_SECRET, http=api.tenant.http, scope="management:users:read management:users:write")
    fixed.update_user("usr_1", {})
    assert api.calls[-1][3] == "management:users:read management:users:write"


def test_tokens_are_renewed_before_expiry_and_after_a_401(monkeypatch: pytest.MonkeyPatch, client: ManagementClient, api: Api) -> None:
    clock = [1_800_000_000.0]
    monkeypatch.setattr(time, "time", lambda: clock[0])
    client.list_users()
    clock[0] += 89  # expires_in 120, renewed 30 s early
    client.list_users()
    assert api.token_requests == 1
    clock[0] += 2
    client.list_users()
    assert api.token_requests == 2
    api.reject_next = True
    with pytest.raises(NineError) as caught:
        client.list_users()
    assert caught.value.status == 401
    client.list_users()
    assert api.token_requests == 3


def test_errors(client: ManagementClient, api: Api, tenant: FakeTenant) -> None:
    with pytest.raises(NineError) as caught:
        client.create_user({"email": "taken@acme.test"})
    error = caught.value
    assert (error.error, error.description, error.status) == ("user_exists", "email taken", 409)
    assert error.body == {"error": "user_exists", "error_description": "email taken"}
    with pytest.raises(NineError) as caught:
        client.get_user("usr_unknown")
    assert caught.value.status == 404
    wrong = ManagementClient(ISSUER, CLIENT_ID, "wrong", http=tenant.http)
    with pytest.raises(NineError) as caught:
        wrong.list_users()
    assert (caught.value.error, caught.value.status) == ("invalid_client", 401)
    with pytest.raises(NineError):
        ManagementClient(ISSUER, CLIENT_ID, "")


def test_iter_users_follows_the_cursor() -> None:
    tenant = FakeTenant()
    Api(tenant)
    pages = {None: (["u1", "u2"], "c2"), "c2": (["u3"], None)}

    def listing(req: Request) -> Any:
        users, nxt = pages[req.query.get("cursor")]
        return response(200, {"users": [{"id": u} for u in users], "next_cursor": nxt})

    api = Api(tenant)
    tenant.http.on("GET", ISSUER + "/api/v1/users", api._wrap(listing))
    client = ManagementClient(ISSUER, CLIENT_ID, CLIENT_SECRET, http=tenant.http)
    assert [u["id"] for u in client.iter_users(page_size=2)] == ["u1", "u2", "u3"]


def test_from_env(monkeypatch: pytest.MonkeyPatch, tenant: FakeTenant) -> None:
    with pytest.raises(NineError):
        ManagementClient.from_env()
    monkeypatch.setenv("NINE_ISSUER", ISSUER)
    with pytest.raises(NineError):
        ManagementClient.from_env()
    monkeypatch.setenv("NINE_CLIENT_ID", CLIENT_ID)
    monkeypatch.setenv("NINE_CLIENT_SECRET", CLIENT_SECRET)
    client = ManagementClient.from_env(http=tenant.http)
    assert (client.issuer, client.client_id) == (ISSUER, CLIENT_ID)


def test_thread_safe_token_cache(tenant: FakeTenant, api: Api) -> None:
    client = ManagementClient(ISSUER, CLIENT_ID, CLIENT_SECRET, http=tenant.http)
    threads = [threading.Thread(target=client.list_users) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert api.token_requests == 1
    assert len(api.calls) == 10


def test_non_json_success_is_an_error() -> None:
    http = FakeHttp()
    tenant = FakeTenant(http=http)
    api = Api(tenant)
    http.on("GET", ISSUER + "/api/v1/users", api._wrap(lambda r: response(200, b"<html>")))
    with pytest.raises(NineError) as caught:
        ManagementClient(ISSUER, CLIENT_ID, CLIENT_SECRET, http=http).list_users()
    assert caught.value.error == "request_failed"


def test_answer_without_a_user_is_a_nine_error(tenant: FakeTenant, api: Api) -> None:
    tenant.http.on("POST", ISSUER + "/api/v1/users", api._wrap(lambda r: response(200, {})))
    with pytest.raises(NineError) as caught:
        ManagementClient(ISSUER, CLIENT_ID, CLIENT_SECRET, http=tenant.http).create_user({"email": "x@acme.test"})
    assert caught.value.error == "request_failed"
