"""A small Flask app with 9in: sign-in, a protected page, an API route, webhooks and the adapter.

    pip install "9in[flask]"
    export NINE_ISSUER=https://acme.9in.io NINE_CLIENT_ID=app_… NINE_CLIENT_SECRET=…
    export NINE_REDIRECT_URI=http://127.0.0.1:5000/nine/callback SECRET_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
    # optional: NINE_AUDIENCE (your API), NINE_WEBHOOK_SECRET, NINE_ADAPTER_SECRET
    flask --app examples/flask_app.py run

Register NINE_REDIRECT_URI as a callback URL and http://127.0.0.1:5000/ as a logout URL of the
application. Then open http://127.0.0.1:5000/.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Any

from flask import Flask, request

from nine import Adapter, AdapterHandler, AdapterUser, EventDeduplicator, MemoryCache, NineError, create_token_verifier, env, verify_webhook
from nine.flask import create_blueprint, current_claims, current_user, get_access_token, login_required, require_auth

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

verifier = create_token_verifier()  # NINE_ISSUER, NINE_AUDIENCE (+ client credentials: hybrid mode)
app.register_blueprint(create_blueprint(verifier=verifier, url_prefix=os.environ.get("NINE_ROUTES", "/nine")))


@app.get("/")
def home() -> str:
    user = current_user()
    if user is None:
        return '<a href="/nine/login">Sign in</a> · <a href="/nine/signup">Create an account</a>'
    return f'Signed in as {user.get("email") or user["sub"]} · <a href="/dashboard">Dashboard</a> · <a href="/nine/logout">Sign out</a>'


@app.get("/dashboard")
@login_required
def dashboard() -> dict[str, Any]:
    token = get_access_token()  # refreshed (and the rotated refresh token saved) when needed
    return {"user": current_user(), "has_access_token": token is not None}


@app.get("/api/me")
@require_auth()  # any valid access token for NINE_AUDIENCE; add scope="…" to require scopes
def me() -> dict[str, Any]:
    claims = current_claims() or {}
    return {"sub": claims.get("sub"), "client_id": claims.get("client_id"), "scope": claims.get("scope")}


# Webhooks: verified, processed once, and used to evict revoked tokens from the verifier.
dedupe = EventDeduplicator(MemoryCache())
received: list[str] = []


@app.post("/webhooks/9in")
def webhook() -> tuple[Any, int]:
    try:
        event = verify_webhook(env.get_list("WEBHOOK_SECRET"), request.get_data(), request.headers.get("9in-signature"), request.path)
    except NineError as error:
        return {"error": error.error}, error.status or 400

    def handle() -> None:
        received.append(event["event_type"])
        verifier.handle_event(event)

    outcome = dedupe.process(event["id"], handle)
    return "", 409 if outcome == EventDeduplicator.IN_PROGRESS else 204


# Adapter: 9in checks passwords against "your database" (here, a dict).
USERS = {"jane@example.com": {"id": "1", "password": "correct horse", "name": "Jane Example", "disabled": False}}


class DictUsers(Adapter):
    def authenticate(self, identifier: Mapping[str, str], password: str) -> AdapterUser | str:
        row = USERS.get(identifier["value"].lower())
        if row is None or row["password"] != password:
            return self.INVALID
        return self.BLOCKED if row["disabled"] else self._user(identifier["value"].lower(), row)

    def find_user(self, query: Mapping[str, Any]) -> AdapterUser | None:
        for email, row in USERS.items():
            if row["id"] == query.get("id") or email == query.get("identifier", {}).get("value", "").lower():
                return self._user(email, row)
        return None

    def on_event(self, event: Mapping[str, Any]) -> None:
        if event["event_type"] == "otp.requested":
            print(f"one-time code for {event['data']['to']}")  # deliver it by email or SMS

    @staticmethod
    def _user(email: str, row: Mapping[str, Any]) -> AdapterUser:
        return AdapterUser(id=row["id"], email=email, email_verified=True, name=row["name"])


if env.get("ADAPTER_SECRET"):
    adapter = AdapterHandler(env.get_list("ADAPTER_SECRET"), DictUsers())

    @app.post("/adapter/<any(authenticate, user, event):route>")
    def adapter_endpoint(route: str) -> tuple[bytes, int, dict[str, str]]:
        answer = adapter.handle(request.method, request.path, request.headers, request.get_data())
        return answer.body, answer.status, answer.headers
