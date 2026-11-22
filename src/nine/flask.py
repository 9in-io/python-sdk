"""Flask helpers: protect API routes with access tokens, and sign users in with a blueprint.

Protect an API (tokens verified with :func:`nine.create_token_verifier`, from ``NINE_*``)::

    from nine.flask import current_claims, require_auth

    @app.get("/api/orders")
    @require_auth(scope="orders:read")
    def orders():
        return {"user": current_claims()["sub"]}

Sign users in (``/nine/login``, ``/nine/signup``, ``/nine/callback``, ``/nine/logout``)::

    from nine.flask import create_blueprint, current_user, get_access_token, login_required

    app.register_blueprint(create_blueprint())       # WebAppAuth.from_env()

    @app.get("/dashboard")
    @login_required
    def dashboard():
        return f"Hello {current_user()['email']}"

Flask's default session is a signed cookie: the user can read (not change) what is in it,
here their own tokens. Use a server-side session (Flask-Session) to keep tokens off the
browser entirely.
"""

from __future__ import annotations

import functools
from collections.abc import Callable
from typing import Any, TypeVar, cast

from flask import Blueprint, current_app, g, redirect, request, session, url_for
from werkzeug.wrappers import Response

from ._framework import default_verifier, error_body, scope_text, status_for, www_authenticate
from ._util import safe_return_to
from .errors import NineError
from .tokens import HybridTokenVerifier, TokenVerifier
from .webapp import TokenSet, WebAppAuth

__all__ = [
    "require_auth",
    "current_claims",
    "create_blueprint",
    "login_required",
    "current_user",
    "get_access_token",
    "get_tokens",
    "LOGIN_KEY",
    "TOKENS_KEY",
]

F = TypeVar("F", bound=Callable[..., Any])

#: Session keys: the sign-in in progress, and the signed-in user's tokens and claims.
LOGIN_KEY = "nine_login"
TOKENS_KEY = "nine_tokens"
_EXTENSION = "nine"


# ---------------------------------------------------------------------------
# APIs


def require_auth(
    scope: str | list[str] | None = None,
    *,
    verifier: TokenVerifier | HybridTokenVerifier | None = None,
    audience: str | list[str] | None = None,
) -> Callable[[F], F]:
    """Decorator: the request needs a valid bearer token (with every scope in ``scope``).

    Answers 401 (``invalid_token``) or 403 (``insufficient_scope``) with a ``WWW-Authenticate``
    header, or 503 when the keys or 9in can't be reached. The claims are in
    :func:`current_claims` (and ``flask.g.nine_claims``).
    """

    def decorator(view: F) -> F:
        @functools.wraps(view)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            active = verifier or _extension().get("verifier") or default_verifier()
            try:
                g.nine_claims = active.verify(request.headers.get("Authorization"), audience=audience, scope=scope)
            except NineError as error:
                response = current_app.response_class(
                    current_app.json.dumps(error_body(error)), status=status_for(error), mimetype="application/json"
                )
                challenge = www_authenticate(error, scope_text(scope))
                if challenge:
                    response.headers["WWW-Authenticate"] = challenge
                return response
            return view(*args, **kwargs)

        return cast(F, wrapper)

    return decorator


def current_claims() -> dict[str, Any] | None:
    """The verified access token's claims in a :func:`require_auth` route, else None."""
    return cast("dict[str, Any] | None", g.get("nine_claims"))


# ---------------------------------------------------------------------------
# Sign-in


def _extension() -> dict[str, Any]:
    return cast("dict[str, Any]", current_app.extensions.setdefault(_EXTENSION, {}))


def _auth() -> WebAppAuth:
    factory = _extension().get("get_auth")
    if factory is None:
        raise RuntimeError("register nine.flask.create_blueprint() on the app first")
    return cast(WebAppAuth, factory())


def create_blueprint(
    auth: WebAppAuth | None = None,
    *,
    name: str = "nine",
    url_prefix: str = "/nine",
    after_login: str = "/",
    after_logout: str = "/",
    post_logout_redirect_uri: str | None = None,
    verifier: TokenVerifier | HybridTokenVerifier | None = None,
) -> Blueprint:
    """A blueprint with ``login``, ``signup``, ``callback`` and ``logout`` routes.

    ``auth`` defaults to :meth:`WebAppAuth.from_env`. Without a redirect URI, the callback
    URL is ``url_for("<name>.callback", _external=True)``. ``after_login`` is where users land
    when the sign-in had no ``return_to``; logout ends the 9in session and comes back to
    ``post_logout_redirect_uri`` (a registered logout URL; default: ``after_logout`` made
    absolute). ``verifier`` becomes the default of :func:`require_auth`.
    """
    blueprint = Blueprint(name, __name__, url_prefix=url_prefix)
    state: dict[str, WebAppAuth] = {}

    def get_auth() -> WebAppAuth:
        if "auth" not in state:
            state["auth"] = auth or WebAppAuth.from_env()
        return state["auth"]

    @blueprint.record_once
    def _register(setup: Any) -> None:
        extension = setup.app.extensions.setdefault(_EXTENSION, {})
        extension["blueprint"] = name
        extension["get_auth"] = get_auth
        if verifier is not None:
            extension["verifier"] = verifier

    def start(screen: str | None) -> Response:
        client = get_auth()
        redirect_uri = None if client.redirect_uri else url_for(f"{name}.callback", _external=True)
        login = client.create_login(
            return_to=request.args.get("return_to"),
            screen=screen,
            login_hint=request.args.get("login_hint") or None,
            redirect_uri=redirect_uri,
        )
        session[LOGIN_KEY] = login.pending
        return redirect(login.url)

    @blueprint.get("/login")
    def login() -> Response:
        return start(None)

    @blueprint.get("/signup")
    def signup() -> Response:
        return start("signup")

    @blueprint.get("/callback")
    def callback() -> Response:
        pending = session.pop(LOGIN_KEY, None)
        try:
            tokens = get_auth().handle_callback(request.args, pending)
        except NineError as error:
            return current_app.response_class(f"Sign-in failed ({error.error}).", status=400, mimetype="text/plain")
        # A new signed-in session: drop whatever the old one held (session fixation).
        session.clear()
        regenerate = getattr(current_app.session_interface, "regenerate", None)
        if callable(regenerate):
            regenerate(session)
        _save(tokens)
        return redirect(tokens.return_to or after_login)

    @blueprint.route("/logout", methods=["GET", "POST"])
    def logout() -> Response:
        client = get_auth()
        tokens = get_tokens()
        session.clear()
        if tokens and tokens.refresh_token:
            try:
                client.revoke(tokens.refresh_token)
            except NineError:
                pass  # signed out locally either way; the 9in session ends below
        target = post_logout_redirect_uri or after_logout
        if not target.startswith(("https://", "http://")):
            target = request.host_url.rstrip("/") + target
        return redirect(client.logout_url(post_logout_redirect_uri=target))

    return blueprint


def _save(tokens: TokenSet) -> None:
    data = tokens.to_dict()
    data["id_token"] = None  # keeps the cookie small; logout identifies the app by client_id
    data["return_to"] = None
    session[TOKENS_KEY] = data


def get_tokens() -> TokenSet | None:
    """The signed-in user's tokens from the session (possibly expired), or None."""
    data = session.get(TOKENS_KEY)
    if not data:
        return None
    try:
        return TokenSet.from_dict(data)
    except NineError:
        session.pop(TOKENS_KEY, None)
        return None


def current_user() -> dict[str, Any] | None:
    """The signed-in user's ID token claims (``sub``, ``email``, ``name``…), or None."""
    tokens = get_tokens()
    return tokens.claims if tokens else None


def get_access_token(*, leeway: int = 60) -> str | None:
    """A valid access token for the signed-in user, refreshed (and the rotated refresh token
    saved) when it expires within ``leeway`` seconds. None when signed out; a refresh token
    that 9in refuses signs the user out."""
    tokens = get_tokens()
    if tokens is None:
        return None
    try:
        fresh = _auth().ensure_fresh(tokens, leeway=leeway)
    except NineError as error:
        if error.error in ("invalid_grant", "login_required"):
            session.pop(TOKENS_KEY, None)
            return None
        raise
    if fresh is not tokens:
        _save(fresh)
    return fresh.access_token


def login_required(view: F) -> F:
    """Decorator: signed-out visitors go to the sign-in page and come back afterwards."""

    @functools.wraps(view)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if current_user() is None:
            name = _extension().get("blueprint", "nine")
            target = request.full_path if request.query_string else request.path
            return redirect(url_for(f"{name}.login", return_to=safe_return_to(target)))
        return view(*args, **kwargs)

    return cast(F, wrapper)
