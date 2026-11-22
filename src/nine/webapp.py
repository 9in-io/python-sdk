"""Sign-in for server-rendered web apps: authorization code flow with PKCE (S256).

    auth = WebAppAuth.from_env()

    # GET /nine/login
    login = auth.create_login(return_to="/dashboard")      # screen="signup" opens the sign-up form
    session["nine_login"] = login.pending
    return redirect(login.url)

    # GET /nine/callback
    tokens = auth.handle_callback(request.url, session.pop("nine_login", None))
    session["nine_tokens"] = tokens.to_dict()
    return redirect(tokens.return_to or "/")

The class does the protocol; your framework keeps the pending login and the tokens (in the
server-side session). Endpoints come from OIDC discovery; the ``state`` is single-use and
compared in constant time; the ``iss`` response parameter (RFC 9207) and the ID token
(signature, issuer, audience, expiry, nonce) are checked; refresh tokens rotate.
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from . import env
from ._util import (
    add_query,
    b64url_encode,
    basic_auth,
    default_http,
    discover,
    error_from_response,
    form_body,
    json_object,
    normalize_issuer,
    numeric,
    random_string,
    safe_equal,
    safe_return_to,
    same_issuer,
    sha256_hex,
)
from .cache import Cache, MemoryCache
from .errors import InvalidStateError, InvalidTokenError, NineError
from .http import HttpClient
from .tokens import verify_id_token

__all__ = ["WebAppAuth", "Login", "TokenSet", "code_challenge"]

DEFAULT_SCOPES = ("openid", "profile", "email", "offline_access")
#: Authorization parameters ``extra`` can never replace.
RESERVED_PARAMS = frozenset(
    {"response_type", "client_id", "redirect_uri", "state", "nonce", "code_challenge", "code_challenge_method", "scope"}
)


def code_challenge(verifier: str) -> str:
    """The PKCE S256 challenge of a code verifier (RFC 7636)."""
    import hashlib

    return b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())


@dataclass
class Login:
    """A sign-in to start: send the browser to ``url``, keep ``pending`` until the callback.

    ``pending`` is a JSON-serialisable dict holding the state, nonce and PKCE verifier. Keep it
    in the user's server-side session (it is a secret), and pass it to
    :meth:`WebAppAuth.handle_callback`.
    """

    url: str
    pending: dict[str, Any]


@dataclass
class TokenSet:
    """Tokens from the token endpoint, plus the verified ID token claims.

    Serialise with :meth:`to_dict` to keep them in a session, and restore with :meth:`from_dict`.
    """

    access_token: str
    token_type: str = "Bearer"
    expires_at: int | None = None
    refresh_token: str | None = None
    id_token: str | None = None
    scope: str | None = None
    claims: dict[str, Any] = field(default_factory=dict)
    return_to: str | None = None

    def expired(self, leeway: int = 0) -> bool:
        """True when the access token expires within ``leeway`` seconds (False when unknown)."""
        return self.expires_at is not None and self.expires_at - leeway <= time.time()

    def to_dict(self) -> dict[str, Any]:
        """A JSON-serialisable dict for sessions."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TokenSet:
        """Restores a set saved with :meth:`to_dict`."""
        if not isinstance(data, Mapping) or not isinstance(data.get("access_token"), str):
            raise NineError("invalid_token_set", "not a saved token set")
        expires_at = data.get("expires_at")
        claims = data.get("claims")
        return cls(
            access_token=data["access_token"],
            token_type=str(data.get("token_type") or "Bearer"),
            expires_at=int(expires_at) if numeric(expires_at) else None,
            refresh_token=data.get("refresh_token") or None,
            id_token=data.get("id_token") or None,
            scope=data.get("scope"),
            claims=dict(claims) if isinstance(claims, Mapping) else {},
            return_to=safe_return_to(data.get("return_to")),
        )

    def __repr__(self) -> str:
        # Never print tokens (logs, tracebacks).
        return (
            f"TokenSet(token_type={self.token_type!r}, expires_at={self.expires_at!r}, "
            f"refresh_token={'…' if self.refresh_token else None}, scope={self.scope!r}, "
            f"sub={self.claims.get('sub')!r}, return_to={self.return_to!r})"
        )


class WebAppAuth:
    """OpenID Connect client for server-rendered apps (confidential with ``client_secret``, or public).

    Confidential applications authenticate with HTTP Basic (``client_secret_basic``); public ones
    send their ``client_id`` and rely on PKCE. PKCE S256 is always used.

    ``cache`` holds the discovery document and keys, and remembers used ``state`` values so a
    callback can't be replayed (in this process when you pass none; pass a shared cache when
    you run several processes).
    """

    def __init__(
        self,
        issuer: str,
        client_id: str,
        *,
        client_secret: str | None = None,
        redirect_uri: str | None = None,
        scopes: Sequence[str] = DEFAULT_SCOPES,
        audience: str | None = None,
        http: HttpClient | None = None,
        cache: Cache | None = None,
        allow_insecure_issuer: bool = False,
        locale: str | None = None,
        id_token_secret: str | None = None,
        login_timeout: int = 900,
        leeway: int = 30,
    ) -> None:
        if not client_id:
            raise NineError("invalid_options", "client_id is required (NINE_CLIENT_ID)")
        self.issuer = normalize_issuer(issuer, allow_insecure_issuer)
        self.client_id = client_id
        self._client_secret = client_secret or None
        self.redirect_uri = redirect_uri or None
        self.scopes = tuple(scopes.split() if isinstance(scopes, str) else scopes)
        self.audience = audience or None
        self.http = default_http(http)
        self.cache = cache
        self.locale = locale
        self._id_token_secret = id_token_secret
        self.login_timeout = int(login_timeout)
        self.leeway = int(leeway)
        self._allow_insecure_issuer = allow_insecure_issuer
        self._used_states: Cache = cache if cache is not None else MemoryCache()

    @classmethod
    def from_env(cls, **overrides: Any) -> WebAppAuth:
        """Configured from ``NINE_ISSUER``, ``NINE_CLIENT_ID``, ``NINE_CLIENT_SECRET``,
        ``NINE_REDIRECT_URI`` and ``NINE_AUDIENCE``; keyword arguments win."""
        options: dict[str, Any] = {
            "client_secret": env.get("CLIENT_SECRET"),
            "redirect_uri": env.get("REDIRECT_URI"),
            "audience": env.get("AUDIENCE"),
        }
        options.update(overrides)
        issuer = options.pop("issuer", None) or env.get("ISSUER")
        client_id = options.pop("client_id", None) or env.get("CLIENT_ID")
        if not issuer:
            raise NineError("invalid_options", "issuer is required (NINE_ISSUER)")
        if not client_id:
            raise NineError("invalid_options", "client_id is required (NINE_CLIENT_ID)")
        return cls(issuer, client_id, **options)

    @property
    def confidential(self) -> bool:
        return self._client_secret is not None

    def discovery(self) -> dict[str, Any]:
        """The tenant's OpenID configuration (cached)."""
        return discover(self.issuer, self.http, self.cache)

    # -- sign-in -------------------------------------------------------------

    def create_login(
        self,
        *,
        return_to: str | None = None,
        screen: str | None = None,
        prompt: str | None = None,
        login_hint: str | None = None,
        redirect_uri: str | None = None,
        extra: Mapping[str, str] | None = None,
        locale: str | None = None,
    ) -> Login:
        """Starts a sign-in.

        ``screen="signup"`` opens the sign-up form; ``prompt`` is ``login``, ``consent``,
        ``none``, ``select_account`` or ``create``; ``return_to`` (a same-site path such as
        ``/dashboard``; anything else is dropped) comes back as ``TokenSet.return_to``;
        ``extra`` adds authorization parameters but never replaces state, nonce, PKCE or scope.
        """
        redirect = redirect_uri or self.redirect_uri
        if not redirect:
            raise NineError("invalid_options", "redirect_uri is required (NINE_REDIRECT_URI)")
        if screen not in (None, "login", "signup"):
            raise NineError("invalid_options", 'screen is "login" or "signup"')
        pending: dict[str, Any] = {
            "state": random_string(24),
            "nonce": random_string(24),
            "verifier": random_string(48),
            "redirect_uri": redirect,
            "return_to": safe_return_to(return_to),
            "created_at": int(time.time()),
        }
        params: dict[str, str] = {k: str(v) for k, v in (extra or {}).items() if k not in RESERVED_PARAMS}
        params.update(
            {
                "response_type": "code",
                "client_id": self.client_id,
                "redirect_uri": redirect,
                "scope": " ".join(self.scopes),
                "state": pending["state"],
                "nonce": pending["nonce"],
                "code_challenge": code_challenge(pending["verifier"]),
                "code_challenge_method": "S256",
            }
        )
        if self.audience:
            params["audience"] = self.audience
        chosen_prompt = "create" if screen == "signup" else prompt
        if chosen_prompt:
            params["prompt"] = chosen_prompt
        if login_hint:
            params["login_hint"] = login_hint
        if locale or self.locale:
            params["ui_locales"] = str(locale or self.locale)
        endpoint = str(self.discovery()["authorization_endpoint"])
        return Login(url=add_query(endpoint, params), pending=pending)

    def handle_callback(self, callback: str | Mapping[str, Any], pending: Mapping[str, Any] | None) -> TokenSet:
        """Finishes the sign-in on your callback URL.

        ``callback`` is the full callback URL (or its query string, or a mapping of its query
        parameters); ``pending`` is :attr:`Login.pending`. Checks the state (single-use,
        constant time), the sign-in's age and the issuer, exchanges the code with the PKCE
        verifier and verifies the ID token.

        Raises :class:`NineError` with 9in's error (``access_denied``, ``login_required``…),
        :class:`InvalidStateError`, ``invalid_issuer``, ``invalid_grant`` or
        :class:`InvalidTokenError`.
        """
        query = _callback_params(callback)
        if query.get("error"):
            raise NineError(query["error"], query.get("error_description") or query["error"], 400)
        code = query.get("code")
        if not code:
            raise NineError("missing_code", "no authorization code in the callback", 400)
        if not isinstance(pending, Mapping) or not isinstance(pending.get("state"), str) or not pending["state"]:
            raise InvalidStateError("no sign-in in progress (it expired, or started in another browser)")
        if not safe_equal(str(query.get("state") or ""), pending["state"]):
            raise InvalidStateError("state mismatch")
        created_at = pending.get("created_at")
        if not numeric(created_at) or time.time() - created_at > self.login_timeout:
            raise InvalidStateError("the sign-in took too long; start again")
        config = self.discovery()
        iss = query.get("iss")
        if iss is not None:
            if not (same_issuer(iss, self.issuer) and same_issuer(config.get("issuer"), self.issuer)):
                raise NineError("invalid_issuer", f"unexpected issuer {iss}", 400)
        elif config.get("authorization_response_iss_parameter_supported") is True:
            # RFC 9207 §2.4: the issuer says it always sends iss, so a response without it is forged.
            raise NineError("invalid_issuer", "the callback has no iss parameter", 400)
        state_key = "nine:state:" + sha256_hex(pending["state"])
        if not self._used_states.add(state_key, 1, self.login_timeout + 60):
            raise InvalidStateError("this sign-in was already completed")

        try:
            tokens = self._token_request(
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": str(pending.get("redirect_uri") or self.redirect_uri or ""),
                    "code_verifier": str(pending.get("verifier") or ""),
                }
            )
        except NineError as error:
            if error.status is None:  # 9in never answered: the code is unspent, so the callback may be retried
                self._used_states.delete(state_key)
            raise
        claims: dict[str, Any] = {}
        if tokens.get("id_token"):
            claims = self._verify_id_token(str(tokens["id_token"]), nonce=str(pending.get("nonce") or ""))
        elif "openid" in self.scopes:
            raise InvalidTokenError("no ID token in the token response")
        return self._token_set(tokens, claims=claims, return_to=safe_return_to(pending.get("return_to")))

    # -- tokens --------------------------------------------------------------

    def refresh(self, tokens: TokenSet | str) -> TokenSet:
        """New tokens from a refresh token.

        9in rotates refresh tokens: store the returned set (it keeps the old refresh token
        only when 9in sends none). Raises ``invalid_grant`` when the refresh token was revoked,
        expired or replaced more than 30 seconds ago.
        """
        previous = tokens if isinstance(tokens, TokenSet) else None
        refresh_token = previous.refresh_token if previous else tokens
        if not refresh_token or not isinstance(refresh_token, str):
            raise NineError("login_required", "no refresh token")
        response = self._token_request({"grant_type": "refresh_token", "refresh_token": refresh_token})
        claims = previous.claims if previous else {}
        if response.get("id_token"):
            claims = self._verify_id_token(str(response["id_token"]), nonce=None)
            previous_sub = previous.claims.get("sub") if previous else None
            if previous_sub is not None and claims.get("sub") != previous_sub:
                raise InvalidTokenError("the refreshed ID token is for another user")
        result = self._token_set(response, claims=claims, return_to=previous.return_to if previous else None)
        if not result.refresh_token:
            result.refresh_token = refresh_token
        if not result.id_token and previous:
            result.id_token = previous.id_token
        if result.scope is None and previous:
            result.scope = previous.scope
        return result

    def ensure_fresh(self, tokens: TokenSet, *, leeway: int = 60) -> TokenSet:
        """``tokens`` itself while the access token is valid for ``leeway`` more seconds, else refreshed."""
        return self.refresh(tokens) if tokens.expired(leeway) else tokens

    def userinfo(self, access_token: str) -> dict[str, Any]:
        """The user's current profile from the userinfo endpoint."""
        endpoint = str(self.discovery()["userinfo_endpoint"])
        response = self.http.request("GET", endpoint, {"Authorization": "Bearer " + access_token, "Accept": "application/json"})
        if response.status == 401:
            raise error_from_response(response, "invalid_token")
        return json_object(response, "userinfo_failed")

    def revoke(self, token: str, token_type_hint: str = "refresh_token") -> None:
        """Revokes a refresh token (ending its session's token family) or an access token.

        9in answers 200 for unknown or already revoked tokens (RFC 7009), so an error here is
        a real failure (``invalid_client``…).
        """
        endpoint = self.discovery().get("revocation_endpoint")
        if not endpoint:
            return
        form, headers = self._client_auth({"token": token, "token_type_hint": token_type_hint})
        response = self.http.request("POST", str(endpoint), headers, form_body(form))
        if not response.ok:
            raise error_from_response(response, "revocation_failed")

    def logout_url(
        self,
        *,
        id_token_hint: str | None = None,
        post_logout_redirect_uri: str | None = None,
        state: str | None = None,
    ) -> str:
        """The URL that ends the 9in session (RP-initiated logout).

        ``post_logout_redirect_uri`` must be one of the application's registered logout URLs.
        """
        endpoint = str(self.discovery().get("end_session_endpoint") or self.issuer + "/oauth/logout")
        params = {"client_id": self.client_id}
        if id_token_hint:
            params["id_token_hint"] = id_token_hint
        if post_logout_redirect_uri:
            params["post_logout_redirect_uri"] = post_logout_redirect_uri
        if state:
            params["state"] = state
        return add_query(endpoint, params)

    def client_credentials(self, *, audience: str | None = None, scope: str | None = None) -> dict[str, Any]:
        """A token for the application itself (client credentials grant; confidential apps only).

        Returns the token response (``access_token``, ``token_type``, ``expires_in``, ``scope``)
        with ``expires_at`` (unix seconds) added.
        """
        if not self.confidential:
            raise NineError("invalid_options", "client credentials need a client_secret (NINE_CLIENT_SECRET)")
        form = {"grant_type": "client_credentials"}
        if scope:
            form["scope"] = scope
        if audience:
            form["audience"] = audience
        response = self._token_request(form)
        expires_in = response.get("expires_in")
        response["expires_at"] = int(time.time() + (expires_in if numeric(expires_in) else 3600))
        return response

    # -- internals -----------------------------------------------------------

    def _verify_id_token(self, id_token: str, *, nonce: str | None) -> dict[str, Any]:
        return verify_id_token(
            id_token,
            issuer=self.issuer,
            client_id=self.client_id,
            nonce=nonce,
            http=self.http,
            cache=self.cache,
            secret=self._id_token_secret,
            leeway=self.leeway,
            allow_insecure_issuer=self._allow_insecure_issuer,
        )

    def _client_auth(self, form: dict[str, str]) -> tuple[dict[str, str], dict[str, str]]:
        headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
        if self._client_secret is not None:
            headers["Authorization"] = basic_auth(self.client_id, self._client_secret)
        else:
            form = {**form, "client_id": self.client_id}
        return form, headers

    def _token_request(self, form: dict[str, str]) -> dict[str, Any]:
        endpoint = str(self.discovery()["token_endpoint"])
        form, headers = self._client_auth(form)
        response = self.http.request("POST", endpoint, headers, form_body(form))
        body = json_object(response, "request_failed")
        if not isinstance(body.get("access_token"), str) or not body["access_token"]:
            raise NineError("request_failed", "no access token in the token response", response.status)
        return body

    def _token_set(self, response: Mapping[str, Any], *, claims: dict[str, Any], return_to: str | None) -> TokenSet:
        expires_in = response.get("expires_in")
        return TokenSet(
            access_token=str(response["access_token"]),
            token_type=str(response.get("token_type") or "Bearer"),
            expires_at=int(time.time() + (expires_in if numeric(expires_in) else 3600)),
            refresh_token=response.get("refresh_token") or None,
            id_token=response.get("id_token") or None,
            scope=response.get("scope"),
            claims=claims,
            return_to=return_to,
        )


def _callback_params(callback: str | Mapping[str, Any]) -> dict[str, str]:
    """The callback's query parameters; a repeated OAuth parameter is refused."""
    pairs: list[tuple[str, str]]
    if isinstance(callback, str):
        raw = urlsplit(callback).query if "?" in callback else callback.lstrip("?")
        raw = raw.split("#", 1)[0]
        pairs = parse_qsl(raw, keep_blank_values=True)
    elif isinstance(callback, Mapping):
        pairs = []
        getlist = getattr(callback, "getlist", None)
        for key in callback:
            values = getlist(key) if callable(getlist) else callback[key]
            if isinstance(values, (list, tuple)):
                pairs.extend((str(key), str(v)) for v in values)
            elif values is not None:
                pairs.append((str(key), str(values)))
    else:
        raise NineError("invalid_request", "pass the callback URL or its query parameters", 400)
    params: dict[str, str] = {}
    for key, value in pairs:
        if key in params and key in ("code", "state", "iss", "error"):
            raise NineError("invalid_request", f"the callback repeats {key}", 400)
        params.setdefault(key, value)
    return params
