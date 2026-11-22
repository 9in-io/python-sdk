"""Access token and ID token verification.

- :class:`TokenVerifier` / :func:`verify_access_token`: local check of a JWT access token
  (signature, ``typ: at+jwt``, issuer, expiry, audience, scopes).
- :class:`HybridTokenVerifier` / :func:`create_token_verifier`: the local check plus cached
  introspection, so revocations take effect at once (``local``, ``hybrid``, ``introspect``).
- :func:`verify_id_token`: an ID token for your application.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from typing import Any

from . import _jwt, env
from ._util import (
    basic_auth,
    default_http,
    discover,
    error_from_response,
    form_body,
    log,
    normalize_issuer,
    numeric,
    random_string,
    same_issuer,
    sha256_hex,
)
from .cache import Cache
from .errors import InsufficientScopeError, InvalidTokenError, NineError
from .http import HttpClient

__all__ = [
    "TokenVerifier",
    "HybridTokenVerifier",
    "verify_access_token",
    "verify_id_token",
    "create_token_verifier",
    "strip_bearer",
    "ACCESS_TOKEN_TYPES",
    "OPAQUE_PREFIX",
    "EVICTING_USER_EVENTS",
]

ACCESS_TOKEN_TYPES = ("at+jwt", "application/at+jwt")
OPAQUE_PREFIX = "9in_at_"
#: User events that make cached hybrid answers about that user stale.
EVICTING_USER_EVENTS = ("user.sessions_revoked", "user.deleted", "user.updated", "user.password_changed")
MODES = ("local", "hybrid", "introspect")

Audience = str | Sequence[str] | None
Scope = str | Sequence[str] | None


def strip_bearer(value: str | None) -> str | None:
    """The token from an ``Authorization`` header value (``Bearer <token>``) or a bare token.

    Raises :class:`InvalidTokenError` for another scheme (``Basic …``) or a value with spaces.
    """
    if value is None:
        return None
    value = value.strip()
    if not value:
        return None
    if " " in value:
        scheme, _, token = value.partition(" ")
        if scheme.lower() != "bearer":
            raise InvalidTokenError("not a bearer token")
        value = token.strip()
    if not value or any(c.isspace() for c in value):
        raise InvalidTokenError("malformed token")
    return value


def _as_list(value: Audience) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    return [str(v) for v in value if v]


def _scopes(value: Scope) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [s for s in value.split() if s]
    return [s for s in (str(v).strip() for v in value) if s]


def check_claims(
    claims: Mapping[str, Any],
    *,
    issuer: str,
    audience: Audience = None,
    scope: Scope = None,
    leeway: int = 30,
    now: float | None = None,
) -> None:
    """Issuer, expiry, not-before, audience and scope checks on a token's claims.

    Raises :class:`InvalidTokenError` (401) or :class:`InsufficientScopeError` (403).
    """
    now = time.time() if now is None else now
    if not same_issuer(claims.get("iss"), issuer):
        raise InvalidTokenError("issuer mismatch")
    exp = claims.get("exp")
    if not numeric(exp) or exp + leeway < now:
        raise InvalidTokenError("token expired")
    nbf = claims.get("nbf")
    if nbf is not None and (not numeric(nbf) or nbf - leeway > now):
        raise InvalidTokenError("token not yet valid")
    wanted = _as_list(audience)
    if wanted:
        aud = claims.get("aud")
        granted = [aud] if isinstance(aud, str) else [a for a in aud if isinstance(a, str)] if isinstance(aud, list) else []
        if not any(a in granted for a in wanted):
            raise InvalidTokenError("audience mismatch")
    required = _scopes(scope)
    if required:
        raw = claims.get("scope")
        granted_scopes = set(raw.split()) if isinstance(raw, str) else set()
        missing = [s for s in required if s not in granted_scopes]
        if missing:
            raise InsufficientScopeError("missing " + ", ".join(missing), missing=missing)


class TokenVerifier:
    """Verifies 9in JWT access tokens locally, with no call to 9in per request.

    Every algorithm of the console's key library is accepted: RS256/384/512, PS256/384/512,
    ES256, ES384 and EdDSA against the tenant's JWKS, and HS256/384/512 with the API's shared
    ``secret``. Only access tokens (``typ: at+jwt``) pass, never ID tokens. Keys are cached for
    ten minutes; a token naming an unknown key id refetches the JWKS once (key rotation), and
    unknown key ids are then ignored for a minute.

    A revoked token still passes until it expires: use :class:`HybridTokenVerifier` when a
    revocation must take effect at once.

        verifier = TokenVerifier("https://acme.9in.io", audience="https://api.acme.com")
        claims = verifier.verify(request.headers.get("Authorization"), scope="orders:read")
    """

    def __init__(
        self,
        issuer: str,
        *,
        audience: Audience = None,
        secret: str | None = None,
        http: HttpClient | None = None,
        cache: Cache | None = None,
        leeway: int = 30,
        allow_insecure_issuer: bool = False,
    ) -> None:
        self.issuer = normalize_issuer(issuer, allow_insecure_issuer)
        self.audience = audience
        self.http = default_http(http)
        self.cache = cache
        self.leeway = int(leeway)
        self._secret = secret or None

    def verify(
        self,
        token_or_authorization_header: str | None,
        *,
        audience: Audience = None,
        scope: Scope = None,
    ) -> dict[str, Any]:
        """The token's claims (``sub``, ``client_id``, ``scope``, ``aud``, ``exp``, ``jti``, ``sid``…).

        ``audience`` replaces the verifier's default for this call; every scope in ``scope``
        must be granted. Raises :class:`InvalidTokenError` or :class:`InsufficientScopeError`
        (and :class:`NineError` ``jwks_unavailable`` when the keys can't be fetched).
        """
        token = strip_bearer(token_or_authorization_header)
        if not token:
            raise InvalidTokenError("missing token")
        decoded = _jwt.decode(token)
        typ = decoded.header.get("typ")
        if not isinstance(typ, str) or typ.lower() not in ACCESS_TOKEN_TYPES:
            raise InvalidTokenError("not an access token")
        _jwt.verify_signature(decoded, issuer=self.issuer, http=self.http, cache=self.cache, secret=self._secret, what="token")
        self.check_claims(decoded.payload, audience=audience, scope=scope)
        return decoded.payload

    def check_claims(self, claims: Mapping[str, Any], *, audience: Audience = None, scope: Scope = None) -> None:
        """Issuer, expiry, audience and scope checks on claims (a JWT's or an introspection answer)."""
        check_claims(
            claims,
            issuer=self.issuer,
            audience=audience if audience is not None else self.audience,
            scope=scope,
            leeway=self.leeway,
        )


def verify_access_token(
    token: str | None,
    *,
    issuer: str,
    audience: Audience = None,
    scope: Scope = None,
    secret: str | None = None,
    **kw: Any,
) -> dict[str, Any]:
    """Verifies a JWT access token locally in one call (see :class:`TokenVerifier`).

    ``kw``: ``http``, ``cache``, ``leeway``, ``allow_insecure_issuer``. Keys are cached per
    process, so calling this per request is cheap.
    """
    verifier = TokenVerifier(issuer, audience=audience, secret=secret, **kw)
    return verifier.verify(token, scope=scope)


def verify_id_token(
    id_token: str | None,
    *,
    issuer: str,
    client_id: str,
    nonce: str | None = None,
    http: HttpClient | None = None,
    cache: Cache | None = None,
    secret: str | None = None,
    leeway: int = 30,
    allow_insecure_issuer: bool = False,
) -> dict[str, Any]:
    """Verifies an ID token issued to ``client_id`` and returns its claims.

    Checks the signature (JWKS; ``secret`` for tenants signing with a shared HMAC key), the
    issuer, the audience (``azp`` when there are several), expiry, ``nonce`` (when given) and
    that there is a subject. Access tokens are refused.
    """
    if not id_token:
        raise InvalidTokenError("missing ID token")
    normalized = normalize_issuer(issuer, allow_insecure_issuer)
    decoded = _jwt.decode(id_token, "ID token")
    typ = decoded.header.get("typ")
    if isinstance(typ, str) and typ.lower() in ACCESS_TOKEN_TYPES:
        raise InvalidTokenError("not an ID token")
    _jwt.verify_signature(decoded, issuer=normalized, http=default_http(http), cache=cache, secret=secret, what="ID token")
    claims = decoded.payload
    check_claims(claims, issuer=normalized, audience=client_id, leeway=leeway)
    aud = claims.get("aud")
    audiences = aud if isinstance(aud, list) else [aud]
    azp = claims.get("azp")
    if (len(audiences) > 1 or azp is not None) and azp != client_id:
        raise InvalidTokenError("authorized party mismatch")
    if nonce is not None and claims.get("nonce") != nonce:
        raise InvalidTokenError("nonce mismatch")
    if not isinstance(claims.get("sub"), str) or not claims.get("sub"):
        raise InvalidTokenError("missing subject")
    return claims


# ---------------------------------------------------------------------------
# Hybrid verification


class _MemoryAnswers:
    """Hybrid answers in this process: an LRU of {token hash: (claims | None, until)}."""

    def __init__(self, size: int) -> None:
        self._size = max(1, size)
        self._items: OrderedDict[str, tuple[dict[str, Any] | None, float]] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: str) -> tuple[dict[str, Any] | None, float] | None:
        with self._lock:
            entry = self._items.get(key)
            if entry is not None:
                self._items.move_to_end(key)
            return entry

    def put(self, key: str, claims: dict[str, Any] | None, until: float) -> None:
        with self._lock:
            self._items[key] = (claims, until)
            self._items.move_to_end(key)
            while len(self._items) > self._size:
                self._items.popitem(last=False)

    def evict(self, field: str, value: str) -> int:
        with self._lock:
            keys = [k for k, (claims, _) in self._items.items() if claims is not None and str(claims.get(field, "")) == value]
            for key in keys:
                del self._items[key]
            return len(keys)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()


class _SharedAnswers:
    """Hybrid answers in a shared :class:`Cache`, with index keys per jti, sid and sub for eviction.

    A key-value cache can't be scanned, so positive answers are also listed under index keys.
    Index updates are read-modify-write: under heavy concurrency an index can miss an entry,
    which then expires after ``cache_ttl`` at the latest instead of being evicted at once.
    """

    INDEXED = ("jti", "sid", "sub")
    INDEX_MAX = 500
    GENERATION_RECHECK = 5.0

    def __init__(self, cache: Cache, ttl: int) -> None:
        self._cache = cache
        self._ttl = max(1, ttl)
        self._prefix: str | None = None
        self._read_at = 0.0

    def _p(self) -> str:
        # Re-read the generation now and then, so a clear() by another process takes effect here too.
        now = time.monotonic()
        if self._prefix is None or now - self._read_at > self.GENERATION_RECHECK:
            generation = self._cache.get("nine:at:gen") or "0"
            self._prefix = f"nine:at:{generation}:"
            self._read_at = now
        return self._prefix

    def _index_key(self, field: str, value: str) -> str:
        return f"{self._p()}i:{field}:{sha256_hex(value)}"

    def get(self, key: str) -> tuple[dict[str, Any] | None, float] | None:
        entry = self._cache.get(self._p() + "e:" + key)
        if not isinstance(entry, dict) or "until" not in entry:
            return None
        claims = entry.get("claims")
        return (claims if isinstance(claims, dict) else None, float(entry["until"]))

    def put(self, key: str, claims: dict[str, Any] | None, until: float) -> None:
        ttl = max(1, int(until - time.time()))
        self._cache.set(self._p() + "e:" + key, {"claims": claims, "until": until}, ttl)
        if claims is None:
            return
        for field in self.INDEXED:
            value = claims.get(field)
            if not isinstance(value, (str, int)) or str(value) == "":
                continue
            index_key = self._index_key(field, str(value))
            entries = self._cache.get(index_key)
            listed = [e for e in entries if isinstance(e, str)] if isinstance(entries, list) else []
            if key not in listed:
                listed = [*listed, key][-self.INDEX_MAX :]
                self._cache.set(index_key, listed, self._ttl)

    def evict(self, field: str, value: str) -> int:
        index_key = self._index_key(field, value)
        entries = self._cache.get(index_key)
        evicted = 0
        for key in entries if isinstance(entries, list) else []:
            if not isinstance(key, str):
                continue
            entry = self.get(key)
            if entry is not None and entry[0] is not None and str(entry[0].get(field, "")) == value:
                self._cache.delete(self._p() + "e:" + key)
                evicted += 1
        self._cache.delete(index_key)
        return evicted

    def clear(self) -> None:
        self._prefix = None
        self._cache.set("nine:at:gen", random_string(6), None)


class _Inflight:
    def __init__(self) -> None:
        self.done = threading.Event()
        self.result: dict[str, Any] | None = None
        self.error: BaseException | None = None


class HybridTokenVerifier:
    """Access token verification with a choice between speed and revocation.

    - ``hybrid`` (default with client credentials): the local check, then one introspection
      per token. The answer is cached until a ``token.revoked``, ``session.revoked`` or user
      webhook arrives (pass events to :meth:`handle_event`), and for ``cache_ttl`` at most.
    - ``local`` (default without credentials): signature and claims only. A revoked token
      passes until it expires.
    - ``introspect``: ask 9in on every call.

    Opaque access tokens (``9in_at_…``) are always introspected (and cached in hybrid mode).
    An answer never outlives the token; a refusal is remembered until the token expires (a
    minute for an opaque token).

    Answers live in this process unless you pass a shared ``cache`` (Redis, Django's cache…),
    which every worker then reads and :meth:`handle_event` evicts from.

        verifier = HybridTokenVerifier("https://acme.9in.io", audience="https://api.acme.com",
                                       client_id=client_id, client_secret=client_secret)
        claims = verifier.verify(request.headers.get("Authorization"), scope="orders:read")
    """

    def __init__(
        self,
        issuer: str,
        *,
        audience: Audience = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        mode: str | None = None,
        cache: Cache | None = None,
        cache_ttl: int = 300,
        secret: str | None = None,
        http: HttpClient | None = None,
        leeway: int = 30,
        allow_insecure_issuer: bool = False,
        cache_size: int = 10_000,
    ) -> None:
        self.client_id = client_id or None
        self._client_secret = client_secret or None
        has_credentials = self.client_id is not None and self._client_secret is not None
        self.mode = mode or ("hybrid" if has_credentials else "local")
        if self.mode not in MODES:
            raise NineError("invalid_options", f"unknown mode {self.mode!r} (local, hybrid or introspect)")
        if self.mode != "local" and not has_credentials:
            raise NineError(
                "invalid_options",
                f"{self.mode} mode needs client_id and client_secret (a confidential application) for introspection",
            )
        self.local = TokenVerifier(
            issuer,
            audience=audience,
            secret=secret,
            http=http,
            cache=cache,
            leeway=leeway,
            allow_insecure_issuer=allow_insecure_issuer,
        )
        self.issuer = self.local.issuer
        self.http = self.local.http
        self.cache = cache
        self.cache_ttl = int(cache_ttl)
        self._answers: _MemoryAnswers | _SharedAnswers = (
            _SharedAnswers(cache, self.cache_ttl) if cache is not None else _MemoryAnswers(cache_size)
        )
        self._inflight: dict[str, _Inflight] = {}
        self._lock = threading.Lock()

    def verify(
        self,
        token_or_authorization_header: str | None,
        *,
        audience: Audience = None,
        scope: Scope = None,
    ) -> dict[str, Any]:
        """The token's claims; raises :class:`InvalidTokenError` (also when revoked) or
        :class:`InsufficientScopeError`, and :class:`NineError` when 9in can't be reached."""
        token = strip_bearer(token_or_authorization_header)
        if not token:
            raise InvalidTokenError("missing token")
        opaque = token.startswith(OPAQUE_PREFIX)
        if opaque and self.mode == "local":
            raise InvalidTokenError("opaque tokens need hybrid or introspect mode")
        local = None if opaque else self.local.verify(token, audience=audience, scope=scope)
        if self.mode == "local":
            assert local is not None
            return local
        claims = self._lookup(token, local)
        if claims is None:
            raise InvalidTokenError("token revoked" if local is not None else "token is not active")
        if local is None:
            self.local.check_claims(claims, audience=audience, scope=scope)
        return claims

    def handle_event(self, event: Mapping[str, Any]) -> int:
        """Drops cached answers a webhook event makes stale; returns how many.

        ``token.revoked`` (access tokens) by ``jti``, ``session.revoked`` by ``sid``, and
        ``user.sessions_revoked`` / ``user.deleted`` / ``user.updated`` /
        ``user.password_changed`` by user. Pass every verified webhook event; others are ignored.
        """
        event_type = event.get("event_type")
        data = event.get("data")
        data = data if isinstance(data, Mapping) else {}
        user = data.get("user")
        user_id = user.get("id") if isinstance(user, Mapping) else None
        if event_type == "token.revoked" and data.get("token_type") == "access_token" and data.get("jti"):
            return self._answers.evict("jti", str(data["jti"]))
        if event_type == "session.revoked" and data.get("sid"):
            return self._answers.evict("sid", str(data["sid"]))
        if event_type in EVICTING_USER_EVENTS and isinstance(user_id, str) and user_id:
            return self._answers.evict("sub", user_id)
        return 0

    def clear(self) -> None:
        """Forgets every cached answer."""
        self._answers.clear()

    # -- internals ---------------------------------------------------------

    def _lookup(self, token: str, local: dict[str, Any] | None) -> dict[str, Any] | None:
        key = sha256_hex(token)
        now = time.time()
        if self.mode == "hybrid":
            try:
                hit = self._answers.get(key)
            except Exception as error:
                log.warning("nine: could not read cached introspection answers (%s)", type(error).__name__)
                hit = None
            if hit is not None and hit[1] > now:
                return hit[0]
        answer = self._introspect_once(key, token)
        claims = local if (answer is not None and local is not None) else answer
        if self.mode == "hybrid":
            now = time.time()
            exp_source = claims if claims is not None else local
            raw_exp = exp_source.get("exp") if exp_source else None
            expiry = float(raw_exp) if numeric(raw_exp) else 0.0
            until = min(now + self.cache_ttl, expiry) if claims is not None else (expiry if expiry else now + 60)
            if until > now:
                try:
                    self._answers.put(key, claims, until)
                except Exception as error:
                    log.warning("nine: could not cache an introspection answer (%s)", type(error).__name__)
        return claims

    def _introspect_once(self, key: str, token: str) -> dict[str, Any] | None:
        """One introspection per token at a time in this process; concurrent callers share it."""
        with self._lock:
            pending = self._inflight.get(key)
            owner = pending is None
            if pending is None:
                pending = self._inflight[key] = _Inflight()
        if not owner:
            pending.done.wait(30)
            shared = pending.error
            if isinstance(shared, NineError):
                raise NineError(shared.error, shared.description, shared.status, body=shared.body) from shared
            if shared is not None:
                raise NineError("introspection_failed", f"introspection failed ({type(shared).__name__})") from shared
            if pending.done.is_set():
                return pending.result
            return self._introspect(token)
        try:
            pending.result = self._introspect(token)
            return pending.result
        except BaseException as error:
            pending.error = error
            raise
        finally:
            pending.done.set()
            with self._lock:
                self._inflight.pop(key, None)

    def _introspect(self, token: str) -> dict[str, Any] | None:
        config = discover(self.issuer, self.http, self.cache)
        endpoint = str(config.get("introspection_endpoint") or self.issuer + "/oauth/introspect")
        assert self.client_id is not None and self._client_secret is not None
        response = self.http.request(
            "POST",
            endpoint,
            {
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "Authorization": basic_auth(self.client_id, self._client_secret),
            },
            form_body({"token": token}),
        )
        if not response.ok:
            raise error_from_response(response, "introspection_failed")
        body = response.json()
        if not isinstance(body, dict):
            raise NineError("introspection_failed", "the introspection answer is not a JSON object", response.status)
        if body.get("active") is not True or body.get("token_type") == "refresh_token":
            return None
        return body


def create_token_verifier(**overrides: Any) -> HybridTokenVerifier:
    """A :class:`HybridTokenVerifier` configured from the environment.

    Reads ``NINE_ISSUER``, ``NINE_AUDIENCE`` (or ``NINE_API_AUDIENCE``), ``NINE_CLIENT_ID``,
    ``NINE_CLIENT_SECRET``, ``NINE_API_SECRET`` (HMAC-signed tokens) and ``NINE_TOKEN_MODE``;
    keyword arguments win. Hybrid by default when client credentials are set, local otherwise.
    """
    options: dict[str, Any] = {
        "audience": env.get("API_AUDIENCE") or env.get("AUDIENCE"),
        "client_id": env.get("CLIENT_ID"),
        "client_secret": env.get("CLIENT_SECRET"),
        "secret": env.get("API_SECRET"),
        "mode": env.get("TOKEN_MODE"),
    }
    options.update(overrides)
    issuer = options.pop("issuer", None) or env.get("ISSUER")
    if not issuer:
        raise NineError("invalid_options", "issuer is required (NINE_ISSUER)")
    return HybridTokenVerifier(issuer, **options)
