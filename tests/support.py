"""Test support: keys and tokens for every algorithm, and a fake 9in tenant behind the HttpClient seam."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from nine import HttpResponse

ISSUER = "https://acme.9in.test"
CLIENT_ID = "app_test"
CLIENT_SECRET = "s3cret-value"
AUDIENCE = "https://api.acme.test"
REDIRECT = "https://app.acme.test/nine/callback"

ASYMMETRIC_ALGS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA"]
HMAC_ALGS = ["HS256", "HS384", "HS512"]
ALL_ALGS = ASYMMETRIC_ALGS + HMAC_ALGS
HS_SECRET = "an-api-shared-secret-of-sufficient-length-0123456789"

_HASH = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _int(value: int, length: int | None = None) -> str:
    length = length or (value.bit_length() + 7) // 8
    return b64(value.to_bytes(length, "big"))


@dataclass
class Key:
    alg: str
    kid: str
    private: Any
    public_jwk: dict[str, Any]


_RSA_CACHE: dict[int, Any] = {}
_rsa_lock = threading.Lock()


def rsa_private(bits: int = 2048) -> Any:
    with _rsa_lock:
        if bits not in _RSA_CACHE:
            _RSA_CACHE[bits] = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        return _RSA_CACHE[bits]


def make_key(alg: str, kid: str | None = None, *, with_alg: bool = True, fresh: bool = False, bits: int = 2048) -> Key:
    kid = kid or f"kid-{alg.lower()}"
    if alg.startswith(("RS", "PS")):
        private = rsa.generate_private_key(public_exponent=65537, key_size=bits) if fresh else rsa_private(bits)
        numbers = private.public_key().public_numbers()
        jwk: dict[str, Any] = {"kty": "RSA", "n": _int(numbers.n), "e": _int(numbers.e)}
    elif alg in ("ES256", "ES384"):
        curve, size, crv = (ec.SECP256R1(), 32, "P-256") if alg == "ES256" else (ec.SECP384R1(), 48, "P-384")
        private = ec.generate_private_key(curve)
        numbers = private.public_key().public_numbers()
        jwk = {"kty": "EC", "crv": crv, "x": _int(numbers.x, size), "y": _int(numbers.y, size)}
    elif alg == "EdDSA":
        private = ed25519.Ed25519PrivateKey.generate()
        from cryptography.hazmat.primitives import serialization

        raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64(raw)}
    else:
        raise ValueError(alg)
    jwk = {**jwk, "kid": kid, "use": "sig", **({"alg": alg} if with_alg else {})}
    return Key(alg, kid, private, jwk)


def sign(alg: str, key: Any, data: bytes) -> bytes:
    if alg.startswith("HS"):
        secret = key.encode() if isinstance(key, str) else key
        return hmac.new(secret, data, getattr(hashlib, "sha" + alg[2:])).digest()
    if alg.startswith("RS"):
        return key.sign(data, padding.PKCS1v15(), _HASH[alg[2:]]())
    if alg.startswith("PS"):
        h = _HASH[alg[2:]]
        return key.sign(data, padding.PSS(mgf=padding.MGF1(h()), salt_length=h.digest_size), h())
    if alg in ("ES256", "ES384"):
        size = 32 if alg == "ES256" else 48
        r, s = decode_dss_signature(key.sign(data, ec.ECDSA(_HASH[alg[2:]]())))
        return r.to_bytes(size, "big") + s.to_bytes(size, "big")
    if alg == "EdDSA":
        return key.sign(data)
    raise ValueError(alg)


def jwt(header: dict[str, Any], payload: dict[str, Any], key: Any = None, alg: str | None = None, *, signature: bytes | None = None) -> str:
    head = b64(json.dumps(header, separators=(",", ":")).encode())
    body = b64(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{head}.{body}".encode()
    sig = signature if signature is not None else (sign(alg or header["alg"], key, signing_input) if key is not None else b"")
    return f"{head}.{body}.{b64(sig)}"


def access_claims(**overrides: Any) -> dict[str, Any]:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "sub": "usr_123",
        "aud": AUDIENCE,
        "client_id": CLIENT_ID,
        "scope": "openid orders:read orders:write",
        "iat": now,
        "exp": now + 3600,
        "jti": "jti_1",
        "sid": "sid_1",
    }
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not None}


def access_token(key: Key | str, alg: str | None = None, *, typ: str | None = "at+jwt", kid: str | None = None, **claims: Any) -> str:
    if isinstance(key, Key):
        alg = alg or key.alg
        header: dict[str, Any] = {"alg": alg, "kid": kid or key.kid}
        signer: Any = key.private
    else:
        assert alg is not None
        header = {"alg": alg, "kid": kid or "hmac-kid"}
        signer = key
    if typ is not None:
        header["typ"] = typ
    return jwt(header, access_claims(**claims), signer, alg)


def id_claims(**overrides: Any) -> dict[str, Any]:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "sub": "usr_123",
        "aud": CLIENT_ID,
        "iat": now,
        "exp": now + 3600,
        "nonce": None,
        "email": "jane@acme.test",
        "name": "Jane",
        "sid": "sid_1",
    }
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not None}


def id_token(key: Key, **claims: Any) -> str:
    return jwt({"alg": key.alg, "kid": key.kid, "typ": "JWT"}, id_claims(**claims), key.private)


# ---------------------------------------------------------------------------
# Fake transport


@dataclass
class Request:
    method: str
    url: str
    headers: dict[str, str]
    body: bytes | None

    @property
    def path(self) -> str:
        return urlsplit(self.url).path

    @property
    def query(self) -> dict[str, str]:
        return {k: v[0] for k, v in parse_qs(urlsplit(self.url).query).items()}

    @property
    def form(self) -> dict[str, str]:
        return {k: v[0] for k, v in parse_qs((self.body or b"").decode()).items()}

    def json(self) -> Any:
        return json.loads(self.body or b"null")

    def header(self, name: str) -> str | None:
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return None


def response(status: int = 200, body: Any = None, headers: dict[str, str] | None = None) -> HttpResponse:
    raw = b"" if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
    return HttpResponse(status, {"content-type": "application/json", **(headers or {})}, raw)


Handler = Callable[[Request], HttpResponse]


class FakeHttp:
    """Routes requests to handlers by (method, path); records every request."""

    def __init__(self) -> None:
        self.routes: dict[tuple[str, str], Handler] = {}
        self.requests: list[Request] = []
        self.lock = threading.Lock()

    def on(self, method: str, url: str, handler: Handler | HttpResponse) -> None:
        self.routes[(method.upper(), url.split("?")[0])] = handler if callable(handler) else (lambda _r, h=handler: h)

    def request(self, method: str, url: str, headers: Any = None, body: bytes | None = None) -> HttpResponse:
        req = Request(method.upper(), url, dict(headers or {}), body)
        with self.lock:
            self.requests.append(req)
        handler = self.routes.get((req.method, url.split("?")[0]))
        if handler is None:
            return response(404, {"error": "not_found", "error_description": f"no route {req.method} {url}"})
        return handler(req)

    def count(self, method: str, path_suffix: str) -> int:
        return sum(1 for r in self.requests if r.method == method and r.path.endswith(path_suffix))


@dataclass
class FakeTenant:
    """A fake 9in tenant: discovery, JWKS, token, introspection, revocation, userinfo, Management API."""

    issuer: str = ISSUER
    http: FakeHttp = field(default_factory=FakeHttp)
    keys: list[Key] = field(default_factory=list)
    signing: Key | None = None
    iss_supported: bool = True
    codes: dict[str, dict[str, Any]] = field(default_factory=dict)
    refresh_tokens: dict[str, dict[str, Any]] = field(default_factory=dict)
    introspection: Callable[[str], dict[str, Any]] | None = None
    users: dict[str, dict[str, Any]] = field(default_factory=dict)
    issued_access: list[str] = field(default_factory=list)
    revoked: list[tuple[str, str]] = field(default_factory=list)
    rotate_refresh: bool = True
    return_id_token_on_refresh: bool = True
    token_error: dict[str, Any] | None = None
    counter: int = 0

    def __post_init__(self) -> None:
        if not self.keys:
            self.signing = make_key("RS256", "main")
            self.keys = [self.signing]
        self.signing = self.signing or self.keys[0]
        h, i = self.http, self.issuer
        h.on("GET", f"{i}/.well-known/openid-configuration", lambda r: response(200, self.discovery()))
        h.on("GET", f"{i}/.well-known/jwks.json", lambda r: response(200, {"keys": [k.public_jwk for k in self.keys]}))
        h.on("POST", f"{i}/oauth/token", self._token)
        h.on("POST", f"{i}/oauth/introspect", self._introspect)
        h.on("POST", f"{i}/oauth/revoke", self._revoke)
        h.on("GET", f"{i}/oauth/userinfo", self._userinfo)

    def discovery(self) -> dict[str, Any]:
        i = self.issuer
        doc = {
            "issuer": i,
            "authorization_endpoint": f"{i}/oauth/authorize",
            "token_endpoint": f"{i}/oauth/token",
            "userinfo_endpoint": f"{i}/oauth/userinfo",
            "jwks_uri": f"{i}/.well-known/jwks.json",
            "revocation_endpoint": f"{i}/oauth/revoke",
            "introspection_endpoint": f"{i}/oauth/introspect",
            "end_session_endpoint": f"{i}/oauth/logout",
        }
        if self.iss_supported:
            doc["authorization_response_iss_parameter_supported"] = True
        return doc

    # -- helpers for tests -----------------------------------------------

    def authorize(self, url: str, *, sub: str = "usr_123", extra_claims: dict[str, Any] | None = None) -> dict[str, str]:
        """What the hosted login would redirect back with for an authorization URL."""
        q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        self.counter += 1
        code = f"code_{self.counter}"
        self.codes[code] = {**q, "sub": sub, "extra": extra_claims or {}}
        return {"code": code, "state": q["state"], "iss": self.issuer}

    def client_ok(self, req: Request, form: dict[str, str]) -> str | None:
        """The authenticated client id, or None."""
        auth = req.header("Authorization")
        if auth and auth.startswith("Basic "):
            from urllib.parse import unquote_plus

            raw = base64.b64decode(auth[6:]).decode()
            cid, _, secret = raw.partition(":")
            cid, secret = unquote_plus(cid), unquote_plus(secret)
            return cid if (cid == CLIENT_ID and secret == CLIENT_SECRET) else None
        return form.get("client_id")

    def _issue(self, sub: str, nonce: str | None, scope: str, client_id: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        assert self.signing is not None
        self.counter += 1
        at = access_token(self.signing, sub=sub, scope=scope, client_id=client_id, jti=f"jti_{self.counter}")
        self.issued_access.append(at)
        out: dict[str, Any] = {"access_token": at, "token_type": "Bearer", "expires_in": 3600, "scope": scope}
        if "openid" in scope.split():
            out["id_token"] = id_token(self.signing, sub=sub, nonce=nonce, aud=client_id, **(extra or {}))
        if "offline_access" in scope.split():
            rt = f"rt_{self.counter}"
            self.refresh_tokens[rt] = {"sub": sub, "scope": scope, "client_id": client_id}
            out["refresh_token"] = rt
        return out

    def _token(self, req: Request) -> HttpResponse:
        if self.token_error:
            return response(400, self.token_error)
        form = req.form
        client = self.client_ok(req, form)
        if client is None:
            return response(401, {"error": "invalid_client", "error_description": "bad client credentials"})
        grant = form.get("grant_type")
        if grant == "authorization_code":
            entry = self.codes.pop(form.get("code", ""), None)
            if entry is None:
                return response(400, {"error": "invalid_grant", "error_description": "code is invalid or used"})
            if form.get("redirect_uri") != entry["redirect_uri"]:
                return response(400, {"error": "invalid_grant", "error_description": "redirect_uri mismatch"})
            verifier = form.get("code_verifier", "")
            challenge = b64(hashlib.sha256(verifier.encode()).digest())
            if challenge != entry["code_challenge"] or entry["code_challenge_method"] != "S256":
                return response(400, {"error": "invalid_grant", "error_description": "PKCE verification failed"})
            return response(200, self._issue(entry["sub"], entry.get("nonce"), entry["scope"], client, entry["extra"]))
        if grant == "refresh_token":
            entry = self.refresh_tokens.get(form.get("refresh_token", ""))
            if entry is None:
                return response(400, {"error": "invalid_grant", "error_description": "refresh token revoked"})
            issued = self._issue(entry["sub"], None, entry["scope"], client)
            if not self.rotate_refresh:
                issued.pop("refresh_token", None)
            else:
                self.refresh_tokens.pop(form["refresh_token"], None)
            if not self.return_id_token_on_refresh:
                issued.pop("id_token", None)
            return response(200, issued)
        if grant == "client_credentials":
            if not req.header("Authorization"):
                return response(401, {"error": "invalid_client"})
            assert self.signing is not None
            scope = form.get("scope", "")
            at = access_token(self.signing, sub=client, scope=scope, client_id=client, aud=form.get("audience", AUDIENCE), sid=None)
            return response(200, {"access_token": at, "token_type": "Bearer", "expires_in": 600, "scope": scope})
        return response(400, {"error": "unsupported_grant_type"})

    def _introspect(self, req: Request) -> HttpResponse:
        if self.client_ok(req, req.form) is None or not req.header("Authorization"):
            return response(401, {"error": "invalid_client"})
        token = req.form.get("token", "")
        if self.introspection is not None:
            return response(200, self.introspection(token))
        return response(200, {"active": False})

    def _revoke(self, req: Request) -> HttpResponse:
        if self.client_ok(req, req.form) is None:
            return response(401, {"error": "invalid_client"})
        token = req.form.get("token", "")
        self.revoked.append((token, req.form.get("token_type_hint", "")))
        self.refresh_tokens.pop(token, None)
        return response(200)

    def _userinfo(self, req: Request) -> HttpResponse:
        auth = req.header("Authorization") or ""
        token = auth[7:] if auth.startswith("Bearer ") else ""
        if token not in self.issued_access:
            return response(401, {"error": "invalid_token", "error_description": "token is not active"})
        return response(200, {"sub": "usr_123", "email": "jane@acme.test"})
