"""Local access token and ID token verification: every algorithm, every rejection path, the JWKS cache."""

from __future__ import annotations

import threading
import time
from typing import Any

import pytest

import nine
from nine import InsufficientScopeError, InvalidTokenError, NineError, TokenVerifier, _jwt, verify_access_token, verify_id_token
from support import (
    ASYMMETRIC_ALGS,
    AUDIENCE,
    CLIENT_ID,
    HMAC_ALGS,
    HS_SECRET,
    ISSUER,
    FakeTenant,
    access_claims,
    access_token,
    b64,
    id_token,
    jwt,
    make_key,
    response,
)


def verifier(tenant: FakeTenant, **kw: Any) -> TokenVerifier:
    return TokenVerifier(ISSUER, http=tenant.http, **kw)


def reason(error: pytest.ExceptionInfo[NineError]) -> str:
    return str(error.value.description)


@pytest.mark.parametrize("alg", ASYMMETRIC_ALGS)
def test_accepts_every_asymmetric_algorithm(alg: str) -> None:
    key = make_key(alg)
    tenant = FakeTenant(keys=[key])
    claims = verifier(tenant, audience=AUDIENCE).verify(access_token(key), scope="orders:read")
    assert claims["sub"] == "usr_123"
    # A key published without an "alg" member works too (type and curve still have to fit).
    bare = make_key(alg, "bare", with_alg=False)
    tenant = FakeTenant(keys=[bare])
    assert verifier(tenant).verify(access_token(bare))["jti"] == "jti_1"


@pytest.mark.parametrize("alg", HMAC_ALGS)
def test_accepts_every_hmac_algorithm_with_the_secret(alg: str, tenant: FakeTenant) -> None:
    token = access_token(HS_SECRET, alg)
    assert verifier(tenant, secret=HS_SECRET).verify(token)["sub"] == "usr_123"
    with pytest.raises(InvalidTokenError) as caught:
        verifier(tenant).verify(token)
    assert "pass the API's secret" in reason(caught)
    with pytest.raises(InvalidTokenError) as caught:
        verifier(tenant, secret="another-secret").verify(token)
    assert reason(caught) == "bad signature"
    # HMAC tokens never touch the JWKS.
    assert tenant.http.count("GET", "/jwks.json") == 0


def test_mixed_key_set(tenant: FakeTenant) -> None:
    keys = [make_key(alg, f"k{i}") for i, alg in enumerate(ASYMMETRIC_ALGS)]
    tenant = FakeTenant(keys=keys)
    v = verifier(tenant, secret=HS_SECRET)
    for key in keys:
        assert v.verify(access_token(key))["sub"] == "usr_123"
    assert v.verify(access_token(HS_SECRET, "HS384"))["sub"] == "usr_123"
    assert tenant.http.count("GET", "/jwks.json") == 1


def test_bearer_header_forms(tenant: FakeTenant) -> None:
    token = access_token(tenant.signing)  # type: ignore[arg-type]
    v = verifier(tenant)
    for value in [token, f"Bearer {token}", f"bearer {token}", f"  Bearer   {token}  "]:
        assert v.verify(value)["sub"] == "usr_123"
    for bad in [f"Basic {token}", f"Bearer {token} extra", "Bearer", "Token abc"]:
        with pytest.raises(InvalidTokenError):
            v.verify(bad)
    for missing in [None, "", "   "]:
        with pytest.raises(InvalidTokenError) as caught:
            v.verify(missing)
        assert reason(caught) == "missing token"


@pytest.mark.parametrize("typ", [None, "JWT", "jwt", "id+jwt", "at+jwt2"])
def test_requires_the_access_token_type(typ: str | None, tenant: FakeTenant) -> None:
    token = access_token(tenant.signing, typ=typ)  # type: ignore[arg-type]
    with pytest.raises(InvalidTokenError) as caught:
        verifier(tenant).verify(token)
    assert reason(caught) == "not an access token"


def test_accepts_both_spellings_of_the_type(tenant: FakeTenant) -> None:
    for typ in ["at+jwt", "AT+JWT", "application/at+jwt"]:
        assert verifier(tenant).verify(access_token(tenant.signing, typ=typ))  # type: ignore[arg-type]


def test_refuses_an_id_token_as_access_token(tenant: FakeTenant) -> None:
    with pytest.raises(InvalidTokenError):
        verifier(tenant).verify(id_token(tenant.signing))  # type: ignore[arg-type]


@pytest.mark.parametrize("alg", ["none", "None", "NONE", "", "HS1", "RS1", "ES512", "PS", "Ed25519", None, 42])
def test_refuses_unsupported_algorithms(alg: Any, tenant: FakeTenant) -> None:
    token = jwt({"alg": alg, "typ": "at+jwt", "kid": "main"}, access_claims(), signature=b"")
    with pytest.raises(InvalidTokenError) as caught:
        verifier(tenant, secret=HS_SECRET).verify(token)
    assert reason(caught) == "unsupported algorithm"


def test_alg_none_without_signature_is_refused(tenant: FakeTenant) -> None:
    head = b64(b'{"alg":"none","typ":"at+jwt"}')
    body = b64(b'{"iss":"https://acme.9in.test","exp":9999999999}')
    with pytest.raises(InvalidTokenError):
        verifier(tenant).verify(f"{head}.{body}.")


def test_the_key_decides_the_algorithm() -> None:
    rs = make_key("RS256", "rs")
    tenant = FakeTenant(keys=[rs])
    # Signed with the same RSA key under another algorithm: refused, the JWK says RS256.
    for alg in ["RS384", "RS512", "PS256", "PS512"]:
        token = access_token(rs, alg)
        with pytest.raises(InvalidTokenError) as caught:
            verifier(tenant).verify(token)
        assert reason(caught) == "algorithm does not match the key"


def test_key_type_must_fit_the_algorithm() -> None:
    ec = make_key("ES256", "ec", with_alg=False)
    tenant = FakeTenant(keys=[ec])
    rs = make_key("RS256", "rs")
    # A token claiming RS256 but naming the EC key.
    token = access_token(rs, kid="ec")
    with pytest.raises(InvalidTokenError) as caught:
        verifier(tenant).verify(token)
    assert reason(caught) == "algorithm does not match the key"
    # ES384 against a P-256 key.
    p384 = make_key("ES384", "ec")
    with pytest.raises(InvalidTokenError):
        verifier(tenant).verify(access_token(p384))


def test_hmac_confusion_with_a_public_key_is_refused(tenant: FakeTenant) -> None:
    # Classic attack: HS256 signed with the public key's bytes as the secret.
    assert tenant.signing is not None
    public_n = tenant.signing.public_jwk["n"]
    token = access_token(public_n, "HS256", kid=tenant.signing.kid)
    with pytest.raises(InvalidTokenError):
        verifier(tenant).verify(token)


@pytest.mark.parametrize("alg", ASYMMETRIC_ALGS + HMAC_ALGS)
def test_tampered_tokens_are_refused(alg: str) -> None:
    key = make_key(alg) if alg in ASYMMETRIC_ALGS else None
    tenant = FakeTenant(keys=[key]) if key else FakeTenant()
    token = access_token(key, alg) if key else access_token(HS_SECRET, alg)
    head, body, sig = token.split(".")
    forged = jwt({"alg": alg, "typ": "at+jwt", "kid": key.kid if key else "hmac-kid"}, access_claims(sub="usr_admin"), signature=b"x")
    swapped = f"{head}.{forged.split('.')[1]}.{sig}"
    flipped_sig = sig[:-2] + ("AA" if not sig.endswith("AA") else "BB")
    v = verifier(tenant, secret=HS_SECRET)
    for bad in [swapped, f"{head}.{body}.{flipped_sig}", f"{head}.{body}.", f"{head}.{body}.{sig}{sig}"]:
        with pytest.raises(InvalidTokenError):
            v.verify(bad)


@pytest.mark.parametrize(
    "token",
    [
        "abc",
        "a.b",
        "a.b.c.d",
        "..",
        "!!!.###.$$$",
        b64(b"[1,2]") + "." + b64(b"{}") + ".",
        b64(b'{"alg":"RS256"}') + "." + b64(b"not json") + ".",
        b64(b'{"alg":"RS256"}') + "." + b64(b'"a string"') + ".",
        b64(b'{"alg":"RS256"}') + "=." + b64(b"{}") + ".",
    ],
)
def test_malformed_tokens(token: str, tenant: FakeTenant) -> None:
    with pytest.raises(InvalidTokenError) as caught:
        verifier(tenant).verify(token)
    assert "malformed" in reason(caught)


def test_critical_headers_are_refused(tenant: FakeTenant) -> None:
    assert tenant.signing is not None
    token = jwt({"alg": "RS256", "typ": "at+jwt", "kid": "main", "crit": ["exp"]}, access_claims(), tenant.signing.private)
    with pytest.raises(InvalidTokenError) as caught:
        verifier(tenant).verify(token)
    assert "critical" in reason(caught)


def test_issuer_must_match(tenant: FakeTenant) -> None:
    for iss in ["https://evil.example", "https://acme.9in.test.evil", None, 42]:
        with pytest.raises(InvalidTokenError) as caught:
            verifier(tenant).verify(access_token(tenant.signing, iss=iss))  # type: ignore[arg-type]
        assert reason(caught) == "issuer mismatch"
    # A trailing slash on either side is the same issuer.
    assert verifier(tenant).verify(access_token(tenant.signing, iss=ISSUER + "/"))  # type: ignore[arg-type]
    assert TokenVerifier(ISSUER + "/", http=tenant.http).verify(access_token(tenant.signing))  # type: ignore[arg-type]


def test_expiry_and_not_before_with_leeway(tenant: FakeTenant) -> None:
    now = int(time.time())
    v = verifier(tenant)
    key = tenant.signing
    assert v.verify(access_token(key, exp=now - 10))  # within the default 30 s leeway  # type: ignore[arg-type]
    for exp in [now - 31, None, "9999999999", True]:
        with pytest.raises(InvalidTokenError) as caught:
            v.verify(access_token(key, exp=exp))  # type: ignore[arg-type]
        assert reason(caught) == "token expired"
    assert v.verify(access_token(key, nbf=now + 10))  # type: ignore[arg-type]
    for nbf in [now + 31, "soon"]:
        with pytest.raises(InvalidTokenError) as caught:
            v.verify(access_token(key, nbf=nbf))  # type: ignore[arg-type]
        assert reason(caught) == "token not yet valid"
    strict = verifier(tenant, leeway=0)
    with pytest.raises(InvalidTokenError):
        strict.verify(access_token(key, exp=now - 1))  # type: ignore[arg-type]


def test_audience(tenant: FakeTenant) -> None:
    key = tenant.signing
    v = verifier(tenant, audience=AUDIENCE)
    assert v.verify(access_token(key))  # type: ignore[arg-type]
    assert v.verify(access_token(key, aud=["https://other", AUDIENCE]))  # type: ignore[arg-type]
    for aud in ["https://other", ["https://other"], None, 42, [42]]:
        with pytest.raises(InvalidTokenError) as caught:
            v.verify(access_token(key, aud=aud))  # type: ignore[arg-type]
        assert reason(caught) == "audience mismatch"
    # Per call, and several acceptable audiences.
    assert v.verify(access_token(key, aud="https://b"), audience=["https://a", "https://b"])  # type: ignore[arg-type]
    with pytest.raises(InvalidTokenError):
        v.verify(access_token(key), audience="https://b")  # type: ignore[arg-type]
    # Without an audience configured, any audience passes (documented).
    assert verifier(tenant).verify(access_token(key, aud="https://anything"))  # type: ignore[arg-type]


def test_scopes(tenant: FakeTenant) -> None:
    token = access_token(tenant.signing, scope="orders:read profile")  # type: ignore[arg-type]
    v = verifier(tenant)
    assert v.verify(token, scope="orders:read")
    assert v.verify(token, scope="orders:read profile")
    assert v.verify(token, scope=["profile", "orders:read"])
    assert v.verify(token, scope="")
    with pytest.raises(InsufficientScopeError) as caught:
        v.verify(token, scope="orders:read orders:write admin")
    assert caught.value.status == 403
    assert caught.value.error == "insufficient_scope"
    assert caught.value.missing == ["orders:write", "admin"]
    with pytest.raises(InsufficientScopeError):
        v.verify(access_token(tenant.signing, scope=None), scope="orders:read")  # type: ignore[arg-type]
    # A prefix is not the scope.
    with pytest.raises(InsufficientScopeError):
        v.verify(access_token(tenant.signing, scope="orders:readonly"), scope="orders:read")  # type: ignore[arg-type]
    # Invalid tokens are 401 even when a scope is asked for.
    with pytest.raises(InvalidTokenError):
        v.verify(access_token(tenant.signing, exp=1), scope="orders:read")  # type: ignore[arg-type]


def test_unknown_kid_refetches_once_then_is_throttled(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [10_000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    old = make_key("ES256", "old")
    tenant = FakeTenant(keys=[old])
    v = verifier(tenant)
    assert v.verify(access_token(old))
    assert tenant.http.count("GET", "/jwks.json") == 1

    # Key rotation: a new kid appears; the first token with it refetches the JWKS once.
    new = make_key("ES256", "new")
    tenant.keys.append(new)
    assert v.verify(access_token(new))
    assert tenant.http.count("GET", "/jwks.json") == 2

    # A junk kid: one refetch, then ignored for a minute.
    clock[0] += 11
    junk = access_token(make_key("ES256", "junk"))
    for _ in range(5):
        with pytest.raises(InvalidTokenError) as caught:
            v.verify(junk)
        assert reason(caught) == "unknown signing key"
    assert tenant.http.count("GET", "/jwks.json") == 3
    clock[0] += 61
    with pytest.raises(InvalidTokenError):
        v.verify(junk)
    assert tenant.http.count("GET", "/jwks.json") == 4


def test_token_without_kid_is_refused(tenant: FakeTenant) -> None:
    assert tenant.signing is not None
    token = jwt({"alg": "RS256", "typ": "at+jwt"}, access_claims(), tenant.signing.private)
    with pytest.raises(InvalidTokenError) as caught:
        verifier(tenant).verify(token)
    assert reason(caught) == "unknown signing key"


def test_jwks_is_cached_for_ten_minutes(monkeypatch: pytest.MonkeyPatch, tenant: FakeTenant) -> None:
    clock = [5_000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    token = access_token(tenant.signing)  # type: ignore[arg-type]
    for _ in range(3):
        verifier(tenant).verify(token)
    assert tenant.http.count("GET", "/jwks.json") == 1
    assert tenant.http.count("GET", "/openid-configuration") == 1
    clock[0] += 599
    verifier(tenant).verify(token)
    assert tenant.http.count("GET", "/jwks.json") == 1
    clock[0] += 2
    verifier(tenant).verify(token)
    assert tenant.http.count("GET", "/jwks.json") == 2


def test_shared_cache_holds_the_jwks(tenant: FakeTenant) -> None:
    cache = nine.MemoryCache()
    token = access_token(tenant.signing)  # type: ignore[arg-type]
    verifier(tenant, cache=cache).verify(token)
    assert cache.get("nine:jwks:" + ISSUER)
    assert cache.get("nine:discovery:" + ISSUER)
    nine.clear_caches()  # another process: empty memory, same shared cache
    verifier(tenant, cache=cache).verify(token)
    assert tenant.http.count("GET", "/jwks.json") == 1
    assert tenant.http.count("GET", "/openid-configuration") == 1


def test_broken_shared_cache_does_not_break_verification(tenant: FakeTenant) -> None:
    class Down:
        def get(self, key: str) -> Any:
            raise ConnectionError("redis down")

        def set(self, key: str, value: Any, ttl: int | None = None) -> None:
            raise ConnectionError("redis down")

        def delete(self, key: str) -> None:
            raise ConnectionError("redis down")

        def add(self, key: str, value: Any, ttl: int | None = None) -> bool:
            raise ConnectionError("redis down")

    assert verifier(tenant, cache=Down()).verify(access_token(tenant.signing))  # type: ignore[arg-type]


def test_concurrent_verifications_fetch_the_jwks_once(tenant: FakeTenant) -> None:
    token = access_token(tenant.signing)  # type: ignore[arg-type]
    original = tenant.http.routes[("GET", ISSUER + "/.well-known/jwks.json")]

    def slow(req: Any) -> Any:
        time.sleep(0.05)
        return original(req)

    tenant.http.on("GET", ISSUER + "/.well-known/jwks.json", slow)
    v = verifier(tenant)
    errors: list[BaseException] = []

    def run() -> None:
        try:
            v.verify(token)
        except BaseException as error:  # pragma: no cover - reported below
            errors.append(error)

    threads = [threading.Thread(target=run) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert tenant.http.count("GET", "/jwks.json") == 1


def test_jwks_and_discovery_failures(tenant: FakeTenant) -> None:
    token = access_token(tenant.signing)  # type: ignore[arg-type]
    tenant.http.on("GET", ISSUER + "/.well-known/jwks.json", response(503, {"error": "unavailable"}))
    with pytest.raises(NineError) as caught:
        verifier(tenant).verify(token)
    assert caught.value.error == "jwks_unavailable"
    assert not isinstance(caught.value, InvalidTokenError)

    nine.clear_caches()
    tenant.http.on("GET", ISSUER + "/.well-known/jwks.json", response(200, {"nokeys": []}))
    with pytest.raises(NineError) as caught:
        verifier(tenant).verify(token)
    assert caught.value.error == "jwks_unavailable"

    nine.clear_caches()
    tenant.http.on("GET", ISSUER + "/.well-known/openid-configuration", response(500))
    with pytest.raises(NineError) as caught:
        verifier(tenant).verify(token)
    assert caught.value.error == "discovery_failed"

    nine.clear_caches()
    doc = tenant.discovery() | {"issuer": "https://evil.example"}
    tenant.http.on("GET", ISSUER + "/.well-known/openid-configuration", response(200, doc))
    with pytest.raises(NineError) as caught:
        verifier(tenant).verify(token)
    assert caught.value.error == "discovery_failed"


def test_unusable_keys_are_refused() -> None:
    small = make_key("RS256", "small", fresh=True, bits=1024)
    tenant = FakeTenant(keys=[small])
    with pytest.raises(InvalidTokenError) as caught:
        verifier(tenant).verify(access_token(small))
    assert "unusable signing key" in reason(caught)

    ec = make_key("ES256", "short")
    ec.public_jwk["x"] = ec.public_jwk["x"][:-4]
    tenant = FakeTenant(keys=[ec])
    with pytest.raises(InvalidTokenError):
        verifier(tenant).verify(access_token(ec))

    ed = make_key("EdDSA", "ed")
    ed.public_jwk["x"] = b64(b"\x00" * 31)
    tenant = FakeTenant(keys=[ed])
    with pytest.raises(InvalidTokenError):
        verifier(tenant).verify(access_token(ed))

    # Keys for encryption are not signing keys.
    enc = make_key("RS256", "enc")
    enc.public_jwk["use"] = "enc"
    tenant = FakeTenant(keys=[enc])
    with pytest.raises(InvalidTokenError) as caught:
        verifier(tenant).verify(access_token(enc))
    assert reason(caught) == "unknown signing key"


def test_wrong_signature_lengths() -> None:
    for alg in ["ES256", "ES384", "EdDSA", "RS256"]:
        key = make_key(alg)
        tenant = FakeTenant(keys=[key])
        token = access_token(key)
        head, body, sig = token.split(".")
        raw = _jwt.b64url_decode(sig)
        with pytest.raises(InvalidTokenError):
            verifier(tenant).verify(f"{head}.{body}.{b64(raw[:-1])}")
        with pytest.raises(InvalidTokenError):
            verifier(tenant).verify(f"{head}.{body}.{b64(raw + b'0')}")


def test_pss_salt_length_must_be_the_hash_length() -> None:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    key = make_key("PS256")
    tenant = FakeTenant(keys=[key])
    good = access_token(key)
    head, body, _ = good.split(".")
    other_salt = key.private.sign(
        f"{head}.{body}".encode(), padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=20), hashes.SHA256()
    )
    with pytest.raises(InvalidTokenError):
        verifier(tenant).verify(f"{head}.{body}.{b64(other_salt)}")


def test_verify_access_token_function(tenant: FakeTenant) -> None:
    token = access_token(tenant.signing)  # type: ignore[arg-type]
    claims = verify_access_token(f"Bearer {token}", issuer=ISSUER, audience=AUDIENCE, scope="orders:read", http=tenant.http)
    assert claims["client_id"] == CLIENT_ID
    with pytest.raises(InsufficientScopeError):
        verify_access_token(token, issuer=ISSUER, scope="admin", http=tenant.http)
    assert verify_access_token(access_token(HS_SECRET, "HS512"), issuer=ISSUER, secret=HS_SECRET, http=tenant.http)


# ---------------------------------------------------------------------------
# ID tokens


@pytest.mark.parametrize("alg", ASYMMETRIC_ALGS)
def test_id_tokens_with_every_algorithm(alg: str) -> None:
    key = make_key(alg)
    tenant = FakeTenant(keys=[key])
    claims = verify_id_token(id_token(key, nonce="n1"), issuer=ISSUER, client_id=CLIENT_ID, nonce="n1", http=tenant.http)
    assert claims["email"] == "jane@acme.test"


def test_id_token_rejections(tenant: FakeTenant) -> None:
    key = tenant.signing
    assert key is not None

    def check(token: str, expected: str, **kw: Any) -> None:
        with pytest.raises(InvalidTokenError) as caught:
            verify_id_token(token, issuer=ISSUER, client_id=CLIENT_ID, http=tenant.http, **kw)
        assert reason(caught) == expected

    check(id_token(key, aud="app_other"), "audience mismatch")
    check(id_token(key, aud=["app_other", CLIENT_ID]), "authorized party mismatch")
    check(id_token(key, aud=["app_other", CLIENT_ID], azp="app_other"), "authorized party mismatch")
    check(id_token(key, azp="app_other"), "authorized party mismatch")
    check(id_token(key, nonce="n1"), "nonce mismatch", nonce="n2")
    check(id_token(key), "nonce mismatch", nonce="n2")
    check(id_token(key, sub=""), "missing subject")
    check(id_token(key, iss="https://evil.example"), "issuer mismatch")
    check(id_token(key, exp=int(time.time()) - 120), "token expired")
    check(access_token(key, aud=CLIENT_ID), "not an ID token")
    check(jwt({"alg": "HS256", "kid": "x"}, {"iss": ISSUER}, "secret"), "HMAC-signed ID token: pass the tenant's shared secret")
    with pytest.raises(InvalidTokenError):
        verify_id_token(None, issuer=ISSUER, client_id=CLIENT_ID)
    # Several audiences with the right azp pass.
    assert verify_id_token(id_token(key, aud=["app_other", CLIENT_ID], azp=CLIENT_ID), issuer=ISSUER, client_id=CLIENT_ID, http=tenant.http)


def test_id_token_with_a_shared_secret(tenant: FakeTenant) -> None:
    token = jwt({"alg": "HS256", "typ": "JWT"}, {"iss": ISSUER, "aud": CLIENT_ID, "sub": "u", "exp": int(time.time()) + 60}, HS_SECRET)
    assert verify_id_token(token, issuer=ISSUER, client_id=CLIENT_ID, secret=HS_SECRET, http=tenant.http)["sub"] == "u"


def test_forced_refetches_are_rate_limited_per_issuer(monkeypatch: pytest.MonkeyPatch, tenant: FakeTenant) -> None:
    clock = [20_000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    v = verifier(tenant)
    v.verify(access_token(tenant.signing))  # type: ignore[arg-type]
    # A different random kid on every request: at most one JWKS refetch per 10 seconds.
    for i in range(20):
        with pytest.raises(InvalidTokenError):
            v.verify(access_token(make_key("ES256", f"junk-{i}")))
        clock[0] += 0.4
    assert tenant.http.count("GET", "/jwks.json") == 2
    clock[0] += 10
    with pytest.raises(InvalidTokenError):
        v.verify(access_token(make_key("ES256", "junk-late")))
    assert tenant.http.count("GET", "/jwks.json") == 3
