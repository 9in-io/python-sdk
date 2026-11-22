"""JWS verification for every algorithm 9in signs with, and the tenant JWKS cache.

RS256/384/512, PS256/384/512 (salt length = hash length), ES256 (P-256), ES384 (P-384) and
EdDSA (Ed25519) against public JWKs, HS256/384/512 with a shared secret. The key decides the
algorithm: when a JWK names its ``alg`` the token must use exactly it, and the key type and
curve must fit the algorithm.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from ._util import b64url_decode, discover, log
from .cache import Cache
from .errors import InvalidTokenError, NineError
from .http import HttpClient

RSA_ALGS = {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}
EC_ALGS = {"ES256": ("P-256", 32), "ES384": ("P-384", 48)}
ASYMMETRIC = RSA_ALGS | set(EC_ALGS) | {"EdDSA"}
HMAC_HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
_HASHES: dict[str, type[hashes.HashAlgorithm]] = {
    "256": hashes.SHA256,
    "384": hashes.SHA384,
    "512": hashes.SHA512,
}
_CURVES: dict[str, ec.EllipticCurve] = {"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1()}

JWKS_TTL = 600
MISS_THROTTLE = 60
#: At most one forced JWKS refetch per issuer this often, whatever the kid (junk kids can't make you hammer 9in).
REFETCH_INTERVAL = 10
MIN_RSA_BITS = 2048


@dataclass
class DecodedJwt:
    header: dict[str, Any]
    payload: dict[str, Any]
    signing_input: bytes
    signature: bytes


def decode(token: str, what: str = "token") -> DecodedJwt:
    """Splits and decodes a compact JWS (no verification). Raises InvalidTokenError."""
    if not isinstance(token, str):
        raise InvalidTokenError(f"malformed {what}")
    parts = token.split(".")
    if len(parts) != 3 or not all(parts[:2]):
        raise InvalidTokenError(f"malformed {what}")
    try:
        header = json.loads(b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
        signature = b64url_decode(parts[2])
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise InvalidTokenError(f"malformed {what}") from None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise InvalidTokenError(f"malformed {what}")
    if "crit" in header:
        # RFC 7515 §4.1.11: unknown critical extensions must make the token invalid.
        raise InvalidTokenError(f"unsupported critical header in {what}")
    return DecodedJwt(header, payload, f"{parts[0]}.{parts[1]}".encode("ascii"), signature)


def unverified_claims(token: str) -> dict[str, Any]:
    """Claims of a JWT without checking it (only for tokens you already verified)."""
    return decode(token).payload


def key_fits(jwk: dict[str, Any], alg: str) -> bool:
    """Whether a JWK's type (and curve) can verify ``alg``, whatever its ``alg`` member says."""
    kty = jwk.get("kty")
    if alg in RSA_ALGS:
        return kty == "RSA"
    if alg in EC_ALGS:
        return kty == "EC" and jwk.get("crv") == EC_ALGS[alg][0]
    if alg == "EdDSA":
        return kty == "OKP" and jwk.get("crv") == "Ed25519"
    return False


# Constructed public keys, by algorithm and key material.
_key_cache: dict[str, Any] = {}
_key_lock = threading.Lock()


def _public_key(jwk: dict[str, Any], alg: str) -> Any:
    material = {k: jwk.get(k) for k in ("kty", "crv", "n", "e", "x", "y")}
    cache_key = alg + json.dumps(material, sort_keys=True)
    with _key_lock:
        key = _key_cache.get(cache_key)
    if key is not None:
        return key
    try:
        if alg in RSA_ALGS:
            n = int.from_bytes(b64url_decode(str(jwk["n"])), "big")
            e = int.from_bytes(b64url_decode(str(jwk["e"])), "big")
            key = rsa.RSAPublicNumbers(e, n).public_key()
            if key.key_size < MIN_RSA_BITS:
                raise ValueError("RSA key shorter than 2048 bits")
        elif alg in EC_ALGS:
            crv, size = EC_ALGS[alg]
            x, y = b64url_decode(str(jwk["x"])), b64url_decode(str(jwk["y"]))
            if len(x) != size or len(y) != size:
                raise ValueError("EC coordinates have the wrong length")
            key = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), _CURVES[crv]).public_key()
        elif alg == "EdDSA":
            raw = b64url_decode(str(jwk["x"]))
            if len(raw) != 32:
                raise ValueError("Ed25519 key has the wrong length")
            key = ed25519.Ed25519PublicKey.from_public_bytes(raw)
        else:
            raise ValueError("unsupported algorithm")
    except (KeyError, TypeError, ValueError) as error:
        raise InvalidTokenError(f"unusable signing key ({error})") from None
    with _key_lock:
        if len(_key_cache) > 200:
            _key_cache.clear()
        _key_cache[cache_key] = key
    return key


def verify_with_jwk(alg: str, jwk: dict[str, Any], signing_input: bytes, signature: bytes) -> bool:
    if not key_fits(jwk, alg):
        return False
    key = _public_key(jwk, alg)
    try:
        if alg in RSA_ALGS:
            hash_cls = _HASHES[alg[2:]]
            if len(signature) != (key.key_size + 7) // 8:
                return False
            if alg.startswith("RS"):
                key.verify(signature, signing_input, padding.PKCS1v15(), hash_cls())
            else:
                key.verify(
                    signature,
                    signing_input,
                    padding.PSS(mgf=padding.MGF1(hash_cls()), salt_length=hash_cls().digest_size),
                    hash_cls(),
                )
        elif alg in EC_ALGS:
            size = EC_ALGS[alg][1]
            if len(signature) != 2 * size:
                return False
            r = int.from_bytes(signature[:size], "big")
            s = int.from_bytes(signature[size:], "big")
            key.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(_HASHES[alg[2:]]()))
        elif alg == "EdDSA":
            if len(signature) != 64:
                return False
            key.verify(signature, signing_input)
        else:
            return False
    except InvalidSignature:
        return False
    return True


def verify_hmac(alg: str, secret: str | bytes, signing_input: bytes, signature: bytes) -> bool:
    digest = HMAC_HASHES.get(alg)
    if digest is None or not secret:
        return False
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    return hmac.compare_digest(hmac.new(key, signing_input, digest).digest(), signature)


# ---------------------------------------------------------------------------
# JWKS cache (per process, and in a shared Cache when one is given)

_jwks: dict[str, tuple[list[dict[str, Any]], float]] = {}
_missing: dict[str, float] = {}
_jwks_lock = threading.Lock()
_fetch_locks: dict[str, threading.Lock] = {}
_generation: dict[str, int] = {}
_last_forced: dict[str, float] = {}


def _fetch_lock(issuer: str) -> threading.Lock:
    with _jwks_lock:
        lock = _fetch_locks.get(issuer)
        if lock is None:
            lock = _fetch_locks[issuer] = threading.Lock()
        return lock


def jwks(issuer: str, http: HttpClient, cache: Cache | None = None, *, force: bool = False) -> list[dict[str, Any]]:
    """The tenant's public keys: cached 10 minutes; ``force`` refetches."""
    with _jwks_lock:
        hit = _jwks.get(issuer)
        generation = _generation.get(issuer, 0)
    if hit and not force and time.monotonic() - hit[1] < JWKS_TTL:
        return hit[0]
    with _fetch_lock(issuer):
        with _jwks_lock:
            hit = _jwks.get(issuer)
            # Another thread fetched while this one waited for the lock: use its answer.
            if hit and _generation.get(issuer, 0) != generation:
                return hit[0]
        if hit and not force and time.monotonic() - hit[1] < JWKS_TTL:
            return hit[0]
        cache_key = "nine:jwks:" + issuer
        if cache is not None and not force:
            try:
                cached = cache.get(cache_key)
            except Exception as error:
                log.warning("nine: could not read the JWKS from the cache (%s)", type(error).__name__)
                cached = None
            if isinstance(cached, list):
                _remember(issuer, cached)
                return cached
        config = discover(issuer, http, cache)
        response = http.request("GET", str(config["jwks_uri"]), {"Accept": "application/json"})
        if not response.ok:
            raise NineError("jwks_unavailable", f"HTTP {response.status}", response.status)
        body = response.json()
        keys = body.get("keys") if isinstance(body, dict) else None
        if not isinstance(keys, list):
            raise NineError("jwks_unavailable", "the JWKS has no keys")
        keys = [k for k in keys if isinstance(k, dict) and k.get("use") in (None, "sig")]
        _remember(issuer, keys)
        if cache is not None:
            try:
                cache.set(cache_key, keys, JWKS_TTL)
            except Exception as error:
                log.warning("nine: could not write the JWKS to the cache (%s)", type(error).__name__)
        return keys


def _remember(issuer: str, keys: list[dict[str, Any]]) -> None:
    with _jwks_lock:
        _jwks[issuer] = (keys, time.monotonic())
        _generation[issuer] = _generation.get(issuer, 0) + 1


def find_key(issuer: str, kid: Any, http: HttpClient, cache: Cache | None = None) -> dict[str, Any] | None:
    """The JWK named ``kid``. An unknown kid refetches the JWKS once; then it is ignored for a minute."""
    if not isinstance(kid, str) or not kid:
        return None
    for key in jwks(issuer, http, cache):
        if key.get("kid") == kid:
            return key
    miss_key = f"{issuer}|{kid}"
    now = time.monotonic()
    with _jwks_lock:
        missed_at = _missing.get(miss_key)
        if missed_at is not None and now - missed_at < MISS_THROTTLE:
            return None
        forced_at = _last_forced.get(issuer)
        if forced_at is not None and now - forced_at < REFETCH_INTERVAL:
            return None
        _last_forced[issuer] = now
    for key in jwks(issuer, http, cache, force=True):
        if key.get("kid") == kid:
            return key
    with _jwks_lock:
        if len(_missing) > 1000:
            _missing.clear()
        _missing[miss_key] = time.monotonic()
    return None


def verify_signature(
    decoded: DecodedJwt,
    *,
    issuer: str,
    http: HttpClient,
    cache: Cache | None,
    secret: str | None,
    what: str,
) -> None:
    """Checks the signature of a decoded JWT (JWKS key or shared secret). Raises InvalidTokenError."""
    alg = decoded.header.get("alg")
    if not isinstance(alg, str):
        raise InvalidTokenError("unsupported algorithm")
    if alg in HMAC_HASHES:
        if not secret:
            hint = "pass the API's secret" if what == "token" else "pass the tenant's shared secret"
            raise InvalidTokenError(f"HMAC-signed {what}: {hint}")
        valid = verify_hmac(alg, secret, decoded.signing_input, decoded.signature)
    elif alg in ASYMMETRIC:
        jwk = find_key(issuer, decoded.header.get("kid"), http, cache)
        if jwk is None:
            raise InvalidTokenError("unknown signing key")
        if jwk.get("alg") not in (None, alg) or not key_fits(jwk, alg):
            raise InvalidTokenError("algorithm does not match the key")
        valid = verify_with_jwk(alg, jwk, decoded.signing_input, decoded.signature)
    else:
        raise InvalidTokenError("unsupported algorithm")
    if not valid:
        raise InvalidTokenError("bad signature")


def clear_caches() -> None:
    """Forgets cached keys, unknown kids and discovery documents (tests, long-running workers)."""
    from ._util import clear_discovery

    with _jwks_lock:
        _jwks.clear()
        _missing.clear()
        _last_forced.clear()
    with _key_lock:
        _key_cache.clear()
    clear_discovery()
