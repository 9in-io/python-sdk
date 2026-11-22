"""PKCE, issuers, settings, the memory cache, return-to paths and errors."""

from __future__ import annotations

import threading
import time

import pytest

import nine
from nine import MemoryCache, NineError, code_challenge, env, normalize_issuer, safe_return_to


def test_pkce_matches_the_rfc_7636_example() -> None:
    # RFC 7636, Appendix B.
    assert code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


@pytest.mark.parametrize(
    ("issuer", "expected"),
    [
        ("https://acme.9in.io", "https://acme.9in.io"),
        ("https://acme.9in.io/", "https://acme.9in.io"),
        ("https://ACME.9in.io", "https://acme.9in.io"),
        ("HTTPS://acme.9in.io", "https://acme.9in.io"),
        ("https://login.acme.com:8443", "https://login.acme.com:8443"),
        ("http://localhost:8897", "http://localhost:8897"),
        ("http://auth.localhost", "http://auth.localhost"),
        ("http://127.0.0.1:8787/", "http://127.0.0.1:8787"),
        ("http://127.5.6.7", "http://127.5.6.7"),
        ("http://[::1]:8080", "http://[::1]:8080"),
    ],
)
def test_accepted_issuers(issuer: str, expected: str) -> None:
    assert normalize_issuer(issuer) == expected


@pytest.mark.parametrize(
    "issuer", ["http://acme.9in.io", "http://auth:8897", "http://10.0.0.1", "http://localhost.evil.com", "ftp://acme.9in.io"]
)
def test_insecure_issuers_are_refused(issuer: str) -> None:
    with pytest.raises(NineError) as caught:
        normalize_issuer(issuer)
    assert caught.value.error == "insecure_issuer"


@pytest.mark.parametrize(
    "issuer",
    [
        "https://acme.9in.io?x=1",
        "https://acme.9in.io/#frag",
        "https://user:pass@acme.9in.io",
        "https://user@acme.9in.io",
        "acme.9in.io",
        "",
        "   ",
        "https://",
        "https://acme.9in.io:notaport",
    ],
)
def test_invalid_issuers_are_refused(issuer: str) -> None:
    with pytest.raises(NineError) as caught:
        normalize_issuer(issuer)
    assert caught.value.error == "invalid_issuer"


def test_insecure_issuer_opt_outs(monkeypatch: pytest.MonkeyPatch) -> None:
    assert normalize_issuer("http://auth:8897", allow_insecure=True) == "http://auth:8897"
    monkeypatch.setenv("NINE_ALLOW_INSECURE_ISSUER", "true")
    assert normalize_issuer("http://auth:8897") == "http://auth:8897"
    monkeypatch.setenv("NINE_ALLOW_INSECURE_ISSUER", "false")
    with pytest.raises(NineError):
        normalize_issuer("http://auth:8897")
    # The opt-out never allows other schemes.
    monkeypatch.setenv("NINE_ALLOW_INSECURE_ISSUER", "1")
    with pytest.raises(NineError):
        normalize_issuer("ftp://auth:8897")


def test_every_entry_point_checks_the_issuer() -> None:
    for build in [
        lambda: nine.WebAppAuth("http://acme.example", "app"),
        lambda: nine.TokenVerifier("http://acme.example"),
        lambda: nine.HybridTokenVerifier("http://acme.example"),
        lambda: nine.ManagementClient("http://acme.example", "a", "b"),
        lambda: nine.verify_access_token("x.y.z", issuer="http://acme.example"),
        lambda: nine.verify_id_token("x.y.z", issuer="http://acme.example", client_id="a"),
    ]:
        with pytest.raises(NineError) as caught:
            build()
        assert caught.value.error == "insecure_issuer"


def test_env(monkeypatch: pytest.MonkeyPatch) -> None:
    assert env.get("ISSUER") is None
    assert env.get("ISSUER", "d") == "d"
    monkeypatch.setenv("NINE_ISSUER", " https://acme.9in.io ")
    assert env.get("ISSUER") == "https://acme.9in.io"
    assert env.get("NINE_ISSUER") == "https://acme.9in.io"
    assert env.get("issuer") == "https://acme.9in.io"
    monkeypatch.setenv("NINE_CLIENT_ID", "")
    assert env.get("CLIENT_ID") is None
    monkeypatch.setenv("NINE_FLAG", "yes")
    assert env.get_bool("FLAG") is True
    monkeypatch.setenv("NINE_FLAG", "off")
    assert env.get_bool("FLAG", True) is False
    monkeypatch.setenv("NINE_FLAG", "maybe")
    assert env.get_bool("FLAG", True) is True
    monkeypatch.setenv("NINE_WEBHOOK_SECRET", "new, old ,")
    assert env.get_list("WEBHOOK_SECRET") == ["new", "old"]
    assert env.get_list("NOTHING") == []
    monkeypatch.setenv("SSOFY_URL", "https://legacy")  # no SSOfy fallbacks in this SDK
    assert env.get("URL") is None


def test_memory_cache_basics(monkeypatch: pytest.MonkeyPatch) -> None:
    cache = MemoryCache(max_size=3)
    assert cache.get("a") is None
    cache.set("a", {"x": 1}, 10)
    assert cache.get("a") == {"x": 1}
    assert cache.add("a", 2, 10) is False
    cache.delete("a")
    cache.delete("missing")
    assert cache.add("a", 2, 10) is True
    assert cache.get("a") == 2
    assert cache.add("zero", 1, 0) is False and cache.get("zero") is None
    cache.set("forever", 1, None)
    # LRU: "a" was used last, so adding two more pushes out the oldest.
    cache.get("a")
    cache.set("b", 1)
    cache.set("c", 1)
    assert cache.get("forever") is None
    assert len(cache) == 3

    clock = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    cache = MemoryCache()
    cache.set("k", "v", 5)
    clock[0] += 4.9
    assert cache.get("k") == "v"
    clock[0] += 0.2
    assert cache.get("k") is None
    assert cache.add("k", "w", 5) is True
    cache.clear()
    assert len(cache) == 0


def test_memory_cache_add_is_atomic_across_threads() -> None:
    cache = MemoryCache()
    wins: list[int] = []
    barrier = threading.Barrier(16)

    def claim(i: int) -> None:
        barrier.wait()
        if cache.add("event", i, 60):
            wins.append(i)

    threads = [threading.Thread(target=claim, args=(i,)) for i in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(wins) == 1
    assert isinstance(cache, nine.Cache)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("/dashboard", "/dashboard"),
        ("/a/b?x=1&y=2#top", "/a/b?x=1&y=2#top"),
        ("/", "/"),
        ("//evil.com", None),
        ("/\\evil.com", None),
        ("\\\\evil.com", None),
        ("https://evil.com/", None),
        ("javascript:alert(1)", None),
        ("dashboard", None),
        ("/ok\r\nSet-Cookie: x", None),
        ("/tab\there", None),
        ("", None),
        (None, None),
        (42, None),
        ("/" + "a" * 3000, None),
    ],
)
def test_safe_return_to(value: object, expected: str | None) -> None:
    assert safe_return_to(value) == expected


def test_error_shapes() -> None:
    error = NineError("not_found", "no such user", 404, body={"error": "not_found"})
    assert (error.error, error.description, error.status, error.body) == ("not_found", "no such user", 404, {"error": "not_found"})
    assert str(error) == "not_found: no such user"
    assert str(NineError("x")) == "x"
    assert "not_found" in repr(error)
    assert nine.InvalidTokenError("bad").status == 401
    assert nine.InsufficientScopeError("missing a", missing=["a"]).missing == ["a"]
    assert nine.InsufficientScopeError().status == 403
    assert nine.InvalidStateError().error == "invalid_state"
    assert issubclass(nine.SignatureError, NineError)


def test_default_ports_are_dropped() -> None:
    assert normalize_issuer("https://acme.9in.io:443/") == "https://acme.9in.io"
    assert normalize_issuer("http://localhost:80") == "http://localhost"
    assert normalize_issuer("https://acme.9in.io:8443") == "https://acme.9in.io:8443"
    assert normalize_issuer("http://[::1]:80") == "http://[::1]"
