"""The 9in-signature scheme, with the reference vectors every 9in SDK must pass."""

from __future__ import annotations

import time

import pytest

from nine import SignatureError, assert_signature, check_signature, parse_signature_header, sign_payload, verify_signature

SECRET = "adapter_secret_test"
BODY = '{"identifier":{"type":"email","value":"jane@acme.com"},"password":"hunter2"}'


def test_matches_the_reference_vectors() -> None:
    # sso-sdk/php/tests/SignatureTest.php: HMAC-SHA256("t.METHOD.path.body"), computed with 9in's scheme.
    assert (
        sign_payload(SECRET, "post", "/nine/authenticate", BODY, 1762682400)
        == "t=1762682400,v1=f8c341feb9ffa2698aa90a3e762f7108a324e503aa260bbc305e8ba3be9ca49c"
    )
    assert (
        sign_payload(SECRET, "POST", "/nine/authenticate#req_123", '{"user":{"id":"42"}}', 1762682400)
        == "t=1762682400,v1=1b9fb41e87bb256836ea5d5d6600270b77578ffd166d84a2cf35ab9841b3585a"
    )


def test_reference_vector_verifies_at_its_time_and_bytes_equal_text() -> None:
    header = "t=1762682400,v1=f8c341feb9ffa2698aa90a3e762f7108a324e503aa260bbc305e8ba3be9ca49c"
    result = check_signature(SECRET, header, "POST", "/nine/authenticate", BODY.encode(), now=1762682400 + 299)
    assert result.ok and result.timestamp == 1762682400
    assert sign_payload(SECRET, "POST", "/p", "é", 1) == sign_payload(SECRET, "POST", "/p", "é".encode(), 1)


def test_round_trip() -> None:
    header = sign_payload(SECRET, "POST", "/nine/user", '{"id":"1"}')
    assert verify_signature(SECRET, header, "POST", "/nine/user", '{"id":"1"}')
    assert verify_signature(SECRET, header, "post", "/nine/user", b'{"id":"1"}')


def test_rejects_tampered_body_path_method_and_secret() -> None:
    header = sign_payload(SECRET, "POST", "/nine/user", '{"id":"1"}')
    for args in [
        (SECRET, "POST", "/nine/user", '{"id":"2"}'),
        (SECRET, "POST", "/nine/authenticate", '{"id":"1"}'),
        (SECRET, "GET", "/nine/user", '{"id":"1"}'),
        ("other", "POST", "/nine/user", '{"id":"1"}'),
    ]:
        secret, method, path, body = args
        assert check_signature(secret, header, method, path, body).reason == "mismatch"


def test_rejects_replays_outside_the_tolerance() -> None:
    old = sign_payload(SECRET, "POST", "/p", "b", int(time.time()) - 301)
    assert check_signature(SECRET, old, "POST", "/p", "b").reason == "expired"
    assert verify_signature(SECRET, old, "POST", "/p", "b", tolerance=600)
    future = sign_payload(SECRET, "POST", "/p", "b", int(time.time()) + 301)
    assert not verify_signature(SECRET, future, "POST", "/p", "b")
    edge = sign_payload(SECRET, "POST", "/p", "b", 1000)
    assert check_signature(SECRET, edge, "POST", "/p", "b", now=1300).ok
    assert check_signature(SECRET, edge, "POST", "/p", "b", now=1301).reason == "expired"


@pytest.mark.parametrize("header", [None, ""])
def test_missing_header(header: str | None) -> None:
    assert check_signature(SECRET, header, "POST", "/p", "b").reason == "missing"


@pytest.mark.parametrize(
    "header",
    [
        "garbage",
        "t=abc,v1=" + "a" * 64,
        "t=1",
        "v1=" + "a" * 64,
        "t=1,v1=ABC",
        "=x",
        "t=1,v1=" + "A" * 64,  # upper-case hex is not what 9in sends
        "t=1,v1=" + "a" * 63,
        "t=1234567890123,v1=" + "a" * 64,  # 13 digits
        "t=-1,v1=" + "a" * 64,
        "t=1,,v1=" + "a" * 64,
    ],
)
def test_malformed_headers(header: str) -> None:
    assert check_signature(SECRET, header, "POST", "/p", "b").reason == "malformed"
    assert parse_signature_header(header) is None


def test_whitespace_and_unknown_parts_are_tolerated_like_the_server() -> None:
    t = int(time.time())
    v1 = sign_payload(SECRET, "POST", "/p", "b", t).split("v1=")[1]
    assert verify_signature(SECRET, f" t={t} , v1={v1} , v0=whatever", "POST", "/p", "b")


def test_secret_rotation_and_multiple_signatures() -> None:
    header = sign_payload("new-secret", "POST", "/p", "b")
    assert verify_signature(["old-secret", "new-secret"], header, "POST", "/p", "b")
    assert not verify_signature(["old-secret"], header, "POST", "/p", "b")
    t = int(time.time())
    old = sign_payload("old-secret", "POST", "/p", "b", t)
    combined = old + "," + sign_payload("new-secret", "POST", "/p", "b", t).split(",")[1]
    assert verify_signature("new-secret", combined, "POST", "/p", "b")
    assert verify_signature("old-secret", combined, "POST", "/p", "b")
    assert not verify_signature(["", None], combined, "POST", "/p", "b")  # type: ignore[list-item]


def test_assert_raises_with_reason() -> None:
    with pytest.raises(SignatureError) as caught:
        assert_signature(SECRET, "t=1,v1=" + "0" * 64, "POST", "/p", "b")
    assert caught.value.reason == "expired"
    assert caught.value.status == 401
    assert caught.value.error == "invalid_signature"
    assert assert_signature(SECRET, sign_payload(SECRET, "POST", "/p", "b", 5), "POST", "/p", "b", now=5) == 5


def test_sign_needs_a_secret() -> None:
    with pytest.raises(ValueError):
        sign_payload("", "POST", "/p", "b")
