# SPDX-License-Identifier: Apache-2.0

import base64
import json
import time
import uuid

import jwt
import pytest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from warehouse.jwt.profile import WarehouseJWTVerifier
from warehouse.utils.json import load_unique_json

ISSUER = "https://warehouse.invalid"
AUDIENCE = "warehouse-upload"


@pytest.fixture(scope="module")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def verifier(signing_key):
    return WarehouseJWTVerifier(
        issuer=ISSUER, audience=AUDIENCE, keys={"trial": signing_key.public_key()}
    )


@pytest.fixture
def claims():
    now = int(time.time())
    return {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": str(uuid.uuid4()),
        "jti": str(uuid.uuid4()),
        "subject_kind": "publisher",
        "iat": now - 1,
        "exp": now + 299,
        "authorization_details": [
            {"type": "warehouse", "actions": ["projects:upload"]}
        ],
    }


def signed(key, claims, **headers):
    return jwt.encode(
        claims,
        key,
        algorithm="RS256",
        headers={"kid": "trial", "typ": "pypi-access+jwt", **headers},
    )


def test_verified_publisher(signing_key, claims, verifier):
    token = signed(signing_key, claims)
    identity = verifier.verify(token)
    assert identity is not None
    assert identity.publisher_id == uuid.UUID(claims["sub"])
    assert identity.jti == uuid.UUID(claims["jti"])
    assert identity.expires == claims["exp"]


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("iss", ISSUER + "/"),
        ("aud", [AUDIENCE]),
        ("aud", "warehouse-api"),
        ("subject_kind", "user"),
        ("subject_kind", ["publisher"]),
        ("sub", "00000000000000000000000000000000"),
        ("jti", "{abcdef00-abcd-1234-1234-000011112222}"),
        ("jti", None),
        ("jti", "not-a-uuid"),
        ("iat", []),
        ("iat", True),
        ("iat", float("inf")),
        ("exp", {}),
        ("nbf", False),
        ("nbf", float("inf")),
        ("unrecognized", "value"),
        ("authorization_details", []),
        (
            "authorization_details",
            [{"type": "warehouse", "actions": "projects:upload"}],
        ),
        (
            "authorization_details",
            [{"type": "warehouse", "actions": ["projects:upload", "unknown"]}],
        ),
        (
            "authorization_details",
            [{"type": "warehouse", "actions": ["projects:upload"], "unknown": True}],
        ),
    ],
)
def test_rejects_malformed_signed_claims(signing_key, claims, verifier, name, value):
    claims[name] = value
    assert verifier.verify(signed(signing_key, claims)) is None


@pytest.mark.parametrize(
    "claim",
    ["iss", "aud", "sub", "jti", "subject_kind", "exp", "iat", "authorization_details"],
)
def test_requires_claim(signing_key, claims, verifier, claim):
    del claims[claim]
    assert verifier.verify(signed(signing_key, claims)) is None


@pytest.mark.parametrize(
    ("iat", "exp", "nbf"),
    [(-1, 300, -1), (-301, -1, -301), (60, 300, 60), (-1, 299, 60), (-1, -1, -1)],
)
def test_rejects_time_window(signing_key, claims, verifier, iat, exp, nbf):
    now = int(time.time())
    claims.update(iat=now + iat, exp=now + exp, nbf=now + nbf)
    assert verifier.verify(signed(signing_key, claims)) is None


@pytest.mark.parametrize(
    "headers",
    [
        {"typ": "JWT"},
        {"kid": "other"},
        {"crit": ["extension"]},
        {"jku": "https://keys.invalid"},
    ],
)
def test_rejects_header(signing_key, claims, verifier, headers):
    assert verifier.verify(signed(signing_key, claims, **headers)) is None


def test_rejects_another_issuer_key_with_same_kid(claims, verifier):
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert verifier.verify(signed(other_key, claims)) is None


@pytest.mark.parametrize("character", ["+", "/"])
def test_rejects_standard_base64_alphabet(signing_key, claims, verifier, character):
    token = signed(signing_key, claims)
    assert verifier.verify(token[:-1] + character) is None


def test_rejects_signature_encoding_alias(signing_key, claims, verifier):
    token = signed(signing_key, claims)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    # 2048-bit signatures leave four unused bits in the final base64url digit.
    alias = token[:-1] + alphabet[alphabet.index(token[-1]) + 1]
    signature = token.split(".")[2]
    assert base64.urlsafe_b64decode(
        alias.split(".")[2] + "=="
    ) == base64.urlsafe_b64decode(signature + "==")
    assert verifier.verify(alias) is None


def test_legal_json_number_overflow(signing_key, claims, verifier):
    header, _, _ = signed(signing_key, claims).split(".")
    claims["nbf"] = "__replace__"
    payload = json.dumps(claims).replace('"__replace__"', "1e999").encode()
    payload64 = base64.urlsafe_b64encode(payload).rstrip(b"=")
    message = header.encode("ascii") + b"." + payload64
    signature = signing_key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    token = message + b"." + base64.urlsafe_b64encode(signature).rstrip(b"=")
    assert verifier.verify(token.decode("ascii")) is None


@pytest.mark.parametrize("encoding", ["utf-16", "utf-32"])
def test_rejects_non_utf8_payload(signing_key, claims, verifier, encoding):
    header = signed(signing_key, claims).partition(".")[0].encode("ascii")
    payload = json.dumps(claims).encode(encoding)
    message = header + b"." + base64.urlsafe_b64encode(payload).rstrip(b"=")
    signature = signing_key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    token = message + b"." + base64.urlsafe_b64encode(signature).rstrip(b"=")
    assert verifier.verify(token.decode("ascii")) is None


@pytest.mark.parametrize(
    "token", [None, "not.ascii.é", "x" * 8193], ids=["absent", "non-ascii", "oversized"]
)
def test_rejects_non_compact_input(verifier, token):
    assert verifier.verify(token) is None


def test_duplicate_subject_in_signed_payload(verifier, signing_key, claims):
    payload = ('{"sub":"not-a-uuid",' + json.dumps(claims)[1:]).encode()
    token = jwt.PyJWS().encode(
        payload,
        signing_key,
        algorithm="RS256",
        headers={"kid": "trial", "typ": "pypi-access+jwt"},
    )
    assert verifier.verify(token) is None


@pytest.mark.parametrize("identifier", [None, {}, "user:foo", "project:bad"])
def test_invalid_detail_after_unrestricted_grant(
    signing_key, claims, verifier, identifier
):
    grant = claims["authorization_details"][0]
    claims["authorization_details"].append({**grant, "identifier": identifier})
    assert verifier.verify(signed(signing_key, claims)) is None


def test_runtime_verification_failure_surfaces(
    signing_key, claims, verifier, monkeypatch
):
    token = signed(signing_key, claims)

    def unavailable(*args):
        raise ValueError("verification backend unavailable")

    monkeypatch.setattr(jwt.algorithms.RSAAlgorithm, "verify", unavailable)
    with pytest.raises(ValueError, match="verification backend unavailable"):
        verifier.verify(token)


def test_rejects_invalid_protected_json(verifier):
    assert verifier.verify("eA.eA.eA") is None


@pytest.mark.parametrize("value", [b'"private-marker"]', b'"private-marker"\xff'])
def test_unreadable_json_releases_its_input(value):

    with pytest.raises(ValueError, match="Invalid or ambiguous JSON") as caught:
        load_unique_json(value)
    assert type(caught.value) is ValueError
    assert caught.value.__context__ is None
