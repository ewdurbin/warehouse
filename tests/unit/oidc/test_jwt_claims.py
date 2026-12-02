# SPDX-License-Identifier: Apache-2.0

import json

from uuid import UUID, uuid4

import jwt
import pytest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from freezegun import freeze_time
from jwt.utils import base64url_encode

from warehouse.oidc.jwt_claims import (
    MEDIA_TYPE,
    UploadClaims,
    _json_object,
    _uuid,
    upload_claims,
    verify_upload_token,
)

NOW = 1_893_456_000  # 2030-01-01 00:00:00 UTC
PUBLISHER = UUID("25b94436-6278-4e60-b416-439f08fe6979")
JTI = UUID("e8875966-b3b6-4267-91f1-40b1f9c1f4a5")
UPLOAD = {"type": "warehouse", "actions": ["projects:upload"]}


@pytest.fixture(scope="module")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def claims():
    return upload_claims(
        issuer="local-warehouse",
        audience="local-upload",
        publisher_id=PUBLISHER,
        jti=JTI,
        issued_at=NOW,
    )


@pytest.fixture
def sign(signing_key):
    def encode(claims, **headers):
        return jwt.encode(
            claims,
            signing_key,
            algorithm="RS256",
            headers={"kid": "one", "typ": MEDIA_TYPE, **headers},
        )

    return encode


@pytest.fixture
def verify(signing_key):
    with freeze_time("2030-01-01T00:00:00Z"):
        yield lambda token: verify_upload_token(
            token,
            keys={"one": signing_key.public_key()},
            issuer="local-warehouse",
            audience="local-upload",
        )


def test_exchange_profile(claims, sign, verify):
    assert claims["authorization_details"] == [UPLOAD]
    verified = verify(sign(claims))
    assert verified == UploadClaims(PUBLISHER, JTI, NOW, NOW + 300, None)
    assert verified.permits_project(uuid4())


def test_project_scope(claims, sign, verify):
    projects = [uuid4(), uuid4()]
    claims["authorization_details"] = [
        {**UPLOAD, "identifier": f"project:{project}"} for project in projects
    ]
    verified = verify(sign(claims))
    assert all(verified.permits_project(project) for project in projects)
    assert not verified.permits_project(uuid4())


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("subject_kind", "user"),
        ("sub", str(PUBLISHER).upper()),
        ("sub", None),
        ("jti", JTI.hex),
        ("jti", 123),
        ("iss", "local-upstream"),
        ("aud", "local-api"),
        ("aud", ["local-upload"]),
        ("iat", NOW + 1),
        ("exp", NOW),
        ("exp", NOW + 301),
        ("exp", str(NOW + 1)),
        ("iat", NOW - 0.5),
        ("nbf", NOW + 1),
        ("nbf", False),
        ("scope", "api:echo"),
    ],
)
def test_signed_claim_rejected(claims, sign, verify, field, value):
    claims[field] = value
    assert verify(sign(claims)) is None


@pytest.mark.parametrize(
    "bad_detail",
    [
        None,
        {"actions": ["projects:upload"]},
        {**UPLOAD, "type": "other"},
        {**UPLOAD, "unknown": True},
        {**UPLOAD, "identifier": None},
        {**UPLOAD, "identifier": "project"},
        {**UPLOAD, "identifier": f"project:{PUBLISHER.hex}"},
        {**UPLOAD, "identifier": f"user:{PUBLISHER}"},
        {**UPLOAD, "actions": []},
        {**UPLOAD, "actions": "projects:upload"},
        {**UPLOAD, "actions": ["projects:upload", "api:echo"]},
    ],
)
def test_validate_all_details(claims, sign, verify, bad_detail):
    claims["authorization_details"] = [UPLOAD, bad_detail]
    assert verify(sign(claims)) is None


@pytest.mark.parametrize("details", [None, [], UPLOAD])
def test_requires_detail_array(claims, sign, verify, details):
    claims["authorization_details"] = details
    assert verify(sign(claims)) is None


@pytest.mark.parametrize(
    "headers", [{"typ": "JWT"}, {"kid": "upstream"}, {"jku": "https://invalid.test"}]
)
def test_reject_header(claims, sign, verify, headers):
    assert verify(sign(claims, **headers)) is None


def test_distinct_signer(claims, verify):
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = jwt.encode(
        claims, other_key, algorithm="RS256", headers={"kid": "one", "typ": MEDIA_TYPE}
    )
    assert verify(token) is None


@pytest.mark.parametrize("suffix", ["=", " ", "é", "x" * 8192])
def test_malformed_compact_encoding(claims, sign, verify, suffix):
    assert verify(sign(claims) + suffix) is None


@pytest.mark.parametrize("segment", [0, 1, 2])
@pytest.mark.parametrize("non_urlsafe", ["+AAA", "/AAA"])
def test_reject_standard_base64_before_decoding(
    claims, sign, verify, segment, non_urlsafe
):
    parts = sign(claims).split(".")
    parts[segment] = non_urlsafe
    assert verify(".".join(parts)) is None


@pytest.mark.parametrize(
    ("ambiguous", "encoding"),
    [("kid", "utf-8"), ("actions", "utf-8"), (None, "utf-16"), (None, "utf-32")],
)
def test_reject_ambiguous_json(claims, signing_key, verify, ambiguous, encoding):
    header = json.dumps({"alg": "RS256", "typ": MEDIA_TYPE, "kid": "one"})
    payload = json.dumps(claims)
    if ambiguous == "kid":
        header = header.replace('"kid":', '"kid": "other", "kid":')
    if ambiguous == "actions":
        payload = payload.replace('"actions":', '"actions": [], "actions":')
    signed = b".".join(
        base64url_encode(part.encode(encoding)) for part in (header, payload)
    )
    signature = signing_key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    assert verify((signed + b"." + base64url_encode(signature)).decode()) is None


@pytest.mark.parametrize("raw_payload", [b"[]", b"null"])
def test_reject_signed_nonobject(raw_payload, signing_key, verify):
    token = jwt.PyJWS().encode(
        raw_payload,
        signing_key,
        algorithm="RS256",
        headers={"kid": "one", "typ": MEDIA_TYPE},
    )
    assert verify(token) is None


def test_canonical_uuid_parser_requires_text():
    with pytest.raises(ValueError, match="Expected a UUID string"):
        _uuid(PUBLISHER.bytes)


@pytest.mark.parametrize("value", [b'"private-marker"]', b'"private-marker"\xff'])
def test_unreadable_json_releases_its_input(value):

    with pytest.raises(jwt.DecodeError) as caught:
        _json_object(value)
    assert caught.value.__context__ is None
    assert caught.value.__cause__ is None
