# SPDX-License-Identifier: Apache-2.0

import base64
import os

from hashlib import sha256

import boto3.session
import jwt
import pytest

from botocore.stub import Stubber
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pyramid.exceptions import ConfigurationError

from warehouse.oidc.jwt_keys import load_keys

_ARN = "arn:aws:kms:us-east-1:000000000000:key/8a2dab72-92e3-4c10-aefd-7d75cf51b3ce"
_AUTHORITY, _UUID = _ARN.split("key/", 1)
_MRK = "mrk-" + "a" * 32
_ALG = "RSASSA_PKCS1_V1_5_SHA_256"
_ALIAS = "alias/test-upload"


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def pem(key):
    return (
        key.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )


@pytest.fixture
def kms(rsa_key, mocker, monkeypatch):
    # Exercise a real botocore client. Stubber prevents all transport I/O.
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_PROFILE", raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", os.devnull)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", os.devnull)
    client = boto3.session.Session(
        aws_access_key_id="local",
        aws_secret_access_key="local",
        region_name="us-east-1",
    ).client("kms", endpoint_url="http://127.0.0.1:1")
    mocker.patch(
        "warehouse.oidc.jwt_keys.boto3.session.Session"
    ).return_value.client.return_value = client
    settings = {
        "warehouse.jwt.verification_keys": {"current": pem(rsa_key)},
        "warehouse.jwt.signing_key_id": "current",
        "warehouse.jwt.kms_key_id": _ALIAS,
    }
    public = {
        "KeyId": _ARN,
        "SigningAlgorithms": [_ALG],
        "KeyUsage": "SIGN_VERIFY",
        "PublicKey": rsa_key.public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo
        ),
    }
    with Stubber(client) as stub:
        yield settings, public, stub
        stub.assert_no_pending_responses()


def test_sign_pins_arn_and_supports_rotation(kms, rsa_key, mocker):
    settings, public, stub = kms
    old = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    settings["warehouse.jwt.verification_keys"]["old"] = pem(old)
    stub.add_response("get_public_key", public, {"KeyId": _ALIAS})

    claims = {"example": "local"}
    headers = {"kid": "current", "typ": "pypi-access+jwt"}
    expected = jwt.encode(claims, rsa_key, algorithm="RS256", headers=headers)
    signing_input, signature = expected.rsplit(".", 1)
    stub.add_response(
        "sign",
        {
            "KeyId": _ARN,
            "SigningAlgorithm": _ALG,
            "Signature": base64.urlsafe_b64decode(signature + "=="),
        },
        {
            "KeyId": _ARN,
            "SigningAlgorithm": _ALG,
            "MessageType": "DIGEST",
            "Message": sha256(signing_input.encode("ascii")).digest(),
        },
    )
    pid = mocker.patch("warehouse.oidc.jwt_keys.getpid", return_value=101)
    kms_session = boto3.session.Session
    keys = load_keys(settings)
    assert kms_session.call_count == 1
    # The validated ARN survives a fork, but the SDK connection pool must not.
    pid.return_value = 202
    encoded = keys.encode(claims)
    assert kms_session.call_count == 2
    kms_session.assert_called_with(region_name="us-east-1")
    assert encoded == expected
    assert (
        jwt.decode(encoded, keys.public_keys["current"], algorithms=["RS256"]) == claims
    )

    session = mocker.patch("warehouse.oidc.jwt_keys.boto3.session.Session")
    verify_only = load_keys(
        {"warehouse.jwt.verification_keys": settings["warehouse.jwt.verification_keys"]}
    )
    assert verify_only.active_kid is None
    old_token = jwt.encode(
        claims, old, algorithm="RS256", headers={**headers, "kid": "old"}
    )
    for kid, token in [("old", old_token), ("current", encoded)]:
        assert (
            jwt.decode(token, verify_only.public_keys[kid], algorithms=["RS256"])
            == claims
        )
    with pytest.raises(RuntimeError, match="disabled"):
        verify_only.encode(claims)
    assert not load_keys({}).public_keys
    session.assert_not_called()


@pytest.mark.parametrize(
    "bad",
    [
        {"KeyId": "arn:aws:kms:us-east-1:000000000000:alias/test-upload"},
        {"KeyId": "arn:aws:s3:::key/anything"},
        {"KeyUsage": "ENCRYPT_DECRYPT"},
        {"SigningAlgorithms": ["RSASSA_PSS_SHA_256"]},
        {"PublicKey": b"invalid"},
    ],
)
def test_reject_invalid_kms_binding(kms, bad):
    settings, public, stub = kms
    stub.add_response("get_public_key", {**public, **bad}, {"KeyId": _ALIAS})
    with pytest.raises(ConfigurationError):
        load_keys(settings)


def test_reject_mismatched_configured_key(kms):
    settings, public, stub = kms
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    settings["warehouse.jwt.verification_keys"]["current"] = pem(other)
    stub.add_response("get_public_key", public, {"KeyId": _ALIAS})
    with pytest.raises(ConfigurationError):
        load_keys(settings)


def test_reject_different_key_arn(kms):
    settings, public, stub = kms
    settings["warehouse.jwt.kms_key_id"] = _ARN
    different = _ARN[:-1] + "f"
    stub.add_response("get_public_key", {**public, "KeyId": different}, {"KeyId": _ARN})
    with pytest.raises(ConfigurationError):
        load_keys(settings)


@pytest.mark.parametrize(
    "missing", ["verification_keys", "signing_key_id", "kms_key_id"]
)
def test_partial_signing_config(kms, missing):
    settings, _, _ = kms
    del settings["warehouse.jwt." + missing]
    with pytest.raises(ConfigurationError):
        load_keys(settings)


@pytest.mark.parametrize(
    "configured",
    [
        None,
        [],
        {},
        {"": "empty"},
        {"kid": False},
        {"kid": "bad"},
        {"kid": "retiring\ud800"},
    ],
)
def test_bad_verification_key_map(configured):
    with pytest.raises(ConfigurationError):
        load_keys({"warehouse.jwt.verification_keys": configured})


@pytest.mark.parametrize(
    "key",
    [
        pytest.param(lambda: ec.generate_private_key(ec.SECP256R1()), id="EC"),
        pytest.param(
            lambda: rsa.generate_private_key(public_exponent=65537, key_size=1024),  # noqa: S505
            id="short-RSA",
        ),
    ],
)
def test_public_key_must_support_rs256(key):
    with pytest.raises(ConfigurationError):
        load_keys({"warehouse.jwt.verification_keys": {"kid": pem(key())}})


def test_sign_failure_hides_service_diagnostics(kms):
    settings, public, stub = kms
    stub.add_response("get_public_key", public, {"KeyId": _ALIAS})
    stub.add_client_error(
        "sign",
        service_error_code="KMSInternalException",
        service_message="local diagnostic sentinel",
    )
    with pytest.raises(RuntimeError, match="KMS upload token signing failed") as err:
        load_keys(settings).encode({"example": "local"})
    assert err.value.__context__ is None


@pytest.mark.parametrize(
    "change",
    [
        {"KeyId": _ARN[:-1] + "f"},
        {"SigningAlgorithm": "RSASSA_PSS_SHA_256"},
        {"Signature": b""},
        {"Signature": bytes(256)},
    ],
)
def test_reject_inconsistent_sign_response(kms, change):
    settings, public, stub = kms
    stub.add_response("get_public_key", public, {"KeyId": _ALIAS})
    stub.add_response(
        "sign",
        {"KeyId": _ARN, "SigningAlgorithm": _ALG, "Signature": bytes(256), **change},
    )
    with pytest.raises(RuntimeError, match="KMS upload token signing failed"):
        load_keys(settings).encode({"example": "local"})


def test_one_public_key_per_verification_id(rsa_key):
    first = pem(rsa_key)
    second = pem(rsa.generate_private_key(public_exponent=65537, key_size=2048))
    for material in (first + second, second + first):
        with pytest.raises(ConfigurationError, match="one PEM public key"):
            load_keys({"warehouse.jwt.verification_keys": {"current": material}})

    keys = load_keys(
        {"warehouse.jwt.verification_keys": {"current": first.replace("\n", "\r\n")}}
    )
    assert (
        keys.public_keys["current"].public_numbers()
        == rsa_key.public_key().public_numbers()
    )


@pytest.mark.parametrize(
    ("configured", "returned", "region", "accepted"),
    [
        (_ARN, _ARN, "us-east-1", True),
        (_UUID, _ARN, "us-east-1", True),
        (_UUID[:-1] + "f", _ARN, "us-east-1", False),
        (_MRK, _AUTHORITY + "key/" + _MRK, None, True),
        ("mrk-" + "b" * 32, _AUTHORITY + "key/" + _MRK, None, False),
        (_AUTHORITY + _ALIAS, _ARN, None, True),
        (
            _AUTHORITY.replace("000000000000", "111111111111") + _ALIAS,
            _ARN,
            None,
            False,
        ),
        (_ALIAS, _ARN, "eu-west-1", False),
        (_ALIAS, _ARN.replace("arn:aws:", "arn:aws-cn:"), None, False),
        (_ALIAS, _ARN.replace("us-east-1", "eu-west-1"), None, False),
        (_ALIAS, _AUTHORITY + "key/invalid", None, False),
    ],
)
def test_bind_requested_locator(kms, configured, returned, region, accepted):
    settings, public, stub = kms
    settings["warehouse.jwt.kms_key_id"] = configured
    settings["aws.region"] = region
    stub.add_response(
        "get_public_key", {**public, "KeyId": returned}, {"KeyId": configured}
    )
    if accepted:
        assert load_keys(settings).active_kid == "current"
    else:
        with pytest.raises(ConfigurationError):
            load_keys(settings)


@pytest.mark.parametrize("setting", ["issuer", "upload_audience"])
def test_partial_verifier_configuration(setting):
    with pytest.raises(ConfigurationError, match="requires configured public keys"):
        load_keys({f"warehouse.jwt.{setting}": "local"})


@pytest.mark.parametrize("field", ["issuer", "upload_audience", "kid"])
def test_reject_surrogates_in_wire_labels(kms, field):
    settings, _, _ = kms
    alias = "label-\ud83d\udc0d"
    if field == "kid":
        keys = settings["warehouse.jwt.verification_keys"]
        keys[alias] = keys["current"]
    else:
        settings[f"warehouse.jwt.{field}"] = alias
    with pytest.raises(ConfigurationError, match="Unicode scalar"):
        load_keys(settings)


@pytest.mark.parametrize(
    "locator", ["alias/", "bad-locator", "alias/label\nprivate-material"]
)
def test_malformed_locator_stays_local(rsa_key, mocker, locator):
    settings = {
        "warehouse.jwt.verification_keys": {"local": pem(rsa_key)},
        "warehouse.jwt.signing_key_id": "local",
        "warehouse.jwt.kms_key_id": locator,
    }
    session = mocker.patch.object(boto3.session, "Session")
    with pytest.raises(ConfigurationError, match="Expected a KMS key ID") as error:
        load_keys(settings)
    session.assert_not_called()
    assert locator not in str(error.value)


def test_wrong_worker_region_stops_before_sign(kms, mocker):
    settings, public, stub = kms
    stub.add_response("get_public_key", public, {"KeyId": _ALIAS})
    keys = load_keys(settings)
    mocker.patch.object(stub.client.meta.config, "region_name", "us-west-2")
    sign = mocker.spy(stub.client, "sign")
    with pytest.raises(RuntimeError, match="signing authority"):
        keys.encode({"example": "local"})
    sign.assert_not_called()


def test_malformed_kms_reply_discards_decoder_object(kms, mocker):
    settings, _, stub = kms
    client = stub.client
    failure = AttributeError("malformed response", obj=["local diagnostic sentinel"])
    mocker.patch.object(client, "get_public_key", side_effect=failure)
    with pytest.raises(ConfigurationError) as error:
        load_keys(settings)
    assert error.value.__context__ is None
