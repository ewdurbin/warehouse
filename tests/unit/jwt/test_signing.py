# SPDX-License-Identifier: Apache-2.0

from hashlib import sha256

import boto3.session
import jwt
import pytest

from botocore.stub import Stubber
from cryptography.hazmat.primitives import serialization
from jwt.utils import base64url_decode
from pyramid.exceptions import ConfigurationError
from zope.interface.verify import verifyClass

from tests.common.jwt import API_AUDIENCE, ISSUER
from warehouse.jwt.interfaces import IJWTSigner
from warehouse.jwt.signing import (
    KMS_SIGNING_ALGORITHM,
    KMSJWTSignerService,
    TestJWTSignerService as JWTTestSigner,
)
from warehouse.jwt.verifier import WarehouseJWTVerifier

KMS_ALIAS = "alias/pypi-access"
CURRENT_ARN = (
    "arn:aws:kms:us-east-1:111122223333:key/12345678-1234-1234-1234-123456789abc"
)
NEXT_ARN = "arn:aws:kms:us-east-1:111122223333:key/87654321-4321-4321-4321-cba987654321"


def public_key_response(arn, key):
    return {
        "KeyId": arn,
        "KeyUsage": "SIGN_VERIFY",
        "SigningAlgorithms": [KMS_SIGNING_ALGORITHM],
        "PublicKey": key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
    }


def sign_request(token, arn):
    return {
        "KeyId": arn,
        "Message": sha256(token.rsplit(".", 1)[0].encode("ascii")).digest(),
        "MessageType": "DIGEST",
        "SigningAlgorithm": KMS_SIGNING_ALGORITHM,
    }


def stub_signature(stubber, token, arn):
    signature = base64url_decode(token.rsplit(".", 1)[1].encode("ascii"))
    stubber.add_response(
        "sign",
        {
            "KeyId": arn,
            "SigningAlgorithm": KMS_SIGNING_ALGORITHM,
            "Signature": signature,
        },
        sign_request(token, arn),
    )


@pytest.fixture
def kms_stubber(mocker):
    session = boto3.session.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )
    client = session.client("kms")
    mocker.patch.object(boto3.session.Session, "client", return_value=client)
    with Stubber(client) as stubber:
        yield stubber
        stubber.assert_no_pending_responses()


@pytest.fixture
def signing_settings(jwt_settings):
    return jwt_settings | {
        "warehouse.jwt.signing_key_id": "current",
        "warehouse.jwt.kms_key_id": KMS_ALIAS,
    }


@pytest.mark.parametrize("service", [KMSJWTSignerService, JWTTestSigner])
def test_signer_interface(service):
    assert verifyClass(IJWTSigner, service)


def test_test_signer_cannot_run_outside_tests(signing_keys, monkeypatch):
    monkeypatch.delenv("PYTEST_CURRENT_TEST")
    with pytest.raises(RuntimeError, match="only available during tests"):
        JWTTestSigner(key_id="current", key=signing_keys[0])


def test_kms_signing_and_rotation(
    kms_stubber, signing_settings, signing_keys, claims, headers, sign, clock, mocker
):
    current_key, next_key = signing_keys
    next_settings = signing_settings | {
        "warehouse.jwt.signing_key_id": "next",
        "warehouse.jwt.verification_keys": {
            **signing_settings["warehouse.jwt.verification_keys"],
            "next": signing_settings["warehouse.jwt.verification_keys"]["previous"],
        },
    }
    current_token = sign()
    next_token = sign(header={**headers, "kid": "next"}, key=next_key)
    # The alias points to the next key by the time the second signer starts.
    kms_stubber.add_response(
        "get_public_key",
        public_key_response(CURRENT_ARN, current_key),
        {"KeyId": KMS_ALIAS},
    )
    kms_stubber.add_response(
        "get_public_key", public_key_response(NEXT_ARN, next_key), {"KeyId": KMS_ALIAS}
    )
    stub_signature(kms_stubber, current_token, CURRENT_ARN)
    stub_signature(kms_stubber, next_token, NEXT_ARN)

    pid = mocker.patch("warehouse.jwt.signing.getpid", return_value=101)
    current_signer = KMSJWTSignerService.from_settings(signing_settings)
    next_signer = KMSJWTSignerService.from_settings(next_settings)
    assert boto3.session.Session.client.call_count == 2
    pid.return_value = 202
    current = current_signer.sign(claims)
    next_ = next_signer.sign(claims)
    assert boto3.session.Session.client.call_count == 4
    verifier = WarehouseJWTVerifier(
        issuer=ISSUER,
        audience=API_AUDIENCE,
        keys={"current": current_key.public_key(), "next": next_key.public_key()},
    )
    assert jwt.get_unverified_header(current)["kid"] == "current"
    assert jwt.get_unverified_header(next_)["kid"] == "next"
    assert verifier.verify(current) is not None
    assert verifier.verify(next_) is not None


@pytest.mark.parametrize(
    "setting", ["signing_key_id", "kms_key_id", "verification_keys"]
)
def test_incomplete_signing_configuration(signing_settings, setting):
    del signing_settings[f"warehouse.jwt.{setting}"]
    with pytest.raises(ConfigurationError, match="KMS key and a key ID"):
        KMSJWTSignerService.from_settings(signing_settings)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("KeyId", KMS_ALIAS, "invalid key ARN"),
        ("KeyId", "arn:aws:s3:us-east-1:111122223333:key/example", "invalid key ARN"),
        ("PublicKey", b"not DER", "Invalid KMS GetPublicKey response"),
        ("KeyUsage", "ENCRYPT_DECRYPT", "must be a SIGN_VERIFY key"),
        ("SigningAlgorithms", ["RSASSA_PSS_SHA_256"], KMS_SIGNING_ALGORITHM),
    ],
)
def test_rejects_incompatible_kms_key(
    kms_stubber, signing_settings, signing_keys, field, value, message
):
    response = public_key_response(CURRENT_ARN, signing_keys[0]) | {field: value}
    kms_stubber.add_response("get_public_key", response, {"KeyId": KMS_ALIAS})
    with pytest.raises(ConfigurationError, match=message):
        KMSJWTSignerService.from_settings(signing_settings)


def test_explicit_signing_arn_must_match(kms_stubber, signing_settings, signing_keys):
    signing_settings["warehouse.jwt.kms_key_id"] = CURRENT_ARN
    kms_stubber.add_response(
        "get_public_key",
        public_key_response(NEXT_ARN, signing_keys[0]),
        {"KeyId": CURRENT_ARN},
    )
    with pytest.raises(ConfigurationError, match="invalid key ARN"):
        KMSJWTSignerService.from_settings(signing_settings)


def test_rejects_mismatched_public_key(kms_stubber, signing_settings, signing_keys):
    kms_stubber.add_response(
        "get_public_key",
        public_key_response(CURRENT_ARN, signing_keys[1]),
        {"KeyId": KMS_ALIAS},
    )
    with pytest.raises(
        ConfigurationError, match="differs from JWT_VERIFICATION_KEYS entry 'current'"
    ):
        KMSJWTSignerService.from_settings(signing_settings)


def test_public_key_lookup_error_identifies_kms_call(kms_stubber, signing_settings):
    kms_stubber.add_client_error(
        "get_public_key",
        service_error_code="AccessDeniedException",
        expected_params={"KeyId": KMS_ALIAS},
    )
    with pytest.raises(
        ConfigurationError,
        match="could not read its KMS public key",
    ) as error:
        KMSJWTSignerService.from_settings(signing_settings)
    assert error.value.__context__ is None


def test_kms_signing_error_propagates(
    kms_stubber, signing_settings, signing_keys, claims, sign
):
    key = signing_keys[0]
    kms_stubber.add_response(
        "get_public_key", public_key_response(CURRENT_ARN, key), {"KeyId": KMS_ALIAS}
    )
    kms_stubber.add_client_error(
        "sign",
        service_error_code="KMSInternalException",
        expected_params=sign_request(sign(), CURRENT_ARN),
    )
    signer = KMSJWTSignerService.from_settings(signing_settings)
    with pytest.raises(RuntimeError, match="KMS upload token signing failed") as error:
        signer.sign(claims)
    assert error.value.__context__ is None


def test_invalid_verification_pem_fails_before_kms_access(signing_settings, mocker):
    signing_settings["warehouse.jwt.verification_keys"] = {"current": "not PEM"}
    session = mocker.patch.object(boto3.session, "Session")
    with pytest.raises(ConfigurationError, match="Invalid PEM public key"):
        KMSJWTSignerService.from_settings(signing_settings)
    session.assert_not_called()


def test_local_signer_requires_key_id_and_private_key(signing_keys):
    private_key, _ = signing_keys
    with pytest.raises(ValueError, match="key ID"):
        JWTTestSigner(key_id="", key=private_key)
    with pytest.raises(ValueError, match="RSA private keys"):
        JWTTestSigner(key_id="current", key=private_key.public_key())


def test_sign_rejects_signature_from_another_request(
    kms_stubber, signing_settings, signing_keys, claims, sign
):
    kms_stubber.add_response(
        "get_public_key",
        public_key_response(CURRENT_ARN, signing_keys[0]),
        {"KeyId": KMS_ALIAS},
    )
    token = sign()
    different = sign({**claims, "extra": True})
    kms_stubber.add_response(
        "sign",
        {
            "KeyId": CURRENT_ARN,
            "SigningAlgorithm": KMS_SIGNING_ALGORITHM,
            "Signature": base64url_decode(different.rsplit(".", 1)[1].encode("ascii")),
        },
        sign_request(token, CURRENT_ARN),
    )
    signer = KMSJWTSignerService.from_settings(signing_settings)
    with pytest.raises(RuntimeError, match="invalid upload token signature"):
        signer.sign(claims)


@pytest.mark.parametrize(
    "metadata",
    [
        {"KeyId": NEXT_ARN},
        {"SigningAlgorithm": "RSASSA_PSS_SHA_256"},
    ],
)
def test_rejects_correct_signature_with_inconsistent_metadata(
    kms_stubber, signing_settings, signing_keys, claims, sign, metadata
):
    kms_stubber.add_response(
        "get_public_key",
        public_key_response(CURRENT_ARN, signing_keys[0]),
        {"KeyId": KMS_ALIAS},
    )
    token = sign()
    response = {
        "KeyId": CURRENT_ARN,
        "SigningAlgorithm": KMS_SIGNING_ALGORITHM,
        "Signature": base64url_decode(token.rsplit(".", 1)[1].encode("ascii")),
        **metadata,
    }
    kms_stubber.add_response("sign", response, sign_request(token, CURRENT_ARN))
    signer = KMSJWTSignerService.from_settings(signing_settings)
    with pytest.raises(RuntimeError, match="Unexpected key or algorithm"):
        signer.sign(claims)


@pytest.mark.parametrize(
    ("selector", "region", "matches"),
    [
        (CURRENT_ARN.rsplit("/", 1)[1], "us-east-1", True),
        ("ee1d5bcc-e625-454c-b88c-3ae60c876bf3", "us-east-1", False),
        (
            CURRENT_ARN.split(":key/", maxsplit=1)[0] + ":alias/upload",
            "us-east-1",
            True,
        ),
        ("arn:aws:kms:us-west-1:999900001111:alias/upload", "us-east-1", False),
        (CURRENT_ARN.rsplit("/", 1)[1], "us-west-1", False),
    ],
)
def test_key_id_and_alias_authority(
    kms_stubber, signing_settings, signing_keys, selector, region, matches
):
    signing_settings["aws.region"] = region
    signing_settings["warehouse.jwt.kms_key_id"] = selector
    kms_stubber.add_response(
        "get_public_key",
        public_key_response(CURRENT_ARN, signing_keys[0]),
        {"KeyId": selector},
    )

    def start():
        return KMSJWTSignerService.from_settings(signing_settings)

    if matches:
        start()
    else:
        with pytest.raises(ConfigurationError):
            start()


def test_rejects_response_outside_sdk_region(
    kms_stubber, signing_settings, signing_keys
):
    response = public_key_response(
        CURRENT_ARN.replace("us-east-1", "us-west-2"), signing_keys[0]
    )
    kms_stubber.add_response("get_public_key", response, {"KeyId": KMS_ALIAS})
    with pytest.raises(ConfigurationError):
        KMSJWTSignerService.from_settings(signing_settings)


def test_worker_cannot_change_kms_partition(
    kms_stubber, signing_settings, signing_keys, claims, mocker
):
    pid = mocker.patch("warehouse.jwt.signing.getpid", return_value=100)
    kms_stubber.add_response(
        "get_public_key",
        public_key_response(CURRENT_ARN, signing_keys[0]),
        {"KeyId": KMS_ALIAS},
    )
    service = KMSJWTSignerService.from_settings(signing_settings)
    child = mocker.Mock()
    child.meta.region_name = "us-east-1"
    child.meta.partition = "aws-cn"
    boto3.session.Session.client.return_value = child
    pid.return_value = 101
    with pytest.raises(RuntimeError, match="signing authority"):
        service.sign(claims)
    child.sign.assert_not_called()


@pytest.mark.parametrize(
    "locator", ["alias/", "bad-locator", "alias/label\nprivate-material"]
)
def test_malformed_locator_stays_local(signing_settings, mocker, locator):
    signing_settings["warehouse.jwt.kms_key_id"] = locator
    session = mocker.patch.object(boto3.session, "Session")
    with pytest.raises(ConfigurationError, match="Expected a KMS key ID") as error:
        KMSJWTSignerService.from_settings(signing_settings)
    session.assert_not_called()
    assert locator not in str(error.value)


def test_malformed_kms_reply_discards_decoder_object(
    kms_stubber, signing_settings, mocker
):
    client = kms_stubber.client
    failure = AttributeError("malformed response", obj=["local diagnostic sentinel"])
    mocker.patch.object(client, "get_public_key", side_effect=failure)
    with pytest.raises(ConfigurationError) as error:
        KMSJWTSignerService.from_settings(signing_settings)
    assert error.value.__context__ is None
