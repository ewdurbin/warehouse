# SPDX-License-Identifier: Apache-2.0

from types import SimpleNamespace
from unittest.mock import Mock

import boto3.session
import jwt
import pytest

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from freezegun import freeze_time
from pyramid.exceptions import ConfigurationError

from warehouse.jwt.services import UploadJWTService
from warehouse.jwt.signing import KMSJWTSignerService

ALIAS = "alias/warehouse-local"
ARN = "arn:aws:kms:us-east-1:111122223333:key/12345678-1234-5678-9abc-0123456789ab"
NEXT_ARN = ARN.replace("12345678", "01234567")
ALGORITHM = "RSASSA_PKCS1_V1_5_SHA_256"


class LocalKMS:
    """Implement GetPublicKey and Sign using ephemeral local RSA private keys."""

    def __init__(self, keys):
        self.keys = keys
        self.meta = SimpleNamespace(region_name="us-east-1", partition="aws")
        self.active = ARN

    def get_public_key(self, **params):
        assert params == {"KeyId": ALIAS}
        return {
            "KeyId": self.active,
            "KeyUsage": "SIGN_VERIFY",
            "SigningAlgorithms": [ALGORITHM],
            "PublicKey": self.keys[self.active]
            .public_key()
            .public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ),
        }

    def sign(self, **params):
        assert params["MessageType"] == "DIGEST"
        assert params["SigningAlgorithm"] == ALGORITHM
        return {
            "KeyId": params["KeyId"],
            "SigningAlgorithm": ALGORITHM,
            "Signature": self.keys[params["KeyId"]].sign(
                params["Message"], padding.PKCS1v15(), utils.Prehashed(hashes.SHA256())
            ),
        }


@pytest.fixture(scope="module")
def rsa_keys():
    return {
        arn: rsa.generate_private_key(public_exponent=65537, key_size=2048)
        for arn in (ARN, NEXT_ARN)
    }


@pytest.fixture
def kms(monkeypatch, rsa_keys):
    stub = LocalKMS(rsa_keys)
    session = Mock()
    session.return_value.client.return_value = stub
    monkeypatch.setattr("warehouse.jwt.signing.boto3.session.Session", session)
    return stub


def signer(stub, *, kid="current"):
    return KMSJWTSignerService.from_settings(
        {"warehouse.jwt.kms_key_id": ALIAS, "warehouse.jwt.signing_key_id": kid},
        {
            "current": stub.keys[ARN].public_key(),
            "next": stub.keys[NEXT_ARN].public_key(),
        },
    )


def test_sign_resolves_alias_once_and_verifies_after_rotation(kms):
    old = signer(kms)
    kms.active = NEXT_ARN
    new = signer(kms, kid="next")

    for service, kid, arn in ((old, "current", ARN), (new, "next", NEXT_ARN)):
        token = service.sign({"sub": "test"})
        assert jwt.get_unverified_header(token) == {
            "typ": "pypi-access+jwt",
            "alg": "RS256",
            "kid": kid,
        }
        assert jwt.decode(token, kms.keys[arn].public_key(), algorithms=["RS256"]) == {
            "sub": "test"
        }


def test_workers_open_independent_kms_clients(kms, mocker):
    pid = mocker.patch("warehouse.jwt.signing.getpid", return_value=100)
    session = boto3.session.Session
    service = signer(kms)
    assert session.call_count == 1

    for child, expected_sessions in [(201, 2), (201, 2), (202, 3)]:
        pid.return_value = child
        token = service.sign({"worker": child})
        assert jwt.decode(token, kms.keys[ARN].public_key(), algorithms=["RS256"]) == {
            "worker": child
        }
        assert session.call_count == expected_sessions


def test_moved_alias_fails_for_old_kid(kms):
    kms.active = NEXT_ARN
    with pytest.raises(ConfigurationError, match="differs"):
        signer(kms)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("KeyId", ALIAS),
        ("KeyId", ARN.replace("arn:aws:", "arn:aws-cn:")),
        ("KeyId", "arn:aws:s3:us-east-1:111122223333:key/example"),
        ("KeyUsage", "ENCRYPT_DECRYPT"),
        ("SigningAlgorithms", ["RSASSA_PSS_SHA_256"]),
        ("PublicKey", b"invalid"),
    ],
)
def test_reject_invalid_kms_metadata(kms, monkeypatch, field, value):
    response = kms.get_public_key(KeyId=ALIAS) | {field: value}
    monkeypatch.setattr(kms, "get_public_key", lambda **kw: response)
    with pytest.raises(ConfigurationError):
        signer(kms)


def test_explicit_key_arn_must_match_get_public_key(kms, monkeypatch):
    response = kms.get_public_key(KeyId=ALIAS)
    monkeypatch.setattr(kms, "get_public_key", lambda **kw: response)
    with pytest.raises(ConfigurationError):
        KMSJWTSignerService.from_settings(
            {
                "warehouse.jwt.kms_key_id": NEXT_ARN,
                "warehouse.jwt.signing_key_id": "local",
            },
            {"local": kms.keys[ARN].public_key()},
        )


def test_partial_signer_configuration(kms):
    with pytest.raises(ConfigurationError, match="configured kid"):
        signer(kms, kid="absent")


def test_sign_failure_propagates(kms, monkeypatch):
    service = signer(kms)
    failure = ClientError({"Error": {"Code": "KMSInternalException"}}, "Sign")
    monkeypatch.setattr(kms, "sign", Mock(side_effect=failure))
    with pytest.raises(RuntimeError, match="KMS upload token signing failed") as raised:
        service.sign({"sub": "test"})
    assert raised.value.__context__ is None


def test_get_public_key_failure_blocks_startup(kms, monkeypatch):
    failure = ClientError({"Error": {"Code": "AccessDeniedException"}}, "GetPublicKey")
    monkeypatch.setattr(kms, "get_public_key", Mock(side_effect=failure))
    with pytest.raises(ConfigurationError, match="could not read") as raised:
        signer(kms)
    assert raised.value.__context__ is None


@pytest.mark.parametrize("field", ["KeyId", "SigningAlgorithm"])
def test_mismatched_sign_response_is_a_server_failure(kms, monkeypatch, field):
    service = signer(kms)
    sign = kms.sign

    def wrong_metadata(**params):
        return sign(**params) | {field: "unexpected"}

    monkeypatch.setattr(kms, "sign", wrong_metadata)
    with pytest.raises(RuntimeError, match="Unexpected key or algorithm"):
        service.sign({"sub": "test"})


def test_kms_rejects_private_verification_key(rsa_keys):
    with pytest.raises(ConfigurationError, match="RSA verification key"):
        KMSJWTSignerService.from_settings(
            {
                "warehouse.jwt.signing_key_id": "local",
                "warehouse.jwt.kms_key_id": ALIAS,
            },
            {"local": rsa_keys[ARN]},
        )


@pytest.mark.parametrize(
    ("delay", "issuer", "error"),
    [
        (300, "warehouse", "outside its validity window"),
        (-2, "warehouse", "outside its validity window"),
        (0, "x" * 8192, "profile size limit"),
    ],
    ids=["expired", "before-issuance", "oversized"],
)
def test_issue_validates_the_signed_result(
    kms, mocker, monkeypatch, delay, issuer, error
):
    adapter = signer(kms)
    service = UploadJWTService(
        registry=mocker.Mock(),
        issuer=issuer,
        audience="upload",
        verifier=None,
        signer=adapter,
    )
    service.registry.register.return_value = "00000000-0000-4000-8000-000000000001"
    publisher = mocker.Mock(id="00000000-0000-4000-8000-000000000002")
    publisher.stored_claims.return_value = {}
    real_sign = kms.sign
    with freeze_time("2026-01-01") as clock:

        def sign(**request):
            response = real_sign(**request)
            clock.tick(delay)
            return response

        monkeypatch.setattr(kms, "sign", sign)
        with pytest.raises(RuntimeError, match=error):
            service.issue(publisher, {})


def test_sign_rejects_signature_from_another_request(kms, monkeypatch):
    service = signer(kms)
    sign = kms.sign

    def wrong_request(**params):
        return sign(**(params | {"Message": b"0" * 32}))

    monkeypatch.setattr(kms, "sign", wrong_request)
    with pytest.raises(RuntimeError, match="invalid upload token signature"):
        service.sign({"sub": "test"})


@pytest.mark.parametrize(
    ("selector", "region", "matches"),
    [
        (ARN.rsplit("/", 1)[1], "us-east-1", True),
        ("ee1d5bcc-e625-454c-b88c-3ae60c876bf3", "us-east-1", False),
        (ARN.split(":key/", maxsplit=1)[0] + ":alias/upload", "us-east-1", True),
        ("arn:aws:kms:us-west-1:999900001111:alias/upload", "us-east-1", False),
        (ARN.rsplit("/", 1)[1], "us-west-1", False),
    ],
)
def test_key_id_and_alias_authority(kms, monkeypatch, selector, region, matches):
    response = kms.get_public_key(KeyId=ALIAS)

    def get_public_key(*, KeyId):  # noqa: N803
        assert KeyId == selector
        return response

    monkeypatch.setattr(kms, "get_public_key", get_public_key)

    def start():
        return KMSJWTSignerService.from_settings(
            {
                "warehouse.jwt.kms_key_id": selector,
                "aws.region": region,
                "warehouse.jwt.signing_key_id": "local",
            },
            {"local": kms.keys[ARN].public_key()},
        )

    if matches:
        start()
    else:
        with pytest.raises(ConfigurationError):
            start()


@pytest.mark.parametrize("initial_region", ["us-west-2", "us-east-1"])
def test_sdk_default_region_binds_preload_and_worker(
    rsa_keys, initial_region, monkeypatch, mocker
):
    stub = LocalKMS(rsa_keys)
    regions = []
    real_client = boto3.session.Session.client

    def local_client(session, name, **kwargs):
        client = real_client(
            session,
            name,
            **kwargs,
            endpoint_url="http://127.0.0.1:1",
            aws_access_key_id="testing",
            aws_secret_access_key="testing",
        )
        regions.append(client.meta.region_name)
        monkeypatch.setattr(client, "get_public_key", stub.get_public_key)
        monkeypatch.setattr(client, "sign", stub.sign)
        return client

    monkeypatch.setattr(boto3.session.Session, "client", local_client)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_PROFILE", raising=False)
    monkeypatch.setenv("AWS_DEFAULT_REGION", initial_region)
    pid = mocker.patch("warehouse.jwt.signing.getpid", return_value=100)
    if initial_region != "us-east-1":
        with pytest.raises(ConfigurationError):
            signer(stub)
        assert regions == [initial_region]
        return

    service = signer(stub)
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-west-2")
    pid.return_value = 101
    signed = service.sign({"sub": "test"})
    assert regions == [initial_region, initial_region]
    assert jwt.decode(signed, rsa_keys[ARN].public_key(), algorithms=["RS256"]) == {
        "sub": "test"
    }


def test_worker_cannot_change_kms_partition(kms, mocker):
    pid = mocker.patch("warehouse.jwt.signing.getpid", return_value=100)
    service = signer(kms)
    child = mocker.Mock()
    child.meta.region_name = "us-east-1"
    child.meta.partition = "aws-cn"
    boto3.session.Session.return_value.client.return_value = child
    pid.return_value = 101
    with pytest.raises(RuntimeError, match="signing authority"):
        service.sign({"sub": "test"})
    child.sign.assert_not_called()


@pytest.mark.parametrize(
    "locator", ["alias/", "bad-locator", "alias/label\nprivate-material"]
)
def test_malformed_locator_stays_local(rsa_keys, mocker, locator):
    settings = {
        "warehouse.jwt.signing_key_id": "local",
        "warehouse.jwt.kms_key_id": locator,
    }
    session = mocker.patch.object(boto3.session, "Session")
    with pytest.raises(ConfigurationError, match="Expected a KMS key ID") as error:
        KMSJWTSignerService.from_settings(
            settings, {"local": rsa_keys[ARN].public_key()}
        )
    session.assert_not_called()
    assert locator not in str(error.value)


def test_malformed_kms_reply_discards_decoder_object(kms, mocker):
    client = kms
    failure = AttributeError("malformed response", obj=["local diagnostic sentinel"])
    mocker.patch.object(client, "get_public_key", side_effect=failure)
    with pytest.raises(ConfigurationError) as error:
        signer(kms)
    assert error.value.__context__ is None
