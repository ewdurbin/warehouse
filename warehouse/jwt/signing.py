# SPDX-License-Identifier: Apache-2.0

import json
import os
import re

from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
from os import getpid

import boto3.session
import jwt

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from jwt.algorithms import RSAAlgorithm
from pyramid.exceptions import ConfigurationError
from zope.interface import implementer

from warehouse.jwt.interfaces import IJWTSigner
from warehouse.jwt.profile import MEDIA_TYPE
from warehouse.jwt.public_keys import load_kms_key, load_verification_key

# A malformed HTTP success body can raise a Python decoder or shape error.
# Both those errors and SDK errors may retain the raw response as data.
_KMS_RESPONSE_ERRORS = (
    BotoCoreError,
    ClientError,
    AttributeError,
    KeyError,
    RecursionError,
    TypeError,
    ValueError,
)
_KEY_ID = r"(?:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|mrk-[0-9a-f]{32})"
_KMS_ARN = r"arn:(?P<partition>[a-z0-9-]+):kms:(?P<region>[a-z0-9-]+):[0-9]{12}:"
_KEY_ARN = re.compile(rf"(?P<authority>{_KMS_ARN})key/(?P<id>{_KEY_ID})")
_ALIAS = re.compile(r"alias/[a-zA-Z0-9/_-]+")
_ID_OR_ALIAS = re.compile(rf"{_KEY_ID}|(?:{_KMS_ARN})?{_ALIAS.pattern}")
KMS_SIGNING_ALGORITHM = "RSASSA_PKCS1_V1_5_SHA_256"


def _matches_kms_key(configured: str, returned, region: str, partition: str) -> bool:
    key = _KEY_ARN.fullmatch(returned) if isinstance(returned, str) else None
    if key is None or (key["partition"], key["region"]) != (partition, region):
        return False
    # A full alias ARN names its partition, region and account. Only the
    # alias within that authority is allowed to resolve to a different name.
    return (
        configured in {returned, key["id"]}
        or _ALIAS.fullmatch(configured.removeprefix(key["authority"])) is not None
    )


class _KMSRS256Algorithm(RSAAlgorithm):
    """Delegate RS256 signing to KMS for this PyJWT encoder."""

    def __init__(self, client_for_process, key_arn):
        super().__init__(RSAAlgorithm.SHA256)
        self._client_for_process = client_for_process
        self._key_arn = key_arn

    def sign(self, msg, key):
        try:
            client = self._client_for_process(getpid())
            if not _matches_kms_key(
                self._key_arn,
                self._key_arn,
                client.meta.region_name,
                client.meta.partition,
            ):
                raise RuntimeError("KMS worker does not match the signing authority")
            response = client.sign(
                KeyId=self._key_arn,
                Message=sha256(msg).digest(),
                MessageType="DIGEST",
                SigningAlgorithm=KMS_SIGNING_ALGORITHM,
            )
        except _KMS_RESPONSE_ERRORS:
            response = None
        if response is None:
            raise RuntimeError("KMS upload token signing failed")
        if (
            response.get("KeyId") != self._key_arn
            or response.get("SigningAlgorithm") != KMS_SIGNING_ALGORITHM
        ):
            raise RuntimeError("Unexpected key or algorithm in KMS Sign response")
        signature = response["Signature"]
        if not self.verify(msg, key, signature):
            raise RuntimeError("KMS returned an invalid upload token signature")
        return signature


@implementer(IJWTSigner)
@dataclass(frozen=True, repr=False)
class _JWTSignerService:
    _key_id: str
    _key: RSAPrivateKey | bytes
    _jws: jwt.PyJWS

    def sign(self, claims: dict[str, object]) -> str:
        payload = json.dumps(claims, separators=(",", ":"), allow_nan=False).encode()
        return self._jws.encode(
            payload,
            self._key,
            algorithm="RS256",
            headers={"typ": MEDIA_TYPE, "kid": self._key_id},
        )


class KMSJWTSignerService(_JWTSignerService):
    """Resolve the KMS key ARN at startup and use it for every signature."""

    @classmethod
    def from_settings(cls, settings):
        key_id = settings.get("warehouse.jwt.signing_key_id")
        kms_key_id = settings.get("warehouse.jwt.kms_key_id")
        verification_keys = settings.get("warehouse.jwt.verification_keys")
        if (
            not isinstance(key_id, str)
            or not key_id
            or not isinstance(kms_key_id, str)
            or not kms_key_id
            or not isinstance(verification_keys, Mapping)
            or not isinstance(verification_keys.get(key_id), str)
        ):
            raise ConfigurationError(
                "JWT signing requires a KMS key and a key ID in JWT_VERIFICATION_KEYS. "
                "Check JWT_KMS_KEY_ID and JWT_SIGNING_KEY_ID."
            )

        verification_pem = verification_keys[key_id].encode("utf-8")
        try:
            expected_public_key = load_verification_key(verification_pem)
        except (ValueError, UnsupportedAlgorithm) as exc:
            raise ConfigurationError(
                f"Invalid PEM public key in JWT_VERIFICATION_KEYS for {key_id!r}"
            ) from exc

        if not (_KEY_ARN.fullmatch(kms_key_id) or _ID_OR_ALIAS.fullmatch(kms_key_id)):
            raise ConfigurationError("Expected a KMS key ID, alias, or ARN")

        region = settings.get("aws.region")

        # Gunicorn preloads the application before forking. Retain the validated
        # key ARN across forks, and give each worker its own KMS connection pool.
        @lru_cache(maxsize=1)
        def client_for_process(_pid: int):
            return boto3.session.Session(region_name=region).client(
                "kms",
                config=Config(
                    connect_timeout=2,
                    read_timeout=2,
                    retries={"mode": "standard", "total_max_attempts": 2},
                ),
            )

        try:
            client = client_for_process(getpid())
            response = client.get_public_key(KeyId=kms_key_id)
            client_region = client.meta.region_name
        except _KMS_RESPONSE_ERRORS:
            response = None
        if response is None:
            raise ConfigurationError("JWT signer could not read its KMS public key")

        try:
            key_arn = response["KeyId"]
            public_key = load_kms_key(response["PublicKey"])
            supports_rs256 = KMS_SIGNING_ALGORITHM in response.get(
                "SigningAlgorithms", ()
            )
        except (KeyError, TypeError, ValueError, UnsupportedAlgorithm) as exc:
            raise ConfigurationError(
                f"Invalid KMS GetPublicKey response for JWT_KMS_KEY_ID {kms_key_id!r}"
            ) from exc

        if (region is not None and region != client_region) or not _matches_kms_key(
            kms_key_id, key_arn, client_region, client.meta.partition
        ):
            raise ConfigurationError(
                f"KMS GetPublicKey returned an invalid key ARN for {kms_key_id!r}"
            )
        if (
            response.get("KeyUsage") != "SIGN_VERIFY"
            or not supports_rs256
            or not isinstance(public_key, RSAPublicKey)
            or public_key.key_size < 2048
        ):
            raise ConfigurationError(
                f"KMS key {kms_key_id!r} must be a SIGN_VERIFY key with an RSA "
                f"public key of at least 2048 bits and support {KMS_SIGNING_ALGORITHM}"
            )
        if public_key != expected_public_key:
            raise ConfigurationError(
                f"KMS public key for {kms_key_id!r} differs from "
                f"JWT_VERIFICATION_KEYS entry {key_id!r}"
            )

        region = client_region
        jws = jwt.PyJWS(algorithms=[])
        jws.register_algorithm("RS256", _KMSRS256Algorithm(client_for_process, key_arn))
        return cls(key_id, verification_pem, jws)


class TestJWTSignerService(_JWTSignerService):
    """Sign tokens with an in-memory RSA key during tests."""

    def __init__(self, *, key_id: str, key: RSAPrivateKey):
        if "PYTEST_CURRENT_TEST" not in os.environ:
            raise RuntimeError("TestJWTSignerService is only available during tests")
        if not isinstance(key_id, str) or not key_id:
            raise ValueError("A JWT signing key ID is required")
        if not isinstance(key, RSAPrivateKey) or key.key_size < 2048:
            raise ValueError("JWT signing requires RSA private keys >= 2048 bits")
        super().__init__(key_id, key, jwt.PyJWS(algorithms=["RS256"]))
