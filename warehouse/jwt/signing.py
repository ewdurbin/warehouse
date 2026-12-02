# SPDX-License-Identifier: Apache-2.0

import json
import re

from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
from os import getpid

import boto3.session
import jwt

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from jwt.algorithms import RSAAlgorithm
from pyramid.exceptions import ConfigurationError

from warehouse.jwt.profile import MEDIA_TYPE
from warehouse.jwt.public_keys import load_kms_key

_KMS_ALGORITHM = "RSASSA_PKCS1_V1_5_SHA_256"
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


class _KMSSigningAlgorithm(RSAAlgorithm):
    """A PyJWS signing algorithm bound to a single, resolved KMS key."""

    def __init__(self, client_for_process, arn):
        super().__init__(RSAAlgorithm.SHA256)
        self.client_for_process = client_for_process
        self.arn = arn

    def sign(self, msg, key):
        try:
            client = self.client_for_process(getpid())
            if not _matches_kms_key(
                self.arn, self.arn, client.meta.region_name, client.meta.partition
            ):
                raise RuntimeError("KMS worker does not match the signing authority")
            response = client.sign(
                KeyId=self.arn,
                MessageType="DIGEST",
                Message=sha256(msg).digest(),
                SigningAlgorithm=_KMS_ALGORITHM,
            )
        except _KMS_RESPONSE_ERRORS:
            response = None
        if response is None:
            raise RuntimeError("KMS upload token signing failed")
        if (
            response["KeyId"] != self.arn
            or response["SigningAlgorithm"] != _KMS_ALGORITHM
        ):
            raise RuntimeError("Unexpected key or algorithm in KMS Sign response")
        signature = response["Signature"]
        if not self.verify(msg, key, signature):
            raise RuntimeError("KMS returned an invalid upload token signature")
        return signature


@dataclass(frozen=True, repr=False)
class KMSJWTSignerService:
    kid: str
    key: RSAPublicKey
    jws: jwt.PyJWS

    @classmethod
    def from_settings(cls, settings, keys):
        kid = settings.get("warehouse.jwt.signing_key_id")
        kms_id = settings.get("warehouse.jwt.kms_key_id")
        if (
            not isinstance(kid, str)
            or kid not in keys
            or not isinstance(kms_id, str)
            or not kms_id
        ):
            raise ConfigurationError(
                "JWT signing requires a configured kid and a KMS key"
            )

        expected = keys[kid]
        if not isinstance(expected, RSAPublicKey) or expected.key_size < 2048:
            raise ConfigurationError(
                "JWT signing requires an RSA verification key of at least 2048 bits"
            )

        if not (_KEY_ARN.fullmatch(kms_id) or _ID_OR_ALIAS.fullmatch(kms_id)):
            raise ConfigurationError("Expected a KMS key ID, alias, or ARN")

        region = settings.get("aws.region")

        # Gunicorn preloads the app before forking. Each worker needs its
        # own KMS connection pool while retaining the validated key ARN.
        @lru_cache(maxsize=1)
        def client_for_process(_pid: int):
            return boto3.session.Session(region_name=region).client(
                "kms",
                config=Config(
                    connect_timeout=2, read_timeout=2, retries={"total_max_attempts": 2}
                ),
            )

        try:
            client = client_for_process(getpid())
            # Pin the effective SDK region for this lookup and for workers
            # that create their own connection pools after Gunicorn forks.
            if region is not None and region != client.meta.region_name:
                raise ConfigurationError(
                    "KMS client differs from the configured region"
                )
            region = client.meta.region_name
            response = client.get_public_key(KeyId=kms_id)
        except _KMS_RESPONSE_ERRORS:
            response = None
        if response is None:
            raise ConfigurationError("JWT signer could not read its KMS public key")

        arn = response.get("KeyId")
        if (
            not _matches_kms_key(kms_id, arn, region, client.meta.partition)
            or response.get("KeyUsage") != "SIGN_VERIFY"
            or _KMS_ALGORITHM not in (response.get("SigningAlgorithms") or ())
        ):
            raise ConfigurationError(
                "KMS must resolve to a SIGN_VERIFY key ARN supporting RS256"
            )

        try:
            public_key = load_kms_key(response["PublicKey"])
        except (KeyError, TypeError, ValueError, UnsupportedAlgorithm) as exc:
            raise ConfigurationError("Invalid public key in KMS response") from exc
        if public_key != keys[kid]:
            raise ConfigurationError(
                "KMS key differs from the configured verification key"
            )

        jws = jwt.PyJWS(algorithms=[])
        jws.register_algorithm("RS256", _KMSSigningAlgorithm(client_for_process, arn))
        return cls(kid, keys[kid], jws)

    def sign(self, claims):
        payload = json.dumps(claims, separators=(",", ":"), allow_nan=False).encode()
        return self.jws.encode(
            payload,
            self.key,
            algorithm="RS256",
            headers={"kid": self.kid, "typ": MEDIA_TYPE},
        )
