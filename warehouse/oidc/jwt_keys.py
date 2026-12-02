# SPDX-License-Identifier: Apache-2.0

import json
import re

from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
from os import getpid
from types import MappingProxyType

import boto3.session
import jwt

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from jwt.algorithms import RSAAlgorithm
from pyramid.exceptions import ConfigurationError

from warehouse.oidc.public_keys import load_kms_key, load_verification_key

_SIGNING_ALGORITHM = "RSASSA_PKCS1_V1_5_SHA_256"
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


class _KMSSigningAlgorithm(RSAAlgorithm):
    """Use KMS only for the RS256 signature. PyJWT constructs the JWS."""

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
                Message=sha256(msg).digest(),
                MessageType="DIGEST",
                SigningAlgorithm=_SIGNING_ALGORITHM,
            )
            if (
                response["KeyId"] == self.arn
                and response["SigningAlgorithm"] == _SIGNING_ALGORITHM
                and isinstance(response["Signature"], bytes)
                and self.verify(msg, key, response["Signature"])
            ):
                return response["Signature"]
        except _KMS_RESPONSE_ERRORS:
            pass
        # The SDK exception may contain service-provided diagnostics.
        raise RuntimeError("KMS upload token signing failed")


@dataclass(frozen=True)
class JWTKeys:
    public_keys: Mapping[str, RSAPublicKey]
    active_kid: str | None = None
    _jws: jwt.PyJWS | None = None

    def encode(self, claims: dict) -> str:
        if self.active_kid is None or self._jws is None:
            raise RuntimeError("JWT issuance is disabled")
        payload = json.dumps(claims, separators=(",", ":"), allow_nan=False).encode()
        return self._jws.encode(
            payload,
            # Our algorithm delegates the private-key operation to KMS.
            self.public_keys[self.active_kid],  # type: ignore[arg-type]
            algorithm="RS256",
            headers={"typ": "pypi-access+jwt", "kid": self.active_kid},
        )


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


def load_keys(settings) -> JWTKeys:
    """Load every verifier locally and bind the issuing kid to an immutable KMS ARN."""
    signing = (
        "warehouse.jwt.signing_key_id" in settings
        or "warehouse.jwt.kms_key_id" in settings
    )
    configured = settings.get("warehouse.jwt.verification_keys")
    if "warehouse.jwt.verification_keys" not in settings and not signing:
        if (
            "warehouse.jwt.issuer" in settings
            or "warehouse.jwt.upload_audience" in settings
        ):
            raise ConfigurationError("JWT verification requires configured public keys")
        return JWTKeys(MappingProxyType({}))
    if not isinstance(configured, Mapping) or not configured:
        raise ConfigurationError("Expected JWT verification key IDs mapped to PEM keys")

    # JSON serializes a UTF-16 surrogate pair exactly like the scalar it
    # represents. Keep independently configured trust labels distinct on the wire.
    labels = (
        *configured,
        settings.get("warehouse.jwt.issuer"),
        settings.get("warehouse.jwt.upload_audience"),
    )
    if any(
        isinstance(label, str) and re.search(r"[\ud800-\udfff]", label)
        for label in labels
    ):
        raise ConfigurationError(
            "JWT issuer, audiences and key IDs must be Unicode scalar text"
        )

    keys = {}
    for kid, pem in configured.items():
        if (
            not isinstance(kid, str)
            or not kid.strip()
            or not isinstance(pem, str)
            or not pem.isascii()
        ):
            raise ConfigurationError(
                "Expected a nonempty JWT key ID and PEM public key"
            )
        # The PEM loader accepts a stream and returns its first public key.
        if pem.count("-----BEGIN ") > 1:
            raise ConfigurationError("Expected one PEM public key per JWT key ID")
        try:
            public = load_verification_key(pem.encode())
        except ValueError, UnsupportedAlgorithm:
            raise ConfigurationError("Invalid JWT verification key") from None
        if not isinstance(public, RSAPublicKey) or public.key_size < 2048:
            raise ConfigurationError(
                "JWT verification requires RSA keys of at least 2048 bits"
            )
        keys[kid] = public

    if not signing:
        return JWTKeys(MappingProxyType(keys))

    kid = settings.get("warehouse.jwt.signing_key_id")
    kms_id = settings.get("warehouse.jwt.kms_key_id")
    if (
        not isinstance(kid, str)
        or kid not in keys
        or not isinstance(kms_id, str)
        or not kms_id.strip()
    ):
        raise ConfigurationError(
            "JWT signing requires a configured verification kid and KMS key ID"
        )

    if not (_KEY_ARN.fullmatch(kms_id) or _ID_OR_ALIAS.fullmatch(kms_id)):
        raise ConfigurationError("Expected a KMS key ID, alias, or ARN")

    region = settings.get("aws.region")

    # Gunicorn preloads Warehouse before forking. Each worker must open its
    # own KMS connection pool, even when it inherits the validated key ARN.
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
        response = client.get_public_key(KeyId=kms_id)
        arn = response["KeyId"]
        public = load_kms_key(response["PublicKey"])
        valid = (
            (not region or region == client.meta.region_name)
            and _matches_kms_key(
                kms_id, arn, client.meta.region_name, client.meta.partition
            )
            and response["KeyUsage"] == "SIGN_VERIFY"
            and _SIGNING_ALGORITHM in response["SigningAlgorithms"]
            and public == keys[kid]
        )
    except (*_KMS_RESPONSE_ERRORS, UnsupportedAlgorithm):
        valid = False
    if not valid:
        raise ConfigurationError(
            "KMS signing key does not match JWT verification configuration"
        )

    # Children open independent connection pools in the validated signing region.
    region = client.meta.region_name
    jws = jwt.PyJWS(algorithms=[])
    jws.register_algorithm("RS256", _KMSSigningAlgorithm(client_for_process, arn))
    return JWTKeys(MappingProxyType(keys), kid, jws)
