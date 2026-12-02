# SPDX-License-Identifier: Apache-2.0

import re
import time

from dataclasses import dataclass
from uuid import UUID

import jwt

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from jwt.utils import base64url_decode, base64url_encode

from warehouse.authnz import Permissions
from warehouse.utils.json import load_unique_json

_CANONICAL_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")

MEDIA_TYPE = "pypi-access+jwt"
MAX_LIFETIME_SECONDS = 300
MAX_TOKEN_LENGTH = 8192

_BASE64URL = re.compile(rb"[A-Za-z0-9_-]+")

_REQUIRED = {
    "iss",
    "aud",
    "sub",
    "subject_kind",
    "jti",
    "iat",
    "exp",
    "authorization_details",
}


@dataclass(frozen=True)
class VerifiedUpload:
    publisher_id: UUID
    jti: UUID
    valid_from: int
    expires: int
    # None denotes a detail with no identifier. The ACL still decides membership.
    resources: frozenset[UUID | None]

    def permits_project(self, project_id: UUID) -> bool:
        return None in self.resources or project_id in self.resources


def _uuid(value):
    if not isinstance(value, str) or _CANONICAL_UUID.fullmatch(value) is None:
        return None
    return UUID(value)


def _upload_resources(details) -> frozenset[UUID | None]:
    """Collect the union of upload grants. One malformed detail invalidates all."""
    if not isinstance(details, list) or not details:
        raise ValueError
    resources: set[UUID | None] = set()
    for detail in details:
        if (
            not isinstance(detail, dict)
            or detail.keys() - {"type", "actions", "identifier"}
            or detail.get("type") != "warehouse"
            or not isinstance(actions := detail.get("actions"), list)
            or not actions
            or any(action != Permissions.ProjectsUpload for action in actions)
        ):
            raise ValueError
        if "identifier" not in detail:
            resources.add(None)
            continue
        identifier = detail["identifier"]
        if not isinstance(identifier, str):
            raise ValueError
        kind, _, raw_id = identifier.partition(":")
        project_id = _uuid(raw_id)
        if kind != "project" or project_id is None:
            raise ValueError
        resources.add(project_id)
    return frozenset(resources)


class WarehouseJWTVerifier:
    def __init__(self, *, issuer, audience, keys):
        if (
            not isinstance(issuer, str)
            or not issuer
            or not isinstance(audience, str)
            or not audience
        ):
            raise ValueError("Expected a Warehouse issuer and upload audience")
        if not keys or any(
            not isinstance(kid, str)
            or not kid
            or not isinstance(key, RSAPublicKey)
            or key.key_size < 2048
            for kid, key in keys.items()
        ):
            raise ValueError(
                "Expected named RSA verification keys of at least 2048 bits"
            )
        self._issuer = issuer
        self._audience = audience
        self._keys = dict(keys)

    def verify(self, token):
        if (
            not isinstance(token, str)
            or len(token) > MAX_TOKEN_LENGTH
            or not token.isascii()
        ):
            return None
        try:
            header_segment, payload, signature = token.encode().split(b".")
            for segment in (header_segment, payload, signature):
                if (
                    not _BASE64URL.fullmatch(segment)
                    or base64url_encode(base64url_decode(segment)) != segment
                ):
                    return None
            header = load_unique_json(base64url_decode(header_segment))
            if (
                not isinstance(header, dict)
                or set(header) != {"kid", "alg", "typ"}
                or header["alg"] != "RS256"
                or header["typ"] != MEDIA_TYPE
                or not isinstance(header["kid"], str)
            ):
                return None
            key = self._keys.get(header["kid"])
            if key is None:
                return None
        except ValueError, RecursionError:
            return None
        try:
            signed = jwt.api_jws.decode_complete(token, key, algorithms=["RS256"])
        except jwt.InvalidTokenError:
            return None
        try:
            claims = load_unique_json(signed["payload"])
        except ValueError, RecursionError:
            return None

        # Reject extensions, including unimplemented resource restrictions and
        # API actions. The issuer and audience select the publisher upload profile.
        if (
            not isinstance(claims, dict)
            or claims.keys() not in (_REQUIRED, _REQUIRED | {"nbf"})
            or claims["iss"] != self._issuer
            or claims["aud"] != self._audience
            or claims["subject_kind"] != "publisher"
        ):
            return None
        issued = claims["iat"]
        expires = claims["exp"]
        not_before = claims.get("nbf", issued)
        now = time.time()
        if (
            any(type(value) is not int for value in (issued, not_before, expires))
            or not 0 < expires - issued <= MAX_LIFETIME_SECONDS
            or not max(issued, not_before) <= now < expires
        ):
            return None
        publisher_id = _uuid(claims["sub"])
        jti = _uuid(claims["jti"])
        if publisher_id is None or jti is None:
            return None
        try:
            resources = _upload_resources(claims["authorization_details"])
        except ValueError:
            return None
        return VerifiedUpload(
            publisher_id, jti, max(issued, not_before), expires, resources
        )
