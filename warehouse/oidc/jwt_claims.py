# SPDX-License-Identifier: Apache-2.0

import json
import re

from collections.abc import Mapping
from dataclasses import dataclass
from uuid import UUID

import jwt

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from jwt.utils import base64url_decode

from warehouse.authnz import Permissions
from warehouse.utils.json import check_json_syntax

_CANONICAL_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")

MEDIA_TYPE = "pypi-access+jwt"
MAX_LIFETIME = 300
MAX_TOKEN_LENGTH = 8192
_COMPACT_JWS = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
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
class UploadClaims:
    """Signed facts only. The registry and project's ACL can still deny an upload."""

    publisher_id: UUID
    jti: UUID
    valid_from: int
    expires: int
    # None means at least one detail grants uploads without a project restriction.
    project_ids: frozenset[UUID] | None

    def permits_project(self, project_id: UUID) -> bool:
        return self.project_ids is None or project_id in self.project_ids


def upload_claims(
    *, issuer: str, audience: str, publisher_id: UUID, jti: UUID, issued_at: int
) -> dict:
    return {
        "iss": issuer,
        "aud": audience,
        "sub": str(publisher_id),
        "subject_kind": "publisher",
        "jti": str(jti),
        "iat": issued_at,
        "exp": issued_at + MAX_LIFETIME,
        "authorization_details": [
            {"type": "warehouse", "actions": [Permissions.ProjectsUpload]}
        ],
    }


def _uuid(value: object) -> UUID:
    if not isinstance(value, str) or _CANONICAL_UUID.fullmatch(value) is None:
        raise ValueError("Expected a UUID string")
    return UUID(value)


def _project_limits(details: object) -> frozenset[UUID] | None:
    if not isinstance(details, list) or not details:
        raise ValueError
    projects = set()
    unrestricted = False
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
        if "identifier" in detail:
            identifier = detail["identifier"]
            if not isinstance(identifier, str) or not identifier.startswith("project:"):
                raise ValueError
            projects.add(_uuid(identifier.removeprefix("project:")))
        else:
            # Continue validating subsequent details even after an unrestricted grant.
            unrestricted = True
    return None if unrestricted else frozenset(projects)


def _json_object(encoded: bytes) -> dict:
    def unique_members(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise jwt.DecodeError("Duplicate JWT member")
        return result

    try:
        check_json_syntax(encoded)
        result = json.loads(encoded.decode("utf-8"), object_pairs_hook=unique_members)
    except ValueError, RecursionError:
        pass
    else:
        if isinstance(result, dict):
            return result
        raise jwt.DecodeError("Expected a JSON object")
    raise jwt.DecodeError("Invalid JWT JSON")


class _UploadDecoder(jwt.PyJWT):
    # PyJWT calls this hook after verifying the signature. Reject ambiguous
    # restrictions before the library validates the registered claims.
    def _decode_payload(self, decoded):
        claims = _json_object(decoded["payload"])
        if any(
            type(claims[k]) is not int for k in ("iat", "exp", "nbf") if k in claims
        ):
            raise jwt.DecodeError("Expected an integer NumericDate")
        return claims


def verify_upload_token(
    token: str, *, keys: Mapping[str, RSAPublicKey], issuer: str, audience: str
) -> UploadClaims | None:
    if (
        not isinstance(token, str)
        or len(token) > MAX_TOKEN_LENGTH
        or _COMPACT_JWS.fullmatch(token) is None
    ):
        return None
    try:
        header = _json_object(base64url_decode(token.partition(".")[0].encode()))
    except ValueError, jwt.DecodeError:
        return None
    try:
        if (
            header.keys() != {"alg", "typ", "kid"}
            or header["alg"] != "RS256"
            or header["typ"] != MEDIA_TYPE
            or not isinstance(header["kid"], str)
            or (key := keys.get(header["kid"])) is None
        ):
            return None
        claims = _UploadDecoder().decode(
            token,
            key,
            algorithms=["RS256"],
            issuer=issuer,
            audience=audience,
            options={"strict_aud": True, "require": sorted(_REQUIRED)},
        )
    except jwt.InvalidTokenError:
        return None

    if (
        claims.keys() - (_REQUIRED | {"nbf"})
        or claims["subject_kind"] != "publisher"
        or not 0 < claims["exp"] - claims["iat"] <= MAX_LIFETIME
    ):
        return None
    try:
        return UploadClaims(
            publisher_id=_uuid(claims["sub"]),
            jti=_uuid(claims["jti"]),
            valid_from=max(claims["iat"], claims.get("nbf", claims["iat"])),
            expires=claims["exp"],
            project_ids=_project_limits(claims["authorization_details"]),
        )
    except ValueError:
        return None
