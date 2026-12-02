# SPDX-License-Identifier: Apache-2.0

import re

from datetime import UTC, datetime

from pyramid.authorization import ACLHelper
from pyramid.interfaces import ISecurityPolicy
from pyramid.request import RequestLocalCache
from zope.interface import implementer

from warehouse.accounts.interfaces import IUserService
from warehouse.accounts.models import User
from warehouse.accounts.utils import UserContext
from warehouse.cache.http import add_vary_callback
from warehouse.errors import WarehouseDenied
from warehouse.jwt import authorization
from warehouse.jwt.claims import SubjectKind
from warehouse.jwt.interfaces import IJWTRegistry, IJWTVerifier
from warehouse.jwt.project_acl import project_permits
from warehouse.oidc.models import OIDCPublisher
from warehouse.oidc.utils import PublisherTokenContext
from warehouse.packaging.models import Project
from warehouse.predicates import auth_methods_for_route, jwt_audience_for_route
from warehouse.utils.security_policy import (
    AuthenticationMethod,
    permission_allowed_by_authentication_method,
    principals_for,
)


@RequestLocalCache()
def _extract_http_jwt(request):
    """Cache a non-macaroon Bearer credential for verification."""
    # Bearer permits one or more ASCII spaces before the credential.
    header = request.headers.get("Authorization", "")
    match = re.fullmatch(r"(?i:Bearer) +(\S+)", header)
    if match is None:
        return None
    token = match[1]
    if token.startswith("pypi-"):
        return None

    return token


def _active_user(request, user_id):
    # Evaluate disabled status and principals from the same current account row.
    user = request.db.get(User, user_id, populate_existing=True)
    if user is None or not user.is_active:
        return None
    users = request.find_service(IUserService, context=None)
    disabled, _ = users.is_disabled_user(user)
    return None if disabled else user


@implementer(ISecurityPolicy)
class JWTSecurityPolicy:
    """Authenticate Bearer JWTs on routes that allow JWT authentication."""

    def __init__(self):
        self._acl = ACLHelper()

    def identity(self, request):
        request.add_response_callback(add_vary_callback("Authorization"))

        if not request.matched_route:
            return None

        allowed = auth_methods_for_route(request.matched_route)
        if allowed is None or AuthenticationMethod.JWT not in allowed:
            return None

        token = _extract_http_jwt(request)
        if token is None:
            return None

        verifier = request.find_service(IJWTVerifier, context=None)
        verified = verifier.verify(token)
        if verified is None:
            return None

        registry = request.find_service(IJWTRegistry, context=None)
        entry = registry.get_active(
            verified.jti,
            verified.subject,
            audience=jwt_audience_for_route(request.matched_route),
        )
        if entry is None:
            return None

        # Look up the UUID only in the table for the verified subject kind.
        if verified.subject.kind == SubjectKind.USER:
            user = _active_user(request, verified.subject.id)
            if user is None:
                return None
            identity = UserContext(user, macaroon=None)
        elif verified.subject.kind == SubjectKind.PUBLISHER:
            publisher = request.db.get(OIDCPublisher, verified.subject.id)
            if publisher is None:
                return None
            identity = PublisherTokenContext(
                publisher, claims=entry.additional.get("oidc")
            )
        else:
            return None

        request.authentication_method = AuthenticationMethod.JWT
        return identity

    def authenticated_userid(self, request):
        # Handled by MultiSecurityPolicy.
        raise NotImplementedError

    def remember(self, request, userid, **kw):
        return []

    def forget(self, request, **kw):
        return []

    def permits(self, request, context, permission):
        token = _extract_http_jwt(request)
        assert isinstance(token, str), "no JWT credential"

        if not permission_allowed_by_authentication_method(
            permission, AuthenticationMethod.JWT
        ):
            return WarehouseDenied(
                f"JWTs are not valid for permission: {permission}!",
                reason="invalid_permission",
            )

        verifier = request.find_service(IJWTVerifier, context=None)
        # As with macaroons, recheck expiration and revocation during authorization.
        verified = verifier.verify(token)
        if (
            verified is None
            or (
                verified.subject.kind == SubjectKind.USER
                and not isinstance(context, Project)
                and _active_user(request, verified.subject.id) is None
            )
            or not authorization.permits(
                verified, request.identity, context, permission
            )
        ):
            return WarehouseDenied(
                "Invalid or insufficiently scoped JWT",
                reason="invalid_jwt",
            )

        if isinstance(context, Project):
            decision = project_permits(request, verified.subject, context, permission)
        else:
            decision = self._acl.permits(
                context, principals_for(request.identity), permission
            )
        if decision:
            # A concurrent transaction may revoke a token and grant membership
            # together. Check the monotonic registry deletion after reading the ACL.
            registry = request.find_service(IJWTRegistry, context=None)
            if (
                not registry.is_active(
                    verified.jti,
                    verified.subject,
                    audience=jwt_audience_for_route(request.matched_route),
                )
                or not verified.valid_from <= datetime.now(UTC) < verified.expires_at
            ):
                return WarehouseDenied("Expired or revoked JWT", reason="invalid_jwt")
        return decision
