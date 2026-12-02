# SPDX-License-Identifier: Apache-2.0

import re
import time

from pyramid.authorization import ACLHelper
from pyramid.interfaces import ISecurityPolicy
from pyramid.request import RequestLocalCache
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload, raiseload
from zope.interface import implementer

from warehouse.accounts.models import User
from warehouse.cache.http import add_vary_callback
from warehouse.errors import WarehouseDenied
from warehouse.jwt.interfaces import IJWTRegistry, IUploadJWTService
from warehouse.oidc.models import OIDCPublisher
from warehouse.oidc.utils import PublisherTokenContext
from warehouse.organizations.models import (
    Organization,
    OrganizationRole,
    OrganizationRoleType,
    Team,
    TeamProjectRole,
)
from warehouse.packaging.models import Project, Role
from warehouse.predicates import auth_methods_for_route
from warehouse.utils.security_policy import (
    AuthenticationMethod,
    permission_allowed_by_authentication_method,
    principals_for,
)


@RequestLocalCache()
def _verified_upload(request):
    # Bearer permits one or more ASCII spaces before the credential.
    header = request.headers.get("Authorization", "")
    match = re.fullmatch(r"(?i:Bearer) +(\S+)", header)
    if match is None:
        return None
    token = match[1]
    if token.count(".") != 2:
        return None
    return request.find_service(IUploadJWTService, context=None).verify(token)


def _publisher_upload_denial(db, project_id, publisher_id) -> str | None:
    """Confirm the publisher ACL inputs in one PostgreSQL statement snapshot."""
    blocked_user = User.is_frozen | ~User.is_active
    blocked_team = Project.team_project_roles.any(
        TeamProjectRole.team.has(Team.members.any(blocked_user))
    )
    # Team roles contribute users only in an organization in good standing.
    # Fetch the billing and activation inputs for its native method in this
    # same statement. Direct roles and organization owners always contribute.
    org = joinedload(Project.organization)
    row = (
        db.execute(
            select(Project, blocked_team)
            .where(
                Project.id == project_id,
                Project.oidc_publishers.any(id=publisher_id),
                ~Project.roles.any(Role.user.has(blocked_user)),
                ~Project.organization.has(
                    Organization.roles.any(
                        (OrganizationRole.role_name == OrganizationRoleType.Owner)
                        & OrganizationRole.user.has(blocked_user)
                    )
                ),
            )
            .options(
                raiseload("*"),
                org.joinedload(Organization.subscriptions),
                org.joinedload(Organization.manual_activation),
            )
            .execution_options(populate_existing=True)
        )
        .unique()
        .one_or_none()
    )
    if row is None:
        return "invalid_jwt"
    project, blocked_team_member = row
    # An activation can both enable the owning organization and make its
    # frozen team members part of the ACL. Preserve forklift's existing
    # billing response only when the publisher otherwise holds the grant.
    organization = project.organization
    good_standing = organization is None or organization.is_in_good_standing()
    if not project.allows_publisher_upload(
        blocked_user=organization is not None and good_standing and blocked_team_member
    ):
        return "invalid_jwt"
    return None if good_standing else "org-not-active"


@implementer(ISecurityPolicy)
class JWTSecurityPolicy:
    def __init__(self):
        self._acl = ACLHelper()

    def identity(self, request):
        route = request.matched_route
        if not route or AuthenticationMethod.JWT not in (
            auth_methods_for_route(route) or ()
        ):
            return None
        request.add_response_callback(add_vary_callback("Authorization"))
        verified = _verified_upload(request)
        if verified is None:
            return None

        registry = request.find_service(IJWTRegistry, context=None)
        entry = registry.get_active(verified.jti, verified.publisher_id)
        if entry is None:
            return None
        publisher = request.db.get(OIDCPublisher, verified.publisher_id)
        if publisher is None:
            return None
        request.authentication_method = AuthenticationMethod.JWT
        return PublisherTokenContext(publisher, entry.additional.get("oidc"))

    def permits(self, request, context, permission):
        if not isinstance(
            context, Project
        ) or not permission_allowed_by_authentication_method(
            permission, AuthenticationMethod.JWT
        ):
            return WarehouseDenied(
                "Invalid upload JWT permission", reason="invalid_permission"
            )

        verified = _verified_upload(request)
        identity = request.identity
        if (
            verified is None
            or not isinstance(identity, PublisherTokenContext)
            or not verified.permits_project(context.id)
            or verified.publisher_id != identity.publisher.id
        ):
            return WarehouseDenied("Invalid upload credential", reason="invalid_jwt")

        # The request may already have loaded the project, its publishers, or its
        # owners. Read the ACL with a fresh identity map on the request transaction
        # so revocations, freezes, and new memberships are visible here.
        # The separate ACL session sees SQL writes, including pending changes
        # from this request once its unit of work has been flushed.
        request.db.flush()  # ast-grep-ignore: db-flush -- share pending ACL edits
        with Session(
            bind=request.db.connection(), join_transaction_mode="rollback_only"
        ) as acl_db:
            project = acl_db.get(Project, context.id)
            if project is None:
                return WarehouseDenied("Unknown project", reason="invalid_jwt")
            allowed = self._acl.permits(project, principals_for(identity), permission)
            if not allowed:
                return allowed
            # Native ACLs consult several relations under READ COMMITTED. A
            # writer can change two of them atomically between those reads.
            denial = _publisher_upload_denial(acl_db, context.id, verified.publisher_id)

        # Revocation is monotonic. Check it last, after resolving membership.
        registry = request.find_service(IJWTRegistry, context=None)
        entry = registry.get_active(verified.jti, verified.publisher_id)
        if entry is None or not verified.valid_from <= time.time() < min(
            verified.expires, entry.expires_at.timestamp()
        ):
            return WarehouseDenied("Invalid upload credential", reason="invalid_jwt")
        if denial:
            return WarehouseDenied("Inactive publisher grant", reason=denial)
        return allowed

    def authenticated_userid(self, request):
        # Handled by MultiSecurityPolicy.
        raise NotImplementedError

    def remember(self, request, userid, **kw):
        return []

    def forget(self, request, **kw):
        return []
