# SPDX-License-Identifier: Apache-2.0

"""The Trusted Publisher exchange's Warehouse-issued upload credential."""

import time

from datetime import UTC, datetime
from uuid import uuid7

from pyramid.authorization import ACLHelper
from pyramid.exceptions import ConfigurationError
from pyramid.httpexceptions import HTTPServiceUnavailable
from sqlalchemy import or_, select
from sqlalchemy.orm import Session, joinedload, raiseload

from warehouse.accounts.models import User
from warehouse.admin.flags import AdminFlagValue
from warehouse.errors import WarehouseDenied
from warehouse.events.tags import EventTag
from warehouse.oidc import jwt_registry
from warehouse.oidc.jwt_claims import (
    MAX_TOKEN_LENGTH,
    upload_claims,
    verify_upload_token,
)
from warehouse.oidc.jwt_keys import load_keys
from warehouse.oidc.models import OIDCPublisher
from warehouse.oidc.utils import UploadIdentity
from warehouse.organizations.models import (
    Organization,
    OrganizationProject,
    OrganizationRole,
    OrganizationRoleType,
    TeamProjectRole,
    TeamRole,
)
from warehouse.packaging.models import Project, Role
from warehouse.predicates import auth_methods_for_route
from warehouse.utils.security_policy import (
    AuthenticationMethod,
    permission_allowed_by_authentication_method,
)


def configure(config):
    settings = config.registry.settings
    keys = load_keys(settings)
    if keys.public_keys:
        issuer = settings.get("warehouse.jwt.issuer")
        audience = settings.get("warehouse.jwt.upload_audience")
        if not all(isinstance(s, str) and s.strip() for s in (issuer, audience)):
            raise ConfigurationError(
                "JWT verification requires an issuer and upload audience"
            )
        if audience == settings.get("warehouse.oidc.audience"):
            raise ConfigurationError(
                "Provider and Warehouse audiences must be distinct"
            )
    config.registry["oidc.upload_jwt_keys"] = keys


def _require_writable(request):
    # Warehouse dooms the DB transaction in read-only mode. A 2xx would
    # otherwise acknowledge an insert or deletion that cannot commit.
    # Reading flags initializes request.db. A maintenance window may have
    # ended since that session opened and doomed the transaction.
    if request.flags.enabled(AdminFlagValue.READ_ONLY) or request.tm.isDoomed():
        raise HTTPServiceUnavailable("Upload token registry is read-only")


def issuance_enabled(request):
    if request.registry["oidc.upload_jwt_keys"].active_kid is None:
        return False
    _require_writable(request)
    return True


def issue(request, publisher, claims):
    keys = request.registry["oidc.upload_jwt_keys"]
    settings = request.registry.settings
    token_id = uuid7()
    payload = upload_claims(
        issuer=settings["warehouse.jwt.issuer"],
        audience=settings["warehouse.jwt.upload_audience"],
        publisher_id=publisher.id,
        jti=token_id,
        issued_at=int(time.time()),
    )
    token = keys.encode(payload)
    if (
        len(token) > MAX_TOKEN_LENGTH
        or not payload["iat"] <= time.time() < payload["exp"]
    ):
        raise RuntimeError("Signed upload credential exceeds the trial profile")
    jwt_registry.register(
        request.db,
        token_id=token_id,
        publisher_id=publisher.id,
        expires_at=datetime.fromtimestamp(payload["exp"], UTC),
        oidc_claims=publisher.stored_claims(claims),
    )
    return token, payload["exp"]


def _verify(request, token):
    keys = request.registry["oidc.upload_jwt_keys"]
    if not keys.public_keys:
        return None
    settings = request.registry.settings
    return verify_upload_token(
        token,
        keys=keys.public_keys,
        issuer=settings["warehouse.jwt.issuer"],
        audience=settings["warehouse.jwt.upload_audience"],
    )


def burn(request, token):
    _require_writable(request)
    verified = _verify(request, token)
    if verified is None or not jwt_registry.revoke(
        request.db, token_id=verified.jti, publisher_id=verified.publisher_id
    ):
        return
    # Deletion authenticates the body credential even after publisher deletion.
    if publisher := request.db.get(OIDCPublisher, verified.publisher_id):
        for project in publisher.projects:
            project.record_event(
                tag=EventTag.Project.ShortLivedAPITokenRevoked,
                request=request,
                additional={},
            )


def _upload_route(route):
    return (
        route is not None
        and route.name == "forklift.legacy.file_upload"
        and AuthenticationMethod.JWT in (auth_methods_for_route(route) or ())
    )


def identity(request, token):
    if not _upload_route(request.matched_route):
        return None
    verified = _verify(request, token)
    if verified is None:
        return None
    claims = jwt_registry.active_claims(
        request.db, token_id=verified.jti, publisher_id=verified.publisher_id
    )
    if claims is None:
        return None
    publisher = request.db.get(OIDCPublisher, verified.publisher_id)
    if publisher is None:
        return None
    request.authentication_method = AuthenticationMethod.JWT
    return UploadIdentity(publisher, claims, verified)


def _upload_denial_reason(db, project_id, verified) -> str | None:
    """Confirm the registry and publisher ACL inputs in one statement snapshot."""
    blocked_user = select(User.id).where(or_(User.is_frozen, ~User.is_active))
    direct = blocked_user.join(Role, Role.user_id == User.id).where(
        Role.project_id == project_id
    )
    org_owner = (
        blocked_user.join(OrganizationRole, OrganizationRole.user_id == User.id)
        .join(
            OrganizationProject,
            OrganizationProject.organization_id == OrganizationRole.organization_id,
        )
        .where(
            OrganizationProject.project_id == project_id,
            OrganizationRole.role_name == OrganizationRoleType.Owner,
        )
    )
    team = (
        blocked_user.join(TeamRole, TeamRole.user_id == User.id)
        .join(TeamProjectRole, TeamProjectRole.team_id == TeamRole.team_id)
        .where(TeamProjectRole.project_id == project_id)
    )
    # Team roles contribute users only in an organization in good standing.
    # Fetch the billing and activation inputs for its native method in this
    # same statement. Direct roles and organization owners always contribute.
    org = joinedload(Project.organization)
    record = jwt_registry.PublisherJWT
    row = (
        db.execute(
            select(Project, team.exists(), record.expires_at)
            .join(record, record.id == verified.jti)
            .where(
                Project.id == project_id,
                Project.oidc_publishers.any(OIDCPublisher.id == verified.publisher_id),
                record.publisher_id == verified.publisher_id,
                ~direct.exists(),
                ~org_owner.exists(),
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
    project, blocked_team_member, registry_expiry = row
    if (
        not verified.valid_from
        <= time.time()
        < min(verified.expires, registry_expiry.timestamp())
    ):
        return "invalid_jwt"
    # The upload view also requires the project's organization to be in
    # good standing. Preserve its billing response for an otherwise live grant.
    organization = project.organization
    good_standing = organization is None or organization.is_in_good_standing()
    if not project.allows_publisher_upload(
        blocked_user=blocked_team_member and organization is not None and good_standing
    ):
        return "invalid_jwt"
    return None if good_standing else "org-not-active"


def permits(request, context, permission):
    identity = request.identity
    verified = identity.verified
    denied = WarehouseDenied(
        "Invalid or insufficiently scoped upload JWT", reason="invalid_jwt"
    )
    if (
        not _upload_route(request.matched_route)
        or not permission_allowed_by_authentication_method(
            permission, AuthenticationMethod.JWT
        )
        or not isinstance(context, Project)
        or verified.publisher_id != identity.publisher.id
        or not verified.permits_project(context.id)
    ):
        return denied
    # Project.__acl__ traverses ORM relationships, including publishers and
    # project owners. Evaluate it with a fresh identity map on the request's
    # existing transaction so earlier loads cannot hide membership or freeze changes.
    # The separate ACL session sees SQL writes, including pending changes
    # from this request once its unit of work has been flushed.
    request.db.flush()  # ast-grep-ignore: db-flush -- share pending ACL edits
    with Session(
        bind=request.db.connection(), join_transaction_mode="rollback_only"
    ) as db:
        project = db.get(Project, context.id)
        if project is None:
            return denied
        allowed = ACLHelper().permits(project, identity.__principals__(), permission)
        if not allowed:
            return allowed
        reason = _upload_denial_reason(db, context.id, verified)
        if reason:
            return WarehouseDenied("Inactive upload grant", reason=reason)
        return allowed
