# SPDX-License-Identifier: Apache-2.0

from types import SimpleNamespace

from pyramid.authorization import ACLHelper
from sqlalchemy import false, func, select, true, union_all
from sqlalchemy.orm import Session, aliased, joinedload, load_only, raiseload

from warehouse.accounts.interfaces import IUserService
from warehouse.accounts.models import Email, User
from warehouse.authnz import Permissions
from warehouse.errors import WarehouseDenied
from warehouse.jwt.claims import SubjectKind
from warehouse.oidc.models import OIDCPublisher
from warehouse.organizations.models import (
    Organization,
    OrganizationProject,
    OrganizationRole,
    OrganizationRoleType,
    TeamProjectRole,
    TeamProjectRoleType,
    TeamRole,
)
from warehouse.packaging.models import Project, Role
from warehouse.utils.security_policy import principals_for


def _project_members(project_id):
    """Combine the three sources of project roles without multiplying their rows."""
    return union_all(
        select(
            Role.user_id.label("user_id"),
            (Role.role_name == "Owner").label("administers"),
            false().label("through_team"),
        ).where(Role.project_id == project_id),
        select(
            TeamRole.user_id,
            TeamProjectRole.role_name == TeamProjectRoleType.Owner,
            true(),
        )
        .join(TeamProjectRole, TeamProjectRole.team_id == TeamRole.team_id)
        .where(TeamProjectRole.project_id == project_id),
        select(OrganizationRole.user_id, true(), false())
        .join(
            OrganizationProject,
            OrganizationProject.organization_id == OrganizationRole.organization_id,
        )
        .where(
            OrganizationProject.project_id == project_id,
            OrganizationRole.role_name == OrganizationRoleType.Owner,
        ),
    ).subquery()


def project_permits(request, subject, context, permission):
    # READ COMMITTED supplies a new snapshot per SQL statement. Reading these
    # inputs in separate queries can combine a grant with the previous project
    # status or account state even though neither committed state permits access.
    members = _project_members(context.id)
    member = aliased(User)
    actor = aliased(User)
    user_id = subject.id if subject.kind == SubjectKind.USER else None
    publisher_id = subject.id if subject.kind == SubjectKind.PUBLISHER else None
    query = (
        select(
            Project,
            actor,
            member,
            members.c.administers,
            members.c.through_team,
            Organization,
            Project.oidc_publishers.any(OIDCPublisher.id == publisher_id),
        )
        .select_from(Project)
        .outerjoin(OrganizationProject, OrganizationProject.project_id == Project.id)
        .outerjoin(Organization, Organization.id == OrganizationProject.organization_id)
        .outerjoin(members, true())
        .outerjoin(member, member.id == members.c.user_id)
        .outerjoin(actor, actor.id == user_id)
        .where(Project.id == context.id)
        .options(
            raiseload("*"),
            load_only(member.id, member.is_frozen, member.is_active),
            load_only(Project.id, Project.lifecycle_status),
            joinedload(Organization.manual_activation),
            joinedload(Organization.subscriptions),
        )
    )
    if user_id is not None and permission == Permissions.ProjectsUpload:
        # Forklift also checks the verified primary email and second factor.
        # The user in its request identity may predate the project role grant.
        # Evaluate these prerequisites in the grant's snapshot. bool_and also
        # fails closed for missing or inconsistent primary email records.
        verified_primary = (
            select(func.bool_and(Email.verified))
            .where(Email.user_id == actor.id, Email.primary)
            .correlate(actor)
            .scalar_subquery()
        )
        query = query.where(
            verified_primary, actor.totp_secret.is_not(None) | actor.webauthn.any()
        )
    # Share the request's transaction (including its writes), not its identity map.
    # The separate ACL session sees SQL writes, including pending changes
    # from this request once its unit of work has been flushed.
    request.db.flush()  # ast-grep-ignore: db-flush -- share pending ACL edits
    with Session(
        bind=request.db.connection(), join_transaction_mode="rollback_only"
    ) as db:
        rows = db.execute(query).unique().all()
        if not rows:
            return WarehouseDenied(
                "Project authorization unavailable", reason="invalid_jwt"
            )
        project, user, _, _, _, organization, linked = rows[0]
        # Project.organization is singular. Ambiguous ownership cannot grant access.
        if any(row.Organization is not organization for row in rows):
            return WarehouseDenied(
                "Ambiguous project organization", reason="invalid_jwt"
            )
        if subject.kind == SubjectKind.USER:
            users = request.find_service(IUserService, context=None)
            if user is None or not user.is_active or users.is_disabled_user(user)[0]:
                return WarehouseDenied("Inactive JWT subject", reason="invalid_jwt")
            principals = user.__principals__()
        else:
            principals = principals_for(request.identity)

        good_standing = organization is None or organization.is_in_good_standing()
        permissions = {
            (user, "Administer" if administers else "Upload")
            for _, _, user, administers, through_team, _, _ in rows
            if user is not None
            and (not through_team or (organization and good_standing))
        }
        acl = project.acl_for(
            permissions,
            organization=organization,
            publisher_ids=[publisher_id] if linked else [],
        )
        allowed = ACLHelper().permits(
            SimpleNamespace(__acl__=acl), principals, permission
        )
        if allowed and permission == Permissions.ProjectsUpload and not good_standing:
            # Preserve the upload view's standing error only if the project ACL
            # would otherwise grant this identity the permission.
            return WarehouseDenied(
                "Organization cannot upload", reason="org-not-active"
            )
        if not allowed:
            return allowed

        # The coherent read is necessary for membership and freezes. Also honor
        # the installed resource ACL, including any explicit deny entries, using
        # a fresh Project without the snapshot query's restricted loader options.
        db.expunge_all()
        return ACLHelper().permits(db.get(Project, context.id), principals, permission)
