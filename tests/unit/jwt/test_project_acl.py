# SPDX-License-Identifier: Apache-2.0

from datetime import UTC, datetime
from uuid import UUID

import pytest

from pyramid.authorization import ACLHelper, Authenticated, Deny

from tests.common.db.accounts import UserFactory
from tests.common.db.oidc import GitHubPublisherFactory
from tests.common.db.organizations import (
    OrganizationFactory,
    OrganizationManualActivationFactory,
    OrganizationProjectFactory,
    OrganizationRoleFactory,
    OrganizationStripeSubscriptionFactory,
    TeamProjectRoleFactory,
    TeamRoleFactory,
)
from tests.common.db.packaging import ProjectFactory, RoleFactory
from tests.common.jwt import PROJECT_ID, UPLOAD_AUDIENCE, USER_ID
from warehouse.authnz import Permissions
from warehouse.jwt.claims import SubjectKind, SubjectRef
from warehouse.organizations.models import OrganizationType
from warehouse.packaging.models import LifecycleStatus, Project
from warehouse.utils.security_policy import principals_for


@pytest.mark.parametrize("relationship", ["direct", "team", "org-owner"])
@pytest.mark.parametrize(
    "standing", ["community", "unpaid-company", "subscription", "manual"]
)
def test_project_upload_matches_native_acl(
    db_session,
    jwt_registry,
    make_request,
    claims,
    sign,
    relationship,
    standing,
    monkeypatch,
):
    project = ProjectFactory(id=UUID(PROJECT_ID))
    publisher = GitHubPublisherFactory(projects=[project])
    member = UserFactory(
        id=UUID(USER_ID), clear_pwd="temporary", with_verified_primary_email=True
    )
    org = OrganizationFactory(
        orgtype=OrganizationType.Community
        if standing == "community"
        else OrganizationType.Company
    )
    OrganizationProjectFactory(project=project, organization=org)
    if standing == "subscription":
        OrganizationStripeSubscriptionFactory(organization=org)
    elif standing == "manual":
        OrganizationManualActivationFactory(organization=org)
    if relationship == "direct":
        RoleFactory(project=project, user=member)
    elif relationship == "org-owner":
        OrganizationRoleFactory(organization=org, user=member)
    else:
        team = TeamProjectRoleFactory(project=project, team__organization=org).team
        TeamRoleFactory(team=team, user=member)
    db_session.flush()

    user_request = make_request(
        "/legacy/?:action=file_upload", sign({**claims, "aud": UPLOAD_AUDIENCE})
    )
    publisher_jti = jwt_registry.register(
        datetime.fromtimestamp(claims["exp"], UTC),
        subject=SubjectRef(SubjectKind.PUBLISHER, publisher.id),
    )
    publisher_claims = {
        **claims,
        "aud": UPLOAD_AUDIENCE,
        "sub": str(publisher.id),
        "subject_kind": "publisher",
        "jti": str(publisher_jti),
        "authorization_details": [
            {"type": "warehouse", "actions": ["projects:upload"]}
        ],
    }
    publisher_request = make_request(
        "/legacy/?:action=file_upload", sign(publisher_claims)
    )

    def compare(request, expected):
        permission = Permissions.ProjectsUpload
        principals = principals_for(request.identity)
        assert bool(ACLHelper().permits(project, principals, permission)) is expected
        # Forklift's organization standing check also applies to every upload.
        assert bool(request.has_permission(permission, project)) is (
            expected and org.good_standing
        )

    compare(user_request, standing != "unpaid-company")
    compare(publisher_request, True)
    # Deployment-specific project vetoes also apply to the typed policy.
    native_acl = Project.__acl__
    with monkeypatch.context() as patch:
        patch.setattr(
            Project,
            "__acl__",
            lambda p: [
                (Deny, Authenticated, Permissions.ProjectsUpload),
                *native_acl(p),
            ],
        )
        assert not publisher_request.has_permission(Permissions.ProjectsUpload, project)

    member.is_frozen = True
    db_session.flush()
    # Team roles contribute to the freeze check only in a healthy organization.
    compare(publisher_request, relationship == "team" and standing == "unpaid-company")
    assert not user_request.has_permission(Permissions.ProjectsUpload, project)

    member.is_frozen = False
    project.lifecycle_status = LifecycleStatus.QuarantineEnter
    db_session.flush()
    compare(user_request, standing != "unpaid-company")
    compare(publisher_request, False)
    project.lifecycle_status = LifecycleStatus.Archived
    db_session.flush()
    compare(user_request, False)
    compare(publisher_request, False)
