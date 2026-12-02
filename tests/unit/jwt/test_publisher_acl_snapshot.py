# SPDX-License-Identifier: Apache-2.0

from datetime import date, timedelta

import pytest

from pyramid.authorization import ACLHelper
from sqlalchemy import event
from sqlalchemy.orm import Session

from tests.common.db.accounts import UserFactory
from tests.common.db.oidc import GitHubPublisherFactory
from tests.common.db.organizations import (
    OrganizationFactory,
    OrganizationManualActivationFactory,
    OrganizationProjectFactory,
    OrganizationRoleFactory,
    OrganizationStripeSubscriptionFactory,
    TeamFactory,
    TeamProjectRoleFactory,
    TeamRoleFactory,
)
from tests.common.db.packaging import ProjectFactory, RoleFactory
from tests.common.db.subscriptions import StripeSubscriptionFactory
from warehouse.authnz import Permissions
from warehouse.jwt.security_policy import _publisher_upload_denial
from warehouse.organizations.models import OrganizationRoleType
from warehouse.packaging.models import LifecycleStatus, Project


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("empty", True),
        ("missing-link", False),
        ("archived", False),
        ("archived-noindex", False),
        ("quarantine-enter", False),
        ("quarantine-exit", True),
        ("direct-inactive", False),
        ("direct-frozen", False),
        ("organization-owner", False),
        ("organization-member", True),
        ("community-active", False),
        ("community-inactive", True),
        ("company-unpaid", True),
        ("company-current-subscription", False),
        ("company-canceled", True),
        ("company-manual", False),
        ("company-expired", True),
    ],
)
def test_publisher_snapshot_matches_project_acl(db_session, case, expected):
    project = ProjectFactory()
    publisher = GitHubPublisherFactory(
        projects=[] if case == "missing-link" else [project]
    )
    if case in {s.value for s in LifecycleStatus}:
        project.lifecycle_status = LifecycleStatus(case)
    if case.startswith("direct-"):
        user = UserFactory(
            is_active=case != "direct-inactive", is_frozen=case == "direct-frozen"
        )
        RoleFactory(project=project, user=user, role_name="Maintainer")
    if case.startswith(("organization-", "community-", "company-")):
        org = OrganizationFactory(
            orgtype="Company" if case.startswith("company-") else "Community",
            is_active=case != "community-inactive",
        )
        OrganizationProjectFactory(project=project, organization=org)
        user = UserFactory(is_frozen=True)
        if case.startswith("organization-"):
            role = (
                OrganizationRoleType.Owner
                if case.endswith("owner")
                else OrganizationRoleType.Member
            )
            OrganizationRoleFactory(organization=org, user=user, role_name=role)
        else:
            team = TeamFactory(organization=org)
            TeamRoleFactory(team=team, user=user)
            TeamProjectRoleFactory(project=project, team=team)
        if case in {"company-current-subscription", "company-canceled"}:
            subscription = StripeSubscriptionFactory(
                status="active" if case.endswith("subscription") else "canceled"
            )
            OrganizationStripeSubscriptionFactory(
                organization=org, subscription=subscription
            )
        if case in {"company-manual", "company-expired"}:
            expires = date.today() + timedelta(days=int(case == "company-manual"))
            OrganizationManualActivationFactory(organization=org, expires=expires)
    db_session.flush()
    conn = db_session.connection()
    with Session(bind=conn, join_transaction_mode="rollback_only") as native:
        allowed = ACLHelper().permits(
            native.get(Project, project.id),
            [f"oidc:{publisher.id}"],
            Permissions.ProjectsUpload,
        )
        assert bool(allowed) == expected

    statements = []

    def observe(connection, cursor, statement, params, context, many):
        statements.append(statement.partition(" ")[0].upper())

    with Session(bind=conn, join_transaction_mode="rollback_only") as reader:
        event.listen(conn, "after_cursor_execute", observe)
        try:
            actual = _publisher_upload_denial(reader, project.id, publisher.id)
        finally:
            event.remove(conn, "after_cursor_execute", observe)
    # The legacy upload view also denies bad standing after the ACL decision.
    view_allows_upload = case not in {
        "community-inactive",
        "company-unpaid",
        "company-canceled",
        "company-expired",
    }
    if not expected:
        assert actual == "invalid_jwt"
    elif not view_allows_upload:
        assert actual == "org-not-active"
    else:
        assert actual is None
    assert statements == ["SELECT"]
