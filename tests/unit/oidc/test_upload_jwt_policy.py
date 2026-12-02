# SPDX-License-Identifier: Apache-2.0

import time

from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid7

import pytest

from freezegun import freeze_time
from pyramid.exceptions import ConfigurationError
from pyramid.httpexceptions import HTTPServiceUnavailable
from sqlalchemy import delete, insert, update

from tests.common.db.oidc import GitHubPublisherFactory
from tests.common.db.organizations import (
    OrganizationFactory,
    OrganizationManualActivationFactory,
    OrganizationProjectFactory,
    OrganizationRoleFactory,
    TeamFactory,
    TeamProjectRoleFactory,
    TeamRoleFactory,
)
from tests.common.db.packaging import ProjectFactory, RoleFactory
from warehouse.authnz import Permissions
from warehouse.oidc import jwt_registry, upload_jwt
from warehouse.oidc.jwt_claims import UploadClaims
from warehouse.oidc.models._core import OIDCPublisherProjectAssociation
from warehouse.oidc.utils import UploadIdentity
from warehouse.organizations.models import OrganizationRoleType, OrganizationType
from warehouse.packaging.models import LifecycleStatus, Project
from warehouse.predicates import AuthMethodsPredicate


@pytest.fixture
def upload_request(db_session):
    project = ProjectFactory()
    publisher = GitHubPublisherFactory(projects=[project])
    now = int(time.time())
    verified = UploadClaims(publisher.id, uuid7(), now, now + 300, None)
    jwt_registry.register(
        db_session,
        token_id=verified.jti,
        publisher_id=publisher.id,
        expires_at=datetime.fromtimestamp(verified.expires, UTC),
        oidc_claims={},
    )
    request = SimpleNamespace(
        matched_route=SimpleNamespace(
            name="forklift.legacy.file_upload",
            predicates=[AuthMethodsPredicate({"jwt"}, None)],
        ),
        db=db_session,
        identity=UploadIdentity(publisher, {}, verified),
    )
    return request, project


def test_authorization_refreshes_membership_and_lifecycle(upload_request):
    request, project = upload_request
    publisher = request.identity.publisher
    permission = Permissions.ProjectsUpload
    assert publisher in project.oidc_publishers
    assert upload_jwt.permits(request, project, permission)
    association = OIDCPublisherProjectAssociation.__table__
    link = {"oidc_publisher_id": publisher.id, "project_id": project.id}
    request.db.execute(delete(association).filter_by(**link))
    # Core SQL leaves both previously loaded ORM collections untouched.
    assert publisher in project.oidc_publishers
    assert not upload_jwt.permits(request, project, permission)
    request.db.execute(insert(association).values(**link))
    assert upload_jwt.permits(request, project, permission)
    request.db.execute(
        update(Project)
        .filter_by(id=project.id)
        .values(lifecycle_status=LifecycleStatus.Archived)
        .execution_options(synchronize_session=False)
    )
    assert not upload_jwt.permits(request, project, permission)


def test_grant_during_acl_cannot_outlive_burn(upload_request, monkeypatch):
    request, project = upload_request
    verified = request.identity.verified
    association = OIDCPublisherProjectAssociation.__table__
    link = {"oidc_publisher_id": verified.publisher_id, "project_id": project.id}
    request.db.execute(delete(association).filter_by(**link))
    original_acl = Project.__acl__

    def acl_after_revoke_and_grant(context):
        assert jwt_registry.revoke(
            request.db, token_id=verified.jti, publisher_id=verified.publisher_id
        )
        request.db.execute(insert(association).values(**link))
        return original_acl(context)

    monkeypatch.setattr(Project, "__acl__", acl_after_revoke_and_grant)
    assert not upload_jwt.permits(request, project, Permissions.ProjectsUpload)


def test_cached_identity_stops_at_burn(upload_request):
    request, project = upload_request
    assert upload_jwt.permits(request, project, Permissions.ProjectsUpload)
    verified = request.identity.verified
    jwt_registry.revoke(
        request.db, token_id=verified.jti, publisher_id=verified.publisher_id
    )
    assert not upload_jwt.permits(request, project, Permissions.ProjectsUpload)


@pytest.mark.parametrize(
    ("route", "permission"),
    [
        ("api.echo", Permissions.APIEcho),
        ("api.echo", Permissions.ProjectsUpload),
        ("forklift.legacy.file_upload", Permissions.APIEcho),
    ],
)
def test_upload_is_the_only_authorized_operation(upload_request, route, permission):
    request, project = upload_request
    request.matched_route.name = route
    assert not upload_jwt.permits(request, project, permission)


@pytest.mark.parametrize(
    ("operation", "args"),
    [
        (upload_jwt.issuance_enabled, ()),
        (upload_jwt.burn, ("invalid.invalid.invalid",)),
    ],
    ids=["mint", "burn"],
)
def test_doomed_writer_fails_even_when_maintenance_has_ended(
    db_request, operation, args
):
    db_request.registry["oidc.upload_jwt_keys"] = SimpleNamespace(active_kid="local")
    db_request.tm.doom()
    with pytest.raises(HTTPServiceUnavailable):
        operation(db_request, *args)


def test_team_member_freeze_respects_organization_standing(upload_request):
    request, project = upload_request
    company = OrganizationFactory(orgtype=OrganizationType.Company)
    OrganizationProjectFactory(project=project, organization=company)
    team = TeamFactory(organization=company)
    TeamProjectRoleFactory(project=project, team=team)
    member = TeamRoleFactory(team=team, user__is_frozen=True).user
    # Forklift disallows uploads by a company without an active entitlement.
    assert not upload_jwt.permits(request, project, Permissions.ProjectsUpload)
    activation = OrganizationManualActivationFactory(organization=company)
    assert not upload_jwt.permits(request, project, Permissions.ProjectsUpload)
    member.is_frozen = False
    request.db.flush()
    assert upload_jwt.permits(request, project, Permissions.ProjectsUpload)
    owner = OrganizationRoleFactory(organization=company, user__is_active=False).user
    assert not upload_jwt.permits(request, project, Permissions.ProjectsUpload)
    owner.is_active = True
    request.db.delete(activation)
    request.db.flush()
    assert not upload_jwt.permits(request, project, Permissions.ProjectsUpload)


def test_org_members_without_a_project_role_do_not_block_upload(upload_request):
    request, project = upload_request
    org = OrganizationFactory()
    OrganizationProjectFactory(project=project, organization=org)
    member = OrganizationRoleFactory(
        organization=org, role_name=OrganizationRoleType.Member, user__is_active=False
    ).user
    assert upload_jwt.permits(request, project, Permissions.ProjectsUpload)
    RoleFactory(project=project, role_name="Maintainer", user=member)
    assert not upload_jwt.permits(request, project, Permissions.ProjectsUpload)


@pytest.mark.parametrize("audience", ["", "provider-exchange"])
def test_verifier_requires_a_distinct_upload_audience(pyramid_config, mocker, audience):
    mocker.patch.object(
        upload_jwt,
        "load_keys",
        return_value=SimpleNamespace(public_keys={"registered": True}),
    )
    pyramid_config.add_settings(
        {
            "warehouse.jwt.issuer": "warehouse",
            "warehouse.jwt.upload_audience": audience,
            "warehouse.oidc.audience": "provider-exchange",
        }
    )
    with pytest.raises(ConfigurationError):
        upload_jwt.configure(pyramid_config)


def test_overlong_signing_result_cannot_enter_registry(db_request, mocker):
    keys = mocker.Mock()
    keys.encode.return_value = "x" * (upload_jwt.MAX_TOKEN_LENGTH + 1)
    db_request.registry["oidc.upload_jwt_keys"] = keys
    db_request.registry.settings.update(
        {
            "warehouse.jwt.issuer": "warehouse",
            "warehouse.jwt.upload_audience": "upload",
        }
    )
    register = mocker.spy(jwt_registry, "register")
    with pytest.raises(RuntimeError, match="exceeds the trial profile"):
        upload_jwt.issue(db_request, GitHubPublisherFactory(), {})
    register.assert_not_called()


def test_disabled_burn_and_unmatched_identity_are_anonymous(db_request, mocker):
    db_request.registry["oidc.upload_jwt_keys"] = SimpleNamespace(public_keys={})
    revoke = mocker.spy(jwt_registry, "revoke")
    upload_jwt.burn(db_request, "untrusted.body.signature")
    revoke.assert_not_called()
    db_request.matched_route = None
    assert upload_jwt.identity(db_request, "untrusted.body.signature") is None


def test_project_removed_after_identity_resolution_denies(upload_request):
    request, project = upload_request
    request.db.execute(delete(Project).filter_by(id=project.id))
    assert not upload_jwt.permits(request, project, Permissions.ProjectsUpload)


def test_cached_identity_rechecks_signed_lower_bound(upload_request):
    request, project = upload_request
    assert upload_jwt.permits(request, project, Permissions.ProjectsUpload)
    before_start = request.identity.verified.valid_from - 1
    with freeze_time(datetime.fromtimestamp(before_start, UTC)):
        assert not upload_jwt.permits(request, project, Permissions.ProjectsUpload)


def test_project_archived_during_native_acl_denies(upload_request, monkeypatch):
    request, project = upload_request
    native = Project.__acl__

    def archive_after_acl(context):
        result = native(context)
        request.db.execute(
            update(Project)
            .filter_by(id=project.id)
            .values(lifecycle_status=LifecycleStatus.Archived)
        )
        return result

    monkeypatch.setattr(Project, "__acl__", archive_after_acl)
    result = upload_jwt.permits(request, project, Permissions.ProjectsUpload)
    assert not result
    assert result.reason == "invalid_jwt"


def test_stored_deadline_denies_after_registry_read(upload_request):
    request, project = upload_request
    verified = request.identity.verified
    request.db.execute(
        update(jwt_registry.PublisherJWT)
        .where(jwt_registry.PublisherJWT.id == verified.jti)
        .values(expires_at=datetime.fromtimestamp(verified.valid_from, UTC))
    )
    assert not upload_jwt.permits(request, project, Permissions.ProjectsUpload)
