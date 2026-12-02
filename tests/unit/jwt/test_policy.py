# SPDX-License-Identifier: Apache-2.0

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import jwt
import pytest

from cryptography.hazmat.primitives.asymmetric import rsa
from freezegun import freeze_time
from pyramid import testing
from pyramid.request import Request, apply_request_extensions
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
from warehouse.accounts.models import User
from warehouse.authnz import Permissions
from warehouse.jwt.interfaces import IJWTRegistry, IUploadJWTService
from warehouse.jwt.profile import MEDIA_TYPE, WarehouseJWTVerifier
from warehouse.jwt.registry import DatabaseJWTRegistry
from warehouse.jwt.security_policy import JWTSecurityPolicy, _publisher_upload_denial
from warehouse.jwt.services import UploadJWTService
from warehouse.oidc.models._core import OIDCPublisherProjectAssociation
from warehouse.packaging.models import LifecycleStatus, Project
from warehouse.predicates import AuthMethodsPredicate
from warehouse.utils.security_policy import MultiSecurityPolicy


@pytest.fixture
def signed_request(db_session):
    project = ProjectFactory()
    publisher = GitHubPublisherFactory(projects=[project])
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    verifier = WarehouseJWTVerifier(
        issuer="warehouse.local",
        audience="upload.local",
        keys={"local": key.public_key()},
    )
    registry = DatabaseJWTRegistry(db_session)
    service = UploadJWTService(
        registry=registry,
        issuer="warehouse.local",
        audience="upload.local",
        verifier=verifier,
        signer=None,
    )
    now = int(datetime.now(UTC).timestamp())
    jti = registry.register(
        datetime.fromtimestamp(now, UTC) + timedelta(seconds=300),
        publisher_id=publisher.id,
        additional={"oidc": {"sha": "1" * 40}},
    )
    token = jwt.encode(
        {
            "iss": "warehouse.local",
            "aud": "upload.local",
            "sub": str(publisher.id),
            "subject_kind": "publisher",
            "jti": str(jti),
            "iat": now,
            "exp": now + 300,
            "authorization_details": [
                {"type": "warehouse", "actions": ["projects:upload"]}
            ],
        },
        key,
        algorithm="RS256",
        headers={"kid": "local", "typ": MEDIA_TYPE},
    )
    with testing.testConfig() as config:
        config.include("pyramid_services")
        config.register_service(registry, IJWTRegistry)
        config.register_service(service, IUploadJWTService)
        config.set_security_policy(MultiSecurityPolicy([JWTSecurityPolicy()]))
        config.commit()
        request = Request.blank("/legacy/")
        request.registry = config.registry
        apply_request_extensions(request)
        request.db = db_session
        request.matched_route = SimpleNamespace(
            predicates=[AuthMethodsPredicate({"jwt"}, None)]
        )
        request.headers["Authorization"] = f"Bearer {token}"
        yield request, project, publisher, jti


@pytest.mark.parametrize("separator", ["\u00a0", "\t"])
def test_bearer_requires_ascii_space(signed_request, separator):
    request, _, _, _ = signed_request
    header = request.headers["Authorization"]
    request.headers["Authorization"] = header.replace(" ", separator)
    assert request.identity is None


def test_cached_identity_follows_database_changes(signed_request):
    request, project, publisher, jti = signed_request
    assert request.identity.claims == {"sha": "1" * 40}
    assert request.has_permission(Permissions.ProjectsUpload, project)
    assert not request.has_permission(Permissions.APIObservationsAdd, project)
    assert project.oidc_publishers == [publisher]

    # Change the association without updating the cached ORM collection.
    association = OIDCPublisherProjectAssociation.__table__
    link = {"oidc_publisher_id": publisher.id, "project_id": project.id}
    request.db.execute(delete(association).filter_by(**link))
    assert not request.has_permission(Permissions.ProjectsUpload, project)
    request.db.execute(insert(association).values(**link))
    assert request.has_permission(Permissions.ProjectsUpload, project)

    request.db.execute(
        update(Project.__table__)
        .where(Project.id == project.id)
        .values(lifecycle_status=LifecycleStatus.Archived)
    )
    assert not request.has_permission(Permissions.ProjectsUpload, project)
    request.db.execute(
        update(Project.__table__)
        .where(Project.id == project.id)
        .values(lifecycle_status=None)
    )
    assert request.has_permission(Permissions.ProjectsUpload, project)

    registry = request.find_service(IJWTRegistry, context=None)
    assert registry.revoke(jti, publisher.id)
    assert not request.has_permission(Permissions.ProjectsUpload, project)


def test_cached_identity_rechecks_signed_lower_bound(signed_request):
    request, project, _, _ = signed_request
    assert request.has_permission(Permissions.ProjectsUpload, project)
    with freeze_time(datetime.now(UTC) - timedelta(minutes=1)):
        assert not request.has_permission(Permissions.ProjectsUpload, project)


@pytest.mark.parametrize("delta", [-1, 300])
def test_permission_rechecks_signed_time_after_registry_read(
    signed_request, monkeypatch, delta
):
    request, project, publisher, jti = signed_request
    assert request.identity is not None
    registry = request.find_service(IJWTRegistry, context=None)
    get_active = registry.get_active
    issued_at = get_active(jti, publisher.id).expires_at - timedelta(seconds=300)
    with freeze_time(issued_at) as clock:

        def read_across_boundary(*args):
            entry = get_active(*args)
            clock.tick(delta=timedelta(seconds=delta))
            return entry

        monkeypatch.setattr(registry, "get_active", read_across_boundary)
        assert not request.has_permission(Permissions.ProjectsUpload, project)


def test_registry_checked_after_acl(signed_request, monkeypatch):
    request, project, publisher, jti = signed_request
    assert request.identity is not None
    registry = request.find_service(IJWTRegistry, context=None)
    original_acl = Project.__acl__

    def acl_after_burn(self):
        assert registry.revoke(jti, publisher.id)
        return original_acl(self)

    monkeypatch.setattr(Project, "__acl__", acl_after_burn)
    assert not request.has_permission(Permissions.ProjectsUpload, project)


@pytest.mark.parametrize("initial_denial", ["unlinked", "frozen-owner"])
def test_publisher_grant_cannot_combine_two_denied_states(
    signed_request, monkeypatch, initial_denial
):
    request, project, publisher, _ = signed_request
    assert request.identity is not None
    association = OIDCPublisherProjectAssociation.__table__
    link = {"oidc_publisher_id": publisher.id, "project_id": project.id}
    owner = RoleFactory(project=project).user
    if initial_denial == "unlinked":
        request.db.execute(delete(association).filter_by(**link))
    else:
        request.db.execute(
            update(User).where(User.id == owner.id).values(is_frozen=True)
        )
    assert not request.has_permission(Permissions.ProjectsUpload, project)
    native_acl = Project.__acl__

    def change_before_native_acl(loaded):
        request.db.execute(
            update(Project.__table__)
            .where(Project.id == project.id)
            .values(lifecycle_status=LifecycleStatus.Archived)
        )
        if initial_denial == "unlinked":
            request.db.execute(insert(association).values(**link))
        else:
            request.db.execute(
                update(User).where(User.id == owner.id).values(is_frozen=False)
            )
        return native_acl(loaded)

    monkeypatch.setattr(Project, "__acl__", change_before_native_acl)
    assert not request.has_permission(Permissions.ProjectsUpload, project)


def test_snapshot_includes_organization_owners_and_team_standing(signed_request):
    request, project, publisher, _ = signed_request
    org = OrganizationFactory(orgtype="Company")
    OrganizationProjectFactory(organization=org, project=project)
    owner = OrganizationRoleFactory(organization=org).user
    team = TeamFactory(organization=org)
    TeamProjectRoleFactory(team=team, project=project)
    member = TeamRoleFactory(team=team).user

    def live_grant():
        return _publisher_upload_denial(request.db, project.id, publisher.id) is None

    assert not live_grant()
    activation = OrganizationManualActivationFactory(organization=org)
    assert live_grant()
    owner.is_active = False
    assert not live_grant()
    owner.is_active = True
    member.is_frozen = True
    assert not live_grant()
    request.db.delete(activation)
    assert not live_grant()
    member.is_frozen = False
    assert not live_grant()
    OrganizationManualActivationFactory(organization=org)
    assert live_grant()


def test_missing_authorization_has_no_identity_or_permission(signed_request):
    request, project, _, _ = signed_request
    del request.headers["Authorization"]
    policy = JWTSecurityPolicy()
    assert policy.identity(request) is None
    assert not policy.permits(request, project, Permissions.ProjectsUpload)


def test_project_removed_after_identity_resolution(signed_request):
    request, project, _, _ = signed_request
    assert request.has_permission(Permissions.ProjectsUpload, project)
    request.db.execute(delete(Project.__table__).where(Project.id == project.id))
    assert not request.has_permission(Permissions.ProjectsUpload, project)


def test_authenticated_userid_is_delegated_to_multi_policy(pyramid_request):
    with pytest.raises(NotImplementedError):
        JWTSecurityPolicy().authenticated_userid(pyramid_request)
