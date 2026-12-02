# SPDX-License-Identifier: Apache-2.0

from datetime import UTC, datetime
from uuid import UUID

import pytest

from pyramid.authorization import ACLHelper
from sqlalchemy import event
from sqlalchemy.orm import Session

from tests.common.db.accounts import UserFactory
from tests.common.db.oidc import GitHubPublisherFactory
from tests.common.db.packaging import ProjectFactory
from tests.common.jwt import API_AUDIENCE, UPLOAD_AUDIENCE, USER_ID
from warehouse.accounts.utils import UserContext
from warehouse.authnz import Permissions
from warehouse.jwt.claims import SubjectKind, SubjectRef
from warehouse.jwt.services import DatabaseJWTRegistry
from warehouse.oidc.utils import PublisherTokenContext
from warehouse.packaging.models import Project
from warehouse.utils.security_policy import AuthenticationMethod

UPLOAD_PATH = "/legacy/?:action=file_upload"
ECHO_PATH = "/danger-api/echo"


@pytest.fixture
def user(db_session):
    return UserFactory(id=UUID(USER_ID), clear_pwd="password")


@pytest.mark.parametrize(
    ("path", "route_name", "audience"),
    [
        (UPLOAD_PATH, "forklift.legacy.file_upload", UPLOAD_AUDIENCE),
        (ECHO_PATH, "api.echo", API_AUDIENCE),
        (
            "/danger-api/projects/example/observations",
            "api.projects.observations",
            API_AUDIENCE,
        ),
    ],
)
def test_route_requires_matching_audience(
    make_request, sign, claims, user, path, route_name, audience
):
    request = make_request(path, sign({**claims, "aud": audience}))
    assert request.matched_route.name == route_name
    assert request.identity == UserContext(user, macaroon=None)
    assert request.authentication_method == AuthenticationMethod.JWT

    other_audience = UPLOAD_AUDIENCE if audience == API_AUDIENCE else API_AUDIENCE
    wrong_token = sign({**claims, "aud": other_audience})
    assert make_request(path, wrong_token).identity is None


def test_accepts_previous_key(make_request, sign, headers, signing_keys, user):
    token = sign(header={**headers, "kid": "previous"}, key=signing_keys[1])
    assert make_request(ECHO_PATH, token).identity == UserContext(user, macaroon=None)


@pytest.mark.parametrize("jwt_settings", [{}])
@pytest.mark.usefixtures("user")
def test_disabled_by_default(make_request, sign):
    assert make_request(ECHO_PATH, sign()).identity is None


@pytest.mark.usefixtures("user")
def test_request_fields_cannot_override_matched_route_audience(make_request, sign):
    request = make_request(UPLOAD_PATH, sign())
    assert request.matched_route.name == "forklift.legacy.file_upload"
    request.path_info = ECHO_PATH
    request.query_string = "jwt_audience=api"
    request.headers["X-JWT-Audience"] = API_AUDIENCE

    assert request.identity is None


def test_committed_revocation_denies_authorization_with_cached_identity(
    app_config, make_request, claims, sign
):
    publisher = GitHubPublisherFactory()
    project = ProjectFactory(oidc_publishers=[publisher])

    # The request transaction stays open while a second transaction revokes the JWT.
    with Session(app_config.registry["sqlalchemy.engine"]) as writer:
        registry = DatabaseJWTRegistry(writer)
        token_id = registry.register(
            datetime.fromtimestamp(claims["exp"], UTC),
            subject=SubjectRef(SubjectKind.PUBLISHER, publisher.id),
        )
        writer.commit()

        try:
            token = sign(
                {
                    **claims,
                    "jti": str(token_id),
                    "aud": UPLOAD_AUDIENCE,
                    "sub": str(publisher.id),
                    "subject_kind": "publisher",
                    "authorization_details": [
                        {"type": "warehouse", "actions": ["projects:upload"]}
                    ],
                }
            )
            request = make_request(UPLOAD_PATH, token)
            identity = request.identity
            assert identity == PublisherTokenContext(publisher, claims=None)
            assert request.has_permission(Permissions.ProjectsUpload, project)

            registry.revoke(token_id, SubjectRef(SubjectKind.PUBLISHER, publisher.id))
            writer.commit()

            assert request.identity is identity
            result = request.has_permission(Permissions.ProjectsUpload, project)
            assert not result
            assert result.reason == "invalid_jwt"
        finally:
            registry.revoke(token_id, SubjectRef(SubjectKind.PUBLISHER, publisher.id))
            writer.commit()


def test_revoke_and_grant_membership_together(
    app_config, make_request, claims, sign, monkeypatch
):
    """No committed state ever grants this credential access to this project."""
    engine = app_config.registry["sqlalchemy.engine"]
    with Session(engine) as writer:
        publisher = GitHubPublisherFactory.build()
        project = ProjectFactory.build()
        writer.add_all([publisher, project])
        subject = SubjectRef(SubjectKind.PUBLISHER, publisher.id)
        registry = DatabaseJWTRegistry(writer)
        jti = registry.register(
            datetime.fromtimestamp(claims["exp"], UTC), subject=subject
        )
        writer.commit()
        try:
            request = make_request(
                UPLOAD_PATH,
                sign(
                    claims
                    | {
                        "jti": str(jti),
                        "aud": UPLOAD_AUDIENCE,
                        "sub": str(subject.id),
                        "subject_kind": "publisher",
                        "authorization_details": [
                            {"type": "warehouse", "actions": ["projects:upload"]}
                        ],
                    }
                ),
            )
            context = request.db.get(Project, project.id)
            assert request.identity is not None
            assert not request.has_permission(Permissions.ProjectsUpload, context)
            # Commit before the snapshot reads membership. Observe that the ACL
            # allows this new membership and the later registry read still denies.
            connection = request.db.connection()
            acl_decisions = []
            permits = ACLHelper.permits

            committed = False

            def grant_and_revoke(conn, cursor, statement, parameters, ctx, many):
                nonlocal committed
                if not committed and "from roles" in statement.lower():
                    assert registry.revoke(jti, subject)
                    project.oidc_publishers.append(publisher)
                    writer.commit()
                    committed = True

            def record_acl(helper, resource, principals, permission):
                decision = permits(helper, resource, principals, permission)
                acl_decisions.append((isinstance(resource, Project), bool(decision)))
                return decision

            monkeypatch.setattr(ACLHelper, "permits", record_acl)
            event.listen(connection, "before_cursor_execute", grant_and_revoke)
            try:
                assert not request.has_permission(Permissions.ProjectsUpload, context)
            finally:
                event.remove(connection, "before_cursor_execute", grant_and_revoke)
            assert committed
            # Both the coherent role snapshot and the installed project ACL
            # allowed. Only the final registry read could have denied the grant.
            assert acl_decisions == [(False, True), (True, True)]
        finally:
            registry.revoke(jti, subject)
            writer.delete(project)
            writer.delete(publisher)
            writer.commit()
