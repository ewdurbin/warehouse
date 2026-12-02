# SPDX-License-Identifier: Apache-2.0

from uuid import UUID

from sqlalchemy import event
from sqlalchemy.orm import Session

from tests.common.db.accounts import EmailFactory, UserFactory, WebAuthnFactory
from tests.common.db.packaging import ProjectFactory, RoleFactory
from tests.common.jwt import PROJECT_ID, UPLOAD_AUDIENCE, USER_ID
from warehouse.accounts.models import Email, User
from warehouse.authnz import Permissions
from warehouse.packaging.models import Project, Role


def test_user_disable_and_role_grant_share_one_decision(
    db_session, make_request, claims, sign
):
    connection = db_session.connection()
    engine = connection.engine
    uid = UUID(USER_ID)
    pid = UUID(PROJECT_ID)
    with Session(engine) as seed, seed.begin():
        user = UserFactory.build(id=uid, clear_pwd="temporary")
        seed.add(EmailFactory.build(user=user, primary=True, verified=True))
        seed.add(ProjectFactory.build(id=pid))

    request = make_request(
        "/legacy/?:action=file_upload", sign({**claims, "aud": UPLOAD_AUDIENCE})
    )
    changes = []

    def cross_grant(conn, cursor, statement, parameters, ctx, many):
        if changes or "from roles" not in statement.lower():
            return
        with engine.begin() as writer:
            writer.exec_driver_sql("SET LOCAL lock_timeout = '2s'")
            writer.execute(
                User.__table__.update().where(User.id == uid).values(is_active=False)
            )
            writer.execute(
                Role.__table__.insert().values(
                    user_id=uid, project_id=pid, role_name="Maintainer"
                )
            )
        changes.append(True)

    try:
        project = db_session.get(Project, pid)
        assert request.identity is not None
        assert not request.has_permission(Permissions.ProjectsUpload, project)
        event.listen(connection, "before_cursor_execute", cross_grant)
        try:
            during = bool(request.has_permission(Permissions.ProjectsUpload, project))
            after = bool(request.has_permission(Permissions.ProjectsUpload, project))
        finally:
            event.remove(connection, "before_cursor_execute", cross_grant)
        assert changes == [True]
        assert (during, after) == (False, False)
    finally:
        with engine.begin() as writer:
            writer.exec_driver_sql("SET LOCAL lock_timeout = '2s'")
            writer.execute(Role.__table__.delete().where(Role.user_id == uid))
            writer.execute(Email.__table__.delete().where(Email.user_id == uid))
            writer.execute(User.__table__.delete().where(User.id == uid))
            writer.execute(Project.__table__.delete().where(Project.id == pid))


def test_user_upload_rechecks_account_prerequisites(
    db_session, make_request, claims, sign
):
    user = UserFactory(id=UUID(USER_ID), clear_pwd="temporary")
    project = ProjectFactory(id=UUID(PROJECT_ID))
    RoleFactory(user=user, project=project, role_name="Maintainer")
    request = make_request(
        "/legacy/?:action=file_upload", sign({**claims, "aud": UPLOAD_AUDIENCE})
    )
    assert request.identity is not None
    assert not request.has_permission(Permissions.ProjectsUpload, project)
    email = EmailFactory(user=user, primary=True, verified=True)
    assert request.has_permission(Permissions.ProjectsUpload, project)
    user.totp_secret = None
    db_session.flush()
    assert not request.has_permission(Permissions.ProjectsUpload, project)
    WebAuthnFactory(user=user)
    assert request.has_permission(Permissions.ProjectsUpload, project)
    email.verified = False
    db_session.flush()
    assert not request.has_permission(Permissions.ProjectsUpload, project)
