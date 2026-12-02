# SPDX-License-Identifier: Apache-2.0

import base64
import hashlib
import io
import json
import os
import tarfile

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID, uuid7

import jwt
import pytest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from freezegun import freeze_time
from pyramid.request import Request
from sqlalchemy import select

from tests.common.constants import (
    DUMMY_ACTIVESTATE_OIDC_JWT,
    DUMMY_GITHUB_OIDC_JWT,
    DUMMY_GITLAB_OIDC_JWT,
    DUMMY_GOOGLE_OIDC_JWT,
)
from tests.common.db.accounts import UserFactory
from tests.common.db.oidc import (
    ActiveStatePublisherFactory,
    GitHubPublisherFactory,
    GitLabPublisherFactory,
    GooglePublisherFactory,
    PendingGitHubPublisherFactory,
)
from tests.common.db.organizations import (
    OrganizationFactory,
    OrganizationProjectFactory,
)
from tests.common.db.packaging import ProjectFactory, RoleFactory
from tests.conftest import _make_webtest, get_app_config
from warehouse.admin.flags import AdminFlag, AdminFlagValue
from warehouse.authnz import Permissions
from warehouse.events.tags import EventTag
from warehouse.oidc.jwt_keys import JWTKeys
from warehouse.oidc.jwt_registry import PublisherJWT
from warehouse.oidc.services import OIDCPublisherService
from warehouse.packaging.models import File, Project

_ASSETS = Path(__file__).parents[1] / "_fixtures"
_GITHUB = {
    "repository_name": "bar",
    "repository_owner": "foo",
    "repository_owner_id": "123",
    "workflow_filename": "example.yml",
    "environment": "fake",
}


@pytest.fixture(scope="module")
def upstream_key():
    # Upstream OIDC and Warehouse-issued JWTs must use different signing keys.
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def webtest(database, tm, upstream_key, mocker, tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = key.public_key()
    arn = "arn:aws:kms:us-east-1:111122223333:key/00000000-0000-4000-8000-000000000001"
    algorithm = "RSASSA_PKCS1_V1_5_SHA_256"

    class LocalKMS:
        meta = SimpleNamespace(region_name="us-east-1", partition="aws")

        def get_public_key(self, **params):
            assert params == {"KeyId": arn}
            return {
                "KeyId": arn,
                "KeySpec": "RSA_2048",
                "KeyUsage": "SIGN_VERIFY",
                "SigningAlgorithms": [algorithm],
                "PublicKey": public_key.public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                ),
            }

        def sign(self, **params):
            assert params["KeyId"] == arn
            assert params["MessageType"] == "DIGEST"
            assert params["SigningAlgorithm"] == algorithm
            return {
                "KeyId": arn,
                "SigningAlgorithm": algorithm,
                "Signature": key.sign(
                    params["Message"],
                    padding.PKCS1v15(),
                    utils.Prehashed(hashes.SHA256()),
                ),
            }

    # Replace only the external KMS transport and upstream key discovery.
    mocker.patch("boto3.session.Session").return_value.client.return_value = LocalKMS()
    mocker.patch.object(
        OIDCPublisherService, "_get_key", return_value=upstream_key.public_key()
    )
    cache_url = os.environ.get("TRIAL_REDIS_URL", "redis://cache:6379/14")
    settings = {
        "warehouse.jwt.issuer": "warehouse-test",
        "warehouse.jwt.upload_audience": "warehouse-uploads-test",
        "warehouse.jwt.verification_keys": {
            "test": public_key.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ).decode("ascii")
        },
        "warehouse.jwt.signing_key_id": "test",
        "warehouse.jwt.kms_key_id": arn,
        "oidc.backend": "warehouse.oidc.services.OIDCPublisherService",
        "oidc.jwk_cache_url": cache_url,
        "db_results_cache.url": cache_url,
        "warehouse.db_create_session": lambda r: r.environ["warehouse.db_session"],
        "sessions.url": cache_url,
        "files.path": str(tmp_path / "files"),
        "archive_files.path": str(tmp_path / "archive"),
    }
    yield from _make_webtest(get_app_config(database, settings), tm)


@pytest.fixture
def db(webtest):
    return webtest.extra_environ["warehouse.db_session"]


@pytest.fixture
def publisher(webtest):
    project = ProjectFactory(name="sampleproject")
    RoleFactory(
        project=project,
        user=UserFactory(with_verified_primary_email=True),
        role_name="Owner",
    )
    return GitHubPublisherFactory(projects=[project], **_GITHUB)


def assertion(key, template=DUMMY_GITHUB_OIDC_JWT):
    claims = jwt.decode(template, options={"verify_signature": False})
    now = int(datetime.now(UTC).timestamp())
    claims.update(iat=now, nbf=now, exp=now + 300)
    if "jti" in claims:
        claims["jti"] = str(uuid7())
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "upstream"})


def exchange(webtest, upstream_key, template=DUMMY_GITHUB_OIDC_JWT):
    return webtest.post_json(
        "/_/oidc/mint-token",
        {"token": assertion(upstream_key, template), "token_format": "jwt"},
        status=200,
    ).json


def upload(
    webtest,
    token,
    *,
    name="sampleproject",
    version="3.0.0",
    scheme="Bearer",
    status=200,
    attestations=None,
):
    if name == "sampleproject" and version == "3.0.0":
        content = (_ASSETS / "sampleproject-3.0.0.tar.gz").read_bytes()
    else:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            files = {
                "PKG-INFO": (
                    f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
                ).encode(),
                "README": b"JWT upload integration test",
            }
            for filename, data in files.items():
                member = tarfile.TarInfo(f"{name}-{version}/{filename}")
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        content = buffer.getvalue()
    params = {
        "name": name,
        "version": version,
        "metadata_version": "2.1",
        "filetype": "sdist",
        "sha256_digest": hashlib.sha256(content).hexdigest(),
    }
    if attestations is not None:
        params["attestations"] = attestations
    credentials = (
        base64.b64encode(f"__token__:{token}".encode()).decode()
        if scheme == "Basic"
        else token
    )
    return webtest.post(
        "/legacy/?:action=file_upload",
        headers={"Authorization": f"{scheme} {credentials}"},
        params=params,
        upload_files=[("content", f"{name}-{version}.tar.gz", content)],
        status=status,
    )


@pytest.mark.usefixtures("_enable_all_oidc_providers")
@pytest.mark.parametrize(
    ("factory", "data", "template"),
    [
        (GitHubPublisherFactory, _GITHUB, DUMMY_GITHUB_OIDC_JWT),
        (
            GitLabPublisherFactory,
            {
                "namespace": "foo",
                "project": "bar",
                "workflow_filepath": ".gitlab-ci.yml",
                "environment": "",
            },
            DUMMY_GITLAB_OIDC_JWT,
        ),
        (
            GooglePublisherFactory,
            {"email": "user@example.com", "sub": "111260650121185072906"},
            DUMMY_GOOGLE_OIDC_JWT,
        ),
        (
            ActiveStatePublisherFactory,
            {
                "organization": "fakeorg",
                "activestate_project_name": "fakeproject",
                "actor": "foo",
                "actor_id": "fake",
            },
            DUMMY_ACTIVESTATE_OIDC_JWT,
        ),
    ],
    ids=["github", "gitlab", "google", "activestate"],
)
def test_exchange_upload_history_and_burn(
    webtest, db, upstream_key, factory, data, template
):
    project = ProjectFactory(name="sampleproject")
    RoleFactory(
        project=project,
        user=UserFactory(with_verified_primary_email=True),
        role_name="Owner",
    )
    publisher = factory(projects=[project], **data)
    response = exchange(webtest, upstream_key, template)
    credential = response["token"]
    claims = jwt.decode(credential, options={"verify_signature": False})
    entry = db.get(PublisherJWT, UUID(claims["jti"]))
    assert entry.expires_at.timestamp() == response["expires"]
    upload(webtest, credential)
    file = project.releases[0].files[0]
    for event in (
        project.events.where(Project.Event.tag == EventTag.Project.ReleaseAdd).one(),
        file.events.where(File.Event.tag == EventTag.File.FileAdd).one(),
    ):
        assert event.additional["uploaded_via_trusted_publisher"] is True
        assert event.additional["publisher_url"] == publisher.publisher_url(
            entry.oidc_claims
        )
    webtest.post_json("/_/oidc/burn-token", {"token": credential}, status=202)
    assert db.scalar(select(PublisherJWT.id).where(PublisherJWT.id == entry.id)) is None
    upload(webtest, credential, version="3.0.1", status=403)
    assert len(project.releases) == 1


def test_publisher_jwt_preserves_attestation_provenance(
    webtest, publisher, upstream_key
):
    credential = exchange(webtest, upstream_key)["token"]
    contents = (_ASSETS / "sampleproject-3.0.0.tar.gz.publish.attestation").read_text()
    upload(webtest, credential, attestations=f"[{contents}]")
    provenance = publisher.projects[0].releases[0].files[0].provenance.provenance
    bundle = provenance["attestation_bundles"][0]
    assert bundle["publisher"] == publisher.attestation_identity.model_dump(mode="json")
    assert bundle["attestations"] == [json.loads(contents)]


def test_permission_wide_upload_follows_live_membership(
    webtest, db, publisher, upstream_key
):
    credential = exchange(webtest, upstream_key)["token"]
    first = publisher.projects[0]
    second = ProjectFactory(name="secondproject", oidc_publishers=[publisher])
    RoleFactory(
        project=second,
        user=UserFactory(with_verified_primary_email=True),
        role_name="Owner",
    )
    upload(webtest, credential)
    upload(webtest, credential, name=second.name, version="1.0.0")
    publisher.projects.remove(first)
    db.flush()
    upload(webtest, credential, version="3.0.1", status=403)
    unrelated = ProjectFactory(name="unrelatedproject")
    upload(webtest, credential, name=unrelated.name, version="1.0.0", status=403)
    assert len(first.releases) == len(second.releases) == 1


def test_jwt_accepts_multiple_bearer_spaces(webtest, publisher, upstream_key):
    credential = exchange(webtest, upstream_key)["token"]
    # The upload helper adds a space between the scheme and token.
    upload(webtest, credential, scheme="bEaReR ")


def test_upload_checks_pending_publisher_removal(
    webtest, publisher, upstream_key, monkeypatch
):
    credential = exchange(webtest, upstream_key)["token"]
    has_permission = Request.has_permission
    initial_grants = []

    def remove_link(request, permission, context=None):
        assert permission == Permissions.ProjectsUpload
        assert not has_permission(request, Permissions.AccountManage, context)
        initial_grants.append(bool(has_permission(request, permission, context)))
        context.oidc_publishers.remove(request.identity.publisher)
        return has_permission(request, permission, context)

    monkeypatch.setattr(Request, "has_permission", remove_link)
    upload(webtest, credential, status=403)
    assert initial_grants == [True]


@pytest.mark.parametrize("scheme", ["Basic", "Token"])
def test_jwt_requires_bearer(webtest, publisher, upstream_key, scheme):
    credential = exchange(webtest, upstream_key)["token"]
    upload(webtest, credential, scheme=scheme, status=403)
    assert not publisher.projects[0].releases


def test_upstream_oidc_is_not_an_upload_credential(webtest, publisher, upstream_key):
    upload(webtest, assertion(upstream_key), status=403)


@pytest.mark.parametrize(
    "first", [{}, {"token_format": "jwt"}], ids=["macaroon", "jwt"]
)
@pytest.mark.parametrize(
    "second", [{}, {"token_format": "jwt"}], ids=["macaroon", "jwt"]
)
def test_replay_protection_spans_token_formats(
    webtest, publisher, upstream_key, first, second
):
    upstream = assertion(upstream_key)
    webtest.post_json("/_/oidc/mint-token", {"token": upstream, **first}, status=200)
    response = webtest.post_json(
        "/_/oidc/mint-token", {"token": upstream, **second}, status=422
    )
    assert response.json["errors"][0]["code"] == "invalid-reuse-token"


def test_default_macaroon_flow_is_unchanged_when_jwt_enabled(
    webtest, publisher, upstream_key
):
    response = webtest.post_json(
        "/_/oidc/mint-token", {"token": assertion(upstream_key)}, status=200
    )
    credential = response.json["token"]
    assert credential.startswith("pypi-")
    upload(webtest, credential, scheme="Basic")
    webtest.post_json("/_/oidc/burn-token", {"token": credential}, status=202)
    upload(webtest, credential, scheme="Basic", version="3.0.1", status=403)


def test_pending_publisher_jwt_can_upload(webtest, db, upstream_key):
    PendingGitHubPublisherFactory(
        project_name="sampleproject",
        added_by=UserFactory(with_verified_primary_email=True),
        **_GITHUB,
    )
    credential = exchange(webtest, upstream_key)["token"]
    upload(webtest, credential)
    project = db.scalar(select(Project).where(Project.name == "sampleproject"))
    assert len(project.releases) == 1


def test_read_only_preserves_token_and_assertion(webtest, publisher, upstream_key, db):
    credential = exchange(webtest, upstream_key)["token"]
    assertion_body = {"token": assertion(upstream_key), "token_format": "jwt"}
    flag = db.get(AdminFlag, AdminFlagValue.READ_ONLY.value)
    flag.enabled = True
    db.flush()
    webtest.post_json("/_/oidc/burn-token", {"token": credential}, status=503)
    webtest.post_json("/_/oidc/mint-token", assertion_body, status=503)
    flag.enabled = False
    db.flush()
    upload(webtest, credential)
    webtest.post_json("/_/oidc/mint-token", assertion_body, status=200)


def test_burn_revokes_signed_body_after_publisher_deletion(
    webtest, db, publisher, upstream_key
):
    token = exchange(webtest, upstream_key)["token"]
    publisher.projects.clear()
    db.delete(publisher)
    db.flush()
    upload(webtest, token, status=403)
    for _ in range(2):
        response = webtest.post_json("/_/oidc/burn-token", {"token": token}, status=202)
        assert response.json == {"message": "Accepted", "errors": []}
    assert db.scalar(select(PublisherJWT.id)) is None


def test_publisher_upload_token_denied_on_api(webtest, publisher, upstream_key):
    credential = exchange(webtest, upstream_key)["token"]
    webtest.get(
        "/danger-api/echo",
        headers={
            "Authorization": f"Bearer {credential}",
            "Accept": "application/vnd.pypi.api-v0-danger+json",
        },
        status=403,
    )
    upload(webtest, credential)


@pytest.mark.parametrize("step", [-2, 300], ids=["before-issuance", "expired"])
def test_exchange_discards_credential_outside_its_window_after_signing(
    webtest, db, publisher, upstream_key, monkeypatch, step
):
    original = JWTKeys.encode
    with freeze_time(datetime.now(UTC)) as clock:

        def delayed_sign(keys, claims):
            signed = original(keys, claims)
            clock.move_to(datetime.fromtimestamp(claims["iat"] + step, UTC))
            return signed

        monkeypatch.setattr(JWTKeys, "encode", delayed_sign)
        with pytest.raises(RuntimeError, match="Signed upload credential exceeds"):
            exchange(webtest, upstream_key)
    assert db.scalar(select(PublisherJWT.id)) is None


def test_live_publisher_in_inactive_organization_keeps_billing_response(
    webtest, publisher, upstream_key
):
    token = exchange(webtest, upstream_key)["token"]
    OrganizationProjectFactory(
        project=publisher.projects[0], organization=OrganizationFactory(is_active=False)
    )
    result = upload(webtest, token, status=400)
    assert "Organization account owning this project is inactive" in result.status
