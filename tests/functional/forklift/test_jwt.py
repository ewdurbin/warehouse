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
from uuid import uuid7

import jwt
import pytest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from jwt.utils import base64url_encode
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
from warehouse.jwt.models import IssuedJWT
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


@pytest.fixture(scope="module")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def webtest(database, tm, signing_key, upstream_key, mocker, tmp_path):
    # Exercise the production signer and its binding of the configured alias to
    # the returned key ARN. Only the KMS transport is local.
    key_arn = (
        "arn:aws:kms:us-east-1:000000000000:key/00000000-0000-4000-8000-000000000001"
    )
    public_key = signing_key.public_key()
    spki = serialization.PublicFormat.SubjectPublicKeyInfo
    algorithm = "RSASSA_PKCS1_V1_5_SHA_256"

    def get_public_key(*, KeyId):  # noqa: N803 - KMS field name
        assert KeyId == "alias/warehouse-trial"
        return {
            "KeyId": key_arn,
            "PublicKey": public_key.public_bytes(serialization.Encoding.DER, spki),
            "KeyUsage": "SIGN_VERIFY",
            "SigningAlgorithms": [algorithm],
        }

    def sign(*, KeyId, Message, MessageType, SigningAlgorithm):  # noqa: N803
        assert (KeyId, MessageType, SigningAlgorithm) == (key_arn, "DIGEST", algorithm)
        signature = signing_key.sign(
            Message, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256())
        )
        return {"KeyId": key_arn, "SigningAlgorithm": algorithm, "Signature": signature}

    def local_client(service_name, **kwargs):
        assert service_name == "kms"
        return SimpleNamespace(
            meta=SimpleNamespace(region_name="us-east-1", partition="aws"),
            get_public_key=get_public_key,
            sign=sign,
        )

    session = mocker.patch("boto3.session.Session", autospec=True)
    session.return_value.client.side_effect = local_client
    mocker.patch.object(
        OIDCPublisherService, "_get_key", return_value=upstream_key.public_key()
    )
    redis_url = os.getenv("WAREHOUSE_TEST_REDIS_URL", "redis://cache:6379/15")
    settings = {
        "warehouse.jwt.issuer": "https://warehouse.example",
        "warehouse.jwt.upload_audience": "https://warehouse.example/upload",
        "warehouse.jwt.signing_key_id": "current",
        "warehouse.jwt.kms_key_id": "alias/warehouse-trial",
        "warehouse.jwt.verification_keys": {
            "current": public_key.public_bytes(
                serialization.Encoding.PEM, spki
            ).decode()
        },
        "oidc.backend": "warehouse.oidc.services.OIDCPublisherService",
        "warehouse.db_create_session": lambda r: r.environ["warehouse.db_session"],
        "oidc.jwk_cache_url": redis_url,
        "sessions.url": redis_url,
        "db_results_cache.url": redis_url,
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
    webtest, upstream_key, signing_key, factory, data, template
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
    claims = jwt.decode(
        credential,
        signing_key.public_key(),
        algorithms=["RS256"],
        issuer="https://warehouse.example",
        audience="https://warehouse.example/upload",
    )
    assert response["success"] is True
    assert claims["exp"] == response["expires"]
    assert 0 < claims["exp"] - claims["iat"] <= 300
    assert claims["sub"] == str(publisher.id)
    upstream_claims = jwt.decode(template, options={"verify_signature": False})
    upload(webtest, credential)
    file = project.releases[0].files[0]
    for event in (
        project.events.where(Project.Event.tag == EventTag.Project.ReleaseAdd).one(),
        file.events.where(File.Event.tag == EventTag.File.FileAdd).one(),
    ):
        assert event.additional["uploaded_via_trusted_publisher"] is True
        assert event.additional["publisher_url"] == publisher.publisher_url(
            upstream_claims
        )
    webtest.post_json("/_/oidc/burn-token", {"token": credential}, status=202)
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
    "first_format", [{}, {"token_format": "jwt"}], ids=["macaroon", "jwt"]
)
def test_replay_protection_spans_token_formats(
    webtest, publisher, upstream_key, first_format
):
    upstream = assertion(upstream_key)
    webtest.post_json(
        "/_/oidc/mint-token", {"token": upstream, **first_format}, status=200
    )
    for payload in ({"token": upstream}, {"token": upstream, "token_format": "jwt"}):
        response = webtest.post_json("/_/oidc/mint-token", payload, status=422)
        assert response.json["errors"][0]["code"] == "invalid-reuse-token"


@pytest.mark.parametrize("scheme", ["Basic", "Token", "Bearer"])
def test_default_macaroon_flow_is_unchanged_when_jwt_enabled(
    webtest, publisher, upstream_key, scheme
):
    response = webtest.post_json(
        "/_/oidc/mint-token", {"token": assertion(upstream_key)}, status=200
    )
    credential = response.json["token"]
    assert credential.startswith("pypi-")
    upload(webtest, credential, scheme=scheme)
    webtest.post_json("/_/oidc/burn-token", {"token": credential}, status=202)
    upload(webtest, credential, scheme=scheme, version="3.0.1", status=403)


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


def test_burn_only_authenticates_the_body_token(webtest, publisher, upstream_key):
    first = exchange(webtest, upstream_key)["token"]
    sibling = exchange(webtest, upstream_key)["token"]
    # A different valid bearer must not change which credential gets burned.
    headers = {"Authorization": f"Bearer {sibling}"}
    for body in ({"token": first}, {"token": first}, {"token": "malformed"}):
        response = webtest.post_json(
            "/_/oidc/burn-token", body, headers=headers, status=202
        )
        assert response.json == {"message": "Accepted", "errors": []}

    upload(webtest, first, status=403)
    upload(webtest, sibling)


def test_read_only_registry_neither_consumes_nor_revokes(
    webtest, db, publisher, upstream_key
):
    credential = exchange(webtest, upstream_key)["token"]
    payload = {"token_format": "jwt", "token": assertion(upstream_key)}
    flag = db.get(AdminFlag, AdminFlagValue.READ_ONLY.value)
    flag.enabled = True
    db.flush()

    webtest.post_json("/_/oidc/mint-token", payload, status=503)
    for token in (credential, "not.a.jwt"):
        webtest.post_json("/_/oidc/burn-token", {"token": token}, status=503)

    flag.enabled = False
    db.flush()
    webtest.post_json("/_/oidc/mint-token", payload, status=200)
    upload(webtest, credential)
    webtest.post_json("/_/oidc/burn-token", {"token": credential}, status=202)
    upload(webtest, credential, version="3.0.1", status=403)


def test_doomed_transaction_cannot_acknowledge_burn(
    webtest, tm, publisher, upstream_key
):
    credential = exchange(webtest, upstream_key)["token"]
    tm.doom()
    webtest.post_json("/_/oidc/burn-token", {"token": credential}, status=503)


@pytest.mark.parametrize(
    ("header_codec", "payload_codec"),
    [
        ("utf-16", "utf-8"),
        ("utf-32", "utf-8"),
        ("utf-8", "utf-16"),
        ("utf-8", "utf-32"),
    ],
)
def test_non_utf8_jws_cannot_burn(
    webtest, publisher, upstream_key, signing_key, header_codec, payload_codec
):
    token = exchange(webtest, upstream_key)["token"]
    header = jwt.get_unverified_header(token)
    claims = jwt.decode(token, options={"verify_signature": False})
    signed = b".".join(
        base64url_encode(json.dumps(value).encode(codec))
        for value, codec in ((header, header_codec), (claims, payload_codec))
    )
    signature = signing_key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    malformed = (signed + b"." + base64url_encode(signature)).decode()
    webtest.post_json("/_/oidc/burn-token", {"token": malformed}, status=202)
    upload(webtest, token)


def test_deleted_publisher_cannot_upload_but_can_burn(
    webtest, db, publisher, upstream_key
):
    token = exchange(webtest, upstream_key)["token"]
    token_id = db.scalars(select(IssuedJWT.id)).one()
    db.delete(publisher)
    db.flush()
    upload(webtest, token, status=403)
    webtest.post_json("/_/oidc/burn-token", {"token": token}, status=202)
    assert db.scalar(select(IssuedJWT.id).where(IssuedJWT.id == token_id)) is None


def test_late_replay_dooms_pending_publisher_reification(
    webtest, tm, upstream_key, monkeypatch
):
    PendingGitHubPublisherFactory(
        project_name="sampleproject",
        added_by=UserFactory(with_verified_primary_email=True),
        **_GITHUB,
    )
    monkeypatch.setattr(
        OIDCPublisherService, "store_jwt_identifier", lambda *args, **kwargs: False
    )
    response = webtest.post_json(
        "/_/oidc/mint-token",
        {"token": assertion(upstream_key), "token_format": "jwt"},
        status=422,
    )
    assert response.json["errors"][0]["code"] == "invalid-reuse-token"
    assert tm.isDoomed()


def test_inactive_organization_preserves_upload_response(
    webtest, publisher, upstream_key
):
    project = publisher.projects[0]
    OrganizationProjectFactory(
        project=project, organization=OrganizationFactory(is_active=False)
    )
    token = exchange(webtest, upstream_key)["token"]
    response = upload(webtest, token, status=400)
    assert "Organization account owning this project is inactive." in response.text


def test_ambiguous_format_and_burn_do_not_consume_credentials(
    webtest, upstream_key, publisher
):
    token = assertion(upstream_key)
    body = '{"token":"' + token + '","token_format":"jwt","token_format":"macaroon"}'
    webtest.post(
        "/_/oidc/mint-token", body, content_type="application/json", status=422
    )
    issued = webtest.post_json(
        "/_/oidc/mint-token", {"token": token, "token_format": "jwt"}
    ).json["token"]
    ambiguous = '{"token":"invalid","token":"' + issued + '"}'
    webtest.post(
        "/_/oidc/burn-token", ambiguous, content_type="application/json", status=202
    )
    upload(webtest, issued)


def test_project_qualified_upload_grants(webtest, signing_key, upstream_key, publisher):
    original = exchange(webtest, upstream_key)["token"]
    claims = jwt.decode(original, options={"verify_signature": False})
    headers = jwt.get_unverified_header(original)
    action = claims["authorization_details"][0]

    def restricted(*details):
        return jwt.encode(
            {**claims, "authorization_details": list(details)},
            signing_key,
            algorithm="RS256",
            headers=headers,
        )

    match = {**action, "identifier": f"project:{publisher.projects[0].id}"}
    miss = {**action, "identifier": f"project:{uuid7()}"}
    upload(webtest, restricted(miss), status=403)
    upload(webtest, restricted(miss, match), status=200)
    webtest.post_json("/_/oidc/burn-token", {"token": restricted(match)}, status=202)
    upload(webtest, original, version="3.0.1", status=403)
