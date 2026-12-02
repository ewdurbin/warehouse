# SPDX-License-Identifier: Apache-2.0

import base64
import hashlib
import os
import time

from pathlib import Path
from uuid import uuid4

import jwt
import pytest

from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select

from tests.common.constants import DUMMY_GITHUB_OIDC_JWT
from tests.common.db.accounts import UserFactory
from tests.common.db.oidc import PendingGitHubPublisherFactory
from tests.conftest import _make_webtest, get_app_config
from warehouse.macaroons import caveats
from warehouse.macaroons.services import deserialize_raw_macaroon
from warehouse.oidc.models import PendingGitHubPublisher
from warehouse.oidc.services import OIDCPublisherService
from warehouse.packaging.models import Project

_ASSET = Path(__file__).parents[1] / "_fixtures/sampleproject-3.0.0.tar.gz"


@pytest.fixture(scope="module")
def provider_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def webtest(database, tm, provider_key, mocker, tmp_path):
    # Replace only provider key discovery. Keep signature and Redis replay checks.
    mocker.patch.object(
        OIDCPublisherService, "_get_key", return_value=provider_key.public_key()
    )
    cache_url = os.environ.get("TRIAL_REDIS_URL", "redis://cache:6379/14")
    settings = {
        "oidc.backend": "warehouse.oidc.services.OIDCPublisherService",
        "oidc.jwk_cache_url": cache_url,
        "db_results_cache.url": cache_url,
        "sessions.url": cache_url,
        "warehouse.db_create_session": lambda r: r.environ["warehouse.db_session"],
        "files.path": str(tmp_path / "files"),
        "archive_files.path": str(tmp_path / "archive"),
    }
    yield from _make_webtest(get_app_config(database, settings), tm)


@pytest.fixture
def pending(webtest):
    return PendingGitHubPublisherFactory(
        project_name="sampleproject",
        added_by=UserFactory(with_verified_primary_email=True),
        repository_name="bar",
        repository_owner="foo",
        repository_owner_id="123",
        workflow_filename="example.yml",
        environment="fake",
    )


@pytest.fixture
def assertion(provider_key):
    claims = jwt.decode(DUMMY_GITHUB_OIDC_JWT, options={"verify_signature": False})
    now = int(time.time())
    claims.update(jti=str(uuid4()), iat=now, nbf=now, exp=now + 300)
    return jwt.encode(claims, provider_key, algorithm="RS256", headers={"kid": "local"})


@pytest.mark.usefixtures("_enable_all_oidc_providers")
def test_disabled_jwt_preserves_pending_publisher_and_assertion(
    webtest, pending, assertion
):
    db = webtest.extra_environ["warehouse.db_session"]
    project = select(Project.id).where(Project.name == pending.project_name)
    payload = {"token": assertion}
    disabled_status = webtest.post_json(
        "/_/oidc/mint-token", {**payload, "token_format": "jwt"}, expect_errors=True
    ).status_int
    assert disabled_status == 422
    assert db.scalar(project) is None
    assert db.scalar(select(PendingGitHubPublisher.id)) == pending.id

    # The exact same assertion can reify the publisher once using the default format.
    result = webtest.post_json("/_/oidc/mint-token", payload, status=200).json
    assert result["token"].startswith("pypi-")
    assert db.scalar(project) is not None
    assert db.scalar(select(PendingGitHubPublisher.id)) is None
    replay = webtest.post_json("/_/oidc/mint-token", payload, expect_errors=True)
    status = replay.status_int
    assert status == 422
    assert replay.json["errors"][0]["code"] == "invalid-reuse-token"


@pytest.mark.usefixtures("_enable_all_oidc_providers", "pending")
@pytest.mark.parametrize("scheme", ["Basic", "Token", "Bearer"])
def test_default_macaroon_upload(webtest, assertion, scheme):
    result = webtest.post_json(
        "/_/oidc/mint-token", {"token": assertion}, status=200
    ).json
    assert result["success"] is True
    serialized = result["token"]
    macaroon = deserialize_raw_macaroon(serialized)
    embedded = [caveats.deserialize(c.caveat_id_bytes) for c in macaroon.caveats]
    (window,) = [c for c in embedded if isinstance(c, caveats.Expiration)]
    assert window.expires_at - window.not_before == 900
    assert window.expires_at == result["expires"]
    credentials = serialized
    if scheme == "Basic":
        credentials = base64.b64encode(f"__token__:{serialized}".encode()).decode()
    content = _ASSET.read_bytes()
    webtest.post(
        "/legacy/?:action=file_upload",
        headers={"Authorization": f"{scheme} {credentials}"},
        params={
            "name": "sampleproject",
            "version": "3.0.0",
            "metadata_version": "2.1",
            "filetype": "sdist",
            "sha256_digest": hashlib.sha256(content).hexdigest(),
        },
        upload_files=[("content", _ASSET.name, content)],
        status=200,
    )
