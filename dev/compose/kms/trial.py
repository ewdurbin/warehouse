# SPDX-License-Identifier: Apache-2.0
"""Exercise the local Trusted Publisher JWT trial on sampleproject."""

import hashlib
import os
import time

from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import jwt
import requests

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

import warehouse.packaging.models as packaging

from warehouse.oidc.models.google import GooglePublisher


@contextmanager
def temporary_publisher():
    url = "postgresql+psycopg://postgres@db/warehouse"
    if os.environ.get("DATABASE_URL") != url:
        raise SystemExit("Use the example Compose database for this trial.")

    sub = uuid4().hex
    email = f"{sub}@warehouse-local.iam.gserviceaccount.com"
    with Session(create_engine(url)) as db:
        project = db.scalar(
            select(packaging.Project).where(packaging.Project.name == "sampleproject")
        )
        if project is None:
            raise SystemExit("The example database must contain sampleproject.")
        publisher = GooglePublisher(email=email, sub=sub)
        project.oidc_publishers.append(publisher)
        db.commit()
        try:
            yield email, sub
        finally:
            db.delete(publisher)
            db.commit()


def main():
    if (
        os.environ.get("WAREHOUSE_ENV") != "development"
        or os.environ.get("OIDC_AUDIENCE") != "pypi-local"
        or os.environ.get("OIDC_BACKEND")
        != "warehouse.oidc.services.NullOIDCPublisherService"
    ):
        raise SystemExit("Run this inside the JWT development web container.")

    with temporary_publisher() as (email, sub):
        exercise_upload(email, sub)


def exercise_upload(email, sub):
    # Only the development NullOIDCPublisherService accepts this assertion.
    now = int(time.time())
    assertion = jwt.encode(
        {
            "iss": "https://accounts.google.com",
            "aud": "pypi-local",
            "email": email,
            "email_verified": True,
            "sub": sub,
            "iat": now,
            "exp": now + 60,
        },
        key=None,
        algorithm="none",
    )
    artifact = Path("tests/functional/_fixtures/sampleproject-3.0.0.tar.gz")
    content = artifact.read_bytes()
    with requests.Session() as client:
        client.trust_env = False

        def post(path, expected, **kwargs):
            response = client.post(
                f"http://127.0.0.1:8000{path}",
                timeout=30,
                allow_redirects=False,
                **kwargs,
            )
            if response.status_code != expected:
                raise SystemExit(
                    f"{path} returned {response.status_code}, expected {expected}"
                )
            print(f"{path} returned {expected}")
            return response

        grant = post(
            "/_/oidc/mint-token", 200, json={"token": assertion, "token_format": "jwt"}
        ).json()["token"]
        upload = {
            "headers": {"Authorization": f"Bearer {grant}"},
            "data": {
                ":action": "file_upload",
                "name": "sampleproject",
                "version": "3.0.0",
                "metadata_version": "2.1",
                "filetype": "sdist",
                "sha256_digest": hashlib.sha256(content).hexdigest(),
            },
            "files": {"content": (artifact.name, content)},
        }
        try:
            print("Signing key", jwt.get_unverified_header(grant)["kid"])
            post("/legacy/", 200, **upload)
        finally:
            post("/_/oidc/burn-token", 202, json={"token": grant})
        post("/legacy/", 403, **upload)


if __name__ == "__main__":
    main()
