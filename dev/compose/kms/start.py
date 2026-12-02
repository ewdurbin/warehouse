# SPDX-License-Identifier: Apache-2.0
"""Configure the development web process with keys held by the local KMS."""

import json
import os
import sys

import boto3

from cryptography.hazmat.primitives import serialization

ENDPOINT = "http://kms:8080"
KEY_IDS = ("local-1", "local-2")


def public_key(kms, kid):
    alias = f"alias/{kid}"
    try:
        result = kms.get_public_key(KeyId=alias)
    except kms.exceptions.NotFoundException:
        key = kms.create_key(KeySpec="RSA_2048", KeyUsage="SIGN_VERIFY")
        kms.create_alias(AliasName=alias, TargetKeyId=key["KeyMetadata"]["KeyId"])
        result = kms.get_public_key(KeyId=alias)

    return (
        serialization.load_der_public_key(result["PublicKey"])
        .public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        .decode("ascii")
    )


def main():
    if (
        os.environ.get("WAREHOUSE_ENV") != "development"
        or os.environ.get("AWS_ENDPOINT_URL_KMS") != ENDPOINT
    ):
        sys.exit("Local JWT signing requires development mode and the Compose KMS.")
    kid = os.environ["JWT_SIGNING_KEY_ID"]
    if kid not in KEY_IDS:
        sys.exit("LOCAL_JWT_KEY must be local-1 or local-2.")

    kms = boto3.client("kms", region_name="us-east-1", endpoint_url=ENDPOINT)
    keys = {name: public_key(kms, name) for name in KEY_IDS}
    os.environ["JWT_VERIFICATION_KEYS"] = json.dumps(keys)
    os.environ["JWT_KMS_KEY_ID"] = f"alias/{kid}"
    os.execvp(sys.argv[1], sys.argv[1:])  # noqa: S606 -- Compose supplies the command


if __name__ == "__main__":
    main()
