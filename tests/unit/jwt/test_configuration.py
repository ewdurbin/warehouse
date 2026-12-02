# SPDX-License-Identifier: Apache-2.0

import json

import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from pyramid.exceptions import ConfigurationError

from tests.conftest import get_app_config
from warehouse.jwt import KMSJWTSignerService, includeme
from warehouse.jwt.interfaces import IUploadJWTService


@pytest.fixture
def settings():
    public_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048
    ).public_key()
    return {
        "warehouse.jwt.verification_keys": {
            "local": public_key.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ).decode()
        },
        "warehouse.jwt.issuer": "https://issuer.example.invalid",
        "warehouse.jwt.upload_audience": "upload",
    }


@pytest.mark.parametrize("disabled", [True, False], ids=["disabled", "verify-only"])
def test_no_signer_without_signing_settings(settings, disabled, mocker):
    signer = mocker.patch.object(KMSJWTSignerService, "from_settings")
    config = mocker.Mock()
    config.registry.settings = {} if disabled else settings
    includeme(config)
    factory = next(
        args[0]
        for args, _ in config.register_service_factory.call_args_list
        if args[1] is IUploadJWTService
    )
    service = factory(None, mocker.Mock())
    assert not service.enabled
    assert (service.verifier is None) == disabled
    with pytest.raises(RuntimeError, match="issuance is disabled"):
        service.issue(None, {})
    service.registry.register.assert_not_called()
    signer.assert_not_called()


@pytest.mark.parametrize(
    "misconfiguration",
    [
        {"warehouse.jwt.verification_keys": {}},
        {"warehouse.jwt.verification_keys": {"local": 1}},
        {"warehouse.jwt.verification_keys": {"local": "retiring\ud800"}},
        {"warehouse.jwt.signing_key_id": "unknown"},
        {"warehouse.jwt.kms_key_id": "alias/local"},
        {"warehouse.jwt.upload_audience": None},
        {"warehouse.oidc.audience": "upload"},
        {"warehouse.jwt.issuer": None},
    ],
)
def test_invalid_configuration_rejected(settings, misconfiguration, mocker):
    config = mocker.Mock()
    config.registry.settings = settings | misconfiguration
    session = mocker.patch("boto3.session.Session")
    with pytest.raises(ConfigurationError):
        includeme(config)
    session.assert_not_called()


@pytest.mark.parametrize(
    "setting", ["warehouse.jwt.issuer", "warehouse.jwt.upload_audience"]
)
def test_verifier_configuration_requires_keys(setting, mocker):
    config = mocker.Mock()
    config.registry.settings = {setting: "warehouse.local"}
    with pytest.raises(ConfigurationError, match="public keys"):
        includeme(config)


def test_signing_without_verification_material(mocker):
    config = mocker.Mock()
    config.registry.settings = {"warehouse.jwt.signing_key_id": "local"}
    with pytest.raises(
        ConfigurationError, match="requires configured verification keys"
    ):
        includeme(config)


def test_verify_only_startup_loads_both_rotation_keys(settings, database, monkeypatch):
    keys = settings.pop("warehouse.jwt.verification_keys")
    next_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    keys["next"] = (
        next_key.public_key()
        .public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        .decode()
    )
    monkeypatch.setenv("JWT_VERIFICATION_KEYS", json.dumps(keys))
    config = get_app_config(database, settings)
    assert config.registry.settings["warehouse.jwt.verification_keys"] == keys


def test_multiple_pem_blocks_under_one_id(settings, mocker):
    keys = settings["warehouse.jwt.verification_keys"]
    first = keys["local"]
    second = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        .public_key()
        .public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        .decode()
    )
    config = mocker.Mock()
    config.registry.settings = settings
    for material in (first + second, second + first):
        keys["local"] = material
        with pytest.raises(ConfigurationError, match="one PEM public key"):
            includeme(config)


@pytest.mark.parametrize("field", ["issuer", "upload_audience", "kid"])
def test_reject_surrogates_in_wire_labels(settings, mocker, field):
    alias = "label-\ud83d\udc0d"
    if field == "kid":
        keys = settings["warehouse.jwt.verification_keys"]
        keys[alias] = next(iter(keys.values()))
    else:
        settings[f"warehouse.jwt.{field}"] = alias
    config = mocker.Mock()
    config.registry.settings = settings
    with pytest.raises(ConfigurationError, match="Unicode scalar"):
        includeme(config)
