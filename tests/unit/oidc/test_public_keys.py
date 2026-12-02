# SPDX-License-Identifier: Apache-2.0

import base64

import pytest

from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from warehouse.oidc.public_keys import load_kms_key, load_verification_key


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()


@pytest.mark.parametrize(
    "form", [PublicFormat.SubjectPublicKeyInfo, PublicFormat.PKCS1]
)
def test_verification_key_envelopes(key, form):
    pem = key.public_bytes(Encoding.PEM, form).replace(b"\n", b"\r\n")
    assert load_verification_key(pem) == key


def test_pss_only_algorithm_rejected_at_both_boundaries(key):
    der = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    assert load_kms_key(der) == key
    generic = bytes.fromhex("300d06092a864886f70d0101010500")
    restricted = bytes.fromhex("300d06092a864886f70d01010a3000")
    assert der.count(generic) == 1
    pss = der.replace(generic, restricted)
    pem = (
        b"-----BEGIN PUBLIC KEY-----\n"
        + base64.encodebytes(pss)
        + b"-----END PUBLIC KEY-----\n"
    )
    with pytest.raises(ValueError, match="unrestricted RSA"):
        load_verification_key(pem)
    with pytest.raises(ValueError, match="unrestricted RSA"):
        load_kms_key(pss)


def test_non_rsa_rejected_at_both_boundaries():
    key = ec.generate_private_key(ec.SECP256R1()).public_key()
    with pytest.raises(ValueError, match="unrestricted RSA"):
        load_verification_key(
            key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        )
    with pytest.raises(ValueError, match="unrestricted RSA"):
        load_kms_key(key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))


def test_unknown_algorithm_identifier_is_private(key):
    der = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    rsa_oid = bytes.fromhex("06092a864886f70d010101")
    unknown = der.replace(rsa_oid, bytes.fromhex("06092a8648010101b03901"))
    with pytest.raises(ValueError, match=r"^Expected an unrestricted RSA ") as error:
        load_kms_key(unknown)
    assert error.value.__context__ is None


def test_surplus_encoded_key_data_is_rejected(key):
    der = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo) + b"extra"
    pem = (
        b"-----BEGIN PUBLIC KEY-----\n"
        + base64.encodebytes(der)
        + b"-----END PUBLIC KEY-----\n"
    )
    with pytest.raises(ValueError, match=r"public key encoding|unrestricted RSA"):
        load_verification_key(pem)
    with pytest.raises(ValueError, match=r"public key encoding|unrestricted RSA"):
        load_kms_key(der)


def test_reject_malformed_kms_types_and_tags():
    for value in (None, bytes.fromhex("1f87c44000")):
        with pytest.raises(
            ValueError, match=r"^Expected an unrestricted RSA "
        ) as error:
            load_kms_key(value)
        assert error.value.__context__ is None


@pytest.mark.parametrize(
    "malformed",
    [
        b"-----BEGIN PUBLIC KEY-----\nAQID\n-----END unexpected-label-----",
        b"-----BEGIN PUBLIC KEY-----\n-----END nested-----\n-----END PUBLIC KEY-----",
        b"-----BEGIN unexpected-label-----\nAQID\n-----END PUBLIC KEY-----",
    ],
)
def test_reject_unknown_armor_before_decoding(malformed):
    with pytest.raises(ValueError, match=r"^Invalid public key envelope$") as error:
        load_verification_key(malformed)
    assert error.value.__context__ is None
