# SPDX-License-Identifier: Apache-2.0

import re

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from OpenSSL import crypto

_PUBLIC_PEM = re.compile(
    rb"-----BEGIN (PUBLIC KEY|RSA PUBLIC KEY)-----[A-Za-z0-9+/=\s]++-----END \1-----"
)


def _load_rsa(format, data):
    # pyOpenSSL reports library/function/reason codes. It does not interpolate
    # an untrusted algorithm OID or ASN.1 tag into the decoder's exception.
    if isinstance(data, bytes):
        try:
            key = crypto.load_publickey(format, data)
        except crypto.Error:
            pass
        else:
            # Do this before conversion, which can normalize restricted RSA-PSS.
            if key.type() == crypto.TYPE_RSA:
                return key.to_cryptography_key()
    raise ValueError("Expected an unrestricted RSA public key")


def load_verification_key(pem):
    envelope = _PUBLIC_PEM.fullmatch(pem.strip())
    if envelope is None:
        raise ValueError("Invalid public key envelope")
    key = _load_rsa(crypto.FILETYPE_PEM, pem)
    form = (
        PublicFormat.PKCS1
        if envelope[1] == b"RSA PUBLIC KEY"
        else PublicFormat.SubjectPublicKeyInfo
    )
    if b"".join(pem.split()) != b"".join(key.public_bytes(Encoding.PEM, form).split()):
        raise ValueError("Invalid public key encoding")
    return key


def load_kms_key(der):
    key = _load_rsa(crypto.FILETYPE_ASN1, der)
    if der != key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo):
        raise ValueError("Expected an unrestricted RSA SubjectPublicKeyInfo from KMS")
    return key
