# SPDX-License-Identifier: Apache-2.0

from zope.interface import Attribute, Interface


class IJWTRegistry(Interface):
    def register(expires_at, *, publisher_id, additional):
        """Reserve a fresh JTI within the request transaction."""

    def get_active(jti, publisher_id):
        """Read the unexpired row for this token and publisher, or None."""

    def revoke(jti, publisher_id):
        """Remove the unexpired row for this token and publisher atomically."""


class IUploadJWTService(Interface):
    enabled = Attribute("Whether this deployment can issue upload tokens")

    def issue(publisher, claims):
        """Issue a publisher upload credential, returning the token and expiry."""

    def verify(token):
        """Authenticate the signed upload profile independently of live state."""
