# SPDX-License-Identifier: Apache-2.0

from pyramid.authorization import ACLHelper
from pyramid.interfaces import ISecurityPolicy
from pyramid.request import RequestLocalCache
from zope.interface import implementer

from warehouse.accounts.interfaces import IUserService
from warehouse.accounts.utils import UserContext
from warehouse.cache.http import add_vary_callback
from warehouse.errors import WarehouseDenied
from warehouse.macaroons import InvalidMacaroonError
from warehouse.macaroons.interfaces import IMacaroonService
from warehouse.metrics.interfaces import IMetricsService
from warehouse.oidc.utils import PublisherTokenContext, UploadIdentity
from warehouse.predicates import auth_methods_for_route
from warehouse.utils.security_policy import (
    AuthenticationMethod,
    decode_basic_credentials,
    permission_allowed_by_authentication_method,
    principals_for,
)


def _extract_basic_macaroon(auth):
    """
    A helper function for extracting a macaroon from a
    HTTP Basic Authentication-style header.

    Returns None if the header doesn't contain a structurally
    valid macaroon, or the candidate (not yet verified) macaroon
    in a serialized form.
    """
    credentials = decode_basic_credentials(auth, validate=True)
    if credentials is None or credentials[0] != b"__token__":
        return None
    # Preserve Unicode whitespace around a valid ASCII macaroon. Invalid UTF-8
    # must deny without a codec exception retaining the entire password buffer.
    token = credentials[1].decode("utf-8", errors="replace").strip()
    return token if token.isascii() else None


@RequestLocalCache()
def _extract_http_macaroon(request):
    """
    A helper function for the extraction of HTTP Macaroon from a given request.
    Returns either a None if no macaroon could be found, or the string
    that represents our serialized macaroon.

    Cached per request: both ``identity`` and ``permits`` need the token, and
    the auth-method metric should count each request once.
    """
    authorization = request.headers.get("Authorization")
    if not authorization or "," in authorization:
        return None

    try:
        auth_method, auth = authorization.split(" ", 1)
    except ValueError:
        return None

    auth_method = auth_method.lower()

    metrics = request.find_service(IMetricsService, context=None)
    label = auth_method if auth_method in {"basic", "token", "bearer"} else "other"
    metrics.increment("warehouse.macaroon.auth_method", tags=[f"method:{label}"])

    if auth_method == "basic":
        return _extract_basic_macaroon(auth)
    if auth_method in ["token", "bearer"]:
        return auth

    return None


@implementer(ISecurityPolicy)
class MacaroonSecurityPolicy:
    def __init__(self):
        self._acl = ACLHelper()

    def identity(self, request):
        # If we're calling into this API on a request, then we want to register
        # a callback which will ensure that the response varies based on the
        # Authorization header.
        request.add_response_callback(add_vary_callback("Authorization"))
        request.authentication_method = AuthenticationMethod.MACAROON

        # A route must be matched
        if not request.matched_route:
            return None

        # A compact Bearer credential goes through the Warehouse upload profile.
        # Never retry a failed JWT as another kind of credential.
        scheme, _, credential = request.headers.get("Authorization", "").partition(" ")
        if scheme.lower() == "bearer" and credential.count(".") == 2:
            from warehouse.oidc import upload_jwt  # noqa: PLC0415

            return upload_jwt.identity(request, credential.lstrip(" "))

        # Honor explicit auth_methods declarations on the route.
        allowed = auth_methods_for_route(request.matched_route)
        if allowed is not None and AuthenticationMethod.MACAROON not in allowed:
            return None

        # We need to extract our Macaroon from the request.
        macaroon = _extract_http_macaroon(request)
        if macaroon is None:
            return None

        # Check to see if our Macaroon exists in the database, and if so
        # fetch the user that is associated with it.
        macaroon_service = request.find_service(IMacaroonService, context=None)

        try:
            dm = macaroon_service.verify_signature_only(macaroon)
            oidc_claims = (
                dm.additional.get("oidc")
                if dm.oidc_publisher and dm.additional
                else None
            )
        except InvalidMacaroonError:
            return None

        login_service = request.find_service(IUserService, context=None)

        # Every Macaroon is either associated with a user or an OIDC publisher.
        if dm.user is not None:
            is_disabled, _ = login_service.is_disabled(dm.user.id)
            if is_disabled:
                return None
            return UserContext(dm.user, dm)

        return PublisherTokenContext(dm.oidc_publisher, oidc_claims)

    def remember(self, request, userid, **kw):
        # This is a NO-OP because our Macaroon header policy doesn't allow
        # the ability for authentication to "remember" the user id. This
        # assumes it has been configured in clients somewhere out of band.
        return []

    def forget(self, request, **kw):
        # This is a NO-OP because our Macaroon header policy doesn't allow
        # the ability for authentication to "forget" the user id. This
        # assumes it has been configured in clients somewhere out of band.
        return []

    def authenticated_userid(self, request):
        # Handled by MultiSecurityPolicy
        raise NotImplementedError

    def permits(self, request, context, permission):
        if isinstance(request.identity, UploadIdentity):
            from warehouse.oidc import upload_jwt  # noqa: PLC0415

            return upload_jwt.permits(request, context, permission)

        # Cached from ``identity``, so this is the same token that produced the
        # identity we are now authorizing.
        macaroon = _extract_http_macaroon(request)

        # It should not be possible to *not* have a macaroon at this point, because we
        # can't call this function without an identity that came from a macaroon
        assert isinstance(macaroon, str), "no valid macaroon"

        if not permission_allowed_by_authentication_method(
            permission, AuthenticationMethod.MACAROON
        ):
            return WarehouseDenied(
                f"API tokens are not valid for permission: {permission}!",
                reason="invalid_permission",
            )

        # Check if our macaroon itself is valid. This does not actually check if the
        # identity bound to that macaroon has permission to do what it's trying to do
        # but rather that the caveats embedded into the macaroon are valid for the given
        # request, context, and permission.
        macaroon_service = request.find_service(IMacaroonService, context=None)
        try:
            macaroon_service.verify(macaroon, request, context, permission)
        except InvalidMacaroonError as exc:
            return WarehouseDenied(
                f"Invalid API Token: {exc}", reason="invalid_api_token"
            )

        # The macaroon is valid, so we can actually see if request.identity is
        # authorized now or not.
        # NOTE: These parameters are in a different order than the signature of this
        #       method.
        return self._acl.permits(context, principals_for(request.identity), permission)
