# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
import secrets
import typing
import warnings

import jwt
import redis
import requests
import sentry_sdk

from redis.exceptions import ResponseError
from zope.interface import implementer

from warehouse.metrics.interfaces import IMetricsService
from warehouse.oidc.errors import InvalidPublisherError
from warehouse.oidc.interfaces import IOIDCPublisherService, SignedClaims
from warehouse.oidc.models import OIDCPublisher, PendingOIDCPublisher
from warehouse.oidc.utils import OIDC_PUBLISHER_CLASSES, find_publisher_by_issuer
from warehouse.utils.exceptions import InsecureOIDCPublisherWarning

# Maximum clock-skew tolerance (in seconds) applied when verifying JWT expiration.
# PyJWT will accept tokens up to this many seconds past their ``exp`` claim.
# This value is shared with ``store_jwt_identifier`` so the Redis anti-replay
# key always outlives the window in which the token is accepted.
_JWT_LEEWAY = 30

if typing.TYPE_CHECKING:
    from pyramid.request import Request
    from sqlalchemy.orm import Session

    from warehouse.packaging import Project


def _provider_document(url: str) -> dict | None:
    """Fetch discovery metadata over HTTPS, including on every redirect."""
    with requests.Session() as client:
        del client.adapters["http://"]
        try:
            response = client.get(url, timeout=5)
            if response.ok:
                document = response.json()
                if isinstance(document, dict):
                    return document
        except requests.RequestException:
            pass
    return None


def _provider_verification_keys(entries: list) -> dict[str, dict]:
    """Cache public material only, with a single eligible RSA key per kid."""
    keys: dict[str, dict | None] = {}
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(kid := entry.get("kid"), str):
            continue
        if (
            entry.get("kty") != "RSA"
            or entry.get("alg", "RS256") != "RS256"
            or entry.get("use", "sig") != "sig"
            or entry.keys() & {"d", "p", "q", "dp", "dq", "qi", "oth"}
        ):
            continue

        # Both declarations, when present, must permit signature verification.
        ops = entry.get("key_ops", ["verify"])
        if (
            not isinstance(ops, list)
            or not all(isinstance(op, str) for op in ops)
            or "verify" not in ops
            or len(ops) != len(set(ops))
            or ("use" in entry and set(ops) - {"sign", "verify"})
        ):
            continue
        if not all(isinstance(entry.get(name), str) for name in ("n", "e")):
            continue

        try:
            public = jwt.algorithms.RSAAlgorithm.from_jwk(
                {"kty": "RSA", "n": entry["n"], "e": entry["e"]}
            )
        except ValueError, jwt.InvalidKeyError, OverflowError:
            continue
        # Canonical RSA numbers also let two descriptions of the same key
        # coexist. A second distinct key makes this ID ambiguous for the set.
        key = jwt.algorithms.RSAAlgorithm.to_jwk(public, as_dict=True)
        key["kid"] = kid
        keys[kid] = key if keys.get(kid, key) == key else None
    return {kid: key for kid, key in keys.items() if key is not None}


@implementer(IOIDCPublisherService)
class OIDCPublisherService:
    def __init__(
        self,
        session: Session,
        publisher: str,
        issuer_url: str,
        audience: str,
        cache_url: str,
        metrics: IMetricsService,
    ):
        self.db = session
        self.publisher = publisher
        self.issuer_url = issuer_url
        self.audience = audience
        self.cache_url = cache_url
        self.metrics = metrics

    def _store_keyset(self, issuer_url: str, keys: dict) -> None:
        """
        Store the given keyset for the given **issuer**, setting the timeout key
        in the process.
        """
        _publisher_jwk_key = f"/warehouse/oidc/rs256-keys/{issuer_url}"
        _publisher_timeout_key = f"/warehouse/oidc/rs256-cooldown/{issuer_url}"

        with redis.StrictRedis.from_url(self.cache_url) as r:
            r.set(_publisher_jwk_key, json.dumps(keys))
            r.setex(_publisher_timeout_key, 60, "placeholder")

    def _get_keyset(self, issuer_url: str) -> tuple[dict[str, dict], bool]:
        """
        Return the cached keyset for the given issuer, or an empty
        keyset if no keys are currently cached.
        """
        _publisher_jwk_key = f"/warehouse/oidc/rs256-keys/{issuer_url}"
        _publisher_timeout_key = f"/warehouse/oidc/rs256-cooldown/{issuer_url}"

        with redis.StrictRedis.from_url(self.cache_url) as r:
            keys = r.get(_publisher_jwk_key)
            timeout = bool(r.exists(_publisher_timeout_key))
            if keys is not None:
                return json.loads(keys), timeout
            return {}, timeout

    def _refresh_keyset(self, issuer_url: str) -> dict[str, dict]:
        """
        Attempt to refresh the keyset from the OIDC issuer, assuming no
        timeout is in effect.

        Returns the refreshed keyset, or the cached keyset if a timeout is
        in effect.

        Returns the cached keyset on any publisher access or format errors.
        """

        # Fast path: we're in a cooldown from a previous refresh.
        keys, timeout = self._get_keyset(issuer_url=issuer_url)
        if timeout:
            self.metrics.increment(
                "warehouse.oidc.refresh_keyset.timeout",
                tags=[f"publisher:{self.publisher}", f"issuer_url:{issuer_url}"],
            )
            return keys

        oidc_url = f"{issuer_url}/.well-known/openid-configuration"

        oidc_conf = _provider_document(oidc_url)
        if oidc_conf is None:
            sentry_sdk.capture_message(
                f"OIDC publisher {self.publisher} failed to return configuration"
            )
            return keys
        if oidc_conf.get("issuer") != issuer_url:
            sentry_sdk.capture_message("OIDC discovery issuer mismatch")
            return keys
        jwks_url = oidc_conf.get("jwks_uri")
        if not isinstance(jwks_url, str):
            sentry_sdk.capture_message(
                f"OIDC publisher {self.publisher} is returning malformed "
                "configuration (no jwks_uri)"
            )
            return keys

        jwks_conf = _provider_document(jwks_url)
        if jwks_conf is None:
            sentry_sdk.capture_message(
                f"OIDC publisher {self.publisher} failed to return JWKS JSON"
            )
            return keys
        new_keys = jwks_conf.get("keys")
        if not isinstance(new_keys, list) or not new_keys:
            sentry_sdk.capture_message(
                f"OIDC publisher {self.publisher} returned JWKS JSON but no keys"
            )
            return keys

        keys = _provider_verification_keys(new_keys)
        self._store_keyset(issuer_url, keys)

        return keys

    def _get_key(self, key_id: str, issuer_url: str) -> jwt.PyJWK:
        """
        Return a JWK for the given key ID, or None if the key can't be found
        in this publisher's keyset.
        """

        keyset, _ = self._get_keyset(issuer_url)
        if key_id not in keyset:
            keyset = self._refresh_keyset(issuer_url)
        if key_id not in keyset:
            self.metrics.increment(
                "warehouse.oidc.get_key.error",
                tags=[
                    f"publisher:{self.publisher}",
                    f"issuer_url:{self.issuer_url}",
                ],
            )
            raise jwt.PyJWTError(f"Key ID not found for issuer {issuer_url!r}")
        return jwt.PyJWK(keyset[key_id])

    def _get_key_for_token(self, token, issuer_url: str) -> jwt.PyJWK:
        """
        Return a JWK suitable for verifying the given JWT.

        The JWT is not verified at this point, and this step happens
        prior to any verification.
        """
        unverified_header = jwt.get_unverified_header(token)
        if "kid" not in unverified_header:
            raise jwt.PyJWTError(f"Key ID not found for issuer {issuer_url!r}")
        return self._get_key(unverified_header["kid"], issuer_url)

    def _replay_key(self, jti: str) -> memoryview:
        # Keep the existing wire key. A memoryview also prevents Redis tracing
        # from formatting its contents. Distinct surrogate IDs stay distinct.
        key = f"/warehouse/oidc/{self.issuer_url}/{jti}"
        return memoryview(key.encode("utf-8", errors="surrogatepass"))

    def jwt_identifier_exists(self, jti: str) -> bool:
        """
        Check if a JWT Token Identifier has already been used.
        """
        with redis.StrictRedis.from_url(self.cache_url) as r:
            return bool(r.exists(self._replay_key(jti)))  # type: ignore[arg-type]

    def store_jwt_identifier(self, jti: str, expiration: int) -> bool:
        """
        Atomically store the JTI if it does not already exist.

        Return True only for a newly stored, unexpired reservation.
        """
        with redis.StrictRedis.from_url(self.cache_url) as r:
            # The key must outlive the full window during which PyJWT accepts
            # the token. PyJWT allows up to ``_JWT_LEEWAY`` seconds past
            # ``exp``, so we add an extra 5-second margin on top.
            key = self._replay_key(jti)
            # PyJWT uses whole seconds for NumericDate verification; Redis
            # also requires an integer absolute expiration.
            deadline = int(expiration) + _JWT_LEEWAY + 5
            # SET NX GET returns the previous value. The first call must see
            # no reservation and the second must see exactly the marker we set.
            # An elapsed absolute expiry leaves no marker to confirm.
            marker = secrets.token_hex(16)
            pipeline = r.pipeline(transaction=False)
            for _ in range(2):
                pipeline.set(
                    key,  # type: ignore[arg-type]
                    marker,
                    nx=True,
                    get=True,
                    exat=deadline,  # codespell:ignore exat
                )
            # The transactional client annotates queue failures with the command
            # arguments, including the assertion ID. Inspect bare Redis replies.
            try:
                previous, confirmed = pipeline.execute(raise_on_error=False)
            except ResponseError:
                pass
            else:
                if not isinstance(previous, ResponseError) and not isinstance(
                    confirmed, ResponseError
                ):
                    # Redis URLs can opt into decoded string replies.
                    expected = (
                        r.get_encoder().encode(marker)
                        if isinstance(confirmed, bytes)
                        else marker
                    )
                    return previous is None and confirmed == expected

        raise ResponseError("OIDC replay reservation failed")

    def verify_jwt_signature(
        self, unverified_token: str, issuer_url: str
    ) -> SignedClaims | None:
        """
        Verify the signature of the given JWT, returning the signed claims.
        """
        try:
            key = self._get_key_for_token(unverified_token, issuer_url)
        except jwt.PyJWTError:
            # The user might feed us an entirely nonsense JWT, e.g. one
            # with missing components.
            self.metrics.increment(
                "warehouse.oidc.verify_jwt_signature.malformed_jwt",
                tags=[f"publisher:{self.publisher}", f"issuer_url:{issuer_url}"],
            )
            return None

        try:
            # NOTE: Many of the keyword arguments here are defaults, but we
            # set them explicitly to assert the intended verification behavior.
            signed_payload = jwt.decode(
                unverified_token,
                key=key,
                algorithms=["RS256"],
                options={
                    "verify_signature": True,
                    # "require" only checks for the presence of these claims, not
                    # their validity. Each has a corresponding "verify_" kwarg
                    # that enforces their actual validity.
                    "require": ["iss", "iat", "exp", "aud"],
                    "verify_iss": True,
                    "verify_iat": True,
                    "verify_exp": True,
                    "verify_aud": True,
                    # We don't require the nbf claim, but verify it if present
                    "verify_nbf": True,
                    # We don't accept JWTs with multiple audiences; we
                    # want to be the ONLY audience listed.
                    "strict_aud": True,
                },
                issuer=issuer_url,
                audience=self.audience,
                leeway=_JWT_LEEWAY,
            )
            return SignedClaims(signed_payload)
        except Exception as e:  # noqa: BLE001
            self.metrics.increment(
                "warehouse.oidc.verify_jwt_signature.invalid_signature",
                tags=[f"publisher:{self.publisher}", f"issuer_url:{issuer_url}"],
            )
            if not isinstance(e, jwt.PyJWTError):
                with sentry_sdk.new_scope() as scope:
                    scope.fingerprint = [
                        "unexpected-oidc-verification",
                        type(e).__name__,
                    ]
                    # We expect pyjwt to only raise subclasses of PyJWTError, but
                    # we can't enforce this. Other exceptions indicate an abstraction
                    # leak, so we log them for upstream reporting.
                    sentry_sdk.capture_message(
                        "Unexpected upstream JWT verification error"
                    )
            return None

    def find_publisher(
        self, signed_claims: SignedClaims, *, pending: bool = False
    ) -> OIDCPublisher | PendingOIDCPublisher:
        """Returns a publisher for the given claims, or raises an error."""
        metrics_tags = [
            f"publisher:{self.publisher}",
            f"issuer_url:{signed_claims['iss']}",
        ]
        self.metrics.increment(
            "warehouse.oidc.find_publisher.attempt",
            tags=metrics_tags,
        )

        # Verify that the JWT's issuer matches this service's canonical issuer URL,
        # unless the publisher type supports custom issuers. Providers like GitLab
        # filter by issuer_url in lookup_by_claims, so a self-managed instance can
        # only match publishers explicitly registered with that custom issuer URL.
        # Providers like GitHub do NOT filter by issuer URL in lookup_by_claims,
        # so without this check a compromised custom issuer (e.g. GHES) could forge
        # JWTs matching any canonical publisher.
        if signed_claims["iss"] != self.issuer_url and not (
            OIDC_PUBLISHER_CLASSES[self.issuer_url][pending].__supports_custom_issuer__
        ):
            self.metrics.increment(
                "warehouse.oidc.find_publisher.issuer_url_mismatch",
                tags=metrics_tags,
            )
            raise InvalidPublisherError(
                f"JWT issuer {signed_claims['iss']!r} does not match "
                f"expected issuer {self.issuer_url!r}"
            )

        try:
            publisher = find_publisher_by_issuer(
                self.db, self.issuer_url, signed_claims, pending=pending
            )

            publisher.verify_claims(signed_claims, self)
            self.metrics.increment(
                "warehouse.oidc.find_publisher.ok",
                tags=metrics_tags,
            )

            return publisher
        except InvalidPublisherError as e:
            self.metrics.increment(
                "warehouse.oidc.find_publisher.publisher_not_found",
                tags=metrics_tags,
            )
            raise e

    def reify_pending_publisher(
        self, pending_publisher: PendingOIDCPublisher, project: Project
    ) -> OIDCPublisher:
        new_publisher = pending_publisher.reify(self.db)
        project.oidc_publishers.append(new_publisher)
        return new_publisher


class OIDCPublisherServiceFactory:
    def __init__(
        self,
        publisher: str,
        issuer_url: str,
        service_class=OIDCPublisherService,  # TODO: Unclear how to correctly type this
    ):
        self.publisher = publisher
        self.issuer_url = issuer_url
        self.service_class = service_class

    def __call__(self, _context, request: Request) -> OIDCPublisherService:
        cache_url = request.registry.settings["oidc.jwk_cache_url"]
        audience = request.registry.settings["warehouse.oidc.audience"]
        metrics = request.find_service(IMetricsService, context=None)

        return self.service_class(
            request.db,
            self.publisher,
            self.issuer_url,
            audience,
            cache_url,
            metrics,
        )

    def __eq__(self, other) -> bool:
        if not isinstance(other, OIDCPublisherServiceFactory):
            return NotImplemented

        return (self.publisher, self.issuer_url, self.service_class) == (
            other.publisher,
            other.issuer_url,
            other.service_class,
        )


class NullOIDCPublisherService(OIDCPublisherService):
    """
    A development-only OIDC publisher service that skips JWT signature
    verification and JTI replay tracking, but uses the real find_publisher
    and verify_claims logic.
    """

    def __init__(self, *args, **kwargs):
        warnings.warn(
            "NullOIDCPublisherService is intended only for use in development, "
            "you should not use it in production due to the lack of actual "
            "JWT verification.",
            InsecureOIDCPublisherWarning,
            stacklevel=2,
        )
        super().__init__(*args, **kwargs)

    def verify_jwt_signature(
        self, unverified_token: str, issuer_url: str
    ) -> SignedClaims | None:
        try:
            return SignedClaims(
                jwt.decode(
                    unverified_token,
                    options={
                        "verify_signature": False,
                        # We require all of these to be present, but for the
                        # null publisher we only actually verify the audience.
                        "require": ["iss", "iat", "exp", "aud"],
                        "verify_iss": False,
                        "verify_iat": False,
                        "verify_exp": False,
                        "verify_aud": True,
                        # We don't accept JWTs with multiple audiences; we
                        # want to be the ONLY audience listed.
                        "strict_aud": True,
                    },
                    audience=self.audience,
                )
            )
        except jwt.PyJWTError:
            return None

    def jwt_identifier_exists(self, jti: str) -> bool:
        """
        The NullOIDCPublisherService does not provide a mechanism to store used
        tokens before their expiration.
        """
        return False

    def store_jwt_identifier(self, jti: str, expiration: int) -> bool:
        """
        The NullOIDCPublisherService does not provide a mechanism to store used
        tokens before their expiration.
        """
        return True
