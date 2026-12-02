# SPDX-License-Identifier: Apache-2.0

import http
import json
import re
import time

from datetime import datetime
from enum import StrEnum
from typing import Literal, TypedDict, cast

import jwt
import sentry_sdk

from pyramid.httpexceptions import HTTPException, HTTPForbidden, HTTPServiceUnavailable
from pyramid.request import Request
from pyramid.view import view_config
from sqlalchemy import select
from sqlalchemy.orm import joinedload, selectinload

from warehouse.accounts.models import User
from warehouse.authnz import Permissions
from warehouse.email import (
    send_environment_ignored_in_trusted_publisher_email,
    send_pending_trusted_publisher_reified_email,
)
from warehouse.events.tags import EventTag
from warehouse.jwt.claims import (
    AuthorizationDetail,
    AuthorizationType,
    SubjectKind,
    SubjectRef,
)
from warehouse.jwt.interfaces import IJWTIssuer, IJWTRegistry, IJWTVerifier
from warehouse.macaroons import InvalidMacaroonError, caveats
from warehouse.macaroons.interfaces import IMacaroonService
from warehouse.macaroons.models import Macaroon
from warehouse.macaroons.services import DatabaseMacaroonService
from warehouse.metrics.interfaces import IMetricsService
from warehouse.oidc.errors import InvalidPublisherError, ReusedTokenError
from warehouse.oidc.interfaces import IOIDCPublisherService, SignedClaims
from warehouse.oidc.models import GitHubPublisher, OIDCPublisher, PendingOIDCPublisher
from warehouse.oidc.models.gitlab import GitLabPublisher, PendingGitLabPublisher
from warehouse.oidc.services import OIDCPublisherService
from warehouse.oidc.utils import (
    OIDC_ISSUER_ADMIN_FLAGS,
    OIDC_ISSUER_SERVICE_NAMES,
    lookup_custom_issuer_type,
)
from warehouse.organizations.models import (
    Organization,
    OrganizationRole,
    OrganizationRoleType,
)
from warehouse.packaging.interfaces import IProjectService
from warehouse.packaging.models import Project, ProjectFactory
from warehouse.rate_limiting.interfaces import IRateLimiter, RateLimiterException
from warehouse.utils.json import check_json_syntax


class Error(TypedDict):
    code: str
    description: str


class JsonResponse(TypedDict, total=False):
    message: str | None
    errors: list[Error] | None
    token: str | None
    # This value is used to communicate the minted token's expiration
    # time to the user. It is not used to determine the expiration,
    # changing this field does not change the token's expiration time.
    expires: int | None
    success: bool | None


class TokenFormat(StrEnum):
    MACAROON = "macaroon"
    JWT = "jwt"


def _credential_fields(request):
    body = request.body
    try:
        fields = _request_json(body)
    except ValueError, RecursionError:
        return None
    if isinstance(fields, dict) and isinstance(fields.get("token"), str):
        return fields
    return None


def _request_json(body):
    check_json_syntax(body)
    if isinstance(body, bytes):
        body = body.decode("utf-8")
    return json.loads(body, object_pairs_hook=_unique_fields)


def _unique_fields(pairs):
    # A repeated selector can silently change the credential format. A repeated
    # body token is ambiguous on both the mint and burn routes.
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate JSON member")
    return fields


def _clear_registration_limits(committed, ratelimiters, user_id, remote_addr):
    if committed:
        ratelimiters["user.oidc"].clear(user_id)
        ratelimiters["ip.oidc"].clear(remote_addr)


def _ratelimiters(request: Request) -> dict[str, IRateLimiter]:
    return {
        "user.oidc": request.find_service(
            IRateLimiter, name="user_oidc.publisher.register"
        ),
        "ip.oidc": request.find_service(
            IRateLimiter, name="ip_oidc.publisher.register"
        ),
    }


def _invalid(errors: list[Error], request: Request) -> JsonResponse:
    request.response.status = http.HTTPStatus.UNPROCESSABLE_ENTITY

    return {
        "message": "Token request failed",
        "errors": errors,
    }


def _reused_token(request: Request, *, reified: bool = False) -> JsonResponse:
    if reified:
        # A competitor may have reserved the assertion after the pending lookup.
        # Discard project creation, publisher conversion, and after-commit mail.
        request.tm.doom()
    return _invalid(
        errors=[
            {
                "code": "invalid-reuse-token",
                "description": "invalid token: already used",
            }
        ],
        request=request,
    )


def _require_writable_jwt_transaction(request: Request) -> None:
    # The database session dooms its transaction when Warehouse is read-only.
    if request.tm.isDoomed():
        raise HTTPServiceUnavailable("Token registry is temporarily read-only.")


def _accepted(request: Request) -> JsonResponse:
    request.response.status = http.HTTPStatus.ACCEPTED

    return {"message": "Accepted", "errors": []}


@view_config(
    route_name="oidc.audience",
    require_methods=["GET"],
    renderer="json",
    require_csrf=False,
    has_translations=False,
)
def oidc_audience(request: Request):
    if request.flags.disallow_oidc():
        return HTTPForbidden(
            json={"message": "Trusted publishing functionality not enabled"}
        )

    audience: str = request.registry.settings["warehouse.oidc.audience"]
    return {"audience": audience}


@view_config(
    route_name="oidc.github.mint_token",
    require_methods=["POST"],
    renderer="json",
    require_csrf=False,
)
@view_config(
    route_name="oidc.mint_token",
    require_methods=["POST"],
    renderer="json",
    require_csrf=False,
)
def mint_token_from_oidc(request: Request):
    fields = _credential_fields(request)
    if fields is None or fields.get("token_format", TokenFormat.MACAROON) not in (
        TokenFormat.MACAROON,
        TokenFormat.JWT,
    ):
        return _invalid(
            errors=[
                {"code": "invalid-payload", "description": "invalid token request"}
            ],
            request=request,
        )
    token_format = TokenFormat(fields.get("token_format", TokenFormat.MACAROON))
    unverified_jwt = fields["token"]

    unverified_issuer = _unverified_issuer(unverified_jwt)
    if unverified_issuer is None:
        metrics = request.find_service(IMetricsService, context=None)
        metrics.increment("warehouse.oidc.mint_token_from_oidc.malformed_jwt")
        return _invalid(
            errors=[{"code": "invalid-payload", "description": "malformed JWT"}],
            request=request,
        )

    # Associate the given issuer claim with Warehouse's OIDCPublisherService.
    # First, try the standard issuers
    service_name = OIDC_ISSUER_SERVICE_NAMES.get(unverified_issuer)
    # If not in global mapping, check for organization-specific custom issuer
    if not service_name:
        service_name = lookup_custom_issuer_type(request.db, unverified_issuer)
    if not service_name:
        request.metrics.increment(
            "warehouse.oidc.mint_token_from_oidc.unknown_issuer",
        )
        return _invalid(
            errors=[
                {
                    "code": "invalid-payload",
                    "description": "unknown trusted publishing issuer",
                }
            ],
            request=request,
        )

    if request.flags.disallow_oidc(OIDC_ISSUER_ADMIN_FLAGS.get(unverified_issuer)):
        return _invalid(
            errors=[
                {
                    "code": "not-enabled",
                    "description": f"{service_name} trusted publishing functionality not enabled",  # noqa: E501
                }
            ],
            request=request,
        )

    oidc_service: OIDCPublisherService = request.find_service(
        IOIDCPublisherService, name=service_name
    )

    return mint_token(
        oidc_service,
        unverified_jwt,
        unverified_issuer,
        request,
        token_format=token_format,
    )


# Match the decimal-string inputs accepted by int(). Python ignores Unicode
# whitespace around an integer except the four ASCII information separators.
_INTEGER_SPACE = r"[^\S\x1c-\x1f]*"
_INTEGER_TEXT = re.compile(rf"{_INTEGER_SPACE}[+-]?\d+(?:_\d+)*{_INTEGER_SPACE}")


def _provider_document(data: bytes) -> str:
    """Preflight the encoding that json.loads uses for the signed document."""
    encoding = json.detect_encoding(data)
    text = data.decode(encoding, errors="replace")
    if "\ufffd" in text:
        # json.loads permits isolated surrogate code units. A strict decoder
        # would reject them and its exception would retain the entire document.
        if encoding.startswith("utf-16"):
            valid = len(data) % 2 == 0
        elif encoding.startswith("utf-32"):
            big_endian = encoding.endswith("be") or data.startswith(b"\x00\x00\xfe\xff")
            order: Literal["big", "little"] = "big" if big_endian else "little"
            valid = len(data) % 4 == 0 and all(
                int.from_bytes(data[i : i + 4], order) <= 0x10FFFF
                for i in range(0, len(data), 4)
            )
        else:
            # All other invalid UTF-8 octets must remain visible to this check.
            shadow = re.sub(rb"\xed[\xa0-\xbf][\x80-\xbf]", b"?", data)
            valid = shadow.decode(encoding, "replace") == shadow.decode(
                encoding, "ignore"
            )
        if not valid:
            raise ValueError("Invalid provider JSON encoding")
        text = data.decode(encoding, errors="surrogatepass")
    return check_json_syntax(text, allow_nonfinite=True)


def _unverified_issuer(token: str) -> str | None:
    """Select a provider for verification without propagating parser diagnostics."""
    if not token.isascii():
        return None
    try:
        first = token.find(".")
        last = token.rfind(".")
        if first <= 0 or first == last:
            return None
        protected = json.loads(
            _provider_document(jwt.utils.base64url_decode(token[:first]))
        )
        # Mint has no detached payload. Reject it before decoding or parsing
        # the unused payload segment, just as PyJWT does for a detached JWS.
        if not isinstance(protected, dict) or protected.get("b64") is False:
            return None
        # PyJWT quotes unsupported critical names in errors. Only b64 is
        # supported. Leave its presence and all other checks to PyJWT.
        critical = protected.get("crit")
        if isinstance(critical, list) and any(name != "b64" for name in critical):
            return None
        if token.find(".", first + 1) != last:
            return None
        _provider_document(jwt.utils.base64url_decode(token[first + 1 : last]))
    except ValueError, RecursionError:
        return None
    try:
        claims = jwt.decode(token, options={"verify_signature": False})
        issuer = claims["iss"]
        # PyJWT converts these fields with int(). A conversion error quotes
        # rejected text, which can itself be a credential. Time and signature
        # verification still use the original assertion in the provider service.
        for name in ("iat", "nbf", "exp"):
            value = claims.get(name)
            if isinstance(value, str) and not _INTEGER_TEXT.fullmatch(value):
                return None
    except jwt.PyJWTError, KeyError:
        return None
    except Exception as exc:  # noqa: BLE001
        error_type = type(exc).__name__
    else:
        # PostgreSQL text cannot contain a NUL or an unpaired surrogate.
        if isinstance(issuer, str) and not re.search(r"[\x00\ud800-\udfff]", issuer):
            return issuer
        return None

    # Report outside the handler: parser exceptions can retain the whole token.
    with sentry_sdk.new_scope() as scope:
        scope.fingerprint = ["oidc.jwt.decode", error_type]
        sentry_sdk.capture_message("Unexpected upstream JWT decoding error")
    return None


def _pending_organization_access(request, publisher):
    if publisher.organization_id is None:
        return None, False

    # Role, issuer allowlist and billing state must describe the same commit.
    is_owner = Organization.roles.any(
        (OrganizationRole.user_id == publisher.added_by_id)
        & (OrganizationRole.role_name == OrganizationRoleType.Owner)
    )
    query = (
        select(Organization, is_owner)
        .where(Organization.id == publisher.organization_id)
        .options(
            joinedload(Organization.manual_activation),
            joinedload(Organization.subscriptions),
        )
        .execution_options(populate_existing=True)
    )
    if isinstance(publisher, PendingGitLabPublisher):
        query = query.options(joinedload(Organization.oidc_issuers))
    return request.db.execute(query).unique().one()


def mint_token(
    oidc_service: OIDCPublisherService,
    unverified_jwt: str,
    unverified_issuer: str,
    request: Request,
    *,
    token_format: TokenFormat = TokenFormat.MACAROON,
) -> JsonResponse:
    jwt_issuer = None
    if token_format == TokenFormat.JWT:
        jwt_issuer = request.find_service(IJWTIssuer, context=None)
        # Reject the JWT request before creating a pending publisher's project
        # or recording the assertion's JTI.
        if not jwt_issuer.enabled:
            return _invalid(
                errors=[
                    {
                        "code": "not-enabled",
                        "description": "JWT issuance is disabled",
                    }
                ],
                request=request,
            )

        _require_writable_jwt_transaction(request)

    claims = oidc_service.verify_jwt_signature(unverified_jwt, unverified_issuer)
    if not claims:
        return _invalid(
            errors=[
                {"code": "invalid-token", "description": "malformed or invalid token"}
            ],
            request=request,
        )

    reified_by = None
    # First, try to find a pending publisher.
    try:
        pending_publisher = oidc_service.find_publisher(claims, pending=True)
        factory = ProjectFactory(request)

        if isinstance(pending_publisher, PendingOIDCPublisher):
            # A pending match may have been withdrawn or reified after lookup.
            # Lock the concrete row, which the ORM deletes before its base row.
            # Also lock the registrant so a cached account cannot authorize
            # reification after a committed freeze or deactivation.
            pending_table = pending_publisher.__table__
            pending_id = request.db.scalar(
                select(pending_table.c.id)
                .join(User, User.id == pending_publisher.added_by_id)
                .where(
                    pending_table.c.id == pending_publisher.id,
                    User.is_active,
                    ~User.is_frozen,
                )
                .with_for_update()
            )
            if pending_id is None:
                raise InvalidPublisherError
            # If the project already exists, this pending publisher is no longer
            # valid and needs to be removed.
            # NOTE: This is mostly a sanity check, since we dispose of invalidated
            # pending publishers below.
            if pending_publisher.project_name in factory:
                request.db.delete(pending_publisher)
                return _invalid(
                    errors=[
                        {
                            "code": "invalid-pending-publisher",
                            "description": "valid token, but project already exists",
                        }
                    ],
                    request=request,
                )

            organization, is_owner = _pending_organization_access(
                request, pending_publisher
            )
            if organization is not None and (
                not is_owner
                or (
                    isinstance(pending_publisher, PendingGitLabPublisher)
                    and pending_publisher.issuer_url
                    not in pending_publisher.get_available_issuer_urls(organization)
                )
            ):
                additional = {
                    "project": pending_publisher.project_name,
                    "publisher": pending_publisher.publisher_name,
                    "id": str(pending_publisher.id),
                    "specifier": str(pending_publisher),
                    "url": pending_publisher.publisher_url(),
                    "submitted_by": "OpenID created token",
                    "redact_ip": True,
                }
                organization.record_event(
                    tag=EventTag.Organization.PendingOIDCPublisherRemoved,
                    request=request,
                    additional=additional.copy(),
                )
                pending_publisher.added_by.record_event(
                    tag=EventTag.Account.PendingOIDCPublisherRemoved,
                    request=request,
                    additional=additional.copy(),
                )
                request.db.delete(pending_publisher)
                return _invalid(
                    errors=[
                        {
                            "code": "invalid-pending-publisher",
                            "description": (
                                "valid token, but organization pending publisher "
                                "is no longer valid"
                            ),
                        }
                    ],
                    request=request,
                )

            if organization is not None and not organization.is_in_good_standing():
                return _invalid(
                    errors=[
                        {
                            "code": "invalid-pending-publisher",
                            "description": (
                                "valid token, but organization is not active"
                            ),
                        }
                    ],
                    request=request,
                )

            # Try creating the new project
            project_service = request.find_service(IProjectService)
            try:
                new_project = project_service.create_project(
                    pending_publisher.project_name,
                    pending_publisher.added_by,
                    request,
                    creator_is_owner=pending_publisher.organization_id is None,
                    ratelimited=pending_publisher.organization_id is not None,
                    organization_id=pending_publisher.organization_id,
                )
            except HTTPException as exc:
                return _invalid(
                    errors=[{"code": "invalid-payload", "description": str(exc)}],
                    request=request,
                )
            except RateLimiterException as exc:
                # See ManageOrganizationProjectsViews.add_organization_project:
                # `.hit()` rejects after the project is in the session; a
                # returned response commits it.
                request.tm.doom()
                description = (
                    "this organization has created too many new projects recently"
                )
                if exc.resets_in is not None:
                    resets_in = max(1, int(exc.resets_in.total_seconds()))
                    description += f". Try again in {resets_in} seconds"
                return _invalid(
                    errors=[{"code": "rate-limited", "description": description}],
                    request=request,
                )

            # Reify the pending publisher against the newly created project
            reified_publisher = oidc_service.reify_pending_publisher(
                pending_publisher, new_project
            )
            reified_by = pending_publisher.added_by.id
            request.db.flush()  # ast-grep-ignore: db-flush -- reified_publisher.id
            new_project.record_event(
                tag=EventTag.Project.OIDCPublisherAdded,
                request=request,
                additional={
                    "publisher": reified_publisher.publisher_name,
                    "id": str(reified_publisher.id),
                    "specifier": str(reified_publisher),
                    "url": reified_publisher.publisher_url(),
                    "submitted_by": "OpenID created token",
                    "reified_from_pending_publisher": True,
                    "constrained_from_existing_publisher": False,
                },
            )

            # Notify the registrant that their pending publisher was used to
            # create a real project. Provides an audit trail and lets the
            # registrant spot uses they didn't expect.
            send_pending_trusted_publisher_reified_email(
                request,
                pending_publisher.added_by,
                project_name=new_project.name,
                publisher_specifier=str(reified_publisher),
            )

    except ReusedTokenError:
        return _reused_token(request, reified=reified_by is not None)
    except InvalidPublisherError:
        # If the claim set isn't valid for a pending publisher, it's OK, we
        # will try finding a regular publisher
        pass

    # We either don't have a pending OIDC publisher, or we *did*
    # have one and we've just converted it. Either way, look for a full publisher
    # to actually do the token minting with.
    try:
        publisher = oidc_service.find_publisher(claims, pending=False)
        # NOTE: assert to persuade mypy of the correct type here.
        assert isinstance(publisher, OIDCPublisher)
    except ReusedTokenError:
        return _reused_token(request, reified=reified_by is not None)
    except InvalidPublisherError as e:
        if reified_by is not None:
            request.tm.doom()
        return _invalid(
            errors=[
                {
                    "code": "invalid-publisher",
                    "description": f"valid token, but no corresponding publisher ({e})",
                }
            ],
            request=request,
        )

    # Claim the verified assertion's JTI, when present, before issuing either
    # format. Redis SET NX lets only one request proceed per JTI.
    if (jwt_identifier := claims.get("jti")) is not None:
        expiration = cast(int, claims.get("exp"))
        if not oidc_service.store_jwt_identifier(jwt_identifier, expiration):
            return _reused_token(request, reified=reified_by is not None)

    if jwt_issuer is not None:
        # The upload ACL checks current publisher associations for each project.
        issued = jwt_issuer.issue(
            subject=SubjectRef(SubjectKind.PUBLISHER, publisher.id),
            audience="upload",
            authorization_details=(
                AuthorizationDetail(
                    AuthorizationType.WAREHOUSE, (Permissions.ProjectsUpload,)
                ),
            ),
            additional={"oidc": publisher.stored_claims(claims)},
        )
        serialized = issued.token
        expires_at = int(issued.expires_at.timestamp())
    else:
        # OIDC macaroon descriptions are internal.
        macaroon_service: DatabaseMacaroonService = request.find_service(
            IMacaroonService, context=None
        )
        not_before = int(time.time())
        expires_at = not_before + 900
        serialized, _dm = macaroon_service.create_macaroon(
            request.domain,
            (
                f"OpenID token: {publisher!s} "
                f"({datetime.fromtimestamp(not_before).isoformat()})"
            ),
            [
                caveats.OIDCPublisher(oidc_publisher_id=str(publisher.id)),
                caveats.ProjectID(project_ids=[str(p.id) for p in publisher.projects]),
                caveats.Expiration(expires_at=expires_at, not_before=not_before),
            ],
            oidc_publisher_id=str(publisher.id),
            additional={"oidc": publisher.stored_claims(claims)},
        )

    if reified_by is not None:
        # A Redis reset cannot roll back with the project and publisher rows.
        request.tm.get().addAfterCommitHook(
            _clear_registration_limits,
            args=(_ratelimiters(request), reified_by, request.remote_addr),
        )

    # Loading `publisher.projects` back-populates `Project.oidc_publishers`,
    # which marks each project as dirty. At flush time, the cache-purge
    # bookkeeping in `warehouse.cache.origin` then accesses `project.users`
    # per dirty project (via the `iterate_on="users"` purge-key factory),
    # producing an N+1. Pre-load every project's users in a single batched
    # query so those later accesses hit the relationship cache.
    request.db.execute(
        select(Project)
        .where(Project.id.in_([p.id for p in publisher.projects]))
        .options(selectinload(Project.users))
    ).all()

    for project in publisher.projects:
        project.record_event(
            tag=EventTag.Project.ShortLivedAPITokenAdded,
            request=request,
            additional={
                "expires": expires_at,
                "publisher_name": publisher.publisher_name,
                "publisher_url": publisher.publisher_url(),
                "reusable_workflow_used": is_from_reusable_workflow(publisher, claims),
            },
        )

    # Send a warning email to the owners of the project using the Trusted Publisher if
    # the TP has no environment configured but the OIDC claims contain one.
    # The email contains a link to change the TP so that it only accepts the
    # environment seen in the current OIDC claims.
    #
    # Note: currently we only send the email if the Trusted Publisher is used in only
    # a single project, since multiple projects using the same TP might mean they don't
    # use a single environment.
    if len(publisher.projects) == 1 and should_send_environment_warning_email(
        publisher, claims
    ):
        send_environment_ignored_in_trusted_publisher_email(
            request,
            set(publisher.projects[0].owners),
            project_name=publisher.projects[0].name,
            publisher=publisher,
            environment_name=claims["environment"],
        )

    # NOTE: This is for temporary metrics collection of GitHub Trusted Publishers
    # that use reusable workflows. Since support for reusable workflows is accidental
    # and not correctly implemented, we need to understand how widely it's being
    # used before changing its behavior.
    # ref: https://github.com/pypi/warehouse/pull/16364
    if claims and is_from_reusable_workflow(publisher, claims):
        metrics = request.find_service(IMetricsService, context=None)
        metrics.increment("warehouse.oidc.mint_token.github_reusable_workflow")

    return {"success": True, "token": serialized, "expires": expires_at}


def is_from_reusable_workflow(
    publisher: OIDCPublisher | None, claims: SignedClaims
) -> bool:
    """Detect if the claims are originating from a reusable workflow."""
    if not isinstance(publisher, GitHubPublisher):
        return False

    job_workflow_ref = claims.get("job_workflow_ref")
    workflow_ref = claims.get("workflow_ref")

    # When using reusable workflows, `job_workflow_ref` contains the reusable (
    # called) workflow and `workflow_ref` contains the parent (caller) workflow.
    # With non-reusable workflows they are the same, so we count reusable
    # workflows by checking if they are different.
    return bool(job_workflow_ref and workflow_ref and job_workflow_ref != workflow_ref)


def should_send_environment_warning_email(
    publisher: OIDCPublisher, claims: SignedClaims
) -> bool:
    """
    Determine if the claims contain an environment but the publisher doesn't

    If the publisher does not have an environment configured but the claims
    contain one, it means the project can easily improve security by constraining
    the Trusted Publisher to only that environment.

    This currently only applies to GitHub and GitLab publishers.
    """
    if not isinstance(publisher, (GitHubPublisher, GitLabPublisher)):
        return False

    claims_env = claims.get("environment")

    return publisher.environment == "" and claims_env is not None and claims_env != ""


@view_config(
    route_name="oidc.burn_token",
    require_methods=["POST"],
    renderer="json",
    require_csrf=False,
)
def burn_oidc_issued_token(request: Request):
    """
    "Burns" (i.e. revokes) a PyPI token that was previously issued by
    `mint_token_from_oidc`.

    Downstream integrators can call this endpoint to expedite the invalidation of a
    Trusted Publishing-issued token.

    HTTP Accepted acknowledges receipt of the burn request.
    """

    fields = _credential_fields(request)
    if fields is None:
        request.metrics.increment(
            "warehouse.oidc.burn_oidc_issued_token",
            tags=["status:failure", "failure_reason:invalid_payload"],
        )
        return _accepted(request=request)
    token = fields["token"]

    # Use the compact JWT format to choose the verifier.
    if token.count(".") == 2:
        return _burn_jwt(token, request)

    macaroon_service: DatabaseMacaroonService = request.find_service(
        IMacaroonService, context=None
    )

    _require_writable_jwt_transaction(request)

    try:
        # NOTE: We intentionally don't use `macaroon_service.verify` here, since
        # that would verify caveats, which don't matter (and don't adhere to the burn
        # path). Instead, we check that the signature is valid (which stops someone
        # from spoofing a macaroon if they know just the UUID) and we check that the
        # macaroon corresponds to an OIDC publisher below (since we don't allow burning
        # of macaroons from non-OIDC principals).
        macaroon: Macaroon = macaroon_service.verify_signature_only(
            token, for_burn=True
        )
    except InvalidMacaroonError:
        request.metrics.increment(
            "warehouse.oidc.burn_oidc_issued_token",
            tags=["status:failure", "failure_reason:invalid_macaroon"],
        )
        return _accepted(request=request)

    if macaroon.oidc_publisher is None:
        # This macaroon was issued to a principal other than a Trusted Publisher,
        # which means this endpoint can't burn it.
        # NOTE: mypy can't see that `user` and `oidc_publisher` are disjoint.
        username = macaroon.user.username  # type: ignore[union-attr]
        sentry_sdk.capture_message(
            f"Tried to burn an API token corresponding to a user: {username!r}"
        )
        request.metrics.increment(
            "warehouse.oidc.burn_oidc_issued_token",
            tags=["status:failure", "failure_reason:not_oidc_publisher"],
        )
        return _accepted(request=request)

    publisher = macaroon.oidc_publisher
    if not macaroon_service.revoke_publisher_macaroon(macaroon.id, publisher.id):
        return _accepted(request=request)

    for project in publisher.projects:
        project.record_event(
            tag=EventTag.Project.ShortLivedAPITokenRevoked,
            request=request,
            additional={},
        )

    request.metrics.increment(
        "warehouse.oidc.burn_oidc_issued_token",
        tags=[
            "status:success",
            f"publisher_name:{publisher.publisher_name}",
        ],
    )

    return _accepted(request=request)


def _burn_jwt(token: str, request: Request):
    # Resolving the database registry initializes the request transaction and
    # its read-only flag. Report maintenance uniformly for compact tokens.
    registry = request.find_service(IJWTRegistry, context=None)
    _require_writable_jwt_transaction(request)
    # Use the upload verifier for the token in the body, independently of the
    # route's authentication settings.
    verifier = request.find_service(IJWTVerifier, name="upload", context=None)
    verified = verifier.verify(token)
    if verified is None or verified.subject.kind != SubjectKind.PUBLISHER:
        request.metrics.increment(
            "warehouse.oidc.burn_oidc_issued_token",
            tags=["status:failure", "failure_reason:invalid_jwt"],
        )
        return _accepted(request=request)

    if not registry.revoke(verified.jti, verified.subject, audience="upload"):
        return _accepted(request=request)

    publisher = request.db.get(OIDCPublisher, verified.subject.id)
    # Revoke even if the publisher is gone. Record events for projects that
    # still belong to the publisher.
    if publisher is not None:
        for project in publisher.projects:
            project.record_event(
                tag=EventTag.Project.ShortLivedAPITokenRevoked,
                request=request,
                additional={},
            )
    request.metrics.increment(
        "warehouse.oidc.burn_oidc_issued_token",
        tags=["status:success", "token_format:jwt"],
    )
    return _accepted(request=request)
