# Trusted Publisher upload JWT trial

Run `make serve-jwt` to use the local KMS emulator. The
[local signing guide](getting-started.md#local-jwt-signing) includes a
repeatable upload and revocation example that needs no cloud account.

A Trusted Publisher can request a Warehouse upload JWT by including
`"token_format": "jwt"` alongside its provider assertion in the JSON body of
`POST /_/oidc/mint-token`. On success, `token` is the credential and `expires`
is its Unix expiration time. The maximum JWT lifetime is 300 seconds.
Omitting `token_format` selects the existing 900-second macaroon flow.

Send the Warehouse JWT as `Authorization: Bearer <token>` on each artifact
upload to `/legacy/`. The same token can upload multiple files. Its signed
publisher, upload permission and project restrictions limit access. Each
authorization also requires an active token record, a current publisher
and a project ACL that permits the upload. A project association added or
removed during the token's lifetime affects later permission checks.

To finish early, send the Warehouse JWT in the JSON `token` field of
`POST /_/oidc/burn-token`. The body identifies the token to revoke, even after
its publisher has been deleted. A 202 acknowledges the request, including
repeated burns and invalid or expired tokens. Treat a server error as a failed
burn. A request that already passed its upload authorization can finish.

## Run the trial locally

Use the [development test setup](getting-started.md), a disposable database,
and locally generated keys. The provider signs the assertion with one RSA
key. Warehouse signs the resulting upload token with a separate RSA key.
Run the HTTP and authorization suites from the root of the patched checkout:

```sh
make tests COVERAGE=no T="tests/functional/forklift tests/unit/oidc tests/unit/macaroons tests/unit/utils/test_security_policy.py"
```

For the registry and signed-profile checks alone, run:

```sh
make tests COVERAGE=no T="tests/unit/oidc/test_jwt_claims.py tests/unit/oidc/test_jwt_registry.py"
```

Keep the provider assertion, issued token, request headers and response bodies
out of shell traces and test reports. The development null OIDC backend skips
upstream signature and replay checks. To exercise replay, use
`warehouse.oidc.services.OIDCPublisherService`, a local provider key fixture
and a local Redis instance. For assertions that supply a `jti`, the issuer's
atomic Redis reservation is shared by the two token formats. A provider that
omits `jti` does not supply this replay guarantee. If signing fails after the
reservation, obtain a fresh assertion before retrying. Redis is outside the
database transaction that records the publisher and token.

For the local pytest path, set `TRIAL_REDIS_URL` to the dedicated test Redis
URL. The default inside Compose is `redis://cache:6379/14`. The functional
fixture creates both RSA keys in memory and replaces the KMS client transport.

## Configuration

| Environment setting | Purpose |
| --- | --- |
| `JWT_ISSUER` | Exact issuer of Warehouse tokens |
| `JWT_UPLOAD_AUDIENCE` | Exact audience for upload and body-token burn |
| `JWT_VERIFICATION_KEYS` | JSON mapping of local key IDs to PEM RSA public keys (at least 2048 bits) |
| `JWT_SIGNING_KEY_ID` | Active ID in that mapping |
| `JWT_KMS_KEY_ID` | KMS signing key or alias resolved at startup |

Leave all five unset to disable the trial. JWT opt-ins receive HTTP 422
before assertion processing. When the registry is read-only, enabled JWT
exchanges and compact-token burn requests receive HTTP 503.

## Migrate and enable

Before restarting workers, check the Redis ACL used by existing OIDC
exchanges. The replay reservation uses SET with NX and an absolute
expiry on the existing issuer key. Redis 7.0 or newer supports the SET NX GET
confirmation used in the same round trip. This applies
even with JWT issuance disabled. Exercise a default macaroon exchange and a
replay in staging using the deployment's Redis account. A permission error
can leave a consumed marker; correct the ACL and retry with a fresh assertion.

1. Apply the additive registry migration with issuance disabled. For a local
   Compose checkout, `make runmigrations` creates `oidc_publisher_jwts` in
   revision `20bc929d7c0a` after `4d1c7a6bde9f`. The registry stores the
   token ID, publisher ID, expiration and selected provenance claims.
2. Configure the Warehouse issuer, upload audience and verification keys on
   **all** instances that can receive uploads or burns. Choose a Warehouse
   upload audience distinct from the provider exchange audience. Leave the
   signing key ID and KMS key ID unset for verify-only operation. Verify-only
   startup requires public keys and no KMS connection.
3. Deploy the JWT-aware code with issuance disabled to both mint route
   aliases. Remove older mint workers from routing and drain their in-flight
   requests before opting in clients. Those workers accept the extra field
   and return a macaroon. Clients expecting a JWT should reject an
   unexpected token family even if the exchange reports success.
4. Enable issuance on the desired mint instances by selecting a signing
   `kid` from the configured public key map and its matching RSA KMS key.
   Startup binds the local verification key to KMS's public key and the
   resolved immutable key ARN. A bare UUID or multi-Region key ID must match
   the ARN resource. A full alias ARN also pins its partition, account and
   region. Configure the endpoint or stub and keys for
   the local trial before starting a signer.
5. Confirm that Celery Beat schedules `delete_expired_publisher_jwts` and a
   worker runs it hourly (minute 15). The task reports the count as
   `warehouse.oidc.expired_publisher_jwts_deleted`. Expiration is checked
   during authorization, independently of cleanup.

## Rotate, stop or recover

For routine rotation, distribute the new public key under a new `kid` while
retaining the old public key. Reload every verifier, then switch issuers to
the new signer and matching immutable KMS key. Record when the **last**
old signer stopped issuing. Keep the old verifier through the last possible
expiration (300 seconds plus the deployment's clock uncertainty), so old
tokens can still upload or burn in the overlap window.

Stop opt-in requests before returning older mint workers to service.
To stop issuance, remove both signing settings on all mint instances. Keep
the issuer, upload audience, public keys and registry available while live
tokens expire. Keep every burn request on a JWT-aware worker through this
interval. An older burn worker returns HTTP 202 for a Warehouse JWT and
leaves its registry entry active. After draining the tokens, remove
verification settings and reload.
The additive table can stay in place through an application rollback. If
removing the schema, first drain users of the table, including in-flight
requests, queued cleanup jobs and their scheduler. Use the trial's migration
code for the downgrade. On a disposable Compose instance at the trial head:

```sh
docker compose run --rm web python -m warehouse db current
docker compose run --rm web python -m warehouse db downgrade 4d1c7a6bde9f
```

A database restore can resurrect a row deleted by a burn. Before accepting
uploads against a restored registry, retire the affected verification keys
or keep verification disabled until every token signed before the restore
has expired. Disable issuance during this recovery window. Re-enable with
a consistent registry and key configuration.

For issuance, the resolved key ARN must match the partition and region of the actual KMS client. This includes the SDK default region. Forked workers keep the validated region when opening their own connections.

Cleanup retains expired rows for one additional token lifetime. This prevents
a cleanup worker with a small clock lead from removing a registration while
a verifier still considers the token valid. Upload and burn continue to
enforce the original signed expiration.


Both JWT and default macaroon exchanges reserve each provider-supplied JTI
with an atomic Redis SET NX and absolute expiry. A second SET with NX
and GET reads back the first command’s per-attempt marker. Both use the
same deadline. Redis 7.0 or newer supports this combination. The commands
share one network round trip and use the existing replay-key permissions. A failed confirmation can leave the assertion spent. Obtain a
fresh provider assertion after service recovery. Credential routes omit
sampled Sentry transactions because their child spans can contain replay
keys. Redacted error events still report operational failures.

Credential parsing checks JSON syntax before decoding, so malformed documents stay out of decoder exceptions. Redis uses the existing replay-key bytes. Opaque key arguments keep assertion IDs out of tracing diagnostics. Provider warnings identify the publisher class and failed claim rule. An ordinary macaroon authentication outage denies the request, and burn reports a service error so clients can retry.

Google's required `email_verified` claim must be the JSON boolean `true`.
This check applies to both exchange formats. Before relying on it, drain
older exchange workers and allow credentials they issued to expire. A default
macaroon can remain usable for 900 seconds and an upload JWT for 300 seconds.
Keep the verification key overlap for the whole JWT retirement interval.

### Provider verification and history

Discovery and key-set requests, including redirects, use HTTPS. The discovery
issuer must exactly match the registered issuer. Publish one eligible public
RS256 verification key per key ID. Repeating the same public key with different
descriptive metadata is harmless. Two different eligible keys with the same ID
make that ID unusable. Private RSA parameters and encryption-only keys are
ineligible. The new Redis key-set and refresh-cooldown prefixes start cold. Give
the discovery client access to both before updating workers, including workers
that issue only macaroons. The assertion replay keys remain shared during the
rollout. Drain old exchange workers before relying on the new checks.

Project and file history can link to a signed provider commit. A full Git
object ID is public provenance. A local comparison recovered that ID from an
event written before the test account existed, then used it as a first factor
after the account chose the same ID as its password. A verified artifact
certificate can also publish that ID independently of history. Filtering
malformed revisions cannot distinguish this deliberate collision. The
separately applicable corroboration fallback preserves links backed by matching
verified artifact evidence and drops legitimate unattested links. Keep signing
disabled pending the maintainer decision on that tradeoff.
