# Publisher upload JWT trial

Run `make serve-jwt` to use the local KMS emulator. The
[local signing guide](getting-started.md#local-jwt-signing) includes a
repeatable upload and revocation example that needs no cloud account.

The OIDC exchange accepts `{"token": "<provider assertion>", "token_format": "jwt"}`.
The successful response includes `success`, `token` and `expires` (Unix seconds).
Use the returned token as a Bearer credential on `POST /legacy/`; one credential
can upload multiple artifacts for five minutes. A client requesting a JWT must
reject a macaroon response from an older issuer. Omitting `token_format` retains
the existing 15-minute macaroon exchange and its supported authorization schemes.

The upstream provider signature, issuer and publisher lookup stay in
`warehouse.oidc.views.mint_token`. Both formats use the existing Redis replay
claim when the provider supplies a JTI. Assertions without a JTI have no replay
protection at this layer. Signing failures abort the database transaction, but a
previously consumed assertion JTI stays consumed in Redis.

`UploadJWTService.issue` selects the publisher UUID, configured audience, lifetime
and upload permission. `WarehouseJWTVerifier.verify` accepts the publisher upload
profile only. Each signed authorization detail grants upload either to a
canonical `project:<uuid>` or across the current publisher ACL when its
identifier is omitted. An unrecognized detail invalidates the entire token.
Burn authenticates the same signed profile and revokes the subject-bound JTI. `JWTSecurityPolicy.identity` gets the stored provenance for that
token and publisher. Every authorization checks the registry and JWT expiry and
evaluates the project's current ACL, including membership, freeze and project
lifecycle. After the native ACL allows the upload, one SQL statement confirms
that project status, publisher membership and all contributing direct, team and
organization users permit that publisher in the same database snapshot. This
includes the upload view's owning-organization standing requirement. It uses
the request's PostgreSQL connection. The final lookup confirms that the token
and its publisher still match the registry. An upload that already passed authorization may finish after a burn.

To revoke, send the returned JWT in the JSON `token` field to
`POST /_/oidc/burn-token`. This endpoint verifies the body token and deletes
only its matching registry row. A deleted publisher does not prevent revocation.
A 202 response acknowledges receipt. Server errors allow callers to retry.

## Startup, rotation and recovery

1. Migrate the database to revision `6e513d8bc74a` before enabling the feature.
   With all JWT settings absent, servers continue to issue only macaroons.
   Celery Beat schedules an hourly expired-row deletion on the worker.
2. Configure `JWT_ISSUER`, `JWT_UPLOAD_AUDIENCE` and `JWT_VERIFICATION_KEYS`
   (a JSON map of KIDs to RSA public PEMs) on every verifier. Keep the upload
   audience distinct from the upstream OIDC audience. This mode verifies and
   burns existing tokens without accessing KMS. Route both exchange aliases
   and all uploads and burns to JWT-aware workers before clients opt in.
   An older exchange worker can return a macaroon for a JWT request. An
   older burn worker returns HTTP 202 for a JWT and leaves it usable.
3. Enable issuance after all verifiers have the public key. Set
   `JWT_SIGNING_KEY_ID` to the corresponding KID and `JWT_KMS_KEY_ID` to the
   signing key or alias. Startup reads the public key once, checks the key
   material, usage and algorithm, and binds future signing calls to the
   returned key ARN in the SDK client's partition and region. When the SDK
   selects a default region, the signer retains it across Gunicorn forks.
   Each worker opens its own connection on first use. Use separate keys for provider assertions and Warehouse.
4. To rotate, add the new public PEM under a new KID everywhere, then reload
   issuers with the new pair of signing settings. Keep the old public key until
   every old issuer has stopped and its last credential has expired, allowing
   for clock skew and requests in flight.
5. To roll back, remove both signing settings and restart issuers. Keep the
   verifier settings and route burns to JWT-aware workers until all issued
   tokens expire. Then remove those settings,
   deploy code that no longer queries or cleans the registry, and only then
   run the downgrade to `4d1c7a6bde9f` using the trial migration image. The
   pretrial image cannot resolve the installed trial revision. Downgrade drops
   the registry table.

A database restore can bring back a registry row deleted by a successful
burn. Before accepting uploads against restored data, stop issuance on every
issuer. Keep verification disabled until all tokens issued before recovery
have expired, allowing for clock skew, or retire the affected public keys
on every verifier. Resume issuance only after the recovered registry and
key configuration agree.

## Local verification

In the repository test environment, run the following with disposable local
PostgreSQL and Redis. Tests generate ephemeral RSA keys. Keep AWS environment
credentials unset and direct any manual KMS tests to a local stub.

```sh
make tests T="tests/functional/forklift tests/unit/jwt tests/unit/oidc tests/unit/macaroons tests/unit/utils/test_security_policy.py"
make lint
```

The signer tests exercise the real KMS adapter against a local digest-signing
stub, including alias movement. The policy tests warm the request identity,
change the project association in SQL, and check the next authorization using
the same signed token and project object.

For the virtualenv fallback, use the repository's Python version and its
hash-locked dependencies from an approved offline cache or internal mirror.
The fixture creates and migrates a temporary database to the Alembic head.
Use the PostgreSQL role and port of a dedicated local cluster with permission
to create and drop test databases. Redis database 15 is for the trial only.

```sh
uv venv --python "$(cat .python-version)" .venv
uv pip install --python .venv/bin/python --require-hashes \
  -r requirements/main.txt -r requirements/tests.txt -r requirements/deploy.txt
mkdir -p warehouse/{admin/static,static}/dist
export PYTHONPATH="$PWD:$PWD/pyramid_components/src"
export WAREHOUSE_TEST_REDIS_URL=redis://127.0.0.1:57633/15
.venv/bin/python -m pytest -n0 --postgresql-host=127.0.0.1 \
  --postgresql-port=57632 --postgresql-user=postgres \
  --allow-hosts=127.0.0.1,localhost tests/functional/forklift \
  tests/unit/jwt tests/unit/oidc tests/unit/macaroons tests/unit/utils/test_security_policy.py
```

Credential routes omit query strings, referrers and Sentry frame locals from
diagnostics. Read-only mode returns a service error for compact burn requests
and enabled JWT exchanges because the registry transaction cannot commit.

When setting an explicit AWS region, use a signing key in that region. Warehouse
checks the resolved key ARN against the configured region, key ID or alias authority
and verifies its RSA public key before enabling issuance.

Each worker checks its actual KMS client partition and region against the pinned key ARN before signing.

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
