# Trusted Publisher upload JWT trial

Run `make serve-jwt` to use the local KMS emulator. The
[local signing guide](getting-started.md#local-jwt-signing) includes a
repeatable upload and revocation example that needs no cloud account.

The OIDC exchange accepts an optional JSON field, `token_format`. Send
`"jwt"` to request a Warehouse RS256 upload credential. Check the response
for `success`, `token`, and `expires` (Unix seconds). Without that field
the exchange issues the existing fifteen-minute macaroon.

Use the JWT as an Authorization Bearer credential on the legacy upload route
for up to five minutes. Each upload checks the signed scope, registry and
project ACL. Upload history and attestations use the usual filtered OIDC
claims. Send the token in the JSON body of a POST to `/_/oidc/burn-token` to
revoke it. HTTP 202 also covers invalid, expired and previously revoked
credentials. Requests already authorized may complete.

When a provider supplies a `jti`, both mint formats use the same Redis replay
check. Without that claim, a valid assertion can be exchanged more than once.
Signing failure rolls back the request's database transaction. A previously
claimed Redis identifier remains consumed. Retry with a fresh assertion.

## Local exercise

Use the repository's Compose test environment, disposable PostgreSQL and test
RSA keys. Run from the checkout root:

```shell
make tests T="tests/functional/forklift/test_jwt.py tests/unit/oidc/test_jwt.py tests/unit/oidc/test_jwt_burn.py tests/unit/jwt"
```

The functional test signs provider assertions with a separate key from the
Warehouse signer and uses WebTest to mint, upload and burn. It substitutes a
local replay cache. The signing tests exercise the KMS adapter with Botocore's
Stubber and RSA signatures. No provider or cloud account is required.

## Verification, signing and rollback

1. Apply the Alembic revision `b9d2a7e4c610` atop `4d1c7a6bde9f`.
   It creates the `issued_jwts` registry and an index on its expiration column.
   Upgrade through `07f2e832c10d` to add the nullable audience purpose to the
   registry. New issuers persist the server-selected name (upload or API).
   Earlier trial processes can run against the expanded schema. Keep audience
   assignments stable until all older issuers and readers drain and their
   last possible token expires, including clock margin. Earlier issuers leave
   the purpose empty. Earlier readers enforce the signed audience string alone.
   Before dropping the column, stop issuing bound grants. Keep the verifier,
   burn handler and cleanup worker running through the last grant's lifetime
   and cleanup retention interval. Confirm that
   `SELECT count(*) FROM issued_jwts WHERE audience IS NOT NULL` returns zero.
   Then drain those workers and restore the prior application on every worker.
   Downgrade takes a table lock and refuses to discard a bound registration.
   After a lock timeout, finish draining readers and writers and retry from the
   current revision. Keep audience labels stable for remaining old grants.
   Schedule the hourly cleanup task through the usual Beat and worker setup.
   Before upgrading exchange workers, confirm their replay-cache ACL allows
   Redis 7.0 or newer `SET` on provider replay keys. Both formats pipeline
   the atomic reservation and its confirmation in one round trip.
2. By default Warehouse declines JWT issuance. To verify existing JWTs,
   configure `JWT_ISSUER`, distinct `JWT_UPLOAD_AUDIENCE` and
   `JWT_API_AUDIENCE`, and `JWT_VERIFICATION_KEYS` (a JSON mapping from key
   ID to exactly one RSA public key in PEM format). Both Warehouse audiences must
   differ from the provider exchange audience in `OIDC_AUDIENCE`. Keep signing settings absent on
   verify-only workers. All verifiers should have the new public key before
   issuance starts. Drain old exchange workers before opt-in clients send
   requests. A worker predating the trial can silently ignore `token_format`
   and issue a macaroon. Clients must check for the expected JWT response
   before use and reject an unexpected credential format.
3. On issuers, set both `JWT_SIGNING_KEY_ID` and `JWT_KMS_KEY_ID`. The signer
   checks KMS GetPublicKey against the configured verification key at startup
   and signs with the resolved key ARN. Grant only GetPublicKey and Sign on
   the intended RSA SIGN_VERIFY key. Upload and API audiences are selected by
   server-side route configuration. User-subject JWTs can carry project
   restrictions. Warehouse exposes no public user-token issuance endpoint.
4. For rotation, add the next public key under a new ID to every verifier.
   Switch issuers to the new signing ID and bound KMS key. Keep the previous
   key through the last issuance plus 300 seconds and a clock/rollout margin.
5. To roll back, remove both signing settings first and leave verification,
   revocation, and the registry running for that interval. Keep every burn
   on a JWT-aware worker. A pretrial worker returns HTTP 202 for a signed
   Warehouse JWT and leaves its registry row active. Before restoring older
   workers to either mint alias, stop clients from requesting JWTs. An older
   worker can issue a fresh 900-second macaroon even after every JWT expires.
   While clients still opt in, keep those routes on JWT-aware workers with
   issuance disabled. Once clients have stopped and the tokens have expired, disable
   verification and cleanup across the fleet. Downgrade the database only
   after the prior application revision is running everywhere. Use the trial
   migration image to downgrade to `4d1c7a6bde9f`. The prior image cannot
   resolve the installed trial revision. Downgrading drops all registry entries.

Restoring a registry snapshot taken before a burn can make the burned token
usable again. Stop issuance before recovery. On every verifier, retire the
affected public keys or hold verification disabled through the last possible
pre-recovery expiry and clock margin. Apply this to both audiences before
opening the restored deployment.

Use a fresh disposable database to compare candidate series. The reference
and the initial C checkpoint used the same trial migration ID with a smaller
registry schema. A database stamped by either trial needs its own recovery
plan. An upgrade to head alone will leave it without the typed subject
columns required by this candidate.

When setting an explicit AWS region, use a signing key in that region. Warehouse
checks the resolved key ARN against the configured region, key ID or alias authority
and verifies its RSA public key before enabling issuance.

The active KMS client resolves its region through boto configuration when the Warehouse region is absent. The returned key ARN must match the actual client region. Forked signing workers inherit the verified region and key ARN.

Each worker checks its actual KMS client partition and region against the pinned key ARN before signing.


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
