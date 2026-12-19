# Operations

How to run AuthKit outside the demo, and the routine jobs an operator does in the console.

## First start

1. Create a PostgreSQL 16 database and user (`compose.yaml` shows one).
2. Set the four required variables (see [CONFIGURATION.md](CONFIGURATION.md)) and start the issuer
   with the `postgres` profile:

   ```bash
   export AUTHKIT_ISSUER=https://login.example.test
   export AUTHKIT_TOKEN_DIGEST_KEY="$(openssl rand -base64 32)"
   export AUTHKIT_ENCRYPTION_KEY="$(openssl rand -base64 32)"
   export AUTHKIT_BOOTSTRAP_ADMIN=ada
   java -jar issuer-app/target/authkit-issuer.jar --spring.profiles.active=postgres
   ```
3. Flyway creates the tables. Because no administrator exists, the issuer logs a one-time
   invitation link for the bootstrap login. Open it, choose a password, and set up an authenticator.
4. Invite a second administrator from **Admin → Accounts**. Sensitive actions need two people.

## Health and metrics

| Endpoint | Use |
|---|---|
| `/actuator/health/liveness`, `/actuator/health/readiness` | Probes for a load balancer or orchestrator |
| `/actuator/prometheus` | Metrics, including a counter of security events by type. Answers only callers on the issuer's own host; scrape it with a sidecar or from the same machine |
| `/.well-known/openid-configuration`, `/oauth2/jwks` | Discovery and public keys for relying parties |

Every response carries `X-Request-Id`; the same id is in the log line and on any audit event, so a
support ticket with the id leads straight to what happened.

## Routine tasks

| Task | Where | Notes |
|---|---|---|
| Invite a person | Admin → Accounts | Invitation link valid for `invitation-ttl` |
| Grant a role, reset someone's factors | Admin → Accounts | Creates an approval; a second administrator approves under Admin → Approvals |
| Disable or reactivate an account | Admin → Accounts | Raises the account's security epoch, which ends its sessions and refresh token families |
| Register an app | Admin → Apps | The client secret is shown once |
| Rotate an app's secret | Admin → Apps → Rotate | The new secret is shown once; update the app with it |
| Disable an app | Admin → Apps | New sign-ins to it are refused |
| Revoke a grant | Admin → Grants | Ends that app's tokens for that person |
| Rotate signing keys | Admin → Keys | Publish next key, wait for relying parties to fetch the JWKS, then Rotate now |
| Look into an incident | Admin → Audit | Filter by type, person or request id; export CSV or JSON Lines |

## Key rotation, step by step

1. **Admin → Keys → Publish next key.** The new key appears in the JWKS but signs nothing.
2. Wait at least as long as your relying parties cache the JWKS (often an hour or a day).
3. **Rotate now.** NEXT becomes ACTIVE and signs new ID tokens; the old key becomes RETIRED.
4. The retired key stays published for `signing-key-overlap` (48h by default), then disappears.

## Rotating the encryption key

Add a second key id to `authkit.encryption-keys`, point `active-encryption-key` at it, and restart.
New seeds and keys use it; old ones still decrypt with their own key id. Keep the old key until
every old seed and signing key has been replaced.

## Audit retention

The housekeeping job (`housekeeping-cron`, 03:17 every day by default) deletes audit events older
than `audit-retention` and rate-limit counters older than a day. On PostgreSQL a trigger refuses
any other UPDATE or DELETE on `audit_event`, so export what you need to keep longer before it ages out.

## Backups

Back up the PostgreSQL database as usual. Seeds and private keys in it are encrypted, so store the
encryption keys **separately** from the backups; a backup without them cannot be read, and one with
them is as sensitive as the live system.

## Running more than one instance

All shared state (sessions' security epochs, rate limits, keys, approvals) is in the database, so
instances can run side by side. Browser sessions are per instance unless you add a shared session
store or sticky sessions at the load balancer.
