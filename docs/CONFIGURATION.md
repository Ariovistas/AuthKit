# Configuration

All settings live under `authkit.*` in `issuer-app/src/main/resources/application.yml`. Any of them
can be set as an environment variable (`AUTHKIT_ACCESS_TOKEN_TTL=10m`) or a command-line flag
(`--authkit.access-token-ttl=10m`). The issuer checks them at startup and refuses to start when a
required one is missing or unsafe.

## Required for a real run

| Variable | Meaning |
|---|---|
| `AUTHKIT_ISSUER` | Public base URL of the issuer, e.g. `https://login.example.test`. Goes into every token |
| `AUTHKIT_TOKEN_DIGEST_KEY` | Base64 of 32+ random bytes. Keys the digests of tokens, codes and invitations |
| `AUTHKIT_ENCRYPTION_KEY` | Base64 of exactly 32 random bytes. Encrypts authenticator seeds and private signing keys |
| `AUTHKIT_BOOTSTRAP_ADMIN` | Login name of the first administrator; an invitation link for it is printed once on first start |

Generate keys with `openssl rand -base64 32`. The demo profile ships fixed, obviously fake values
so it starts with no setup. Never use them anywhere else.

## Database

| Variable | Default |
|---|---|
| profile `postgres` | off (H2 in memory when off) |
| `AUTHKIT_DB_URL` | `jdbc:postgresql://localhost:5432/authkit` |
| `AUTHKIT_DB_USER` | `authkit` |
| `AUTHKIT_DB_PASSWORD` | `authkit` (local development only) |

## Lifetimes

| Setting | Default | Notes |
|---|---|---|
| `authkit.access-token-ttl` | `5m` | Opaque access tokens |
| `authkit.refresh-token-ttl` | `7d` | Each refresh token in a family |
| `authkit.family-absolute-lifetime` | `30d` | A family ends after this, however often it is refreshed |
| `authkit.authorization-code-ttl` | `5m` | |
| `authkit.invitation-ttl` | `72h` | |
| `authkit.session-absolute-lifetime` | `8h` | Browser sessions at the issuer |
| `authkit.step-up-window` | `5m` | Reserved for step-up re-authentication |
| `authkit.signing-key-overlap` | `48h` | How long a retired key stays in the JWKS |
| `authkit.approval-ttl` | `24h` | Pending approvals expire after this |
| `authkit.audit-retention` | `90d` | Older audit events are removed by the housekeeping job |
| `authkit.housekeeping-cron` | `0 17 3 * * *` | When the retention job runs |

## Keyring

```yaml
authkit:
  encryption-keys:
    k1: ${AUTHKIT_ENCRYPTION_KEY:}
    k2: ${AUTHKIT_ENCRYPTION_KEY_2:}
  active-encryption-key: k2
```

New secrets are encrypted with the active key; older ones still decrypt with the key id stored next
to them. To rotate: add a key, make it active, keep the old one listed until everything has been
re-encrypted (authenticators re-enrolled, signing keys rotated past it).

## Second factor

| Setting | Default |
|---|---|
| `authkit.mfa.required-for-admins` | `true`. Administrators and auditors must set up an authenticator before they can do anything else |
| `authkit.mfa.issuer-label` | `AuthKit`. The name shown in authenticator apps |

## Rate limits

| Setting | Default |
|---|---|
| `authkit.limits.login-per-account` / `-window` | 5 per 5m |
| `authkit.limits.login-per-source` / `-window` | 30 per 1m (120 in the demo profile, so the walkthrough can run twice) |
| `authkit.limits.second-factor-per-account` / `-window` | 5 per 5m |
| `authkit.limits.token-per-client` / `-window` | 300 per 1m |

## Scopes

```yaml
authkit:
  scope-audiences:
    "[notes.read]": authkit-demo-api        # introspection adds this audience
  scope-descriptions:
    "[notes.read]": Read your notes in the Notes API   # shown on the consent screen
```

## Demo apps

| App | Setting | Default |
|---|---|---|
| demo-api | `AUTHKIT_ISSUER` | `http://localhost:9000` |
| demo-rp | profile `docker` | Splits browser-facing and internal issuer URLs for Compose (`AUTHKIT_PUBLIC_URL`, `AUTHKIT_INTERNAL_URL`) |
