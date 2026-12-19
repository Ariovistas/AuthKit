# Threat model

What AuthKit defends against, how, and what it leaves to the people who run it. Each row names
the code or test that backs it, so the claim can be checked.

## Assets

* Accounts and their sessions, especially administrators and auditors.
* Tokens: authorization codes, access tokens, refresh tokens, ID tokens.
* Signing keys and authenticator seeds.
* The audit trail.

## Trust boundaries

* Browser ↔ issuer (public internet in a real deployment, TLS terminated in front of AuthKit).
* Relying party ↔ issuer (back channel: token, introspection, revocation).
* Issuer ↔ database. A database read alone should not hand out working secrets.
* Administrators ↔ each other: one administrator alone should not be able to take over others.

## Threats and controls

| Threat | Control | Where |
|---|---|---|
| Password guessing and stuffing | Argon2id hashes, length and blocklist policy, per-account and per-source limits, audited throttling | `PasswordPolicy`, `LoginThrottleFilter`, `ratelimit` |
| Stolen password | Second factor required for administrators and auditors; codes accepted once and only within ±1 time step | `Totp`, `mfa` |
| Guessing the second factor | Separate per-account limit on code attempts | `limits.second-factor-per-account` |
| Lost phone used as an excuse to grab an account | Recovery code gives a restricted session that only reaches the security page; factor reset for others needs a second administrator | `SignIn`, `approvals` |
| Authorization code interception | PKCE S256 required, codes short-lived and single use, exact redirect URI matching | `RedirectUris`, Authorization Server config |
| Token theft from the database | Tokens, codes and invitations stored only as keyed digests | `TokenDigester` |
| Refresh token replay | Rotation on every use; reuse revokes the whole family, under a row lock | `token` package, `IssuerFlowTest` |
| Token used against the wrong API | Introspection reports the audience; the demo API refuses others | `scope-audiences`, `DemoApiTest` |
| Seed or private key leak from a backup | AES-256-GCM with a keyring; key ids stored with the ciphertext | `SeedCipher` |
| Key compromise | Rotation NEXT → ACTIVE → RETIRED with overlap, from the console | `keys` |
| Session fixation and old sessions after a password change | New session id on sign-in; security epoch ends older sessions | `SignIn`, `account` |
| A rogue or careless administrator | Two-person approval for role grants, factor resets and other sensitive actions; the requester cannot approve | `ApprovalRules`, `approvals` |
| Disabled app keeps working | Disabled apps are refused at the authorization endpoint | `DisabledClientFilter` |
| Cross-site request forgery | CSRF tokens on every form | Spring Security |
| Clickjacking and injected scripts | Strict Content-Security-Policy, `frame-ancestors 'none'` | `AuthorizationServerConfig` |
| Spreadsheet formula injection through audit export | CSV cells starting with `= + - @`, tab or carriage return are escaped | `AuditExportTest` |
| Covering tracks | Audit append-only on PostgreSQL (trigger refuses UPDATE; DELETE only by the retention job) | `db/migration` |
| Metrics scraping from outside | Prometheus endpoint answers only the issuer's own host | `ops` |
| Secrets in logs | Audit and logs carry request ids and event types, never passwords, codes or tokens | `audit` |

## Out of scope / left to the operator

* TLS termination, HSTS at the edge, and network isolation of the database.
* Storing `AUTHKIT_ENCRYPTION_KEY` and `AUTHKIT_TOKEN_DIGEST_KEY` in a real secret manager.
* Database backups (they contain encrypted seeds and keys, which is the point of the keyring).
* Passkeys (WebAuthn) and step-up re-authentication are on the [roadmap](ROADMAP.md).
* This is a portfolio project. It has not had an external security review.
