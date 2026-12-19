# Architecture

AuthKit is a small OpenID Connect issuer for one deployment. It signs people in, issues tokens to
registered apps, and gives administrators a console with two-person approvals and an audit trail.
This page explains how the pieces fit and where each rule lives.

## Modules

| Module | Depends on | Responsibility |
|---|---|---|
| `authkit-core` | nothing but the JDK and BouncyCastle | Security rules with no framework, so they are easy to read and test: TOTP (RFC 6238), Base32, AES-256-GCM seed encryption with a keyring (`SeedCipher`), recovery codes, password and login-name policy, roles and approval rules, redirect URI matching, keyed token digests, fixed-window limits |
| `issuer-app` | `authkit-core`, Spring Boot, Spring Authorization Server | The issuer: protocol endpoints, sign-in, account pages, admin console, audit, rate limits, key management, Flyway migrations |
| `walkthrough` | JDK `HttpClient` only | A headless client that drives the system over real HTTP. It is both the scripted demo and the end-to-end test |
| `demo-api` | Spring Security resource server | Example API that checks opaque tokens by introspection and refuses tokens meant for another audience |
| `demo-rp` | Spring Security OAuth2 client | Example server-side web app: sign-in with code + PKCE, calls the API, refreshes, revokes on sign-out |

## Packages in the issuer

| Package | What lives there |
|---|---|
| `config` | `AuthKitProperties` (all settings, validated at startup), security filter chains, Authorization Server setup, CSP and headers |
| `account` | Accounts, invitations, password checks, two-step sign-in (`SignIn`), session epochs |
| `mfa` | Authenticator enrolment, code checks (each code accepted once), recovery codes, QR codes |
| `clients` | App registry on top of the Authorization Server's client table: policies, secret rotation, disable/enable |
| `token` | Opaque access tokens, refresh token families with reuse detection, introspection with audience checks, revocation |
| `keys` | RSA 3072 signing keys with states NEXT → ACTIVE → RETIRED, encrypted at rest, published in the JWKS |
| `approvals` | Two-person approvals for sensitive admin actions |
| `audit` | Audit events, request ids, paging, CSV and JSON Lines export, metrics counter, retention job |
| `ratelimit` | Database-backed fixed-window buckets |
| `web` | Page controllers, request id filter, charts for the console |
| `ops` | Startup checks and operational endpoints |
| `demo` | Demo data, only active with the `demo` profile |

## Sign-in flow

```mermaid
sequenceDiagram
    participant B as Browser
    participant RP as Demo web app
    participant I as AuthKit issuer
    participant API as Demo API
    B->>RP: open app
    RP->>B: redirect to /oauth2/authorize (code + PKCE S256)
    B->>I: /login: name + password
    I->>B: /login/verify: authenticator code (or recovery code)
    I->>B: /oauth2/consent (first time per app and scope)
    I->>RP: redirect with code
    RP->>I: /oauth2/token (code + verifier)
    I->>RP: ID token (JWT, RS256), opaque access token, refresh token
    RP->>API: GET /notes, Bearer access token
    API->>I: /oauth2/introspect
    I->>API: active, aud, scope
    API->>RP: notes
```

* A password alone never makes a full session. Accounts with an authenticator must pass the
  second step; administrators and auditors without one are sent to set one up before anything else.
* A recovery code gives a **restricted** session that can only reach the security page, so a lost
  phone can be replaced without opening the console.
* Each session carries the account's epoch. Changing the password, resetting factors or
  disabling the account bumps the epoch and ends every older session.

## Tokens

* **ID tokens** are JWTs signed with the ACTIVE RSA key. They carry `amr` (`pwd`, `otp`) and
  `auth_time`.
* **Access tokens** are opaque. The database stores only a keyed digest, so a database read does
  not give working tokens. APIs check them by introspection, and AuthKit adds the audience
  (from `scope-audiences`) so an API can refuse a token meant for someone else.
* **Refresh tokens** rotate on every use and belong to a family. Using an old one marks the whole
  family as stolen and revokes it, under a row lock so two parallel refreshes cannot both win.
  A family also has an absolute lifetime.

## Signing keys

```
NEXT --(rotate)--> ACTIVE --(rotate)--> RETIRED --(after overlap)--> removed from JWKS
```

The NEXT key is published early so relying parties cache it before it signs anything. After a
rotation the old key stays in the JWKS for `signing-key-overlap` so tokens it signed still verify.
Private keys are encrypted with the keyring before they reach the database.

## Data

Flyway migrations live in `issuer-app/src/main/resources/db/migration` and run on H2 (demo) and
PostgreSQL 16.

| Table | Purpose |
|---|---|
| `oauth2_registered_client`, `oauth2_authorization`, `oauth2_authorization_consent` | Spring Authorization Server's own tables |
| `account` | People, roles, status, password hash (Argon2id), security epoch |
| `invitation` | One-time invitation links (stored as digests) |
| `totp_credential` | Encrypted authenticator seeds and the last accepted time step |
| `recovery_code` | Digests of recovery codes |
| `client_policy` | AuthKit's extra rules per app: kind, active or disabled, consent required, secret version |
| `token_family`, `refresh_token_generation` | Refresh token families and their rotations |
| `signing_key` | Encrypted signing keys and their state |
| `approval_request` | Pending and decided two-person approvals |
| `rate_bucket` | Fixed-window counters |
| `audit_event` | The audit trail (append-only on PostgreSQL) |

## Design choices

* **Core rules outside Spring.** Everything that decides yes or no on security sits in
  `authkit-core` with fast unit tests (142 of them), so the framework code stays thin.
* **The database is the only shared state.** Rate limits, sessions' epochs and keys all live in the
  database, so more than one issuer instance can run behind a load balancer.
* **The walkthrough is the contract.** It uses nothing but HTTP, so it tests what a real client sees,
  and the same program runs against the jar, Docker Compose and the PostgreSQL profile.
