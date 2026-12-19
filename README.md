# AuthKit

**Sign-in, second factors and token lifecycle for your own apps.** AuthKit is a self-hosted
OAuth 2.1 / OpenID Connect issuer. People sign in once at AuthKit (password plus an authenticator
app), your web apps get them back with the authorization code flow and PKCE, and your APIs get
short-lived opaque access tokens they can check. Administrators run it from a web console with
two-person approval for the dangerous changes, and every security event lands in an audit log.
When something goes wrong, AuthKit cuts access off fast: a replayed refresh token revokes its whole
token family, and disabling an account or an app kills its live tokens and sessions at once.

![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF) ![Java 21](https://img.shields.io/badge/Java-21-orange) ![Spring Boot 4.2](https://img.shields.io/badge/Spring%20Boot-4.2-green) ![Spring Authorization Server](https://img.shields.io/badge/Spring%20Security-7.2-brightgreen) ![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-blue) ![Tests: 255](https://img.shields.io/badge/tests-255-success) ![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue)

<p align="center">
  <img src="docs/screenshots/07-console-overview.png" width="49%" alt="Admin console overview with the security events chart">
  <img src="docs/screenshots/02-demo-app-signed-in.png" width="49%" alt="The demo app after signing in with AuthKit, showing the ID token claims">
</p>

> **Version 1.0.0.** Built from the AuthKit design plan. Fifteen of its 18
> capabilities are in, end to end; passkeys, step-up re-authentication and an external key
> management service are on the [roadmap](docs/ROADMAP.md). Everything here runs on your machine
> with synthetic accounts.

---

## Contents

- [What it does](#what-it-does)
- [Architecture](#architecture)
- [Quick start](#quick-start) (one-command demo, Docker Compose, PostgreSQL)
- [The demo, chapter by chapter](#the-demo-chapter-by-chapter)
- [Screenshots](#screenshots)
- [Tests and quality](#tests-and-quality)
- [Configuration](#configuration)
- [Plan coverage](#plan-coverage)
- [Security](#security)
- [Documentation](#documentation)

## What it does

**For people signing in**
- Password plus an **authenticator app (TOTP, RFC 6238)**. Codes work once; the ID token's `amr`
  claim tells apps how someone signed in (`["pwd"]` or `["pwd","otp"]`).
- **Ten recovery codes** for a lost phone. A recovery code only opens a restricted session that can
  set up a new authenticator, nothing else, and each code works once.
- A **consent screen** for third-party apps, remembered per app and scope, and an account page
  listing every app with access, with "Remove access" and "Forget my answer".
- Invitation-only accounts, Argon2id password hashes, a 15-character minimum and a blocklist instead
  of composition rules. Changing your password signs you out everywhere else.

**For apps and APIs**
- **Authorization code + PKCE (S256) only.** Exact redirect URIs, one-time codes; a replayed code
  also revokes the tokens it produced.
- **Opaque access tokens (5 minutes) with audience-restricted introspection.** Only the API a token
  was meant for gets `active: true`.
- **Refresh token families with reuse detection.** Every refresh rotates; an old token coming back
  revokes the family. Checked under row locks: 20 parallel refreshes give at most one winner.
- **Signed ID tokens with persisted, rotatable keys.** A new key is published before it is used and
  an old one stays in the JWKS for a grace period, so apps never see a signature they can't check.
- RFC 7009 revocation, OIDC discovery, UserInfo and RP-initiated logout.

**For administrators** (web console at `/admin`)
- **Accounts:** invite, disable, reactivate, grant roles (`ADMIN`, `AUDITOR`), reset second factors.
- **Two-person rule:** making someone an administrator, or resetting their factors, creates an
  approval request that a *different* administrator must approve. Neither the requester nor the
  target can approve it.
- **App registry:** register apps (secret shown once), rotate secrets, disable an app (its grants
  are revoked and new sign-ins refused).
- **Signing keys:** stage the next key, rotate, see which keys are published.
- **Audit:** every security event with actor, target, outcome and request id; filter, page, export as
  CSV or JSON Lines (formula-safe CSV; no token or code values are ever logged). Auditors can read,
  not change.
- **Abuse controls:** database-backed limits per account, per source address, for second-factor
  guesses and per client at the token endpoint.

**For operators:** health and readiness probes, Prometheus metrics (loopback only), request ids
on every log line and audit event, startup checks that refuse unsafe configuration, an append-only
audit table on PostgreSQL, and a retention job.

## Architecture

```mermaid
flowchart LR
    subgraph Browser
      U[Person]
    end
    subgraph ISS[AuthKit issuer :9000]
      L[Sign-in<br/>password + TOTP] --> S[Session<br/>epoch-checked]
      S --> AZ[Authorization server<br/>code + PKCE, consent]
      AZ --> T[Token service<br/>families, rotation]
      T --> I[Introspection<br/>audience check]
      C[Admin console<br/>accounts, apps, keys,<br/>approvals, audit]
      K[Signing keys<br/>NEXT, ACTIVE, RETIRED]
      A[(Audit log)]
      R[Rate limits]
    end
    DB[(PostgreSQL 16<br/>or H2 for the demo)]
    RP[Demo web app :8081<br/>OIDC client]
    API[Demo API :8082<br/>resource server]

    U -->|sign in| L
    U --> RP
    RP -->|code + PKCE| AZ
    RP -->|token, refresh, revoke| T
    RP -->|Bearer token| API
    API -->|introspect| I
    U --> C
    AZ -. signs ID tokens .-> K
    T --> DB
    C --> DB
    A --> DB
    R --> DB
```

| Module | What it is |
|---|---|
| `authkit-core` | Plain Java rules with no framework: TOTP, Base32, AES-256-GCM seed encryption with a keyring, recovery codes, password and login-name policy, roles and approval rules, redirect URI matching, token digests, fixed-window limits |
| `issuer-app` | The Spring Boot issuer: Spring Authorization Server configuration, two-step sign-in, account and security pages, admin console, audit, rate limits, Flyway migrations (H2 and PostgreSQL) |
| `walkthrough` | A headless OAuth client that drives the whole system over real HTTP: the scripted demo and the end-to-end checks |
| `demo-api` | A protected API that checks tokens by introspection plus an audience check |
| `demo-rp` | A server-side web app that signs people in with AuthKit, calls the API and refreshes its token |

More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quick start

You need **Java 21**. Maven comes with the project (`./mvnw`).

### 1. Build, lint and test

```bash
./mvnw -B verify          # Checkstyle, then 255 tests (unit tests and real HTTP flows)
```

### 2. Run the demo

```bash
./mvnw -B package -DskipTests
scripts/demo.sh           # Windows: scripts\demo.ps1
```

This starts the issuer (in-memory database, demo accounts), the demo API and the demo web app,
runs the 18-chapter walkthrough against them and leaves everything running:

| Open | Sign in as |
|---|---|
| Demo web app: http://127.0.0.1:8081 | `alice` / `tangerine kite under the bridge` |
| Admin console: http://localhost:9000/admin | `ada` / `lantern harbor seven quiet owls`, then the code from `scripts/totp.sh ada` |
| Auditor view of the console | `max` / `silver compass reads the old map`, code from `scripts/totp.sh max` |

The demo authenticator seeds are published on purpose: `scripts/totp.sh` prints the current code,
like a phone would. `scripts/demo.sh --ci` stops everything after the walkthrough and exits with
its result.

### 3. Or with Docker Compose (PostgreSQL included)

```bash
docker compose up --build
```

PostgreSQL 16, the issuer, the demo API and the demo web app, all bound to localhost. Same URLs and
accounts as above. The images run as a non-root user, and the issuer image has a readiness health
check.

### 4. The issuer on PostgreSQL, apps from the command line

```bash
docker compose up -d postgres
java -jar issuer-app/target/authkit-issuer.jar --spring.profiles.active=postgres,demo
java -jar walkthrough/target/authkit-walkthrough-1.0.0-all.jar http://localhost:9000
```

### 5. Run for real (no demo data)

```bash
export AUTHKIT_ISSUER=https://id.example.com
export AUTHKIT_TOKEN_DIGEST_KEY=$(openssl rand -base64 32)
export AUTHKIT_ENCRYPTION_KEY=$(openssl rand -base64 32)
export AUTHKIT_BOOTSTRAP_ADMIN=you
java -jar issuer-app/target/authkit-issuer.jar --spring.profiles.active=postgres
```

AuthKit prints a one-time invitation link for the first administrator, who must set up an
authenticator before the console opens. See [docs/OPERATIONS.md](docs/OPERATIONS.md).

## The demo, chapter by chapter

`scripts/demo.sh` runs a client that does everything a browser and two apps would, over real HTTP,
and checks each result (67 checks):

| # | Chapter |
|---|---|
| 1 | Discovery and the published signing keys |
| 2 | Alice signs in to the demo app (authorization code + PKCE S256) |
| 3 | Introspection is limited to the API the token was issued for |
| 4 | UserInfo and the demo API accept the access token |
| 5 | Refresh rotates the refresh token |
| 6 | Replaying the old refresh token revokes the whole family |
| 7 | The app signs Alice out with the revocation endpoint |
| 8 | A replayed authorization code is refused and kills the tokens it issued |
| 9 | Ada (an administrator) needs her password and an authenticator code |
| 10 | A third-party app asks Alice for permission first |
| 11 | Ada disables Alice from the console |
| 12 | Ada invites Dana; making her an administrator takes a second admin |
| 13 | Dana is now an administrator, so she must set up an authenticator app |
| 14 | Dana lost her phone: a recovery code lets her set up a new one, nothing more |
| 15 | Ada registers an app; its secret is shown once and can be rotated or switched off |
| 16 | Ada rotates the ID token signing key without breaking anyone |
| 17 | Guessing passwords for one account gets throttled |
| 18 | Audit log, export and operations endpoints |

Sample output:

```text
2. Alice signs in to the demo app (authorization code + PKCE S256)
   redirected back with a one-time code (128 chars) and the same state
   [ok]   code exchanged for tokens
   access token  QkZT5Jvj...FuPw  (opaque, 299s)
   refresh token e8PzeiZg...sOU4
   ID token      sub=alice aud="demo-rp" amr=["pwd"] kid=ak-ab2219d5-b73c
   [ok]   access token is opaque (not a JWT)
   [ok]   ID token says how Alice signed in: amr=["pwd"]

3. Introspection is limited to the API the token was issued for
   [ok]   demo app asking about its own token gets active=false
   [ok]   demo API gets active=true, aud=["authkit-demo-api"], scope=notes.read openid profile

9. Ada (an administrator) needs her password and an authenticator code
   [ok]   after the password the issuer asks for a code (/login/verify)
   [ok]   the password alone does not open the account page
   [ok]   with the code, Ada is signed in and her ID token says amr=["pwd","otp"]
   [ok]   an older code than the last one used is refused

All 67 checks passed.
```

![Security events recorded during one demo run](docs/charts/demo-audit-events.png)

## Screenshots

| | |
|---|---|
| ![Sign in](docs/screenshots/01-sign-in.png) Sign in | ![Second factor](docs/screenshots/06-second-factor.png) Authenticator code |
| ![Consent](docs/screenshots/05-consent.png) Consent for a third-party app | ![Demo API call](docs/screenshots/03-demo-app-calls-api.png) The demo app calls the API |
| ![Account](docs/screenshots/04-account-apps-and-sessions.png) Apps with access to your account | ![Security](docs/screenshots/13-account-security.png) Sign-in security |
| ![Accounts](docs/screenshots/08-console-accounts.png) Console: accounts and invitations | ![Apps](docs/screenshots/09-console-apps.png) Console: app registry |
| ![Keys](docs/screenshots/10-console-signing-keys.png) Console: signing keys | ![Approvals](docs/screenshots/11-console-approvals.png) Console: two-person approvals |
| ![Audit](docs/screenshots/12-console-audit.png) Console: audit log and export | ![Overview](docs/screenshots/07-console-overview.png) Console: overview |

The screenshots come from a live demo run (`scripts/screenshots.py`, Qt WebEngine under xvfb).

## Tests and quality

```bash
./mvnw -B verify                  # lint + all tests
./mvnw -B checkstyle:check        # lint only
```

![255 automated tests, by module](docs/charts/tests-by-module.png)

| Area | What is covered |
|---|---|
| Core rules (142) | TOTP against the RFC 6238 vectors and its time window, Base32, seed encryption and keyring rotation, recovery code format and single use, password and login policy, role and approval rules (requester and target can't approve), redirect URI matching, token digests, fixed-window limits |
| Issuer over real HTTP (85) | The whole walkthrough; second factor (code reuse, older codes, wrong codes, throttling, recovery codes, restricted sessions); console (invitations, two-person approvals, app registry, key rotation, auditor is read-only); account security (password change ends other sessions, authenticator moves, new recovery codes); operations (health, metrics, request ids, CSV and JSON Lines export, formula-safe cells); rate limits; 20 parallel refreshes of one token |
| Demo API (8) | Which routes need a token or the `notes.read` scope; tokens for another API, inactive tokens and tokens with no audience are refused (against a fake introspection endpoint) |
| Demo web app (7) | Sign-in starts a PKCE S256 code request, the claims page, the API error page, the localhost redirect |
| Walkthrough helpers (13) | PKCE challenge, CSRF parsing, form encoding, JWT decoding, demo seeds |

CI (`.github/workflows/ci.yml`) runs four jobs: lint and tests; the scripted demo; the walkthrough
against a PostgreSQL 16 service (and a check that the audit table refuses updates); and the three
Docker images plus `docker compose up` coming up healthy.

## Configuration

Everything is under `authkit.*` in `issuer-app/src/main/resources/application.yml`. The common
settings have environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `AUTHKIT_ISSUER` | `http://localhost:9000` | Issuer URL. Must be https unless loopback. Never taken from the Host header. |
| `AUTHKIT_TOKEN_DIGEST_KEY` | none (required) | Base64, 32+ bytes. HMAC key for stored token and code digests. |
| `AUTHKIT_ENCRYPTION_KEY` | none (required) | Base64, 32 bytes. Encrypts TOTP seeds and private signing keys (AES-256-GCM keyring). |
| `AUTHKIT_BOOTSTRAP_ADMIN` | none | Login of the first administrator; an invitation is printed at startup. |
| `AUTHKIT_DB_URL`, `AUTHKIT_DB_USER`, `AUTHKIT_DB_PASSWORD` | local PostgreSQL | With the `postgres` profile. |

Token lifetimes, rate limits, the approval window, audit retention, signing key overlap and the
second-factor policy are described in [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## Plan coverage

| Capability | Status in 1.0.0 |
|---|---|
| C001 Deployment identity and secure config | Done: configured issuer, startup checks, required keys |
| C002 Invitation and account lifecycle | Done |
| C003 Password verifier | Done (Argon2id, length and blocklist policy) |
| C004–C005 Passkeys (WebAuthn) | Roadmap |
| C006 Authenticator app (TOTP) | Done, required for administrators and auditors |
| C007 Recovery and credential lifecycle | Done: recovery codes, password change, factor reset with approval |
| C008 Browser sessions and step-up | Sessions with epoch invalidation and an absolute lifetime; step-up re-auth on the roadmap |
| C009 Client registration and consent | Done: console registry, consent screen, remembered answers |
| C010 Authorization code and PKCE | Done |
| C011 OIDC claims, discovery and JWKS | Done, including `amr` and `auth_time` |
| C012 Opaque access and introspection | Done, audience-restricted |
| C013 Refresh token families | Done, with reuse detection under row locks |
| C014 Revocation and logout | Done |
| C015 Administrator authorization and approvals | Done: roles and two-person approvals |
| C016 Abuse controls and budgets | Done: per-account, per-source, second-factor and per-client limits |
| C017 Redacted audit and observability | Done: audit with request ids, export, metrics, append-only on PostgreSQL |
| C018 Durable storage and key lifecycle | Persisted, encrypted, rotatable signing keys; external KMS and backup tooling on the roadmap |

## Security

AuthKit implements no cryptographic algorithm itself. Spring Security 7.2 and its authorization
server (OAuth/OIDC, JOSE via Nimbus), BouncyCastle (Argon2id) and the JDK (HMAC-SHA256,
AES-256-GCM, `SecureRandom`) do that. The threat model is in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and the reporting policy in [SECURITY.md](SECURITY.md).

Every password, key, seed and client secret in this repository is a **published demo value** for
the `demo` profile (`…change-me…`, `ZGVtby1vbmx5…`, `DEMO…SEED…`). Never enable the `demo` profile
anywhere but your own machine.

## Documentation

| Document | What's in it |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Modules, the sign-in states, token families, the key lifecycle, the data model |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | What AuthKit defends against, how, and what it doesn't |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | First administrator, key rotation, backups, metrics, incident steps |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Every setting with its default |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Passkeys, step-up, KMS and the rest |
| [CHANGELOG.md](CHANGELOG.md) | What changed since the beta |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Build, lint, test and screenshot commands |

## License

Apache License 2.0. See [LICENSE](LICENSE).

---

Part of [my software portfolio](https://ariovistas.github.io): projects across AI, security, cloud, DevOps, backend and web.
