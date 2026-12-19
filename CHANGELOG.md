# Changelog

All notable changes to AuthKit. The format follows [Keep a Changelog](https://keepachangelog.com/)
and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-18

The beta's token core, built out into a full sign-in system with second factors, an admin
console, two-person approvals and operations support.

### Added
- **Authenticator apps (TOTP, RFC 6238).** Two-step sign-in (password, then code), codes that
  work once, setup page with a QR code and a manual key, seeds encrypted with AES-256-GCM under a
  rotatable keyring. Required for administrators and auditors: without one they get a restricted
  session that can only set it up.
- **Recovery codes.** Ten single-use codes per authenticator; a recovery code opens a restricted
  session that can only set up a new authenticator.
- **`amr` and `auth_time` in ID tokens**, so apps can tell `["pwd"]` from `["pwd","otp"]`.
- **Consent screen** for apps registered with "ask people first", with remembered answers,
  "Forget my answer" on the account page, and `access_denied` on Cancel.
- **Account security page:** change password (signs out other sessions), move the authenticator
  to a new phone, new recovery codes.
- **Admin console:** overview with a security-events chart, accounts (invite, disable,
  reactivate, roles, factor reset), apps, grants, signing keys, approvals and audit.
- **Two-person approvals** for granting administrator rights and resetting someone's factors.
  Neither the requester nor the target can approve or reject.
- **App registry in the console:** register (secret shown once), rotate the secret, disable
  (grants revoked, new sign-ins refused with a plain "This app is not available" page).
- **Persisted signing keys** with a NEXT, ACTIVE, RETIRED lifecycle and an overlap period, so key
  rotation never breaks a relying party. Private keys are encrypted at rest.
- **Rate limits** in the database: per account, per source address, for second-factor guesses and
  per client at the token endpoint. Throttling is audited.
- **Audit:** request id on every event and log line (`X-Request-Id`), cursor paging, filters, CSV
  (formula-safe) and JSON Lines export, the `AUDITOR` role, a Prometheus counter of security
  events, an append-only trigger on PostgreSQL and a daily retention job.
- **Walkthrough** grown to 18 chapters and 67 checks (two-step sign-in, consent, invitations
  with approvals, forced authenticator setup, recovery, app registry, key rotation, throttling,
  audit and operations). `scripts/demo.sh --ci` runs it as a pass/fail check.
- `scripts/totp.sh` prints the current code for the demo administrators.
- **Dockerfile** (one build, three non-root runtime images) and a **Compose** stack with PostgreSQL,
  the issuer and both demo apps.
- **CI workflow:** lint and tests, the scripted demo, the walkthrough on PostgreSQL 16 and the
  Docker images.
- **Checkstyle** lint in every build.
- **Tests:** 24 to 255 (core rules, second factor, console, account security, operations, rate
  limits, demo API, demo web app, walkthrough helpers).
- Docs: architecture, threat model, operations, configuration, roadmap; SECURITY.md,
  CONTRIBUTING.md; screenshots and charts.

### Changed
- Version 0.1.0-beta to 1.0.0.
- The signing key is no longer generated in memory at startup; restarts keep the same keys.
- Console and sign-in pages redesigned; no inline styles or scripts (strict CSP).
- The demo web app can reach the issuer by a different address than the browser does
  (`docker` profile, `demo-rp.revocation-uri`).

### Security
- A disabled app is refused at the authorization endpoint before any sign-in starts.
- Metrics are served to loopback callers only.

## [0.1.0-beta] - 2026-12-17

First working slice: invitation-only accounts, Argon2id passwords, authorization code + PKCE,
opaque access tokens with audience-restricted introspection, refresh token families with reuse
detection, revocation and logout, a small admin page and a redacted audit table. 24 tests.
