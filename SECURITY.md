# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | Yes |
| 0.1.0-beta | No |

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's **private vulnerability
reporting** on this repository (Security tab, "Report a vulnerability") and include:

- what an attacker can do, and against which endpoint or page,
- steps to reproduce against the `demo` profile,
- the version or commit you tested.

You can expect an acknowledgement within a week. Fixes for confirmed issues go into a patch
release with a CHANGELOG entry crediting the reporter, unless you prefer not to be named.

## Scope

In scope: the issuer (`issuer-app`), the core rules (`authkit-core`), the Docker images and the
default configuration.

Out of scope:
- The `demo` profile's published passwords, seeds, keys and client secrets. They are public on
  purpose and the profile must never run outside a developer's machine.
- The demo web app and demo API, which exist to show how a client and an API use AuthKit.
- Denial of service by volume against a single instance without a proxy in front.

## What AuthKit does about the usual problems

The threat model with every defence and its known gaps is in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). In short:

- Tokens and codes are stored as HMAC-SHA256 digests; TOTP seeds and private signing keys are
  encrypted with AES-256-GCM. A database dump hands out no working credential.
- Passwords are hashed with Argon2id. No cryptographic algorithm is implemented in this project.
- Refresh token reuse revokes the whole family; a replayed authorization code revokes what it
  issued.
- Administrators need a second factor, and granting admin rights or resetting factors needs a
  second administrator.
- Pages send a strict Content-Security-Policy with no inline script or style.

## Before running AuthKit for real people

- Serve it over HTTPS with a real issuer URL. AuthKit refuses an http issuer that isn't loopback.
- Keep `AUTHKIT_TOKEN_DIGEST_KEY` and `AUTHKIT_ENCRYPTION_KEY` in a secret store, and back up the
  encryption keyring: without it, TOTP seeds and signing keys can't be read.
- Use PostgreSQL (the `postgres` profile). The in-memory database is for the demo.
- Never enable the `demo` profile.
