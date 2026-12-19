# Roadmap

AuthKit 1.0 covers most of the design plan (see the coverage table in the README). These are
the parts still open, roughly in the order they would be built.

| Item | Plan section | What it would add |
|---|---|---|
| Passkeys (WebAuthn) | C004, C005 | Register and sign in with a passkey; passkey as the second factor for administrators |
| Step-up re-authentication | C008 | Ask for the second factor again before sensitive console actions, using `step-up-window` |
| External key management | C018 | Keep the encryption keyring and signing keys in a KMS or HSM instead of configuration |
| Backup and restore tooling | C018 | A documented, tested restore drill and a check that backups can be decrypted |
| OpenID conformance run | C010, C011 | Run the OpenID Foundation's conformance suite against the basic OP profile |
| Browser end-to-end tests | — | Drive the real pages in a browser in CI, beside the HTTP walkthrough |
| Account self-service email | C002 | Email delivery for invitations and security notices (today links are shown to the administrator) |

Ideas outside the plan, not committed: SCIM provisioning, per-app session lifetimes, a read-only
public status page for the JWKS and key rotation schedule.
