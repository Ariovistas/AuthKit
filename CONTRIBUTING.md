# Contributing

## Build and check

```bash
./mvnw -B verify                 # Checkstyle, then every test
./mvnw -B checkstyle:check       # lint only (rules in config/checkstyle.xml)
./mvnw -B -pl issuer-app -am verify   # one module and what it depends on
```

Java 21 is the only requirement; `./mvnw` downloads Maven.

## Run the demo

```bash
./mvnw -B package -DskipTests
scripts/demo.sh                  # leaves everything running; Ctrl+C stops it
scripts/demo.sh --ci             # exits with the walkthrough's result
scripts/totp.sh ada              # the demo administrator's current authenticator code
```

## Tests

- `authkit-core`: plain JUnit, no Spring. Rules with no I/O belong here.
- `issuer-app`: most tests start the issuer on a real port and drive it with the walkthrough's
  HTTP client (`IssuerTestBase`). TOTP codes work once, so tests that sign the same person in
  repeatedly reuse console sessions (`console(Person)`) instead of signing in again.
- `demo-api`, `demo-rp`: Spring tests with a tiny in-process HTTP server standing in for AuthKit.
- New behaviour gets a test, and a walkthrough check when it is something a person would see.

## Screenshots and charts

With the demo running:

```bash
python -m venv .venv && .venv/bin/pip install PyQt6 PyQt6-WebEngine matplotlib
QTWEBENGINE_CHROMIUM_FLAGS="--no-sandbox --disable-gpu" xvfb-run -a .venv/bin/python scripts/screenshots.py
.venv/bin/python scripts/charts.py path/to/audit-export.csv
```

## Rules of the road

- Never commit a real secret. Demo values say so (`change-me`, `demo-only`, `DEMO…SEED`).
- No new cryptography: use the JDK, Spring Security, Nimbus or BouncyCastle.
- No inline `<script>` or `style=""` in templates; the CSP forbids them.
- Database changes are new Flyway migrations, never edits to old ones. PostgreSQL-only SQL goes in
  `db/postgresql`.
