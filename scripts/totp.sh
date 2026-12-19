#!/usr/bin/env bash
# Prints the current authenticator code for a demo administrator (ada, grace or max), for signing
# in to http://localhost:9000/admin by hand. Uses the published demo seeds only.
# Usage: scripts/totp.sh [ada|grace|max]
set -euo pipefail
cd "$(dirname "$0")/.."
JAR=$(ls -t walkthrough/target/authkit-walkthrough-*-all.jar 2>/dev/null | head -1 || true)
if [ -z "$JAR" ]; then
  echo "Build first: ./mvnw -B package -DskipTests" >&2
  exit 1
fi
exec java -cp "$JAR" io.ariovistas.authkit.walkthrough.DemoCode "${1:-ada}"
