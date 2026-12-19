#!/usr/bin/env bash
# AuthKit demo: starts the issuer (demo profile), the demo API and the demo web app, runs the
# walkthrough against them, then keeps them running so you can try the web app in a browser.
# Build first: ./mvnw -B package -DskipTests
# Usage: scripts/demo.sh            (Ctrl+C stops everything)
#        scripts/demo.sh --ci       (stop everything after the walkthrough; exit code = its result)
set -euo pipefail
cd "$(dirname "$0")/.."

ISSUER_JAR=issuer-app/target/authkit-issuer.jar
API_JAR=demo-api/target/authkit-demo-api.jar
RP_JAR=demo-rp/target/authkit-demo-rp.jar
WALK_JAR=$(ls -t walkthrough/target/authkit-walkthrough-*-all.jar 2>/dev/null | head -1 || true)
for jar in "$ISSUER_JAR" "$API_JAR" "$RP_JAR" "$WALK_JAR"; do
  if [ -z "$jar" ] || [ ! -f "$jar" ]; then
    echo "Missing build output. Run: ./mvnw -B package -DskipTests" >&2
    exit 1
  fi
done

mkdir -p target/demo-logs
pids=()
cleanup() { for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done; }
trap cleanup EXIT INT TERM

wait_for() { # url name
  for _ in $(seq 1 60); do
    if curl -s -o /dev/null --noproxy '*' "$1"; then return 0; fi
    sleep 1
  done
  echo "$2 did not start; see target/demo-logs/" >&2
  exit 1
}

echo "Starting the AuthKit issuer on http://localhost:9000 (demo profile, in-memory database)..."
java -jar "$ISSUER_JAR" --spring.profiles.active=demo > target/demo-logs/issuer.log 2>&1 &
pids+=($!)
wait_for http://localhost:9000/.well-known/openid-configuration "The issuer"

echo "Starting the demo API on http://127.0.0.1:8082 and the demo web app on http://127.0.0.1:8081..."
java -jar "$API_JAR" > target/demo-logs/demo-api.log 2>&1 &
pids+=($!)
java -jar "$RP_JAR" > target/demo-logs/demo-rp.log 2>&1 &
pids+=($!)
wait_for http://127.0.0.1:8082/api/health "The demo API"
wait_for http://127.0.0.1:8081/ "The demo web app"

status=0
java -jar "$WALK_JAR" http://localhost:9000 http://127.0.0.1:8082 || status=$?
if [ "${1:-}" = "--ci" ]; then
  exit "$status"
fi

cat <<'MSG'

Everything is still running. Try it in a browser:
  Demo web app   http://127.0.0.1:8081   (sign in as alice / tangerine kite under the bridge)
  AuthKit admin  http://localhost:9000/admin   (ada / lantern harbor seven quiet owls,
                 then the code from: scripts/totp.sh ada)
Logs are in target/demo-logs/. Press Ctrl+C to stop.
MSG
wait
