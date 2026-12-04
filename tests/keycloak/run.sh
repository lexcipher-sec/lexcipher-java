#!/usr/bin/env bash
# A real application under the agent: Keycloak with the audit test policy must start, issue a
# token and serve the admin API; the audit stream must show what it uses (MD5 for Liquibase
# checksums, SHA-1, RSA-2048 realm keys, ...). Same inputs as tests/java/run.sh.
#
#   tests/keycloak/run.sh [image]
set -euo pipefail
cd "$(dirname "$0")/../.."
ENGINE=${ENGINE:-$(command -v podman || command -v docker)}
IMAGE=${1:-quay.io/keycloak/keycloak:26.4}
W=target/it
PORT=${PORT:-18080}
mkdir -p "$W"
cp "${LIB:-target/debug/liblexcipher_jni.so}" "$W/liblexcipher_jni.so"
cp agent/target/lexcipher-agent.jar "$W/"
lexcipherctl build tests/policies/audit.yaml --out "$W/kc-audit.tmp" --sign-key tests/keys/TEST-ONLY-policy-signing.pem >/dev/null
chmod 0644 "$W"/*.jar "$W/kc-audit.tmp"
# The loader only trusts a root-owned policy (dev builds also accept the reader's own uid).
# Keycloak runs as its own user: with docker the file must really belong to root; rootless
# podman already shows our files as root inside the container.
case "$ENGINE" in
  *docker) sudo -n install -o 0 -g 0 -m 0644 "$W/kc-audit.tmp" "$W/kc-audit.bin" ;;
  *) mv -f "$W/kc-audit.tmp" "$W/kc-audit.bin" ;;
esac

name=lexcipher-kc-$$
trap '"$ENGINE" rm -f "$name" >/dev/null 2>&1 || true' EXIT
"$ENGINE" run -d --name "$name" -p "$PORT:8080" -v "$PWD/$W:/w:z" \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  -e LEXCIPHER_TEST_POLICY_PATH=/w/kc-audit.bin \
  -e JAVA_OPTS_APPEND="-Dlexcipher.native=/w/liblexcipher_jni.so -javaagent:/w/lexcipher-agent.jar" \
  "$IMAGE" start-dev >/dev/null
for _ in $(seq 1 100); do
  curl -sf -o /dev/null "http://localhost:$PORT/realms/master" && break
  sleep 3
done
if ! curl -sf -o /dev/null "http://localhost:$PORT/realms/master"; then
  echo "Keycloak did not start:"; "$ENGINE" logs "$name" 2>&1 | tail -40; exit 1
fi
tok=$(curl -sf -d client_id=admin-cli -d username=admin -d password=admin -d grant_type=password \
  "http://localhost:$PORT/realms/master/protocol/openid-connect/token" |
  python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $tok" "http://localhost:$PORT/admin/realms")
logs=$("$ENGINE" logs "$name" 2>&1)
echo "admin API: HTTP $code"
echo "audit events (distinct):"
echo "$logs" | grep -o '"op":"[^"]*","alg":"[^"]*","decision":"[^"]*","rule":"[^"]*"' | sort | uniq -c | sort -rn | head -25
fail=0
[ "$code" = 200 ] || { echo "admin API failed"; fail=1; }
echo "$logs" | grep -q '"decision":"loaded"' || { echo "policy not loaded"; fail=1; }
echo "$logs" | grep -q '"alg":"MD5"' || { echo "expected MD5 use (Liquibase) in the audit stream"; fail=1; }
if echo "$logs" | grep -q 'lexcipher: no valid policy'; then echo "agent ran without a policy"; fail=1; fi
[ $fail = 0 ] && echo "RESULT: Keycloak works under the agent; its crypto use is reported"
exit $fail
