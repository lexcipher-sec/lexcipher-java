#!/usr/bin/env bash
# Integration tests: the agent + native library on Temurin 8..26 with the test policies.
#
#   tests/java/run.sh [java versions...]       (default: 8 11 17 21 25 26)
#   SUITE_OPTS=-Dsuite.network=true ...        also a real TLS handshake (github.com)
#
# Needs: target/debug/liblexcipher_jni.so built with `--features dev` and the TEST-ONLY
# anchors, agent/target/lexcipher-agent.jar, lexcipherctl on PATH, podman or docker.
set -euo pipefail
cd "$(dirname "$0")/../.."
ENGINE=${ENGINE:-$(command -v podman || command -v docker)}
VERSIONS=${*:-8 11 17 21 25 26}
BC=1.87
W=target/it
mkdir -p "$W"
# Files written in the container belong to the invoking user (rootless podman or docker).
case "$ENGINE" in *podman) USEROPT=(--userns=keep-id) ;; *) USEROPT=(--user "$(id -u):$(id -g)") ;; esac
LIB=${LIB:-target/debug/liblexcipher_jni.so}
cp "$LIB" "$W/liblexcipher_jni.so"
cp agent/target/lexcipher-agent.jar "$W/"
[ -f "$W/bcprov.jar" ] || tools/inventory/fetch-bc.sh "$BC" "$W/bcprov.jar"
for p in strict audit; do
  lexcipherctl build "tests/policies/$p.yaml" --out "$W/$p.bin" --sign-key tests/keys/TEST-ONLY-policy-signing.pem >/dev/null
done
lexcipherctl build tests/policies/strict.yaml --out "$W/wrongkey.bin" --sign-key tests/keys/TEST-ONLY-wrong-key.pem >/dev/null
chmod 0644 "$W"/*.bin

run() { # <java> <policy.bin> <suite mode> [extra java options]
  local v=$1 pol=$2 mode=$3; shift 3
  "$ENGINE" run --rm "${USEROPT[@]}" -v "$PWD/$W:/w:z" -w /w \
    -e LEXCIPHER_TEST_POLICY_PATH="/w/$pol" \
    -e JDK_JAVA_OPTIONS="--add-opens=java.base/com.sun.crypto.provider=ALL-UNNAMED" \
    "docker.io/library/eclipse-temurin:$v-jdk" \
    java ${SUITE_OPTS:-} -Dlexcipher.native=/w/liblexcipher_jni.so -javaagent:/w/lexcipher-agent.jar "$@" \
      -cp /w/suite:/w/bcprov.jar Suite "$mode" 2>"$W/stderr-$v-$mode.txt"
}

"$ENGINE" run --rm "${USEROPT[@]}" -v "$PWD:/src:z" -v "$PWD/$W:/w:z" docker.io/library/eclipse-temurin:25-jdk \
  sh -c "rm -rf /w/suite && javac -nowarn --release 8 -cp /w/bcprov.jar -d /w/suite /src/tests/java/Suite.java 2>&1 | grep -v '^warning\|^Note' || true"

fail=0
for v in $VERSIONS; do
  for case in "strict.bin strict" "strict.bin strict-noupgrade -Dlexcipher.rsa.upgrade=false" "audit.bin audit" "wrongkey.bin closed"; do
    set -- $case
    printf '== Temurin %-3s %-17s ' "$v" "$2"
    if out=$(run "$v" "$@"); then
      echo "$out" | tail -1
    else
      echo "FAILED"; echo "$out" | grep -E "XX|RESULT" || true; tail -5 "$W/stderr-$v-$2.txt"; fail=1
    fi
  done
  # The audit policy must produce events for what strict denies.
  n=$(grep -c '"decision":"audit_' "$W/stderr-$v-audit.txt" || true)
  printf '== Temurin %-3s audit events: %s\n' "$v" "$n"
  [ "$n" -ge 10 ] || { echo "too few audit events"; fail=1; }
done
exit $fail
