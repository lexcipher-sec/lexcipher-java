#!/usr/bin/env bash
# Integration tests: the agent + native library on Temurin 8..26 with the test policies.
#
#   tests/java/run.sh [java versions...]       (default: 8 11 17 21 25 26)
#   SUITE_OPTS=-Dsuite.network=true ...        also a real TLS handshake (github.com)
#   FLAVOR=alpine ...                          Temurin's Alpine (musl) images, with the musl
#                                              library from tools/build-musl.sh --features dev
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
FLAVOR=${FLAVOR:-glibc}
case "$FLAVOR" in
  glibc) LIB=${LIB:-target/debug/liblexcipher_jni.so} ;;
  alpine) LIB=${LIB:-target/musl/debug/liblexcipher_jni.so} ;;
  *) echo "FLAVOR must be glibc or alpine" >&2; exit 2 ;;
esac
# The image a suite runs in. Alpine: Temurin's image plus libgcc, which the library needs.
image() {
  [ "$FLAVOR" = alpine ] || { echo "docker.io/library/eclipse-temurin:$1-jdk"; return; }
  local d; d=$(mktemp -d)
  printf 'FROM docker.io/library/eclipse-temurin:%s-jdk-alpine\nRUN apk add --no-cache libgcc\n' "$1" > "$d/Dockerfile"
  "$ENGINE" build -q -t "localhost/lexcipher-it-alpine:$1" "$d" >/dev/null
  rm -rf "$d"
  echo "localhost/lexcipher-it-alpine:$1"
}
cp "$LIB" "$W/liblexcipher_jni.so"
cp agent/target/lexcipher-agent.jar "$W/"
[ -f "$W/bcprov.jar" ] || tools/inventory/fetch-bc.sh "$BC" "$W/bcprov.jar"
for p in strict audit strict-dh3072; do
  lexcipherctl build "tests/policies/$p.yaml" --out "$W/$p.bin" --sign-key tests/keys/TEST-ONLY-policy-signing.pem >/dev/null
done
lexcipherctl build tests/policies/strict.yaml --out "$W/wrongkey.bin" --sign-key tests/keys/TEST-ONLY-wrong-key.pem >/dev/null
chmod 0644 "$W"/strict.bin "$W"/audit.bin "$W"/strict-dh3072.bin "$W"/wrongkey.bin  # not kc-audit.bin (root-owned)

run() { # <image> <java> <policy.bin> <suite mode> [extra java options]
  local img=$1 v=$2 pol=$3 mode=$4; shift 4
  "$ENGINE" run --rm "${USEROPT[@]}" -v "$PWD/$W:/w:z" -w /w \
    -e LEXCIPHER_TEST_POLICY_PATH="/w/$pol" \
    -e JDK_JAVA_OPTIONS="--add-opens=java.base/com.sun.crypto.provider=ALL-UNNAMED --add-opens=java.base/sun.security.provider=ALL-UNNAMED" \
    "$img" \
    java ${SUITE_OPTS:-} -Dlexcipher.native=/w/liblexcipher_jni.so -javaagent:/w/lexcipher-agent.jar "$@" \
      -cp /w/suite:/w/bcprov.jar Suite "$mode" 2>"$W/stderr-$v-$mode.txt"
}

"$ENGINE" run --rm "${USEROPT[@]}" -v "$PWD:/src:z" -v "$PWD/$W:/w:z" docker.io/library/eclipse-temurin:25-jdk \
  sh -c "rm -rf /w/suite && javac -nowarn --release 8 -cp /w/bcprov.jar -d /w/suite /src/tests/java/FakeComSunMail.java /src/tests/java/Suite.java /src/tests/java/DheProbe.java 2>&1 | grep -v '^warning\|^Note' || true
         sh /src/tests/java/pki.sh /w/pki >/dev/null 2>&1 || { echo 'pki.sh failed'; sh -x /src/tests/java/pki.sh /w/pki; exit 1; }"

fail=0
for v in $VERSIONS; do
  img=$(image "$v")
  for case in "strict.bin strict" "strict.bin strict-noupgrade -Dlexcipher.rsa.upgrade=false -Dlexcipher.securerandom=enforce" "audit.bin audit" "wrongkey.bin closed" "strict-dh3072.bin dh-size"; do
    set -- $case
    printf '== Temurin %-3s %-6s %-17s ' "$v" "$FLAVOR" "$2"
    if out=$(run "$img" "$v" "$@"); then
      echo "$out" | tail -1
    else
      echo "FAILED"; echo "$out" | grep -E "XX|RESULT" || true; tail -5 "$W/stderr-$v-$2.txt"; fail=1
    fi
  done
  # The audit policy must produce events for what strict denies.
  n=$(grep -c '"decision":"audit_' "$W/stderr-$v-audit.txt" || true)
  printf '== Temurin %-3s audit events: %s\n' "$v" "$n"
  [ "$n" -ge 10 ] || { echo "too few audit events"; fail=1; }
  grep -q '"op":"java-x509"' "$W/stderr-$v-audit.txt" || { echo "no java-x509 audit event"; fail=1; }
  # SecureRandom: SHA1PRNG reported under strict (audit only by default), refused with enforce.
  grep -q 'SHA1PRNG' "$W/stderr-$v-strict.txt" || { echo "no SecureRandom audit event for SHA1PRNG under strict"; fail=1; }
  grep -q 'SHA1PRNG' "$W/stderr-$v-strict-noupgrade.txt" || { echo "no SecureRandom deny event for SHA1PRNG under enforce"; fail=1; }
  # TLS 1.2 finite-field DH, decided by the policy even though JSSE does the DH itself. The
  # server offers one suite (jdk.tls.server.cipherSuites, read by the JDK); the client keeps
  # the JDK defaults. <policy> <server suite> <expected> [JVM options]
  # Java 8: current 8u (TLS stack from 8u261) has FFDHE groups, the same non-FFDHE fallback
  # and jdk.tls.ephemeralDHKeySize up to 8192, so it runs the same probes.
  if true; then
    while read -r pol suite want opts; do
      [ -n "$pol" ] || continue
      out=$("$ENGINE" run --rm "${USEROPT[@]}" -v "$PWD/$W:/w:z" -w /w -e LEXCIPHER_TEST_POLICY_PATH="/w/$pol.bin" "$img" \
        java -Dlexcipher.native=/w/liblexcipher_jni.so -javaagent:/w/lexcipher-agent.jar -Djdk.tls.server.cipherSuites="$suite" \
        $opts -cp /w/suite DheProbe /w/pki/ </dev/null 2>>"$W/stderr-$v-probe.txt" | head -3)
      printf '== Temurin %-3s %-14s %-38s %s\n' "$v" "$pol" "$suite ${opts:-}" "$out"
      case "$out" in "$want"*) ;; *) echo "   expected $want"; fail=1 ;; esac
    done <<'PROBES'
strict        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 NEGOTIATED
strict        TLS_DHE_RSA_WITH_AES_256_GCM_SHA384   REFUSED
strict        TLS_RSA_WITH_AES_256_GCM_SHA384       REFUSED
strict-dh3072 TLS_DHE_RSA_WITH_AES_256_GCM_SHA384   NEGOTIATED
strict-dh3072 TLS_DHE_RSA_WITH_AES_256_GCM_SHA384   NEGOTIATED -Djdk.tls.namedGroups=x25519,secp256r1
strict-dh3072 TLS_DHE_RSA_WITH_AES_256_GCM_SHA384   REFUSED    -Djdk.tls.namedGroups=x25519,secp256r1 -Djdk.tls.ephemeralDHKeySize=2048
audit         TLS_DHE_RSA_WITH_AES_256_GCM_SHA384   NEGOTIATED
PROBES
    grep -q '"op":"java-tls"' "$W/stderr-$v-probe.txt" || { echo "no java-tls audit event for DHE under audit"; fail=1; }
    # Implicit handshake (no startHandshake() call): on Java 11+ it runs through the private
    # startHandshake(boolean); the negotiated suite must still be reported.
    out=$("$ENGINE" run --rm "${USEROPT[@]}" -v "$PWD/$W:/w:z" -w /w -e LEXCIPHER_TEST_POLICY_PATH=/w/audit.bin "$img" \
      java -Dlexcipher.native=/w/liblexcipher_jni.so -javaagent:/w/lexcipher-agent.jar \
      -Djdk.tls.server.cipherSuites=TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 -Dprobe.implicit=true \
      -cp /w/suite DheProbe /w/pki/ </dev/null 2>"$W/stderr-$v-implicit.txt" | head -3)
    printf '== Temurin %-3s %-14s %-38s %s\n' "$v" audit "implicit handshake" "$out"
    case "$out" in NEGOTIATED*) ;; *) echo "   expected NEGOTIATED"; fail=1 ;; esac
    grep -q '"op":"java-tls"' "$W/stderr-$v-implicit.txt" \
      || { echo "no java-tls audit event for an implicit handshake"; fail=1; }
  fi
done
# Alpine: a library that cannot load must say why (wrong libc build, missing libgcc).
if [ "$FLAVOR" = alpine ]; then
  hint() { # <image> <library> <expected text>
    "$ENGINE" pull -q "$1" >/dev/null 2>&1 || true
    out=$("$ENGINE" run --rm "${USEROPT[@]}" -v "$PWD/$W:/w:z" "$1" \
      java -Dlexcipher.native="/w/$2" -javaagent:/w/lexcipher-agent.jar -version 2>&1 || true)
    if echo "$out" | grep -qF "$3"; then echo "== hint ok: $3"; else echo "== hint missing: $3"; echo "$out" | head -3; fail=1; fi
  }
  v=${VERSIONS##* }
  if [ -f target/debug/liblexcipher_jni.so ]; then
    cp target/debug/liblexcipher_jni.so "$W/glibc-liblexcipher_jni.so"
    hint "$(image "$v")" glibc-liblexcipher_jni.so "uses musl libc"
  fi
  # The JRE image has no libgcc (the JDK image does): the musl build cannot load there.
  bare=docker.io/library/eclipse-temurin:21-jre-alpine
  "$ENGINE" pull -q "$bare" >/dev/null
  if "$ENGINE" run --rm "$bare" test -e /usr/lib/libgcc_s.so.1; then
    echo "== hint skipped: $bare has libgcc"
  else
    hint "$bare" liblexcipher_jni.so "apk add libgcc"
  fi
fi
exit $fail
