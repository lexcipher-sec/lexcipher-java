#!/usr/bin/env bash
# Spring Boot 3 integration & SRE test suite for lexcipher-java.
#
# Runs inside eclipse-temurin:21-jre containers with zero external network access at test time:
#   1. audit.yaml       -> app starts, all endpoints 200, audit.jsonl via /run/lexcipher/audit.sock
#                          records `loaded` + MD5 / RSA-2048 / PBKDF2 / java-x509 / java-tls (DHE) with `exe`
#   2. strict.yaml      -> compliant endpoints 200, /rsa2048 upgraded to 3072 (and denied with upgrade=false),
#                          weak endpoints & bad TLS chains/DHE return 500 + log enforce_deny
#   3. wrongkey.bin     -> fail-closed: app starts, init_failed logged, EVERY crypto endpoint refused
#   4. Concurrency / load:
#        --ci         -> 10s / 20-thread Java HttpHammer smoke (no wrk / no Alpine CDN):
#                        asserts 0 HTTP errors, zero FD leak, and <= 3 audit datagrams for /md5
#        --load       -> full 30s / 50-conn wrk benchmark (baseline vs strict vs audit)
#        --skip-load  -> functional assertions (1..3) only
#
# Usage:
#   tests/springboot/run.sh [--ci | --load | --skip-load]
set -euo pipefail
cd "$(dirname "$0")/../.."

MODE="load"
for arg in "$@"; do
  case "$arg" in
    --ci)        MODE="ci" ;;
    --load)      MODE="load" ;;
    --skip-load) MODE="skip" ;;
    *) echo "Usage: $0 [--ci | --load | --skip-load]" >&2; exit 2 ;;
  esac
done

ENGINE=${ENGINE:-$(command -v docker || command -v podman)}
JRE_IMG="docker.io/library/eclipse-temurin:21-jre"
MVN_IMG="docker.io/library/maven:3.9-eclipse-temurin-21"
W=target/it-springboot
APP_JAR="tests/springboot/target/springboot-e2e.jar"
PORT=${PORT:-18088}
NET="lexcipher-sb-net-$$"
MOCK_NAME="lexcipher-sb-mock-$$"
APP_NAME="lexcipher-sb-app-$$"
SINK_PID=""

mkdir -p "$W/run" "$W/pki" "$W/helpers"

cleanup() {
  "$ENGINE" rm -f "$APP_NAME" "$MOCK_NAME" >/dev/null 2>&1 || true
  [ -n "$SINK_PID" ] && kill "$SINK_PID" 2>/dev/null || true
  "$ENGINE" network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "=== [1/5] Preparing native library, agent JAR, Spring Boot JAR, policies, and PKI ==="

# 1a. Native library: use $LIB or target/debug/liblexcipher_jni.so if present (CI / matching glibc);
# otherwise build inside rust:1.88-bookworm (glibc 2.36) for hosts with newer glibc than Ubuntu 24.04.
LIB_PATH="${LIB:-}"
if [ -z "$LIB_PATH" ] && [ -f target/debug/liblexcipher_jni.so ]; then
  LIB_PATH="target/debug/liblexcipher_jni.so"
elif [ -z "$LIB_PATH" ]; then
  LIB_PATH="target/bookworm/debug/liblexcipher_jni.so"
  if [ ! -f "$LIB_PATH" ]; then
    echo "-- Building liblexcipher_jni.so (--features dev, TEST-ONLY anchors) in rust:1.88-bookworm..."
    mkdir -p target/bookworm "$HOME/.cargo/registry" "$HOME/.cargo/git"
    "$ENGINE" run --rm \
      -v "$PWD:/src:z" \
      -v "$HOME/.cargo/registry:/usr/local/cargo/registry:z" \
      -v "$HOME/.cargo/git:/usr/local/cargo/git:z" \
      -w /src \
      -e CARGO_TARGET_DIR=/src/target/bookworm \
      -e LEXCIPHER_TRUST_ANCHORS=/src/tests/keys/TEST-ONLY-anchors.hex \
      docker.io/library/rust:1.88-bookworm \
      bash -ec 'cargo build --features dev -p lexcipher-jni && chown -R --reference=/src /src/target/bookworm'
  fi
fi
cp "$LIB_PATH" "$W/liblexcipher_jni.so"

# 1b. Agent JAR.
if [ ! -f agent/target/lexcipher-agent.jar ]; then
  if command -v mvn >/dev/null 2>&1; then
    tools/mvn-package.sh
  else
    echo "-- Building agent/target/lexcipher-agent.jar in $MVN_IMG..."
    mkdir -p "$HOME/.m2"
    "$ENGINE" run --rm \
      -v "$PWD:/src:z" \
      -v "$HOME/.m2:/root/.m2:z" \
      -w /src "$MVN_IMG" \
      bash -ec 'mvn -B -q -f agent/pom.xml package && chown -R --reference=/src /src/agent/target'
  fi
fi
cp agent/target/lexcipher-agent.jar "$W/lexcipher-agent.jar"

# 1c. Spring Boot fat JAR + helper classes (MockTlsPeer, HttpHammer).
if [ ! -f "$APP_JAR" ]; then
  if command -v mvn >/dev/null 2>&1; then
    POM=tests/springboot/pom.xml tools/mvn-package.sh -DskipTests
  else
    echo "-- Building $APP_JAR in $MVN_IMG (reusing ~/.m2 cache)..."
    mkdir -p "$HOME/.m2"
    "$ENGINE" run --rm \
      -v "$PWD:/src:z" \
      -v "$HOME/.m2:/root/.m2:z" \
      -w /src "$MVN_IMG" \
      bash -ec 'mvn -B -q -f tests/springboot/pom.xml package -DskipTests && chown -R --reference=/src /src/tests/springboot/target'
  fi
fi
cp "$APP_JAR" "$W/app.jar"

if [ ! -f "$W/helpers/MockTlsPeer.class" ] || [ ! -f "$W/helpers/HttpHammer.class" ] \
   || [ tests/springboot/MockTlsPeer.java -nt "$W/helpers/MockTlsPeer.class" ] \
   || [ tests/springboot/HttpHammer.java -nt "$W/helpers/HttpHammer.class" ]; then
  if command -v javac >/dev/null 2>&1 && java -version 2>&1 | grep -qE '"2[1-9]\.|"1[789]\.'; then
    javac --release 21 -d "$W/helpers" tests/springboot/MockTlsPeer.java tests/springboot/HttpHammer.java
  else
    echo "-- Compiling MockTlsPeer.java and HttpHammer.java in $MVN_IMG..."
    "$ENGINE" run --rm \
      -v "$PWD:/src:z" -v "$PWD/$W/helpers:/out:z" -w /src "$MVN_IMG" \
      bash -ec 'javac --release 21 -d /out tests/springboot/MockTlsPeer.java tests/springboot/HttpHammer.java && chown -R --reference=/src /out'
  fi
fi

# 1d. lexcipherctl (pinned to the exact lexcipher-openssl ref in native/Cargo.toml).
LEXCTL=$(command -v lexcipherctl || true)
if [ -z "$LEXCTL" ] && [ -x target/tools/bin/lexcipherctl ]; then
  LEXCTL="$PWD/target/tools/bin/lexcipherctl"
fi
if [ -z "$LEXCTL" ]; then
  kind=$(grep -oP 'lexcipher-openssl", \K(tag|rev)(?= = ")' native/Cargo.toml)
  ref=$(grep -oP 'lexcipher-openssl", (tag|rev) = "\K[^"]+' native/Cargo.toml)
  echo "-- Installing lexcipherctl ($kind=$ref) into target/tools..."
  cargo install --locked --git https://github.com/lexcipher-sec/lexcipher-openssl "--$kind" "$ref" --root target/tools lexcipherctl
  LEXCTL="$PWD/target/tools/bin/lexcipherctl"
fi

# 1e. Test policies.
"$LEXCTL" build tests/policies/audit.yaml  --out "$W/audit.bin"    --sign-key tests/keys/TEST-ONLY-policy-signing.pem >/dev/null
"$LEXCTL" build tests/policies/strict.yaml --out "$W/strict.bin"   --sign-key tests/keys/TEST-ONLY-policy-signing.pem >/dev/null
"$LEXCTL" build tests/policies/strict.yaml --out "$W/wrongkey.bin" --sign-key tests/keys/TEST-ONLY-wrong-key.pem >/dev/null
chmod 0644 "$W"/*.bin "$W/lexcipher-agent.jar" "$W/liblexcipher_jni.so" "$W/app.jar"

# 1f. Local PKI (root.pem, rsa-root.pem, leaf384.p12, leaf256.p12, rsaleaf.p12).
if [ ! -f "$W/pki/rsaleaf.p12" ]; then
  echo "-- Generating local PKI via tests/java/pki.sh..."
  "$ENGINE" run --rm --entrypoint sh -v "$PWD:/src:z" -v "$PWD/$W:/w:z" "$JRE_IMG" \
    -ec 'sh /src/tests/java/pki.sh /w/pki >/dev/null'
fi

# Shared bridge network + offline MockTlsPeer (NO lexcipher agent).
"$ENGINE" network create "$NET" >/dev/null
"$ENGINE" run -d --name "$MOCK_NAME" --network "$NET" --network-alias mock-tls \
  --entrypoint java -v "$PWD/$W:/w:ro,z" "$JRE_IMG" -cp /w/helpers MockTlsPeer /w/pki >/dev/null
sleep 1

# Helpers
start_sink() {
  local out=$1
  rm -f "$out" "$W/run/audit.sock"
  python3 tests/springboot/audit_sink.py "$PWD/$W/run/audit.sock" "$PWD/$out" &
  SINK_PID=$!
  for _ in $(seq 1 40); do [ -S "$W/run/audit.sock" ] && return 0; sleep 0.1; done
  echo "ERROR: audit sink socket did not appear"; exit 1
}

# Stop app container first (flushing any final datagrams), then cleanly drain & stop sink.
stop_app_and_sink() {
  local log_out=${1:-}
  if [ -n "$log_out" ]; then
    "$ENGINE" logs "$APP_NAME" >"$log_out" 2>&1 || true
  fi
  "$ENGINE" rm -f "$APP_NAME" >/dev/null 2>&1 || true
  sleep 0.3
  if [ -n "$SINK_PID" ]; then
    kill -TERM "$SINK_PID" 2>/dev/null || true
    wait "$SINK_PID" 2>/dev/null || true
    SINK_PID=""
  fi
}

# Start Spring Boot container: start_app <policy_file_or_none> <extra_jvm_opts>
start_app() {
  local pol=$1
  local opts=$2
  "$ENGINE" rm -f "$APP_NAME" >/dev/null 2>&1 || true
  if [ "$pol" = "none" ]; then
    "$ENGINE" run -d --name "$APP_NAME" --network "$NET" -p "$PORT:8080" \
      -v "$PWD/$W:/w:ro,z" \
      --entrypoint sh "$JRE_IMG" -ec \
      "exec java $opts -Dtest.pki.dir=/w/pki -Dtest.mock.host=mock-tls -jar /w/app.jar" >/dev/null
  else
    "$ENGINE" run -d --name "$APP_NAME" --network "$NET" -p "$PORT:8080" \
      -v "$PWD/$W:/w:ro,z" \
      -v "$PWD/$W/run:/run/lexcipher:z" \
      --entrypoint sh "$JRE_IMG" -ec \
      "mkdir -p /etc/lexcipher && chmod 0755 /etc/lexcipher && cp /w/$pol /etc/lexcipher/policy.bin && chmod 0644 /etc/lexcipher/policy.bin && exec java -Dlexcipher.native=/w/liblexcipher_jni.so -javaagent:/w/lexcipher-agent.jar $opts -Dtest.pki.dir=/w/pki -Dtest.mock.host=mock-tls -jar /w/app.jar" >/dev/null
  fi
  # Generous 45s startup wait (90 x 0.5s) for debug native builds on busy CI runners.
  for _ in $(seq 1 90); do
    if curl -sf "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "ERROR: Spring Boot did not become healthy within 45s:"
  "$ENGINE" logs "$APP_NAME" >"$W/startup-failed.log" 2>&1 || true
  tail -40 "$W/startup-failed.log"
  exit 1
}

fail=0
assert_http() {
  local label=$1 url=$2 want_code=$3 want_substr=${4:-}
  local resp code body
  resp=$(curl -sS -w '\n%{http_code}' "http://127.0.0.1:$PORT$url" || true)
  code=$(echo "$resp" | tail -1)
  body=$(echo "$resp" | sed '$d')
  if [ "$code" != "$want_code" ]; then
    printf "  XX %-46s got HTTP %s (expected %s) body=%s\n" "$label" "$code" "$want_code" "$body"
    fail=1
    return
  fi
  if [ -n "$want_substr" ] && ! echo "$body" | grep -qF "$want_substr"; then
    printf "  XX %-46s HTTP %s missing '%s' in body=%s\n" "$label" "$code" "$want_substr" "$body"
    fail=1
    return
  fi
  printf "  ok %-46s HTTP %s %s\n" "$label" "$code" "${body:0:70}"
}

assert_audit_json() {
  local file=$1 label=$2 expr=$3
  if python3 - "$file" "$expr" <<'PY'
import json, sys
path, expr = sys.argv[1], sys.argv[2]
with open(path, encoding="utf-8") as f:
    events = [json.loads(line) for line in f if line.strip()]
ok = any(eval(expr, {"__builtins__": {}}, {"e": e}) for e in events)
sys.exit(0 if ok else 1)
PY
  then
    printf "  ok [audit] %-38s %s\n" "$label" "$expr"
  else
    printf "  XX [audit] %-38s MISSING (%s)\n" "$label" "$expr"
    fail=1
  fi
}

sample_proc() {
  "$ENGINE" exec "$APP_NAME" sh -c '
    rss=$(awk "/^VmRSS:/ {print \$2}" /proc/1/status)
    fds=$(ls /proc/1/fd | wc -l)
    echo "${rss} ${fds}"
  '
}

echo ""
echo "=== [2/5] Assertion 1: audit.yaml (all endpoints 200 + audit.jsonl via audit.sock) ==="
start_sink "$W/audit-mode.jsonl"
start_app "audit.bin" ""
assert_http "GET /compliant"                      "/compliant"                        200 '"digest":"SHA-384"'
assert_http "GET /rsa3072"                        "/rsa3072"                          200 '"bits":3072'
assert_http "GET /md5 (audited)"                  "/md5"                              200 '"alg":"MD5"'
assert_http "GET /rsa2048 (audited, not raised)"  "/rsa2048"                          200 '"bits":2048'
assert_http "GET /pbkdf2-weak (audited)"          "/pbkdf2-weak"                      200 '"iterations":100'
assert_http "GET /https-outbound?case=tls13-ok"   "/https-outbound?case=tls13-ok"     200 '"status":200'
assert_http "GET /https-outbound?case=sha256"     "/https-outbound?case=sha256-chain" 200 '"status":200'
assert_http "GET /https-outbound?case=dhe"        "/https-outbound?case=dhe"          200 'TLS_DHE_RSA_WITH_AES_256_GCM_SHA384'
stop_app_and_sink "$W/audit-mode.log"
assert_audit_json "$W/audit-mode.jsonl" "policy loaded + exe"    "e.get('decision')=='loaded' and e.get('exe')=='/opt/java/openjdk/bin/java'"
assert_audit_json "$W/audit-mode.jsonl" "MD5 audited + exe"      "e.get('alg')=='MD5' and e.get('decision')=='audit_use' and e.get('exe')=='/opt/java/openjdk/bin/java'"
assert_audit_json "$W/audit-mode.jsonl" "RSA-2048 keygen audit"  "e.get('rule')=='rsa.keygen' and e.get('decision')=='audit_pass' and e.get('observed')==2048"
assert_audit_json "$W/audit-mode.jsonl" "PBKDF2 weak audit"      "e.get('rule')=='pbkdf2' and e.get('decision')=='audit_pass' and e.get('observed')==100"
assert_audit_json "$W/audit-mode.jsonl" "x509 chain audit"       "e.get('op')=='java-x509' and e.get('decision')=='audit_pass' and e.get('alg')=='SHA2-256'"
assert_audit_json "$W/audit-mode.jsonl" "TLS DHE audit (#30)"    "e.get('op')=='java-tls' and e.get('alg')=='DH' and e.get('decision')=='audit_use'"
echo "  (audit.jsonl events captured via /run/lexcipher/audit.sock: $(wc -l < "$W/audit-mode.jsonl"))"

echo ""
echo "=== [3/5] Assertion 2: strict.yaml (upgrade=true and upgrade=false) ==="
start_sink "$W/strict-upgrade.jsonl"
start_app "strict.bin" ""
assert_http "GET /compliant (200 OK)"              "/compliant"                        200 '"digest":"SHA-384"'
assert_http "GET /rsa3072 (200 OK)"                "/rsa3072"                          200 '"bits":3072'
assert_http "GET /rsa2048 (upgraded -> 3072)"      "/rsa2048"                          200 '"bits":3072'
assert_http "GET /https-outbound?case=tls13-ok"    "/https-outbound?case=tls13-ok"     200 '"status":200'
assert_http "GET /md5 (blocked)"                   "/md5"                              500 'lexcipher:'
assert_http "GET /pbkdf2-weak (blocked)"           "/pbkdf2-weak"                      500 'lexcipher:'
assert_http "GET /https-outbound?case=sha256"      "/https-outbound?case=sha256-chain" 500 ''
assert_http "GET /https-outbound?case=dhe"         "/https-outbound?case=dhe"          500 ''
stop_app_and_sink "$W/strict-upgrade.log"
assert_audit_json "$W/strict-upgrade.jsonl" "policy loaded"        "e.get('decision')=='loaded'"
assert_audit_json "$W/strict-upgrade.jsonl" "MD5 enforce_deny"     "e.get('alg')=='MD5' and e.get('decision')=='enforce_deny'"
assert_audit_json "$W/strict-upgrade.jsonl" "PBKDF2 enforce_deny"  "e.get('rule')=='pbkdf2' and e.get('decision')=='enforce_deny'"

echo "-- strict.yaml with -Dlexcipher.rsa.upgrade=false:"
start_sink "$W/strict-noupgrade.jsonl"
start_app "strict.bin" "-Dlexcipher.rsa.upgrade=false"
assert_http "GET /rsa2048 (upgrade=false -> 500)"  "/rsa2048" 500 'lexcipher:'
stop_app_and_sink "$W/strict-noupgrade.log"
assert_audit_json "$W/strict-noupgrade.jsonl" "RSA-2048 enforce_deny" "e.get('rule')=='rsa.keygen' and e.get('decision')=='enforce_deny' and e.get('observed')==2048"

echo ""
echo "=== [4/5] Assertion 3: wrongkey.bin (Fail-Closed) ==="
start_app "wrongkey.bin" ""
assert_http "GET /health (app boots)"               "/health"      200 '"status":"ok"'
assert_http "GET /compliant (fail-closed -> 500)"   "/compliant"   500 'no valid lexcipher policy'
assert_http "GET /rsa3072 (fail-closed -> 500)"     "/rsa3072"     500 'no valid lexcipher policy'
assert_http "GET /md5 (fail-closed -> 500)"         "/md5"         500 'no valid lexcipher policy'
assert_http "GET /pbkdf2-weak (fail-closed -> 500)" "/pbkdf2-weak" 500 'no valid lexcipher policy'
stop_app_and_sink "$W/wrongkey-stderr.log"
if grep -q '"kind":"init_failed"' "$W/wrongkey-stderr.log" && grep -q 'no valid policy, application crypto calls will be refused' "$W/wrongkey-stderr.log"; then
  printf "  ok [stderr] %-37s init_failed + fail-closed banner logged\n" "wrongkey startup"
else
  printf "  XX [stderr] %-37s MISSING init_failed / fail-closed banner\n" "wrongkey startup"
  fail=1
fi

if [ "$MODE" = "ci" ]; then
  echo ""
  echo "=== [5/5] Assertion 4 (--ci): 10s / 20-thread Concurrency, FD-Leak & Audit-Dedup Smoke ==="
  run_ci_smoke() {
    local label=$1 pol=$2 path=$3 max_audit=$4
    start_sink "$W/smoke-${label}.jsonl"
    start_app "$pol" ""
    # 3s warm-up
    "$ENGINE" run --rm --network "$NET" --entrypoint java -v "$PWD/$W:/w:ro,z" "$JRE_IMG" \
      -cp /w/helpers HttpHammer "http://$APP_NAME:8080$path" 10 3 >/dev/null
    sleep 1
    read -r rss0 fd0 < <(sample_proc)
    # 10s / 20-thread concurrent load (zero external images, zero network)
    local out
    if ! out=$("$ENGINE" run --rm --network "$NET" --entrypoint java -v "$PWD/$W:/w:ro,z" "$JRE_IMG" \
        -cp /w/helpers HttpHammer "http://$APP_NAME:8080$path" 20 10 2>&1); then
      printf "  XX [smoke:%s] HTTP errors under 20 threads: %s\n" "$label" "$out"
      fail=1
    fi
    sleep 3
    read -r rss_post fd_post < <(sample_proc)
    stop_app_and_sink "$W/smoke-${label}.log"

    local audit_cnt
    audit_cnt=$(wc -l < "$W/smoke-${label}.jsonl")
    printf "  ok [smoke:%-15s] %-10s %s  FDs=%s->%s  VmRSS=%d->%dMB  audit_msgs=%s\n" \
      "$label" "$path" "$out" "$fd0" "$fd_post" "$((rss0/1024))" "$((rss_post/1024))" "$audit_cnt"

    if [ "$fd_post" -gt $((fd0 + 15)) ]; then
      printf "  XX [smoke:%s] FD leak: baseline=%s post=%s\n" "$label" "$fd0" "$fd_post"
      fail=1
    fi
    if [ "$audit_cnt" -gt "$max_audit" ]; then
      printf "  XX [smoke:%s] audit dedup broken: got %s datagrams (max %s)\n" "$label" "$audit_cnt" "$max_audit"
      fail=1
    fi
  }
  run_ci_smoke "strict-allow"    "strict.bin" "/compliant" 2
  run_ci_smoke "audit-dedup-md5" "audit.bin"  "/md5"       3
elif [ "$MODE" = "load" ]; then
  echo ""
  echo "=== [5/5] Assertion 4 (--load): 30s / 50-conn wrk Load Test (Baseline vs Strict vs Audit) ==="
  WRK_IMG="lexcipher-wrk:local"
  if ! "$ENGINE" image inspect "$WRK_IMG" >/dev/null 2>&1; then
    echo "-- Building lightweight wrk image ($WRK_IMG)..."
    "$ENGINE" build -q -t "$WRK_IMG" - <<'EOF' >/dev/null
FROM docker.io/library/alpine:3.22
RUN apk add --no-cache wrk >/dev/null
ENTRYPOINT ["wrk"]
EOF
  fi

  run_bench() {
    local label=$1 pol=$2 path=$3
    if [ "$pol" != "none" ]; then
      start_sink "$W/bench-${label}.jsonl"
    fi
    start_app "$pol" ""
    "$ENGINE" run --rm --network "$NET" "$WRK_IMG" -t4 -c20 -d5s "http://$APP_NAME:8080$path" >/dev/null 2>&1
    sleep 1
    read -r rss0 fd0 < <(sample_proc)
    local wrk_out="$W/wrk-${label}.txt"
    "$ENGINE" run --rm --network "$NET" "$WRK_IMG" --latency -t4 -c50 -d30s "http://$APP_NAME:8080$path" >"$wrk_out" 2>&1 &
    local wp=$!
    sleep 15
    read -r rss15 fd15 < <(sample_proc)
    wait "$wp"
    read -r rss30 fd30 < <(sample_proc)
    sleep 5
    read -r rss_post fd_post < <(sample_proc)
    stop_app_and_sink "$W/bench-${label}.log"

    local rps p50 p99 errs
    rps=$(awk '/Requests\/sec:/ {print $2}' "$wrk_out")
    p50=$(awk '/^[[:space:]]*50%/ {print $2}' "$wrk_out")
    p99=$(awk '/^[[:space:]]*99%/ {print $2}' "$wrk_out")
    errs=$(awk '/Non-2xx|Socket errors/ {s+=$NF} END {print s+0}' "$wrk_out")

    local audit_cnt="-"
    [ "$pol" != "none" ] && audit_cnt=$(wc -l < "$W/bench-${label}.jsonl")

    printf "| %-18s | %-10s | %9s | %8s | %8s | %6s | %6s->%6s->%6s MB | %3s->%3s->%3s->%3s | %s |\n" \
      "$label" "$path" "$rps" "$p50" "$p99" "$errs" \
      "$((rss0/1024))" "$((rss15/1024))" "$((rss_post/1024))" \
      "$fd0" "$fd15" "$fd30" "$fd_post" "$audit_cnt"

    if [ "$errs" -gt 0 ]; then
      echo "  XX [$label] non-2xx/socket errors during load test: $errs"; fail=1
    fi
    if [ "$fd_post" -gt $((fd0 + 15)) ]; then
      echo "  XX [$label] possible FD leak: pre=$fd0 post=$fd_post"; fail=1
    fi
  }

  echo ""
  echo "| Scenario           | Endpoint   |       RPS |      p50 |      p99 | Errors | VmRSS (0->15->post)   | FDs (0->15->30->post) | Audit msgs |"
  echo "|--------------------|------------|-----------|----------|----------|--------|-----------------------|-----------------------|------------|"
  run_bench "baseline-no-agent" "none"       "/compliant"
  run_bench "strict-allow"      "strict.bin" "/compliant"
  run_bench "audit-dedup-md5"   "audit.bin"  "/md5"
fi

echo ""
if [ "$fail" -eq 0 ]; then
  echo "RESULT: ALL SPRING BOOT 3 SRE ASSERTIONS PASSED"
else
  echo "RESULT: ONE OR MORE ASSERTIONS FAILED"
fi
exit "$fail"
