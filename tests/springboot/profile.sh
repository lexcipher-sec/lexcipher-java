#!/usr/bin/env bash
# Manual developer profiling harness (NOT run in PR CI):
# 60-second fixed-heap (-Xms256m -Xmx256m) Native Memory Tracking (NMT) + Java Flight Recorder
# (JFR) comparison of baseline (no agent) vs strict mode on Spring Boot 3 `/compliant`.
#
# Prerequisites: run `tests/springboot/run.sh --skip-load` once first so target/it-springboot/
# contains app.jar, liblexcipher_jni.so, lexcipher-agent.jar, and strict.bin.
#
# Usage:
#   tests/springboot/profile.sh [duration_sec]    (default: 60)
set -euo pipefail
cd "$(dirname "$0")/../.."

DUR=${1:-60}
ENGINE=${ENGINE:-$(command -v docker || command -v podman)}
W=target/it-springboot
OUT="$W/profile"
NET="lexcipher-prof-net-$$"
APP="lexcipher-prof-app-$$"
PORT=${PORT:-18089}
JDK_IMG="docker.io/library/maven:3.9-eclipse-temurin-21"
WRK_IMG="lexcipher-wrk:local"
SINK_PID=""

mkdir -p "$OUT" "$W/run"

if [ ! -f "$W/app.jar" ] || [ ! -f "$W/liblexcipher_jni.so" ] || [ ! -f "$W/lexcipher-agent.jar" ] || [ ! -f "$W/strict.bin" ]; then
  echo "ERROR: run 'tests/springboot/run.sh --skip-load' first to prepare $W/" >&2
  exit 1
fi

if ! "$ENGINE" image inspect "$WRK_IMG" >/dev/null 2>&1; then
  "$ENGINE" build -q -t "$WRK_IMG" - <<'EOF' >/dev/null
FROM docker.io/library/alpine:3.22
RUN apk add --no-cache wrk >/dev/null
ENTRYPOINT ["wrk"]
EOF
fi

cleanup() {
  "$ENGINE" rm -f "$APP" >/dev/null 2>&1 || true
  [ -n "$SINK_PID" ] && kill "$SINK_PID" 2>/dev/null || true
  "$ENGINE" network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

"$ENGINE" network create "$NET" >/dev/null

run_profile() {
  local name=$1 mode=$2
  local jfr="/out/${name}.jfr"
  rm -f "$OUT/${name}.jfr" "$OUT/${name}-nmt-diff.txt" "$OUT/${name}-nmt-postgc.txt" "$OUT/${name}-wrk.txt" "$OUT/${name}-audit.jsonl"

  if [ "$mode" = "strict" ]; then
    rm -f "$W/run/audit.sock"
    python3 tests/springboot/audit_sink.py "$PWD/$W/run/audit.sock" "$PWD/$OUT/${name}-audit.jsonl" &
    SINK_PID=$!
    for _ in $(seq 1 40); do [ -S "$W/run/audit.sock" ] && break; sleep 0.1; done
  fi

  "$ENGINE" rm -f "$APP" >/dev/null 2>&1 || true
  local agent_opts=""
  local prep_cmd=""
  if [ "$mode" = "strict" ]; then
    prep_cmd="mkdir -p /etc/lexcipher && chmod 0755 /etc/lexcipher && cp /w/strict.bin /etc/lexcipher/policy.bin && chmod 0644 /etc/lexcipher/policy.bin && "
    agent_opts="-Dlexcipher.native=/w/liblexcipher_jni.so -javaagent:/w/lexcipher-agent.jar"
  fi

  "$ENGINE" run -d --name "$APP" --network "$NET" -p "$PORT:8080" \
    -v "$PWD/$W:/w:ro,z" \
    -v "$PWD/$W/run:/run/lexcipher:z" \
    -v "$PWD/$OUT:/out:z" \
    --entrypoint sh "$JDK_IMG" -ec \
    "${prep_cmd}exec java -Xms256m -Xmx256m -XX:NativeMemoryTracking=summary -XX:StartFlightRecording=name=prof,settings=profile,dumponexit=false ${agent_opts} -jar /w/app.jar" >/dev/null

  for _ in $(seq 1 90); do
    curl -sf "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 && break
    sleep 0.5
  done

  # 10s JIT warm-up + GC before NMT baseline and JFR capture
  "$ENGINE" run --rm --network "$NET" "$WRK_IMG" -t4 -c20 -d10s "http://$APP:8080/compliant" >/dev/null 2>&1
  sleep 1
  "$ENGINE" exec "$APP" jcmd 1 GC.run >/dev/null
  sleep 1

  "$ENGINE" exec "$APP" jcmd 1 VM.native_memory baseline >/dev/null
  local rss0 fd0
  read -r rss0 fd0 < <("$ENGINE" exec "$APP" sh -c 'echo "$(awk "/^VmRSS:/ {print \$2}" /proc/1/status) $(ls /proc/1/fd | wc -l)"')

  "$ENGINE" exec "$APP" jcmd 1 JFR.start name=load settings=profile filename="$jfr" >/dev/null
  "$ENGINE" run --rm --network "$NET" "$WRK_IMG" --latency -t4 -c50 -d"${DUR}s" "http://$APP:8080/compliant" >"$OUT/${name}-wrk.txt" 2>&1
  "$ENGINE" exec "$APP" jcmd 1 JFR.stop name=load >/dev/null

  local rss_end fd_end
  read -r rss_end fd_end < <("$ENGINE" exec "$APP" sh -c 'echo "$(awk "/^VmRSS:/ {print \$2}" /proc/1/status) $(ls /proc/1/fd | wc -l)"')
  "$ENGINE" exec "$APP" jcmd 1 VM.native_memory summary.diff >"$OUT/${name}-nmt-diff.txt"

  "$ENGINE" exec "$APP" jcmd 1 GC.run >/dev/null
  sleep 2
  local rss_gc fd_gc
  read -r rss_gc fd_gc < <("$ENGINE" exec "$APP" sh -c 'echo "$(awk "/^VmRSS:/ {print \$2}" /proc/1/status) $(ls /proc/1/fd | wc -l)"')
  "$ENGINE" exec "$APP" jcmd 1 VM.native_memory summary.diff >"$OUT/${name}-nmt-postgc.txt"

  "$ENGINE" rm -f "$APP" >/dev/null 2>&1 || true
  if [ -n "$SINK_PID" ]; then
    kill -TERM "$SINK_PID" 2>/dev/null || true
    wait "$SINK_PID" 2>/dev/null || true
    SINK_PID=""
  fi

  local rps p50 p99
  rps=$(awk '/Requests\/sec:/ {print $2}' "$OUT/${name}-wrk.txt")
  p50=$(awk '/^[[:space:]]*50%/ {print $2}' "$OUT/${name}-wrk.txt")
  p99=$(awk '/^[[:space:]]*99%/ {print $2}' "$OUT/${name}-wrk.txt")
  printf "=== [%s] (%ss, -Xms256m -Xmx256m) ===\n" "$name" "$DUR"
  printf "  RPS=%s  p50=%s  p99=%s\n" "$rps" "$p50" "$p99"
  printf "  VmRSS: baseline=%dMB -> end=%dMB -> post-GC=%dMB\n" "$((rss0/1024))" "$((rss_end/1024))" "$((rss_gc/1024))"
  printf "  FDs:   baseline=%s -> end=%s -> post-GC=%s\n" "$fd0" "$fd_end" "$fd_gc"
}

run_profile "baseline" "none"
run_profile "strict"   "strict"

echo ""
echo "=== Exporting JFR recordings (ExecutionSample, ObjectAllocationSample, GarbageCollection) ==="
"$ENGINE" run --rm -v "$PWD/$OUT:/out:z" --entrypoint sh "$JDK_IMG" -ec '
  for n in baseline strict; do
    echo ">>> JFR summary: $n"
    jfr summary "/out/${n}.jfr" | grep -E "ExecutionSample|ObjectAllocation|GarbageCollection|GCHeapSummary" || true
    jfr print --json --events jdk.ExecutionSample "/out/${n}.jfr" > "/out/${n}-cpu.json"
    jfr print --json --events jdk.ObjectAllocationSample "/out/${n}.jfr" > "/out/${n}-alloc.json"
    jfr print --json --events jdk.GarbageCollection "/out/${n}.jfr" > "/out/${n}-gc.json"
  done
'
echo "DONE: profile outputs in $OUT"
