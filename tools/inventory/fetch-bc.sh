#!/usr/bin/env bash
# fetch-bc.sh <version> <out.jar> [artifact]: a Bouncy Castle jar verified against a pinned
# SHA-256 (same table as run.sh), from the first Maven Central mirror that serves it.
set -euo pipefail
BC=$1 OUT=$2 A=${3:-bcprov-jdk18on}
declare -A SHA=(
  [bcprov-jdk18on-1.87]=12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa
  [bcprov-jdk15to18-1.87]=0f1ae1e90adbdf1804f53c5bd3b5e43085ae367c0bd82f1035911a810d9e796d
)
want=${SHA[$A-$BC]:?no pinned SHA-256 for $A $BC}
for m in https://repo1.maven.org/maven2 https://maven-central.storage-download.googleapis.com/maven2; do
  if curl -sSfL --retry 3 --retry-all-errors --retry-delay 2 -o "$OUT" "$m/org/bouncycastle/$A/$BC/$A-$BC.jar" &&
     echo "$want  $OUT" | sha256sum -c --quiet -; then
    exit 0
  fi
  echo "warning: $m failed for $A $BC" >&2
done
rm -f "$OUT"; echo "error: could not fetch a verified $A $BC" >&2; exit 1
