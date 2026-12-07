#!/usr/bin/env bash
# Build the agent jar, riding out Maven Central rate limits (HTTP 429) and transient errors.
# A failed download leaves *.lastUpdated markers that make Maven skip the artifact until they
# expire; they are deleted before each attempt so a cached failure is never reused.
#   [POM=path/to/pom.xml] tools/mvn-package.sh [extra mvn args...]
set -uo pipefail
cd "$(dirname "$0")/.."
pom=${POM:-agent/pom.xml}
repo=${MAVEN_REPO:-$HOME/.m2/repository}
for wait in 20 60 120 0; do
  find "$repo" -name '*.lastUpdated' -delete 2>/dev/null || true
  mvn -B -q -f "$pom" package "$@" && exit 0
  [ "$wait" -gt 0 ] || break
  echo "mvn failed; retrying in ${wait}s" >&2
  sleep "$wait"
done
exit 1
