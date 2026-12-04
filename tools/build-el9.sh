#!/usr/bin/env bash
# Build liblexcipher_jni.so inside AlmaLinux 9 (glibc 2.34, the release baseline), for images
# whose glibc is older than the build host's (Keycloak's UBI 9). Extra arguments go to cargo.
#   tools/build-el9.sh --features dev      -> target/el9/debug/liblexcipher_jni.so
set -euo pipefail
cd "$(dirname "$0")/.."
ENGINE=${ENGINE:-$(command -v podman || command -v docker)}
"$ENGINE" run --rm -v "$PWD:/src:z" -w /src -e CARGO_TARGET_DIR=/src/target/el9 \
  -e LEXCIPHER_TRUST_ANCHORS="${LEXCIPHER_TRUST_ANCHORS:+/src/${LEXCIPHER_TRUST_ANCHORS#"$PWD"/}}" \
  docker.io/library/almalinux:9 bash -euc '
    dnf -y -q install gcc git >/dev/null
    curl -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal >/dev/null
    . "$HOME/.cargo/env"
    cargo build -q -p lexcipher-jni "$@"
    chown -R --reference=/src /src/target/el9' _ "$@"
