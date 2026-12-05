#!/usr/bin/env bash
# Build liblexcipher_jni.so for musl (Alpine) inside Alpine, for this machine's architecture.
# A JNI library must share the JVM's libc, so musl is linked dynamically (-crt-static); Rust's
# unwinder also needs libgcc_s (Alpine package `libgcc`).
#   tools/build-musl.sh [cargo args...]   e.g. --release --locked, or --features dev
#   -> target/musl/{debug,release}/liblexcipher_jni.so
# LEXCIPHER_TRUST_ANCHORS (a file anywhere) is mounted read-only into the build.
set -euo pipefail
cd "$(dirname "$0")/.."
ENGINE=${ENGINE:-$(command -v podman || command -v docker)}
ALPINE=${ALPINE:-docker.io/library/alpine:3.22}
anchors=()
if [ -n "${LEXCIPHER_TRUST_ANCHORS:-}" ]; then
  anchors=(-v "$(realpath "$LEXCIPHER_TRUST_ANCHORS"):/anchors.hex:ro,z" -e LEXCIPHER_TRUST_ANCHORS=/anchors.hex)
fi
"$ENGINE" run --rm -v "$PWD:/src:z" -w /src -e CARGO_TARGET_DIR=/src/target/musl \
  -e RUSTFLAGS="-C target-feature=-crt-static" "${anchors[@]}" \
  "$ALPINE" sh -euc '
    apk add -q curl gcc musl-dev git >/dev/null
    curl -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal >/dev/null
    . "$HOME/.cargo/env"
    cargo build -q -p lexcipher-jni "$@"
    chown -R "$(stat -c %u:%g /src)" /src/target/musl' _ "$@"
