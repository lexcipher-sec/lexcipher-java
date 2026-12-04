<p align="center">
  <img src=".github/assets/icon.svg" width="128" height="128" alt="lexcipher-java">
</p>

<h1 align="center">lexcipher-java</h1>

<p align="center">
  One signed cryptographic policy for Java applications: the JCA and Bouncy Castle, decided by
  the same policy that <a href="https://github.com/lexcipher-sec/lexcipher-openssl">lexcipher-openssl</a> enforces for OpenSSL.
</p>

<p align="center">
  <a href="https://github.com/lexcipher-sec/lexcipher-java/actions/workflows/ci.yml"><img src="https://github.com/lexcipher-sec/lexcipher-java/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://github.com/lexcipher-sec/lexcipher-java/actions/workflows/supply-chain.yml"><img src="https://github.com/lexcipher-sec/lexcipher-java/actions/workflows/supply-chain.yml/badge.svg" alt="supply-chain"></a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/lexcipher-sec/lexcipher-java"><img src="https://api.securityscorecards.dev/projects/github.com/lexcipher-sec/lexcipher-java/badge" alt="OpenSSF Scorecard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="license"></a>
</p>

> **Status: in development.** The decision engine and its coverage tests are here; the Java
> agent, packaging and releases are next. Nothing is released yet.

## What it is

lexcipher-java is **not a crypto library**. Applications keep using the JCA providers and
Bouncy Castle they already use. A Java agent (`-javaagent:lexcipher-agent.jar`, Java 8+)
observes the points where every algorithm is chosen and keyed, and asks a small native library
whether the signed policy (`policy.bin`) allows it:

<p align="center">
  <img src="docs/assets/architecture.svg" alt="The application calls the JCA or Bouncy Castle; the lexcipher agent's hooks ask liblexcipher_jni.so, which maps the Java name onto the policy registry and returns allow, audit or deny. policy.bin, signed by lexcipherctl, is shared with the lexcipher-openssl provider." width="100%">
</p>

<sub>Source: <a href="docs/assets/architecture.excalidraw"><code>docs/assets/architecture.excalidraw</code></a> (open in <a href="https://excalidraw.com">excalidraw.com</a>).</sub>

- **One policy for OpenSSL and Java.** The native library uses `lexcipher-format`, the policy
  format, algorithm registry and rule evaluation of lexcipher-openssl.
- **Fail closed.** Without a valid, signed policy, application cryptography is denied.
- **Audit first.** Every rule can run in `audit` mode, so a rollout can see what an application
  really uses before anything is blocked.

How algorithms and keys are filtered, in OpenSSL and in Java, is explained in
[docs/architecture.md](docs/architecture.md).

## Algorithm coverage

Java and Bouncy Castle name algorithms their own way (`SHA256withRSA`, `PBEWithSHAAnd3-KeyTripleDES-CBC`,
`ECDHwithSHA256KDF`, `MLDSA65-ECDSA-P256-SHA512`, OIDs). [`native/src/decide.rs`](native/src/decide.rs)
maps each name onto the registry by its parts, and two tests keep that honest:

- [`native/tests/coverage.rs`](native/tests/coverage.rs) runs **every** service name of Temurin
  8, 11, 17, 21, 25 and 26 and of Bouncy Castle 1.87 ([`tests/inventory/`](tests/inventory)) through
  the engine. A name must map to the registry or be listed in
  [`tests/inventory/unmapped.txt`](tests/inventory/unmapped.txt) with a reason (GOST, Skein,
  Falcon, ... — algorithms OpenSSL does not have; they follow the policy's default, so a
  deny-by-default policy blocks them).
- [`native/tests/composition.rs`](native/tests/composition.rs) checks that each part of a name
  (digest, cipher, KDF, key type) can deny it on its own.

CI regenerates the inventory from the JDKs and Bouncy Castle every week
([`tools/inventory/run.sh`](tools/inventory/run.sh)) and fails when a new algorithm appears
that nobody has reviewed.

## Building and testing

```sh
export LEXCIPHER_TRUST_ANCHORS=$PWD/tests/keys/TEST-ONLY-anchors.hex   # dev builds only
cargo test --workspace
tools/inventory/run.sh        # needs podman (or ENGINE=docker); regenerates tests/inventory
```

## Security

See [SECURITY.md](SECURITY.md). Please report vulnerabilities privately.

## License

[Apache-2.0](LICENSE)
