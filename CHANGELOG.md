# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0-alpha.6] - 2026-12-23

### Security

- A JDK class that has hooks but cannot be changed now fails the agent closed (every
  application crypto call is refused, with the reason on stderr). Byte Buddy's errors were
  dropped, and such a class was left unhooked.

### Performance

- The agent installs faster: about 75 ms less JVM start-up on a small program (Temurin 21,
  local measurement; most of the remaining cost is the JVM's own for any `-javaagent`).
  - The classes already loaded at start-up are retransformed in one call instead of one
    call per class: each call was a separate VM operation.
  - On Java 9+, the module calls (`redefineModule`) are made directly by a class compiled for
    Java 9 (`Modules9`, loaded only there). Through reflection, the first call of the
    six-argument `redefineModule` generated a method handle form at start-up (about 25 ms).
  - Choosing which loaded classes to hook decides by name first and looks at a class's
    hierarchy only when the name does not decide.
  - A supertype in `java.lang`, `java.util`, `java.io`, `java.nio`, `java.time` or
    `java.text` carries no tag, so its class file is no longer read to find out.
  - The warm-up weaves a class made in memory instead of reading `javax/crypto/Mac.class`.
  - Naming a provider's service from its class no longer uses `java.util.regex`.
- `MessageDigest.getInstance`, `Mac.init` and `SecureRandom.getInstance` cost less with the
  agent. An allowed answer is remembered where it is asked: per `Provider.Service`, per
  `getInstance` name and, for SPI classes built directly, per class (`ClassValue`, so classes
  are never kept alive). An allow does not depend on the caller, so it is the same answer on
  the next call. Refusals and audited answers are never remembered: they are decided, and
  reported, every time. Adding or removing a provider decides every remembered answer again,
  and so does a policy error found later. `DRBG` is remembered with the mechanism
  `securerandom.drbg.config` gave it, and decided again if the property changes.
  - `MessageDigest`'s own wrapper class extends `MessageDigestSpi`, so every
    `getInstance` also went through the SPI hook and the provider lookup for a class no
    provider names. It is remembered now too.
  - `Mac.init` no longer upper-cases the algorithm name and allocates a lookup key on every
    call: HMAC answers are kept per key length, like `Cipher.init` per key size.
- The agent adds its hooks with ASM instead of Byte Buddy. Byte Buddy loaded about 1,100
  classes of its own at start-up and the JIT compiled them; ASM is 41 classes, and the agent
  jar shrinks from 4.9 MB to 0.2 MB. Hooks and the classes they go on are unchanged. ASM is
  shaded and relocated like Byte Buddy was, and its BSD licence is in the jar
  (`META-INF/LICENSE-asm.txt`).
- JVM start-up with the agent costs less. CPU is 25 % lower on a small program and 28 % lower
  on one that loads 6000 classes; wall time is 17 % and 25 % lower (Temurin 21, CI runner).
  Most of the cost was in matching each class the JVM loads against the hooks' class
  hierarchies.
  - The SPI hook is on the constructors of the JCA SPI base classes (`CipherSpi`,
    `MessageDigestSpi` and the others). Every implementation's constructor runs its base's, so
    each loaded class no longer has its hierarchy walked against ten bases. `KEMSpi` is an
    interface, so its implementations are still matched.
  - Type descriptions read while matching are cached for the boot, platform and system class
    loaders, so a supertype's class file is parsed once rather than for every subclass. Other
    loaders keep a cache per lookup, so an application server's discarded loaders are never
    kept alive.
  - Hierarchy rules check for an abstract type first, so interfaces and abstract classes skip
    the walk, and matched types are decorated rather than rebuilt (advice only changes method
    bodies).

### Added

- `SecureRandom` is decided by the policy's `rand` table. Until now the table only applied to
  OpenSSL, and a Java application could use any generator, `SHA1PRNG` included. `DRBG` is resolved to its
  configured mechanism, `NativePRNG*` / `Windows-PRNG` count as the platform source
  (`SEED-SRC`), Bouncy Castle's `DEFAULT` / `NONCEANDIV` as Hash DRBGs, and other names fall to
  the class default. Refusals are reported only until `-Dlexcipher.securerandom=enforce`
  (libraries such as Tomcat ask for `SHA1PRNG` by name). The JDK's randomness keeps working
  without a valid policy. Layer 1 sets `securerandom.drbg.config` to an allowed mechanism when Hash_DRBG
  is denied.
- Finite-field DH key sizes follow the policy's `dh.keygen` and `dh.keyexch` rules (policy format
  v4, lexcipher-openssl 0.4.0). `KeyPairGenerator("DH")` and `KeyAgreement("DH")` refuse a prime
  below `min_bits` (`KeyTooSmall`) or above `max_bits` (`KeyTooLarge`), on every provider. The
  audit event is `java-dh`. Layer 1 raises the TLS DHE floor (`jdk.tls.ephemeralDHKeySize`) to the
  enforced `dh.keyexch.min_bits` when it is above the smallest allowed ffdhe group.

### Changed

- Needs a policy compiled by lexcipherctl 0.4.0 or later (format v4). A v3 `policy.bin` is refused
  at load, as on the OpenSSL side; recompile it with the new `lexcipherctl`.
- Dependencies: GitHub Actions updates (checkout v7, setup-java v6, cache v6, labeler v7,
  attest-build-provenance v4), maven-jar-plugin 3.5.1, and non-major Rust crates. `jni` stays
  at 0.21 (the 0.22 API port is #68).

### Fixed

- P-521 keys were refused on every JCA path (key generation, ECDSA, ECDH) even where the policy
  allows P-521. The agent identifies a JCA curve by its group order, and the P-521 order in the
  curve table had one hex digit too many, so no P-521 key matched and it fell through to an
  unknown curve. A test now checks every curve of the table against its published order.

### Tests

- Remembered allows: 5000 allowed rounds of `getInstance` and `Mac.init`, then refused and
  audited calls are still refused and reported; an SPI class built before a provider names it
  is decided again once one does; `DRBG` after `securerandom.drbg.config` changes.

- An SPI object of each JCA base made by reflection, with no service and no `getInstance`
  (`MessageDigestSpi`, `SignatureSpi`, `MacSpi`, `KeyAgreementSpi`, `KeyPairGeneratorSpi`,
  `KeyGeneratorSpi`, `SecretKeyFactorySpi`, and a permitted `CipherSpi`). An application's own
  registered SPI is tested with `new`. `DHKEM` (`KEMSpi`, Java 21+) must get the same answer as
  `KEM.getInstance`.
- About 45 new integration cases on every JDK and policy mode: rule boundaries (PBKDF2 at exactly
  10000 iterations / 16-byte salt), AES modes, RSA OAEP and exponent, ECDH / X25519 / EdDSA /
  X448 / Ed448, an application's own provider, 8 threads mixing allowed and refused calls, a
  Signature re-initialised after a refusal, and the exception type of each refusal.

## [0.1.0-alpha.5] - 2026-12-09

### Fixed

- TLS 1.2: DHE suites were negotiated under a policy that denies DH. JSSE does that DH itself
  (exempt from the hooks as JDK-internal) and keeps DHE suites when `jdk.tls.namedGroups` has no
  FFDHE group. Layer 1 now adds `DHE` to `jdk.tls.disabledAlgorithms` when the tables deny DH or
  the enforced TLS groups contain no `ffdhe*` group. With `ffdhe*` groups it adds
  `DH keySize < <smallest group>` and sets `jdk.tls.ephemeralDHKeySize`, so the groups also bound
  the DH size of a server that falls back to its own parameters (#26, #27).
- Caller exemption (`Hooks.jdkInternal()`): now verifies actual JDK ownership in addition to the
  internal package prefix — boot/platform class loader and a `java.*`/`jdk.*` module on Java 9+
  (excluding classpath `com.sun.*` libraries such as `com.sun.mail.*` / `com.sun.xml.wss.*` and
  `-Xbootclasspath/a:` classes in the unnamed module), and extension class loader lookup on
  Java 8. JDK XMLDSig packages (`javax.xml.crypto.*`,
  `com.sun.org.apache.xml.internal.security.*`, `org.jcp.xml.dsig.internal.*`) are treated as
  plumbing so the calling application decides. Also ignores `sun.net.*` in Byte Buddy to avoid
  `ClassCircularityError` on `sun/net/www/protocol/jrt/Handler` (#28, #27).
- `RSASSA-PSS` digest enforcement: reads `PSSParameterSpec#getDigestAlgorithm()` once per init or
  `setParameter` on the first `update`/`sign`/`verify`, supporting both parameter orders and
  catching Bouncy Castle's default `SHA-1`; fails closed with `SignatureException` when PSS
  parameters cannot be read (#29, #27).
- PBE `Cipher.init`: hooks `AlgorithmParameterSpec` and `AlgorithmParameters` overloads to enforce
  `pbkdf2` iterations, salt length, and PRF on `PBEWithHmac*And*` ciphers, and routes `PBEWith*`
  through `pbe()` in `Op::Cipher` so compliant PBE ciphers are allowed (#29, #27).
- Java 8 `TLS_RSA_WITH_*` key-transport suites: Layer 1 lists `TLS_RSA_WITH_*` suites explicitly
  in `jdk.tls.disabledAlgorithms` when `asym_ciphers` denies `RSA` or enforced `rsa.asym_cipher`
  excludes `pkcs1`, without affecting `ECDHE_RSA` / `DHE_RSA` or RSA certificates (#31, #27).

### Added

- Post-handshake TLS cipher-suite audit reporting on `SSLSocket.startHandshake` and
  `SSLEngine.wrap`/`unwrap` (`HandshakeStatus.FINISHED`), so default JSSE suites (such as DHE
  under `audit`) produce `java-tls` audit events (#30, #27).
- CI: a Spring Boot 3 application under the agent (`tests/springboot/`): `audit` events over
  the audit socket, `strict` with and without RSA upgrade, fail closed on a wrongly signed
  policy, and a concurrency smoke test (#39).

### Changed

- Audit fast path: deduplicates audited (`'A'`) decisions in Java within `audit.dedup_window_sec`
  before walking the stack or crossing JNI, and replaces the Bouncy Castle `ChaCha20Poly1305`
  stack walk with a thread-local depth counter decremented unconditionally on throw (#30, #27).
- Documentation (`docs/architecture.md`): updated JDK-internal caller rules, `RSASSA-PSS` and PBE
  `Cipher.init` hooks, Layer 1 `TLS_RSA_WITH_*` handling, Java 8u261+ support bounds, and format
  v3 limits (#28, #29, #31).
- Hot path: no regex or string building per call. `Names.isOid` is a character loop, decision
  cache keys are value objects with fixed-shape fast maps, and resolved names and the provider
  list are cached. `Security.addProvider` / `insertProviderAt` / `removeProvider` clear those
  caches (#38, #37).
- Dependencies: `maven-compiler-plugin` 3.16.0, release image `almalinux:9` pinned by digest (#40).

### Known issues

- Open items from the hardening review (#27): the TLS audit report misses handshakes that
  Java 11+ starts implicitly (first read or write, without `startHandshake()`). A PBE
  `Cipher.init` without parameters uses the JDK's default 4096 iterations, which is not
  checked. The `RSASSA-PSS` bookkeeping takes a lock on every `Signature` call once a PSS
  signature has been seen.

## [0.1.0-alpha.4] - 2026-12-05

### Changed

- **Breaking:** reads `policy.bin` format v3 (lexcipher-openssl 0.3.0). Rebuild and re-sign
  policies with that `lexcipherctl`; this release refuses format v2.
- A compound name that is denied now also reports its parts that are only audited (after the
  denied ones, as `audited`), in the exception message and as audit events. The decision is
  unchanged (#16).

### Added

- `x509.chain_signature`: the digests allowed in the signatures of a validated certificate
  chain (never the trust anchor; Ed25519 / ML-DSA / SLH-DSA exempt), in `audit` or `enforce`,
  with the same semantics as lexcipher-openssl. Enforced by hooks on `CertPathValidator` and
  `CertPathBuilder` (TLS included) and, for TLS, by `jdk.certpath.disabledAlgorithms`
  entries scoped with `usage TLSServer TLSClient`, so SHA-256 handshake signatures are not
  affected when SHA-256 is refused in chains (#17).
- `ec.sign.digests` / `ec.verify.digests`, like the RSA rules.
- `lexcipher-java check x509 <sigalg> [digest]`.
- `tests/k8s/run.sh` (CI, kind): the ways of delivering `policy.bin` described in
  `docs/kubernetes.md`, each run as a non-root Pod and checked to load or to be refused with the
  expected message.
- Alpine (musl): `liblexcipher_jni.so` is built for musl on amd64 and arm64 and shipped as an
  APK (depends on `libgcc`) and a `linux-musl-<arch>.tar.gz`. CI runs the integration suite on
  Temurin's Alpine images (8 → 26), and the release installs the APK on a clean Alpine (#12).
- When the library cannot load, the start-up message says why: a glibc build on a musl
  system, a missing `libgcc` on Alpine, or a glibc older than 2.34.
- README: which package or tarball to use in containers, distroless images and Kubernetes.
- `docs/kubernetes.md`: getting `policy.bin` into a non-root Pod without privileges (image,
  `Secret` / `ConfigMap` with `subPath`, `image` volume, `hostPath`), what the loader refuses
  and why, and OpenShift notes.

## [0.1.0-alpha.3] - 2026-12-04

### Added

- TLS cipher suites chosen by the application (`setEnabledCipherSuites` on sockets, server
  sockets and engines; `SSLParameters.setCipherSuites`) are decided with `Op::TlsCipher`:
  denied suites are removed, audited suites are reported, and a list with nothing allowed is
  refused. Layer 1 already kept denied suites out of handshakes; this reports the choice where
  the application makes it.
- Integration tests for `generateKeyPair()` / `genKeyPair()` without `initialize` (JDK and
  Bouncy Castle default sizes); the agent already checks the generated key, so a weak default
  never reaches the application under an enforced policy.

### Fixed

- Bouncy Castle `ChaCha20Poly1305` was refused under a policy that allows ChaCha20-Poly1305
  but not raw ChaCha20: BC keys the AEAD's ChaCha engine and Poly1305 MAC like standalone
  primitives. With the AEAD on the stack, the engine is now decided as ChaCha20-Poly1305 and the
  inner Poly1305 is not decided separately. Raw `ChaCha7539Engine` is still denied.

### Changed

- CI and release: Maven dependencies are cached and the build retries with back-off (Maven
  Central rate-limits CI runners).

## [0.1.0-alpha.2] - 2026-12-04

The Java agent. Pre-release: interfaces may change; start with a policy in `audit` mode.

### Added

- `lexcipher-agent.jar` (`agent/`, Java 8+, Byte Buddy shaded): hooks every JCA service
  instantiation and `getInstance`, SPI constructors, `Cipher` / `Signature` / `Mac` /
  `KeyAgreement` init, `SecretKeyFactory` (PBKDF2), key pair generation, `SSLContext`
  protocols, and Bouncy Castle (`checkConstraints` observed without installing a constraint,
  every digest / engine / MAC, PBKDF2, RSA and EC key generation), also in shaded copies.
- Native library (`liblexcipher_jni.so`): loads and verifies `policy.bin` with the provider's
  loader and the trust anchors compiled in, answers the agent over JNI, and sends audit
  events to `lexcipher-auditd` with the provider's audit code.
- Fail closed: without a valid policy (or without the native library) application crypto is
  denied; JDK-internal callers (TLS, `SecureRandom`, JAR verification) keep working.
- RSA upgrade mode (on by default, `-Dlexcipher.rsa.upgrade=false`): too-small RSA key
  requests are raised to the enforced minimum, for the JCA and Bouncy Castle.
- Layer 1: TLS and certificate path settings derived from the policy at start-up.
- `lexcipher-java status | check | gen` command.
- RPM and DEB packages for amd64 and arm64 (EL9+ / Debian 12+ / Ubuntu 22.04+), with build
  provenance.
- Integration tests in CI: Temurin 8, 11, 17, 21, 25, 26 under strict, strict without
  upgrade, audit and invalid-signature policies (57 cases each, bypass routes included), and
  Keycloak under the audit policy.
- `docs/architecture.md`: how algorithms and keys are filtered in OpenSSL and Java.
- Engine: `Op::TlsCipher` (code 11) decides a TLS / JSSE cipher suite from its parts (key
  exchange, signature, cipher, MAC); the agent does not call it yet (#6).

### Changed

- Engine: a name that is in no registry class takes the policy's global default action (#6).

## [0.1.0-alpha.1] - 2026-12-04

First pre-release: the decision engine and its coverage tests. There is no Java agent and no
installable package yet.

### Added

- Decision engine (`native/`, Rust): maps Java (JCA) and Bouncy Castle algorithm names onto the
  lexcipher policy registry and evaluates them with `lexcipher-format` (v0.2.1), the same code the
  OpenSSL provider uses.
- Algorithm inventory (`tests/inventory/`, `tools/inventory/`): every service of Temurin 8, 11,
  17, 21, 25 and 26 and of Bouncy Castle 1.87, checked in CI; names outside the OpenSSL registry
  are listed with a reason in `tests/inventory/unmapped.txt`.
- Composition tests: every part of a name (digest, cipher, KDF, key) can deny it.

### Security

- `p384` 0.14: avoids `crypto-bigint` 0.5 (RUSTSEC-2026-0387).

[Unreleased]: https://github.com/lexcipher-sec/lexcipher-java/compare/v0.1.0-alpha.6...HEAD
[0.1.0-alpha.6]: https://github.com/lexcipher-sec/lexcipher-java/compare/v0.1.0-alpha.5...v0.1.0-alpha.6
[0.1.0-alpha.5]: https://github.com/lexcipher-sec/lexcipher-java/compare/v0.1.0-alpha.4...v0.1.0-alpha.5
[0.1.0-alpha.4]: https://github.com/lexcipher-sec/lexcipher-java/compare/v0.1.0-alpha.3...v0.1.0-alpha.4
[0.1.0-alpha.3]: https://github.com/lexcipher-sec/lexcipher-java/compare/v0.1.0-alpha.2...v0.1.0-alpha.3
[0.1.0-alpha.2]: https://github.com/lexcipher-sec/lexcipher-java/compare/v0.1.0-alpha.1...v0.1.0-alpha.2
[0.1.0-alpha.1]: https://github.com/lexcipher-sec/lexcipher-java/releases/tag/v0.1.0-alpha.1
