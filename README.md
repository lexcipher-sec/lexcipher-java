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

> **Status: pre-release (0.1.0-alpha).** The agent, its native engine and RPM / DEB / APK packages
> work and are tested on Java 8 → 26 (glibc and Alpine) and in Keycloak. It reads `policy.bin`
> format v3, written by lexcipher-openssl 0.3. Interfaces may still change; roll out
> with a policy in `audit` mode first.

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

## Using it

1. Install [lexcipher-openssl](https://github.com/lexcipher-sec/lexcipher-openssl) to write
   and sign the policy (`lexcipherctl build` / `apply` → `/etc/lexcipher/policy.bin`).
2. Install the `lexcipher-java` RPM, DEB or APK (Alpine) from the
   [releases](https://github.com/lexcipher-sec/lexcipher-java/releases): the agent jar
   (`/usr/share/lexcipher/lexcipher-agent.jar`), `liblexcipher_jni.so` and `lexcipher-java`.
   See [Containers](#containers) for images without a package manager.
3. Start the JVM with the agent, for one application or for all of them:

   ```sh
   java -javaagent:/usr/share/lexcipher/lexcipher-agent.jar -jar app.jar
   export JAVA_TOOL_OPTIONS="-javaagent:/usr/share/lexcipher/lexcipher-agent.jar"
   ```

4. Check what the policy says:

   ```sh
   lexcipher-java status                                  # policy, Layer 1 settings
   lexcipher-java check Cipher DESede/CBC/PKCS5Padding    # deny: DESede/CBC/PKCS5Padding denied by policy (table)
   lexcipher-java check rsa 2048 SIGNING
   lexcipher-java gen > lexcipher.security                # for JVMs that cannot run the agent
   ```

A denied call fails with the exception the API declares (`NoSuchAlgorithmException`,
`InvalidKeyException`, ...) and the message `lexcipher: <what> denied by policy (<rule>)`. For a
compound name every part that is not plainly allowed is listed, denied parts first: with DES
denied and MD5 audited, `PBEWithMD5AndDES` gives
`DES/CBC denied by policy (table); MD5 audited (table)`.
Audit events go to `lexcipher-auditd` (`/run/lexcipher/audit.sock`).

| Option | Default | |
|---|---|---|
| `-Dlexcipher.rsa.upgrade=false` | on | raise too-small RSA key requests to the enforced minimum instead of failing |
| `-Dlexcipher.policy=/etc/lexcipher/<file>` | `/etc/lexcipher/policy.bin` | another policy below `/etc/lexcipher/` |
| `-Dlexcipher.log=true` | off | print every audit / deny decision to stderr |
| `-Dlexcipher.securerandom=enforce` | audit | refuse `SecureRandom` algorithms the policy's `rand` table denies (`SHA1PRNG` under a deny-by-default policy); by default they are only reported |

Options can also be given as agent arguments:
`-javaagent:lexcipher-agent.jar=log=true,rsa.upgrade=false`.

**Randomness.** `SecureRandom.getInstance(...)` and `new SecureRandom()` in application code are
decided by the policy's `rand` table: `DRBG` is the mechanism `securerandom.drbg.config` selects
(`HASH-DRBG` by default, or `HMAC-DRBG` / `CTR-DRBG`), `NativePRNG*` and `Windows-PRNG` are the
operating system's source (`SEED-SRC`), Bouncy Castle's `DEFAULT` / `NONCEANDIV` are Hash DRBGs,
and anything else (`SHA1PRNG`, not an SP 800-90A DRBG) falls to the class default. Refusals are
reported but not enforced until `-Dlexcipher.securerandom=enforce`, because common libraries
ask for `SHA1PRNG` by name (Tomcat session ids, for one): read the audit events first. The JDK's
own randomness (TLS, key generation inside providers) stays exempt, and without a valid policy
the JDK's `SecureRandom` keeps working (Bouncy Castle's DRBGs are refused like every other
Bouncy Castle service). When the policy denies Hash_DRBG but allows another DRBG, the agent
sets `securerandom.drbg.config` to it (unless already set).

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
that nobody has reviewed. The agent itself runs in CI on Temurin 8, 11, 17, 21, 25 and 26
under four policies, including a bypass suite ([`tests/java/`](tests/java)), and inside
Keycloak ([`tests/keycloak/`](tests/keycloak)).

### Containers

The native library must match the image's C library and CPU:

| Image | Use |
|---|---|
| EL9+, Debian 12+, Ubuntu 22.04+ (glibc 2.34+) | RPM / DEB, or `lexcipher-java-<version>-linux-<amd64\|arm64>.tar.gz` |
| Alpine (`eclipse-temurin:*-alpine`, musl) | APK (depends on `libgcc`), or `lexcipher-java-<version>-linux-musl-<amd64\|arm64>.tar.gz` plus `apk add libgcc` |
| Distroless / no package manager | copy the tarball's `liblexcipher_jni.so` and `lexcipher-agent.jar` into the image |

The agent looks for the library in `/usr/lib64/lexcipher/` and `/usr/lib/lexcipher/`, or
where `-Dlexcipher.native=/path/liblexcipher_jni.so` says. It never extracts native code at
run time, so read-only root file systems and `noexec` `/tmp` work. For Kubernetes, put the
two files in an image or a volume (an init container may copy these two, but not the policy) and point
`-javaagent` and `-Dlexcipher.native` at them; see [docs/kubernetes.md](docs/kubernetes.md) for
mounting `/etc/lexcipher/policy.bin` cleanly under the loader's root-owner, non-writable and
`O_NOFOLLOW` checks. If the library cannot load (wrong libc build,
missing `libgcc`), application crypto is refused and the start-up message says what to
install.

## Building and testing

```sh
export LEXCIPHER_TRUST_ANCHORS=$PWD/tests/keys/TEST-ONLY-anchors.hex   # dev builds only
cargo test --workspace
cargo build --features dev -p lexcipher-jni          # test policy path, audit on stderr
mvn -f agent/pom.xml package                         # agent/target/lexcipher-agent.jar
tests/java/run.sh             # needs podman or docker, and lexcipherctl on PATH
tools/build-musl.sh --features dev && FLAVOR=alpine tests/java/run.sh   # Alpine (musl)
tests/keycloak/run.sh
tools/inventory/run.sh        # regenerates tests/inventory
```

Release builds trust only the production anchor and have no test hooks
(`tools/check-release-so.sh`).

## Security

See [SECURITY.md](SECURITY.md). Please report vulnerabilities privately.

## License

[Apache-2.0](LICENSE)
