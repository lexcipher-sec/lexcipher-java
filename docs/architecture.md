# Architecture: how lexcipher filters algorithms and keys

This document explains how lexcipher decides which cryptographic algorithms, key sizes and
parameters an application may use, first for OpenSSL ([lexcipher-openssl]) and then for Java
(this repository). Both use one signed policy and one decision engine. Only the place where
the decision is taken differs.

> **Status.** Pre-release. The decision engine, the JNI library, the agent and the packages
> are in this repository; CI runs the agent on Temurin 8, 11, 17, 21, 25 and 26 (glibc and Alpine images) and inside
> Keycloak on every change ([§ 6](#6-what-the-tests-show)).

<p align="center">
  <img src="assets/architecture.svg" alt="lexcipher-java architecture" width="100%">
</p>

---

## 1. The principle: decide, don't implement

lexcipher is **not a crypto library**. Every algorithm still runs in OpenSSL, the JDK
providers or Bouncy Castle, exactly as before. lexcipher sits at the points where an
algorithm is *chosen* or *keyed* and answers one question: **does the policy allow this?**

| Answer | Effect |
|---|---|
| `allow` | the call proceeds |
| `audit` | the call proceeds and an audit event is emitted |
| `deny` | the call fails the way that API normally fails (an OpenSSL error, a Java `GeneralSecurityException`) |

Three properties follow from this design:

- **No new crypto code to trust.** A bug in lexcipher can block a call, never weaken one.
- **Applications are unchanged.** No recompilation, no new API.
- **Fail closed.** Without a valid signed policy, application cryptography is denied.

---

## 2. The shared core: one registry, one policy, one evaluator

Everything below is the `lexcipher-format` crate, used unchanged by the OpenSSL provider, by
`lexcipherctl` and by this repository's native library (pinned to tag `v0.3.0`).

### 2.1 The algorithm registry

`registry/algorithms.tsv` lists every algorithm OpenSSL 3 knows, grouped by class:
`digest`, `cipher`, `mac`, `kdf`, `rand`, `keymgmt`, `keyexch`, `signature`, `asym_cipher`,
`kem`, `skeymgmt`, `curve`, `tls_group` and `tls_sigalg`. Each entry has a **fixed index**
in its class and all its names (canonical name, aliases, OIDs):

```
digest   6   SHA1:SHA-1:SSL3-SHA1:1.3.14.3.2.26
cipher   6   AES-256-CBC:AES256:2.16.840.1.101.3.4.1.42
kem      6   ML-KEM-768:MLKEM768:2.16.840.1.101.3.4.4.2:id-alg-ml-kem-768
```

The file is **append-only**: an index never changes meaning, so an old policy keeps working
with a newer registry.

### 2.2 The policy: `policy.bin`

An administrator writes a YAML policy. `lexcipherctl` compiles it into a fixed binary layout
and signs it:

| Part | Content |
|---|---|
| Header (96 B) | magic `LXCP`, format version, epoch (checked against rollback at install), validity window, backend, `default_action`, profile id |
| Mode tables | for each operation class, a 2-bit mode (`allow` / `audit` / `deny` / unset) per registry index, plus a class default |
| Rules | RSA (min/max bits, public exponent, paddings, digests) per operation: keygen, sign, verify, encrypt; EC curves per operation; PBKDF2 (iterations, salt, PRF); HMAC (digest size, key length); TLS (protocols, groups, signature algorithms); audit settings |
| Trailer | ECDSA P-384 signature over everything above |

The layout is exactly 1408 bytes of payload. There is no padding the compiler can insert:
every integer is a little-endian `zerocopy` type with alignment 1, every gap is an explicit
`reserved` field that must be zero, and compile-time assertions pin the size of every struct.
The bytes that are signed are therefore the bytes that are parsed, on every platform.

**Loading is fail-closed.** A policy is rejected when it is not root-owned, is a symlink, is
group- or world-writable, has a bad magic or length, has non-zero reserved bytes, is signed by
a key that is not one of the trust anchors compiled into the binary, or is outside its validity
window. Rollback is stopped at installation: `lexcipherctl apply` refuses a policy whose epoch
is lower than the installed one. See [docs/kubernetes.md](kubernetes.md) for Kubernetes and
OpenShift mounting patterns.

### 2.3 Evaluation

Two kinds of decision exist, and every check is one or both:

**Table decision.** Is this *algorithm* allowed? It is resolved in this order:

```
explicit entry for (class, index)  →  class default  →  policy default_action
```

An algorithm that is not in the registry at all (a name OpenSSL has never heard of) has no
index, so it falls through to the defaults. **A deny-by-default policy blocks everything it
has not reviewed.**

**Rule decision.** Is this *use* allowed? Rules look at facts, not names:

| Rule | Facts checked |
|---|---|
| `rsa.keygen` / `sign` / `verify` / `asym_cipher` | modulus bits (min / max), public exponent, padding (PKCS#1, PSS, OAEP, none), digest |
| `ec.keygen` / `sign` / `verify` / `keyexch` | curve (by registry index) |
| `pbkdf2` | iterations, salt length, PRF digest |
| `hmac` | digest size, key length |
| `tls` | minimum protocol, groups, signature algorithms |

Each rule has its own mode: `off`, `audit` (log the violation, allow) or `enforce` (deny).
When several checks apply to one call, the strictest result wins: `deny` > `audit` > `allow`.

---

## 3. Filtering in OpenSSL (lexcipher-openssl)

OpenSSL 3 does all its cryptography through *providers*. lexcipher loads as a provider
**in front of** the real one (`default` or `fips`) and decides at four layers:

| Layer | Where | How |
|---|---|---|
| **Algorithm tables** | `query_operation` | lexcipher asks the real provider for its algorithm list and returns a filtered copy. A denied algorithm is never offered, so `EVP_MD_fetch("MD5")` fails. |
| **Keys and parameters** | `newctx` / `init` / the operation itself | the real provider's functions are wrapped. Key size, curve, padding, iterations and key length are checked at the operation (`sign`, `derive`, `encrypt`, …) because parameters can change after `init`. |
| **Key generation** | `keymgmt` gen functions | RSA / RSA-PSS / EC generation is checked before a key exists. |
| **TLS** | provider capabilities + generated configuration | denied groups and signature algorithms are not advertised to libssl; protocol versions and cipher suites are set in the generated OpenSSL / crypto-policies configuration. |

**Bypasses.** A provider only sees what goes through providers. The optional guard
(`liblexcipher_guard.so`, preloaded) applies the same policy to the deprecated low-level
APIs (`MD5_Init`, `RSA_sign`, …) and refuses to load the `default` provider directly,
redirect `OPENSSL_CONF` or use engines.

---

## 4. Filtering in Java (this repository)

### 4.1 Why Java needs its own layer

Java does not use OpenSSL. The JDK has its own providers (SunJCE, SunEC, SunRsaSign, …) and
many applications add Bouncy Castle, often shaded into their own package. The policy is the
same; the interception point is different.

```
Cipher.getInstance("DESede/CBC/PKCS5Padding")   ← chosen here: which algorithm?
cipher.init(ENCRYPT_MODE, key)                   ← keyed here: which key size?
```

### 4.2 The pieces

| Piece | Role |
|---|---|
| `lexcipher-agent.jar` | A Java agent (`-javaagent:`, Java 8+) built on ASM. It instruments the JDK and Bouncy Castle classes where algorithms are chosen and keyed, and asks the native library. |
| `liblexcipher_jni.so` | Rust, `native/`. Loads and verifies `policy.bin` with `lexcipher-format`, maps the Java name onto the registry (`native/src/decide.rs`) and returns allow / audit / deny. Sends audit events to `lexcipher-auditd` with the provider's own audit code. |
| `policy.bin` | The same signed file the OpenSSL provider reads. |

The Java side asks a **pure** question, `check(op, name, numbers, detail)`, and only calls
`event(...)` when the answer is not a plain allow, so the common path costs one JNI call.

### 4.3 Where the agent intercepts

The hooks sit at **choke points**: places every path to an algorithm must pass through,
whatever provider or API the application uses.

| What | Hook | Why there |
|---|---|---|
| Any JCA algorithm | `Provider$Service.newInstance` and the static `getInstance(...)` of `MessageDigest`, `Cipher`, `Signature`, `Mac`, `KeyAgreement`, `KeyPairGenerator`, `KeyGenerator`, `SecretKeyFactory`, `KEM`, `KDF` | every provider's implementation is created through these, including lazily selected `Signature` / `Cipher` |
| Direct SPI construction | constructors of the SPI base classes (`MessageDigestSpi`, `CipherSpi`, `SignatureSpi`, `MacSpi`, …), which every implementation's constructor runs, and of `KEMSpi` implementations (an interface) (class → algorithm map built from `Provider.getServices()`) | catches code that instantiates an SPI class by reflection or `new` |
| Cipher keys | `Cipher.init` | key size and the mode actually used (`getInstance("AES")` means ECB) |
| Signature keys | `Signature.initSign` / `initVerify` | RSA modulus size, EC curve |
| MAC keys | `Mac.init` | HMAC key length |
| Key agreement | `KeyAgreement.init` | EC curve; DH prime size against `dh.keyexch` (see § 4.6 for TLS) |
| PBKDF2 | `SecretKeyFactory.generateSecret(PBEKeySpec)` | iterations, salt length, PRF |
| Key pairs | `KeyPairGenerator.initialize` / `generateKeyPair` | size and curve of the key actually generated; DH prime size against `dh.keygen` |
| TLS cipher suites | `setEnabledCipherSuites` on every `SSLSocket` / `SSLServerSocket` / `SSLEngine`, `SSLParameters.setCipherSuites` | each suite by its parts (key exchange, signature, cipher, MAC); denied suites are removed from the list, audited ones reported; an empty result fails the call |
| Bouncy Castle (any package, shaded too) | `CryptoServicesRegistrar.checkConstraints` | BC reports every service with its name, purpose and security strength |
| Bouncy Castle primitives | constructors / `init` of every class in `crypto.digests`, `crypto.engines`, `crypto.macs` | direct use of the lightweight API (`new SHA1Digest()`) |

Mechanics (`agent/src/main/java/.../Installer.java`, `Weaver.java`): the agent appends
itself to the bootstrap class path so calls added to `java.base` and to any class loader's
Bouncy Castle reach the same hooks. On Java 9+ every boot-layer module is made to read the
agent with `redefineModule`. The JCA classes are loaded before installing and already-loaded
classes are retransformed. A hook is a static call into `Hooks` at a method's entry or
before its returns, added with ASM (shaded and relocated, so an application's own ASM is
never affected); classes get no new members, so they can be retransformed. Classes are
matched by name, or by what they extend: that is read from the class file's header and kept
per type, so each supertype is read once. If a JDK class that has hooks cannot be changed,
the agent fails closed: every application crypto call is refused.

What happens to each class the JVM loads (`Weaver.transform`):

```mermaid
flowchart TD
    L["class file loaded<br/>(or a loaded class retransformed)"] --> I{"ignored namespace?<br/>java.lang, java.util, ours, lambdas…"}
    I -- yes --> U["unchanged"]
    I -- no --> H["read the header only:<br/>flags, superclass, interfaces"]
    H --> T["tags = own tags ∪ supertypes' tags<br/>(each supertype read once, then cached<br/>per class loader)"]
    T --> W{"hooked by name,<br/>or concrete with a tag?"}
    W -- no --> U
    W -- yes --> R["rules → hooks for this class"]
    R --> M["add static calls to Hooks:<br/>entry · before each return ·<br/>argument rewrite · guard"]
    M --> O["changed class file<br/>(no new members)"]
    M -. "cannot change a JDK class" .-> F["fail closed:<br/>every application crypto call refused"]
```

| Tag | From a supertype named | Hooks on concrete classes |
|---|---|---|
| SSL socket / server socket / engine | `javax.net.ssl.SSLSocket`, `SSLServerSocket`, `SSLEngine` | `setEnabledCipherSuites`; `startHandshake` (sockets); `wrap` / `unwrap` (engines) |
| key pair generator | `java.security.KeyPairGeneratorSpi` | `initialize` (RSA upgrade), `generateKeyPair` (the real key) |
| KEM | `javax.crypto.KEMSpi` (an interface) | constructors |
| Bouncy Castle digest / cipher / MAC | `*.crypto.Digest`, `*.crypto.BlockCipher`, `StreamCipher`, `modes.AEADCipher`, `modes.AEADBlockCipher`, `*.crypto.Mac` | constructors (digests), `init` (ciphers, MACs), within `crypto.digests` / `crypto.engines` / `crypto.macs` | Aliases and OIDs are canonicalised in the agent the same way the
inventory is (`Names.java` and `tools/inventory/resolve.py`), so the coverage proof holds
for what the agent actually asks. If the agent itself cannot install, the JVM does not start.

**JDK-internal calls are exempt.** When the first caller frame outside the JCA and XMLDSig
machinery (`javax.xml.crypto.*`, `com.sun.org.apache.xml.internal.security.*`,
`org.jcp.xml.dsig.internal.*`) is in `sun.*`, `jdk.*`, `com.sun.*` or `java.util.jar.*`
**and** belongs to the JDK itself (TLS handshakes, the JDK's own `SecureRandom` use, JAR verification), the
call is not checked. On Java 9+, JDK ownership requires the boot or platform class loader
and a `java.*` or `jdk.*` module, so third-party libraries in `com.sun.*` on the classpath
(such as `com.sun.mail.*` or `com.sun.xml.wss.*`) and classes added via `-Xbootclasspath/a:`
are governed as application code. On Java 8, ownership is checked by resolving the class via
the extension class loader. The JVM's own TLS is governed by Layer 1 (§ 4.6) instead, and
the JVM keeps working even with a deny-all policy. The one exception is
`x509.chain_signature` (§ 4.6a): certificate-path validation is checked whoever calls it,
because TLS is what that rule is for.

### 4.4 Mapping Java names onto the registry

Java and Bouncy Castle name algorithms their own way. The engine maps a name **by its
parts**, and every part takes part in the decision:

| Java / BC name | Parts the policy decides on |
|---|---|
| `SHA-256` | digest `SHA2-256` |
| `DESede/CBC/PKCS5Padding` + 168-bit key | cipher `DES-EDE3-CBC` |
| `AES/GCM/NoPadding` + 256-bit key | cipher `AES-256-GCM` |
| `AESWrap_256`, `AESRFC5649WRAP` | cipher `AES-256-WRAP`, `AES-*-WRAP-PAD` |
| `SHA256withRSA` | digest `SHA2-256` + signature `RSA-SHA2-256` |
| `MD5withRSA` | digest `MD5` + signature `RSA` (the registry has no combined name; OpenSSL itself signs with `RSA` over an `MD5` digest) |
| `SHA256withECDSAinP1363Format` | digest `SHA2-256` + signature `ECDSA-SHA2-256` |
| `PBEWithHmacSHA256AndAES_256` | digest `SHA2-256` + cipher `AES-256-CBC` + KDF `PBKDF2` |
| `PBEWithSHAAnd3-KeyTripleDES-CBC` (BC) | digest `SHA1` + cipher `DES-EDE3-CBC` + KDF `PKCS12KDF` |
| `HmacSHA512` | MAC `HMAC` + digest `SHA2-512` (+ key length rule at `init`) |
| `AES-GMAC`, `AESCMAC`, `POLY1305-AES` | MAC `GMAC` / `CMAC` / `POLY1305` + the underlying cipher |
| `ECDHwithSHA256KDF` (BC) | key exchange `ECDH` + digest `SHA2-256` + KDF `X963KDF` |
| `ECIESwithSHA256andAES-CBC` | `ECDH` + `SHA2-256` + `X963KDF` + `AES-*-CBC` |
| `MLDSA65-ECDSA-P256-SHA512` | `ML-DSA-65` + `ECDSA` + curve `P-256` + `SHA2-512` |
| `X-WING` | `ML-KEM-768` + `X25519` + `SHA3-256` |
| `ML-DSA` (parameter set chosen by the key) | the most permissive of `ML-DSA-44/65/87` here; the key's own set is checked when the key is generated or used |
| `1.2.840.113549.1.1.11` / `OID.…` | resolved through the registry's OIDs, or to the provider's named service with the same implementation class |

Three rules keep the mapping safe:

1. **Every part can deny (and every failing part is reported).** A name is allowed only if
   *all* its parts are allowed. `native/tests/composition.rs` checks this for every row above:
   with every registry entry allowed except one part, the name must come out denied. When
   several parts are not plainly allowed (e.g. `MD5`, `DES-CBC` and `PBKDF1` in
   `PBEWithMD5AndDES`), all of them are included in the exception message and emitted as audit
   events, denied parts first and audited parts after them, so remediation does not require one
   round-trip per component. The strictest part still decides. Composite post-quantum
   names that have no single entry in the OpenSSL registry (such as `MLDSA65-ECDSA-P256-SHA512`)
   follow this same rule; single-entry hybrids in the registry (`X25519MLKEM768`,
   `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) are decided directly by that entry.
2. **Unknown parts never pass silently.** A part the registry cannot name (Twofish, GOST,
   Skein, …) resolves through the class default and `default_action`, like the OpenSSL
   provider does with an algorithm it has never seen. `DSTU7624-512GMAC` is *not* decided by
   `GMAC` alone.
3. **Unknown parameter, most permissive candidate.** When a name leaves a parameter open
   (`AES` without a key size, `ML-KEM` without a set), the most permissive matching registry
   entry decides at that point, and the concrete value is checked when it is known (at
   `init`, at key generation). This avoids false denials without leaving a gap.

### 4.5 Keys

| Key | When the facts are known | Check |
|---|---|---|
| RSA | `KeyPairGenerator.generateKeyPair`, `Signature.init*` (and `update`/`sign`/`verify` for `RSASSA-PSS` parameters), `Cipher.init` | `rsa.keygen` / `sign` / `verify` / `asym_cipher`: bits, exponent, padding, digest |
| EC | the key's curve, identified by OID, by group order (`n:<hex>`) or by name | `ec.*`: curve allowed for this operation |
| Symmetric | `Cipher.init` key length | the cipher entry for that size (`AES-128-*` vs `AES-256-*`, `DES-EDE` vs `DES-EDE3`) |
| HMAC | `Mac.init` key length | `hmac`: digest size, key length |
| PBKDF2 | `generateSecret(PBEKeySpec)` and `Cipher.init` (`PBEParameterSpec` / `AlgorithmParameters`) | `pbkdf2`: iterations, salt length, PRF |

Sizes are checked on the **generated key pair**, not only on `initialize`: Bouncy Castle's
JCA generators run a default RSA-2048 initialisation in their constructor, before the
application's own `initialize(3072)`.

**SecureRandom.** Every `SecureRandom` service an application instantiates
(`getInstance`, `new SecureRandom()`, `Provider.Service.newInstance`) is decided by the
`rand` table. `DRBG` is resolved to the mechanism in `securerandom.drbg.config` (Hash_DRBG when
unset); `NativePRNG*` / `Windows-PRNG` map to `SEED-SRC`; Bouncy Castle's `DEFAULT` and
`NONCEANDIV` to `HASH-DRBG`; other names (`SHA1PRNG`, `PKCS11`) to the class default. A refusal
is reported only (`audit_pass`, rule `table; refused with -Dlexcipher.securerandom=enforce`)
unless the JVM runs with `-Dlexcipher.securerandom=enforce`: libraries ask for `SHA1PRNG` by
name, and refusing randomness breaks them in ways an operator should see in the audit stream
first. With no valid policy the JDK's `SecureRandom` is never refused, so the JVM keeps its own
TLS and key generation; Bouncy Castle's DRBGs also report to Bouncy Castle's constraints
hook, which refuses every Bouncy Castle service without a policy. Layer 1 sets `securerandom.drbg.config` to an allowed mechanism when Hash_DRBG
is denied and the property is unset.

**RSA upgrade mode.** When an application asks for an RSA key below the policy minimum
(`initialize(2048)` under an enforced 3072-bit minimum), the agent raises the request to the
minimum instead of failing (on by default, `-Dlexcipher.rsa.upgrade=false` to disable). Old
code then produces policy-compliant keys without being changed. This works for the JCA and
for Bouncy Castle. With the keygen rule in `audit` mode nothing is raised; the generated key
is reported.

**No `initialize` at all.** `KeyPairGenerator.getInstance("RSA").generateKeyPair()` (or
`genKeyPair()`) uses the provider's default size, and the check on the generated key applies
to it like to any other key. For the JDK providers Layer 1 sets `jdk.security.defaultKeySize`
to the minimum, so the default key is already compliant. Bouncy Castle's default (RSA-2048,
set in the generator's constructor) is raised in upgrade mode and denied with the upgrade off.

### 4.6 Layer 1: the JVM's own settings

At start-up the agent also derives JVM settings from the policy (`native/src/layer1.rs`),
so the JDK's TLS and certificate path validation follow it natively. Only `deny` entries and
`enforce` rules go here: the JDK cannot audit.

- `jdk.tls.disabledAlgorithms` and `jdk.certpath.disabledAlgorithms`: denied digests, ciphers
  and DSA, `RSA keySize < N`, protocol versions below the minimum (appended to, never
  replaced);
- `jdk.tls.namedGroups`, `jdk.tls.{client,server}.SignatureSchemes`,
  `jdk.tls.{client,server}.protocols`: the policy's lists, intersected with a value the
  application already set;
- `jdk.security.defaultKeySize`: the RSA keygen minimum, unless the application set it;
- finite-field DH in TLS 1.2 (DHE suites). JSSE does this DH itself, so the hooks treat it as
  JDK-internal, and it keeps DHE suites when `jdk.tls.namedGroups` has no FFDHE group
  ("non-FFDHE compatible mode", with parameters of its own). Layer 1 therefore adds `DHE` to
  `jdk.tls.disabledAlgorithms` when the tables deny DH, or when the enforced `tls.groups` has
  no `ffdhe*` group. With `ffdhe*` groups it adds `DH keySize < <floor>` and sets
  `jdk.tls.ephemeralDHKeySize` to the floor (unless the application set it), because a DHE
  server falls back to its own parameters when the client offers no FFDHE group. The floor is
  the smallest allowed group, or the enforced `dh.keyexch.min_bits` when that is higher. Outside
  TLS, `KeyPairGenerator` and `KeyAgreement` check the prime size against `dh.keygen` and
  `dh.keyexch` (`java-dh` events);
- RSA key-transport suites (`TLS_RSA_WITH_*`): when `asym_ciphers` denies `RSA` or enforced
  `rsa.asym_cipher` excludes `pkcs1`, Layer 1 adds the `TLS_RSA_WITH_*` suites explicitly to
  `jdk.tls.disabledAlgorithms`. Current Java 11+ builds already disable `TLS_RSA_*` in their
  default `java.security`, but Java 8 does not and lacks wildcard support in
  `DisabledAlgorithmConstraints` (a bare `RSA` token would also remove `ECDHE_RSA` /
  `DHE_RSA` suites and RSA certificates);
- `x509.chain_signature` (enforce): each digest outside the allowed set, as a
  `jdk.certpath.disabledAlgorithms` entry **scoped to TLS certificate paths**:
  `SHA256 usage TLSServer TLSClient`. A bare `SHA256` would also remove SHA-256 handshake
  signatures: JSSE checks signature schemes against the certpath list too
  (`SSLAlgorithmConstraints`, `withDefaultCertPathConstraints`). A `usage` entry only
  applies when a TLS server or client chain is validated.

`jdk.crypto.disabledAlgorithms` is deliberately not set: it also restricts the JDK itself.
For a JVM that cannot run the agent, `lexcipher-java gen` prints the same settings as a
`java.security` file and `-D` flags (no per-call decisions, no audit).

### 4.6a Certificate chains (`x509.chain_signature`)

The rule restricts the digests used to sign the certificates of a validated chain, not
handshake signatures (those are `tls.signature_algorithms`). Same semantics as the guard's
`X509_verify_cert` interposition in lexcipher-openssl:

- every certificate of the path is checked, the leaf included; the trust anchor never is (a
  PKIX path does not contain it: it is trusted by configuration);
- signatures with no separate digest (Ed25519, Ed448, ML-DSA, SLH-DSA) are exempt; the
  signature tables govern them;
- an unknown digest, or an RSA / ECDSA signature without one, fails closed;
- RSASSA-PSS: the digest comes from the parameters (absent: SHA-1).

Two layers enforce it:

1. Layer 1 (`enforce` only): the scoped `jdk.certpath.disabledAlgorithms` entries above,
   which also cover the `SunX509` trust manager (it never calls `CertPathValidator`).
2. Hooks on `CertPathValidator.validate` and `CertPathBuilder.build` (JSSE's PKIX trust
   manager uses one or the other): after a successful validation, each certificate is
   decided (`java-x509` events). This covers `audit`, and every other path validation:
   application code, code signing, other libraries. A refusal is a
   `CertPathValidatorException` / `CertPathBuilderException` that names the rule and the
   certificate.

In TLS under `enforce`, Layer 1 usually refuses the chain first, inside PKIX validation.
`validate` / `build` then throw before the hook runs, so the refusal is the JDK's
(`Usage constraint TLSServer check failed: SHA256 used with certificate: …`) and no
`java-x509` event is sent for it. Under `audit`, and for validations outside TLS, the hook
decides and the events are sent.

Without a policy the hook refuses application calls (as every hook does) and lets the JDK's
own validations through.

Not covered, as in OpenSSL with `SSL_VERIFY_NONE`: a trust manager that does not validate at
all ("trust all"), and code that catches the refusal and carries on. Both are the
application's choice to skip validation; the rule applies to chains that are validated.

`ec.sign` and `ec.verify` take a `digests` list too, like `rsa.sign` / `rsa.verify`.
`Signature` with an EC key passes the digest of its algorithm name (`SHA384withECDSA` →
SHA-384); `NONEwithECDSA` has none and the digest rule does not apply.

### 4.7 Audit

`audit` decisions, and `deny` decisions on real use, are sent as datagrams to
`/run/lexcipher/audit.sock` (`lexcipher-auditd`) by the native library, with the same
deduplication and rate limiting as the OpenSSL provider. A rollout therefore starts with
rules in `audit` mode, shows what each application really uses, and moves to `enforce` when
the picture is clean.

---

## 5. How we know nothing slips through

| Guard | What it proves |
|---|---|
| **Inventory** (`tests/inventory/`, `tools/inventory/run.sh`) | Every service name of Temurin 8, 11, 17, 21, 25 and 26 and of Bouncy Castle 1.87 (≈ 1,900 JCA names, 162 BC primitives, 178 BC constraint reports) is listed. CI regenerates it weekly and fails when a JDK or BC release adds a name. |
| **Coverage test** (`native/tests/coverage.rs`) | Every inventoried name maps to the registry, or matches a family in `tests/inventory/unmapped.txt` with a written reason (algorithms OpenSSL does not have). A pattern that no longer matches anything also fails. |
| **Composition test** (`native/tests/composition.rs`) | Every part of a name can deny it on its own; names with unknown parts are denied under a deny-by-default policy. |
| **Integration** (`tests/java/run.sh`, `tests/keycloak/run.sh`) | The agent on Temurin 8 → 26, glibc and Alpine (musl) images, under four policies (strict, strict without RSA upgrade, audit, invalid signature), 66 cases each including the bypass routes; Keycloak under the audit policy. |
| **Policy authentication** (`native/tests/policy.rs`) | Only files signed by a compiled-in anchor load; tampered, expired, unsigned and wrong-key files do not. |
| **Fuzzing** (`fuzz/`, weekly + on change) | Any name, any numbers, any policy shape: the engine never panics (it runs inside the JVM). |
| **Upstream drift** (CI) | The vendored loader and audit modules are byte-identical to the pinned lexcipher-openssl tag. |
| **Supply chain** (CI) | cargo-deny (RustSec advisories, licenses, sources), dependency review, pinned and hash-checked Bouncy Castle jars, CodeQL, OpenSSF Scorecard. |

---

## 6. What the tests show

| Question | Result |
|---|---|
| Does it enforce on Java 8 → 26? | Yes: JCA and Bouncy Castle (including the lightweight API) denied, audited and allowed per policy, on Temurin 8, 11, 17, 21, 25 and 26. |
| Legacy / bypass paths | `Provider.Service.newInstance`, reflection on SPI classes, lazy provider selection, OIDs and lower-case aliases, `Cipher.init` overloads, `SealedObject`, BC primitives that never report to `checkConstraints`, `setServicesConstraints(null)`: none slips. |
| Fail closed | A policy signed with an unknown key: application crypto denied, `SecureRandom` and the JVM's internals still working. |
| SecureRandom | Under the strict policy `new SecureRandom()`, `NativePRNG*`, `getInstanceStrong()`, `DRBG` and BC's `DEFAULT` are allowed; `SHA1PRNG` (by name or through `Provider.Service.newInstance`) is reported by default and refused with `-Dlexcipher.securerandom=enforce`; the JDK's own randomness is never affected. |
| Edges | Rule boundaries hold exactly (10000 iterations and a 16-byte salt pass, 9999 or 15 do not); an application's own provider is policed by name; 8 threads mixing allowed and refused calls always get the right answer; a refused `Signature` still works with a strong key afterwards; every refusal is the checked exception the call declares. |
| RSA upgrade | `initialize(2048)` under an enforced 3072 minimum produces 3072-bit keys on JCA and BC; with the upgrade off it is denied. The same holds for `generateKeyPair()` / `genKeyPair()` without `initialize` (provider default size). |
| TLS cipher suites chosen by the application | 3DES and RC4 suites are removed from `setEnabledCipherSuites` / `SSLParameters` lists under the strict policy; a list of only denied suites is refused; under audit they stay and are reported. |
| Audit mode | The same 66 cases all pass and are reported (dozens of distinct events). |
| A real application (Keycloak 26) | Starts, issues tokens, serves the admin API. Its audit stream shows MD5 and SHA-1 (Liquibase checksums), RSA-2048 realm keys and BLAKE2b (Argon2): why rollouts start in `audit` mode. |
| Cost (prototype measurement) | 0.4–0.75 s added at start-up (instrumentation); about +0.9 µs per `Cipher` call. |

---

## 7. Limits

- The agent sees cryptography that runs **in the JVM through Java code**. Native code
  loaded by the application (its own OpenSSL via JNI) is the OpenSSL provider's and guard's
  job, not this agent's.
- Code that deliberately removes the agent from inside the process (for example by
  retransforming the hooked classes back) is out of scope. Treat it, like the OpenSSL guard,
  as protection against accidental and casual use of weak crypto, not as a sandbox.
- Appending to the boot class path disables class-data sharing for application classes; on
  Java 9+ the JVM prints one line saying so ("Sharing is only supported for boot loader
  classes ..."). It is harmless.
- Algorithms OpenSSL does not have (GOST, Skein, Falcon, …) cannot be named in a policy;
  they follow the class default and `default_action`.
- On Java 8 (no module system), the JDK-internal caller check resolves the caller class via
  the extension class loader, which cannot distinguish `rt.jar` from classes appended via
  `-Xbootclasspath/a:` (modifying the boot class path already requires JVM command-line
  control). On Java 9+, `-Xbootclasspath/a:` classes live in the unnamed module and are not
  exempt.
- Parameters that have no rule in `lexcipher-format` v3 stay out of reach in both Java and
  OpenSSL: GCM tag / IV length, RSA-OAEP digest, and standalone (non-TLS) DH key size (outside
  TLS, DH is allowed or denied as a whole by the algorithm tables).
- Java 8 support is tested on current Temurin 8u (8u261+ TLS stack with FFDHE groups and
  `jdk.tls.ephemeralDHKeySize` up to 8192); older 8u builds are not tested.

[lexcipher-openssl]: https://github.com/lexcipher-sec/lexcipher-openssl
