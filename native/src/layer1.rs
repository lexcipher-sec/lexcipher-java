//! Layer 1: what the JDK's own configuration can enforce, derived from the policy and applied
//! by the agent at `premain` before any TLS or certificate path code runs. Only `deny`
//! entries and `enforce` rules go here: the JDK cannot audit. Everything else is still
//! decided per call by the hooks.
//!
//! Output, one per line:
//! * `S <key> <value>`: comma-separated tokens appended to a `java.security` property;
//! * `P <key> <value>`: comma-separated allow-list for a system property (intersected with
//!   a value the application already set);
//! * `D <key> <value>`: a system property default (kept when the application set one).

use lexcipher_format::model::padding;
use lexcipher_format::registry::{self, AlgClass};
use lexcipher_format::{AlgMode, DhOp, EcOp, Payload, RsaOp, RuleMode};

fn denied(p: &Payload, class: AlgClass, name: &str) -> bool {
    let idx = registry::lookup(class, name).map(|d| d.idx);
    idx.is_some() && p.alg_mode(class, idx) == AlgMode::Deny
}

fn enforced(mode: u8) -> bool {
    RuleMode::from_u8(mode) == Some(RuleMode::Enforce)
}

/// Registry entry → token of `jdk.*.disabledAlgorithms`.
const DIGESTS: &[(&str, &str)] = &[
    ("MD2", "MD2"),
    ("MD5", "MD5"),
    ("SHA1", "SHA1"),
    ("SHA2-224", "SHA224"),
];
const TLS_CIPHERS: &[(&str, &str)] = &[
    ("DES-CBC", "DES"),
    ("DES-EDE3-CBC", "3DES_EDE_CBC"),
    ("RC4", "RC4"),
    ("AES-128-CBC", "AES_128_CBC"),
    ("AES-256-CBC", "AES_256_CBC"),
    ("AES-128-GCM", "AES_128_GCM"),
    ("AES-256-GCM", "AES_256_GCM"),
    ("CHACHA20-POLY1305", "ChaCha20-Poly1305"),
];
const SIGNATURES: &[(&str, &str)] = &[("DSA", "DSA")];
/// Registry digest → the name the JDK's `AlgorithmDecomposer` gives the digest part of a
/// certificate signature (`SHA384withECDSA` → `SHA384`, `SHA3-256withRSA` → `SHA3-256`).
const CHAIN_DIGESTS: &[(&str, &str)] = &[
    ("MD2", "MD2"),
    ("MD5", "MD5"),
    ("SHA1", "SHA1"),
    ("SHA2-224", "SHA224"),
    ("SHA2-256", "SHA256"),
    ("SHA2-384", "SHA384"),
    ("SHA2-512", "SHA512"),
    ("SHA2-512/224", "SHA512/224"),
    ("SHA2-512/256", "SHA512/256"),
    ("SHA3-224", "SHA3-224"),
    ("SHA3-256", "SHA3-256"),
    ("SHA3-384", "SHA3-384"),
    ("SHA3-512", "SHA3-512"),
];

/// `x509.chain_signature` (enforce): every digest outside the allowed set, as a
/// `jdk.certpath.disabledAlgorithms` entry **scoped with `usage TLSServer TLSClient`**.
///
/// A bare `SHA256` there would also remove SHA-256 handshake signatures: JSSE checks
/// signature schemes against the certpath list too (`SSLAlgorithmConstraints` with
/// `withDefaultCertPathConstraints`). A `usage` entry only matches certificate-path checks
/// of a TLS server or client chain, so the handshake keeps its own rules. Other path
/// validations (and `audit`) are handled by the `CertPathValidator` / `CertPathBuilder` hooks.
fn chain_entries(p: &Payload, already: &[String]) -> Vec<String> {
    let r = &p.x509;
    if !enforced(r.mode) || r.chain_digests.is_empty() {
        return Vec::new();
    }
    CHAIN_DIGESTS
        .iter()
        .filter(|(reg, tok)| {
            let idx = registry::lookup(AlgClass::Digest, reg).map(|d| d.idx);
            idx.is_some_and(|i| !r.chain_digests.contains(i)) && !already.iter().any(|a| a == tok)
        })
        .map(|(_, tok)| format!("{tok} usage TLSServer TLSClient"))
        .collect()
}

/// Finite-field DH in TLS (DHE suites; FFDHE groups in TLS 1.3 are already covered by
/// `jdk.tls.namedGroups`).
///
/// JSSE does its DH itself, so the hooks treat it as JDK-internal, and it keeps DHE suites
/// even when `jdk.tls.namedGroups` has no FFDHE group (`NamedGroup.isActivatable`: "the
/// non-FFDHE compatible mode ... is allowed"), with parameters of its own. A DHE server also
/// falls back to its own parameters (`jdk.tls.ephemeralDHKeySize`, 2048 bits by default) when
/// the client offers no FFDHE group. So:
/// * DH denied by the tables: `DHE` removes every DHE suite;
/// * `tls` enforced, groups listed, none of them `ffdhe*`: no DH group is allowed, `DHE` too;
/// * `tls` enforced with `ffdhe*` groups: `DH keySize < <smallest>`, and the server's own
///   parameters default to that size;
/// * an enforced `dh.keyexch` raises that floor to its `min_bits` (also without `tls`), since
///   the hooks never see JSSE's own DH.
///
/// Returns the `jdk.tls.disabledAlgorithms` entry and the `jdk.tls.ephemeralDHKeySize`.
fn dhe(p: &Payload) -> (Option<String>, Option<u32>) {
    if denied(p, AlgClass::KeyExch, "DH") || denied(p, AlgClass::Keymgmt, "DH") {
        return (Some("DHE".into()), None);
    }
    let kx = &p.dh[DhOp::KeyExch as usize];
    let dh_min = (enforced(kx.mode) && kx.min_bits.get() > 0).then(|| u32::from(kx.min_bits.get()));
    let floor = |bits: Option<u32>| match bits.max(dh_min) {
        Some(b) => (Some(format!("DH keySize < {b}")), Some(b)),
        None => (None, None),
    };
    if !enforced(p.tls.mode) || p.tls.groups.is_empty() {
        return floor(None);
    }
    let smallest = registry::in_class(AlgClass::TlsGroup)
        .filter(|d| p.tls.groups.contains(d.idx))
        .filter_map(|d| d.canonical().strip_prefix("ffdhe")?.parse::<u32>().ok())
        .min();
    match smallest {
        None => (Some("DHE".into()), None),
        Some(bits) => floor(Some(bits)),
    }
}

/// RSA key-transport suites disabled explicitly when the policy forbids RSA PKCS#1 encryption
/// (`asym_ciphers` denies `RSA` or enforced `rsa.asym_cipher` excludes `pkcs1`). Current 11u+
/// builds disable `TLS_RSA_*` by default in `java.security`, but Java 8 does not and has no
/// wildcard support in `DisabledAlgorithmConstraints`; a bare `RSA` would also remove
/// `ECDHE_RSA` / `DHE_RSA` suites and RSA certificates.
const TLS_RSA_SUITES: &[&str] = &[
    "TLS_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_RSA_WITH_AES_256_CBC_SHA256",
    "TLS_RSA_WITH_AES_128_CBC_SHA256",
    "TLS_RSA_WITH_AES_256_CBC_SHA",
    "TLS_RSA_WITH_AES_128_CBC_SHA",
    "SSL_RSA_WITH_3DES_EDE_CBC_SHA",
];

fn rsa_kex_denied(p: &Payload) -> bool {
    if denied(p, AlgClass::AsymCipher, "RSA") {
        return true;
    }
    let r = &p.rsa[RsaOp::AsymCipher as usize];
    enforced(r.mode) && r.padding_mask != 0 && (r.padding_mask & padding::PKCS1) == 0
}

/// OpenSSL TLS signature-scheme names that the JDK spells differently.
/// TLS signature scheme → (EC curve in the registry, or `None` for RSA; digest).
fn scheme_parts(n: &str) -> Option<(Option<&'static str>, &'static str)> {
    let digest = match n.rsplit('_').next()? {
        "sha256" => "SHA2-256",
        "sha384" => "SHA2-384",
        "sha512" => "SHA2-512",
        _ => return None,
    };
    let curve = if n.starts_with("rsa_") {
        None
    } else {
        Some(match n {
            "ecdsa_secp256r1_sha256" => "P-256",
            "ecdsa_secp384r1_sha384" => "P-384",
            "ecdsa_secp521r1_sha512" => "P-521",
            "ecdsa_brainpoolP256r1tls13_sha256" => "brainpoolP256r1",
            "ecdsa_brainpoolP384r1tls13_sha384" => "brainpoolP384r1",
            "ecdsa_brainpoolP512r1tls13_sha512" => "brainpoolP512r1",
            _ => return None,
        })
    };
    Some((curve, digest))
}

/// Schemes a certificate chain may be signed with under an enforced `x509.chain_signature`:
/// digest in the rule, curve allowed by an enforced `ec.verify`, key type not denied.
///
/// JSSE has one list, `jdk.tls.*.SignatureSchemes`, for handshake signatures, the
/// `signature_algorithms_cert` extension and its own certificate-path check. OpenSSL applies
/// `tls.signature_algorithms` to the handshake only and `x509.chain_signature` to chains, so
/// a list of handshake schemes alone made Java refuse chains OpenSSL accepts (a P-384 CA under
/// a P-521-only profile). The hooks still decide every signature by `ec.*` / `rsa.*`.
fn chain_schemes(p: &Payload) -> Vec<&'static str> {
    let r = &p.x509;
    if !enforced(r.mode) || r.chain_digests.is_empty() {
        return Vec::new();
    }
    let ec_verify = &p.ec[EcOp::Verify as usize];
    registry::in_class(AlgClass::TlsSigalg)
        .map(|d| d.canonical())
        .filter(|n| {
            let Some((curve, digest)) = scheme_parts(n) else {
                return false;
            };
            let d_ok = registry::lookup(AlgClass::Digest, digest)
                .is_some_and(|d| r.chain_digests.contains(d.idx));
            let key_ok = match curve {
                None => !denied(p, AlgClass::Keymgmt, "RSA"),
                Some(c) => {
                    let curve_ok = registry::lookup(AlgClass::Curve, c)
                        .is_some_and(|d| ec_verify.curves.contains(d.idx));
                    let digest_ok = ec_verify.digests.is_empty()
                        || registry::lookup(AlgClass::Digest, digest)
                            .is_some_and(|d| ec_verify.digests.contains(d.idx));
                    !denied(p, AlgClass::Keymgmt, "EC")
                        && (!enforced(ec_verify.mode) || (curve_ok && digest_ok))
                }
            };
            d_ok && key_ok
        })
        .collect()
}

fn java_sigalg(n: &str) -> &str {
    match n {
        "rsa_pkcs1_sha224" => "rsa_sha224",
        o => o,
    }
}

pub fn render(p: &Payload) -> String {
    let mut out = String::new();
    let mut common = Vec::new();
    for (reg, tok) in DIGESTS {
        if denied(p, AlgClass::Digest, reg) {
            common.push(tok.to_string());
        }
    }
    for (reg, tok) in SIGNATURES {
        if denied(p, AlgClass::Signature, reg) {
            common.push(tok.to_string());
        }
    }
    let verify = &p.rsa[RsaOp::Verify as usize];
    if enforced(verify.mode) && verify.min_bits.get() > 0 {
        common.push(format!("RSA keySize < {}", verify.min_bits.get()));
    }

    let mut tls = common.clone();
    if enforced(p.tls.mode) {
        let min = p.tls.min_protocol;
        if min >= 12 {
            tls.extend(["SSLv3", "TLSv1", "TLSv1.1"].map(String::from));
        }
        if min >= 13 {
            tls.push("TLSv1.2".into());
        }
    }
    for (reg, tok) in TLS_CIPHERS {
        if denied(p, AlgClass::Cipher, reg) {
            tls.push(tok.to_string());
        }
    }
    let (dhe_entry, dhe_bits) = dhe(p);
    tls.extend(dhe_entry);
    if rsa_kex_denied(p) {
        tls.extend(TLS_RSA_SUITES.iter().map(|s| (*s).to_string()));
    }
    if !tls.is_empty() {
        out += &format!("S jdk.tls.disabledAlgorithms {}\n", tls.join(","));
    }
    let mut certpath = common.clone();
    certpath.extend(chain_entries(p, &common));
    if !certpath.is_empty() {
        out += &format!("S jdk.certpath.disabledAlgorithms {}\n", certpath.join(","));
    }

    if enforced(p.tls.mode) {
        let list =
            |class: AlgClass, set: &lexcipher_format::layout::AlgSet, f: fn(&str) -> &str| {
                registry::in_class(class)
                    .filter(|d| set.contains(d.idx))
                    .map(|d| f(d.canonical()).to_string())
                    .collect::<Vec<_>>()
            };
        if !p.tls.groups.is_empty() {
            let g = list(AlgClass::TlsGroup, &p.tls.groups, |n| n).join(",");
            out += &format!("P jdk.tls.namedGroups {g}\n");
        }
        if !p.tls.sigalgs.is_empty() {
            let mut l = list(AlgClass::TlsSigalg, &p.tls.sigalgs, java_sigalg);
            for c in chain_schemes(p) {
                if !l.iter().any(|x| x == java_sigalg(c)) {
                    l.push(java_sigalg(c).to_string());
                }
            }
            let s = l.join(",");
            out += &format!("P jdk.tls.client.SignatureSchemes {s}\n");
            out += &format!("P jdk.tls.server.SignatureSchemes {s}\n");
        }
        let protos = match p.tls.min_protocol {
            13 => "TLSv1.3",
            12 => "TLSv1.3,TLSv1.2",
            _ => "",
        };
        if !protos.is_empty() {
            out += &format!("P jdk.tls.client.protocols {protos}\n");
            out += &format!("P jdk.tls.server.protocols {protos}\n");
        }
    }

    let keygen = &p.rsa[RsaOp::Keygen as usize];
    if RuleMode::from_u8(keygen.mode) != Some(RuleMode::Off) && keygen.min_bits.get() > 0 {
        out += &format!(
            "D jdk.security.defaultKeySize RSA:{0},RSASSA-PSS:{0}\n",
            keygen.min_bits.get()
        );
    }
    if let Some(bits) = dhe_bits {
        out += &format!("D jdk.tls.ephemeralDHKeySize {bits}\n");
    }
    if let Some(m) = drbg_mechanism(p) {
        out += &format!("E securerandom.drbg.config {m}\n");
    }
    out
}

/// `securerandom.drbg.config` when the JDK's default DRBG mechanism (Hash_DRBG) is denied
/// and another one is not: `DRBG` then runs a mechanism the policy accepts. `None` when
/// Hash_DRBG is acceptable or no DRBG is (Layer 2 then refuses `DRBG`).
fn drbg_mechanism(p: &Payload) -> Option<&'static str> {
    if !denied(p, AlgClass::Rand, "HASH-DRBG") {
        return None;
    }
    [("HMAC-DRBG", "HMAC_DRBG"), ("CTR-DRBG", "CTR_DRBG")]
        .into_iter()
        .find(|(reg, _)| !denied(p, AlgClass::Rand, reg))
        .map(|(_, jdk)| jdk)
}
