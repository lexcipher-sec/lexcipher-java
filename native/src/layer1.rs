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

use lexcipher_format::registry::{self, AlgClass};
use lexcipher_format::{AlgMode, Payload, RsaOp, RuleMode};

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

/// OpenSSL TLS signature-scheme names that the JDK spells differently.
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
    if !tls.is_empty() {
        out += &format!("S jdk.tls.disabledAlgorithms {}\n", tls.join(","));
    }
    if !common.is_empty() {
        out += &format!("S jdk.certpath.disabledAlgorithms {}\n", common.join(","));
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
            let s = list(AlgClass::TlsSigalg, &p.tls.sigalgs, java_sigalg).join(",");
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
    out
}
