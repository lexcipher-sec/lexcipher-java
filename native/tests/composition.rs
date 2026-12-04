//! Each Java / BC name must be decided by *all* of its parts: with every registry entry
//! allowed except one, a name that uses that entry must come out denied, and with everything
//! allowed it must come out allowed.

use lexcipher_format::builder::PolicyBuilder;
use lexcipher_format::registry::{self, AlgClass};
use lexcipher_format::{AlgMode, Backend, Payload};
use lexcipher_jni::decide::{Mode, Op, Query, decide};

const CLASSES: [AlgClass; 11] = [
    AlgClass::Digest,
    AlgClass::Cipher,
    AlgClass::Mac,
    AlgClass::Kdf,
    AlgClass::Rand,
    AlgClass::Keymgmt,
    AlgClass::KeyExch,
    AlgClass::Signature,
    AlgClass::AsymCipher,
    AlgClass::Kem,
    AlgClass::Skeymgmt,
];

fn policy(deny: Option<(AlgClass, &str)>) -> Box<PolicyBuilder> {
    let mut b = PolicyBuilder::new("composition", 1, Backend::Default)
        .unwrap()
        .default_action(AlgMode::Deny);
    for c in CLASSES {
        for d in registry::in_class(c) {
            b = b.alg_idx(c, d.idx, AlgMode::Allow).unwrap();
        }
    }
    if let Some((c, n)) = deny {
        b = b
            .alg(c, n, AlgMode::Deny)
            .unwrap_or_else(|_| panic!("{n} not in registry class {c:?}"));
    }
    Box::new(b)
}

fn run(p: &Payload, typ: &str, alg: &str) -> Mode {
    decide(
        p,
        &Query {
            op: Op::Jca,
            alg,
            a: 0,
            b: 0,
            detail: typ,
        },
    )
    .mode
}

use AlgClass::*;

/// (service type, name, parts that must each be able to deny it)
type Parts = &'static [(AlgClass, &'static str)];

const CASES: &[(&str, &str, Parts)] = &[
    ("MessageDigest", "SHA-256", &[(Digest, "SHA2-256")]),
    ("MessageDigest", "SHA", &[(Digest, "SHA1")]),
    ("MessageDigest", "BLAKE2B-256", &[(Digest, "BLAKE2B-512")]),
    (
        "MessageDigest",
        "OID.2.16.840.1.101.3.4.2.10",
        &[(Digest, "SHA3-512")],
    ),
    (
        "Cipher",
        "AES/GCM/NoPadding",
        &[
            (Cipher, "AES-128-GCM"),
            (Cipher, "AES-192-GCM"),
            (Cipher, "AES-256-GCM"),
        ],
    ),
    ("Cipher", "AESWrap_256", &[(Cipher, "AES-256-WRAP")]),
    (
        "Cipher",
        "AESRFC5649WRAP",
        &[
            (Cipher, "AES-128-WRAP-PAD"),
            (Cipher, "AES-192-WRAP-PAD"),
            (Cipher, "AES-256-WRAP-PAD"),
        ],
    ),
    (
        "Cipher",
        "ARIAGCM",
        &[
            (Cipher, "ARIA-128-GCM"),
            (Cipher, "ARIA-192-GCM"),
            (Cipher, "ARIA-256-GCM"),
        ],
    ),
    (
        "Cipher",
        "DESede/CBC/PKCS5Padding",
        &[(Cipher, "DES-EDE-CBC"), (Cipher, "DES-EDE3-CBC")],
    ),
    ("Cipher", "DESEDEWRAP", &[(Cipher, "DES3-WRAP")]),
    (
        "Cipher",
        "PBEWithMD5AndDES",
        &[(Digest, "MD5"), (Cipher, "DES-CBC"), (Kdf, "PBKDF1")],
    ),
    (
        "Cipher",
        "PBEWithHmacSHA256AndAES_256",
        &[
            (Digest, "SHA2-256"),
            (Cipher, "AES-256-CBC"),
            (Kdf, "PBKDF2"),
        ],
    ),
    (
        "Cipher",
        "PBEWITHSHAAND3-KEYTRIPLEDES-CBC",
        &[
            (Digest, "SHA1"),
            (Cipher, "DES-EDE3-CBC"),
            (Kdf, "PKCS12KDF"),
        ],
    ),
    (
        "Cipher",
        "PBEWITHSHAAND40BITRC4",
        &[(Digest, "SHA1"), (Cipher, "RC4-40"), (Kdf, "PKCS12KDF")],
    ),
    (
        "Cipher",
        "PBEWITHSHA256AND256BITAES-CBC-BC",
        &[
            (Digest, "SHA2-256"),
            (Cipher, "AES-256-CBC"),
            (Kdf, "PKCS12KDF"),
        ],
    ),
    (
        "Cipher",
        "PBEWITHMD5AND256BITAES-CBC-OPENSSL",
        &[(Digest, "MD5"), (Cipher, "AES-256-CBC"), (Kdf, "PBKDF1")],
    ),
    (
        "Cipher",
        "RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
        &[(AsymCipher, "RSA")],
    ),
    (
        "Cipher",
        "ECIESwithSHA256andAES-CBC",
        &[
            (KeyExch, "ECDH"),
            (Digest, "SHA2-256"),
            (Kdf, "X963KDF"),
            (Cipher, "AES-128-CBC"),
            (Cipher, "AES-192-CBC"),
            (Cipher, "AES-256-CBC"),
        ],
    ),
    (
        "Cipher",
        "SM2WITHSHA256",
        &[(AsymCipher, "SM2"), (Digest, "SHA2-256")],
    ),
    ("Cipher", "ML-KEM-768", &[(Kem, "ML-KEM-768")]),
    (
        "Cipher",
        "ChaCha20-Poly1305",
        &[(Cipher, "ChaCha20-Poly1305")],
    ),
    (
        "Signature",
        "SHA256withRSA",
        &[(Digest, "SHA2-256"), (Signature, "RSA-SHA2-256")],
    ),
    (
        "Signature",
        "MD5withRSA",
        &[(Digest, "MD5"), (Signature, "RSA")],
    ),
    (
        "Signature",
        "SHA256withECDSAinP1363Format",
        &[(Digest, "SHA2-256"), (Signature, "ECDSA-SHA2-256")],
    ),
    (
        "Signature",
        "SHA512(256)WITHRSAANDMGF1",
        &[(Digest, "SHA2-512/256"), (Signature, "RSA-SHA2-512/256")],
    ),
    (
        "Signature",
        "SHAKE256WITHECDSA",
        &[(Digest, "SHAKE-256"), (Signature, "ECDSA")],
    ),
    (
        "Signature",
        "SHA256WITHPLAIN-ECDSA",
        &[(Digest, "SHA2-256"), (Signature, "ECDSA-SHA2-256")],
    ),
    (
        "Signature",
        "SHA384WITHDETDSA",
        &[(Digest, "SHA2-384"), (Signature, "DSA-SHA2-384")],
    ),
    (
        "Signature",
        "RIPEMD160WITHRSA/X9.31",
        &[(Digest, "RIPEMD-160"), (Signature, "RSA-RIPEMD160")],
    ),
    ("Signature", "Ed25519", &[(Signature, "ED25519")]),
    (
        "Signature",
        "ML-DSA",
        &[
            (Signature, "ML-DSA-44"),
            (Signature, "ML-DSA-65"),
            (Signature, "ML-DSA-87"),
        ],
    ),
    (
        "Signature",
        "ML-DSA-65-WITH-SHA512",
        &[(Signature, "ML-DSA-65"), (Digest, "SHA2-512")],
    ),
    (
        "Signature",
        "SLH-DSA-SHA2-128F-WITH-SHA256",
        &[(Signature, "SLH-DSA-SHA2-128f"), (Digest, "SHA2-256")],
    ),
    (
        "Signature",
        "MLDSA65-ECDSA-P256-SHA512",
        &[
            (Signature, "ML-DSA-65"),
            (Signature, "ECDSA"),
            (Digest, "SHA2-512"),
        ],
    ),
    (
        "Signature",
        "MLDSA87-Ed448-SHAKE256",
        &[
            (Signature, "ML-DSA-87"),
            (Signature, "ED448"),
            (Digest, "SHAKE-256"),
        ],
    ),
    ("Mac", "HmacSHA256", &[(Digest, "SHA2-256"), (Mac, "HMAC")]),
    (
        "Mac",
        "HmacPBESHA256",
        &[(Digest, "SHA2-256"), (Mac, "HMAC")],
    ),
    (
        "Mac",
        "AES-GMAC",
        &[
            (Mac, "GMAC"),
            (Cipher, "AES-128-GCM"),
            (Cipher, "AES-192-GCM"),
            (Cipher, "AES-256-GCM"),
        ],
    ),
    (
        "Mac",
        "AESCMAC",
        &[
            (Mac, "CMAC"),
            (Cipher, "AES-128-CBC"),
            (Cipher, "AES-192-CBC"),
            (Cipher, "AES-256-CBC"),
        ],
    ),
    (
        "Mac",
        "DESEDEMAC64",
        &[(Cipher, "DES-EDE-CBC"), (Cipher, "DES-EDE3-CBC")],
    ),
    ("Mac", "ISO9797ALG3MAC", &[(Cipher, "DES-CBC")]),
    ("Mac", "POLY1305-AES", &[(Mac, "POLY1305")]),
    ("Mac", "KMAC256", &[(Mac, "KMAC-256")]),
    ("KeyAgreement", "ECDH", &[(KeyExch, "ECDH")]),
    (
        "KeyAgreement",
        "ECDHWITHSHA256KDF",
        &[(KeyExch, "ECDH"), (Digest, "SHA2-256"), (Kdf, "X963KDF")],
    ),
    (
        "KeyAgreement",
        "DHUWITHSHA1CKDF",
        &[(KeyExch, "DH"), (Digest, "SHA1"), (Kdf, "SSKDF")],
    ),
    (
        "KeyAgreement",
        "XDHwithSHA256HKDF",
        &[(KeyExch, "X25519"), (Digest, "SHA2-256"), (Kdf, "HKDF")],
    ),
    (
        "KeyAgreement",
        "DHwithRFC2631KDF",
        &[(KeyExch, "DH"), (Kdf, "X942KDF-ASN1")],
    ),
    ("KeyPairGenerator", "RSA", &[(Keymgmt, "RSA")]),
    ("KeyPairGenerator", "EC", &[(Keymgmt, "EC")]),
    (
        "KeyPairGenerator",
        "ML-KEM",
        &[
            (Keymgmt, "ML-KEM-512"),
            (Keymgmt, "ML-KEM-768"),
            (Keymgmt, "ML-KEM-1024"),
        ],
    ),
    (
        "KeyPairGenerator",
        "MLKEM768-X25519-SHA3-256",
        &[(Keymgmt, "ML-KEM-768"), (Keymgmt, "X25519")],
    ),
    (
        "KeyPairGenerator",
        "X-WING",
        &[(Keymgmt, "ML-KEM-768"), (Keymgmt, "X25519")],
    ),
    (
        "KEM",
        "ML-KEM",
        &[
            (Kem, "ML-KEM-512"),
            (Kem, "ML-KEM-768"),
            (Kem, "ML-KEM-1024"),
        ],
    ),
    (
        "KEM",
        "MLKEM768-X25519-SHA3-256",
        &[
            (Kem, "ML-KEM-768"),
            (KeyExch, "X25519"),
            (Digest, "SHA3-256"),
        ],
    ),
    (
        "SecretKeyFactory",
        "PBKDF2WithHmacSHA256",
        &[(Kdf, "PBKDF2"), (Digest, "SHA2-256")],
    ),
    (
        "SecretKeyFactory",
        "PBKDF2WITHASCII",
        &[(Kdf, "PBKDF2"), (Digest, "SHA1")],
    ),
    (
        "SecretKeyFactory",
        "PBEWITHHMACSHA256",
        &[(Kdf, "PBKDF2"), (Digest, "SHA2-256")],
    ),
    (
        "SecretKeyFactory",
        "TLS12WITHSHA384KDF",
        &[(Kdf, "TLS1-PRF"), (Digest, "SHA2-384")],
    ),
    ("SecretKeyFactory", "SCRYPT", &[(Kdf, "SCRYPT")]),
    ("SecretKeyFactory", "HKDF-SHA256", &[(Kdf, "HKDF-SHA256")]),
    (
        "SecretKeyFactory",
        "ARGON2",
        &[(Kdf, "ARGON2ID"), (Kdf, "ARGON2I"), (Kdf, "ARGON2D")],
    ),
    ("KDF", "HKDF-SHA256", &[(Kdf, "HKDF-SHA256")]),
    (
        "KeyGenerator",
        "HmacSHA512",
        &[(Digest, "SHA2-512"), (Mac, "HMAC")],
    ),
    ("KeyGenerator", "ARCFOUR", &[(Cipher, "RC4")]),
];

/// Parts listed together for a family ("any of AES-128/192/256-GCM") deny only when all are
/// denied; parts listed for different classes each deny on their own.
#[test]
fn every_part_can_deny_and_nothing_else_does() {
    let all = policy(None);
    for (typ, name, parts) in CASES {
        assert_eq!(
            run(all.payload(), typ, name),
            Mode::Allow,
            "{typ} {name}: denied with every registry entry allowed"
        );
        let mut groups: Vec<Vec<(AlgClass, &str)>> = Vec::new();
        for &(c, n) in *parts {
            let same_family = |g: &Vec<(AlgClass, &str)>| {
                g[0].0 == c && c == Cipher && family_of(g[0].1) == family_of(n)
            };
            let same_pq = |g: &Vec<(AlgClass, &str)>| {
                g[0].0 == c
                    && pq_prefix(g[0].1).is_some()
                    && pq_prefix(g[0].1) == pq_prefix(n)
                    && parts
                        .iter()
                        .filter(|p| p.0 == c && pq_prefix(p.1) == pq_prefix(n))
                        .count()
                        > 1
            };
            let same_argon = |g: &Vec<(AlgClass, &str)>| {
                g[0].0 == c && g[0].1.starts_with("ARGON2") && n.starts_with("ARGON2")
            };
            match groups
                .iter_mut()
                .find(|g| same_family(g) || same_pq(g) || same_argon(g))
            {
                Some(g) => g.push((c, n)),
                None => groups.push(vec![(c, n)]),
            }
        }
        for g in groups {
            let mut b = *policy(None);
            for &(c, n) in &g {
                b = b
                    .alg(c, n, AlgMode::Deny)
                    .unwrap_or_else(|_| panic!("{n} not in {c:?}"));
            }
            assert_eq!(
                run(b.payload(), typ, name),
                Mode::Deny,
                "{typ} {name}: not denied when {g:?} is denied"
            );
        }
    }
}

fn family_of(n: &str) -> &str {
    n.split('-').next().unwrap_or(n)
}

fn pq_prefix(n: &str) -> Option<&'static str> {
    ["ML-KEM-", "ML-DSA-", "SLH-DSA-"]
        .into_iter()
        .find(|p| n.starts_with(p))
}

#[test]
fn unknown_parts_never_pass_silently() {
    // A known MAC / KDF around an algorithm the registry cannot name resolves through the
    // defaults: with default deny and everything in the registry allowed, it is denied.
    let all = policy(None);
    for (typ, name) in [
        ("Mac", "DSTU7624-512GMAC"),
        ("Mac", "HMACSkein-512-256"),
        ("Mac", "Twofish-GMAC"),
        ("Signature", "GOST3411WITHECGOST3410"),
        ("Signature", "SHA256WITHXMSS-SHA256"),
        ("KeyAgreement", "ECGOST3410"),
        ("Cipher", "Twofish/CBC/PKCS5Padding"),
        ("Cipher", "AES/PCBC/NoPadding"),
        ("Cipher", "PBEWITHSHAANDTWOFISH-CBC"),
        ("MessageDigest", "Tiger"),
        ("KeyPairGenerator", "FALCON-512"),
        ("SecretKeyFactory", "PBKDF2WITHHMACGOST3411"),
    ] {
        assert_eq!(
            run(all.payload(), typ, name),
            Mode::Deny,
            "{typ} {name} passed without a registry entry"
        );
    }
}

/// Every inventoried name under every operation and a range of numbers: no panic. (The
/// fuzz workflow goes further; this runs on stable in every CI build.)
#[test]
fn no_name_panics_under_any_op() {
    let all = policy(None);
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/inventory/");
    for f in ["jca.tsv", "bcprim.tsv", "bccheck.tsv"] {
        for line in std::fs::read_to_string(format!("{dir}{f}"))
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with('#'))
        {
            let cols: Vec<&str> = line.split('\t').collect();
            for name in &cols[..2] {
                for op in 1..=11 {
                    for (a, b) in [
                        (0, 0),
                        (-1, -1),
                        (40, 3),
                        (i64::MAX, i64::MIN),
                        (4096, 65537),
                    ] {
                        for detail in [
                            cols[0],
                            "",
                            "init;aead",
                            "KEYGEN;rsa=1024;curve=oid:1.3.132.0.34;param=ML-DSA-65",
                        ] {
                            let q = Query {
                                op: Op::from_i32(op).unwrap(),
                                alg: name,
                                a,
                                b,
                                detail,
                            };
                            let _ = decide(all.payload(), &q).message();
                        }
                    }
                }
            }
        }
    }
}
