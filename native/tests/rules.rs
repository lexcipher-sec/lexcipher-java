//! Rule-level and flag-level tests for `decide()`: RSA, EC, HMAC, PBKDF2, Cipher flags,
//! TLS protocol minimums, and composite RSA without explicit bit length.

use lexcipher_format::builder::PolicyBuilder;
use lexcipher_format::layout::AlgSet;
use lexcipher_format::model::padding;
use lexcipher_format::registry::{self, AlgClass};
use lexcipher_format::{AlgMode, Backend, DhOp, EcOp, RsaOp, RuleMode};
use lexcipher_jni::decide::{Mode, Op, Query, decide};

fn base_policy() -> PolicyBuilder {
    let mut b = PolicyBuilder::new("rules-test", 1, Backend::Default)
        .unwrap()
        .default_action(AlgMode::Deny);
    for c in [
        AlgClass::Digest,
        AlgClass::Cipher,
        AlgClass::Mac,
        AlgClass::Kdf,
        AlgClass::Keymgmt,
        AlgClass::KeyExch,
        AlgClass::Signature,
        AlgClass::AsymCipher,
        AlgClass::Kem,
    ] {
        for d in registry::in_class(c) {
            b = b.alg_idx(c, d.idx, AlgMode::Allow).unwrap();
        }
    }
    b
}

#[test]
fn rsa_rules_enforce_bits_exponent_padding_and_digest() {
    let sha256 = registry::lookup(AlgClass::Digest, "SHA2-256").unwrap().idx;
    let sha1 = registry::lookup(AlgClass::Digest, "SHA1").unwrap().idx;
    let mut allowed_digests = AlgSet::EMPTY;
    allowed_digests.insert(sha256);

    let b = base_policy()
        .rsa(
            RsaOp::Keygen,
            3072,
            16384,
            65537,
            padding::NONE,
            RuleMode::Enforce,
        )
        .rsa(
            RsaOp::Sign,
            2048,
            16384,
            0,
            padding::PSS | padding::PKCS1,
            RuleMode::Enforce,
        )
        .rsa_digests(RsaOp::Sign, allowed_digests)
        .rsa(
            RsaOp::AsymCipher,
            2048,
            16384,
            0,
            padding::OAEP,
            RuleMode::Audit,
        );
    let p = b.payload();

    // Keygen: 2048 < 3072 -> Deny; small exponent -> Deny; 3072 + 65537 -> Allow
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Rsa,
                alg: "RSA",
                a: 2048,
                b: 65537,
                detail: "KEYGEN",
            },
        )
        .mode,
        Mode::Deny
    );
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Rsa,
                alg: "RSA",
                a: 3072,
                b: 3,
                detail: "KEYGEN",
            },
        )
        .mode,
        Mode::Deny
    );
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Rsa,
                alg: "RSA",
                a: 3072,
                b: 65537,
                detail: "KEYGEN",
            },
        )
        .mode,
        Mode::Allow
    );

    // Sign: PSS + SHA-256 -> Allow; PSS + SHA-1 -> Deny; disallowed digest index check
    assert_ne!(sha1, sha256);
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Rsa,
                alg: "RSA",
                a: 2048,
                b: -1,
                detail: "SIGNING;pad=PSS;md=SHA-256",
            },
        )
        .mode,
        Mode::Allow
    );
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Rsa,
                alg: "RSA",
                a: 2048,
                b: -1,
                detail: "SIGNING;pad=PSS;md=SHA-1",
            },
        )
        .mode,
        Mode::Deny
    );

    // AsymCipher in Audit mode: PKCS1 padding violates OAEP-only -> Audit
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Rsa,
                alg: "RSA",
                a: 2048,
                b: -1,
                detail: "ENCRYPTION;pad=PKCS1",
            },
        )
        .mode,
        Mode::Audit
    );
}

#[test]
fn ec_rules_resolve_names_oids_and_orders() {
    let p256 = registry::lookup(AlgClass::Curve, "P-256").unwrap().idx;
    let p384 = registry::lookup(AlgClass::Curve, "P-384").unwrap().idx;
    let mut curves = AlgSet::EMPTY;
    curves.insert(p256);
    curves.insert(p384);

    let b = base_policy()
        .ec(EcOp::Keygen, curves, RuleMode::Enforce)
        .ec(EcOp::Sign, curves, RuleMode::Enforce);
    let p = b.payload();

    // Allowed by name, OID, and group order hex
    for id in [
        "P-256",
        "secp256r1",
        "oid:1.2.840.10045.3.1.7",
        "n:ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    ] {
        assert_eq!(
            decide(
                p,
                &Query {
                    op: Op::Ec,
                    alg: id,
                    a: 0,
                    b: 0,
                    detail: "KEYGEN",
                },
            )
            .mode,
            Mode::Allow,
            "expected {id} to be allowed"
        );
    }

    // Disallowed curve (secp256k1 and P-224)
    for id in ["secp256k1", "oid:1.3.132.0.33"] {
        assert_eq!(
            decide(
                p,
                &Query {
                    op: Op::Ec,
                    alg: id,
                    a: 0,
                    b: 0,
                    detail: "SIGNING",
                },
            )
            .mode,
            Mode::Deny,
            "expected {id} to be denied"
        );
    }
}

#[test]
fn hmac_rules_enforce_digest_bits_and_key_len() {
    let b = base_policy().hmac(256, 32, RuleMode::Enforce);
    let p = b.payload();

    // Unknown key_len (-1) only checks table modes
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Hmac,
                alg: "HmacSHA256",
                a: -1,
                b: 0,
                detail: "",
            },
        )
        .mode,
        Mode::Allow
    );

    // Key too short (16 < 32) -> Deny
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Hmac,
                alg: "HmacSHA256",
                a: 16,
                b: 0,
                detail: "",
            },
        )
        .mode,
        Mode::Deny
    );

    // Digest too small (SHA-1 = 160 < 256) even with 32-byte key -> Deny
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Hmac,
                alg: "HmacSHA1",
                a: 32,
                b: 0,
                detail: "",
            },
        )
        .mode,
        Mode::Deny
    );

    // 32-byte key with SHA-256 -> Allow
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Hmac,
                alg: "HmacSHA256",
                a: 32,
                b: 0,
                detail: "",
            },
        )
        .mode,
        Mode::Allow
    );
}

#[test]
fn pbkdf2_rules_enforce_iterations_salt_and_digest() {
    let sha256 = registry::lookup(AlgClass::Digest, "SHA2-256").unwrap().idx;
    let mut digests = AlgSet::EMPTY;
    digests.insert(sha256);

    let b = base_policy().pbkdf2(100_000, 16, digests, RuleMode::Enforce);
    let p = b.payload();

    // Low iterations -> Deny
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Pbkdf2,
                alg: "HmacSHA256",
                a: 10_000,
                b: 16,
                detail: "",
            },
        )
        .mode,
        Mode::Deny
    );

    // Short salt -> Deny
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Pbkdf2,
                alg: "HmacSHA256",
                a: 200_000,
                b: 8,
                detail: "",
            },
        )
        .mode,
        Mode::Deny
    );

    // Disallowed PRF digest (SHA-512 not in AlgSet) -> Deny
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Pbkdf2,
                alg: "HmacSHA512",
                a: 200_000,
                b: 16,
                detail: "",
            },
        )
        .mode,
        Mode::Deny
    );

    // Compliant -> Allow
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Pbkdf2,
                alg: "HmacSHA256",
                a: 200_000,
                b: 16,
                detail: "",
            },
        )
        .mode,
        Mode::Allow
    );
}

#[test]
fn cipher_flags_init_and_aead() {
    let b = base_policy()
        .alg(AlgClass::Cipher, "AES-128-ECB", AlgMode::Deny)
        .unwrap()
        .alg(AlgClass::Cipher, "AES-192-ECB", AlgMode::Deny)
        .unwrap()
        .alg(AlgClass::Cipher, "AES-256-ECB", AlgMode::Deny)
        .unwrap()
        .alg(AlgClass::Cipher, "ChaCha20", AlgMode::Deny)
        .unwrap();
    let p = b.payload();

    // Without `init`, "AES" can still be GCM/CBC -> Allow
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Cipher,
                alg: "AES",
                a: 256,
                b: 0,
                detail: "",
            },
        )
        .mode,
        Mode::Allow
    );

    // With `init`, "AES" without mode means AES/ECB -> Deny
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Cipher,
                alg: "AES",
                a: 256,
                b: 0,
                detail: "init",
            },
        )
        .mode,
        Mode::Deny
    );

    // ChaCha20 without `aead` -> raw ChaCha20 (denied); with `aead` -> ChaCha20-Poly1305 (allowed)
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Cipher,
                alg: "ChaCha20",
                a: 256,
                b: 0,
                detail: "",
            },
        )
        .mode,
        Mode::Deny
    );
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Cipher,
                alg: "ChaCha20",
                a: 256,
                b: 0,
                detail: "aead",
            },
        )
        .mode,
        Mode::Allow
    );
}

#[test]
fn tls_protocol_enforces_min_version_and_allows_negotiated() {
    let b = base_policy().tls(AlgSet::EMPTY, AlgSet::EMPTY, 12, RuleMode::Enforce);
    let p = b.payload();

    for old in ["SSL", "SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"] {
        assert_eq!(
            decide(
                p,
                &Query {
                    op: Op::TlsProtocol,
                    alg: old,
                    a: 0,
                    b: 0,
                    detail: "",
                },
            )
            .mode,
            Mode::Deny,
            "expected {old} to be denied"
        );
    }

    for ok in [
        "TLSv1.2", "TLSv1.3", "DTLSv1.2", "DTLSv1.3", "TLS", "Default",
    ] {
        assert_eq!(
            decide(
                p,
                &Query {
                    op: Op::TlsProtocol,
                    alg: ok,
                    a: 0,
                    b: 0,
                    detail: "",
                },
            )
            .mode,
            Mode::Allow,
            "expected {ok} to be allowed"
        );
    }
}

#[test]
fn composite_rsa_without_bits_does_not_fail_min_bits() {
    let b = base_policy().rsa(
        RsaOp::Sign,
        3072,
        16384,
        0,
        padding::NONE,
        RuleMode::Enforce,
    );
    let p = b.payload();

    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Jca,
                alg: "MLDSA65-RSA-SHA512",
                a: 0,
                b: 0,
                detail: "Signature",
            },
        )
        .mode,
        Mode::Allow
    );
    assert_eq!(
        decide(
            p,
            &Query {
                op: Op::Jca,
                alg: "MLDSA65-RSA2048-SHA512",
                a: 0,
                b: 0,
                detail: "Signature",
            },
        )
        .mode,
        Mode::Deny
    );
}

#[test]
fn tls_cipher_decomposes_kex_cipher_and_mac() {
    let all = base_policy();
    let p_all = all.payload();

    for suite in [
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_AES_128_CCM_8_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
        "TLS_FALLBACK_SCSV",
    ] {
        assert_eq!(
            decide(
                p_all,
                &Query {
                    op: Op::TlsCipher,
                    alg: suite,
                    a: 0,
                    b: 0,
                    detail: "",
                },
            )
            .mode,
            Mode::Allow,
            "expected {suite} to be allowed"
        );
    }

    // Denying RC4 blocks TLS_RSA_WITH_RC4_128_SHA
    let no_rc4 = base_policy()
        .alg(AlgClass::Cipher, "RC4", AlgMode::Deny)
        .unwrap();
    assert_eq!(
        decide(
            no_rc4.payload(),
            &Query {
                op: Op::TlsCipher,
                alg: "TLS_RSA_WITH_RC4_128_SHA",
                a: 0,
                b: 0,
                detail: "",
            },
        )
        .mode,
        Mode::Deny
    );

    // Denying SHA1 blocks CBC-SHA suites but leaves GCM-SHA256 allowed
    let no_sha1 = base_policy()
        .alg(AlgClass::Digest, "SHA1", AlgMode::Deny)
        .unwrap();
    assert_eq!(
        decide(
            no_sha1.payload(),
            &Query {
                op: Op::TlsCipher,
                alg: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
                a: 0,
                b: 0,
                detail: "",
            },
        )
        .mode,
        Mode::Deny
    );
    assert_eq!(
        decide(
            no_sha1.payload(),
            &Query {
                op: Op::TlsCipher,
                alg: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                a: 0,
                b: 0,
                detail: "",
            },
        )
        .mode,
        Mode::Allow
    );

    // Denying ECDH blocks TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    let no_ecdh = base_policy()
        .alg(AlgClass::KeyExch, "ECDH", AlgMode::Deny)
        .unwrap();
    assert_eq!(
        decide(
            no_ecdh.payload(),
            &Query {
                op: Op::TlsCipher,
                alg: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                a: 0,
                b: 0,
                detail: "",
            },
        )
        .mode,
        Mode::Deny
    );

    // Denying HMAC blocks non-AEAD CBC suites but leaves AEAD TLS 1.3 suites allowed
    let no_hmac = base_policy()
        .alg(AlgClass::Mac, "HMAC", AlgMode::Deny)
        .unwrap();
    assert_eq!(
        decide(
            no_hmac.payload(),
            &Query {
                op: Op::TlsCipher,
                alg: "TLS_RSA_WITH_AES_256_CBC_SHA256",
                a: 0,
                b: 0,
                detail: "",
            },
        )
        .mode,
        Mode::Deny
    );
    assert_eq!(
        decide(
            no_hmac.payload(),
            &Query {
                op: Op::TlsCipher,
                alg: "TLS_AES_256_GCM_SHA384",
                a: 0,
                b: 0,
                detail: "",
            },
        )
        .mode,
        Mode::Allow
    );
}

#[test]
fn unknown_uses_global_default_action() {
    for (default, expected) in [
        (AlgMode::Deny, Mode::Deny),
        (AlgMode::Audit, Mode::Audit),
        (AlgMode::Allow, Mode::Allow),
    ] {
        let b = PolicyBuilder::new("global-default", 1, Backend::Default)
            .unwrap()
            .default_action(default);
        assert_eq!(
            decide(
                b.payload(),
                &Query {
                    op: Op::Bc,
                    alg: "TOTALLY-UNKNOWN-ALG",
                    a: 0,
                    b: 0,
                    detail: "ENCRYPTION",
                },
            )
            .mode,
            expected
        );
    }
}

#[test]
fn compound_decision_reports_all_denied_parts() {
    let b = base_policy()
        .alg(AlgClass::Digest, "MD5", AlgMode::Deny)
        .unwrap()
        .alg(AlgClass::Cipher, "DES-CBC", AlgMode::Deny)
        .unwrap()
        .alg(AlgClass::Kdf, "PBKDF1", AlgMode::Deny)
        .unwrap();
    let d = decide(
        b.payload(),
        &Query {
            op: Op::Jca,
            alg: "PBEWithMD5AndDES",
            a: 0,
            b: 0,
            detail: "Cipher",
        },
    );
    assert_eq!(d.mode, Mode::Deny);
    let algs: Vec<&str> = d.all().map(|x| x.alg.as_str()).collect();
    assert_eq!(algs, vec!["MD5", "DES/CBC", "PBKDF1"]);
    assert_eq!(
        d.message(),
        "MD5 denied by policy (table); DES/CBC denied by policy (table); PBKDF1 denied by policy (table)"
    );

    // A part that is only audited is reported with the denied one, after it, as audited.
    let mixed = base_policy()
        .alg(AlgClass::Digest, "MD5", AlgMode::Audit)
        .unwrap()
        .alg(AlgClass::Cipher, "DES-CBC", AlgMode::Deny)
        .unwrap();
    let d = decide(
        mixed.payload(),
        &Query {
            op: Op::Jca,
            alg: "PBEWithMD5AndDES",
            a: 0,
            b: 0,
            detail: "Cipher",
        },
    );
    assert_eq!(d.mode, Mode::Deny);
    assert_eq!(d.alg, "DES/CBC");
    assert_eq!(d.also.len(), 1);
    assert_eq!(d.also[0].alg, "MD5");
    assert_eq!(d.also[0].mode, Mode::Audit);
    assert_eq!(
        d.message(),
        "DES/CBC denied by policy (table); MD5 audited (table)"
    );
}

#[test]
fn compound_decision_reports_all_audited_parts() {
    let b = base_policy()
        .alg(AlgClass::Digest, "MD5", AlgMode::Audit)
        .unwrap()
        .alg(AlgClass::Cipher, "DES-CBC", AlgMode::Audit)
        .unwrap();
    let d = decide(
        b.payload(),
        &Query {
            op: Op::Jca,
            alg: "PBEWithMD5AndDES",
            a: 0,
            b: 0,
            detail: "Cipher",
        },
    );
    assert_eq!(d.mode, Mode::Audit);
    let algs: Vec<&str> = d.all().map(|x| x.alg.as_str()).collect();
    assert_eq!(algs, vec!["MD5", "DES/CBC"]);
    assert_eq!(d.message(), "MD5 audited (table); DES/CBC audited (table)");
}

#[test]
fn nested_compound_decision_flattens_all_violations() {
    // Composite PQ signature: EC curve rule denial (nested worst) + digest table denial.
    let p384 = registry::lookup(AlgClass::Curve, "P-384").unwrap().idx;
    let mut curves = AlgSet::EMPTY;
    curves.insert(p384);
    let b = base_policy()
        .ec(EcOp::Sign, curves, RuleMode::Enforce)
        .alg(AlgClass::Digest, "SHA2-512", AlgMode::Deny)
        .unwrap();
    let d = decide(
        b.payload(),
        &Query {
            op: Op::Jca,
            alg: "MLDSA65-ECDSA-P256-SHA512",
            a: 0,
            b: 0,
            detail: "Signature",
        },
    );
    assert_eq!(d.mode, Mode::Deny);
    let msg = d.message();
    assert!(msg.contains("P-256 denied by policy (ec.sign"), "{msg}");
    assert!(msg.contains("SHA2-512 denied by policy (table)"), "{msg}");

    // TLS cipher suite: both SHA1 and DES-EDE3-CBC denied.
    let tls_b = base_policy()
        .alg(AlgClass::Digest, "SHA1", AlgMode::Deny)
        .unwrap()
        .alg(AlgClass::Cipher, "DES-EDE3-CBC", AlgMode::Deny)
        .unwrap();
    let d = decide(
        tls_b.payload(),
        &Query {
            op: Op::TlsCipher,
            alg: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            a: 0,
            b: 0,
            detail: "",
        },
    );
    assert_eq!(d.mode, Mode::Deny);
    let algs: Vec<&str> = d.all().map(|x| x.alg.as_str()).collect();
    assert_eq!(algs, vec!["SHA1", "DES-EDE3-CBC"]);
}

fn digests(names: &[&str]) -> AlgSet {
    let mut s = AlgSet::EMPTY;
    for n in names {
        s.insert(registry::lookup(AlgClass::Digest, n).unwrap().idx);
    }
    s
}

fn q<'a>(op: Op, alg: &'a str, detail: &'a str) -> Query<'a> {
    Query {
        op,
        alg,
        a: 0,
        b: 0,
        detail,
    }
}

#[test]
fn ec_sign_and_verify_digests() {
    let p256 = registry::lookup(AlgClass::Curve, "P-256").unwrap().idx;
    let mut curves = AlgSet::EMPTY;
    curves.insert(p256);
    let allowed = digests(&["SHA2-256", "SHA2-384"]);
    let b = base_policy()
        .ec(EcOp::Sign, curves, RuleMode::Enforce)
        .ec_digests(EcOp::Sign, allowed)
        .ec(EcOp::Verify, curves, RuleMode::Audit)
        .ec_digests(EcOp::Verify, allowed)
        .ec(EcOp::KeyExch, curves, RuleMode::Enforce);
    let p = b.payload();
    let mode = |detail: &str| decide(p, &q(Op::Ec, "P-256", detail)).mode;

    assert_eq!(mode("SIGNING;md=SHA256"), Mode::Allow);
    assert_eq!(mode("SIGNING;md=SHA-384"), Mode::Allow);
    assert_eq!(mode("SIGNING;md=SHA1"), Mode::Deny);
    assert_eq!(mode("SIGNING;md=SHA3-256"), Mode::Deny);
    // Unknown digest name: fails closed (registry index 0 is never in a set).
    assert_eq!(mode("SIGNING;md=NOTADIGEST"), Mode::Deny);
    // No digest (NONEwithECDSA, pre-hashed input): the digest rule does not apply.
    assert_eq!(mode("SIGNING"), Mode::Allow);
    assert_eq!(mode("SIGNING;md=NONE"), Mode::Allow);
    // verify is in audit mode.
    assert_eq!(mode("VERIFYING;md=SHA1"), Mode::Audit);
    // Key agreement never looks at a digest.
    assert_eq!(mode("AGREEMENT;md=SHA1"), Mode::Allow);
    // The curve is still checked first.
    assert_eq!(
        decide(p, &q(Op::Ec, "secp256k1", "SIGNING;md=SHA256")).mode,
        Mode::Deny
    );
    let d = decide(p, &q(Op::Ec, "P-256", "SIGNING;md=SHA1"));
    assert!(d.message().contains("ec.sign"), "{}", d.message());
}

#[test]
fn x509_chain_signature_digests() {
    let b = base_policy().x509_chain(digests(&["SHA2-384", "SHA2-512"]), RuleMode::Enforce);
    let p = b.payload();
    let mode = |alg: &str, detail: &str| decide(p, &q(Op::X509, alg, detail)).mode;

    assert_eq!(mode("SHA384withECDSA", ""), Mode::Allow);
    assert_eq!(mode("SHA512withRSA", ""), Mode::Allow);
    assert_eq!(mode("SHA256withECDSA", ""), Mode::Deny);
    assert_eq!(mode("SHA1withRSA", ""), Mode::Deny);
    assert_eq!(mode("SHA3-384withECDSA", ""), Mode::Deny);
    // The OID, when the JDK has no name for the signature algorithm.
    assert_eq!(mode("1.2.840.10045.4.3.3", ""), Mode::Allow); // ecdsa-with-SHA384
    assert_eq!(mode("1.2.840.113549.1.1.13", ""), Mode::Allow); // sha512WithRSAEncryption
    assert_eq!(mode("1.2.840.10045.4.3.2", ""), Mode::Deny); // ecdsa-with-SHA256
    assert_eq!(mode("2.16.840.1.101.3.4.3.11", ""), Mode::Deny); // ecdsa-with-SHA3-384
    // RSASSA-PSS: the digest comes from the parameters.
    assert_eq!(mode("RSASSA-PSS", "md=SHA-384"), Mode::Allow);
    assert_eq!(mode("RSASSA-PSS", "md=SHA-256"), Mode::Deny);
    // No digest to check: exempt (governed by the signature tables), like lexcipher-guard.
    for alg in ["Ed25519", "Ed448", "ML-DSA-65", "SLH-DSA-SHA2-128s"] {
        assert_eq!(mode(alg, ""), Mode::Allow, "{alg}");
    }
    // Unknown or digest-less RSA / ECDSA: fail closed.
    for alg in ["RSASSA-PSS", "1.2.3.4", "ECDSA", "RSA", ""] {
        assert_eq!(mode(alg, ""), Mode::Deny, "{alg:?}");
    }
    let d = decide(p, &q(Op::X509, "SHA256withECDSA", ""));
    assert_eq!(d.rule, "x509.chain_signature");
    assert!(d.message().contains("SHA2-256"), "{}", d.message());

    // audit: reported, not refused; off / no rule: allowed.
    let audit = base_policy().x509_chain(digests(&["SHA2-384"]), RuleMode::Audit);
    assert_eq!(
        decide(audit.payload(), &q(Op::X509, "SHA256withECDSA", "")).mode,
        Mode::Audit
    );
    assert_eq!(
        decide(base_policy().payload(), &q(Op::X509, "SHA1withRSA", "")).mode,
        Mode::Allow
    );
}

#[test]
fn securerandom_is_decided_by_the_rand_table() {
    let mut b = base_policy();
    for n in ["HASH-DRBG", "HMAC-DRBG", "SEED-SRC"] {
        let i = registry::lookup(AlgClass::Rand, n).unwrap().idx;
        b = b.alg_idx(AlgClass::Rand, i, AlgMode::Allow).unwrap();
    }
    let ctr = registry::lookup(AlgClass::Rand, "CTR-DRBG").unwrap().idx;
    b = b.alg_idx(AlgClass::Rand, ctr, AlgMode::Deny).unwrap();
    let p = b.payload();
    let q = |alg: &'static str, detail: &'static str| {
        decide(
            p,
            &Query {
                op: Op::Jca,
                alg,
                a: 0,
                b: 0,
                detail,
            },
        )
    };
    for alg in [
        "DRBG",
        "Hash_DRBG",
        "HMAC_DRBG",
        "HASH-DRBG",
        "NativePRNG",
        "NativePRNGNonBlocking",
        "NativePRNGBlocking",
        "Windows-PRNG",
        "DEFAULT",
        "NONCEANDIV",
    ] {
        assert_eq!(q(alg, "SecureRandom").mode, Mode::Allow, "{alg}");
    }
    let d = q("NativePRNG", "SecureRandom");
    assert_eq!(d.mode, Mode::Allow);
    // Explicitly denied mechanism, and names outside the registry (class default: deny).
    for alg in ["CTR_DRBG", "SHA1PRNG", "PKCS11"] {
        let d = q(alg, "SecureRandom");
        assert_eq!(d.mode, Mode::Deny, "{alg}");
        assert!(d.message().contains(alg), "{}", d.message());
    }
    assert!(q("CTR_DRBG", "SecureRandom").message().contains("CTR-DRBG"));
    // Audit-only (the agent's default): the refusal is reported, not enforced.
    let d = q("SHA1PRNG", "SecureRandom;audit-only");
    assert_eq!(d.mode, Mode::Audit);
    assert!(
        d.message().contains("-Dlexcipher.securerandom=enforce"),
        "{}",
        d.message()
    );
    assert_eq!(q("NativePRNG", "SecureRandom;audit-only").mode, Mode::Allow);
}

#[test]
fn securerandom_with_an_allowing_default_and_an_empty_rand_table() {
    // dev-style policy: default allow, nothing listed for rand → everything allowed.
    let p = PolicyBuilder::new("dev", 1, Backend::Default)
        .unwrap()
        .default_action(AlgMode::Allow);
    for alg in ["SHA1PRNG", "DRBG", "NativePRNG"] {
        let d = decide(
            p.payload(),
            &Query {
                op: Op::Jca,
                alg,
                a: 0,
                b: 0,
                detail: "SecureRandom",
            },
        );
        assert_eq!(d.mode, Mode::Allow, "{alg}");
    }
}

/// Java identifies a curve by its group order (`n:<hex>`, from `ECParameterSpec`). Orders as
/// published (SEC 2, RFC 5639), not copied from the table under test.
#[test]
fn every_curve_is_recognised_by_its_order() {
    use lexcipher_jni::decide::curve_name;
    for (name, n) in [
        (
            "P-224",
            "ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d",
        ),
        (
            "P-256",
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        ),
        (
            "P-384",
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        ),
        (
            "P-521",
            "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
        ),
        (
            "secp256k1",
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        ),
        (
            "brainpoolP256r1",
            "a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7",
        ),
        (
            "brainpoolP384r1",
            "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565",
        ),
        (
            "brainpoolP512r1",
            "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330870553e5c414ca92619418661197fac10471db1d381085ddaddb58796829ca90069",
        ),
    ] {
        assert_eq!(curve_name(&format!("n:{n}")), Some(name), "{name}");
        assert_eq!(
            curve_name(&format!("n:00{}", n.to_uppercase())),
            Some(name),
            "{name}, padded"
        );
    }
}

#[test]
fn dh_size_rules_on_keygen_and_agreement() {
    let b = base_policy()
        .dh(DhOp::Keygen, 3072, 8192, RuleMode::Enforce)
        .dh(DhOp::KeyExch, 2048, 0, RuleMode::Audit);
    let p = b.payload();
    let d = |bits: i64, detail: &str| {
        decide(
            p,
            &Query {
                op: Op::Dh,
                alg: "DH",
                a: bits,
                b: 0,
                detail,
            },
        )
    };
    let keygen = d(2048, "KEYGEN");
    assert_eq!(keygen.mode, Mode::Deny);
    assert_eq!(keygen.rule, "dh.keygen");
    assert_eq!(keygen.alg, "DH-2048");
    assert!(
        keygen.message().contains("KeyTooSmall"),
        "{}",
        keygen.message()
    );
    assert_eq!(d(3072, "KEYGEN").mode, Mode::Allow);
    assert_eq!(d(8192, "KEYGEN").mode, Mode::Allow);
    let big = d(16384, "KEYGEN");
    assert_eq!(big.mode, Mode::Deny);
    assert!(big.message().contains("KeyTooLarge"), "{}", big.message());
    // No parameters (0 bits) is below any minimum.
    assert_eq!(d(0, "KEYGEN").mode, Mode::Deny);
    // Agreement: audit rule, no upper bound.
    assert_eq!(d(1024, "AGREEMENT").mode, Mode::Audit);
    assert_eq!(d(1024, "AGREEMENT").rule, "dh.keyexch");
    assert_eq!(d(16384, "AGREEMENT").mode, Mode::Allow);

    // Without a dh rule, only the tables decide.
    let off = base_policy();
    let plain = |detail: &str| {
        decide(
            off.payload(),
            &Query {
                op: Op::Dh,
                alg: "DH",
                a: 512,
                b: 0,
                detail,
            },
        )
        .mode
    };
    assert_eq!(plain("KEYGEN"), Mode::Allow);
    assert_eq!(plain("AGREEMENT"), Mode::Allow);
    // DH denied by the table: denied whatever the size.
    let denied = base_policy()
        .alg(AlgClass::KeyExch, "DH", AlgMode::Deny)
        .unwrap()
        .dh(DhOp::KeyExch, 2048, 0, RuleMode::Enforce);
    let r = decide(
        denied.payload(),
        &Query {
            op: Op::Dh,
            alg: "DH",
            a: 4096,
            b: 0,
            detail: "AGREEMENT",
        },
    );
    assert_eq!((r.mode, r.rule), (Mode::Deny, "table"));
}
