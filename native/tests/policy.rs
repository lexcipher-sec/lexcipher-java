//! Policy authentication and Layer 1, end to end on real encoded files.
use lexcipher_format::builder::PolicyBuilder;
use lexcipher_format::layout::{AlgSet, PAYLOAD_LEN};
use lexcipher_format::registry::{self, AlgClass};
use lexcipher_format::{AlgMode, Backend, DhOp, EcOp, RsaOp, RuleMode, SigAlg};
use lexcipher_jni::{layer1, policy};
use p384::ecdsa::{Signature, SigningKey, signature::Signer};
use p384::pkcs8::DecodePrivateKey;

fn builder() -> PolicyBuilder {
    let now = 1_800_000_000;
    PolicyBuilder::new("t", 7, Backend::Default)
        .unwrap()
        .validity(now - 3600, now + 3600)
        .default_action(AlgMode::Deny)
        .alg(AlgClass::Digest, "MD5", AlgMode::Deny)
        .unwrap()
        .alg(AlgClass::Cipher, "DES-EDE3-CBC", AlgMode::Deny)
        .unwrap()
}

fn key(name: &str) -> SigningKey {
    let pem = std::fs::read_to_string(format!(
        "{}/../tests/keys/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    SigningKey::from_pkcs8_pem(&pem).unwrap()
}

fn file(b: &PolicyBuilder, sig_alg: SigAlg, signer: Option<&SigningKey>) -> Vec<u8> {
    let mut unsigned = vec![0u8; 4096];
    b.encode(SigAlg::None, &[], &mut unsigned).unwrap();
    let sig: Vec<u8> = match signer {
        Some(k) => {
            let s: Signature = k.sign(&unsigned[..PAYLOAD_LEN as usize]);
            s.to_der().as_bytes().to_vec()
        }
        None => vec![],
    };
    let mut out = vec![0u8; 4096];
    let n = b.encode(sig_alg, &sig, &mut out).unwrap();
    out.truncate(n);
    out
}

const NOW: i64 = 1_800_000_000;

#[test]
fn only_policies_signed_by_a_compiled_anchor_load() {
    let b = builder();
    let good = file(
        &b,
        SigAlg::EcdsaP384Sha384,
        Some(&key("TEST-ONLY-policy-signing.pem")),
    );
    let wrong = file(
        &b,
        SigAlg::EcdsaP384Sha384,
        Some(&key("TEST-ONLY-wrong-key.pem")),
    );
    let unsigned = file(&b, SigAlg::None, None);
    if policy::anchor_count() > 0 {
        // CI builds with the TEST-ONLY anchors.
        let p = policy::verify_bytes(&good, NOW).unwrap();
        assert_eq!(p.profile_id(), "t");
        let mut tampered = good.clone();
        tampered[200] ^= 1;
        assert!(policy::verify_bytes(&tampered, NOW).is_err());
        assert!(policy::verify_bytes(&good, NOW + 7200).is_err(), "expired");
    } else {
        assert!(
            policy::verify_bytes(&good, NOW).is_err(),
            "no anchor: nothing loads"
        );
    }
    assert!(policy::verify_bytes(&wrong, NOW).is_err());
    assert!(
        policy::verify_bytes(&unsigned, NOW).is_err(),
        "unsigned never loads"
    );
    assert!(policy::verify_bytes(&good[..100], NOW).is_err());
}

fn set(class: AlgClass, names: &[&str]) -> AlgSet {
    let mut s = AlgSet::EMPTY;
    for n in names {
        s.insert(registry::lookup(class, n).unwrap().idx);
    }
    s
}

#[test]
fn layer1_only_carries_what_the_jdk_can_enforce() {
    let b = builder()
        .tls(
            set(AlgClass::TlsGroup, &["x25519", "secp256r1"]),
            set(
                AlgClass::TlsSigalg,
                &["ecdsa_secp256r1_sha256", "rsa_pkcs1_sha224"],
            ),
            12,
            RuleMode::Enforce,
        )
        .rsa(RsaOp::Verify, 2048, 16384, 65537, 0xff, RuleMode::Enforce)
        .rsa(RsaOp::Keygen, 3072, 16384, 65537, 0xff, RuleMode::Audit);
    let out = layer1::render(b.payload());
    let line = |k: &str| {
        out.lines()
            .find(|l| l.split(' ').nth(1) == Some(k))
            .unwrap_or_else(|| panic!("{k} missing in\n{out}"))
            .to_owned()
    };
    let tls = line("jdk.tls.disabledAlgorithms");
    for t in ["MD5", "RSA keySize < 2048", "TLSv1.1", "3DES_EDE_CBC"] {
        assert!(tls.contains(t), "{tls}");
    }
    assert!(!tls.contains("TLSv1.2"), "{tls}");
    assert!(line("jdk.certpath.disabledAlgorithms").contains("MD5"));
    assert_eq!(
        line("jdk.tls.namedGroups"),
        "P jdk.tls.namedGroups secp256r1,x25519"
    );
    assert!(line("jdk.tls.client.SignatureSchemes").contains("rsa_sha224"));
    assert_eq!(
        line("jdk.tls.client.protocols"),
        "P jdk.tls.client.protocols TLSv1.3,TLSv1.2"
    );
    // keygen in audit mode: the JDK default size is still raised (no failure possible).
    assert!(line("jdk.security.defaultKeySize").contains("RSA:3072"));

    // TLS rule off: no TLS restriction beyond what the tables deny.
    let off = layer1::render(builder().payload());
    assert!(
        !off.contains("namedGroups") && !off.contains("TLSv1"),
        "{off}"
    );
}

#[test]
fn layer1_chain_signature_is_scoped_to_tls_certificate_paths() {
    let mut allowed = AlgSet::EMPTY;
    for n in ["SHA2-384", "SHA2-512"] {
        allowed.insert(registry::lookup(AlgClass::Digest, n).unwrap().idx);
    }
    let out = layer1::render(builder().x509_chain(allowed, RuleMode::Enforce).payload());
    let certpath = out
        .lines()
        .find(|l| l.starts_with("S jdk.certpath.disabledAlgorithms "))
        .unwrap_or_else(|| panic!("no certpath line in\n{out}"))
        .to_owned();
    // Every digest outside the set, but only for TLS certificate paths.
    for t in [
        "SHA256 usage TLSServer TLSClient",
        "SHA3-256 usage TLSServer TLSClient",
    ] {
        assert!(certpath.contains(t), "{certpath}");
    }
    for t in ["SHA384", "SHA512 "] {
        assert!(!certpath.contains(t), "{certpath}");
    }
    // A bare SHA256 would also remove SHA-256 handshake signatures (JSSE checks signature
    // schemes against the certpath list); MD5 is denied everywhere by the table already.
    assert!(
        !certpath.split(',').any(|e| e.trim() == "SHA256"),
        "{certpath}"
    );
    // Denied everywhere by the tables (default deny): kept bare, not repeated with `usage`.
    for t in ["MD5", "SHA1"] {
        assert!(certpath.split(',').any(|e| e.trim() == t), "{certpath}");
        assert!(!certpath.contains(&format!("{t} usage")), "{certpath}");
    }
    // Handshake rules are untouched (no bare SHA256 token in jdk.tls.disabledAlgorithms).
    assert!(
        out.lines().all(|l| !l
            .strip_prefix("S jdk.tls.disabledAlgorithms ")
            .is_some_and(|v| v.split(',').any(|e| e.trim() == "SHA256"))),
        "{out}"
    );

    // audit / off: the JDK cannot audit, so nothing is written (the hooks report).
    for m in [RuleMode::Audit, RuleMode::Off] {
        let o = layer1::render(builder().x509_chain(allowed, m).payload());
        assert!(!o.contains("usage TLSServer"), "{o}");
    }
}

#[test]
fn layer1_dhe_follows_the_dh_tables_and_the_ffdhe_groups() {
    let tls_line = |out: &str| -> String {
        out.lines()
            .find(|l| l.starts_with("S jdk.tls.disabledAlgorithms "))
            .unwrap_or("")
            .to_owned()
    };
    let has = |line: &str, tok: &str| {
        line.trim_start_matches("S jdk.tls.disabledAlgorithms ")
            .split(',')
            .any(|t| t == tok)
    };
    let dh_allowed = || {
        builder()
            .alg(AlgClass::Keymgmt, "DH", AlgMode::Allow)
            .unwrap()
            .alg(AlgClass::KeyExch, "DH", AlgMode::Allow)
            .unwrap()
    };
    let groups = |names: &[&str]| set(AlgClass::TlsGroup, names);
    let sigalgs = || set(AlgClass::TlsSigalg, &["ecdsa_secp256r1_sha256"]);

    // DH denied by the tables (default deny): every DHE suite goes, whatever the TLS rule.
    let out = layer1::render(builder().payload());
    assert!(has(&tls_line(&out), "DHE"), "{out}");
    assert!(!out.contains("ephemeralDHKeySize"), "{out}");

    // DH allowed, TLS rule off: nothing added (the JDK's own DH limits apply).
    let out = layer1::render(dh_allowed().payload());
    assert!(!tls_line(&out).contains("DH"), "{out}");

    // DH allowed, enforced groups without ffdhe*: JSSE's non-FFDHE fallback is closed.
    let out = layer1::render(
        dh_allowed()
            .tls(
                groups(&["x25519", "secp256r1"]),
                sigalgs(),
                12,
                RuleMode::Enforce,
            )
            .payload(),
    );
    assert!(has(&tls_line(&out), "DHE"), "{out}");

    // DH allowed, ffdhe3072 and ffdhe4096: DHE stays, from 3072 bits, server parameters too.
    let out = layer1::render(
        dh_allowed()
            .tls(
                groups(&["x25519", "ffdhe4096", "ffdhe3072"]),
                sigalgs(),
                12,
                RuleMode::Enforce,
            )
            .payload(),
    );
    let tls = tls_line(&out);
    assert!(has(&tls, "DH keySize < 3072") && !has(&tls, "DHE"), "{out}");
    assert!(
        out.lines()
            .any(|l| l == "D jdk.tls.ephemeralDHKeySize 3072"),
        "{out}"
    );

    // An enforced dh.keyexch raises the floor above the smallest group...
    let out = layer1::render(
        dh_allowed()
            .tls(
                groups(&["ffdhe2048", "ffdhe4096"]),
                sigalgs(),
                12,
                RuleMode::Enforce,
            )
            .dh(DhOp::KeyExch, 3072, 0, RuleMode::Enforce)
            .payload(),
    );
    assert!(has(&tls_line(&out), "DH keySize < 3072"), "{out}");
    assert!(
        out.lines()
            .any(|l| l == "D jdk.tls.ephemeralDHKeySize 3072"),
        "{out}"
    );
    // ...and applies without a TLS rule too (JSSE's DH never reaches the hooks).
    let out = layer1::render(
        dh_allowed()
            .dh(DhOp::KeyExch, 4096, 0, RuleMode::Enforce)
            .payload(),
    );
    assert!(has(&tls_line(&out), "DH keySize < 4096"), "{out}");
    // A smaller dh.keyexch does not lower the groups' floor; audit adds nothing.
    let out = layer1::render(
        dh_allowed()
            .tls(groups(&["ffdhe4096"]), sigalgs(), 12, RuleMode::Enforce)
            .dh(DhOp::KeyExch, 2048, 0, RuleMode::Enforce)
            .payload(),
    );
    assert!(has(&tls_line(&out), "DH keySize < 4096"), "{out}");
    let out = layer1::render(
        dh_allowed()
            .dh(DhOp::KeyExch, 4096, 0, RuleMode::Audit)
            .payload(),
    );
    assert!(!tls_line(&out).contains("DH"), "{out}");

    // TLS rule in audit: the JDK cannot audit, so no DH size limit from the groups.
    let out = layer1::render(
        dh_allowed()
            .tls(groups(&["ffdhe3072"]), sigalgs(), 12, RuleMode::Audit)
            .payload(),
    );
    assert!(!tls_line(&out).contains("DH"), "{out}");
}

#[test]
fn layer1_disables_tls_rsa_key_transport_suites_explicitly() {
    use lexcipher_format::model::padding;

    let tls_line = |out: &str| -> String {
        out.lines()
            .find(|l| l.starts_with("S jdk.tls.disabledAlgorithms "))
            .unwrap_or("")
            .to_owned()
    };
    let has = |line: &str, tok: &str| {
        line.trim_start_matches("S jdk.tls.disabledAlgorithms ")
            .split(',')
            .any(|t| t == tok)
    };

    // RSA denied in asym_ciphers (default deny): TLS_RSA_WITH_* suites are listed explicitly,
    // without a bare `RSA` token that would also break ECDHE_RSA / DHE_RSA.
    let out = layer1::render(builder().payload());
    let tls = tls_line(&out);
    assert!(has(&tls, "TLS_RSA_WITH_AES_256_GCM_SHA384"), "{out}");
    assert!(has(&tls, "TLS_RSA_WITH_AES_128_CBC_SHA"), "{out}");
    assert!(!has(&tls, "RSA"), "bare RSA would remove ECDHE_RSA: {out}");

    // RSA allowed in asym_ciphers and rsa.asym_cipher allows PKCS1 (or is audit): no TLS_RSA_*.
    let rsa_allowed = || {
        builder()
            .alg(AlgClass::AsymCipher, "RSA", AlgMode::Allow)
            .unwrap()
    };
    let out = layer1::render(
        rsa_allowed()
            .rsa(
                RsaOp::AsymCipher,
                3072,
                16384,
                65537,
                padding::OAEP | padding::PKCS1,
                RuleMode::Enforce,
            )
            .payload(),
    );
    assert!(
        !has(&tls_line(&out), "TLS_RSA_WITH_AES_256_GCM_SHA384"),
        "{out}"
    );

    let out = layer1::render(
        rsa_allowed()
            .rsa(
                RsaOp::AsymCipher,
                3072,
                16384,
                65537,
                padding::OAEP,
                RuleMode::Audit,
            )
            .payload(),
    );
    assert!(
        !has(&tls_line(&out), "TLS_RSA_WITH_AES_256_GCM_SHA384"),
        "{out}"
    );

    // RSA allowed in asym_ciphers, but enforced rsa.asym_cipher is OAEP-only (excludes PKCS1).
    let out = layer1::render(
        rsa_allowed()
            .rsa(
                RsaOp::AsymCipher,
                3072,
                16384,
                65537,
                padding::OAEP,
                RuleMode::Enforce,
            )
            .payload(),
    );
    assert!(
        has(&tls_line(&out), "TLS_RSA_WITH_AES_256_GCM_SHA384"),
        "{out}"
    );
}

#[test]
fn layer1_picks_a_drbg_mechanism_the_policy_accepts() {
    let rand = |n: &str| registry::lookup(AlgClass::Rand, n).unwrap().idx;
    // Hash_DRBG (the JDK default) allowed: nothing to configure.
    let ok = builder()
        .alg_idx(AlgClass::Rand, rand("HASH-DRBG"), AlgMode::Allow)
        .unwrap();
    assert!(!layer1::render(ok.payload()).contains("securerandom"));
    // Only HMAC_DRBG allowed: DRBG is configured to it.
    let hmac = builder()
        .alg_idx(AlgClass::Rand, rand("HMAC-DRBG"), AlgMode::Allow)
        .unwrap();
    assert!(
        layer1::render(hmac.payload()).contains("E securerandom.drbg.config HMAC_DRBG\n"),
        "{}",
        layer1::render(hmac.payload())
    );
    // Only CTR_DRBG allowed.
    let ctr = builder()
        .alg_idx(AlgClass::Rand, rand("CTR-DRBG"), AlgMode::Allow)
        .unwrap();
    assert!(layer1::render(ctr.payload()).contains("E securerandom.drbg.config CTR_DRBG\n"));
    // No DRBG allowed: left to Layer 2, which refuses DRBG.
    assert!(!layer1::render(builder().payload()).contains("securerandom"));
}

#[test]
fn signature_schemes_include_chain_schemes() {
    // A P-521-only handshake (ADVANCED-style) with P-384 CAs allowed by x509 + ec.verify:
    // JSSE uses one list for handshake, signature_algorithms_cert and path checks, so the
    // CA's scheme must be in it, or Java refuses chains OpenSSL accepts.
    let b = builder()
        .alg(AlgClass::Keymgmt, "EC", AlgMode::Allow)
        .unwrap()
        .tls(
            set(AlgClass::TlsGroup, &["secp521r1"]),
            set(AlgClass::TlsSigalg, &["ecdsa_secp521r1_sha512", "ed448"]),
            13,
            RuleMode::Enforce,
        )
        .x509_chain(
            set(AlgClass::Digest, &["SHA2-384", "SHA2-512"]),
            RuleMode::Enforce,
        )
        .ec(
            EcOp::Verify,
            set(AlgClass::Curve, &["P-521", "P-384"]),
            RuleMode::Enforce,
        );
    let out = layer1::render(b.payload());
    let l = out
        .lines()
        .find(|l| l.starts_with("P jdk.tls.client.SignatureSchemes "))
        .unwrap_or_else(|| panic!("{out}"));
    for s in ["ecdsa_secp521r1_sha512", "ed448", "ecdsa_secp384r1_sha384"] {
        assert!(l.split([' ', ',']).any(|t| t == s), "{s} missing: {l}");
    }
    // P-256 is not allowed by ec.verify, SHA-256 not by x509: neither may appear.
    for s in ["ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256"] {
        assert!(!l.contains(s), "{s} present: {l}");
    }
}
