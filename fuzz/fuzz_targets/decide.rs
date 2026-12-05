//! The decision engine runs inside the JVM on names the application chooses: it must never
//! panic (a panic at the JNI boundary is caught, but turns every call into a deny).
//!
//! Input: op, rule modes for the policy, then `alg \0 detail` and two numbers.
#![no_main]

use lexcipher_format::builder::PolicyBuilder;
use lexcipher_format::layout::AlgSet;
use lexcipher_format::registry::{self, AlgClass};
use lexcipher_format::{AlgMode, Backend, EcOp, RuleMode};
use lexcipher_jni::decide::{Mode, Op, Query, decide};
use libfuzzer_sys::fuzz_target;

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

fn mode(b: u8) -> AlgMode {
    match b % 3 {
        0 => AlgMode::Allow,
        1 => AlgMode::Audit,
        _ => AlgMode::Deny,
    }
}

fn rule_mode(b: u8) -> RuleMode {
    match b % 3 {
        0 => RuleMode::Off,
        1 => RuleMode::Audit,
        _ => RuleMode::Enforce,
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 20 {
        return;
    }
    let (head, rest) = data.split_at(20);
    let Some(op) = Op::from_i32(i32::from(head[0] % 12) + 1) else { return };
    let mut b = PolicyBuilder::new("fuzz", 1, Backend::Default).unwrap().default_action(mode(head[1]));
    for (i, c) in CLASSES.iter().enumerate() {
        let seed = head[2 + i % 6];
        for d in registry::in_class(*c) {
            b = b.alg_idx(*c, d.idx, mode(seed.wrapping_add(d.idx))).unwrap();
        }
    }
    // x509.chain_signature and ec.{sign,verify}.digests: a digest set and a mode from the input.
    let mut digests = AlgSet::EMPTY;
    for d in registry::in_class(AlgClass::Digest) {
        if head[7].wrapping_add(d.idx) % 2 == 0 {
            digests.insert(d.idx);
        }
    }
    b = b
        .x509_chain(digests, rule_mode(head[1] >> 2))
        .ec_digests(EcOp::Sign, digests)
        .ec_digests(EcOp::Verify, digests);
    let a = i64::from_le_bytes(head[8..16].try_into().unwrap());
    let bb = i64::from(i32::from_le_bytes(head[16..20].try_into().unwrap()));
    let text = String::from_utf8_lossy(rest);
    let (alg, detail) = text.split_once('\0').unwrap_or((&text, ""));
    let d = decide(b.payload(), &Query { op, alg, a, b: bb, detail });
    let _ = d.message();
    // The strictest part decides; the other parts are never allow, never stricter, never nested.
    let rank = |m: Mode| match m {
        Mode::Allow => 0,
        Mode::Audit => 1,
        Mode::Deny => 2,
    };
    if d.mode == Mode::Allow {
        assert!(d.also.is_empty());
    }
    let mut prev = rank(d.mode);
    for x in &d.also {
        assert!(x.mode != Mode::Allow);
        assert!(rank(x.mode) <= prev, "parts are strictest first");
        assert!(x.also.is_empty());
        prev = rank(x.mode);
    }
});
