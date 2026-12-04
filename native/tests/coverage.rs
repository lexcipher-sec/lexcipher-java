//! Every algorithm name the JDK (8–26) and Bouncy Castle expose must map onto the policy
//! registry, or be listed in `tests/inventory/unmapped.txt` with a reason.
//!
//! Probe policy: every registry entry of every operation class is `audit`, class defaults are
//! unset and the global default is `deny`. A name the mapping resolves comes back `Audit`; a
//! name that falls through to the defaults comes back `Deny`.

use lexcipher_format::builder::PolicyBuilder;
use lexcipher_format::registry::{self, AlgClass};
use lexcipher_format::{AlgMode, Backend};
use lexcipher_jni::decide::{Mode, Op, Query, decide};
use std::collections::BTreeSet;
use std::fmt::Write as _;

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

fn probe() -> PolicyBuilder {
    let mut b = PolicyBuilder::new("coverage-probe", 1, Backend::Default)
        .unwrap()
        .default_action(AlgMode::Deny);
    for c in CLASSES {
        for d in registry::in_class(c) {
            b = b.alg_idx(c, d.idx, AlgMode::Audit).unwrap();
        }
    }
    b
}

fn inventory(name: &str) -> Vec<Vec<String>> {
    let path = format!("{}/../tests/inventory/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split('\t').map(str::to_owned).collect())
        .collect()
}

/// `*` matches any text; everything else matches itself, case-insensitively.
fn glob(pat: &str, s: &str) -> bool {
    let (p, s) = (pat.to_ascii_lowercase(), s.to_ascii_lowercase());
    let parts: Vec<&str> = p.split('*').collect();
    let mut rest = s.as_str();
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            match rest.strip_prefix(part) {
                Some(r) => rest = r,
                None => return false,
            }
        } else if i == parts.len() - 1 {
            return rest.ends_with(part);
        } else {
            match rest.find(part) {
                Some(at) => rest = &rest[at + part.len()..],
                None => return false,
            }
        }
    }
    rest.is_empty()
}

fn reviewed() -> BTreeSet<String> {
    let path = format!(
        "{}/../tests/inventory/unmapped.txt",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

#[test]
fn every_inventoried_name_maps_or_is_reviewed() {
    let b = probe();
    let p = b.payload();
    let mut report = String::new();
    let mut unmapped = BTreeSet::new();
    let mut check = |key: String, q: Query| {
        let d = decide(p, &q);
        let _ = writeln!(report, "{key}\t{:?}\t{}", d.mode, d.alg);
        if d.mode == Mode::Deny {
            unmapped.insert(key);
        }
    };
    for r in inventory("jca.tsv") {
        let q = Query {
            op: Op::Jca,
            alg: &r[1],
            a: 0,
            b: 0,
            detail: &r[0],
        };
        check(format!("jca {} {}", r[0], r[1]), q);
    }
    for r in inventory("bcprim.tsv") {
        if r[1] == "?" {
            continue;
        }
        let q = Query {
            op: Op::BcPrimitive,
            alg: &r[1],
            a: 0,
            b: 0,
            detail: &r[0],
        };
        check(format!("bcprim {} {}", r[0], r[1]), q);
    }
    for r in inventory("bccheck.tsv") {
        let q = Query {
            op: Op::Bc,
            alg: &r[0],
            a: r[2].parse().unwrap_or(0),
            b: 0,
            detail: &r[1],
        };
        check(format!("bc {} {}", r[0], r[1]), q);
    }
    let out = format!(
        "{}/../target/coverage-report.tsv",
        env!("CARGO_MANIFEST_DIR")
    );
    let _ = std::fs::write(&out, &report);

    let reviewed = reviewed();
    let new: Vec<&String> = unmapped
        .iter()
        .filter(|k| !reviewed.iter().any(|p| glob(p, k)))
        .collect();
    let stale: Vec<&String> = reviewed
        .iter()
        .filter(|p| !unmapped.iter().any(|k| glob(p, k)))
        .collect();
    assert!(
        new.is_empty() && stale.is_empty(),
        "names that map to no registry entry and are not reviewed in tests/inventory/unmapped.txt ({}):\n{}\n\
         patterns in unmapped.txt that match nothing ({}):\n{}\nfull report: {out}",
        new.len(),
        new.iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n"),
        stale.len(),
        stale
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n"),
    );
}
