//! Loading the policy: the provider's own loader (root-owned file below `/etc/lexcipher/`,
//! `O_NOFOLLOW`, bounded read), framing, ECDSA P-384 signature against the trust anchors
//! compiled into this library, then the format's semantic checks. Loaded once per process;
//! any failure is kept and every application crypto call is denied (fail closed).

use crate::upstream::{audit, loader};
use lexcipher_format::model::SigAlg;
use lexcipher_format::parse::{self, Context, SigVerifier};
use lexcipher_format::{Backend, Payload};
use std::sync::OnceLock;

include!(concat!(env!("OUT_DIR"), "/anchors.rs"));

/// Release builds accept only signed policies.
const ACCEPTED_SIG_ALGS: &[SigAlg] = &[SigAlg::EcdsaP384Sha384];

struct Anchors;

impl SigVerifier for Anchors {
    fn verify(&self, alg: SigAlg, msg: &[u8], sig: &[u8]) -> bool {
        alg == SigAlg::EcdsaP384Sha384 && TRUST_ANCHORS.iter().any(|a| verify_p384(a, msg, sig))
    }
}

fn verify_p384(point: &[u8; 97], msg: &[u8], sig: &[u8]) -> bool {
    use p384::ecdsa::signature::Verifier;
    let (Ok(key), Ok(sig)) = (
        p384::ecdsa::VerifyingKey::from_sec1_bytes(point),
        p384::ecdsa::Signature::from_der(sig),
    ) else {
        return false;
    };
    key.verify(msg, &sig).is_ok()
}

/// Number of policy-signing anchors compiled in (0: every policy fails closed).
pub fn anchor_count() -> usize {
    TRUST_ANCHORS.len()
}

static POLICY: OnceLock<Result<Payload, String>> = OnceLock::new();

/// Verifies `bytes` as a policy file. Public for the tests and the `check` CLI.
pub fn verify_bytes(bytes: &[u8], now_unix: i64) -> Result<Payload, String> {
    let unverified = parse::parse_unverified(bytes).map_err(|e| e.to_string())?;
    let backend = Backend::from_u8(unverified.payload_unauthenticated().header.backend)
        .ok_or("unknown backend in policy header")?;
    let cx = Context {
        now_unix,
        // The JVM has no OpenSSL backend: accept the one the policy was built for.
        loaded_backend: backend,
        openssl_version: u8::MAX,
        accepted_sig_algs: ACCEPTED_SIG_ALGS,
    };
    unverified
        .verify(&Anchors, &cx)
        .copied()
        .map_err(|e| e.to_string())
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn load(configured: Option<&str>) -> Result<Payload, String> {
    let path = loader::policy_path(configured)?;
    let (buf, len) = loader::read_policy(&path)?;
    let p =
        verify_bytes(&buf[..len], now()).map_err(|e| format!("{}: {e}", path.to_string_lossy()))?;
    audit::event(
        &p,
        false,
        "java-init",
        "",
        audit::Decision::Loaded,
        "",
        None,
    );
    Ok(p)
}

/// First call loads (`configured` = `-Dlexcipher.policy`, only below `/etc/lexcipher/`);
/// later calls return the same result.
pub fn init(configured: Option<&str>) -> Result<&'static Payload, &'static str> {
    match POLICY.get_or_init(|| {
        let r = load(configured);
        if let Err(e) = &r {
            audit::init_failed(e);
        }
        r
    }) {
        Ok(p) => Ok(p),
        Err(e) => Err(e.as_str()),
    }
}

pub fn get() -> Result<&'static Payload, &'static str> {
    init(None)
}
