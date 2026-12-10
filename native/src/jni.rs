//! The JNI surface used by `io.github.lexciphersec.agent.Native`. Every export catches
//! panics (a panic across the boundary would abort the JVM) and answers "deny" on any
//! internal failure, so the agent stays fail-closed.

use crate::decide::{self, Decision, Mode, Op, Query};
use crate::upstream::audit;
use crate::{layer1, policy};
use jni::JNIEnv;
use jni::objects::{JClass, JString};
use jni::sys::{jint, jlong, jstring};
use std::panic::{AssertUnwindSafe, catch_unwind};

fn string(env: &mut JNIEnv, s: &JString) -> Option<String> {
    if s.is_null() {
        return None;
    }
    env.get_string(s).ok().map(Into::into)
}

fn ret(env: &mut JNIEnv, s: Option<String>) -> jstring {
    match s {
        Some(s) => env
            .new_string(s)
            .map_or(std::ptr::null_mut(), JString::into_raw),
        None => std::ptr::null_mut(),
    }
}

fn guard<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(fallback)
}

/// The decision for one query, or the fail-closed answer.
pub fn answer(op: i32, alg: &str, a: i64, b: i64, detail: &str) -> Result<Decision, String> {
    let p = policy::get().map_err(|e| format!("no valid lexcipher policy: {e}"))?;
    let op = Op::from_i32(op).ok_or_else(|| format!("unknown operation {op}"))?;
    Ok(decide::decide(
        p,
        &Query {
            op,
            alg,
            a,
            b,
            detail,
        },
    ))
}

/// `null` = allow; otherwise `A<message>` (audit) or `D<message>` (deny).
pub fn encode(r: &Result<Decision, String>) -> Option<String> {
    match r {
        Err(e) => Some(format!("D{e}")),
        Ok(d) => match d.mode {
            Mode::Allow => None,
            Mode::Audit => Some(format!("A{}", d.message())),
            Mode::Deny => Some(format!("D{}", d.message())),
        },
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_lexciphersec_agent_Native_init<'l>(
    mut env: JNIEnv<'l>,
    _c: JClass<'l>,
    path: JString<'l>,
) -> jstring {
    let path = string(&mut env, &path).filter(|p| !p.is_empty());
    let err = guard(Some("panic while loading the policy".into()), || {
        policy::init(path.as_deref()).err().map(str::to_owned)
    });
    ret(&mut env, err)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_lexciphersec_agent_Native_check<'l>(
    mut env: JNIEnv<'l>,
    _c: JClass<'l>,
    op: jint,
    alg: JString<'l>,
    a: jlong,
    b: jlong,
    detail: JString<'l>,
) -> jstring {
    let alg = string(&mut env, &alg).unwrap_or_default();
    let detail = string(&mut env, &detail).unwrap_or_default();
    let r = guard(Some("Dlexcipher: internal error".into()), || {
        encode(&answer(op, &alg, a, b, &detail))
    });
    ret(&mut env, r)
}

/// The application really used something that is not plainly allowed: emit audit events
/// for all worst-severity components (deduplicated and rate-limited by the provider's audit code).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_lexciphersec_agent_Native_event<'l>(
    mut env: JNIEnv<'l>,
    _c: JClass<'l>,
    op: jint,
    alg: JString<'l>,
    a: jlong,
    b: jlong,
    detail: JString<'l>,
) {
    let alg = string(&mut env, &alg).unwrap_or_default();
    let detail = string(&mut env, &detail).unwrap_or_default();
    guard((), || {
        let (Ok(p), Ok(d), Some(o)) = (
            policy::get(),
            answer(op, &alg, a, b, &detail),
            Op::from_i32(op),
        ) else {
            return;
        };
        for item in d.all() {
            let decision = match (item.mode, item.violation.is_some()) {
                (Mode::Allow, _) => continue,
                (Mode::Deny, _) => audit::Decision::EnforceDeny,
                (Mode::Audit, true) => audit::Decision::AuditPass,
                (Mode::Audit, false) => audit::Decision::Use,
            };
            let shown = if item.alg.is_empty() { &alg } else { &item.alg };
            audit::event(
                p,
                false,
                o.event_name(),
                shown,
                decision,
                if item.rule.is_empty() {
                    "table"
                } else {
                    item.rule
                },
                item.violation.as_ref(),
            );
        }
    });
}

/// Smallest RSA modulus for key generation when the keygen rule is enforced (0 = none): the
/// agent raises smaller requests to it instead of failing them. In `audit` mode nothing is
/// raised; the generated key is reported instead.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_lexciphersec_agent_Native_rsaKeygenMin<'l>(
    _env: JNIEnv<'l>,
    _c: JClass<'l>,
) -> jint {
    guard(0, || match policy::get() {
        Ok(p) => {
            let r = &p.rsa[lexcipher_format::RsaOp::Keygen as usize];
            if r.mode == lexcipher_format::RuleMode::Enforce as u8 {
                jint::from(r.min_bits.get())
            } else {
                0
            }
        }
        Err(_) => 0,
    })
}

/// Audit deduplication window in seconds from the loaded policy (0 = disabled or no policy).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_lexciphersec_agent_Native_auditDedupSec<'l>(
    _env: JNIEnv<'l>,
    _c: JClass<'l>,
) -> jint {
    guard(0, || match policy::get() {
        Ok(p) if p.audit.enabled != 0 => jint::from(p.audit.dedup_window_sec.get()),
        _ => 0,
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_lexciphersec_agent_Native_layer1<'l>(
    mut env: JNIEnv<'l>,
    _c: JClass<'l>,
) -> jstring {
    let s = guard(None, || policy::get().ok().map(layer1::render));
    ret(&mut env, s)
}

/// One line for `status`: profile, epoch and audit counters.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_lexciphersec_agent_Native_status<'l>(
    mut env: JNIEnv<'l>,
    _c: JClass<'l>,
) -> jstring {
    use std::sync::atomic::Ordering::Relaxed;
    let s = guard(None, || {
        Some(match policy::get() {
            Ok(p) => format!(
                "policy ok profile={} epoch={} audit.emitted={} audit.dropped={} audit.suppressed={}",
                p.profile_id(),
                p.header.epoch.get(),
                audit::EMITTED.load(Relaxed),
                audit::DROPPED.load(Relaxed),
                audit::SUPPRESSED.load(Relaxed),
            ),
            Err(e) => format!("no valid policy: {e}"),
        })
    });
    ret(&mut env, s)
}
