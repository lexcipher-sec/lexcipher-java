//! Policy engine of the lexcipher Java agent: loads and verifies `policy.bin` exactly as the
//! OpenSSL provider does, maps Java / Bouncy Castle names onto the registry (`decide`) and
//! answers the agent over JNI.

pub mod decide;
pub mod layer1;
pub mod policy;

#[allow(unsafe_code)]
mod jni;

/// Byte copies of the provider's modules at the pinned tag (CI checks they are unchanged).
#[allow(unsafe_code, dead_code)]
pub(crate) mod upstream {
    pub(crate) mod audit;
    pub(crate) mod loader;
}

pub use jni::{answer, encode};
