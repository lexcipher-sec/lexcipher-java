//! What the agent asks, and how a Java / Bouncy Castle name maps onto the policy.
//!
//! The policy speaks OpenSSL's algorithm registry (`lexcipher-format`). Java and Bouncy Castle
//! use their own names (`SHA-256`, `SHA256withRSA`, `DESede/CBC/PKCS5Padding`, BC services
//! such as `RSAKeyGen` or `ChaCha7539`). Everything here is pure: a `Query` and an
//! authenticated `Payload` in, a `Decision` out. Names that map to no registry entry resolve
//! through the class default and then the policy's `default_action`, exactly like an
//! algorithm the provider has never seen: deny-by-default profiles stay closed.

use lexcipher_format::registry::{self, AlgClass, AlgDef};
use lexcipher_format::{
    AlgMode, DhOp, EcFacts, EcOp, HmacFacts, Payload, Pbkdf2Facts, RsaFacts, RsaOp, Verdict,
    Violation,
};

/// Operation codes shared with `io.github.lexciphersec.agent.Hooks` (keep in sync).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// `alg` = digest name.
    Digest = 1,
    /// `alg` = transformation or cipher name, `a` = key bits (0 = unknown),
    /// `detail` flags: `init` (a real Cipher.init: missing mode means ECB), `aead`.
    Cipher = 2,
    /// `alg` = HMAC name or digest name, `a` = key length in bytes (-1 = unknown).
    Hmac = 3,
    /// `alg` = PRF / digest name, `a` = iterations, `b` = salt length (-1 = unknown).
    Pbkdf2 = 4,
    /// `detail` = JCA service type, `alg` = algorithm name.
    Jca = 5,
    /// `a` = modulus bits, `b` = public exponent (-1 = unknown),
    /// `detail` = `KEYGEN|SIGNING|VERIFYING|ENCRYPTION|DECRYPTION[;pad=..][;md=..]`.
    Rsa = 6,
    /// `alg` = curve id (`oid:..`, `n:<order hex>` or a name), `detail` = purpose.
    Ec = 7,
    /// Bouncy Castle `CryptoServicesRegistrar.checkConstraints`: `alg` = service name,
    /// `a` = bits of security, `detail` = `PURPOSE[;key=N][;rsa=N][;curve=..][;param=..][;pad=..][;aead]`.
    Bc = 8,
    /// A Bouncy Castle primitive seen by class family (`detail` = `digest|cipher|mac[;aead]`),
    /// `alg` = `getAlgorithmName()`, `a` = key bits.
    BcPrimitive = 9,
    /// `alg` = SSLContext protocol name.
    TlsProtocol = 10,
    /// `alg` = TLS / JSSE cipher suite name (e.g. `TLS_AES_256_GCM_SHA384`).
    TlsCipher = 11,
    /// One certificate of a validated chain: `alg` = its signature algorithm,
    /// `detail` = `md=<digest>` when the algorithm name does not carry it (RSASSA-PSS).
    X509 = 12,
    /// Finite-field DH: `a` = size of the prime `p` in bits (0 = unknown),
    /// `detail` = `KEYGEN|AGREEMENT`.
    Dh = 13,
}

impl Op {
    pub fn from_i32(v: i32) -> Option<Self> {
        Some(match v {
            1 => Self::Digest,
            2 => Self::Cipher,
            3 => Self::Hmac,
            4 => Self::Pbkdf2,
            5 => Self::Jca,
            6 => Self::Rsa,
            7 => Self::Ec,
            8 => Self::Bc,
            9 => Self::BcPrimitive,
            10 => Self::TlsProtocol,
            11 => Self::TlsCipher,
            12 => Self::X509,
            13 => Self::Dh,
            _ => return None,
        })
    }

    /// `op` field of audit events.
    pub fn event_name(self) -> &'static str {
        match self {
            Self::Digest => "java-digest",
            Self::Cipher => "java-cipher",
            Self::Hmac => "java-mac",
            Self::Pbkdf2 => "java-kdf",
            Self::Jca => "java-jca",
            Self::Rsa => "java-rsa",
            Self::Ec => "java-ec",
            Self::Bc | Self::BcPrimitive => "java-bc",
            Self::TlsProtocol | Self::TlsCipher => "java-tls",
            Self::X509 => "java-x509",
            Self::Dh => "java-dh",
        }
    }
}

pub struct Query<'a> {
    pub op: Op,
    pub alg: &'a str,
    pub a: i64,
    pub b: i64,
    pub detail: &'a str,
}

impl Query<'_> {
    fn flag(&self, f: &str) -> bool {
        self.detail.split(';').any(|x| x == f)
    }
    fn kv(&self, k: &str) -> Option<&str> {
        self.detail
            .split(';')
            .find_map(|f| f.strip_prefix(k).and_then(|r| r.strip_prefix('=')))
    }
    fn purpose(&self) -> &str {
        self.detail.split(';').next().unwrap_or("")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Allow,
    Audit,
    Deny,
}

#[derive(Clone, Debug)]
pub struct Decision {
    pub mode: Mode,
    /// Registry name when known, else the name the application used.
    pub alg: String,
    /// `table` or the rule name (`rsa.keygen`, `hmac`, ...).
    pub rule: &'static str,
    pub violation: Option<Violation>,
    /// The other non-allow parts of a compound name, strictest first. Each keeps its own
    /// [`Mode`]: a denied name can carry parts that are only audited.
    pub also: Vec<Decision>,
}

impl Decision {
    fn allow() -> Self {
        Self {
            mode: Mode::Allow,
            alg: String::new(),
            rule: "",
            violation: None,
            also: Vec::new(),
        }
    }

    /// Primary decision followed by any other worst-severity components of a compound name.
    pub fn all(&self) -> impl Iterator<Item = &Decision> {
        std::iter::once(self).chain(self.also.iter())
    }

    fn single_message(&self) -> String {
        match (&self.violation, self.mode) {
            (Some(v), Mode::Deny) => format!(
                "{} denied by policy ({}: {:?}, observed {}, required {})",
                self.alg, self.rule, v.kind, v.observed, v.required
            ),
            (Some(v), _) => format!(
                "{} audited ({}: {:?}, observed {}, required {})",
                self.alg, self.rule, v.kind, v.observed, v.required
            ),
            (None, Mode::Deny) => format!("{} denied by policy ({})", self.alg, self.rule),
            (None, _) => format!("{} audited ({})", self.alg, self.rule),
        }
    }

    /// Text for the exception / log line: every non-allow part of a compound name, strictest
    /// first, joined by `; `.
    pub fn message(&self) -> String {
        if self.also.is_empty() {
            return self.single_message();
        }
        self.all()
            .map(Self::single_message)
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// The strictest of several decisions (deny > audit > allow).
fn rank(m: Mode) -> u8 {
    match m {
        Mode::Allow => 0,
        Mode::Audit => 1,
        Mode::Deny => 2,
    }
}

fn same_violation(a: Option<&Violation>, b: Option<&Violation>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => {
            x.kind == y.kind && x.observed == y.observed && x.required == y.required
        }
        _ => false,
    }
}

fn same_reason(a: &Decision, b: &Decision) -> bool {
    a.mode == b.mode
        && a.alg == b.alg
        && a.rule == b.rule
        && same_violation(a.violation.as_ref(), b.violation.as_ref())
}

fn worst(ds: impl IntoIterator<Item = Decision>) -> Decision {
    let mut flat = Vec::new();
    for mut d in ds {
        let extra = std::mem::take(&mut d.also);
        flat.push(d);
        flat.extend(extra);
    }
    let max_rank = flat.iter().map(|d| rank(d.mode)).max().unwrap_or(0);
    if max_rank == 0 {
        return Decision::allow();
    }
    // The first part at the highest severity decides; every other non-allow part is kept
    // (strictest first), so a denied name also reports what is only audited in it.
    flat.retain(|d| rank(d.mode) > 0);
    flat.sort_by_key(|d| std::cmp::Reverse(rank(d.mode))); // stable: keeps part order
    let mut iter = flat.into_iter();
    let mut out = iter.next().unwrap_or_else(Decision::allow);
    for d in iter {
        if !same_reason(&out, &d) && !out.also.iter().any(|x| same_reason(x, &d)) {
            out.also.push(d);
        }
    }
    out
}

fn from_mode(m: AlgMode, alg: &str) -> Decision {
    let mode = match m {
        AlgMode::Allow => Mode::Allow,
        AlgMode::Audit => Mode::Audit,
        _ => Mode::Deny,
    };
    Decision {
        mode,
        alg: alg.to_owned(),
        rule: "table",
        violation: None,
        also: Vec::new(),
    }
}

fn from_verdict(v: Verdict, alg: &str, rule: &'static str) -> Decision {
    let (mode, violation) = match v {
        Verdict::Allow => (Mode::Allow, None),
        Verdict::Audit(v) => (Mode::Audit, Some(v)),
        Verdict::Deny(v) => (Mode::Deny, Some(v)),
    };
    Decision {
        mode,
        alg: alg.to_owned(),
        rule,
        violation,
        also: Vec::new(),
    }
}

/// Table mode of one registry entry (`def = None`: not in the registry → class default).
fn table(p: &Payload, class: AlgClass, def: Option<&AlgDef>, shown: &str) -> Decision {
    from_mode(
        p.alg_mode(class, def.map(|d| d.idx)),
        def.map_or(shown, |d| d.canonical()),
    )
}

fn lookup(class: AlgClass, name: &str) -> Option<&'static AlgDef> {
    registry::lookup(class, name)
}

/// Something that is in no registry class at all: the policy's global default.
fn unknown(p: &Payload, shown: &str) -> Decision {
    let mode = AlgMode::from_u8(p.header.default_action).unwrap_or(AlgMode::Deny);
    from_mode(mode, shown)
}

// ---------------------------------------------------------------- names

/// Upper-cased name without a leading `OID.` (Bouncy Castle registers `OID.2.16...` aliases).
fn norm(alg: &str) -> String {
    let a = alg.trim();
    let a = match a.get(..4) {
        Some(p) if p.eq_ignore_ascii_case("OID.") => &a[4..],
        _ => a,
    };
    a.to_ascii_uppercase()
}

fn is_oid(u: &str) -> bool {
    u.contains('.') && u.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// A registry entry by any of its names (aliases and OIDs included), classes tried in order.
fn find(classes: &[AlgClass], name: &str) -> Option<(AlgClass, &'static AlgDef)> {
    classes
        .iter()
        .find_map(|&c| lookup(c, name).map(|d| (c, d)))
}

fn found(
    p: &Payload,
    f: Option<(AlgClass, &'static AlgDef)>,
    fallback: AlgClass,
    shown: &str,
) -> Decision {
    match f {
        Some((c, d)) => table(p, c, Some(d), shown),
        None => table(p, fallback, None, shown),
    }
}

/// A name whose parameter set is chosen later (by the key or a spec): the most permissive
/// registry entry of the family decides here; the key itself is checked when it is made.
fn family(p: &Payload, class: AlgClass, prefix: &str, shown: &str) -> Decision {
    let mut best: Option<(AlgMode, &AlgDef)> = None;
    for d in registry::in_class(class) {
        let c = d.canonical();
        if c.len() >= prefix.len() && c[..prefix.len()].eq_ignore_ascii_case(prefix) {
            let m = p.alg_mode(class, Some(d.idx));
            if best.is_none_or(|(bm, _)| (m as u8) > (bm as u8)) {
                best = Some((m, d));
            }
        }
    }
    match best {
        Some((m, _)) => from_mode(m, shown),
        None => table(p, class, None, shown),
    }
}

// ---------------------------------------------------------------- digests

/// Java / BC digest name → registry digest.
pub fn digest_def(name: &str) -> Option<&'static AlgDef> {
    let u = norm(name)
        .replace(['(', ')'], "/")
        .trim_end_matches('/')
        .to_owned();
    let n: String = match u.as_str() {
        "SHA" | "SHA1" | "SHA-1" => "SHA1".into(),
        "SHA224" | "SHA-224" => "SHA2-224".into(),
        "SHA256" | "SHA-256" => "SHA2-256".into(),
        "SHA384" | "SHA-384" => "SHA2-384".into(),
        "SHA512" | "SHA-512" => "SHA2-512".into(),
        "SHA512/224" | "SHA-512/224" | "SHA512-224" => "SHA2-512/224".into(),
        "SHA512/256" | "SHA-512/256" | "SHA512-256" => "SHA2-512/256".into(),
        "SHA3224" => "SHA3-224".into(),
        "SHA3256" => "SHA3-256".into(),
        "SHA3384" => "SHA3-384".into(),
        "SHA3512" => "SHA3-512".into(),
        "RIPEMD160" | "RIPEMD-160" | "RMD160" => "RIPEMD-160".into(),
        "MD5ANDSHA1" => "MD5-SHA1".into(),
        "WHIRLPOOL" => "whirlpool".into(),
        // BLAKE2 / SHAKE with another output length are the same OpenSSL algorithm with a
        // length parameter (`BLAKE2B-512` with `size`, `SHAKE-128` with `xoflen`).
        o if o.starts_with("BLAKE2B") => "BLAKE2B-512".into(),
        o if o.starts_with("BLAKE2S") && !o.starts_with("BLAKE2SX") => "BLAKE2S-256".into(),
        o if o.starts_with("SHAKE128") || o.starts_with("SHAKE-128") => "SHAKE-128".into(),
        o if o.starts_with("SHAKE256") || o.starts_with("SHAKE-256") => "SHAKE-256".into(),
        o if o.starts_with("KECCAK") && !o.contains('-') => format!("KECCAK-{}", &o[6..]),
        o => o.into(),
    };
    lookup(AlgClass::Digest, &n).or_else(|| lookup(AlgClass::Digest, name))
}

fn digest(p: &Payload, name: &str) -> Decision {
    table(p, AlgClass::Digest, digest_def(name), name)
}

/// "HmacSHA256" / "HMAC-SHA256" / "SHA-256/HMAC" / "OldHmacSHA512" / "HmacPBESHA256" → digest.
fn hmac_digest(alg: &str) -> String {
    let u = norm(alg);
    let u = u.strip_suffix("/HMAC").unwrap_or(&u);
    let u = u.strip_prefix("OLD").unwrap_or(u);
    let d = u
        .strip_prefix("HMAC")
        .map(|r| r.trim_start_matches(['-', '/']))
        .unwrap_or(u);
    let d = d.strip_prefix("PBE").unwrap_or(d);
    d.to_owned()
}

// ---------------------------------------------------------------- ciphers

#[derive(PartialEq)]
enum Fam {
    /// Prefix match on registry names, e.g. `AES-128-` / `DES-EDE3-`.
    Prefix(String),
    /// One registry name.
    Exact(&'static str),
    /// Not in the registry.
    Unknown,
}

fn mode_suffix(m: &str) -> Option<&'static str> {
    Some(match m {
        "ECB" | "NONE" => "ECB",
        "CBC" => "CBC",
        "CTR" | "SIC" => "CTR",
        "GCM" => "GCM",
        "CCM" => "CCM",
        "CFB" | "CFB64" | "CFB128" => "CFB",
        "CFB8" => "CFB8",
        "CFB1" => "CFB1",
        "OFB" | "OFB64" | "OFB128" => "OFB",
        "CTS" | "CBC-CTS" => "CBC-CTS",
        "XTS" => "XTS",
        "OCB" => "OCB",
        "SIV" => "SIV",
        "GCM-SIV" | "GCMSIV" => "GCM-SIV",
        "KW" => "WRAP",
        "KWP" => "WRAP-PAD",
        _ => return None,
    })
}

/// Mode part of a registry cipher name after the family prefix (`128-CBC`, `CFB64`, `40-CBC`).
fn registry_mode(tail: &str) -> &str {
    let m = tail
        .split_once('-')
        .filter(|(b, _)| b.chars().all(|x| x.is_ascii_digit()))
        .map_or(tail, |(_, m)| m);
    match m {
        "CFB64" | "CFB128" => "CFB",
        "OFB64" | "OFB128" => "OFB",
        o => o,
    }
}

/// Evaluate a cipher by family, key size and mode. Unknown key size / mode: the most
/// permissive matching registry entry decides (the engine may serve any of them).
fn cipher(p: &Payload, alg: &str, key_bits: i64, init: bool, aead: bool) -> Decision {
    let u = norm(alg);
    if u.starts_with("PBEWITH") || u.starts_with("BROKENPBE") || u.starts_with("OLDPBE") {
        return pbe(p, alg);
    }
    if is_oid(&u) {
        let f = find(&[AlgClass::Cipher, AlgClass::Skeymgmt], &u);
        return found(p, f, AlgClass::Cipher, alg);
    }
    let mut parts = u.split('/');
    let base = parts.next().unwrap_or("").trim().to_owned();
    let mut mode = parts.next().map(|m| m.trim().to_owned());
    // Bouncy Castle spells some modes into the name: ARIAGCM, LEA-CCM, ARIAWRAPPAD, DSTU7624KW.
    // "AESWrap_256" / "AES_256/GCM": key size after an underscore.
    let (base, named_bits): (String, Option<i64>) = match base.rsplit_once('_') {
        Some((b, n)) if n.chars().all(|c| c.is_ascii_digit()) => (b.to_owned(), n.parse().ok()),
        _ => (base, None),
    };
    let mut base = base;
    for (suf, m) in [
        ("RFC5649WRAP", "KWP"),
        ("RFC3394WRAP", "KW"),
        ("WRAPPAD", "KWP"),
        ("WRAP", "KW"),
        ("KWP", "KWP"),
        ("KW", "KW"),
        ("GCM", "GCM"),
        ("CCM", "CCM"),
    ] {
        if base.len() > suf.len() && base.ends_with(suf) && mode.is_none() {
            base = base[..base.len() - suf.len()]
                .trim_end_matches(['-', '_'])
                .to_owned();
            mode = Some(m.into());
            break;
        }
    }
    let bits =
        |default: Option<i64>| -> Option<i64> { (key_bits > 0).then_some(key_bits).or(default) };
    let sized = |fam: &str| match bits(named_bits) {
        Some(b) => Fam::Prefix(format!("{fam}-{b}-")),
        None => Fam::Prefix(format!("{fam}-")),
    };
    let fam = match base.as_str() {
        // BC's generic "GCM" / "CCM" ciphers are AES.
        "AES" | "GCM" | "CCM" => {
            if base != "AES" && mode.is_none() {
                mode = Some(base.clone());
            }
            sized("AES")
        }
        "RIJNDAEL" if matches!(bits(named_bits), Some(128 | 192 | 256) | None) => sized("AES"),
        "AESKW" => {
            mode = Some("KW".into());
            sized("AES")
        }
        "AESKWP" => {
            mode = Some("KWP".into());
            sized("AES")
        }
        "ARIA" => sized("ARIA"),
        "CAMELLIA" => sized("CAMELLIA"),
        "DES" => Fam::Prefix("DES-".into()),
        "DESEDE" | "TRIPLEDES" | "3DES" if mode.as_deref() == Some("KW") => Fam::Exact("DES3-WRAP"),
        "DESEDE" | "TRIPLEDES" | "3DES" => match key_bits {
            128 | 112 => Fam::Prefix("DES-EDE-".into()),
            192 | 168 => Fam::Prefix("DES-EDE3-".into()),
            _ => Fam::Prefix("DES-EDE".into()),
        },
        "DESX" => Fam::Prefix("DESX-".into()),
        "BLOWFISH" | "BF" => Fam::Prefix("BF-".into()),
        "CAST5" | "CAST128" => Fam::Prefix("CAST5-".into()),
        "IDEA" => Fam::Prefix("IDEA-".into()),
        "SEED" => Fam::Prefix("SEED-".into()),
        "RC2" => match key_bits {
            40 => Fam::Prefix("RC2-40-".into()),
            64 => Fam::Prefix("RC2-64-".into()),
            _ => Fam::Prefix("RC2-".into()),
        },
        "RC5" | "RC5-32" => Fam::Prefix("RC5-".into()),
        "RC4" | "ARC4" | "ARCFOUR" => Fam::Exact(if key_bits == 40 { "RC4-40" } else { "RC4" }),
        "CHACHA20-POLY1305" => Fam::Exact("ChaCha20-Poly1305"),
        // One BC engine serves raw ChaCha20 and the AEAD; the agent flags which.
        "CHACHA" | "CHACHA20" | "CHACHA7539" => Fam::Exact(if aead {
            "ChaCha20-Poly1305"
        } else {
            "ChaCha20"
        }),
        "NULL" => Fam::Exact("NULL"),
        _ => Fam::Unknown,
    };
    if mode.is_none() && init && !matches!(fam, Fam::Exact(_)) {
        mode = Some("ECB".into()); // Cipher.getInstance("AES") means AES/ECB/PKCS5Padding
    }
    let suffix = mode.as_deref().and_then(mode_suffix);
    // A mode the registry has no name for (PCBC, EAX, OpenPGPCFB, RFC 3211 wrap, ...).
    if mode.is_some() && suffix.is_none() {
        return table(p, AlgClass::Cipher, None, alg);
    }
    match fam {
        Fam::Unknown => table(p, AlgClass::Cipher, None, alg),
        Fam::Exact(n) => table(p, AlgClass::Cipher, lookup(AlgClass::Cipher, n), alg),
        Fam::Prefix(pre) => {
            let des_only = pre == "DES-";
            let mut best: Option<(AlgMode, &AlgDef)> = None;
            for d in registry::in_class(AlgClass::Cipher) {
                let c = d.canonical();
                if !c.starts_with(&pre)
                    || (des_only && (c.starts_with("DES-EDE") || c.starts_with("DESX")))
                {
                    continue;
                }
                if suffix.is_some_and(|sfx| registry_mode(&c[pre.len()..]) != sfx) {
                    continue;
                }
                let m = p.alg_mode(AlgClass::Cipher, Some(d.idx));
                if best.is_none_or(|(bm, _)| (m as u8) > (bm as u8)) {
                    best = Some((m, d));
                }
            }
            match best {
                Some((m, d)) => from_mode(
                    m,
                    if suffix.is_some() && key_bits > 0 {
                        d.canonical()
                    } else {
                        alg
                    },
                ),
                // A mode / size combination the registry does not know (e.g. CAMELLIA-128-GCM).
                None => table(p, AlgClass::Cipher, None, alg),
            }
        }
    }
}

/// Password-based encryption.
/// JDK: `PBEWith<digest>And<cipher>` (`PBEWithMD5AndDES`, `PBEWithHmacSHA256AndAES_256`).
/// BC:  `PBEWithSHAAnd128BitAES-CBC-BC`, `PBEWithSHAAnd3-KeyTripleDES-CBC`, `PBEWithMD5And256BitAES-CBC-OpenSSL`.
fn pbe(p: &Payload, alg: &str) -> Decision {
    let u = norm(alg);
    let u = u.trim_start_matches("BROKEN").trim_start_matches("OLD");
    let rest = u.strip_prefix("PBEWITH").unwrap_or(u);
    let Some((d, c)) = rest.split_once("AND") else {
        // "PBEWithHmacSHA256" (key factory / Mac): PBKDF2 with that PRF.
        return pbkdf2(p, rest, None, None);
    };
    let c = c.trim_end_matches("-OPENSSL").trim_end_matches("-BC");
    // Key size spelled in the name: "128BITAES-CBC", "40BITRC4", "2-KEYTRIPLEDES-CBC".
    let (bits, c) = match c.split_once("BIT") {
        Some((n, r)) if n.chars().all(|x| x.is_ascii_digit()) => (n.parse().unwrap_or(0), r),
        _ => match c.split_once("-KEY") {
            Some(("2", r)) => (128, r),
            Some(("3", r)) => (192, r),
            _ => (0, c),
        },
    };
    let (c, bits) = match c {
        c if c.starts_with("AES_") => (format!("{c}/CBC"), bits),
        c if c.starts_with("RC4_") => ("RC4".into(), c[4..].parse().unwrap_or(0)),
        c if c.starts_with("RC2_") => ("RC2/CBC".into(), c[4..].parse().unwrap_or(0)),
        c => {
            let (base, m) = c.split_once('-').unwrap_or((c, "CBC"));
            let base = if base == "TRIPLEDES" { "DESEDE" } else { base };
            let m = if base.starts_with("RC4") { "" } else { m };
            (
                if m.is_empty() {
                    base.to_owned()
                } else {
                    format!("{base}/{m}")
                },
                bits,
            )
        }
    };
    let kdf = if d.starts_with("HMAC") {
        "PBKDF2"
    } else if u.contains("-OPENSSL")
        || (d == "MD5" || d == "SHA1" || d == "MD2") && rest.ends_with("ANDDES")
        || rest.ends_with("ANDRC2")
    {
        "PBKDF1"
    } else {
        "PKCS12KDF"
    };
    worst([
        digest(p, &hmac_digest(d)),
        cipher(p, &c, bits, true, false),
        table(p, AlgClass::Kdf, lookup(AlgClass::Kdf, kdf), kdf),
    ])
}

// ---------------------------------------------------------------- MACs, KDFs

fn hmac(p: &Payload, alg: &str, key_len: i64) -> Decision {
    let d = hmac_digest(alg);
    let def = digest_def(&d);
    let mut ds = vec![
        table(p, AlgClass::Digest, def, &d),
        table(p, AlgClass::Mac, lookup(AlgClass::Mac, "HMAC"), "HMAC"),
    ];
    if key_len >= 0 {
        ds.push(from_verdict(
            p.eval_hmac(&HmacFacts {
                digest_bits: def.and_then(registry::digest_bits),
                key_len: Some(key_len as usize),
            }),
            &format!("HMAC-{}", def.map_or(d.as_str(), |x| x.canonical())),
            "hmac",
        ));
    }
    worst(ds)
}

/// PBKDF2 with `prf`. `iterations` / `salt_bytes` are known only at key derivation
/// (`SecretKeyFactory.generateSecret`), not when the factory is created.
fn pbkdf2(p: &Payload, prf: &str, iterations: Option<u64>, salt_bytes: Option<usize>) -> Decision {
    let d = hmac_digest(prf);
    let def = digest_def(&d);
    let mut ds = vec![
        table(p, AlgClass::Kdf, lookup(AlgClass::Kdf, "PBKDF2"), "PBKDF2"),
        table(p, AlgClass::Digest, def, &d),
    ];
    if iterations.is_some() {
        ds.push(from_verdict(
            p.eval_pbkdf2(&Pbkdf2Facts {
                iterations,
                salt_len: salt_bytes,
                digest_idx: def.map(|x| x.idx),
            }),
            "PBKDF2",
            "pbkdf2",
        ));
    }
    worst(ds)
}

fn mac_table(p: &Payload, n: &str) -> Decision {
    table(p, AlgClass::Mac, lookup(AlgClass::Mac, n), n)
}

/// Block ciphers BC turns into CBC-MACs (`DESMac`, `DESedeMac64`, `IDEAMac/CFB8`, `RC2Mac`).
const CBC_MAC_CIPHERS: &[&str] = &[
    "DESEDE", "DES", "IDEA", "RC2", "RC5", "SKIPJACK", "AESCCM", "AES",
];

fn mac_name(p: &Payload, alg: &str) -> Decision {
    let u = norm(alg);
    if is_oid(&u) {
        let f = find(&[AlgClass::Mac, AlgClass::Cipher, AlgClass::Digest], &u);
        return found(p, f, AlgClass::Mac, alg);
    }
    if u.starts_with("HMAC") || u.ends_with("/HMAC") || u.starts_with("OLDHMAC") {
        return hmac(p, alg, -1);
    }
    if let Some(d) = u.strip_prefix("PBEWITHHMAC") {
        return hmac(p, d, -1);
    }
    if let Some(d) = u.strip_prefix("SSLMAC") {
        return hmac(p, d, -1); // SSLv3 MAC, an HMAC precursor over the same digest
    }
    if let Some(c) = u
        .strip_suffix("GMAC")
        .map(|c| c.trim_end_matches('-'))
        .filter(|c| !c.is_empty())
    {
        return worst([
            mac_table(p, "GMAC"),
            cipher(p, &format!("{c}/GCM"), 0, false, false),
        ]);
    }
    if let Some(c) = u.strip_suffix("-CMAC").or_else(|| u.strip_suffix("CMAC")) {
        let c = if c.is_empty() { "AES" } else { c };
        return worst([
            mac_table(p, "CMAC"),
            cipher(p, &format!("{c}/CBC"), 0, false, false),
        ]);
    }
    if let Some(c) = u.strip_prefix("POLY1305-") {
        return worst([mac_table(p, "POLY1305"), cipher(p, c, 0, false, false)]);
    }
    if u.starts_with("ISO9797ALG3") || u.starts_with("DESWITHISO9797") {
        return cipher(p, "DES/CBC", 0, false, false);
    }
    for c in CBC_MAC_CIPHERS {
        if let Some(r) = u.strip_prefix(c)
            && r.starts_with("MAC")
        {
            let mode = if r.contains("CFB8") {
                "CFB8"
            } else if *c == "AESCCM" {
                "CCM"
            } else {
                "CBC"
            };
            let c = c.trim_end_matches("CCM");
            return cipher(p, &format!("{c}/{mode}"), 0, false, false);
        }
    }
    let n = if u.contains("GMAC") {
        "GMAC"
    } else if u.starts_with("POLY1305") {
        "POLY1305"
    } else if u.starts_with("SIPHASH") {
        "SIPHASH"
    } else if u.starts_with("KMAC128") || u.starts_with("KMAC-128") {
        "KMAC-128"
    } else if u.starts_with("KMAC256") || u.starts_with("KMAC-256") {
        "KMAC-256"
    } else if u.starts_with("BLAKE2BMAC") || u.starts_with("BLAKE2B-MAC") {
        "BLAKE2BMAC"
    } else if u.starts_with("BLAKE2SMAC") || u.starts_with("BLAKE2S-MAC") {
        "BLAKE2SMAC"
    } else {
        ""
    };
    table(p, AlgClass::Mac, lookup(AlgClass::Mac, n), alg)
}

/// `SecretKeyFactory` / `KDF` names that are key derivations.
fn kdf_name(p: &Payload, alg: &str) -> Option<Decision> {
    let u = norm(alg);
    if let Some(r) = u.strip_prefix("PBKDF2WITH") {
        // PBKDF2WithHmacSHA256; BC's PBKDF2WithASCII / With8BIT / WithUTF8 use HMAC-SHA1.
        return Some(if r.starts_with("HMAC") {
            pbkdf2(p, r, None, None)
        } else {
            pbkdf2(p, "SHA1", None, None)
        });
    }
    Some(match u.as_str() {
        "PBKDF2" => table(p, AlgClass::Kdf, lookup(AlgClass::Kdf, "PBKDF2"), "PBKDF2"),
        "PBKDF-OPENSSL" => worst([
            digest(p, "MD5"),
            table(p, AlgClass::Kdf, lookup(AlgClass::Kdf, "PBKDF1"), "PBKDF1"),
        ]),
        "ARGON2" => family(p, AlgClass::Kdf, "ARGON2", alg),
        o if o.starts_with("TLS1") && o.ends_with("KDF") || o.starts_with("SUNTLS") => {
            let d = o.split_once("WITH").map(|(_, r)| r.trim_end_matches("KDF"));
            let mut ds = vec![table(
                p,
                AlgClass::Kdf,
                lookup(AlgClass::Kdf, "TLS1-PRF"),
                "TLS1-PRF",
            )];
            if let Some(d) = d {
                ds.push(digest(p, d));
            }
            worst(ds)
        }
        o => {
            let (c, d) = find(&[AlgClass::Kdf], o)?;
            table(p, c, Some(d), alg)
        }
    })
}

// ---------------------------------------------------------------- asymmetric

/// A signature key family as Java / BC spell it → registry signature name.
fn sig_key(k: &str) -> &str {
    let k = k
        .strip_prefix("PLAIN-")
        .or_else(|| k.strip_prefix("CVC-"))
        .unwrap_or(k);
    match k {
        "RSA" | "RSASSA-PSS" | "RSA-PSS" | "RSAPSS" | "RAWRSASSA-PSS" | "RSAENCRYPTION" => "RSA",
        "ECDSA" | "ECDDSA" | "EC" => "ECDSA",
        "DSA" | "DDSA" | "DETDSA" => "DSA",
        "EDDSA" => "ED25519",
        o => o,
    }
}

/// A composite / hybrid name (`MLDSA65-ECDSA-P256-SHA512`, `MLKEM768-X25519-SHA3-256`,
/// `X-WING`): every component the registry knows, combined (strictest wins).
fn composite(p: &Payload, u: &str, class: AlgClass) -> Option<Decision> {
    let u = u.strip_suffix("-PREHASH").unwrap_or(u);
    let u = if u == "X-WING" {
        "MLKEM768-X25519-SHA3-256"
    } else {
        u
    };
    let (head, rest) = u.split_once('-')?;
    let pq = match head {
        "MLDSA44" | "MLDSA65" | "MLDSA87" => format!("ML-DSA-{}", &head[5..]),
        "MLKEM512" | "MLKEM768" | "MLKEM1024" => format!("ML-KEM-{}", &head[5..]),
        _ => return None,
    };
    let pq_class = match class {
        AlgClass::Keymgmt => AlgClass::Keymgmt,
        _ if pq.starts_with("ML-KEM") => AlgClass::Kem,
        _ => AlgClass::Signature,
    };
    let mut ds = vec![table(p, pq_class, lookup(pq_class, &pq), &pq)];
    let toks: Vec<&str> = rest.split('-').collect();
    for (i, t) in toks.iter().enumerate() {
        let not_keygen = class != AlgClass::Keymgmt;
        match *t {
            "ECDSA" => ds.push(if not_keygen {
                table(
                    p,
                    AlgClass::Signature,
                    lookup(AlgClass::Signature, "ECDSA"),
                    "ECDSA",
                )
            } else {
                keypair(p, "EC")
            }),
            "ECDH" => ds.push(if not_keygen {
                table(
                    p,
                    AlgClass::KeyExch,
                    lookup(AlgClass::KeyExch, "ECDH"),
                    "ECDH",
                )
            } else {
                keypair(p, "EC")
            }),
            "ED25519" | "ED448" | "X25519" | "X448" => {
                let c = match (class, *t) {
                    (AlgClass::Keymgmt, _) => AlgClass::Keymgmt,
                    (_, "X25519" | "X448") => AlgClass::KeyExch,
                    _ => AlgClass::Signature,
                };
                ds.push(table(p, c, lookup(c, t), t));
            }
            t if t.starts_with("RSA") => {
                let bits: i64 = t[3..].parse().unwrap_or(0);
                if bits > 0 {
                    let purpose = match class {
                        AlgClass::Keymgmt => "KEYGEN",
                        AlgClass::Signature => "SIGNING",
                        _ => "ENCRYPTION",
                    };
                    ds.push(rsa(
                        p,
                        &Query {
                            op: Op::Rsa,
                            alg: "RSA",
                            a: bits,
                            b: -1,
                            detail: purpose,
                        },
                        bits,
                    ));
                } else {
                    let c = match class {
                        AlgClass::Keymgmt => AlgClass::Keymgmt,
                        AlgClass::Signature => AlgClass::Signature,
                        _ => AlgClass::AsymCipher,
                    };
                    ds.push(table(p, c, lookup(c, "RSA"), "RSA"));
                }
            }
            t if t.starts_with('P') || t.starts_with("BRAINPOOL") => {
                if let Some(c) = curve_name(
                    t.trim_start_matches('P')
                        .parse::<u32>()
                        .map_or(t.to_owned(), |n| format!("P-{n}"))
                        .as_str(),
                ) {
                    let purpose = if class == AlgClass::Keymgmt {
                        "KEYGEN"
                    } else if rest.contains("ECDH") {
                        "AGREEMENT"
                    } else {
                        "SIGNING"
                    };
                    ds.push(ec(p, c, purpose, None));
                }
            }
            _ if i + 1 == toks.len() && class != AlgClass::Keymgmt => {
                // trailing digest: SHA256, SHA512, SHAKE256, SHA3-256 (split on '-')
                let d = if i > 0 && toks[i - 1] == "SHA3" {
                    format!("SHA3-{t}")
                } else {
                    (*t).to_owned()
                };
                ds.push(digest(p, &d));
            }
            _ => {}
        }
    }
    Some(worst(ds))
}

fn signature(p: &Payload, alg: &str) -> Decision {
    let u = norm(alg);
    if is_oid(&u) {
        return found(
            p,
            find(&[AlgClass::Signature], &u),
            AlgClass::Signature,
            alg,
        );
    }
    let u = u
        .strip_suffix("-EXTERNAL-HASH")
        .map(str::to_owned)
        .unwrap_or(u);
    if let Some(d) = composite(p, &u, AlgClass::Signature) {
        return d;
    }
    // "ML-DSA-44-WITH-SHA512", "SLH-DSA-SHA2-128F-WITH-SHA256": pre-hash variants.
    if let Some((k, d)) = u.split_once("-WITH-") {
        return worst([signature(p, k), digest(p, d)]);
    }
    if let Some(n) = pq_family(&u) {
        return family(p, AlgClass::Signature, n, alg);
    }
    if let Some((d, k)) = u.split_once("WITH") {
        // SHA256withECDSAinP1363Format, SHA256withRSA/PSS, SHA256withRSAandMGF1, RIPEMD160withRSA/X9.31
        let k = k.split('/').next().unwrap_or(k);
        let k = k.split("INP1363").next().unwrap_or(k);
        let k = k.split("AND").next().unwrap_or(k);
        let key = sig_key(k);
        let base = table(
            p,
            AlgClass::Signature,
            lookup(AlgClass::Signature, key),
            alg,
        );
        if d == "NONE" {
            return base;
        }
        let ddef = digest_def(&hmac_digest(d));
        // OpenSSL signs with the key's signature algorithm over the digest; the combined name
        // (`RSA-SHA2-256`) decides when the registry has one, the key algorithm otherwise.
        let combined = ddef.and_then(|dd| {
            dd.names
                .iter()
                .find_map(|n| lookup(AlgClass::Signature, &format!("{key}-{n}")))
        });
        let sig = match combined {
            Some(s) => table(p, AlgClass::Signature, Some(s), alg),
            None => base,
        };
        return worst([table(p, AlgClass::Digest, ddef, d), sig]);
    }
    let n = match u.as_str() {
        "EDDSA" | "ED25519" => "ED25519",
        o => sig_key(o),
    };
    table(p, AlgClass::Signature, lookup(AlgClass::Signature, n), alg)
}

/// Post-quantum names without a parameter set (decided by the key): registry prefix.
fn pq_family(u: &str) -> Option<&'static str> {
    Some(match u {
        "ML-DSA"
        | "MLDSA"
        | "HASH-ML-DSA"
        | "ML-DSA-CALCULATE-MU"
        | "ML-DSA-EXTERNAL-MU"
        | "HASH-ML-DSA-EXTERNAL-HASH" => "ML-DSA-",
        "SLH-DSA" | "HASH-SLH-DSA" => "SLH-DSA-",
        "ML-KEM" | "MLKEM" => "ML-KEM-",
        _ => return None,
    })
}

fn keypair_name(u: &str) -> &str {
    match u {
        "ECDSA" | "ECDH" | "ECDHC" | "ECMQV" | "ECIES" => "EC",
        "DIFFIEHELLMAN" | "DHB" => "DH",
        "EDDSA" => "ED25519",
        "XDH" => "X25519",
        "RSASSA-PSS" => "RSA-PSS",
        o => o,
    }
}

fn keypair(p: &Payload, alg: &str) -> Decision {
    let u = norm(alg);
    if is_oid(&u) {
        return found(p, find(&[AlgClass::Keymgmt], &u), AlgClass::Keymgmt, alg);
    }
    if let Some(d) = composite(p, &u, AlgClass::Keymgmt) {
        return d;
    }
    let u = u.split_once("-WITH-").map_or(u.as_str(), |(k, _)| k);
    let u = u.split_once("WITH").map_or(u, |(k, _)| k); // ECDHWITHSHA1KDF
    if let Some(n) = pq_family(u) {
        return family(p, AlgClass::Keymgmt, n, alg);
    }
    table(
        p,
        AlgClass::Keymgmt,
        lookup(AlgClass::Keymgmt, keypair_name(u)),
        alg,
    )
}

fn agreement_name(u: &str) -> &str {
    match u {
        "DIFFIEHELLMAN" | "DH" | "DHB" | "DHU" | "MQV" => "DH",
        "XDH" | "X25519U" => "X25519",
        "X448U" => "X448",
        "ECDH" | "ECDHC" | "ECCDH" | "ECCDHU" | "ECMQV" | "ECDHU" | "ECKAEG" => "ECDH",
        o => o,
    }
}

/// `ECDH`, `X25519`, and BC's `ECDHwithSHA256KDF` / `DHUwithSHA1CKDF` / `XDHwithSHA256HKDF`.
fn key_agreement(p: &Payload, alg: &str) -> Decision {
    let u = norm(alg);
    if is_oid(&u) {
        return found(
            p,
            find(&[AlgClass::KeyExch, AlgClass::Kdf], &u),
            AlgClass::KeyExch,
            alg,
        );
    }
    let (k, kdf) = u
        .split_once("WITH")
        .map_or((u.as_str(), None), |(k, r)| (k, Some(r)));
    let n = agreement_name(k);
    let mut ds = vec![table(
        p,
        AlgClass::KeyExch,
        lookup(AlgClass::KeyExch, n),
        alg,
    )];
    if let Some(r) = kdf {
        // KDF = X9.63, CKDF = SP 800-56 concatenation (single-step), HKDF.
        let (d, kdf) = if r == "RFC2631KDF" {
            ("SHA1", "X942KDF-ASN1")
        } else if let Some(d) = r.strip_suffix("CKDF") {
            (d, "SSKDF")
        } else if let Some(d) = r.strip_suffix("HKDF") {
            (d, "HKDF")
        } else {
            (r.strip_suffix("KDF").unwrap_or(r), "X963KDF")
        };
        ds.push(digest(p, d));
        ds.push(table(p, AlgClass::Kdf, lookup(AlgClass::Kdf, kdf), kdf));
    }
    worst(ds)
}

fn kem(p: &Payload, alg: &str) -> Decision {
    let u = norm(alg);
    if is_oid(&u) {
        return found(p, find(&[AlgClass::Kem], &u), AlgClass::Kem, alg);
    }
    if let Some(d) = composite(p, &u, AlgClass::Kem) {
        return d;
    }
    if let Some(n) = pq_family(&u) {
        return family(p, AlgClass::Kem, n, alg);
    }
    let n = match u.as_str() {
        // RFC 9180 DHKEM: the curve comes with the key (P-256/384/521, X25519, X448).
        "DHKEM" => {
            let ds = ["EC", "X25519", "X448"]
                .map(|n| table(p, AlgClass::Kem, lookup(AlgClass::Kem, n), alg));
            return ds
                .into_iter()
                .min_by_key(|d| rank(d.mode))
                .unwrap_or_else(Decision::allow);
        }
        "RSA-KTS-KEM-KWS" | "RSAKEM" => "RSA",
        o => o,
    };
    table(p, AlgClass::Kem, lookup(AlgClass::Kem, n), alg)
}

/// ECIES / DHIES / XIES: key agreement + KDF digest (+ symmetric cipher).
/// `ECIESwithSHA256andAES-CBC`, `DHIESwithAES-CBC`, `ECIES` (SHA-1, stream XOR).
fn ies(p: &Payload, u: &str) -> Decision {
    let (k, rest) = u.split_once("WITH").map_or((u, ""), |(k, r)| (k, r));
    let kx = match k {
        "ECIES" => "ECDH",
        "XIES" => "X25519",
        _ => "DH",
    };
    let (d, c) = match rest.split_once("AND") {
        Some((d, c)) => (d, Some(c)),
        None if rest.starts_with("SHA") => (rest, None),
        None => ("SHA1", (!rest.is_empty()).then_some(rest)),
    };
    let mut ds = vec![
        table(p, AlgClass::KeyExch, lookup(AlgClass::KeyExch, kx), kx),
        digest(p, if d.is_empty() { "SHA1" } else { d }),
        table(
            p,
            AlgClass::Kdf,
            lookup(AlgClass::Kdf, "X963KDF"),
            "X963KDF",
        ),
    ];
    if let Some(c) = c {
        ds.push(cipher(p, &c.replacen('-', "/", 1), 0, false, false));
    }
    worst(ds)
}

fn rsa_op(purpose: &str) -> Option<RsaOp> {
    Some(match purpose {
        "KEYGEN" => RsaOp::Keygen,
        "SIGNING" => RsaOp::Sign,
        "VERIFYING" => RsaOp::Verify,
        "ENCRYPTION" | "DECRYPTION" | "WRAP" | "UNWRAP" => RsaOp::AsymCipher,
        _ => return None,
    })
}

fn rsa_rule_name(op: RsaOp) -> &'static str {
    match op {
        RsaOp::Keygen => "rsa.keygen",
        RsaOp::Sign => "rsa.sign",
        RsaOp::Verify => "rsa.verify",
        RsaOp::AsymCipher => "rsa.asym_cipher",
    }
}

fn padding(pad: Option<&str>) -> Option<u8> {
    use lexcipher_format::model::padding as pd;
    Some(match pad?.to_ascii_uppercase().as_str() {
        "PSS" => pd::PSS,
        "PKCS1" => pd::PKCS1,
        "OAEP" => pd::OAEP,
        "NONE" => pd::NONE,
        "X931" => pd::X931,
        _ => return None,
    })
}

fn rsa(p: &Payload, q: &Query, bits: i64) -> Decision {
    let Some(op) = rsa_op(q.purpose()) else {
        return Decision::allow();
    };
    let facts = RsaFacts {
        bits: bits.clamp(0, u32::MAX.into()) as u32,
        e: (q.b > 0).then_some(q.b as u64),
        padding: padding(q.kv("pad")),
        digest_idx: q.kv("md").and_then(digest_def).map(|d| d.idx),
    };
    let rule = from_verdict(
        p.eval_rsa(op, &facts),
        &format!("RSA-{bits}"),
        rsa_rule_name(op),
    );
    let tbl = match op {
        RsaOp::Keygen => table(
            p,
            AlgClass::Keymgmt,
            lookup(AlgClass::Keymgmt, "RSA"),
            "RSA",
        ),
        RsaOp::Sign | RsaOp::Verify => table(
            p,
            AlgClass::Signature,
            lookup(AlgClass::Signature, "RSA"),
            "RSA",
        ),
        RsaOp::AsymCipher => table(
            p,
            AlgClass::AsymCipher,
            lookup(AlgClass::AsymCipher, "RSA"),
            "RSA",
        ),
    };
    worst([tbl, rule])
}

/// Named curves by OID, by group order and by the names Java / BC use.
const CURVES: &[(&str, &str, &str, &[&str])] = &[
    (
        "P-224",
        "1.3.132.0.33",
        "ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d",
        &["secp224r1", "nistp224"],
    ),
    (
        "P-256",
        "1.2.840.10045.3.1.7",
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        &["secp256r1", "prime256v1", "nistp256"],
    ),
    (
        "P-384",
        "1.3.132.0.34",
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        &["secp384r1", "nistp384"],
    ),
    (
        "P-521",
        "1.3.132.0.35",
        "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
        &["secp521r1", "nistp521"],
    ),
    (
        "secp256k1",
        "1.3.132.0.10",
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        &[],
    ),
    (
        "brainpoolP256r1",
        "1.3.36.3.3.2.8.1.1.7",
        "a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7",
        &[],
    ),
    (
        "brainpoolP384r1",
        "1.3.36.3.3.2.8.1.1.11",
        "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565",
        &[],
    ),
    (
        "brainpoolP512r1",
        "1.3.36.3.3.2.8.1.1.13",
        "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330870553e5c414ca92619418661197fac10471db1d381085ddaddb58796829ca90069",
        &[],
    ),
];

/// `oid:<oid>`, `n:<order hex>` or a curve name → registry curve name.
pub fn curve_name(id: &str) -> Option<&'static str> {
    let id = id.trim();
    if let Some(oid) = id.strip_prefix("oid:") {
        return CURVES
            .iter()
            .find(|c| c.1 == oid)
            .map(|c| c.0)
            .or_else(|| lookup(AlgClass::Curve, oid).map(|d| d.canonical()));
    }
    if let Some(n) = id.strip_prefix("n:") {
        let n = n.trim_start_matches('0').to_ascii_lowercase();
        return CURVES.iter().find(|c| c.2 == n).map(|c| c.0);
    }
    CURVES
        .iter()
        .find(|c| {
            c.0.eq_ignore_ascii_case(id)
                || c.1 == id
                || c.3.iter().any(|a| a.eq_ignore_ascii_case(id))
        })
        .map(|c| c.0)
        .or_else(|| lookup(AlgClass::Curve, id).map(|d| d.canonical()))
}

/// `md=` of a signature query → the digest's registry index for an EC rule. `None`: no
/// digest (raw / pre-hashed ECDSA, keygen, key agreement). A name the registry does not
/// know → `Some(0)`, which is never in an allow-set (fails closed when `digests` is set).
fn ec_digest(md: Option<&str>) -> Option<u8> {
    let md = md?.trim();
    if md.is_empty() || md.eq_ignore_ascii_case("NONE") {
        return None;
    }
    Some(digest_def(md).map_or(0, |d| d.idx))
}

fn ec(p: &Payload, curve: &str, purpose: &str, md: Option<&str>) -> Decision {
    let (op, rule, tbl) = match purpose {
        "KEYGEN" => (
            EcOp::Keygen,
            "ec.keygen",
            table(p, AlgClass::Keymgmt, lookup(AlgClass::Keymgmt, "EC"), "EC"),
        ),
        "SIGNING" => (
            EcOp::Sign,
            "ec.sign",
            table(
                p,
                AlgClass::Signature,
                lookup(AlgClass::Signature, "ECDSA"),
                "ECDSA",
            ),
        ),
        "VERIFYING" => (
            EcOp::Verify,
            "ec.verify",
            table(
                p,
                AlgClass::Signature,
                lookup(AlgClass::Signature, "ECDSA"),
                "ECDSA",
            ),
        ),
        _ => (
            EcOp::KeyExch,
            "ec.keyexch",
            table(
                p,
                AlgClass::KeyExch,
                lookup(AlgClass::KeyExch, "ECDH"),
                "ECDH",
            ),
        ),
    };
    let name = curve_name(curve);
    let facts = EcFacts {
        curve_idx: name.and_then(|n| lookup(AlgClass::Curve, n)).map(|d| d.idx),
        digest_idx: match op {
            EcOp::Sign | EcOp::Verify => ec_digest(md),
            EcOp::Keygen | EcOp::KeyExch => None,
        },
    };
    worst([
        tbl,
        from_verdict(p.eval_ec(op, &facts), name.unwrap_or(curve), rule),
    ])
}

/// Finite-field DH key size (`dh.keygen` / `dh.keyexch`) on top of the DH table entry.
/// `bits = 0` (no parameters) is below any minimum.
pub fn dh(p: &Payload, bits: i64, purpose: &str) -> Decision {
    let (op, rule, tbl) = if purpose == "KEYGEN" {
        (
            DhOp::Keygen,
            "dh.keygen",
            table(p, AlgClass::Keymgmt, lookup(AlgClass::Keymgmt, "DH"), "DH"),
        )
    } else {
        (
            DhOp::KeyExch,
            "dh.keyexch",
            table(p, AlgClass::KeyExch, lookup(AlgClass::KeyExch, "DH"), "DH"),
        )
    };
    let bits = bits.clamp(0, u32::MAX.into()) as u32;
    worst([
        tbl,
        from_verdict(p.eval_dh(op, bits), &format!("DH-{bits}"), rule),
    ])
}

// ---------------------------------------------------------------- X.509 chains

/// Signature algorithms with no separate digest: governed by the signature tables, not by
/// `x509.chain_signature` (same list as lexcipher-guard). Anything else without a known
/// digest fails closed.
fn digestless(sigalg: &str) -> bool {
    let u = norm(sigalg);
    let canon = lookup(AlgClass::Signature, sigalg)
        .map(|d| d.canonical().to_ascii_uppercase())
        .unwrap_or_default();
    let is = |n: &str| u == n || canon == n;
    is("ED25519")
        || is("ED448")
        || u.starts_with("ML-DSA-")
        || canon.starts_with("ML-DSA-")
        || u.starts_with("SLH-DSA-")
        || canon.starts_with("SLH-DSA-")
}

/// The digest of a certificate signature: `md=` (RSASSA-PSS parameters), else the part
/// before `with` (`SHA384withECDSA`, `SHA3-256withRSA`), else the registry name of the
/// signature (`RSA-SHA2-384`, `ECDSA-SHA3-256`): `getSigAlgName()` is the OID when the JDK
/// has no name for it (`1.2.840.10045.4.3.3`).
fn x509_digest(sigalg: &str, md: Option<&str>) -> Option<&'static AlgDef> {
    if let Some(m) = md.map(str::trim).filter(|m| !m.is_empty()) {
        return digest_def(m);
    }
    if let Some(i) = sigalg.to_ascii_uppercase().find("WITH") {
        return digest_def(&sigalg[..i]);
    }
    let canon = lookup(AlgClass::Signature, sigalg)?.canonical();
    let (_, digest) = canon.split_once('-')?;
    digest_def(digest)
}

/// One certificate of a validated chain (the trust anchor is never asked).
fn x509(p: &Payload, q: &Query) -> Decision {
    if digestless(q.alg) {
        return Decision::allow();
    }
    let def = x509_digest(q.alg, q.kv("md"));
    let shown = def.map_or_else(|| q.alg.to_string(), |d| d.canonical().to_string());
    from_verdict(
        p.eval_x509_chain(def.map(|d| d.idx)),
        &shown,
        "x509.chain_signature",
    )
}

// ---------------------------------------------------------------- Bouncy Castle

/// BC cipher engine service names (from `CryptoServicesRegistrar` reports).
const BC_CIPHERS: &[&str] = &[
    "AES",
    "ARC4",
    "RC4",
    "ARIA",
    "BLOWFISH",
    "CAMELLIA",
    "CAST5",
    "CAST6",
    "CHACHA",
    "CHACHA7539",
    "DES",
    "DESEDE",
    "GOST28147",
    "GRAINV1",
    "GRAIN128",
    "GRAIN-128",
    "GRAIN V1",
    "HC128",
    "HC256",
    "HC-128",
    "HC-256",
    "IDEA",
    "LEA",
    "NOEKEON",
    "RC2",
    "RC5",
    "RC5-32",
    "RC5-64",
    "RC6",
    "RIJNDAEL",
    "SALSA20",
    "SEED",
    "SERPENT",
    "SHACAL2",
    "SKIPJACK",
    "SM4",
    "TEA",
    "TWOFISH",
    "THREEFISH",
    "THREEFISH-256",
    "THREEFISH-512",
    "THREEFISH-1024",
    "VMPC",
    "VMPC-KSA3",
    "XTEA",
    "XSALSA20",
    "XCHACHA20",
    "DSTU7624",
    "GOST3412_2015",
    "ZUC-128",
    "ZUC-256",
    "ASCON-AEAD128",
    "CHACHA12",
    "CHACHA20",
    "TNEPRES",
    "ISAAC",
];

fn bc(p: &Payload, q: &Query) -> Decision {
    let svc = q.alg;
    let u = norm(svc);
    let purpose = q.purpose();
    let num = |k: &str| q.kv(k).and_then(|v| v.parse::<i64>().ok());
    if let Some(base) = u.strip_suffix("KEYGEN") {
        return match base {
            // Sizes and curves are checked on the generated key pair: BC's JCA generators run a
            // default (RSA-2048) init in their constructor, before the application's own init.
            "RSA" | "EC" => Decision::allow(),
            // Symmetric key generation: the key is checked where it is used (engine init).
            "SYM" | "DES" | "DESEDE" => Decision::allow(),
            "DHBASIC" | "DH" => keypair(p, "DH"),
            b => match q.kv("param") {
                Some(param) if b.starts_with("ML-") || b.starts_with("SLH-") => keypair(p, param),
                _ => keypair(p, b),
            },
        };
    }
    match u.as_str() {
        "RSA" => match num("rsa") {
            Some(bits) => rsa(p, q, bits),
            None => Decision::allow(),
        },
        "ECDSA" | "ECDH" | "ECDHC" | "ECMQV" | "ECCDH" => {
            let curve = q.kv("curve").unwrap_or("");
            let purpose = if u == "ECDSA" { purpose } else { "AGREEMENT" };
            ec(p, curve, purpose, None)
        }
        "X25519" | "X448" | "DHB" | "DH" | "DHU" | "MQV" => key_agreement(p, svc),
        "ED25519" | "ED448" | "DSA" | "SM2" => {
            table(p, AlgClass::Signature, lookup(AlgClass::Signature, &u), svc)
        }
        "ML-DSA" | "SLH-DSA" | "HASHML-DSA" | "HASHSLH-DSA" => match q.kv("param") {
            Some(n) => signature(p, n),
            None => family(
                p,
                AlgClass::Signature,
                if u.contains("SLH") {
                    "SLH-DSA-"
                } else {
                    "ML-DSA-"
                },
                svc,
            ),
        },
        "ML-KEM" => match q.kv("param") {
            Some(n) => kem(p, n),
            None => family(p, AlgClass::Kem, "ML-KEM-", svc),
        },
        _ if digest_def(svc).is_some() => digest(p, svc),
        _ if BC_CIPHERS.contains(&u.as_str()) => {
            let bits = num("key").map_or(0, |k| k * 8);
            cipher(p, svc, bits, false, q.flag("aead"))
        }
        _ if u.ends_with("MAC") || u.contains("-MAC") => mac_name(p, svc),
        // An unregistered digest (Tiger, GOST R 34.11, Skein, BLAKE3, Ascon-Hash, ...) is
        // reported with purpose ANY and no parameters.
        _ if purpose == "ANY" || purpose == "PRF" => table(p, AlgClass::Digest, None, svc),
        _ => unknown(p, svc),
    }
}

fn bc_primitive(p: &Payload, q: &Query) -> Decision {
    match q.purpose() {
        "digest" => digest(p, q.alg),
        "cipher" => cipher(p, q.alg, q.a, false, q.flag("aead")),
        "mac" => mac_name(p, q.alg),
        _ => Decision::allow(),
    }
}

// ---------------------------------------------------------------- JCA

/// A JCA service request (`detail` = service type). Aliases (including OIDs) are resolved to
/// the provider's own service name by the agent before they get here.
fn jca(p: &Payload, typ: &str, alg: &str) -> Decision {
    let u = norm(alg);
    let is_pq_kem = u.starts_with("ML-KEM") || u.starts_with("MLKEM") || u == "X-WING";
    match typ {
        "MessageDigest" => digest(p, alg),
        "Cipher"
            if u.starts_with("PBEWITH")
                || u.starts_with("BROKENPBE")
                || u.starts_with("OLDPBE") =>
        {
            pbe(p, alg)
        }
        "Cipher" if u == "RSA" || u.starts_with("RSA/") => table(
            p,
            AlgClass::AsymCipher,
            lookup(AlgClass::AsymCipher, "RSA"),
            "RSA",
        ),
        "Cipher" | "KeyGenerator" if is_pq_kem => kem(p, alg),
        "Cipher" if u == "SM2" || u.starts_with("SM2WITH") => {
            let mut ds = vec![table(
                p,
                AlgClass::AsymCipher,
                lookup(AlgClass::AsymCipher, "SM2"),
                "SM2",
            )];
            if let Some(d) = u.strip_prefix("SM2WITH") {
                ds.push(digest(p, d));
            }
            worst(ds)
        }
        "Cipher"
            if ["ECIES", "DHIES", "XIES", "IES"]
                .iter()
                .any(|x| u == *x || u.starts_with(&format!("{x}WITH"))) =>
        {
            ies(p, &u)
        }
        "Cipher" if u == "RSA-KTS-KEM-KWS" => kem(p, alg),
        "Cipher" => cipher(p, alg, 0, false, false),
        "Signature" => signature(p, alg),
        "Mac" => mac_name(p, alg),
        "KeyPairGenerator" => keypair(p, alg),
        "KeyAgreement" => key_agreement(p, alg),
        "KEM" => kem(p, alg),
        "KDF" => kdf_name(p, alg).unwrap_or_else(|| table(p, AlgClass::Kdf, None, alg)),
        "SecretKeyFactory" | "KeyGenerator" if u.starts_with("PBEWITH") => pbe(p, alg),
        "SecretKeyFactory" | "KeyGenerator" if u.starts_with("HMAC") => hmac(p, alg, -1),
        "SecretKeyFactory" | "KeyGenerator" => {
            if let Some(d) = kdf_name(p, alg) {
                return d;
            }
            let mac = u.ends_with("-GMAC")
                || u.ends_with("CMAC")
                || u.starts_with("POLY1305")
                || u.starts_with("SIPHASH")
                || u.starts_with("KMAC")
                || u.contains("-MAC-");
            if mac {
                return mac_name(p, alg);
            }
            if is_oid(&u) {
                let f = find(
                    &[
                        AlgClass::Cipher,
                        AlgClass::Skeymgmt,
                        AlgClass::Mac,
                        AlgClass::Kdf,
                    ],
                    &u,
                );
                return found(p, f, AlgClass::Cipher, alg);
            }
            cipher(p, alg, 0, false, false)
        }
        _ => Decision::allow(),
    }
}

/// Rule name shown when a `SecureRandom` refusal is reported only (the agent's default until
/// `-Dlexcipher.securerandom=enforce`).
const RAND_AUDIT_ONLY: &str = "table; refused with -Dlexcipher.securerandom=enforce";

/// A `SecureRandom` service, decided by the policy's `rand` table. The agent resolves `DRBG`
/// to the configured mechanism (`securerandom.drbg.config`) before asking; an unresolved
/// `DRBG` is the JDK default, Hash_DRBG. With `audit_only`, a refusal is reported as audit.
pub fn secure_random(p: &Payload, alg: &str, audit_only: bool) -> Decision {
    let reg = match norm(alg).replace('_', "-").as_str() {
        "DRBG" | "HASH-DRBG" => Some("HASH-DRBG"),
        "HMAC-DRBG" => Some("HMAC-DRBG"),
        "CTR-DRBG" => Some("CTR-DRBG"),
        // The operating system's generator (/dev/urandom, BCryptGenRandom), read directly.
        "NATIVEPRNG" | "NATIVEPRNGBLOCKING" | "NATIVEPRNGNONBLOCKING" | "WINDOWS-PRNG" => {
            Some("SEED-SRC")
        }
        // Bouncy Castle's SecureRandom services: SP 800-90A Hash DRBGs.
        "DEFAULT" | "NONCEANDIV" => Some("HASH-DRBG"),
        // SHA1PRNG (not an SP 800-90A DRBG), PKCS11, others: the class default.
        _ => None,
    };
    let mut d = table(
        p,
        AlgClass::Rand,
        reg.and_then(|r| lookup(AlgClass::Rand, r)),
        alg,
    );
    if reg.is_some() && !d.alg.eq_ignore_ascii_case(alg) {
        d.alg = format!("{alg} ({})", d.alg);
    }
    if audit_only && d.mode == Mode::Deny {
        d.mode = Mode::Audit;
        d.rule = RAND_AUDIT_ONLY;
    }
    d
}

fn tls_protocol(p: &Payload, proto: &str) -> Decision {
    let min = p.tls.min_protocol;
    let v = match proto.to_ascii_uppercase().as_str() {
        "SSL" | "SSLV2" | "SSLV3" => 0,
        "TLSV1" | "TLSV1.0" => 10,
        "TLSV1.1" => 11,
        "TLSV1.2" | "DTLSV1.2" => 12,
        "TLSV1.3" | "DTLSV1.3" => 13,
        _ => return Decision::allow(), // "TLS", "Default", "DTLS": the version is negotiated
    };
    let mode = lexcipher_format::RuleMode::from_u8(p.tls.mode)
        .unwrap_or(lexcipher_format::RuleMode::Enforce);
    let v = if min != 0 && v < min {
        Some(Violation {
            kind: lexcipher_format::ViolationKind::KeyTooSmall,
            observed: v.into(),
            required: min.into(),
        })
    } else {
        None
    };
    let verdict = match (mode, v) {
        (_, None) | (lexcipher_format::RuleMode::Off, _) => Verdict::Allow,
        (lexcipher_format::RuleMode::Audit, Some(v)) => Verdict::Audit(v),
        (lexcipher_format::RuleMode::Enforce, Some(v)) => Verdict::Deny(v),
    };
    from_verdict(verdict, proto, "tls.min_protocol")
}

/// Evaluate a TLS / JSSE cipher suite (`TLS_AES_256_GCM_SHA384`,
/// `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, `TLS_RSA_WITH_RC4_128_SHA`, ...).
fn tls_cipher(p: &Payload, suite: &str) -> Decision {
    let u = norm(suite);
    if matches!(
        u.as_str(),
        "TLS_EMPTY_RENEGOTIATION_INFO_SCSV" | "TLS_FALLBACK_SCSV"
    ) {
        return Decision::allow();
    }
    let Some(rest) = u.strip_prefix("TLS_").or_else(|| u.strip_prefix("SSL_")) else {
        return unknown(p, suite);
    };
    let (kex, enc_mac) = rest.split_once("_WITH_").unwrap_or(("", rest));
    let mut ds = Vec::new();
    if !kex.is_empty() {
        for tok in kex.split('_') {
            match tok {
                "ECDHE" | "ECDH" => {
                    ds.push(table(
                        p,
                        AlgClass::KeyExch,
                        lookup(AlgClass::KeyExch, "ECDH"),
                        "ECDH",
                    ));
                }
                "DHE" | "DH" => {
                    ds.push(table(
                        p,
                        AlgClass::KeyExch,
                        lookup(AlgClass::KeyExch, "DH"),
                        "DH",
                    ));
                }
                "ECDSA" => {
                    ds.push(table(
                        p,
                        AlgClass::Signature,
                        lookup(AlgClass::Signature, "ECDSA"),
                        "ECDSA",
                    ));
                }
                "DSS" => {
                    ds.push(table(
                        p,
                        AlgClass::Signature,
                        lookup(AlgClass::Signature, "DSA"),
                        "DSA",
                    ));
                }
                "RSA" => {
                    let c = if kex == "RSA" {
                        AlgClass::AsymCipher
                    } else {
                        AlgClass::Signature
                    };
                    ds.push(table(p, c, lookup(c, "RSA"), "RSA"));
                }
                _ => {}
            }
        }
    }
    let Some((c_part, mac_part)) = enc_mac.rsplit_once('_') else {
        return table(p, AlgClass::Cipher, None, suite);
    };
    let mac_digest = match mac_part {
        "SHA" => "SHA1",
        o => o,
    };
    ds.push(digest(p, mac_digest));

    let c_norm = c_part.strip_suffix("_8").unwrap_or(c_part);
    let mut is_aead = false;
    let c_dec = match c_norm {
        "CHACHA20_POLY1305" => {
            is_aead = true;
            cipher(p, "ChaCha20-Poly1305", 256, false, true)
        }
        "3DES_EDE_CBC" => cipher(p, "DESede/CBC", 192, false, false),
        "DES_CBC" => cipher(p, "DES/CBC", 0, false, false),
        "DES40_CBC" => cipher(p, "DES/CBC", 40, false, false),
        "RC4_128" => cipher(p, "RC4", 128, false, false),
        "RC4_40" => cipher(p, "RC4", 40, false, false),
        "RC2_CBC_40" => cipher(p, "RC2/CBC", 40, false, false),
        "IDEA_CBC" => cipher(p, "IDEA/CBC", 0, false, false),
        "NULL" => cipher(p, "NULL", 0, false, false),
        _ => {
            let mut toks = c_norm.split('_');
            match (toks.next(), toks.next(), toks.next(), toks.next()) {
                (Some(fam), Some(bits_s), Some(mode), None)
                    if bits_s.chars().all(|c| c.is_ascii_digit()) =>
                {
                    let bits: i64 = bits_s.parse().unwrap_or(0);
                    is_aead = matches!(mode, "GCM" | "CCM");
                    cipher(p, &format!("{fam}/{mode}"), bits, false, is_aead)
                }
                _ => table(p, AlgClass::Cipher, None, suite),
            }
        }
    };
    ds.push(c_dec);
    if !is_aead {
        ds.push(mac_table(p, "HMAC"));
    }
    worst(ds)
}

/// The decision for one query.
pub fn decide(p: &Payload, q: &Query) -> Decision {
    match q.op {
        Op::Digest => digest(p, q.alg),
        Op::Cipher => cipher(p, q.alg, q.a, q.flag("init"), q.flag("aead")),
        Op::Hmac => hmac(p, q.alg, q.a),
        Op::Pbkdf2 => pbkdf2(p, q.alg, u64::try_from(q.a).ok(), usize::try_from(q.b).ok()),
        Op::Jca if q.purpose() == "SecureRandom" => secure_random(p, q.alg, q.flag("audit-only")),
        Op::Jca => jca(p, q.detail, q.alg),
        Op::Rsa => rsa(p, q, q.a),
        Op::Ec => ec(p, q.alg, q.purpose(), q.kv("md")),
        Op::Dh => dh(p, q.a, q.purpose()),
        Op::Bc => bc(p, q),
        Op::BcPrimitive => bc_primitive(p, q),
        Op::TlsProtocol => tls_protocol(p, q.alg),
        Op::TlsCipher => tls_cipher(p, q.alg),
        Op::X509 => x509(p, q),
    }
}
