package io.github.lexciphersec.agent;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.SignatureException;
import java.security.AlgorithmParameters;
import java.security.cert.CertPath;
import java.security.cert.CertPathBuilderException;
import java.security.cert.CertPathValidatorException;
import java.security.cert.Certificate;
import java.security.cert.PKIXCertPathBuilderResult;
import java.security.cert.X509Certificate;
import java.security.spec.PSSParameterSpec;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.Arrays;
import javax.crypto.interfaces.DHKey;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.ConcurrentHashMap;

/**
 * What the inlined advice calls. Lives on the boot class path; reached from {@code java.base},
 * other JDK modules and every class loader's copy of Bouncy Castle (also shaded copies).
 *
 * <p>Each hook collects the facts (algorithm name, key size, curve, iterations), asks the
 * native engine, and then: allow → return; audit → one audit event, return; deny → one audit
 * event and the exception the hooked method declares. JDK-internal callers (TLS, JAR
 * verification, {@code SecureRandom}) are exempt: the JDK's own configuration (Layer 1)
 * governs them.
 */
public final class Hooks {
    private Hooks() {}

    // Operation codes: keep in sync with native/src/decide.rs `Op`.
    static final int DIGEST = 1, CIPHER = 2, HMAC = 3, PBKDF2 = 4, JCA = 5, RSA = 6, EC = 7,
        BC = 8, BC_PRIMITIVE = 9, TLS_PROTOCOL = 10, TLS_CIPHER = 11, X509 = 12, DH = 13;

    /** Set by {@link Installer}: without a policy every decision is deny. */
    static volatile String policyError = "agent not initialised";

    static boolean log;
    static boolean rsaUpgrade = true;
    /**
     * {@code -Dlexcipher.securerandom=enforce}: the policy's {@code rand} table refuses
     * {@code SecureRandom} algorithms. Default (audit): refusals are only reported, because
     * common libraries ask for {@code SHA1PRNG} by name (e.g. Tomcat session ids).
     */
    static boolean randEnforce;

    /** JCA service types the policy governs. */
    static final Set<String> TYPES = new HashSet<String>(Arrays.asList(
        "MessageDigest", "Cipher", "Signature", "Mac", "KeyPairGenerator", "KeyAgreement",
        "KeyGenerator", "SecretKeyFactory", "KEM", "KDF", "SecureRandom"));

    /** {@code SecureRandom} queries: enforced, or reported only (the default). */
    private static final String RAND = "SecureRandom", RAND_AUDIT = "SecureRandom;audit-only";

    /** Engine FQCN → simple JCA service type (avoids {@code String.substring} on every {@code getInstance}). */
    private static final Map<String, String> ENGINE_TYPES = new HashMap<String, String>();
    /** Fast-path decision cache for {@code op == JCA, a == 0, b == 0} (type → alg → decision). */
    private static final Map<String, ConcurrentHashMap<String, String>> JCA_CACHE =
        new HashMap<String, ConcurrentHashMap<String, String>>();
    /** Fast-path decision caches for symmetric {@code Cipher.init} with 128/192/256-bit keys. */
    private static final ConcurrentHashMap<String, String> CIPHER_128 = new ConcurrentHashMap<String, String>();
    private static final ConcurrentHashMap<String, String> CIPHER_192 = new ConcurrentHashMap<String, String>();
    private static final ConcurrentHashMap<String, String> CIPHER_256 = new ConcurrentHashMap<String, String>();
    /** Fast-path decision caches for {@code Mac.init}, by key length in bytes (0..128). */
    private static final ConcurrentHashMap<String, String>[] HMAC_BY_LEN = newMaps(129);

    @SuppressWarnings("unchecked")
    private static ConcurrentHashMap<String, String>[] newMaps(int n) {
        return (ConcurrentHashMap<String, String>[]) new ConcurrentHashMap<?, ?>[n];
    }

    static {
        String[] fqcns = {
            "java.security.MessageDigest", "javax.crypto.Cipher", "java.security.Signature",
            "javax.crypto.Mac", "java.security.KeyPairGenerator", "javax.crypto.KeyAgreement",
            "javax.crypto.KeyGenerator", "javax.crypto.SecretKeyFactory", "javax.crypto.KEM",
            "javax.crypto.KDF",
        };
        for (String fqcn : fqcns) {
            String simple = fqcn.substring(fqcn.lastIndexOf('.') + 1);
            ENGINE_TYPES.put(fqcn, simple);
            JCA_CACHE.put(simple, new ConcurrentHashMap<String, String>());
        }
        JCA_CACHE.put(RAND, new ConcurrentHashMap<String, String>());
        JCA_CACHE.put(RAND_AUDIT, new ConcurrentHashMap<String, String>());
    }


    // ------------------------------------------------------------------ core

    private static final ThreadLocal<int[]> DEPTH = new ThreadLocal<int[]>() {
        @Override
        protected int[] initialValue() {
            return new int[1];
        }
    };

    /** Our own JCA / reflection calls must not be checked (and cannot recurse). */
    static boolean inside() {
        return DEPTH.get()[0] > 0;
    }

    static void enter() {
        DEPTH.get()[0]++;
    }

    static void exit() {
        DEPTH.get()[0]--;
    }

    private static final class CacheKey {
        final int op;
        final String alg;
        final long a;
        final long b;
        final String detail;
        final int hash;

        CacheKey(int op, String alg, long a, long b, String detail) {
            this.op = op;
            this.alg = alg;
            this.a = a;
            this.b = b;
            this.detail = detail;
            int h = op;
            h = 31 * h + (alg == null ? 0 : alg.hashCode());
            h = 31 * h + (int) (a ^ (a >>> 32));
            h = 31 * h + (int) (b ^ (b >>> 32));
            h = 31 * h + (detail == null ? 0 : detail.hashCode());
            this.hash = h;
        }

        @Override
        public int hashCode() {
            return hash;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof CacheKey)) return false;
            CacheKey k = (CacheKey) o;
            return op == k.op && a == k.a && b == k.b
                && (alg == k.alg || (alg != null && alg.equals(k.alg)))
                && (detail == k.detail || (detail != null && detail.equals(k.detail)));
        }
    }

    private static final String ALLOW = "";
    private static final ConcurrentHashMap<CacheKey, String> CACHE = new ConcurrentHashMap<CacheKey, String>();
    private static final ConcurrentHashMap<CacheKey, Long> AUDIT_SEEN = new ConcurrentHashMap<CacheKey, Long>();
    // -1 = not read yet, 0 = dedup disabled, >0 = window in nanoseconds.
    private static volatile long auditDedupNs = -1L;

    private static long auditWindowNs() {
        long w = auditDedupNs;
        if (w < 0L) {
            w = 0L;
            if (policyError == null) {
                enter();
                try {
                    int sec = Native.auditDedupSec();
                    if (sec > 0) w = sec * 1_000_000_000L;
                } finally {
                    exit();
                }
            }
            auditDedupNs = w;
        }
        return w;
    }

    private static boolean auditDeduped(CacheKey key) {
        long w = auditWindowNs();
        if (w <= 0L) return false;
        Long prev = AUDIT_SEEN.get(key);
        return prev != null && (System.nanoTime() - prev) < w;
    }

    private static void markAuditSeen(CacheKey key) {
        if (auditWindowNs() <= 0L) return;
        if (AUDIT_SEEN.size() > 20000) AUDIT_SEEN.clear();
        AUDIT_SEEN.put(key, System.nanoTime());
    }

    private static CacheKey cacheKey(int op, String alg, long a, long b, String detail) {
        return new CacheKey(op, alg, a, b, detail);
    }

    /**
     * Fast-path map for the two hottest, fixed-shape query shapes:
     * <ul>
     *   <li>{@code op == JCA, a == 0, b == 0} (keyed by service type in {@code JCA_CACHE});</li>
     *   <li>{@code op == CIPHER, b == 0, detail.equals("init")} for 128/192/256-bit keys (exact
     *       {@code "init"} match ensures any future {@code "init;aead"} or BC {@code BC_PRIMITIVE}
     *       query never shares an entry with non-AEAD ciphers).</li>
     * </ul>
     */
    private static ConcurrentHashMap<String, String> fastMap(int op, long a, long b, String detail) {
        if (op == JCA && a == 0L && b == 0L) return JCA_CACHE.get(detail);
        if (op == HMAC && b == 0L && a >= 0L && a < HMAC_BY_LEN.length && "".equals(detail)) {
            ConcurrentHashMap<String, String> m = HMAC_BY_LEN[(int) a];
            if (m == null) {
                m = new ConcurrentHashMap<String, String>();
                HMAC_BY_LEN[(int) a] = m;
            }
            return m;
        }
        if (op == CIPHER && b == 0L && "init".equals(detail)) {
            if (a == 128L) return CIPHER_128;
            if (a == 192L) return CIPHER_192;
            if (a == 256L) return CIPHER_256;
        }
        return null;
    }

    /** {@code null} = allow; {@code "A<msg>"} audit; {@code "D<msg>"} deny. */
    static String check(int op, String alg, long a, long b, String detail) {
        String err = policyError;
        if (err != null) return "Dno valid lexcipher policy: " + err;
        ConcurrentHashMap<String, String> fast = fastMap(op, a, b, detail);
        if (fast != null && alg != null) {
            String r = fast.get(alg);
            if (r == null) {
                enter();
                try {
                    r = Native.check(op, alg, a, b, detail);
                } finally {
                    exit();
                }
                if (r == null) r = ALLOW;
                if (fast.size() >= 2048) fast.clear();
                fast.put(alg, r);
            }
            return r.isEmpty() ? null : r;
        }
        return checkKey(cacheKey(op, alg, a, b, detail), op, alg, a, b, detail);
    }

    private static String checkKey(CacheKey key, int op, String alg, long a, long b, String detail) {
        String err = policyError;
        if (err != null) return "Dno valid lexcipher policy: " + err;
        String r = CACHE.get(key);
        if (r == null) {
            enter();
            try {
                r = Native.check(op, alg, a, b, detail);
            } finally {
                exit();
            }
            if (r == null) r = ALLOW;
            if (CACHE.size() > 20000) CACHE.clear();
            CACHE.put(key, r);
        }
        return r.isEmpty() ? null : r;
    }

    /** Frames that belong to the crypto API or its plumbing, not to the caller. */
    private static boolean plumbing(StackTraceElement e) {
        String c = e.getClassName();
        return c.startsWith("io.github.lexciphersec.agent.") || c.startsWith("java.security.")
            || c.startsWith("javax.crypto.") || c.startsWith("javax.net.ssl.") || c.startsWith("sun.security.jca.")
            || c.startsWith("javax.xml.crypto.")
            || c.startsWith("com.sun.org.apache.xml.internal.security.")
            || c.startsWith("org.jcp.xml.dsig.internal.")
            || c.startsWith("java.lang.reflect.") || c.startsWith("java.lang.invoke.")
            || c.startsWith("jdk.internal.reflect.") || c.startsWith("sun.reflect.")
            || c.equals("java.lang.Class") || e.getMethodName().equals("<init>")
            || e.getMethodName().equals("setEnabledCipherSuites");
    }

    // Java 9+: StackTraceElement#getClassLoaderName / #getModuleName (null on Java 8).
    private static final Method STE_LOADER;
    private static final Method STE_MODULE;
    // Java 8 fallback: extension class loader (sees rt.jar + jre/lib/ext, not application -cp).
    private static final ClassLoader EXT_LOADER;
    private static final ConcurrentHashMap<String, Boolean> JDK_CLASS = new ConcurrentHashMap<String, Boolean>();

    static {
        Method loader = null, module = null;
        try {
            loader = StackTraceElement.class.getMethod("getClassLoaderName");
            module = StackTraceElement.class.getMethod("getModuleName");
        } catch (NoSuchMethodException e) {
            // Java 8: no modules
        }
        STE_LOADER = loader;
        STE_MODULE = module;
        ClassLoader sys = module == null ? ClassLoader.getSystemClassLoader() : null;
        EXT_LOADER = sys != null ? sys.getParent() : null;
    }

    private static boolean isJdkPackage(String c) {
        return c.startsWith("sun.") || c.startsWith("com.sun.") || c.startsWith("jdk.")
            || c.startsWith("java.util.jar.");
    }

    private static boolean isJdkFrame(StackTraceElement e) {
        String c = e.getClassName();
        if (!isJdkPackage(c)) return false;
        if (STE_MODULE != null) {
            try {
                String loader = (String) STE_LOADER.invoke(e);
                String mod = (String) STE_MODULE.invoke(e);
                // Classes added via -Xbootclasspath/a: live in the unnamed module (mod == null)
                // and are not exempted.
                return (loader == null || "platform".equals(loader))
                    && mod != null && (mod.startsWith("java.") || mod.startsWith("jdk."));
            } catch (Throwable t) {
                return false;
            }
        }
        Boolean cached = JDK_CLASS.get(c);
        if (cached != null) return cached;
        boolean ok;
        enter();
        try {
            Class.forName(c, false, EXT_LOADER);
            ok = true;
        } catch (Throwable t) {
            ok = false;
        } finally {
            exit();
        }
        if (JDK_CLASS.size() > 20000) JDK_CLASS.clear();
        JDK_CLASS.put(c, ok);
        return ok;
    }

    /** Is the first caller outside the crypto API part of the JDK itself? */
    static boolean jdkInternal() {
        for (StackTraceElement e : new Throwable().getStackTrace()) {
            if (plumbing(e)) continue;
            return isJdkFrame(e);
        }
        return false;
    }

    @SuppressWarnings("unchecked")
    private static <T extends Throwable> RuntimeException sneaky(Throwable t) throws T {
        throw (T) t;
    }

    interface Denial {
        Throwable make(String message);
    }

    static final Denial NO_SUCH_ALG = new Denial() {
        public Throwable make(String m) {
            return new NoSuchAlgorithmException(m);
        }
    };
    static final Denial INVALID_KEY = new Denial() {
        public Throwable make(String m) {
            return new InvalidKeyException(m);
        }
    };
    static final Denial INVALID_PARAM = new Denial() {
        public Throwable make(String m) {
            return new InvalidAlgorithmParameterException(m);
        }
    };
    static final Denial INVALID_SPEC = new Denial() {
        public Throwable make(String m) {
            return new InvalidKeySpecException(m);
        }
    };
    static final Denial PROVIDER = new Denial() {
        public Throwable make(String m) {
            return new ProviderException(m);
        }
    };
    static final Denial SECURITY = new Denial() {
        public Throwable make(String m) {
            return new SecurityException(m);
        }
    };
    static final Denial SIGNATURE_EX = new Denial() {
        public Throwable make(String m) {
            return new SignatureException(m);
        }
    };

    /**
     * Decide one query for a JCA / JDK call site. Returns {@code true} for an allow with nothing
     * to report: that answer depends only on the policy and the query, never on the caller, so
     * a hook may remember it (see {@link #allowGen}).
     */
    static boolean enforce(int op, String alg, long a, long b, String detail, Denial denial) {
        if (inside()) return false;
        String err = policyError;
        if (err == null) {
            ConcurrentHashMap<String, String> fast = fastMap(op, a, b, detail);
            if (fast != null && alg != null) {
                String r = fast.get(alg);
                if (r == null) {
                    enter();
                    try {
                        r = Native.check(op, alg, a, b, detail);
                    } finally {
                        exit();
                    }
                    if (r == null) r = ALLOW;
                    if (fast.size() >= 2048) fast.clear();
                    fast.put(alg, r);
                }
                if (r.isEmpty()) return true; // zero-allocation allow fast path
                boolean audit = r.charAt(0) == 'A';
                CacheKey key = audit ? cacheKey(op, alg, a, b, detail) : null;
                if (audit && auditDeduped(key)) return false;
                if (jdkInternal()) return false;
                if (audit) markAuditSeen(key);
                act(r, op, alg, a, b, detail, denial, false);
                return false;
            }
        }
        CacheKey key = cacheKey(op, alg, a, b, detail);
        String r = checkKey(key, op, alg, a, b, detail);
        if (r == null) return err == null;
        boolean audit = r.charAt(0) == 'A';
        if (audit && auditDeduped(key)) return false;
        if (jdkInternal()) return false;
        if (audit) markAuditSeen(key);
        act(r, op, alg, a, b, detail, denial, false);
        return false;
    }

    // ------------------------------------------------------------------ remembered allows

    /**
     * Generation of the remembered allows below. An allow depends on the policy (loaded once)
     * and on the installed providers (a name resolves to a provider's service), so
     * {@link #providersChanged} starts a new generation and every remembered allow is decided
     * again. Each remembered allow is used only while {@link #policyError} is {@code null}: a
     * policy error found later (a hook that could not be added) refuses everything again.
     */
    private static volatile int allowGen;
    /** Allowed {@code Provider.Service} objects (identity: Service does not override equals). */
    private static final ConcurrentHashMap<Object, Integer> SERVICE_OK = new ConcurrentHashMap<Object, Integer>();
    /** Allowed {@code SecureRandom} services: {generation, mechanism decided}. */
    private static final ConcurrentHashMap<Object, Object[]> RAND_OK = new ConcurrentHashMap<Object, Object[]>();
    /** Allowed {@code getInstance} names, per engine class. */
    private static final ConcurrentHashMap<String, ConcurrentHashMap<String, Integer>> GET_INSTANCE_OK =
        new ConcurrentHashMap<String, ConcurrentHashMap<String, Integer>>();
    /** SPI classes whose direct construction is allowed: the generation, or -1. Held by the class. */
    private static final ClassValue<int[]> SPI_OK = new ClassValue<int[]>() {
        @Override
        protected int[] computeValue(Class<?> c) {
            return new int[] {-1};
        }
    };

    private static boolean remembered(Integer gen) {
        return gen != null && gen.intValue() == allowGen && policyError == null;
    }

    private static void remember(ConcurrentHashMap<?, ?> m, int size) {
        if (m.size() >= size) m.clear();
    }

    private static void act(String r, int op, String alg, long a, long b, String detail, Denial denial, boolean quiet) {
        if (!quiet) report(r, op, alg, a, b, detail);
        if (r.charAt(0) == 'D') throw Hooks.<RuntimeException>sneaky(denial.make("lexcipher: " + r.substring(1)));
    }

    /** Audit event (and the optional stderr line) for an audit or deny answer. */
    private static void report(String r, int op, String alg, long a, long b, String detail) {
        if (policyError == null) {
            enter();
            try {
                Native.event(op, alg, a, b, detail);
            } finally {
                exit();
            }
        }
        if (log) System.err.println("[lexcipher] " + (r.charAt(0) == 'D' ? "deny: " : "audit: ") + r.substring(1));
    }

    // ------------------------------------------------------------------ JCA

    /** {@code Provider.Service.newInstance}: every JCA {@code getInstance} ends here. */
    public static void service(Object svc) {
        if (remembered(SERVICE_OK.get(svc)) || inside()) return;
        int gen = allowGen;
        Provider.Service s = (Provider.Service) svc;
        String type = s.getType();
        if (!TYPES.contains(type)) return;
        if (RAND.equals(type)) {
            // Remembered with the mechanism it was decided for: "DRBG" follows
            // securerandom.drbg.config, which may change.
            Object[] seen = RAND_OK.get(svc);
            String alg = Names.serviceName(s);
            String mech = policyError == null && alg != null ? drbg(alg) : null;
            if (seen != null && remembered((Integer) seen[0]) && mech != null && mech.equals(seen[1])) return;
            if (secureRandom(alg) && mech != null) {
                remember(RAND_OK, 1024);
                RAND_OK.put(svc, new Object[] {gen, mech});
            }
            return;
        }
        if (enforce(JCA, Names.serviceName(s), 0, 0, type, NO_SUCH_ALG)) {
            remember(SERVICE_OK, 4096);
            SERVICE_OK.put(svc, gen);
        }
    }

    /**
     * {@code SecureRandom.getInstance(...)} and {@code new SecureRandom()} (both instantiate a
     * service). Without a valid policy randomness keeps working: refusing it would stop the
     * JVM's own TLS and key generation too.
     */
    static boolean secureRandom(String alg) {
        if (policyError != null || alg == null) return false;
        return enforce(JCA, drbg(alg), 0, 0, randEnforce ? RAND : RAND_AUDIT, NO_SUCH_ALG);
    }

    /** {@code DRBG} → the mechanism {@code securerandom.drbg.config} selects (default Hash_DRBG). */
    static String drbg(String alg) {
        if (!"DRBG".equalsIgnoreCase(alg)) return alg;
        String cfg = Security.getProperty("securerandom.drbg.config");
        Object[] last = lastDrbg;
        if (last != null && last[0] == cfg) return (String) last[1];
        String mech = "HASH_DRBG";
        if (cfg != null) {
            for (String t : cfg.split(",")) {
                String m = t.trim().toUpperCase(Locale.ROOT);
                if (m.equals("HASH_DRBG") || m.equals("HMAC_DRBG") || m.equals("CTR_DRBG")) {
                    mech = m;
                    break;
                }
            }
        }
        lastDrbg = new Object[] {cfg, mech};
        return mech;
    }

    /** The last {@code securerandom.drbg.config} read and its mechanism (same string object: same answer). */
    private static volatile Object[] lastDrbg;

    /**
     * Static {@code getInstance(name, ...)} of an engine class. {@code Signature}, {@code Mac}
     * and {@code KeyAgreement} may delay choosing the provider (and instantiating the service)
     * until {@code init}; the name is decided here, at the call the application made.
     */
    public static void getInstance(String engineClass, String alg) {
        if (alg == null) return;
        ConcurrentHashMap<String, Integer> ok = GET_INSTANCE_OK.get(engineClass);
        if (ok != null && remembered(ok.get(alg)) || inside()) return;
        int gen = allowGen;
        String type = ENGINE_TYPES.get(engineClass);
        if (type == null) {
            type = engineClass.substring(engineClass.lastIndexOf('.') + 1);
            if (!TYPES.contains(type)) return;
        }
        // SecureRandom is not remembered: "DRBG" follows securerandom.drbg.config.
        boolean allowed = "Cipher".equals(type) ? cipherAllowed(alg)
            : enforce(JCA, Names.resolve(type, alg), 0, 0, type, NO_SUCH_ALG) && !RAND.equals(type);
        if (!allowed) return;
        if (ok == null) {
            ConcurrentHashMap<String, Integer> fresh = new ConcurrentHashMap<String, Integer>();
            ok = GET_INSTANCE_OK.putIfAbsent(engineClass, fresh);
            if (ok == null) ok = fresh;
        }
        remember(ok, 2048);
        ok.put(alg, gen);
    }

    /** {@code Cipher.getInstance(transformation, ...)}: the mode and padding. */
    public static void cipherGetInstance(String transformation) {
        if (inside() || transformation == null) return;
        cipherAllowed(transformation);
    }

    private static boolean cipherAllowed(String transformation) {
        return enforce(JCA, Names.transformation(transformation), 0, 0, "Cipher", NO_SUCH_ALG);
    }

    /** {@code SSLContext.getInstance(protocol, ...)}. */
    public static void sslContext(String protocol) {
        if (inside() || protocol == null) return;
        enforce(TLS_PROTOCOL, protocol, 0, 0, "", NO_SUCH_ALG);
    }

    /**
     * Cipher suites the application enables itself ({@code setEnabledCipherSuites} on a socket,
     * server socket or engine; {@code SSLParameters.setCipherSuites}). Denied suites are
     * removed, audited ones stay and are reported. Layer 1 keeps denied protocol versions, bulk
     * ciphers, digests and finite-field DH (DHE) out of every handshake, including the JDK's
     * default suites; this makes the choice visible where the application makes it. If no
     * suite is left the call fails, as it would for a list of unsupported suites.
     */
    public static String[] tlsSuites(String[] suites) {
        if (inside() || suites == null || suites.length == 0 || jdkInternal()) return suites;
        java.util.List<String> keep = new java.util.ArrayList<String>(suites.length);
        String denied = null;
        for (String s : suites) {
            String r = s == null ? null : check(TLS_CIPHER, s, 0, 0, "");
            if (r != null) report(r, TLS_CIPHER, s, 0, 0, "");
            if (r != null && r.charAt(0) == 'D') {
                if (denied == null) denied = r.substring(1);
            } else {
                keep.add(s);
            }
        }
        if (keep.isEmpty()) throw new IllegalArgumentException("lexcipher: no cipher suite allowed by policy (" + denied + ")");
        return denied == null ? suites : keep.toArray(new String[0]);
    }

    /** {@code SSLSocket.startHandshake} returned: report the negotiated suite (audit only). */
    public static void tlsSocketHandshaked(Object sock) {
        if (inside() || !(sock instanceof javax.net.ssl.SSLSocket)) return;
        enter();
        javax.net.ssl.SSLSession s;
        try {
            s = ((javax.net.ssl.SSLSocket) sock).getSession();
        } catch (Throwable t) {
            return;
        } finally {
            exit();
        }
        tlsNegotiated(s);
    }

    /** {@code SSLEngine.wrap / unwrap} returned: report when a handshake finishes (audit only). */
    public static void tlsEngineResult(Object engine, Object result) {
        if (inside() || !(result instanceof javax.net.ssl.SSLEngineResult)) return;
        if (((javax.net.ssl.SSLEngineResult) result).getHandshakeStatus()
                != javax.net.ssl.SSLEngineResult.HandshakeStatus.FINISHED) {
            return;
        }
        if (!(engine instanceof javax.net.ssl.SSLEngine)) return;
        enter();
        javax.net.ssl.SSLSession s;
        try {
            s = ((javax.net.ssl.SSLEngine) engine).getSession();
        } catch (Throwable t) {
            return;
        } finally {
            exit();
        }
        tlsNegotiated(s);
    }

    private static void tlsNegotiated(javax.net.ssl.SSLSession session) {
        if (session == null) return;
        String suite;
        enter();
        try {
            suite = session.getCipherSuite();
        } catch (Throwable t) {
            return;
        } finally {
            exit();
        }
        if (suite == null || suite.isEmpty() || "SSL_NULL_WITH_NULL_NULL".equals(suite)) return;
        CacheKey key = cacheKey(TLS_CIPHER, suite, 0, 0, "");
        String r = checkKey(key, TLS_CIPHER, suite, 0, 0, "");
        if (r == null || auditDeduped(key)) return;
        markAuditSeen(key);
        report(r, TLS_CIPHER, suite, 0, 0, "");
    }

    /** An SPI object constructed directly (reflection, {@code new}) instead of via a service. */
    public static void spi(Object spi) {
        int gen = allowGen;
        int[] ok = SPI_OK.get(spi.getClass());
        if (ok[0] == gen && policyError == null || inside()) return;
        String[] ta = Names.spiService(spi.getClass());
        // Also a class that is no provider's service (MessageDigest's own wrapper extends
        // MessageDigestSpi): a provider added later starts a new generation.
        if (ta == null || enforce(JCA, ta[1], 0, 0, ta[0], SECURITY)) ok[0] = gen;
    }

    private static int bits(BigInteger n) {
        return n == null ? 0 : n.bitLength();
    }

    private static long rsaExponent(Object key) {
        BigInteger e = null;
        if (key instanceof RSAPublicKey) e = ((RSAPublicKey) key).getPublicExponent();
        else if (key instanceof RSAPrivateCrtKey) e = ((RSAPrivateCrtKey) key).getPublicExponent();
        return e == null || e.bitLength() > 62 ? -1 : e.longValue();
    }

    private static String curve(ECKey k) {
        return k.getParams() == null ? "" : "n:" + k.getParams().getOrder().toString(16);
    }

    private static Object publicKey(Object key) {
        return key instanceof Certificate ? ((Certificate) key).getPublicKey() : key;
    }

    /** "SHA256withRSA" → "SHA256"; "RSASSA-PSS" → null. */
    private static String sigDigest(String alg) {
        int i = alg.toUpperCase(Locale.ROOT).indexOf("WITH");
        return i > 0 ? alg.substring(0, i) : null;
    }

    /** {@code Cipher.init(opmode, key|certificate, ...)}. */
    public static void cipherInit(Object cipher, int opmode, Object keyOrCert) {
        if (inside()) return;
        String t = ((javax.crypto.Cipher) cipher).getAlgorithm();
        Object key = publicKey(keyOrCert);
        if (key instanceof RSAKey) {
            String u = t.toUpperCase(Locale.ROOT);
            String pad = u.contains("OAEP") ? "OAEP" : u.endsWith("/NOPADDING") ? "NONE" : "PKCS1";
            String purpose = opmode == 1 ? "ENCRYPTION" : opmode == 2 ? "DECRYPTION" : opmode == 3 ? "WRAP" : "UNWRAP";
            enforce(RSA, "RSA", bits(((RSAKey) key).getModulus()), rsaExponent(key), purpose + ";pad=" + pad, INVALID_KEY);
        } else if (key instanceof ECKey) {
            enforce(EC, curve((ECKey) key), 0, 0, "AGREEMENT", INVALID_KEY);
        } else if (key instanceof Key) {
            byte[] enc = ((Key) key).getEncoded();
            enforce(CIPHER, Names.transformation(t), enc == null ? 0 : enc.length * 8L, 0, "init", INVALID_KEY);
        }
    }

    /** {@code Cipher.init(opmode, key, AlgorithmParameterSpec|AlgorithmParameters[, SecureRandom])}: PBE iterations & salt. */
    public static void cipherInitParams(Object cipher, Object params) {
        if (inside() || params == null) return;
        if (!(params instanceof javax.crypto.spec.PBEParameterSpec || params instanceof AlgorithmParameters)) return;
        String t = ((javax.crypto.Cipher) cipher).getAlgorithm();
        String prf = pbePrf(t);
        if (prf == null) prf = pbePrf(Names.transformation(t));
        if (prf == null) return;
        javax.crypto.spec.PBEParameterSpec p = null;
        if (params instanceof javax.crypto.spec.PBEParameterSpec) {
            p = (javax.crypto.spec.PBEParameterSpec) params;
        } else {
            enter();
            try {
                p = ((AlgorithmParameters) params).getParameterSpec(javax.crypto.spec.PBEParameterSpec.class);
            } catch (Throwable ignored) {
                // not PBE parameters
            } finally {
                exit();
            }
        }
        if (p == null) return;
        byte[] salt = p.getSalt();
        // SunJCE treats a count of 0 as its default (PBES2Core / PBEUtil): decide the count used.
        int n = p.getIterationCount() > 0 ? p.getIterationCount() : PBE_DEFAULT_ITERATIONS;
        enforce(PBKDF2, prf, n, salt == null ? -1 : salt.length, "", INVALID_PARAM);
    }

    /** SunJCE's PBES2 defaults when neither the key nor parameters carry them (jdk8u PBES2Core, jdk21u PBEUtil). */
    static final int PBE_DEFAULT_ITERATIONS = 4096;
    static final int PBE_DEFAULT_SALT_LEN = 20;

    /**
     * {@code Cipher.init(opmode, key[, SecureRandom])} for {@code PBEWithHmac*}: no parameters, so
     * the provider takes the count and salt from a {@link javax.crypto.interfaces.PBEKey}, or uses
     * its defaults (4096 iterations, 20-byte salt). Decide what will actually be used.
     */
    public static void cipherInitNoParams(Object cipher, Object key) {
        if (inside() || !(key instanceof javax.crypto.SecretKey)) return;
        String t = ((javax.crypto.Cipher) cipher).getAlgorithm();
        String prf = pbePrf(t);
        if (prf == null) prf = pbePrf(Names.transformation(t));
        if (prf == null) return;
        int n = PBE_DEFAULT_ITERATIONS;
        int salt = PBE_DEFAULT_SALT_LEN;
        if (key instanceof javax.crypto.interfaces.PBEKey) {
            javax.crypto.interfaces.PBEKey k = (javax.crypto.interfaces.PBEKey) key;
            if (k.getIterationCount() > 0) n = k.getIterationCount();
            byte[] s = k.getSalt();
            if (s != null && s.length > 0) salt = s.length;
        }
        enforce(PBKDF2, prf, n, salt, "", INVALID_PARAM);
    }

    private static final class PssState {
        final boolean sign;
        final int bits;
        final long exp;
        volatile boolean checked;

        PssState(boolean sign, int bits, long exp) {
            this.sign = sign;
            this.bits = bits;
            this.exp = exp;
        }
    }

    private static final Map<Object, PssState> PSS = Collections.synchronizedMap(new WeakHashMap<Object, PssState>());
    private static volatile boolean pssSeen;

    private static boolean isDeferredPss(String alg) {
        if (sigDigest(alg) != null) return false;
        String u = alg.toUpperCase(Locale.ROOT);
        return u.contains("PSS") || "1.2.840.113549.1.1.10".equals(alg);
    }

    private static String pssDigest(java.security.Signature sig) {
        enter();
        try {
            AlgorithmParameters ap = sig.getParameters();
            if (ap == null) return null;
            return ap.getParameterSpec(PSSParameterSpec.class).getDigestAlgorithm();
        } catch (Throwable t) {
            return null;
        } finally {
            exit();
        }
    }

    /** {@code Signature.initSign / initVerify}. */
    public static void signatureInit(Object sig, boolean sign, Object keyOrCert) {
        if (inside()) return;
        String alg = ((java.security.Signature) sig).getAlgorithm();
        Object key = publicKey(keyOrCert);
        String purpose = sign ? "SIGNING" : "VERIFYING";
        if (key instanceof RSAKey) {
            String d = sigDigest(alg);
            boolean deferred = isDeferredPss(alg);
            boolean pss = deferred || alg.toUpperCase(Locale.ROOT).contains("PSS");
            int b = bits(((RSAKey) key).getModulus());
            long exp = rsaExponent(key);
            String detail = purpose + ";pad=" + (pss ? "PSS" : "PKCS1") + (d == null ? "" : ";md=" + d);
            enforce(RSA, "RSA", b, exp, detail, INVALID_KEY);
            if (deferred) {
                PSS.put(sig, new PssState(sign, b, exp));
                pssSeen = true;
            }
        } else if (key instanceof ECKey) {
            String d = sigDigest(alg);
            enforce(EC, curve((ECKey) key), 0, 0, purpose + (d == null ? "" : ";md=" + d), INVALID_KEY);
        }
    }

    /**
     * Cheap pre-check before the synchronized {@link #PSS} map: only RSASSA-PSS objects can be in
     * it. {@code getAlgorithm()} is a field read; no allocation. TLS 1.3 makes {@code pssSeen}
     * true at the first RSA handshake, so without this every Signature call would take the lock.
     */
    private static boolean pssName(Object sig) {
        String a = ((java.security.Signature) sig).getAlgorithm();
        if (a == null) return false;
        if ("1.2.840.113549.1.1.10".equals(a)) return true;
        for (int i = 0, n = a.length() - 3; i <= n; i++) {
            if (a.regionMatches(true, i, "PSS", 0, 3)) return true;
        }
        return false;
    }

    /** {@code Signature.setParameter}: re-arm RSASSA-PSS digest check on next use. */
    public static void signatureSetParameter(Object sig) {
        if (!pssSeen || inside() || !pssName(sig)) return;
        PssState st = PSS.get(sig);
        if (st != null) st.checked = false;
    }

    /**
     * {@code Signature.update / sign / verify}: for {@code RSASSA-PSS}, the digest comes from
     * {@code PSSParameterSpec} and may be set before or after {@code initSign}/{@code initVerify}.
     * Check it once per init or {@code setParameter} when data is processed; fail closed if the
     * parameters cannot be read.
     */
    public static void signatureUse(Object sig) {
        if (!pssSeen || inside() || !pssName(sig)) return;
        PssState st = PSS.get(sig);
        if (st == null || st.checked) return;
        String md = pssDigest((java.security.Signature) sig);
        String purpose = st.sign ? "SIGNING" : "VERIFYING";
        if (md == null || md.isEmpty()) {
            enforce(JCA, "RSASSA-PSS-UNKNOWN-DIGEST", 0, 0, "MessageDigest", SIGNATURE_EX);
        } else {
            enforce(RSA, "RSA", st.bits, st.exp, purpose + ";pad=PSS;md=" + md, SIGNATURE_EX);
            enforce(JCA, md, 0, 0, "MessageDigest", SIGNATURE_EX);
        }
        st.checked = true;
    }

    // ------------------------------------------------------------------ X.509 chains

    static final Denial PATH_INVALID = new Denial() {
        public Throwable make(String m) {
            return new CertPathValidatorException(m);
        }
    };
    static final Denial PATH_NOT_BUILT = new Denial() {
        public Throwable make(String m) {
            return new CertPathBuilderException(m);
        }
    };

    /** {@code CertPathValidator.validate(path, params)} returned: the path was valid. */
    public static void certPathValidated(Object path) {
        if (inside() || !(path instanceof CertPath)) return;
        chain(((CertPath) path).getCertificates(), PATH_INVALID);
    }

    /** {@code CertPathBuilder.build(params)} returned (it validates without the validator). */
    public static void certPathBuilt(Object result) {
        if (inside() || !(result instanceof PKIXCertPathBuilderResult)) return;
        chain(((PKIXCertPathBuilderResult) result).getCertPath().getCertificates(), PATH_NOT_BUILT);
    }

    /**
     * {@code x509.chain_signature}: the signature digest of every certificate of a validated
     * path. A PKIX path never contains the trust anchor, which is trusted by configuration
     * (as in lexcipher-guard). Unlike the other hooks this one also applies to JDK-internal
     * callers: TLS certificate validation is what the rule is for. Without a policy,
     * JDK-internal validations keep working, as everywhere else in the agent.
     */
    static void chain(List<? extends Certificate> certs, Denial denial) {
        if (policyError != null && jdkInternal()) return;
        for (int i = certs.size() - 1; i >= 0; i--) { // from the anchor's side down, as OpenSSL
            Certificate c = certs.get(i);
            if (!(c instanceof X509Certificate)) continue;
            X509Certificate x = (X509Certificate) c;
            String alg = x.getSigAlgName() != null ? x.getSigAlgName() : x.getSigAlgOID();
            String md = pssDigest(x);
            String detail = md == null ? "" : "md=" + md;
            String r = check(X509, alg, i, 0, detail);
            if (r == null) continue;
            report(r, X509, alg, i, 0, detail);
            if (r.charAt(0) == 'D') {
                throw Hooks.<RuntimeException>sneaky(denial.make("lexcipher: " + r.substring(1)
                    + " (certificate " + i + " of the path: " + x.getSubjectX500Principal().getName() + ")"));
            }
        }
    }

    /** RSASSA-PSS: the digest is in the parameters (absent: SHA-1, RFC 4055). */
    private static String pssDigest(X509Certificate x) {
        if (!"1.2.840.113549.1.1.10".equals(x.getSigAlgOID())) return null;
        byte[] p = x.getSigAlgParams();
        if (p == null) return "SHA-1";
        enter();
        try {
            AlgorithmParameters ap = AlgorithmParameters.getInstance("RSASSA-PSS");
            ap.init(p);
            return ap.getParameterSpec(PSSParameterSpec.class).getDigestAlgorithm();
        } catch (Exception e) {
            return null; // unreadable parameters: no digest, which fails closed
        } finally {
            exit();
        }
    }

    /** {@code Mac.init(key[, params])}: HMAC key length and digest. */
    public static void macInit(Object mac, Object key) {
        if (inside() || !(key instanceof Key)) return;
        String alg = ((javax.crypto.Mac) mac).getAlgorithm();
        if (!alg.regionMatches(true, 0, "HMAC", 0, 4)) return;
        byte[] k = ((Key) key).getEncoded();
        enforce(HMAC, alg, k == null ? -1 : k.length, 0, "", INVALID_KEY);
    }

    /** {@code KeyAgreement.init(key, ...)}: the curve, or the size of a DH prime. */
    public static void agreementInit(Object key) {
        if (inside()) return;
        if (key instanceof ECKey) enforce(EC, curve((ECKey) key), 0, 0, "AGREEMENT", INVALID_KEY);
        else if (key instanceof DHKey) enforce(DH, "DH", dhBits((DHKey) key), 0, "AGREEMENT", INVALID_KEY);
    }

    /** Size of the prime {@code p} of a finite-field DH key (0 = no parameters). */
    private static int dhBits(DHKey key) {
        javax.crypto.spec.DHParameterSpec ps = key.getParams();
        return ps == null || ps.getP() == null ? 0 : ps.getP().bitLength();
    }

    private static String pbePrf(String alg) {
        if (alg == null) return null;
        if (alg.regionMatches(true, 0, "PBKDF2With", 0, 10)) return alg.substring(10);
        if (alg.regionMatches(true, 0, "PBEWithHmac", 0, 11)) {
            int len = alg.length();
            for (int i = 11; i <= len - 3; i++) {
                if (alg.regionMatches(true, i, "And", 0, 3)) {
                    return i > 11 ? alg.substring(7, i) : null;
                }
            }
        }
        return null;
    }

    /** {@code SecretKeyFactory.generateSecret(spec)}: PBKDF2 iterations, salt and PRF. */
    public static void secretKeyFactory(Object skf, Object spec) {
        if (inside() || !(spec instanceof javax.crypto.spec.PBEKeySpec)) return;
        String prf = pbePrf(((javax.crypto.SecretKeyFactory) skf).getAlgorithm());
        if (prf == null) return;
        javax.crypto.spec.PBEKeySpec p = (javax.crypto.spec.PBEKeySpec) spec;
        if (p.getIterationCount() <= 0) return; // given later, with the cipher parameters
        byte[] salt = p.getSalt();
        enforce(PBKDF2, prf, p.getIterationCount(), salt == null ? -1 : salt.length, "", INVALID_SPEC);
    }

    /** {@code KeyPairGeneratorSpi.generateKeyPair} (JDK, BC and any provider): the real key. */
    public static void keyPair(Object kp) {
        if (inside() || !(kp instanceof KeyPair)) return;
        PublicKey pub = ((KeyPair) kp).getPublic();
        if (pub instanceof RSAPublicKey) {
            enforce(RSA, "RSA", bits(((RSAPublicKey) pub).getModulus()), rsaExponent(pub), "KEYGEN", PROVIDER);
        } else if (pub instanceof ECKey) {
            enforce(EC, curve((ECKey) pub), 0, 0, "KEYGEN", PROVIDER);
        } else if (pub instanceof DHKey) {
            enforce(DH, "DH", dhBits((DHKey) pub), 0, "KEYGEN", PROVIDER);
        }
    }

    // ------------------------------------------------------------------ RSA upgrade

    // 0 = not read yet, 1 = no minimum (rule not enforced or no policy), 2 = minimum in rsaMin.
    private static volatile int rsaMinState;
    private static volatile int rsaMin;

    private static boolean hasRsaMin() {
        int st = rsaMinState;
        if (st == 0) {
            st = 1;
            if (policyError == null) {
                enter();
                try {
                    int m = Native.rsaKeygenMin();
                    if (m > 0) {
                        rsaMin = m;
                        st = 2;
                    }
                } finally {
                    exit();
                }
            }
            rsaMinState = st;
        }
        return st == 2;
    }

    private static int raise(int bits, String who) {
        if (!rsaUpgrade || bits <= 0 || !hasRsaMin()) return bits;
        int min = rsaMin;
        if (bits >= min) return bits;
        if (log) System.err.println("[lexcipher] upgrade: " + who + " RSA-" + bits + " requested, generating RSA-" + min);
        return min;
    }

    private static boolean isRsaGenerator(Object g) {
        String alg = null;
        if (g instanceof KeyPairGenerator) alg = ((KeyPairGenerator) g).getAlgorithm();
        else {
            String[] ta = Names.spiService(g.getClass());
            if (ta != null) alg = ta[1];
        }
        if (alg == null) return false;
        String u = alg.toUpperCase(Locale.ROOT);
        return u.equals("RSA") || u.equals("RSASSA-PSS") || u.equals("1.2.840.113549.1.1.1")
            || u.equals("1.2.840.113549.1.1.10");
    }

    /** {@code KeyPairGeneratorSpi.initialize(int, SecureRandom)}. */
    public static int upgradeSize(Object g, int bits) {
        if (inside() || !rsaUpgrade) return bits;
        enter();
        boolean rsa;
        try {
            rsa = isRsaGenerator(g);
        } finally {
            exit();
        }
        return rsa ? raise(bits, "JCA") : bits;
    }

    /** {@code KeyPairGeneratorSpi.initialize(AlgorithmParameterSpec, SecureRandom)}. */
    public static Object upgradeSpec(Object spec) {
        if (inside() || !rsaUpgrade || !(spec instanceof RSAKeyGenParameterSpec)) return spec;
        RSAKeyGenParameterSpec s = (RSAKeyGenParameterSpec) spec;
        int b = raise(s.getKeysize(), "JCA");
        return b == s.getKeysize() ? spec : new RSAKeyGenParameterSpec(b, s.getPublicExponent());
    }

    // ------------------------------------------------------------------ Bouncy Castle
    // Any copy (shaded or not), reached only through reflection on public methods.

    private static final ConcurrentHashMap<String, Method> METHODS = new ConcurrentHashMap<String, Method>();
    private static final Method NONE;

    static {
        try {
            NONE = Object.class.getMethod("hashCode");
        } catch (NoSuchMethodException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    /** Calls a public no-argument method; {@code null} if absent or failing. */
    static Object call(Object o, String name) {
        if (o == null) return null;
        String k = o.getClass().getName() + "#" + name;
        Method m = METHODS.get(k);
        if (m == null) {
            m = NONE;
            try {
                m = o.getClass().getMethod(name);
                m.setAccessible(true);
            } catch (Throwable t) {
                // absent or not accessible
            }
            METHODS.put(k, m);
        }
        if (m == NONE) return null;
        try {
            return m.invoke(o);
        } catch (Throwable t) {
            return null;
        }
    }

    /** "org.example.shaded.bouncycastle." for any class of that copy. */
    private static String bcRoot(Class<?> c) {
        String n = c.getName();
        int i = n.indexOf(".crypto.");
        return i < 0 ? n.substring(0, n.lastIndexOf('.') + 1) : n.substring(0, i + 1);
    }

    /**
     * BC builds lookup tables of algorithms in static initialisers (tolerated: refusing there
     * would break the class for good; the real use is checked when it happens). The provider
     * registers its algorithms with a constraint check and skips the refused ones (quiet).
     */
    private static int bcContext(String root) {
        for (StackTraceElement e : new Throwable().getStackTrace()) {
            String c = e.getClassName();
            if (!c.startsWith(root)) continue;
            if (e.getMethodName().equals("<clinit>")) return 2;
            if (c.endsWith(".BouncyCastleProvider") || c.endsWith(".BouncyCastlePQCProvider")) return 1;
        }
        return 0;
    }

    private static void bcAct(Class<?> bcClass, int op, String alg, long a, long b, String detail) {
        bcAct(bcClass, bcRoot(bcClass), op, alg, a, b, detail);
    }

    private static void bcAct(Class<?> bcClass, final String root, int op, String alg, long a, long b, String detail) {
        if (inside()) return;
        CacheKey key = cacheKey(op, alg, a, b, detail);
        String r = checkKey(key, op, alg, a, b, detail);
        if (r == null) return;
        boolean audit = r.charAt(0) == 'A';
        if (audit && auditDeduped(key)) return;
        int ctx = bcContext(root);
        if (ctx == 2) return;
        if (audit && ctx == 0) markAuditSeen(key);
        final ClassLoader cl = bcClass.getClassLoader();
        act(r, op, alg, a, b, detail, new Denial() {
            public Throwable make(String m) {
                try {
                    Class<?> c = Class.forName(root + "crypto.CryptoServiceConstraintsException", false, cl);
                    return (Throwable) c.getConstructor(String.class).newInstance(m);
                } catch (Throwable t) {
                    return new SecurityException(m);
                }
            }
        }, ctx == 1);
    }

    private static final ConcurrentHashMap<Class<?>, Method[]> PROPS = new ConcurrentHashMap<Class<?>, Method[]>();
    private static final Method[] NO_PROPS = new Method[0];

    private static Method[] accessors(Class<?> c) {
        Method[] m = PROPS.get(c);
        if (m != null) return m;
        m = NO_PROPS;
        outer:
        for (Class<?> t = c; t != null; t = t.getSuperclass()) {
            for (Class<?> i : t.getInterfaces()) {
                if (i.getName().endsWith(".crypto.CryptoServiceProperties")) {
                    try {
                        m = new Method[] {i.getMethod("getServiceName"), i.getMethod("getPurpose"),
                            i.getMethod("bitsOfSecurity"), i.getMethod("getParams")};
                    } catch (NoSuchMethodException e) {
                        // not the interface we know
                    }
                    break outer;
                }
            }
        }
        PROPS.put(c, m);
        return m;
    }

    private static String curveOf(Object dom) {
        Object name = call(dom, "getName");
        if (name != null) {
            String s = name.toString();
            return s.matches("[0-9]+(\\.[0-9]+)+") ? "oid:" + s : s;
        }
        Object n = call(dom, "getN");
        return n instanceof BigInteger ? "n:" + ((BigInteger) n).toString(16) : null;
    }

    /** {@code PURPOSE[;key=N][;rsa=N][;curve=..][;param=..][;aead]} from BC parameters. */
    static String bcDetail(String purpose, Object params) {
        StringBuilder d = new StringBuilder(purpose);
        Object p = params;
        for (int i = 0; p != null && i < 4; i++) {
            String n = p.getClass().getSimpleName();
            if (n.startsWith("AEAD")) d.append(";aead");
            Object key = call(p, "getKey");
            if (key instanceof byte[]) {
                d.append(";key=").append(((byte[]) key).length);
                break;
            }
            if (key != null && !(key instanceof byte[])) {
                p = key; // AEADParameters.getKey() → KeyParameter
                continue;
            }
            Object mod = call(p, "getModulus");
            if (mod instanceof BigInteger) {
                d.append(";rsa=").append(((BigInteger) mod).bitLength());
                break;
            }
            Object dom = n.endsWith("DomainParameters") ? p : call(p, "getParameters");
            if (dom != null && dom.getClass().getSimpleName().endsWith("DomainParameters")) {
                String c = curveOf(dom);
                if (c != null) d.append(";curve=").append(c);
                break;
            }
            if (dom != null && dom.getClass().getSimpleName().endsWith("Parameters") && call(dom, "getName") instanceof String) {
                d.append(";param=").append(call(dom, "getName")); // ML-DSA / ML-KEM / SLH-DSA sets
                break;
            }
            if (call(p, "getName") instanceof String && n.endsWith("Parameters")) {
                d.append(";param=").append(call(p, "getName"));
                break;
            }
            p = dom;
        }
        return d.toString();
    }

    /** {@code CryptoServicesRegistrar.checkConstraints(props)}, observed, not installed. */
    public static void bcConstraints(String registrar, Object props) {
        if (inside() || props == null) return;
        Method[] m = accessors(props.getClass());
        if (m.length == 0) return;
        String service, purpose, detail;
        int bits;
        enter();
        try {
            service = String.valueOf(m[0].invoke(props));
            purpose = String.valueOf(m[1].invoke(props));
            bits = (Integer) m[2].invoke(props);
            detail = bcDetail(purpose, m[3].invoke(props));
        } catch (Throwable t) {
            return;
        } finally {
            exit();
        }
        if (service.regionMatches(true, 0, "Poly1305", 0, 8) && insideChaChaPoly()) return; // the AEAD's MAC
        if (!detail.contains(";aead") && service.regionMatches(true, 0, "ChaCha", 0, 6) && insideChaChaPoly()) detail += ";aead";
        String root = registrar.substring(0, registrar.length() - "crypto.CryptoServicesRegistrar".length());
        bcAct(props.getClass(), root, BC, service, bits, 0, detail);
    }

    private static int keyBytes(Object params) {
        Object p = params;
        for (int i = 0; p != null && i < 4; i++) {
            Object k = call(p, "getKey");
            if (k instanceof byte[]) return ((byte[]) k).length;
            p = k != null ? k : call(p, "getParameters");
        }
        return 0;
    }

    /** A BC digest / cipher / MAC, also those that never call {@code checkConstraints}. */
    public static void bcPrimitive(Object prim, String kind, Object params) {
        if (inside() || prim == null) return;
        String name;
        long keyBits;
        boolean aead;
        enter();
        try {
            Object n = call(prim, "getAlgorithmName");
            if (n == null) return;
            name = n.toString();
            keyBits = keyBytes(params) * 8L;
            aead = params != null && params.getClass().getSimpleName().startsWith("AEAD");
        } finally {
            exit();
        }
        if (kind.equals("mac") && name.regionMatches(true, 0, "Poly1305", 0, 8) && insideChaChaPoly()) return; // the AEAD's MAC
        if (!aead && kind.equals("cipher") && name.regionMatches(true, 0, "ChaCha", 0, 6)) aead = insideChaChaPoly();
        bcAct(prim.getClass(), BC_PRIMITIVE, name, keyBits, 0, aead ? kind + ";aead" : kind);
    }

    private static final ThreadLocal<int[]> CHACHA_POLY = new ThreadLocal<int[]>() {
        @Override
        protected int[] initialValue() {
            return new int[1];
        }
    };

    public static void enterChaChaPoly() {
        CHACHA_POLY.get()[0]++;
    }

    public static void exitChaChaPoly() {
        int[] d = CHACHA_POLY.get();
        if (d[0] > 0) d[0]--;
    }

    /**
     * BC's {@code ChaCha20Poly1305} keys its ChaCha engine with plain {@code ParametersWithIV},
     * the same call as raw ChaCha20, and its Poly1305 like a standalone MAC. Tracked via a
     * thread-local depth counter incremented on {@code ChaCha20Poly1305.init/doFinal/reset} and
     * decremented on exit (including on exception) so no stack walk is needed.
     */
    private static boolean insideChaChaPoly() {
        return CHACHA_POLY.get()[0] > 0;
    }

    /** BC {@code HMac.init}: the HMAC rule (digest, key length). */
    public static void bcHmac(Object mac, Object params) {
        if (inside()) return;
        String digest;
        int len;
        enter();
        try {
            Object d = call(call(mac, "getUnderlyingDigest"), "getAlgorithmName");
            if (d == null) return;
            digest = d.toString();
            len = keyBytes(params);
        } finally {
            exit();
        }
        bcAct(mac.getClass(), HMAC, digest, len, 0, "");
    }

    private static final ConcurrentHashMap<Class<?>, Field> HMAC_FIELD = new ConcurrentHashMap<Class<?>, Field>();

    /** BC {@code PBEParametersGenerator.init(password, salt, iterations)} for PBKDF2. */
    public static void bcPbe(Object gen, Object salt, int iterations) {
        if (inside() || !gen.getClass().getSimpleName().equals("PKCS5S2ParametersGenerator")) return;
        String digest = "SHA-1";
        enter();
        try {
            Field f = HMAC_FIELD.get(gen.getClass());
            if (f == null) {
                f = gen.getClass().getDeclaredField("hMac");
                f.setAccessible(true);
                HMAC_FIELD.put(gen.getClass(), f);
            }
            Object d = call(call(f.get(gen), "getUnderlyingDigest"), "getAlgorithmName");
            if (d != null) digest = d.toString();
        } catch (Throwable t) {
            // keep the BC default
        } finally {
            exit();
        }
        int saltLen = salt instanceof byte[] ? ((byte[]) salt).length : -1;
        bcAct(gen.getClass(), PBKDF2, digest, iterations, saltLen, "");
    }

    /** BC {@code RSAKeyPairGenerator / ECKeyPairGenerator.generateKeyPair}: the real key. */
    public static void bcKeyPair(Object gen, Object pair) {
        if (inside() || pair == null) return;
        int op;
        String alg = "";
        long a = 0, b = 0;
        enter();
        try {
            Object pub = call(pair, "getPublic");
            Object mod = call(pub, "getModulus");
            if (mod instanceof BigInteger) {
                op = RSA;
                alg = "RSA";
                a = ((BigInteger) mod).bitLength();
                Object e = call(pub, "getExponent");
                b = e instanceof BigInteger && ((BigInteger) e).bitLength() < 63 ? ((BigInteger) e).longValue() : -1;
            } else {
                String c = curveOf(call(pub, "getParameters"));
                if (c == null) return;
                op = EC;
                alg = c;
            }
        } finally {
            exit();
        }
        bcAct(gen.getClass(), op, alg, a, b, "KEYGEN");
    }

    /** BC {@code RSAKeyPairGenerator.init(params)}: raise a too-small strength. */
    public static Object bcUpgrade(Object params) {
        if (inside() || !rsaUpgrade || params == null
            || !params.getClass().getSimpleName().equals("RSAKeyGenerationParameters")) return params;
        enter();
        try {
            Object s = call(params, "getStrength");
            if (!(s instanceof Integer)) return params;
            int strength = (Integer) s;
            int b = raise(strength, "BC");
            if (b == strength) return params;
            Object e = call(params, "getPublicExponent"), rnd = call(params, "getRandom"), cert = call(params, "getCertainty");
            return params.getClass().getConstructor(BigInteger.class, SecureRandom.class, int.class, int.class)
                .newInstance(e, rnd, b, cert);
        } catch (Throwable t) {
            return params;
        } finally {
            exit();
        }
    }

    // ------------------------------------------------------------------ for the CLI / tests

    static Map<String, String> stats() {
        Map<String, String> m = new HashMap<String, String>();
        int n = CACHE.size() + CIPHER_128.size() + CIPHER_192.size() + CIPHER_256.size();
        for (ConcurrentHashMap<String, String> c : JCA_CACHE.values()) n += c.size();
        m.put("cache", String.valueOf(n));
        return m;
    }

    private static volatile Provider[] cachedProviders;

    /** {@code Security.addProvider / insertProviderAt / removeProvider}: invalidate provider caches. */
    public static void providersChanged() {
        allowGen++;
        cachedProviders = null;
        Names.clearProviderCaches();
    }

    static Provider[] providers() {
        Provider[] p = cachedProviders;
        if (p != null) return p;
        enter();
        try {
            p = Security.getProviders();
        } finally {
            exit();
        }
        cachedProviders = p;
        return p;
    }
}
