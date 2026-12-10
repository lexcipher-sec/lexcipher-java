import java.lang.reflect.Constructor;
import java.math.BigInteger;
import java.security.*;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.*;
import java.util.UUID;
import javax.crypto.*;
import javax.crypto.spec.*;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.*;
import org.bouncycastle.crypto.engines.*;
import org.bouncycastle.crypto.generators.*;
import org.bouncycastle.crypto.macs.*;
import org.bouncycastle.crypto.params.*;

/**
 * Integration suite: run under the agent with one of the test policies.
 *
 *   java -javaagent:lexcipher-agent.jar -cp suite:bcprov.jar Suite (strict|strict-noupgrade|audit|closed)
 *
 * Every case states what the policy must do. Exit status 1 if any case differs.
 */
public class Suite {
    interface X { Object run() throws Exception; }
    enum E { ALLOW, DENY }
    static int bad, total;
    static String mode;

    static void t(String name, E expect, X f) {
        total++;
        String got;
        boolean allowed;
        try {
            Object o = f.run();
            allowed = true;
            got = "allowed" + (o instanceof String ? " (" + o + ")" : "");
        } catch (Throwable e) {
            Throwable c = e;
            while (c.getCause() != null) c = c.getCause();
            allowed = false;
            got = "refused  " + c.getClass().getSimpleName() + ": " + c.getMessage();
        }
        boolean ok = allowed == (expect == E.ALLOW);
        if (!ok) bad++;
        System.out.printf("%s %-62s %s%n", ok ? "  ok " : "  XX ", name, got.length() > 120 ? got.substring(0, 120) : got);
    }

    /** Strict: denied; audit policy: allowed (and reported); no policy: denied. */
    static E strict(E e) {
        return mode.equals("audit") ? E.ALLOW : e;
    }

    static KeyPair rsaGen(String prov, int bits) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA", prov);
        g.initialize(bits);
        return g.generateKeyPair();
    }

    static KeyPair rsa1024() throws Exception {
        return rsaImported(1024);
    }

    /** An RSA key pair of {@code bits} built from primes, never through a KeyPairGenerator. */
    static KeyPair rsaImported(int bits) throws Exception {
        KeyFactory kf = KeyFactory.getInstance("RSA");
        SecureRandom r = new SecureRandom();
        BigInteger p = BigInteger.probablePrime(bits / 2, r), q = BigInteger.probablePrime(bits / 2, r);
        BigInteger n = p.multiply(q), e = BigInteger.valueOf(65537);
        BigInteger d = e.modInverse(p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE)));
        return new KeyPair(kf.generatePublic(new RSAPublicKeySpec(n, e)), kf.generatePrivate(new RSAPrivateKeySpec(n, d)));
    }

    static String xmlSignRsa1024() throws Exception {
        javax.xml.parsers.DocumentBuilderFactory dbf = javax.xml.parsers.DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        org.w3c.dom.Document doc = dbf.newDocumentBuilder().newDocument();
        doc.appendChild(doc.createElement("doc"));
        javax.xml.crypto.dsig.XMLSignatureFactory fac = javax.xml.crypto.dsig.XMLSignatureFactory.getInstance("DOM");
        javax.xml.crypto.dsig.Reference ref = fac.newReference("",
            fac.newDigestMethod(javax.xml.crypto.dsig.DigestMethod.SHA256, null),
            java.util.Collections.singletonList(fac.newTransform(
                javax.xml.crypto.dsig.Transform.ENVELOPED,
                (javax.xml.crypto.dsig.spec.TransformParameterSpec) null)),
            null, null);
        javax.xml.crypto.dsig.SignedInfo si = fac.newSignedInfo(
            fac.newCanonicalizationMethod(
                javax.xml.crypto.dsig.CanonicalizationMethod.INCLUSIVE,
                (javax.xml.crypto.dsig.spec.C14NMethodParameterSpec) null),
            fac.newSignatureMethod("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", null),
            java.util.Collections.singletonList(ref));
        javax.xml.crypto.dsig.dom.DOMSignContext dsc =
            new javax.xml.crypto.dsig.dom.DOMSignContext(rsa1024().getPrivate(), doc.getDocumentElement());
        dsc.setProperty("org.jcp.xml.dsig.secureValidation", Boolean.FALSE);
        fac.newXMLSignature(si, null).sign(dsc);
        return "signed";
    }

    private static KeyPair RSA3072;

    static KeyPair rsa3072() throws Exception {
        if (RSA3072 == null) RSA3072 = rsaGen("SunRsaSign", 3072);
        return RSA3072;
    }

    static byte[] pssSign(String prov, PSSParameterSpec spec, boolean paramFirst) throws Exception {
        PrivateKey k = rsa3072().getPrivate();
        Signature s = Signature.getInstance("RSASSA-PSS", prov);
        if (paramFirst && spec != null) s.setParameter(spec);
        s.initSign(k);
        if (!paramFirst && spec != null) s.setParameter(spec);
        s.update((byte) 1);
        return s.sign();
    }

    static byte[] pbeCipher(int iterations, int saltLen, boolean viaAlgParams) throws Exception {
        SecretKey k = SecretKeyFactory.getInstance("PBEWithHmacSHA256AndAES_128")
            .generateSecret(new PBEKeySpec("p".toCharArray()));
        PBEParameterSpec spec = new PBEParameterSpec(new byte[saltLen], iterations, new IvParameterSpec(new byte[16]));
        Cipher c = Cipher.getInstance("PBEWithHmacSHA256AndAES_128");
        if (viaAlgParams) {
            AlgorithmParameters ap = AlgorithmParameters.getInstance("PBEWithHmacSHA256AndAES_128");
            ap.init(spec);
            c.init(Cipher.ENCRYPT_MODE, k, ap);
        } else {
            c.init(Cipher.ENCRYPT_MODE, k, spec);
        }
        return c.doFinal(new byte[1]);
    }

    /** A PBE key that carries its own count and salt (javax.crypto.interfaces.PBEKey). */
    static final class CountedPbeKey implements javax.crypto.interfaces.PBEKey {
        final int count;
        CountedPbeKey(int count) { this.count = count; }
        public char[] getPassword() { return "p".toCharArray(); }
        public byte[] getSalt() { return new byte[16]; }
        public int getIterationCount() { return count; }
        public String getAlgorithm() { return "PBEWithHmacSHA256AndAES_128"; }
        public String getFormat() { return "RAW"; }
        public byte[] getEncoded() { return new byte[] {'p'}; }
    }

    /** Cipher.init without parameters: the count comes from the key or SunJCE's default (4096). */
    static byte[] pbeNoParams(SecretKey k) throws Exception {
        Cipher c = Cipher.getInstance("PBEWithHmacSHA256AndAES_128");
        c.init(Cipher.ENCRYPT_MODE, k);
        return c.doFinal(new byte[1]);
    }

    static SecretKey pbeKeyWithoutCount() throws Exception {
        return SecretKeyFactory.getInstance("PBEWithHmacSHA256AndAES_128").generateSecret(new PBEKeySpec("p".toCharArray()));
    }

    /** Signature.update on a non-PSS object after PSS was seen: must stay allowed and unaffected. */
    static byte[] ecdsaAfterPss() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(3072);
        KeyPair rsa = g.generateKeyPair();
        Signature p = Signature.getInstance("RSASSA-PSS");
        p.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
        p.initSign(rsa.getPrivate());
        p.update((byte) 1);
        p.sign();
        KeyPairGenerator e = KeyPairGenerator.getInstance("EC");
        e.initialize(new ECGenParameterSpec("secp384r1"));
        Signature s = Signature.getInstance("SHA384withECDSA");
        s.initSign(e.generateKeyPair().getPrivate());
        for (int i = 0; i < 1000; i++) s.update((byte) i);
        return s.sign();
    }

    /** {@code new} on a provider class by reflection: no service, no getInstance. */
    static Object make(String cls) throws Exception {
        Constructor<?> c = Class.forName(cls).getDeclaredConstructor();
        c.setAccessible(true);
        return c.newInstance();
    }

    /** Whether an action completes (used to compare a bypass with the API it bypasses). */
    static boolean completes(X f) {
        try {
            f.run();
            return true;
        } catch (Throwable e) {
            return false;
        }
    }

    static Object spi(String type, String alg) throws Exception {
        for (Provider p : Security.getProviders()) {
            Provider.Service s = p.getService(type, alg);
            if (s != null) return s.newInstance(null);
        }
        throw new NoSuchAlgorithmException(alg);
    }

    // ------------------------------------------------------------ edge cases (helpers)

    /**
     * The refusal must be {@code want}: applications catch the checked JCA exceptions, so a
     * policy refusal of another type would escape their error handling. Allowed under audit.
     */
    static Object refusedAs(Class<? extends Throwable> want, X f) throws Exception {
        Object o;
        try {
            o = f.run();
        } catch (Exception e) {
            if (want.isInstance(e)) return "refused as " + want.getSimpleName();
            throw new IllegalStateException("refused as " + e.getClass().getName() + ", expected " + want.getName(), e);
        }
        if (!mode.equals("audit")) throw new IllegalStateException("not refused: " + o);
        return "allowed under audit";
    }

    static byte[] pbkdf2(String alg, int iterations, int saltLen) throws Exception {
        return SecretKeyFactory.getInstance(alg)
            .generateSecret(new PBEKeySpec("p".toCharArray(), new byte[saltLen], iterations, 256)).getEncoded();
    }

    static byte[] sym(String transformation, int keyBytes, String alg) throws Exception {
        Cipher c = Cipher.getInstance(transformation);
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[keyBytes], alg));
        return c.doFinal(new byte[16]);
    }

    static byte[] rsaEncrypt(String transformation, PublicKey k) throws Exception {
        Cipher c = Cipher.getInstance(transformation);
        c.init(Cipher.ENCRYPT_MODE, k);
        return c.doFinal(new byte[1]);
    }

    static KeyPair gen(String alg, AlgorithmParameterSpec spec) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(alg);
        if (spec != null) g.initialize(spec);
        return g.generateKeyPair();
    }

    /** Key agreement between two fresh key pairs of {@code kpg}/{@code spec}. */
    static byte[] agree(String kpg, AlgorithmParameterSpec spec, String ka) throws Exception {
        KeyPair a = gen(kpg, spec), b = gen(kpg, spec);
        KeyAgreement x = KeyAgreement.getInstance(ka);
        x.init(a.getPrivate());
        x.doPhase(b.getPublic(), true);
        return x.generateSecret();
    }

    static byte[] signVerify(String alg, KeyPair kp) throws Exception {
        Signature s = Signature.getInstance(alg);
        s.initSign(kp.getPrivate());
        s.update((byte) 1);
        byte[] sig = s.sign();
        Signature v = Signature.getInstance(alg);
        v.initVerify(kp.getPublic());
        v.update((byte) 1);
        if (!v.verify(sig)) throw new IllegalStateException("signature does not verify");
        return sig;
    }

    /** A Signature object refused for a weak key must still work for a strong key afterwards. */
    static byte[] reinitAfterDenial() throws Exception {
        Signature s = Signature.getInstance("SHA256withRSA");
        try {
            s.initSign(rsa1024().getPrivate());
        } catch (InvalidKeyException expected) {
            // refused by the policy (strict); audit lets it through, then the re-init replaces it
        }
        KeyPair kp = rsa3072();
        s.initSign(kp.getPrivate());
        s.update((byte) 1);
        byte[] sig = s.sign();
        Signature v = Signature.getInstance("SHA256withRSA");
        v.initVerify(kp.getPublic());
        v.update((byte) 1);
        if (!v.verify(sig)) throw new IllegalStateException("signature does not verify");
        return sig;
    }

    /** Threads mixing an allowed and a denied algorithm: every call gets its own, right answer. */
    static String threads() throws Exception {
        final int n = 8, rounds = 300;
        final java.util.concurrent.atomic.AtomicInteger wrong = new java.util.concurrent.atomic.AtomicInteger();
        final java.util.concurrent.atomic.AtomicReference<String> first = new java.util.concurrent.atomic.AtomicReference<String>();
        final boolean md5Allowed = mode.equals("audit");
        Thread[] ts = new Thread[n];
        for (int i = 0; i < n; i++) {
            ts[i] = new Thread(() -> {
                for (int r = 0; r < rounds; r++) {
                    try {
                        MessageDigest.getInstance("SHA-256").digest(new byte[1]);
                    } catch (Exception e) {
                        wrong.incrementAndGet();
                        first.compareAndSet(null, "SHA-256 refused: " + e);
                    }
                    boolean got;
                    try {
                        MessageDigest.getInstance("MD5");
                        got = true;
                    } catch (Exception e) {
                        got = false;
                    }
                    if (got != md5Allowed) {
                        wrong.incrementAndGet();
                        first.compareAndSet(null, "MD5 " + (got ? "allowed" : "refused"));
                    }
                }
            });
            ts[i].start();
        }
        for (Thread t : ts) t.join();
        if (wrong.get() != 0) throw new IllegalStateException(wrong.get() + " wrong answers, first: " + first.get());
        return n * rounds * 2 + " calls";
    }

    /** An application provider: its own MessageDigest class, registered under MD5 and an unknown name. */
    public static final class OwnDigest extends MessageDigest {
        public OwnDigest() { super("MD5"); }
        protected void engineUpdate(byte b) { }
        protected void engineUpdate(byte[] b, int off, int len) { }
        protected byte[] engineDigest() { return new byte[16]; }
        protected void engineReset() { }
    }

    /** A MessageDigest class no provider names yet; {@link #lateProvider} registers it as MD5 later. */
    public static final class LateDigest extends MessageDigest {
        public LateDigest() { super("MD5"); }
        protected void engineUpdate(byte b) { }
        protected void engineUpdate(byte[] b, int off, int len) { }
        protected byte[] engineDigest() { return new byte[16]; }
        protected void engineReset() { }
    }

    @SuppressWarnings("deprecation")
    static Provider lateProvider() {
        Provider p = new Provider("SuiteLate", 1.0, "provider added after its class was used") { };
        p.put("MessageDigest.MD5", LateDigest.class.getName());
        return p;
    }

    /** {@code n} allowed calls: the agent remembers an allowed answer after the first. */
    static Object warm(int n) throws Exception {
        Mac m = Mac.getInstance("HmacSHA256");
        SecretKeySpec k = new SecretKeySpec(new byte[32], "HmacSHA256");
        for (int i = 0; i < n; i++) {
            MessageDigest.getInstance("SHA-256");
            Cipher.getInstance("AES/GCM/NoPadding");
            Signature.getInstance("SHA256withECDSA");
            m.init(k);
        }
        return n + " rounds";
    }

    @SuppressWarnings("deprecation")
    static Provider ownProvider() {
        Provider p = new Provider("SuiteOwn", 1.0, "application provider") { };
        p.put("MessageDigest.MD5", OwnDigest.class.getName());
        p.put("MessageDigest.SUITE-HASH", OwnDigest.class.getName());
        return p;
    }

    static void dig(Digest d) {
        d.update((byte) 1);
        d.doFinal(new byte[d.getDigestSize()], 0);
    }

    /** The weak suite must be gone under an enforced policy and still there under audit. */
    static String kept(String[] suites, String weak) {
        boolean has = false; // the JDK may report a suite under its SSL_ alias
        for (String x : suites) has |= x.substring(x.indexOf('_')).equals(weak.substring(weak.indexOf('_')));
        if (has != mode.equals("audit")) throw new IllegalStateException("enabled: " + java.util.Arrays.toString(suites));
        return java.util.Arrays.toString(suites);
    }

    /** Under an enforced policy, a generated key below the RSA minimum (3072) is a failure. */
    static String strong(KeyPair kp) {
        String b = bits(kp);
        int n = Integer.parseInt(b.substring(4));
        if (!mode.equals("audit") && n < 3072) throw new IllegalStateException("weak key returned: " + b);
        return b;
    }

    static String bits(KeyPair kp) {
        return "RSA-" + ((RSAPublicKey) kp.getPublic()).getModulus().bitLength();
    }

    // ------------------------------------------------------------ X.509 (tests/java/pki.sh)
    static final String PKI = "/w/pki/";
    static final char[] PW = "changeit".toCharArray();

    static java.security.cert.X509Certificate pem(String f) throws Exception {
        try (java.io.InputStream in = new java.io.FileInputStream(PKI + f)) {
            return (java.security.cert.X509Certificate) java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
    }

    /** Validate (or build) the path leaf ← anchor; returns the leaf's signature algorithm. */
    static String path(String leaf, String anchor, boolean build) throws Exception {
        return chainPath(anchor, build, leaf);
    }

    /** Validates (or builds) {@code certs}, leaf first, up to {@code anchor}. */
    static String chainPath(String anchor, boolean build, String... certs) throws Exception {
        java.util.List<java.security.cert.X509Certificate> l = new java.util.ArrayList<>();
        for (String c : certs) l.add(pem(c));
        java.util.Set<java.security.cert.TrustAnchor> ta =
            java.util.Collections.singleton(new java.security.cert.TrustAnchor(pem(anchor), null));
        if (build) {
            java.security.cert.X509CertSelector sel = new java.security.cert.X509CertSelector();
            sel.setCertificate(l.get(0));
            java.security.cert.PKIXBuilderParameters bp = new java.security.cert.PKIXBuilderParameters(ta, sel);
            bp.setRevocationEnabled(false);
            bp.addCertStore(java.security.cert.CertStore.getInstance("Collection",
                new java.security.cert.CollectionCertStoreParameters(l)));
            java.security.cert.CertPathBuilder.getInstance("PKIX").build(bp);
        } else {
            java.security.cert.PKIXParameters pp = new java.security.cert.PKIXParameters(ta);
            pp.setRevocationEnabled(false);
            java.security.cert.CertPath cp = java.security.cert.CertificateFactory.getInstance("X.509").generateCertPath(l);
            java.security.cert.CertPathValidator.getInstance("PKIX").validate(cp, pp);
        }
        return l.get(0).getSigAlgName();
    }

    /** The digest in a certificate's RSASSA-PSS parameters, read without the agent's help. */
    static String pssDigest(String f) throws Exception {
        byte[] p = pem(f).getSigAlgParams();
        java.security.AlgorithmParameters ap = java.security.AlgorithmParameters.getInstance("RSASSA-PSS");
        ap.init(p);
        return ap.getParameterSpec(java.security.spec.PSSParameterSpec.class).getDigestAlgorithm();
    }

    /**
     * Strict: {@code f} must be refused by the chain rule with a message containing {@code text}
     * (which certificate, which digest). Otherwise it must succeed; with no valid policy the
     * refusal is passed on, so the case expects {@code OK}.
     */
    static Object chainRefused(String text, X f) throws Exception {
        boolean refuse = mode.startsWith("strict");
        Object o;
        try {
            o = f.run();
        } catch (Exception e) {
            StringBuilder m = new StringBuilder();
            for (Throwable c = e; c != null; c = c.getCause()) m.append(c.getMessage()).append(" | ");
            if (refuse && chainRule(e) && m.indexOf(text) >= 0) return "refused: " + text;
            throw e;
        }
        if (refuse) throw new IllegalStateException("not refused by x509.chain_signature: " + o);
        return o;
    }

    static KeyStore store(String f) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (java.io.InputStream in = new java.io.FileInputStream(PKI + f)) {
            ks.load(in, PW);
        }
        return ks;
    }

    /** TLS 1.3 on loopback, server certificate from {@code keystore}, the test anchor trusted. */
    static String tls(String keystore) throws Exception {
        javax.net.ssl.KeyManagerFactory kmf = javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(store(keystore), PW);
        javax.net.ssl.TrustManagerFactory tmf = javax.net.ssl.TrustManagerFactory.getInstance("PKIX");
        tmf.init(store("trust.p12"));
        javax.net.ssl.SSLContext ctx = javax.net.ssl.SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        final javax.net.ssl.SSLServerSocket ss = (javax.net.ssl.SSLServerSocket)
            ctx.getServerSocketFactory().createServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress());
        ss.setSoTimeout(20000);
        Thread server = new Thread(() -> {
            try (javax.net.ssl.SSLSocket so = (javax.net.ssl.SSLSocket) ss.accept()) {
                so.startHandshake();
                so.getOutputStream().write(1);
                so.getOutputStream().flush();
            } catch (Exception e) {
                // the client reports the failure
            }
        });
        server.setDaemon(true);
        server.start();
        try (javax.net.ssl.SSLSocket c = (javax.net.ssl.SSLSocket) ctx.getSocketFactory().createSocket("localhost", ss.getLocalPort())) {
            c.setSoTimeout(20000);
            javax.net.ssl.SSLParameters sp = c.getSSLParameters();
            sp.setEndpointIdentificationAlgorithm("HTTPS");
            c.setSSLParameters(sp);
            c.startHandshake();
            if (c.getInputStream().read() != 1) throw new IllegalStateException("no data");
            return c.getSession().getProtocol() + " " + c.getSession().getCipherSuite();
        } finally {
            ss.close();
        }
    }

    /** Was this refused by x509.chain_signature (the agent's hook or the JDK's Layer 1 entry)? */
    static boolean chainRule(Throwable e) {
        for (Throwable c = e; c != null; c = c.getCause()) {
            String m = String.valueOf(c.getMessage());
            if (m.contains("x509.chain_signature") || m.contains("Algorithm constraints check failed on signature algorithm")
                    || m.contains("Usage constraint TLSServer check failed")) return true;
        }
        return false;
    }

    static int javaFeature() {
        String v = System.getProperty("java.specification.version");
        return v.startsWith("1.") ? Integer.parseInt(v.substring(2)) : Integer.parseInt(v);
    }

    /**
     * A DH key pair on a {@code bits}-bit odd modulus, built from specs, never generated. Not a
     * real group: only {@code KeyAgreement.init} is called with it, where the size is judged.
     */
    static KeyPair dhImported(int bits) throws Exception {
        BigInteger p = BigInteger.ONE.shiftLeft(bits - 1).add(BigInteger.valueOf(0xD3));
        BigInteger g = BigInteger.valueOf(2), x = BigInteger.valueOf(0x12345679);
        KeyFactory kf = KeyFactory.getInstance("DH");
        return new KeyPair(kf.generatePublic(new javax.crypto.spec.DHPublicKeySpec(g.modPow(x, p), p, g)),
            kf.generatePrivate(new javax.crypto.spec.DHPrivateKeySpec(x, p, g)));
    }

    static String dhInit(int bits) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("DH");
        ka.init(dhImported(bits).getPrivate());
        return "init";
    }

    static String dhGen(int bits) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("DH");
        g.initialize(bits);
        KeyPair kp = g.generateKeyPair();
        return "DH-" + ((javax.crypto.interfaces.DHKey) kp.getPublic()).getParams().getP().bitLength();
    }

    /** Refused, and by lexcipher for {@code why} (not by the JDK's own limits). */
    static String refusedFor(String why, X f) throws Exception {
        Object o;
        try {
            o = f.run();
        } catch (Exception e) {
            Throwable c = e;
            while (c.getCause() != null) c = c.getCause();
            String m = String.valueOf(c.getMessage());
            if (m.contains("lexcipher") && m.contains(why)) return "refused: " + why;
            throw new IllegalStateException("refused for another reason: " + m, e);
        }
        throw new IllegalStateException("not refused: " + o);
    }

    /** An RSA public key with a {@code bits}-bit modulus that no provider would generate. */
    static java.security.interfaces.RSAPublicKey rsaPublicOnly(final int bits) {
        return new java.security.interfaces.RSAPublicKey() {
            public BigInteger getModulus() { return BigInteger.ONE.shiftLeft(bits - 1).setBit(0); }
            public BigInteger getPublicExponent() { return BigInteger.valueOf(65537); }
            public String getAlgorithm() { return "RSA"; }
            public String getFormat() { return null; }
            public byte[] getEncoded() { return null; }
        };
    }

    /**
     * Mode {@code dh-size} (policy strict-dh3072): DH is allowed, from 3072 to 8192 bits.
     * Java 8 has no precomputed 3072-bit DH parameters, so key generation is left to 9+.
     */
    static void dhSize() throws Exception {
        E A = E.ALLOW;
        t("KeyAgreement DH init, imported 2048-bit key (dh.keyexch)", A, () -> refusedFor("KeyTooSmall", () -> dhInit(2048)));
        t("KeyAgreement DH init, imported 3072-bit key", A, () -> dhInit(3072));
        t("KeyAgreement DH init, imported 8192-bit key", A, () -> dhInit(8192));
        if (javaFeature() >= 9) {
            t("KeyPairGenerator DH 2048 (dh.keygen)", A, () -> refusedFor("KeyTooSmall", () -> dhGen(2048)));
            t("KeyPairGenerator DH 3072", A, () -> dhGen(3072));
            t("DH agreement, two 3072-bit keys", A, () -> {
                KeyPairGenerator g = KeyPairGenerator.getInstance("DH");
                g.initialize(3072);
                KeyPair a = g.generateKeyPair();
                KeyPairGenerator g2 = KeyPairGenerator.getInstance("DH");
                g2.initialize(((javax.crypto.interfaces.DHKey) a.getPublic()).getParams());
                KeyPair b = g2.generateKeyPair();
                KeyAgreement ka = KeyAgreement.getInstance("DH");
                ka.init(a.getPrivate());
                ka.doPhase(b.getPublic(), true);
                return ka.generateSecret().length + " bytes";
            });
        }
        t("KeyAgreement ECDH unaffected by the DH rule", A, () -> agree("EC", new ECGenParameterSpec("secp384r1"), "ECDH").length + " bytes");
        System.out.println(bad == 0 ? "RESULT: " + total + " cases as expected" : "RESULT: " + bad + " of " + total + " unexpected");
        System.exit(bad == 0 ? 0 : 1);
    }

    public static void main(String[] a) throws Exception {
        mode = a[0];
        boolean closed = mode.equals("closed");
        boolean upgrade = mode.equals("strict"); // only an enforced keygen rule raises sizes
        E D = E.DENY, A = E.ALLOW;
        // `closed`: no valid policy, every application call is refused.
        E OK = closed ? D : A;
        System.out.println("java " + System.getProperty("java.version") + ", policy mode " + mode);
        Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
        if (mode.equals("dh-size")) {
            dhSize();
            return;
        }

        System.out.println("-- JDK providers");
        t("MessageDigest SHA-256", OK, () -> MessageDigest.getInstance("SHA-256").digest(new byte[1]));
        t("MessageDigest MD5", strict(D), () -> MessageDigest.getInstance("MD5"));
        t("MessageDigest SHA-1 (audit)", OK, () -> MessageDigest.getInstance("SHA-1"));
        t("MessageDigest md5 (lower case)", strict(D), () -> MessageDigest.getInstance("md5"));
        t("MessageDigest OID 1.2.840.113549.2.5 (MD5)", strict(D), () -> MessageDigest.getInstance("1.2.840.113549.2.5"));
        t("MessageDigest MD2", strict(D), () -> MessageDigest.getInstance("MD2"));
        t("UUID.nameUUIDFromBytes (MD5 in java.util)", strict(D), () -> UUID.nameUUIDFromBytes(new byte[1]));
        // SecureRandom: the policy's rand table. SHA1PRNG is not an SP 800-90A DRBG; it is refused
        // only with -Dlexcipher.securerandom=enforce (run as strict-noupgrade), reported otherwise.
        // Without a valid policy (closed) randomness keeps working.
        boolean randEnforce = "enforce".equals(System.getProperty("lexcipher.securerandom"));
        E rnd = randEnforce && mode.startsWith("strict") ? D : A;
        t("new SecureRandom() (platform source: SEED-SRC)", A, () -> { SecureRandom r = new SecureRandom(); r.nextInt(); return r.getAlgorithm(); });
        t("SecureRandom.getInstance(SHA1PRNG)" + (randEnforce ? " (enforce)" : " (audit only)"), rnd, () -> { SecureRandom.getInstance("SHA1PRNG").nextInt(); return null; });
        t("SecureRandom.getInstance(NativePRNGNonBlocking)", A, () -> { SecureRandom.getInstance("NativePRNGNonBlocking").nextInt(); return null; });
        t("SecureRandom.getInstanceStrong()", A, () -> { SecureRandom r = SecureRandom.getInstanceStrong(); r.nextInt(); return r.getAlgorithm(); });
        if (javaFeature() >= 9) t("SecureRandom.getInstance(DRBG) (Hash_DRBG)", A, () -> { SecureRandom.getInstance("DRBG").nextInt(); return null; });
        // BC's DRBG also reports to BC's own constraints, which refuse every BC service without a policy.
        t("SecureRandom.getInstance(DEFAULT, BC) (BC Hash DRBG)", OK, () -> { SecureRandom.getInstance("DEFAULT", "BC").nextInt(); return null; });
        t("SecureRandom SHA1PRNG via Provider.Service.newInstance", rnd, () -> spi("SecureRandom", "SHA1PRNG"));
        t("JDK internals keep their randomness (RSA keygen inside SunRsaSign)", OK, () -> bits(rsaGen("SunRsaSign", 3072)));
        t("Cipher AES/GCM 128", OK, () -> { Cipher c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "AES"), new GCMParameterSpec(128, new byte[12])); return c.doFinal(new byte[1]); });
        t("Cipher AES/ECB (ECB not allowed)", strict(D), () -> { Cipher.getInstance("AES/ECB/PKCS5Padding").init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "AES")); return null; });
        t("Cipher AES (no mode = ECB) init", strict(D), () -> { Cipher.getInstance("AES").init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "AES")); return null; });
        t("Cipher DESede/CBC", strict(D), () -> { Cipher.getInstance("DESede/CBC/PKCS5Padding").init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[24], "DESede")); return null; });
        t("Cipher ARCFOUR", strict(D), () -> Cipher.getInstance("ARCFOUR"));
        t("KeyPairGenerator RSA 3072", OK, () -> bits(rsaGen("SunRsaSign", 3072)));
        t("KeyPairGenerator RSA 2048 " + (upgrade ? "(raised to 3072)" : "(upgrade off)"), upgrade || mode.equals("audit") ? A : D, () -> {
            String b = bits(rsaGen("SunRsaSign", 2048));
            if (upgrade && !b.equals("RSA-3072")) throw new IllegalStateException("not raised: " + b);
            return b;
        });
        t("KeyPairGenerator EC P-256", OK, () -> { KeyPairGenerator g = KeyPairGenerator.getInstance("EC"); g.initialize(new ECGenParameterSpec("secp256r1")); return g.generateKeyPair(); });
        t("Signature SHA256withRSA initSign, imported RSA-1024", strict(D), () -> { Signature s = Signature.getInstance("SHA256withRSA"); s.initSign(rsa1024().getPrivate()); s.update((byte) 1); return s.sign(); });
        t("Signature SHA256withRSA initVerify, RSA-1024 (audit)", OK, () -> { Signature s = Signature.getInstance("SHA256withRSA"); s.initVerify(rsa1024().getPublic()); return null; });
        t("Signature MD5withRSA", strict(D), () -> Signature.getInstance("MD5withRSA"));
        t("Mac HmacSHA256, 32-byte key", OK, () -> { Mac m = Mac.getInstance("HmacSHA256"); m.init(new SecretKeySpec(new byte[32], "HmacSHA256")); return m.doFinal(); });
        t("Mac HmacSHA256, 4-byte key (hmac rule audit)", OK, () -> { Mac m = Mac.getInstance("HmacSHA256"); m.init(new SecretKeySpec(new byte[4], "HmacSHA256")); return m.doFinal(); });
        t("Mac HmacMD5", strict(D), () -> { Mac m = Mac.getInstance("HmacMD5"); m.init(new SecretKeySpec(new byte[32], "HmacMD5")); return m.doFinal(); });
        t("KeyAgreement DH", strict(D), () -> KeyAgreement.getInstance("DH"));
        t("KeyAgreement DH init, imported 3072-bit key (DH table)", strict(D), () -> dhInit(3072));
        if (javaFeature() >= 9) t("KeyPairGenerator DH 3072 (DH table)", strict(D), () -> dhGen(3072));
        // rsa.asym_cipher max_bits 16384: a peer key no JDK would generate, refused before any math.
        if (mode.startsWith("strict")) {
            t("Cipher RSA OAEP init, 16448-bit public key (max_bits)", A,
                () -> refusedFor("KeyTooLarge", () -> { Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").init(Cipher.ENCRYPT_MODE, rsaPublicOnly(16448)); return null; }));
        }
        t("SecretKeyFactory PBKDF2WithHmacSHA256, 600000 iterations", OK, () -> SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(new PBEKeySpec("p".toCharArray(), new byte[16], 600000, 256)));
        t("SecretKeyFactory PBKDF2WithHmacSHA256, 1 iteration", strict(D), () -> SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(new PBEKeySpec("p".toCharArray(), new byte[16], 1, 256)));
        t("Cipher PBEWithHmacSHA256AndAES_128, PBEParameterSpec 100000", OK, () -> pbeCipher(100000, 16, false));
        t("Cipher PBEWithHmacSHA256AndAES_128, PBEParameterSpec 1 iter", strict(D), () -> pbeCipher(1, 16, false));
        t("Cipher PBEWithHmacSHA256AndAES_128, PBEParameterSpec 8B salt", strict(D), () -> pbeCipher(100000, 8, false));
        t("Cipher PBEWithHmacSHA256AndAES_128, AlgorithmParameters 1 it", strict(D), () -> pbeCipher(1, 16, true));
        // #27 follow-up: no parameters → SunJCE uses the key's count, or 4096 (below 10000).
        t("Cipher PBEWithHmacSHA256AndAES_128, init without params (default 4096)", strict(D), () -> pbeNoParams(pbeKeyWithoutCount()));
        t("Cipher PBEWithHmacSHA256AndAES_128, init without params, key count 100000", OK, () -> pbeNoParams(new CountedPbeKey(100000)));
        t("Cipher PBEWithHmacSHA256AndAES_128, init without params, key count 1000", strict(D), () -> pbeNoParams(new CountedPbeKey(1000)));
        t("Cipher PBEWithHmacSHA256AndAES_128, PBEParameterSpec count 0 (= 4096)", strict(D), () -> pbeCipher(0, 16, false));
        t("SHA384withECDSA after RSASSA-PSS was used (PSS map not involved)", OK, Suite::ecdsaAfterPss);
        // Strict: DESede denied, SHA-1 only audited. The refusal must name both parts.
        t("PBEWithSHA1AndDESede: denial also reports the audited SHA-1", OK, () -> {
            try {
                SecretKeyFactory.getInstance("PBEWithSHA1AndDESede");
            } catch (NoSuchAlgorithmException e) {
                String m = String.valueOf(e.getMessage());
                if (m.contains("denied") && m.contains("audited")) return m;
                throw new IllegalStateException("message: " + m);
            }
            if (!mode.equals("audit")) throw new IllegalStateException("not refused");
            return "allowed under audit";
        });
        t("SecretKeyFactory PBEWithMD5AndDES", strict(D), () -> SecretKeyFactory.getInstance("PBEWithMD5AndDES").generateSecret(new PBEKeySpec("p".toCharArray(), new byte[8], 1000)));
        t("KeyGenerator DES", strict(D), () -> KeyGenerator.getInstance("DES").generateKey());
        t("Cipher RSA/ECB/PKCS1Padding, RSA-1024 public key", strict(D), () -> { Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding"); c.init(Cipher.ENCRYPT_MODE, rsa1024().getPublic()); return c.doFinal(new byte[1]); });
        t("SealedObject with DES", strict(D), () -> { Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding"); c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[8], "DES")); return new SealedObject("x", c); });
        t("SSLContext TLSv1.3", OK, () -> javax.net.ssl.SSLContext.getInstance("TLSv1.3"));
        t("SSLContext TLSv1 (below the minimum)", strict(D), () -> javax.net.ssl.SSLContext.getInstance("TLSv1"));
        t("SSLContext.getDefault + socket factory", OK, () -> javax.net.ssl.SSLContext.getDefault().getSocketFactory());
        t("SSLSocket.setEnabledCipherSuites: 3DES suite removed", OK, () -> {
            javax.net.ssl.SSLSocket so = (javax.net.ssl.SSLSocket) javax.net.ssl.SSLContext.getDefault().getSocketFactory().createSocket();
            so.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"});
            return kept(so.getEnabledCipherSuites(), "TLS_RSA_WITH_3DES_EDE_CBC_SHA");
        });
        t("SSLEngine.setEnabledCipherSuites: only a 3DES suite", strict(D), () -> {
            javax.net.ssl.SSLEngine en = javax.net.ssl.SSLContext.getDefault().createSSLEngine();
            en.setEnabledCipherSuites(new String[] {"TLS_RSA_WITH_3DES_EDE_CBC_SHA"});
            return java.util.Arrays.toString(en.getEnabledCipherSuites());
        });
        t("SSLParameters.setCipherSuites: RC4 suite removed", OK, () -> {
            javax.net.ssl.SSLParameters sp = new javax.net.ssl.SSLParameters();
            sp.setCipherSuites(new String[] {"TLS_AES_256_GCM_SHA384", "SSL_RSA_WITH_RC4_128_SHA"});
            return kept(sp.getCipherSuites(), "SSL_RSA_WITH_RC4_128_SHA");
        });

        System.out.println("-- edge cases");
        // Boundaries of the pbkdf2 rule (min_iterations 10000, min_salt_len 16, SHA-2 only).
        t("PBKDF2WithHmacSHA256: exactly 10000 iterations, 16-byte salt", OK, () -> pbkdf2("PBKDF2WithHmacSHA256", 10000, 16));
        t("PBKDF2WithHmacSHA256: 9999 iterations", strict(D), () -> pbkdf2("PBKDF2WithHmacSHA256", 9999, 16));
        t("PBKDF2WithHmacSHA256: 15-byte salt", strict(D), () -> pbkdf2("PBKDF2WithHmacSHA256", 10000, 15));
        t("PBKDF2WithHmacSHA512", OK, () -> pbkdf2("PBKDF2WithHmacSHA512", 10000, 16));
        t("PBKDF2WithHmacSHA1 (PRF not in the pbkdf2 rule)", strict(D), () -> pbkdf2("PBKDF2WithHmacSHA1", 10000, 16));
        // Symmetric modes: allow list has GCM, CCM, CTR, CBC, WRAP (not CFB / OFB).
        t("Cipher AES/CBC/PKCS5Padding, 256-bit key", OK, () -> sym("AES/CBC/PKCS5Padding", 32, "AES"));
        t("Cipher AES/CTR/NoPadding", OK, () -> sym("AES/CTR/NoPadding", 16, "AES"));
        t("Cipher AES/CFB/NoPadding (not allowed)", strict(D), () -> sym("AES/CFB/NoPadding", 16, "AES"));
        t("Cipher AES/OFB/NoPadding (not allowed)", strict(D), () -> sym("AES/OFB/NoPadding", 16, "AES"));
        t("Cipher AESWrap: wrap an AES key", OK, () -> { Cipher c = Cipher.getInstance("AESWrap"); c.init(Cipher.WRAP_MODE, new SecretKeySpec(new byte[16], "AES")); return c.wrap(new SecretKeySpec(new byte[16], "AES")); });
        t("Cipher DESede via getInstance(String, Provider)", strict(D), () -> Cipher.getInstance("DESede/CBC/PKCS5Padding", Security.getProvider("SunJCE")));
        t("MessageDigest MD5 via getInstance(String, \"SUN\")", strict(D), () -> MessageDigest.getInstance("MD5", "SUN"));
        // Digests.
        t("MessageDigest SHA-512/256", OK, () -> MessageDigest.getInstance("SHA-512/256").digest(new byte[1]));
        t("MessageDigest SHA-224 (audit)", OK, () -> MessageDigest.getInstance("SHA-224").digest(new byte[1]));
        if (javaFeature() >= 9) t("MessageDigest SHA3-256", OK, () -> MessageDigest.getInstance("SHA3-256").digest(new byte[1]));
        // RSA encryption: asym_cipher { min_bits 3072, paddings [oaep] }.
        t("Cipher RSA OAEP SHA-256, RSA-3072", OK, () -> rsaEncrypt("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", rsa3072().getPublic()));
        t("Cipher RSA OAEP SHA-256, imported RSA-2048", strict(D), () -> rsaEncrypt("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", rsaImported(2048).getPublic()));
        t("Cipher RSA PKCS1Padding, RSA-3072 (oaep only)", strict(D), () -> rsaEncrypt("RSA/ECB/PKCS1Padding", rsa3072().getPublic()));
        // RSA signatures and keys.
        t("Signature SHA224withRSA (denied in the signatures table)", strict(D), () -> Signature.getInstance("SHA224withRSA"));
        t("Signature SHA1withRSA initSign, RSA-3072 (SHA-1 not in rsa.sign)", strict(D), () -> signVerify("SHA1withRSA", rsa3072()));
        t("Signature SHA512withRSA sign + verify, RSA-3072", OK, () -> signVerify("SHA512withRSA", rsa3072()));
        t("Signature initSign(key, SecureRandom), RSA-1024", strict(D), () -> { Signature s = Signature.getInstance("SHA256withRSA"); s.initSign(rsa1024().getPrivate(), new SecureRandom()); return null; });
        t("KeyPairGenerator RSA 3072 with e=3 (min_e 65537)", strict(D), () -> gen("RSA", new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F0)));
        t("KeyPairGenerator RSA 3072 with e=65537 (spec)", OK, () -> bits(gen("RSA", new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4))));
        t("same Signature object: refused weak key, then a strong key signs", OK, Suite::reinitAfterDenial);
        // EC and the newer curves.
        t("KeyPairGenerator EC P-521", OK, () -> gen("EC", new ECGenParameterSpec("secp521r1")));
        t("KeyAgreement ECDH P-384", OK, () -> agree("EC", new ECGenParameterSpec("secp384r1"), "ECDH"));
        t("Signature SHA384withECDSA sign + verify, P-384", OK, () -> signVerify("SHA384withECDSA", gen("EC", new ECGenParameterSpec("secp384r1"))));
        t("Signature SHA224withECDSA (denied in the signatures table)", strict(D), () -> Signature.getInstance("SHA224withECDSA"));
        if (javaFeature() >= 11) {
            t("KeyAgreement X25519", OK, () -> agree("X25519", null, "X25519"));
            t("KeyPairGenerator X448 (not in keymgmt)", strict(D), () -> gen("X448", null));
            t("Cipher ChaCha20-Poly1305", OK, () -> { Cipher c = Cipher.getInstance("ChaCha20-Poly1305"); c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[32], "ChaCha20"), new IvParameterSpec(new byte[12])); return c.doFinal(new byte[1]); });
        }
        if (javaFeature() >= 15) {
            t("Signature Ed25519 sign + verify", OK, () -> signVerify("Ed25519", gen("Ed25519", null)));
            t("KeyPairGenerator Ed448 (not in keymgmt)", strict(D), () -> gen("Ed448", null));
        }
        // MACs: hmac rule (min_digest_bits 256) is audit-only.
        t("Mac HmacSHA1, 32-byte key (hmac rule audit)", OK, () -> { Mac m = Mac.getInstance("HmacSHA1"); m.init(new SecretKeySpec(new byte[32], "HmacSHA1")); return m.doFinal(); });
        t("Mac HmacSHA512, 64-byte key", OK, () -> { Mac m = Mac.getInstance("HmacSHA512"); m.init(new SecretKeySpec(new byte[64], "HmacSHA512")); return m.doFinal(); });
        // Application providers are policed by name like the JDK's.
        Security.addProvider(ownProvider());
        t("application provider registering MD5", strict(D), () -> MessageDigest.getInstance("MD5", "SuiteOwn"));
        t("application provider, name not in the registry (default deny)", strict(D), () -> MessageDigest.getInstance("SUITE-HASH", "SuiteOwn"));
        t("8 threads: SHA-256 always allowed, MD5 always " + (mode.equals("audit") ? "allowed" : "refused"), OK, Suite::threads);
        // Remembered allows: an allowed answer is remembered, a refusal never is, and a
        // provider change decides every remembered answer again.
        t("5000 allowed rounds (SHA-256, AES/GCM, SHA256withECDSA, HmacSHA256 init)", OK, () -> warm(5000));
        t("after 5000 allowed rounds: MessageDigest MD5", strict(D), () -> MessageDigest.getInstance("MD5"));
        t("after 5000 allowed rounds: MessageDigest MD5 again", strict(D), () -> MessageDigest.getInstance("MD5"));
        t("after 5000 allowed rounds: Cipher AES/ECB", strict(D), () -> Cipher.getInstance("AES/ECB/PKCS5Padding"));
        t("after 5000 allowed rounds: Mac HmacSHA256, 4-byte key (audit)", OK, () -> { Mac m = Mac.getInstance("HmacSHA256"); m.init(new SecretKeySpec(new byte[4], "HmacSHA256")); return m.doFinal(); });
        t("after 5000 allowed rounds: Mac HmacMD5", strict(D), () -> { Mac m = Mac.getInstance("HmacMD5"); m.init(new SecretKeySpec(new byte[32], "HmacMD5")); return m.doFinal(); });
        t("after 5000 allowed rounds: SHA1withRSA (audit)", OK, () -> Signature.getInstance("SHA1withRSA"));
        t("after 5000 allowed rounds: new OwnDigest() (MD5 in an application provider)", strict(D), () -> new OwnDigest());
        t("new LateDigest(): no provider names the class yet", A, () -> { new LateDigest(); return new LateDigest(); });
        Security.addProvider(lateProvider());
        t("new LateDigest() after a provider registers it as MD5", strict(D), () -> new LateDigest());
        Security.removeProvider("SuiteLate");
        t("MessageDigest SHA-256 after providers changed", OK, () -> MessageDigest.getInstance("SHA-256").digest(new byte[1]));
        if (javaFeature() >= 9) {
            // securerandom.drbg.config picks the mechanism "DRBG" stands for: a change is decided again.
            String drbg = Security.getProperty("securerandom.drbg.config");
            t("SecureRandom DRBG, 200 times", A, () -> { for (int i = 0; i < 200; i++) SecureRandom.getInstance("DRBG"); return SecureRandom.getInstance("DRBG").nextInt(); });
            Security.setProperty("securerandom.drbg.config", "CTR_DRBG");
            t("SecureRandom DRBG after securerandom.drbg.config=CTR_DRBG", A, () -> SecureRandom.getInstance("DRBG").nextInt());
            Security.setProperty("securerandom.drbg.config", drbg == null ? "" : drbg);
        }
        if (!closed) {
            // What applications catch: each refusal is the exception that call already declares.
            t("refusal type: MessageDigest.getInstance → NoSuchAlgorithmException", A, () -> refusedAs(NoSuchAlgorithmException.class, () -> MessageDigest.getInstance("MD5")));
            // A transformation naming a refused mode fails at getInstance; "AES" alone (ECB) only at init.
            t("refusal type: Cipher.getInstance(AES/ECB/…) → NoSuchAlgorithmException", A, () -> refusedAs(NoSuchAlgorithmException.class, () -> Cipher.getInstance("AES/ECB/PKCS5Padding")));
            t("refusal type: Cipher.init (\"AES\" = ECB) → InvalidKeyException", A, () -> refusedAs(InvalidKeyException.class, () -> sym("AES", 16, "AES")));
            t("refusal type: Signature.initSign (RSA-1024) → InvalidKeyException", A, () -> refusedAs(InvalidKeyException.class, () -> { Signature.getInstance("SHA256withRSA").initSign(rsa1024().getPrivate()); return null; }));
            t("refusal type: PBKDF2 generateSecret → InvalidKeySpecException", A, () -> refusedAs(InvalidKeySpecException.class, () -> pbkdf2("PBKDF2WithHmacSHA256", 1, 16)));
            t("refusal type: Mac.getInstance(HmacMD5) → NoSuchAlgorithmException", A, () -> refusedAs(NoSuchAlgorithmException.class, () -> Mac.getInstance("HmacMD5")));
            t("refusal type: weak generated RSA key (e=3) → ProviderException", A, () -> refusedAs(ProviderException.class, () -> gen("RSA", new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F0))));
        }

        System.out.println("-- bypass routes");
        t("Provider.Service.newInstance(MessageDigest MD5)", strict(D), () -> spi("MessageDigest", "MD5"));
        t("Provider.Service.newInstance(Cipher DES)", strict(D), () -> spi("Cipher", "DES"));
        t("reflection: new com.sun.crypto.provider.DESCipher()", strict(D), () -> { Constructor<?> c = Class.forName("com.sun.crypto.provider.DESCipher").getDeclaredConstructor(); c.setAccessible(true); return c.newInstance(); });
        // One SPI class per JCA base, made without a service: the base constructor's hook
        // sees every implementation. A permitted one must still construct.
        t("reflection: new AESCipher$General() (CipherSpi, allowed)", OK, () -> make("com.sun.crypto.provider.AESCipher$General"));
        t("reflection: new sun.security.provider.MD5() (MessageDigestSpi)", strict(D), () -> make("sun.security.provider.MD5"));
        t("reflection: new sun.security.provider.SHA2$SHA256() (allowed)", OK, () -> make("sun.security.provider.SHA2$SHA256"));
        t("reflection: new DSA$SHA256withDSA() (SignatureSpi)", strict(D), () -> make("sun.security.provider.DSA$SHA256withDSA"));
        t("reflection: new com.sun.crypto.provider.HmacMD5() (MacSpi)", strict(D), () -> make("com.sun.crypto.provider.HmacMD5"));
        t("reflection: new DHKeyAgreement() (KeyAgreementSpi)", strict(D), () -> make("com.sun.crypto.provider.DHKeyAgreement"));
        t("reflection: new DHKeyPairGenerator() (KeyPairGeneratorSpi)", strict(D), () -> make("com.sun.crypto.provider.DHKeyPairGenerator"));
        t("reflection: new DESKeyGenerator() (KeyGeneratorSpi)", strict(D), () -> make("com.sun.crypto.provider.DESKeyGenerator"));
        t("reflection: new PBEKeyFactory$PBEWithMD5AndDES() (SecretKeyFactorySpi)", strict(D), () -> make("com.sun.crypto.provider.PBEKeyFactory$PBEWithMD5AndDES"));
        t("new OwnDigest(): application SPI registered as MD5, no getInstance", strict(D), () -> new OwnDigest());
        if (javaFeature() >= 21) {
            // KEMSpi is an interface (no constructor to hook): its implementations are matched.
            // Whatever the policy says about DHKEM, the bypass gets the API's answer.
            boolean api = completes(() -> Class.forName("javax.crypto.KEM").getMethod("getInstance", String.class).invoke(null, "DHKEM"));
            t("reflection: new DHKEM() (KEMSpi) answers as KEM.getInstance (" + (api ? "allowed" : "refused") + ")",
                api ? A : D, () -> make("com.sun.crypto.provider.DHKEM"));
        }
        t("Cipher AES/ECB, AlgorithmParameters overload", strict(D), () -> { Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding"); c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "AES"), (AlgorithmParameters) null); return null; });
        t("com.sun.mail.* on app classpath calling MD5", strict(D), () -> com.sun.mail.FakeComSunMail.md5());
        t("XMLDSig (javax.xml.crypto) signing with RSA-1024", strict(D), () -> xmlSignRsa1024());

        System.out.println("-- Bouncy Castle lightweight API");
        t("new SHA256Digest()", OK, () -> new SHA256Digest());
        t("new MD5Digest()", strict(D), () -> new MD5Digest());
        t("new MD4Digest()", strict(D), () -> new MD4Digest());
        t("DESEngine.init", strict(D), () -> { new DESEngine().init(true, new KeyParameter(new byte[8])); return null; });
        t("AESEngine.init 128", OK, () -> { AESEngine.newInstance().init(true, new KeyParameter(new byte[16])); return null; });
        t("TwofishEngine.init (not in the registry: default)", strict(D), () -> { new TwofishEngine().init(true, new KeyParameter(new byte[16])); return null; });
        t("BC RSAKeyPairGenerator 2048 " + (upgrade ? "(raised)" : ""), upgrade || mode.equals("audit") ? A : D, () -> {
            RSAKeyPairGenerator g = new RSAKeyPairGenerator();
            g.init(new RSAKeyGenerationParameters(BigInteger.valueOf(65537), new SecureRandom(), 2048, 80));
            AsymmetricCipherKeyPair kp = g.generateKeyPair();
            int b = ((RSAKeyParameters) kp.getPublic()).getModulus().bitLength();
            if (upgrade && b != 3072) throw new IllegalStateException("not raised: " + b);
            return "RSA-" + b;
        });
        t("BC ECKeyPairGenerator secp256k1 (curve not allowed)", strict(D), () -> {
            org.bouncycastle.asn1.x9.X9ECParameters x9 = org.bouncycastle.asn1.x9.ECNamedCurveTable.getByName("secp256k1");
            ECNamedDomainParameters dp = new ECNamedDomainParameters(org.bouncycastle.asn1.x9.ECNamedCurveTable.getOID("secp256k1"), x9);
            ECKeyPairGenerator g = new ECKeyPairGenerator();
            g.init(new ECKeyGenerationParameters(dp, new SecureRandom()));
            return g.generateKeyPair();
        });
        t("BC HMac(SHA256), 4-byte key (audit)", OK, () -> { new HMac(new SHA256Digest()).init(new KeyParameter(new byte[4])); return null; });
        t("BC PKCS5S2 (PBKDF2) 1 iteration", strict(D), () -> { PKCS5S2ParametersGenerator g = new PKCS5S2ParametersGenerator(); g.init(new byte[4], new byte[16], 1); return g.generateDerivedParameters(128); });
        t("app removes BC constraints, then MD5", strict(D), () -> { CryptoServicesRegistrar.setServicesConstraints(null); return new MD5Digest(); });
        t("BC primitives that skip checkConstraints: AsconHash256", strict(D), () -> { dig(new AsconHash256()); return null; });
        t("  ... Poly1305", strict(D), () -> { new Poly1305().init(new KeyParameter(new byte[32])); return null; });
        // One BC engine is both raw ChaCha20 and the inside of ChaCha20-Poly1305.
        t("BC ChaCha20Poly1305 (AEAD, allowed)", OK, () -> {
            org.bouncycastle.crypto.modes.ChaCha20Poly1305 c = new org.bouncycastle.crypto.modes.ChaCha20Poly1305();
            c.init(true, new ParametersWithIV(new KeyParameter(new byte[32]), new byte[12]));
            byte[] out = new byte[c.getOutputSize(1)];
            int n = c.processBytes(new byte[1], 0, 1, out, 0);
            return n + c.doFinal(out, n);
        });
        t("BC ChaCha7539Engine (raw ChaCha20)", strict(D), () -> { new ChaCha7539Engine().init(true, new ParametersWithIV(new KeyParameter(new byte[32]), new byte[12])); return null; });
        t("BC ChaCha7539Engine after ChaCha20Poly1305.init throws", strict(D), () -> {
            try {
                new org.bouncycastle.crypto.modes.ChaCha20Poly1305().init(true, new KeyParameter(new byte[32]));
            } catch (IllegalArgumentException ignored) {
                // missing IV: counter must still be decremented on throw
            }
            new ChaCha7539Engine().init(true, new ParametersWithIV(new KeyParameter(new byte[32]), new byte[12]));
            return null;
        });
        t("  ... SipHash", strict(D), () -> { new SipHash().init(new KeyParameter(new byte[16])); return null; });
        t("  ... GOST3412_2015Engine", strict(D), () -> { new GOST3412_2015Engine().init(true, new KeyParameter(new byte[32])); return null; });

        System.out.println("-- JCA with provider BC");
        t("MessageDigest MD5 (BC)", strict(D), () -> MessageDigest.getInstance("MD5", "BC"));
        t("Cipher DES (BC)", strict(D), () -> { Cipher.getInstance("DES/CBC/PKCS5Padding", "BC").init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[8], "DES")); return null; });
        t("KeyPairGenerator RSA 2048 (BC) " + (upgrade ? "(raised)" : ""), upgrade || mode.equals("audit") ? A : D, () -> {
            String b = bits(rsaGen("BC", 2048));
            if (upgrade && !b.equals("RSA-3072")) throw new IllegalStateException("not raised: " + b);
            return b;
        });
        // No initialize(): the provider's default size. A weak default must never reach the app.
        t("KeyPairGenerator RSA, no initialize (JDK default)", OK, () -> strong(KeyPairGenerator.getInstance("RSA", "SunRsaSign").generateKeyPair()));
        t("KeyPairGenerator RSA, no initialize, genKeyPair (JDK)", OK, () -> strong(KeyPairGenerator.getInstance("RSA", "SunRsaSign").genKeyPair()));
        t("KeyPairGenerator RSA, no initialize (BC default 2048)", upgrade || mode.equals("audit") ? A : D,
            () -> strong(KeyPairGenerator.getInstance("RSA", "BC").generateKeyPair()));
        t("KeyPairGenerator RSA, no initialize, genKeyPair (BC)", upgrade || mode.equals("audit") ? A : D,
            () -> strong(KeyPairGenerator.getInstance("RSA", "BC").genKeyPair()));
        t("RSA-OAEP SHA-256 (BC), RSA-3072", OK, () -> { Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "BC"); c.init(Cipher.ENCRYPT_MODE, rsaGen("BC", 3072).getPublic()); return c.doFinal(new byte[1]); });
        t("Signature SHA256withECDSA (BC), P-256", OK, () -> { KeyPairGenerator g = KeyPairGenerator.getInstance("EC", "BC"); g.initialize(new ECGenParameterSpec("P-256")); Signature s = Signature.getInstance("SHA256withECDSA", "BC"); s.initSign(g.generateKeyPair().getPrivate()); s.update((byte) 1); return s.sign(); });

        System.out.println("-- RSASSA-PSS digests (rsa.sign.digests)");
        PSSParameterSpec pss256 = new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);
        PSSParameterSpec pss1 = new PSSParameterSpec("SHA-1", "MGF1", MGF1ParameterSpec.SHA1, 20, 1);
        t("RSASSA-PSS (BC): setParameter(SHA-256) then initSign", OK, () -> pssSign("BC", pss256, true));
        t("RSASSA-PSS (BC): initSign then setParameter(SHA-256)", OK, () -> pssSign("BC", pss256, false));
        t("RSASSA-PSS (BC): setParameter(SHA-1) then initSign", strict(D), () -> pssSign("BC", pss1, true));
        t("RSASSA-PSS (BC): initSign then setParameter(SHA-1)", strict(D), () -> pssSign("BC", pss1, false));
        t("RSASSA-PSS (BC): default parameters (SHA-1)", strict(D), () -> pssSign("BC", null, false));
        if (javaFeature() >= 11) {
            t("RSASSA-PSS (SunRsaSign): setParameter(SHA-256) then initSign", OK, () -> pssSign("SunRsaSign", pss256, true));
            t("RSASSA-PSS (SunRsaSign): initSign then setParameter(SHA-256)", OK, () -> pssSign("SunRsaSign", pss256, false));
            t("RSASSA-PSS (SunRsaSign): setParameter(SHA-1) then initSign", strict(D), () -> pssSign("SunRsaSign", pss1, true));
            t("RSASSA-PSS (SunRsaSign): initSign then setParameter(SHA-1)", strict(D), () -> pssSign("SunRsaSign", pss1, false));
        }

        System.out.println("-- EC digests (ec.sign.digests)");
        t("Signature SHA384withECDSA initSign, P-256", OK, () -> { KeyPairGenerator g = KeyPairGenerator.getInstance("EC"); g.initialize(new ECGenParameterSpec("secp256r1")); Signature s = Signature.getInstance("SHA384withECDSA"); s.initSign(g.generateKeyPair().getPrivate()); s.update((byte) 1); return s.sign(); });
        t("Signature SHA1withECDSA initSign, P-256 (digest not in ec.sign)", strict(D), () -> { KeyPairGenerator g = KeyPairGenerator.getInstance("EC"); g.initialize(new ECGenParameterSpec("secp256r1")); Signature s = Signature.getInstance("SHA1withECDSA"); s.initSign(g.generateKeyPair().getPrivate()); return null; });
        t("Signature SHA1withECDSA initVerify, P-256 (verify: no digest rule)", OK, () -> { KeyPairGenerator g = KeyPairGenerator.getInstance("EC"); g.initialize(new ECGenParameterSpec("secp256r1")); Signature s = Signature.getInstance("SHA1withECDSA"); s.initVerify(g.generateKeyPair().getPublic()); return null; });

        System.out.println("-- X.509 chains (x509.chain_signature: SHA-384 / SHA-512)");
        t("CertPathValidator: leaf signed SHA-384 (anchor SHA-256: not checked)", OK, () -> path("leaf384.pem", "root.pem", false));
        t("CertPathValidator: leaf signed SHA-256", strict(D), () -> path("leaf256.pem", "root.pem", false));
        t("CertPathBuilder: leaf signed SHA-384", OK, () -> path("leaf384.pem", "root.pem", true));
        t("CertPathBuilder: leaf signed SHA-256", strict(D), () -> path("leaf256.pem", "root.pem", true));
        t("CertPathValidator: SHA-384 intermediate, SHA-384 leaf", OK, () -> chainPath("root.pem", false, "leaf-inter384.pem", "inter384.pem"));
        t("CertPathValidator: SHA-256 intermediate, SHA-384 leaf", OK,
            () -> chainRefused("certificate 1 of the path", () -> chainPath("root.pem", false, "leaf-inter256.pem", "inter256.pem")));
        t("CertPathBuilder: SHA-256 intermediate, SHA-384 leaf", OK,
            () -> chainRefused("certificate 1 of the path", () -> chainPath("root.pem", true, "leaf-inter256.pem", "inter256.pem")));
        if (javaFeature() >= 11) { // RSASSA-PSS certificates: Java 11+
            // The digest is only in the PSS parameters, and keytool picks it from the key size. A
            // PSS signature whose digest is not read fails closed, so either outcome shows it was:
            // allowed (SHA-384 / SHA-512) or refused naming the digest.
            String pss = pssDigest("pss-leaf.pem");
            boolean pssOk = pss.equals("SHA-384") || pss.equals("SHA-512");
            t("CertPathValidator: RSASSA-PSS leaf, " + pss + " in the parameters", OK, pssOk
                ? () -> path("pss-leaf.pem", "rsa-root.pem", false)
                : () -> chainRefused(pss.replace("SHA-", "SHA2-"), () -> path("pss-leaf.pem", "rsa-root.pem", false)));
        }
        if (javaFeature() >= 15) {
            t("CertPathValidator: Ed25519 chain (no digest: exempt)", OK, () -> path("ed-leaf.pem", "ed-root.pem", false));
        }
        t("TLS 1.3: SHA-384 chain, P-256 key (handshake signs with SHA-256)", OK, () -> tls("leaf384.p12"));
        t("TLS 1.3: leaf signed SHA-256", strict(D), () -> tls("leaf256.p12"));

        if (Boolean.getBoolean("suite.network")) {
            System.out.println("-- network");
            // github.com's leaf is signed with SHA-256: refused under strict, by the chain rule only.
            t("HTTPS to github.com (JDK TLS internals)", A, () -> {
                try {
                    javax.net.ssl.HttpsURLConnection c = (javax.net.ssl.HttpsURLConnection) new java.net.URL("https://github.com").openConnection();
                    c.setConnectTimeout(10000);
                    return String.valueOf(c.getResponseCode());
                } catch (Exception e) {
                    if (mode.startsWith("strict") && chainRule(e)) return "refused by x509.chain_signature, as the policy requires";
                    throw e;
                }
            });
        }
        System.out.println(bad == 0 ? "RESULT: " + total + " cases as expected" : "RESULT: " + bad + " of " + total + " unexpected");
        System.exit(bad == 0 ? 0 : 1);
    }
}
