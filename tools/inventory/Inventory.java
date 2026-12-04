import java.io.*;
import java.lang.reflect.*;
import java.security.*;
import java.util.*;
import java.util.jar.*;

/** Dumps every JCA service + alias, every BC primitive name and every BC constraint report. */
public class Inventory {
    static final Set<String> out = new TreeSet<>();

    public static void main(String[] a) throws Exception {
        boolean bc = a.length > 0;
        if (bc) {
            Security.addProvider((Provider) Class.forName("org.bouncycastle.jce.provider.BouncyCastleProvider").newInstance());
            try { Security.addProvider((Provider) Class.forName("org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider").newInstance()); } catch (Throwable t) {}
            installRecorder();
        }
        for (Provider p : Security.getProviders()) {
            String pn = p.getName().startsWith("BC") ? p.getName() : "JDK";
            for (Provider.Service s : p.getServices()) {
                out.add("jca\t" + pn + "\t" + s.getType() + "\t" + s.getAlgorithm() + "\t" + s.getClassName());
            }
            for (Object k : p.keySet()) {
                String ks = k.toString();
                if (ks.startsWith("Alg.Alias.")) {
                    String rest = ks.substring(10);
                    int i = rest.indexOf('.');
                    out.add("alias\t" + pn + "\t" + rest.substring(0, i) + "\t" + rest.substring(i + 1));
                }
            }
        }
        if (bc) {
            for (String jar : a) scanPrimitives(jar);
            exerciseBcJca();
        }
        for (String s : out) System.out.println(s);
    }

    // ---- BC primitives by package
    static void scanPrimitives(String jar) throws Exception {
        try (JarFile jf = new JarFile(jar)) {
            for (Enumeration<JarEntry> e = jf.entries(); e.hasMoreElements(); ) {
                String n = e.nextElement().getName();
                if (!n.endsWith(".class") || n.contains("$")) continue;
                String fam = n.startsWith("org/bouncycastle/crypto/digests/") ? "digest"
                        : n.startsWith("org/bouncycastle/crypto/engines/") ? "cipher"
                        : n.startsWith("org/bouncycastle/crypto/macs/") ? "mac" : null;
                if (fam == null) continue;
                String cn = n.substring(0, n.length() - 6).replace('/', '.');
                try {
                    Class<?> c = Class.forName(cn);
                    if (Modifier.isAbstract(c.getModifiers()) || !Modifier.isPublic(c.getModifiers())) continue;
                    Object o = null;
                    try { o = c.getConstructor().newInstance(); } catch (NoSuchMethodException ns) {
                        for (Constructor<?> k : c.getConstructors()) {
                            Class<?>[] pt = k.getParameterTypes();
                            if (pt.length == 1 && pt[0] == int.class) {
                                for (int v : new int[]{256, 128, 512, 224, 384, 160, 64, 32, 8}) {
                                    try { o = k.newInstance(v); break; } catch (Throwable t) {}
                                }
                            }
                            if (o != null) break;
                        }
                    }
                    if (o == null) { out.add("bcprim\t" + fam + "\t?\t" + cn); continue; }
                    String name;
                    try { name = (String) c.getMethod("getAlgorithmName").invoke(o); } catch (Throwable t) { name = "?"; }
                    out.add("bcprim\t" + fam + "\t" + name + "\t" + cn.substring(cn.lastIndexOf('.') + 1));
                    if (fam.equals("cipher")) tryInit(o);
                } catch (Throwable t) {
                    // constructor reported via recorder anyway
                }
            }
        }
    }

    static void tryInit(Object o) {
        Class<?> kp;
        try { kp = Class.forName("org.bouncycastle.crypto.params.KeyParameter"); } catch (Exception e) { return; }
        for (int len : new int[]{16, 32, 24, 8, 10, 64}) {
            try {
                Object key = kp.getConstructor(byte[].class).newInstance((Object) new byte[len]);
                Method m = o.getClass().getMethod("init", boolean.class, Class.forName("org.bouncycastle.crypto.CipherParameters"));
                m.invoke(o, true, key);
                return;
            } catch (Throwable t) {}
        }
    }

    // ---- BC JCA services exercised (getInstance + light init) to trigger constraint reports
    static void exerciseBcJca() {
        SecureRandom r = new SecureRandom();
        for (Provider p : Security.getProviders()) {
            if (!p.getName().startsWith("BC")) continue;
            for (Provider.Service s : p.getServices()) {
                try {
                    String t = s.getType(), al = s.getAlgorithm();
                    if (t.equals("MessageDigest")) MessageDigest.getInstance(al, p).update((byte) 1);
                    else if (t.equals("KeyPairGenerator")) { KeyPairGenerator g = KeyPairGenerator.getInstance(al, p); try { g.generateKeyPair(); } catch (Throwable x) {} }
                    else if (t.equals("KeyGenerator")) javax.crypto.KeyGenerator.getInstance(al, p).generateKey();
                    else if (t.equals("Mac")) { javax.crypto.Mac m = javax.crypto.Mac.getInstance(al, p); for (int len : new int[]{32, 16, 24, 64}) { try { m.init(new javax.crypto.spec.SecretKeySpec(new byte[len], al)); break; } catch (Throwable x) {} } }
                    else if (t.equals("Cipher")) { javax.crypto.Cipher c = javax.crypto.Cipher.getInstance(al, p); for (int len : new int[]{16, 32, 24, 8, 64}) { try { c.init(javax.crypto.Cipher.ENCRYPT_MODE, new javax.crypto.spec.SecretKeySpec(new byte[len], al), r); break; } catch (Throwable x) {} } }
                    else if (t.equals("Signature")) Signature.getInstance(al, p);
                    else if (t.equals("KeyAgreement")) javax.crypto.KeyAgreement.getInstance(al, p);
                } catch (Throwable x) {}
            }
        }
    }

    // ---- CryptoServicesConstraints recorder (dynamic proxy, no compile-time BC dependency)
    static void installRecorder() throws Exception {
        Class<?> reg = Class.forName("org.bouncycastle.crypto.CryptoServicesRegistrar");
        Class<?> cons = Class.forName("org.bouncycastle.crypto.CryptoServicesConstraints");
        Object proxy = Proxy.newProxyInstance(cons.getClassLoader(), new Class<?>[]{cons}, (pr, m, args) -> {
            if (m.getName().equals("check") && args != null && args.length == 1) {
                Object prop = args[0];
                Class<?> pc = Class.forName("org.bouncycastle.crypto.CryptoServiceProperties");
                String name = String.valueOf(pc.getMethod("getServiceName").invoke(prop));
                String purpose = String.valueOf(pc.getMethod("getPurpose").invoke(prop));
                int bits = (Integer) pc.getMethod("bitsOfSecurity").invoke(prop);
                Object params = pc.getMethod("getParams").invoke(prop);
                out.add("bccheck\t" + name + "\t" + purpose + "\t" + bits + "\t" + (params == null ? "-" : params.getClass().getSimpleName()));
            }
            return null;
        });
        reg.getMethod("setServicesConstraints", cons).invoke(null, proxy);
    }
}
