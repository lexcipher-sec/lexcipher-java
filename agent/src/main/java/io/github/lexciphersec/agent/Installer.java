package io.github.lexciphersec.agent;


import java.io.File;
import java.lang.instrument.Instrumentation;
import java.lang.reflect.Method;
import java.security.Security;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Runs once at {@code premain}, from the boot class path. */
public final class Installer {
    private Installer() {}

    /** JCA classes hooked by name: loaded first so they are retransformed, not missed. */
    private static final String[] PRELOAD = {
        "java.security.Security", "java.security.Provider$Service", "java.security.MessageDigest",
        "java.security.Signature", "java.security.KeyPairGenerator", "java.security.KeyPairGeneratorSpi",
        "javax.crypto.Cipher", "javax.crypto.Mac", "javax.crypto.KeyAgreement", "javax.crypto.SecretKeyFactory",
        "javax.crypto.KeyGenerator", "javax.net.ssl.SSLContext", "javax.crypto.KEM", "javax.crypto.KDF",
        "java.security.cert.CertPathValidator", "java.security.cert.CertPathBuilder",
    };

    public static void install(Instrumentation inst, String args, File jar) throws Exception {
        long t0 = System.nanoTime();
        Hooks.enter(); // nothing we do here is checked
        try {
            agentArgs(args);
            Hooks.log = Boolean.getBoolean("lexcipher.log");
            Hooks.rsaUpgrade = !"false".equalsIgnoreCase(System.getProperty("lexcipher.rsa.upgrade"));
            String rand = System.getProperty("lexcipher.securerandom", "audit").trim();
            Hooks.randEnforce = !rand.equalsIgnoreCase("audit");
            if (Hooks.randEnforce && !rand.equalsIgnoreCase("enforce")) {
                System.err.println("lexcipher: -Dlexcipher.securerandom=" + rand + " is neither audit nor enforce; enforcing");
            }
            openJavaLang(inst);
            String err = Native.LOAD_ERROR;
            if (err == null) err = Native.init(System.getProperty("lexcipher.policy"));
            Hooks.policyError = err;
            if (err != null) {
                System.err.println("lexcipher: no valid policy, application crypto calls will be refused: " + err);
            } else {
                layer1(Native.layer1());
            }
            for (String c : PRELOAD) {
                try {
                    Class.forName(c, false, null);
                } catch (ClassNotFoundException e) {
                    // not in this Java version
                }
            }
            readsAgent(inst);
            weave(inst);
        } finally {
            Hooks.exit();
        }
        if (Hooks.log) {
            System.err.printf("[lexcipher] agent installed in %d ms%n", (System.nanoTime() - t0) / 1_000_000);
        }
    }

    /** {@code -javaagent:lexcipher-agent.jar=policy=/etc/lexcipher/x.bin,log=true}. */
    private static void agentArgs(String args) {
        if (args == null) return;
        for (String kv : args.split(",")) {
            int i = kv.indexOf('=');
            if (i <= 0) continue;
            String k = "lexcipher." + kv.substring(0, i).trim();
            if (System.getProperty(k) == null) System.setProperty(k, kv.substring(i + 1).trim());
        }
    }

    /** Layer 1: what the JDK's own configuration can enforce (TLS, certificate paths). */
    static void layer1(String lines) {
        if (lines == null) return;
        for (String line : lines.split("\n")) {
            String[] f = line.split(" ", 3);
            if (f.length != 3) continue;
            String key = f[1], value = f[2];
            if (f[0].equals("S")) {
                String cur = Security.getProperty(key);
                Security.setProperty(key, cur == null || cur.trim().isEmpty() ? value : cur.trim() + ", " + value);
            } else if (f[0].equals("P")) {
                String cur = System.getProperty(key);
                System.setProperty(key, cur == null ? value : intersect(cur, value));
            } else if (f[0].equals("D") && System.getProperty(key) == null) {
                System.setProperty(key, value);
            } else if (f[0].equals("E")) {
                String cur = Security.getProperty(key);
                if (cur == null || cur.trim().isEmpty()) Security.setProperty(key, value);
            }
        }
    }

    /** The application's list, restricted to what the policy allows (the policy if none is left). */
    static String intersect(String app, String allowed) {
        Set<String> ok = new HashSet<String>();
        for (String a : allowed.split(",")) ok.add(a.trim().toLowerCase(Locale.ROOT));
        Set<String> out = new LinkedHashSet<String>();
        for (String a : app.split(",")) {
            String s = a.trim().replace("\"", "");
            if (ok.contains(s.toLowerCase(Locale.ROOT))) out.add(s);
        }
        if (out.isEmpty()) return allowed;
        StringBuilder b = new StringBuilder();
        for (String s : out) b.append(b.length() == 0 ? "" : ",").append(s);
        return b.toString();
    }

    /**
     * Java 9+: code inlined into named modules ({@code java.base}, {@code jdk.crypto.ec}, an
     * application module with Bouncy Castle) must be able to read the boot class path's
     * unnamed module, where {@link Hooks} lives.
     */
    private static void readsAgent(Instrumentation inst) throws Exception {
        Method getModule;
        try {
            getModule = Class.class.getMethod("getModule");
        } catch (NoSuchMethodException e) {
            return; // Java 8
        }
        Object ours = getModule.invoke(Hooks.class);
        Class<?> moduleClass = Class.forName("java.lang.Module");
        Class<?> layerClass = Class.forName("java.lang.ModuleLayer");
        Object boot = layerClass.getMethod("boot").invoke(null);
        @SuppressWarnings("unchecked")
        Set<Object> modules = (Set<Object>) layerClass.getMethod("modules").invoke(boot);
        Method redefine = Instrumentation.class.getMethod("redefineModule", moduleClass, Set.class, Map.class, Map.class, Set.class, Map.class);
        Method modifiable = Instrumentation.class.getMethod("isModifiableModule", moduleClass);
        for (Object m : modules) {
            if (!(Boolean) modifiable.invoke(inst, m)) continue;
            redefine.invoke(inst, m, Collections.singleton(ours), Collections.emptyMap(), Collections.emptyMap(),
                Collections.emptySet(), Collections.emptyMap());
        }
    }

    /**
     * Java 9+: open {@code java.lang} to the boot class path's unnamed module, so that
     * {@link Native} can load the library on behalf of {@code java.base}. Java 24+ warns about
     * JNI from unnamed modules (JEP 472), and an agent cannot use the
     * {@code Enable-Native-Access} manifest attribute; granting native access to all unnamed
     * modules would also grant it to the application, which is not ours to decide.
     */
    private static void openJavaLang(Instrumentation inst) {
        try {
            Method getModule = Class.class.getMethod("getModule");
            Class<?> moduleClass = Class.forName("java.lang.Module");
            Object base = getModule.invoke(Object.class), ours = getModule.invoke(Hooks.class);
            Method redefine = Instrumentation.class.getMethod("redefineModule", moduleClass, Set.class, Map.class, Map.class, Set.class, Map.class);
            redefine.invoke(inst, base, Collections.emptySet(), Collections.emptyMap(),
                Collections.singletonMap("java.lang", Collections.singleton(ours)), Collections.emptySet(), Collections.emptyMap());
        } catch (Throwable t) {
            // Java 8: nothing to open
        }
    }

    /**
     * Hooks every class that is loaded from now on, and retransforms the ones already loaded.
     * Classes loaded while retransforming are looked for again until none is left. A JCA
     * class this JVM has that could not be hooked fails the agent closed: every application
     * crypto call is refused.
     */
    static void weave(Instrumentation inst) {
        Weaver w = new Weaver();
        warmUp(w);
        inst.addTransformer(w, true);
        Set<Class<?>> done = new HashSet<Class<?>>();
        for (int pass = 0; pass < 8; pass++) {
            List<Class<?>> todo = new ArrayList<Class<?>>();
            for (Class<?> c : inst.getAllLoadedClasses()) {
                if (done.contains(c) || !inst.isModifiableClass(c) || c.isArray() || c.isPrimitive()) continue;
                done.add(c);
                String n = c.getName();
                if (Weaver.wants(n, Weaver.tags(c), !c.isInterface() && !java.lang.reflect.Modifier.isAbstract(c.getModifiers()))) {
                    todo.add(c);
                }
            }
            if (todo.isEmpty()) break;
            for (Class<?> c : todo) {
                try {
                    inst.retransformClasses(c);
                } catch (Throwable t) {
                    w.failed.put(c.getName(), String.valueOf(t));
                }
            }
        }
        StringBuilder missing = new StringBuilder();
        for (String c : PRELOAD) {
            if (loaded(inst, c) && !w.woven.contains(c)) {
                String why = w.failed.get(c);
                missing.append(missing.length() == 0 ? "" : ", ").append(c).append(why == null ? "" : " (" + why + ")");
            }
        }
        if (missing.length() > 0) {
            String err = "could not hook " + missing;
            System.err.println("lexcipher: " + err + "; application crypto calls will be refused");
            if (Hooks.policyError == null) Hooks.policyError = err;
        }
    }

    private static boolean loaded(Instrumentation inst, String name) {
        try {
            Class<?> c = Class.forName(name, false, null);
            return inst.isModifiableClass(c);
        } catch (Throwable t) {
            return false; // not in this Java version
        }
    }

    /** Loads the weaver's own classes before it is a transformer (none of them is hooked). */
    private static void warmUp(Weaver w) {
        try {
            String n = "javax/crypto/Mac.class";
            java.io.InputStream in = ClassLoader.getSystemResourceAsStream(n);
            if (in == null) return;
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            for (int k; (k = in.read(buf)) > 0; ) out.write(buf, 0, k);
            in.close();
            Weaver.weave(new org.objectweb.asm.ClassReader(out.toByteArray()), "javax.crypto.Mac",
                Weaver.hooks("javax.crypto.Mac", 0, false));
            w.tagsOf("javax/crypto/Mac", null, 0);
        } catch (Throwable t) {
            // the real transformations report their own errors
        }
    }
}
