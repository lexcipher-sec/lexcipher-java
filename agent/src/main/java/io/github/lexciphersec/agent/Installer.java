package io.github.lexciphersec.agent;


import java.io.File;
import java.lang.instrument.Instrumentation;
import java.security.Security;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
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

    /**
     * Java 9+: the module calls go through {@link Modules9}, compiled for Java 9, which makes
     * them directly. Through reflection, the first call of the six-argument
     * {@code redefineModule} generated a method handle form at start-up (about 25 ms).
     */
    private static final boolean MODULES = hasModules();

    private static boolean hasModules() {
        try {
            Class.forName("java.lang.Module", false, null);
            return true;
        } catch (ClassNotFoundException e) {
            return false;
        }
    }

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
            if (MODULES) Modules9.openJavaLang(inst);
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
            if (MODULES) Modules9.readsAgent(inst);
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
                if (c.isArray() || c.isPrimitive() || !done.add(c)) continue;
                if (Weaver.wants(c) && inst.isModifiableClass(c)) todo.add(c);
            }
            if (todo.isEmpty()) break;
            // One VM operation for the whole pass; if it fails, class by class so a class
            // that cannot be retransformed does not keep the others unhooked.
            try {
                inst.retransformClasses(todo.toArray(new Class<?>[0]));
            } catch (Throwable batch) {
                for (Class<?> c : todo) {
                    try {
                        inst.retransformClasses(c);
                    } catch (Throwable t) {
                        w.failed.put(c.getName(), String.valueOf(t));
                    }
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
    /**
     * Loads ASM's reading and writing paths before the transformer is added, so no class is
     * loaded inside a transformation that this one would otherwise wait on. A class made here,
     * shaped like {@code javax.crypto.Mac} with one {@code init(Key)}, is woven: reading the
     * real class file only to warm up costs a resource lookup in the runtime image.
     */
    private static void warmUp(Weaver w) {
        try {
            org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(0);
            cw.visit(org.objectweb.asm.Opcodes.V1_8, org.objectweb.asm.Opcodes.ACC_PUBLIC, "javax/crypto/Mac", null,
                "java/lang/Object", new String[] {"java/lang/Cloneable"});
            org.objectweb.asm.MethodVisitor mv = cw.visitMethod(org.objectweb.asm.Opcodes.ACC_PUBLIC | org.objectweb.asm.Opcodes.ACC_FINAL,
                "init", "(Ljava/security/Key;)V", null, null);
            mv.visitCode();
            mv.visitInsn(org.objectweb.asm.Opcodes.RETURN);
            mv.visitMaxs(0, 2);
            mv.visitEnd();
            cw.visitEnd();
            Weaver.weave(new org.objectweb.asm.ClassReader(cw.toByteArray()), "javax.crypto.Mac",
                Weaver.hooks("javax.crypto.Mac", 0, false));
            w.tagsOf("javax/crypto/Mac", null, 0);
        } catch (Throwable t) {
            // the real transformations report their own errors
        }
    }
}
