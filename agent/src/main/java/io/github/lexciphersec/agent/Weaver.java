package io.github.lexciphersec.agent;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.ConcurrentHashMap;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

/**
 * Puts calls to {@link Hooks} into the JCA, JSSE and Bouncy Castle classes, with ASM.
 *
 * <p>A hook is a static call at a method's entry or before each of its normal returns,
 * passing {@code this}, arguments, the return value or constants. Some hooks replace an
 * argument with what they return (cipher suites, key sizes). One guards a method on every
 * exit, exceptions included ({@code ChaCha20Poly1305}). No class gets new members, so loaded
 * classes can be retransformed.
 *
 * <p>Which classes: some by name, the rest by what they extend or implement. That is read
 * from the class file's header (superclass, interfaces, flags), and each type's answer is
 * kept, so a supertype's class file is read once, not once per subclass.
 */
final class Weaver implements ClassFileTransformer {

    // ---- what a hook passes and when it runs -------------------------------------------

    static final int ENTER = 0, EXIT = 1, REWRITE = 2, GUARD = 3;

    /** Values a hook can pass: an argument index (0..), or one of these. */
    static final int THIS = -1, RET = -2, TYPE = -3, TRUE = -4, FALSE = -5, NULL = -6, STR = -7;

    static final String HOOKS = "io/github/lexciphersec/agent/Hooks";
    static final String O = "Ljava/lang/Object;", S = "Ljava/lang/String;";

    /** One call into {@link Hooks} on the methods {@link #on} accepts. */
    abstract static class Hook {
        final int kind;
        final String method, desc;
        final int[] values;
        final String str;   // the constant for STR (one per hook)

        Hook(int kind, String method, String desc, String str, int... values) {
            this.kind = kind;
            this.method = method;
            this.desc = desc;
            this.values = values;
            this.str = str;
        }

        /** Whether this hook goes on that method (access flags, name, descriptor). */
        abstract boolean on(int access, String name, String desc);
    }

    // ---- matching helpers -------------------------------------------------------------

    static boolean any(String name, String... names) {
        for (String n : names) if (n.equals(name)) return true;
        return false;
    }

    static Type[] args(String desc) {
        return Type.getArgumentTypes(desc);
    }

    static boolean arg(String desc, int i, String typeDesc) {
        Type[] a = args(desc);
        return a.length > i && a[i].getDescriptor().equals(typeDesc);
    }

    static boolean isStatic(int access) {
        return (access & Opcodes.ACC_STATIC) != 0;
    }

    static boolean isAbstract(int access) {
        return (access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0;
    }

    // ---- hierarchy tags ---------------------------------------------------------------

    static final int T_SSL_SOCKET = 1, T_SSL_SERVER = 2, T_SSL_ENGINE = 4, T_KPG_SPI = 8, T_KEM_SPI = 16,
        T_BC_DIGEST = 32, T_BC_CIPHER = 64, T_BC_MAC = 128;

    /** Tags a type gives itself and to everything that extends or implements it. */
    static int ownTags(String dotted) {
        if (dotted.startsWith("javax.")) {
            if (dotted.equals("javax.net.ssl.SSLSocket")) return T_SSL_SOCKET;
            if (dotted.equals("javax.net.ssl.SSLServerSocket")) return T_SSL_SERVER;
            if (dotted.equals("javax.net.ssl.SSLEngine")) return T_SSL_ENGINE;
            if (dotted.equals("javax.crypto.KEMSpi")) return T_KEM_SPI;
            return 0;
        }
        if (dotted.equals("java.security.KeyPairGeneratorSpi")) return T_KPG_SPI;
        // Bouncy Castle, any package (shaded copies too).
        if (dotted.endsWith(".crypto.Digest")) return T_BC_DIGEST;
        if (dotted.endsWith(".crypto.BlockCipher") || dotted.endsWith(".crypto.StreamCipher")
            || dotted.endsWith(".crypto.modes.AEADCipher") || dotted.endsWith(".crypto.modes.AEADBlockCipher")) {
            return T_BC_CIPHER;
        }
        if (dotted.endsWith(".crypto.Mac")) return T_BC_MAC;
        return 0;
    }

    /** Tags of a loaded class: its own and its supertypes' (Class objects, no class file read). */
    /**
     * Supertypes in these JDK packages carry no tag (SSL types, the SPIs and Bouncy Castle live
     * elsewhere), so their class files are never read: most classes extend or implement one.
     */
    static boolean untagged(String internal) {
        return internal.startsWith("java/lang/") || internal.startsWith("java/util/") || internal.startsWith("java/io/")
            || internal.startsWith("java/nio/") || internal.startsWith("java/time/") || internal.startsWith("java/text/");
    }

    /** {@link #wants} for a loaded class: its tags are computed only when its name does not decide. */
    static boolean wants(Class<?> c) {
        String n = c.getName();
        if (ignored(n)) return false;
        if (byName(n)) return true;
        boolean concrete = !c.isInterface() && !java.lang.reflect.Modifier.isAbstract(c.getModifiers());
        return concrete && wants(n, tags(c), true);
    }

    static int tags(Class<?> c) {
        int t = 0;
        for (Class<?> k = c; k != null; k = k.getSuperclass()) {
            t |= ownTags(k.getName());
            for (Class<?> i : k.getInterfaces()) t |= tags(i);
        }
        return t;
    }

    /** Never ours, and large namespaces that implement nothing hooked. */
    static boolean ignored(String dotted) {
        return dotted.startsWith("io.github.lexciphersec.agent.")
            || dotted.startsWith("java.lang.") || dotted.startsWith("java.util.") || dotted.startsWith("java.io.")
            || dotted.startsWith("java.nio.") || dotted.startsWith("java.time.") || dotted.startsWith("java.text.")
            || dotted.startsWith("jdk.internal.") || dotted.startsWith("sun.nio.") || dotted.startsWith("sun.reflect.")
            || dotted.startsWith("sun.net.")
            || dotted.startsWith("kotlin.") || dotted.startsWith("scala.") || dotted.startsWith("groovy.")
            || dotted.contains("$$Lambda");
    }

    // ---- the rules --------------------------------------------------------------------

    static final String[] GET_INSTANCE = {
        "java.security.MessageDigest", "java.security.Signature", "java.security.KeyPairGenerator",
        "javax.crypto.Cipher", "javax.crypto.Mac", "javax.crypto.KeyAgreement", "javax.crypto.SecretKeyFactory",
        "javax.crypto.KeyGenerator", "javax.crypto.KEM", "javax.crypto.KDF",
    };

    /** SPI base classes: their constructors run for every implementation. */
    static final String[] SPI_BASES = {
        "java.security.MessageDigestSpi", "javax.crypto.CipherSpi", "java.security.SignatureSpi",
        "javax.crypto.MacSpi", "javax.crypto.KeyAgreementSpi", "java.security.KeyPairGeneratorSpi",
        "javax.crypto.KeyGeneratorSpi", "javax.crypto.SecretKeyFactorySpi", "javax.crypto.KDFSpi",
    };

    /** Whether a class has hooks: by name, or (if concrete) by its tags. */
    static boolean wants(String dotted, int tags, boolean concrete) {
        if (ignored(dotted)) return false;
        if (byName(dotted)) return true;
        if (!concrete) return false;
        if ((tags & (T_SSL_SOCKET | T_SSL_SERVER | T_SSL_ENGINE | T_KPG_SPI | T_KEM_SPI)) != 0) return true;
        if ((tags & T_BC_DIGEST) != 0 && dotted.contains(".crypto.digests.")) return true;
        if ((tags & T_BC_CIPHER) != 0 && dotted.contains(".crypto.engines.")) return true;
        return (tags & T_BC_MAC) != 0 && dotted.contains(".crypto.macs.");
    }

    static boolean byName(String d) {
        if (d.startsWith("java.security.") || d.startsWith("javax.")) {
            if (any(d, GET_INSTANCE) || any(d, SPI_BASES)) return true;
            return any(d, "java.security.Security", "java.security.Provider$Service", "javax.net.ssl.SSLContext",
                "javax.net.ssl.SSLParameters", "java.security.cert.CertPathValidator", "java.security.cert.CertPathBuilder");
        }
        return d.endsWith(".crypto.CryptoServicesRegistrar") || d.endsWith(".crypto.macs.HMac")
            || d.endsWith(".crypto.PBEParametersGenerator")
            || d.endsWith(".crypto.generators.RSAKeyPairGenerator") || d.endsWith(".crypto.generators.ECKeyPairGenerator")
            || d.endsWith(".crypto.modes.ChaCha20Poly1305");
    }

    /** The hooks of a class that {@link #wants} it. Same rules as the Byte Buddy agent had. */
    static List<Hook> hooks(final String d, int tags, boolean concrete) {
        List<Hook> h = new ArrayList<Hook>();
        // JCA: every service instantiation, the transformation, and keying.
        if (d.equals("java.security.Security")) {
            h.add(new Hook(EXIT, "providersChanged", "()V", null) {
                boolean on(int a, String n, String s) {
                    return isStatic(a) && any(n, "addProvider", "insertProviderAt", "removeProvider");
                }
            });
        }
        if (d.equals("java.security.Provider$Service")) {
            h.add(new Hook(ENTER, "service", "(" + O + ")V", null, THIS) {
                boolean on(int a, String n, String s) {
                    return n.equals("newInstance");
                }
            });
        }
        if (d.equals("javax.crypto.Cipher")) {
            h.add(new Hook(ENTER, "cipherInit", "(" + O + "I" + O + ")V", null, THIS, 0, 1) {
                boolean on(int a, String n, String s) {
                    return n.equals("init") && arg(s, 0, "I") && args(s).length != 1;
                }
            });
            h.add(new Hook(ENTER, "cipherInitNoParams", "(" + O + O + ")V", null, THIS, 1) {
                boolean on(int a, String n, String s) {
                    int k = args(s).length;
                    return n.equals("init") && arg(s, 0, "I") && arg(s, 1, "Ljava/security/Key;")
                        && (k == 2 || k == 3 && arg(s, 2, "Ljava/security/SecureRandom;"));
                }
            });
            h.add(new Hook(ENTER, "cipherInitParams", "(" + O + O + ")V", null, THIS, 2) {
                boolean on(int a, String n, String s) {
                    return n.equals("init") && arg(s, 0, "I")
                        && (arg(s, 2, "Ljava/security/spec/AlgorithmParameterSpec;") || arg(s, 2, "Ljava/security/AlgorithmParameters;"));
                }
            });
        }
        if (any(d, GET_INSTANCE)) {
            h.add(new Hook(ENTER, "getInstance", "(" + S + S + ")V", null, TYPE, 0) {
                boolean on(int a, String n, String s) {
                    return isStatic(a) && n.equals("getInstance") && arg(s, 0, S);
                }
            });
        }
        if (d.equals("javax.net.ssl.SSLContext")) {
            h.add(new Hook(ENTER, "sslContext", "(" + S + ")V", null, 0) {
                boolean on(int a, String n, String s) {
                    return isStatic(a) && n.equals("getInstance") && arg(s, 0, S);
                }
            });
        }
        // Cipher suites chosen by the application (the JDK's implementations live in sun.security.ssl).
        final Hook suites = new Hook(REWRITE, "tlsSuites", "([" + S + ")[" + S, null, 0) {
            boolean on(int a, String n, String s) {
                return n.equals("setCipherSuites") && s.equals("([" + S + ")V");
            }
        };
        if (d.equals("javax.net.ssl.SSLParameters")) h.add(suites);
        if (concrete && (tags & (T_SSL_SOCKET | T_SSL_SERVER | T_SSL_ENGINE)) != 0) {
            h.add(new Hook(REWRITE, "tlsSuites", "([" + S + ")[" + S, null, 0) {
                boolean on(int a, String n, String s) {
                    return n.equals("setEnabledCipherSuites") && s.equals("([" + S + ")V") && !isAbstract(a);
                }
            });
        }
        // Post-handshake negotiated cipher suite reporting (audit events only). Every overload:
        // on Java 11+ an implicit handshake goes through the private startHandshake(boolean).
        if (concrete && (tags & T_SSL_SOCKET) != 0) {
            h.add(new Hook(EXIT, "tlsSocketHandshaked", "(" + O + ")V", null, THIS) {
                boolean on(int a, String n, String s) {
                    return n.equals("startHandshake") && !isAbstract(a);
                }
            });
        }
        if (concrete && (tags & T_SSL_ENGINE) != 0) {
            h.add(new Hook(EXIT, "tlsEngineResult", "(" + O + O + ")V", null, THIS, RET) {
                boolean on(int a, String n, String s) {
                    return any(n, "wrap", "unwrap") && !isAbstract(a);
                }
            });
        }
        if (d.equals("java.security.Signature")) {
            h.add(new Hook(ENTER, "signatureInit", "(" + O + "Z" + O + ")V", null, THIS, TRUE, 0) {
                boolean on(int a, String n, String s) {
                    return n.equals("initSign");
                }
            });
            h.add(new Hook(ENTER, "signatureInit", "(" + O + "Z" + O + ")V", null, THIS, FALSE, 0) {
                boolean on(int a, String n, String s) {
                    return n.equals("initVerify");
                }
            });
            h.add(new Hook(ENTER, "signatureSetParameter", "(" + O + ")V", null, THIS) {
                boolean on(int a, String n, String s) {
                    return n.equals("setParameter");
                }
            });
            h.add(new Hook(ENTER, "signatureUse", "(" + O + ")V", null, THIS) {
                boolean on(int a, String n, String s) {
                    return any(n, "update", "sign", "verify");
                }
            });
        }
        // x509.chain_signature: every validated or built certificate path (TLS included).
        if (d.equals("java.security.cert.CertPathValidator")) {
            h.add(new Hook(EXIT, "certPathValidated", "(" + O + ")V", null, 0) {
                boolean on(int a, String n, String s) {
                    return n.equals("validate") && args(s).length == 2;
                }
            });
        }
        if (d.equals("java.security.cert.CertPathBuilder")) {
            h.add(new Hook(EXIT, "certPathBuilt", "(" + O + ")V", null, RET) {
                boolean on(int a, String n, String s) {
                    return n.equals("build") && args(s).length == 1;
                }
            });
        }
        if (d.equals("javax.crypto.Mac")) {
            h.add(new Hook(ENTER, "macInit", "(" + O + O + ")V", null, THIS, 0) {
                boolean on(int a, String n, String s) {
                    int k = args(s).length;
                    return n.equals("init") && (k == 1 || k == 2);
                }
            });
        }
        if (d.equals("javax.crypto.KeyAgreement")) {
            h.add(new Hook(ENTER, "agreementInit", "(" + O + ")V", null, 0) {
                boolean on(int a, String n, String s) {
                    return n.equals("init");
                }
            });
        }
        if (d.equals("javax.crypto.SecretKeyFactory")) {
            h.add(new Hook(ENTER, "secretKeyFactory", "(" + O + O + ")V", null, THIS, 0) {
                boolean on(int a, String n, String s) {
                    return n.equals("generateSecret");
                }
            });
        }
        // Key pairs: every generator (JDK, BC, any provider): the real key, and RSA upgrade.
        if (concrete && (tags & T_KPG_SPI) != 0) {
            h.add(new Hook(EXIT, "keyPair", "(" + O + ")V", null, RET) {
                boolean on(int a, String n, String s) {
                    return n.equals("generateKeyPair") && args(s).length == 0 && !isAbstract(a);
                }
            });
            h.add(new Hook(REWRITE, "upgradeSize", "(" + O + "I)I", null, THIS, 0) {
                boolean on(int a, String n, String s) {
                    return n.equals("initialize") && args(s).length == 2 && arg(s, 0, "I") && !isAbstract(a);
                }
            });
            h.add(new Hook(REWRITE, "upgradeSpec", "(" + O + ")" + O, null, 0) {
                boolean on(int a, String n, String s) {
                    return n.equals("initialize") && args(s).length == 2
                        && arg(s, 0, "Ljava/security/spec/AlgorithmParameterSpec;") && !isAbstract(a);
                }
            });
        }
        // SPI objects made without a service (reflection, `new`): the base classes' constructors,
        // and the implementations of KEMSpi (an interface, so no constructor of its own).
        if (any(d, SPI_BASES) || concrete && (tags & T_KEM_SPI) != 0) {
            h.add(new Hook(EXIT, "spi", "(" + O + ")V", null, THIS) {
                boolean on(int a, String n, String s) {
                    return n.equals("<init>");
                }
            });
        }

        // Bouncy Castle, any package (shaded copies too).
        if (d.endsWith(".crypto.CryptoServicesRegistrar")) {
            h.add(new Hook(ENTER, "bcConstraints", "(" + S + O + ")V", null, TYPE, 0) {
                boolean on(int a, String n, String s) {
                    return n.equals("checkConstraints") && args(s).length == 1;
                }
            });
        }
        if (concrete && (tags & T_BC_DIGEST) != 0 && d.contains(".crypto.digests.")) {
            h.add(new Hook(EXIT, "bcPrimitive", "(" + O + S + O + ")V", "digest", THIS, STR, NULL) {
                boolean on(int a, String n, String s) {
                    return n.equals("<init>");
                }
            });
        }
        if (concrete && (tags & T_BC_CIPHER) != 0 && d.contains(".crypto.engines.")) {
            h.add(new Hook(EXIT, "bcPrimitive", "(" + O + S + O + ")V", "cipher", THIS, STR, 1) {
                boolean on(int a, String n, String s) {
                    return n.equals("init") && args(s).length == 2 && arg(s, 0, "Z") && !isAbstract(a);
                }
            });
        }
        if (concrete && (tags & T_BC_MAC) != 0 && d.contains(".crypto.macs.")) {
            h.add(new Hook(EXIT, "bcPrimitive", "(" + O + S + O + ")V", "mac", THIS, STR, 0) {
                boolean on(int a, String n, String s) {
                    return n.equals("init") && args(s).length == 1 && !isAbstract(a);
                }
            });
        }
        if (d.endsWith(".crypto.macs.HMac")) {
            h.add(new Hook(ENTER, "bcHmac", "(" + O + O + ")V", null, THIS, 0) {
                boolean on(int a, String n, String s) {
                    return n.equals("init") && args(s).length == 1;
                }
            });
        }
        if (d.endsWith(".crypto.PBEParametersGenerator")) {
            h.add(new Hook(ENTER, "bcPbe", "(" + O + O + "I)V", null, THIS, 1, 2) {
                boolean on(int a, String n, String s) {
                    return n.equals("init") && args(s).length == 3 && arg(s, 2, "I");
                }
            });
        }
        if (d.endsWith(".crypto.generators.RSAKeyPairGenerator") || d.endsWith(".crypto.generators.ECKeyPairGenerator")) {
            h.add(new Hook(EXIT, "bcKeyPair", "(" + O + O + ")V", null, THIS, RET) {
                boolean on(int a, String n, String s) {
                    return n.equals("generateKeyPair") && args(s).length == 0;
                }
            });
            h.add(new Hook(REWRITE, "bcUpgrade", "(" + O + ")" + O, null, 0) {
                boolean on(int a, String n, String s) {
                    return n.equals("init") && args(s).length == 1;
                }
            });
        }
        if (d.endsWith(".crypto.modes.ChaCha20Poly1305")) {
            h.add(new Hook(GUARD, null, null, null) {
                boolean on(int a, String n, String s) {
                    return n.equals("init") && args(s).length == 2 && arg(s, 0, "Z") || any(n, "doFinal", "reset");
                }
            });
        }
        return h;
    }

    // ---- class file versions ----------------------------------------------------------

    /** Newest class file ASM reads ({@code ClassReader} refuses later ones). */
    static final int MAX_MAJOR = Opcodes.V28 & 0xFFFF;

    // ---- hierarchy of classes being loaded ---------------------------------------------

    private static final ClassLoader SYSTEM = ClassLoader.getSystemClassLoader();
    private static final ClassLoader PLATFORM = SYSTEM == null ? null : SYSTEM.getParent();
    private final Map<String, Integer> bootTags = new ConcurrentHashMap<String, Integer>();
    private final Map<String, Integer> platformTags = new ConcurrentHashMap<String, Integer>();
    private final Map<String, Integer> systemTags = new ConcurrentHashMap<String, Integer>();
    /** Other loaders: weak keys, values never refer to the loader, so it can be collected. */
    private final Map<ClassLoader, Map<String, Integer>> otherTags =
        Collections.synchronizedMap(new WeakHashMap<ClassLoader, Map<String, Integer>>());

    private Map<String, Integer> tagCache(ClassLoader l) {
        if (l == null) return bootTags;
        if (l == SYSTEM) return systemTags;
        if (l == PLATFORM) return platformTags;
        synchronized (otherTags) {
            Map<String, Integer> m = otherTags.get(l);
            if (m == null) {
                m = new ConcurrentHashMap<String, Integer>();
                otherTags.put(l, m);
            }
            return m;
        }
    }

    /** Tags of the type named (internal name), as seen from that loader; 0 if unreadable. */
    int tagsOf(String internal, ClassLoader loader, int depth) {
        if (internal == null || depth > 64 || untagged(internal)) return 0;
        Map<String, Integer> cache = tagCache(loader);
        Integer t = cache.get(internal);
        if (t != null) return t;
        int v = 0;
        byte[] b = read(internal, loader);
        if (b != null) {
            try {
                v = tagsOf(new ClassReader(clamp(b)), loader, depth);
            } catch (RuntimeException e) {
                v = 0; // not a class file we can read
            }
        }
        cache.put(internal, v);
        return v;
    }

    int tagsOf(ClassReader r, ClassLoader loader, int depth) {
        int v = ownTags(r.getClassName().replace('/', '.'));
        v |= tagsOf(r.getSuperName(), loader, depth + 1);
        for (String i : r.getInterfaces()) v |= tagsOf(i, loader, depth + 1);
        return v;
    }

    /** A supertype's class file, through the loader that loads the subtype (as the JVM will). */
    static byte[] read(String internal, ClassLoader loader) {
        String res = internal + ".class"; // class files are never encapsulated in modules
        ClassLoader l = loader != null ? loader : SYSTEM;
        InputStream in = null;
        try {
            in = l != null ? l.getResourceAsStream(res) : ClassLoader.getSystemResourceAsStream(res);
            if (in == null) return null;
            ByteArrayOutputStream out = new ByteArrayOutputStream(4096);
            byte[] buf = new byte[8192];
            for (int n; (n = in.read(buf)) > 0; ) out.write(buf, 0, n);
            return out.toByteArray();
        } catch (Exception e) {
            return null;
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (Exception ignored) {
                    // nothing to do
                }
            }
        }
    }

    /** The class file with a version ASM reads, if it is newer (restored by {@link #unclamp}). */
    static byte[] clamp(byte[] b) {
        int minor = (b[4] & 0xFF) << 8 | b[5] & 0xFF, major = (b[6] & 0xFF) << 8 | b[7] & 0xFF;
        if (major < MAX_MAJOR || major == MAX_MAJOR && minor == 0) return b;
        byte[] c = b.clone();
        c[4] = 0;
        c[5] = 0;
        c[6] = (byte) (MAX_MAJOR >> 8);
        c[7] = (byte) MAX_MAJOR;
        return c;
    }

    static byte[] unclamp(byte[] out, byte[] original) {
        System.arraycopy(original, 4, out, 4, 4);
        return out;
    }

    // ---- the transformer --------------------------------------------------------------

    /** Classes this weaver changed (binary names), for the install check. */
    final Set<String> woven = Collections.newSetFromMap(new ConcurrentHashMap<String, Boolean>());
    /** Errors, by class: a hooked class left unchanged must be visible. */
    final Map<String, String> failed = new ConcurrentHashMap<String, String>();
    static final boolean DEBUG = Boolean.getBoolean("lexcipher.debug");
    private static final ThreadLocal<boolean[]> BUSY = new ThreadLocal<boolean[]>() {
        @Override
        protected boolean[] initialValue() {
            return new boolean[1];
        }
    };

    @Override
    public byte[] transform(ClassLoader loader, String internal, Class<?> redefined, ProtectionDomain pd, byte[] b) {
        if (internal == null || b == null) return null;
        boolean[] busy = BUSY.get();
        if (busy[0]) return null; // a class loaded while we read a supertype
        String dotted = internal.replace('/', '.');
        if (ignored(dotted)) return null;
        busy[0] = true;
        boolean wanted = false;
        Hooks.enter(); // nothing we do here is checked
        try {
            ClassReader r = new ClassReader(clamp(b));
            int access = r.getAccess();
            if ((access & Opcodes.ACC_SYNTHETIC) != 0) return null;
            boolean concrete = (access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_INTERFACE)) == 0;
            int tags;
            if (redefined != null) {
                tags = tags(redefined);
            } else {
                // Kept for every type, abstract ones included: they are the supertypes of later classes.
                tags = tagsOf(r, loader, 0);
                tagCache(loader).put(internal, tags);
            }
            if (!wants(dotted, tags, concrete)) return null;
            wanted = true;
            List<Hook> hooks = hooks(dotted, tags, concrete);
            if (hooks.isEmpty()) return null;
            byte[] out = weave(r, dotted, hooks);
            woven.add(dotted);
            return unclamp(out, b);
        } catch (Throwable t) {
            failed.put(dotted, String.valueOf(t));
            // A JDK class left without its hooks would let application calls through it
            // unchecked: fail closed (every application crypto call refused) and say why.
            boolean jdk = dotted.startsWith("java.") || dotted.startsWith("javax.") || dotted.startsWith("sun.")
                || dotted.startsWith("com.sun.") || dotted.startsWith("jdk.");
            if (jdk && (wanted || byName(dotted))) {
                if (Hooks.policyError == null) Hooks.policyError = "could not hook " + dotted + ": " + t;
                System.err.println("lexcipher: could not hook " + dotted + ", application crypto calls will be refused: " + t);
            } else if (DEBUG) {
                System.err.println("[lexcipher] could not hook " + dotted + ": " + t);
            }
            return null;
        } finally {
            Hooks.exit();
            busy[0] = false;
        }
    }

    static byte[] weave(ClassReader r, final String dotted, final List<Hook> hooks) {
        // No recomputation: methods without hooks are copied as they are, and a hooked one
        // gets the few stack slots its calls need (Advise.visitMaxs).
        ClassWriter w = new ClassWriter(r, 0);
        final String owner = r.getClassName();
        final int version = r.readShort(6) & 0xFFFF;
        r.accept(new ClassVisitor(Opcodes.ASM9, w) {
            @Override
            public MethodVisitor visitMethod(int access, String name, String desc, String sig, String[] exc) {
                MethodVisitor mv = super.visitMethod(access, name, desc, sig, exc);
                if (mv == null || isAbstract(access)) return mv;
                List<Hook> mine = null;
                for (Hook h : hooks) {
                    if (h.on(access, name, desc)) {
                        if (mine == null) mine = new ArrayList<Hook>(2);
                        mine.add(h);
                    }
                }
                return mine == null ? mv : new Advise(mv, access, name, desc, owner, dotted, version, mine);
            }
        }, 0);
        return w.toByteArray();
    }

    /** The calls of one method's hooks. */
    static final class Advise extends MethodVisitor {
        private final int access, version;
        private final String desc, owner, dotted;
        private final boolean ctor;
        private final List<Hook> hooks;
        private final Type[] argTypes;
        private Label guardStart;
        private boolean guarded;

        Advise(MethodVisitor mv, int access, String name, String desc, String owner, String dotted, int version, List<Hook> hooks) {
            super(Opcodes.ASM9, mv);
            this.access = access;
            this.desc = desc;
            this.owner = owner;
            this.dotted = dotted;
            this.version = version;
            this.hooks = hooks;
            this.ctor = name.equals("<init>");
            this.argTypes = Type.getArgumentTypes(desc);
            for (Hook h : hooks) {
                if (h.kind == GUARD) guarded = true;
                if (ctor && h.kind != EXIT) throw new IllegalStateException("only exit hooks on constructors");
            }
        }

        private int slot(int arg) {
            int s = isStatic(access) ? 0 : 1;
            for (int i = 0; i < arg; i++) s += argTypes[i].getSize();
            return s;
        }

        private void push(Hook h, int v) {
            switch (v) {
                case THIS:
                    super.visitVarInsn(Opcodes.ALOAD, 0);
                    break;
                case TYPE:
                    super.visitLdcInsn(dotted);
                    break;
                case TRUE:
                    super.visitInsn(Opcodes.ICONST_1);
                    break;
                case FALSE:
                    super.visitInsn(Opcodes.ICONST_0);
                    break;
                case NULL:
                    super.visitInsn(Opcodes.ACONST_NULL);
                    break;
                case STR:
                    super.visitLdcInsn(h.str);
                    break;
                default:
                    super.visitVarInsn(argTypes[v].getOpcode(Opcodes.ILOAD), slot(v));
            }
        }

        /** Calls a hook whose values are all locals or constants. */
        private void call(Hook h) {
            for (int v : h.values) push(h, v);
            super.visitMethodInsn(Opcodes.INVOKESTATIC, HOOKS, h.method, h.desc, false);
        }

        @Override
        public void visitCode() {
            super.visitCode();
            for (Hook h : hooks) {
                if (h.kind == ENTER) {
                    call(h);
                } else if (h.kind == REWRITE) {
                    call(h);
                    int a = h.values[h.values.length - 1];
                    Type t = argTypes[a];
                    Type ret = Type.getReturnType(h.desc);
                    if (t.getSort() >= Type.ARRAY && !t.equals(ret)) {
                        super.visitTypeInsn(Opcodes.CHECKCAST, t.getInternalName());
                    }
                    super.visitVarInsn(t.getOpcode(Opcodes.ISTORE), slot(a));
                }
            }
            if (guarded) {
                super.visitMethodInsn(Opcodes.INVOKESTATIC, HOOKS, "enterChaChaPoly", "()V", false);
                guardStart = new Label();
                super.visitLabel(guardStart);
            }
        }

        @Override
        public void visitInsn(int op) {
            if (op >= Opcodes.IRETURN && op <= Opcodes.RETURN) {
                for (Hook h : hooks) if (h.kind == EXIT) exit(h, op);
                if (guarded) super.visitMethodInsn(Opcodes.INVOKESTATIC, HOOKS, "exitChaChaPoly", "()V", false);
            }
            super.visitInsn(op);
        }

        /** Before a return: the return value is on the stack, and stays there. */
        private void exit(Hook h, int op) {
            int[] v = h.values;
            boolean ret = v.length > 0 && v[v.length - 1] == RET;
            if (!ret) {
                call(h);
                return;
            }
            if (op != Opcodes.ARETURN || v.length > 2 || v.length == 2 && v[0] != THIS) {
                throw new IllegalStateException("unsupported return hook " + h.method);
            }
            super.visitInsn(Opcodes.DUP);                 // ret ret
            if (v.length == 2) {
                super.visitVarInsn(Opcodes.ALOAD, 0);     // ret ret this
                super.visitInsn(Opcodes.SWAP);            // ret this ret
            }
            super.visitMethodInsn(Opcodes.INVOKESTATIC, HOOKS, h.method, h.desc, false);
        }

        /**
         * The guard's handler is added last, so it comes after the method's own handlers in the
         * exception table (searched in order) and never takes an exception one of them catches.
         */
        @Override
        public void visitMaxs(int maxStack, int maxLocals) {
            if (guarded) {
                Label end = new Label(), handler = new Label();
                super.visitLabel(end);
                super.visitTryCatchBlock(guardStart, end, handler, null);
                super.visitLabel(handler);
                if (version >= Opcodes.V1_6) {
                    // Locals: only `this` (never reassigned); the rest are unknown at the handler.
                    super.visitFrame(Opcodes.F_FULL, 1, new Object[] {owner}, 1, new Object[] {"java/lang/Throwable"});
                }
                super.visitMethodInsn(Opcodes.INVOKESTATIC, HOOKS, "exitChaChaPoly", "()V", false);
                super.visitInsn(Opcodes.ATHROW);
            }
            // At most: three values pushed for a call, or return value, its copy, this.
            super.visitMaxs(maxStack + 4, maxLocals);
        }
    }
}
