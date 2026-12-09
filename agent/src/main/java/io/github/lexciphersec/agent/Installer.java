package io.github.lexciphersec.agent;

import static net.bytebuddy.matcher.ElementMatchers.hasSuperType;
import static net.bytebuddy.matcher.ElementMatchers.isAbstract;
import static net.bytebuddy.matcher.ElementMatchers.isConstructor;
import static net.bytebuddy.matcher.ElementMatchers.isStatic;
import static net.bytebuddy.matcher.ElementMatchers.isSynthetic;
import static net.bytebuddy.matcher.ElementMatchers.nameContains;
import static net.bytebuddy.matcher.ElementMatchers.nameEndsWith;
import static net.bytebuddy.matcher.ElementMatchers.nameStartsWith;
import static net.bytebuddy.matcher.ElementMatchers.named;
import static net.bytebuddy.matcher.ElementMatchers.namedOneOf;
import static net.bytebuddy.matcher.ElementMatchers.not;
import static net.bytebuddy.matcher.ElementMatchers.takesArgument;
import static net.bytebuddy.matcher.ElementMatchers.takesArguments;

import java.io.File;
import java.lang.instrument.Instrumentation;
import java.lang.reflect.Method;
import java.security.Security;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.asm.Advice;
import net.bytebuddy.description.type.TypeDescription;
import net.bytebuddy.dynamic.ClassFileLocator;
import net.bytebuddy.dynamic.DynamicType;
import net.bytebuddy.pool.TypePool;
import net.bytebuddy.utility.JavaModule;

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
     * SPI base classes: every implementation's constructor runs theirs, so hooking the base
     * constructor sees every SPI object without matching each loaded class's hierarchy.
     */
    private static final String[] SPI_BASES = {
        "java.security.MessageDigestSpi", "javax.crypto.CipherSpi", "java.security.SignatureSpi",
        "javax.crypto.MacSpi", "javax.crypto.KeyAgreementSpi", "java.security.KeyPairGeneratorSpi",
        "javax.crypto.KeyGeneratorSpi", "javax.crypto.SecretKeyFactorySpi", "javax.crypto.KDFSpi",
    };

    /** SPI interfaces: no constructor to hook, so their implementations are matched. */
    private static final String[] SPI_INTERFACES = {"javax.crypto.KEMSpi"};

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
            // Shading relocates these names: they only affect our private copy of Byte Buddy.
            // Class files newer than Byte Buddy knows; no Nexus (we inject no classes, and it
            // would touch sun.misc.Unsafe, which Java 24+ warns about).
            System.setProperty("net.bytebuddy.experimental", "true");
            System.setProperty("net.bytebuddy.nexus.disabled", "true");
            for (String c : PRELOAD) {
                try {
                    Class.forName(c, false, null);
                } catch (ClassNotFoundException e) {
                    // not in this Java version
                }
            }
            readsAgent(inst);
            builder(ClassFileLocator.ForJarFile.of(jar)).installOn(inst);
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

    private interface Visit {
        DynamicType.Builder<?> apply(DynamicType.Builder<?> b);
    }

    private static AgentBuilder.Transformer t(final Visit v) {
        return new AgentBuilder.Transformer() {
            @Override
            public DynamicType.Builder<?> transform(DynamicType.Builder<?> builder, TypeDescription type,
                                                    ClassLoader loader, JavaModule module,
                                                    java.security.ProtectionDomain pd) {
                return v.apply(builder);
            }
        };
    }

    static AgentBuilder builder(final ClassFileLocator loc) {
        AgentBuilder b = new AgentBuilder.Default()
            .disableClassFormatChanges()
            .with(AgentBuilder.RedefinitionStrategy.RETRANSFORMATION)
            .with(AgentBuilder.RedefinitionStrategy.DiscoveryStrategy.Reiterating.INSTANCE)
            .with(AgentBuilder.InitializationStrategy.NoOp.INSTANCE)
            // Advice only rewrites method bodies: decorating skips rebuilding each matched type.
            .with(AgentBuilder.TypeStrategy.Default.DECORATE)
            .with(new SharedPoolCache())
            .with(AgentBuilder.InjectionStrategy.Disabled.INSTANCE) // advice only: no class injection (no Unsafe)
            .with(Boolean.getBoolean("lexcipher.debug") ? AgentBuilder.Listener.StreamWriting.toSystemError().withErrorsOnly()
                : AgentBuilder.Listener.NoOp.INSTANCE)
            // Never ours or Byte Buddy's; skip large namespaces that implement no crypto SPI.
            .ignore(nameStartsWith("io.github.lexciphersec.agent.")
                .or(isSynthetic())
                .or(nameStartsWith("java.lang.")).or(nameStartsWith("java.util.")).or(nameStartsWith("java.io."))
                .or(nameStartsWith("java.nio.")).or(nameStartsWith("java.time.")).or(nameStartsWith("java.text."))
                .or(nameStartsWith("jdk.internal.")).or(nameStartsWith("sun.nio.")).or(nameStartsWith("sun.reflect."))
                .or(nameStartsWith("sun.net."))
                .or(nameStartsWith("kotlin.")).or(nameStartsWith("scala.")).or(nameStartsWith("groovy."))
                .or(nameContains("$$Lambda")));

        // JCA: every service instantiation, the transformation, and keying.
        b = b.type(named("java.security.Security")).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.SecurityProvidersChanged.class, loc)
                    .on(isStatic().and(namedOneOf("addProvider", "insertProviderAt", "removeProvider"))));
            }
        }));
        b = b.type(named("java.security.Provider$Service")).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.Service.class, loc).on(named("newInstance")));
            }
        }));
        b = b.type(named("javax.crypto.Cipher")).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.CipherInit.class, loc)
                        .on(named("init").and(takesArgument(0, int.class)).and(not(takesArguments(1)))))
                    .visit(Advice.to(Advices.CipherInitNoParams.class, loc)
                        .on(named("init").and(takesArgument(0, int.class)).and(takesArgument(1, java.security.Key.class))
                            .and(takesArguments(2).or(takesArguments(3).and(takesArgument(2, java.security.SecureRandom.class))))))
                    .visit(Advice.to(Advices.CipherInitParams.class, loc)
                        .on(named("init").and(takesArgument(0, int.class))
                            .and(takesArgument(2, java.security.spec.AlgorithmParameterSpec.class)
                                .or(takesArgument(2, java.security.AlgorithmParameters.class)))));
            }
        }));
        b = b.type(namedOneOf("java.security.MessageDigest", "java.security.Signature", "java.security.KeyPairGenerator",
                "javax.crypto.Cipher", "javax.crypto.Mac", "javax.crypto.KeyAgreement", "javax.crypto.SecretKeyFactory",
                "javax.crypto.KeyGenerator", "javax.crypto.KEM", "javax.crypto.KDF")).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.GetInstance.class, loc)
                    .on(isStatic().and(named("getInstance")).and(takesArgument(0, String.class))));
            }
        }));
        b = b.type(named("javax.net.ssl.SSLContext")).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.SslContext.class, loc)
                    .on(isStatic().and(named("getInstance")).and(takesArgument(0, String.class))));
            }
        }));
        // Cipher suites chosen by the application (the JDK's implementations live in sun.security.ssl).
        b = b.type(named("javax.net.ssl.SSLParameters")).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.TlsSuites.class, loc).on(named("setCipherSuites").and(takesArguments(String[].class))));
            }
        }));
        b = b.type(not(isAbstract()).and(hasSuperType(namedOneOf("javax.net.ssl.SSLSocket", "javax.net.ssl.SSLServerSocket", "javax.net.ssl.SSLEngine")))).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.TlsSuites.class, loc)
                    .on(named("setEnabledCipherSuites").and(takesArguments(String[].class)).and(not(isAbstract()))));
            }
        }));
        // Post-handshake negotiated cipher suite reporting (audit events only).
        b = b.type(not(isAbstract()).and(hasSuperType(named("javax.net.ssl.SSLSocket")))).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.TlsSocketHandshake.class, loc)
                    // Every overload: on Java 11+ an implicit handshake (first read / write)
                    // goes through the private startHandshake(boolean), not the public one. An
                    // explicit call reports twice; the audit dedup absorbs the second report.
                    .on(named("startHandshake").and(not(isAbstract()))));
            }
        }));
        b = b.type(not(isAbstract()).and(hasSuperType(named("javax.net.ssl.SSLEngine")))).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.TlsEngineHandshake.class, loc)
                    .on(namedOneOf("wrap", "unwrap").and(not(isAbstract()))));
            }
        }));
        b = b.type(named("java.security.Signature")).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.SignatureInitSign.class, loc).on(named("initSign")))
                    .visit(Advice.to(Advices.SignatureInitVerify.class, loc).on(named("initVerify")))
                    .visit(Advice.to(Advices.SignatureSetParameter.class, loc).on(named("setParameter")))
                    .visit(Advice.to(Advices.SignatureUse.class, loc).on(namedOneOf("update", "sign", "verify")));
            }
        }));
        // x509.chain_signature: every validated or built certificate path (TLS included).
        b = b.type(named("java.security.cert.CertPathValidator")).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.CertPathValidate.class, loc).on(named("validate").and(takesArguments(2))));
            }
        }));
        b = b.type(named("java.security.cert.CertPathBuilder")).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.CertPathBuild.class, loc).on(named("build").and(takesArguments(1))));
            }
        }));
        b = b.type(named("javax.crypto.Mac")).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.MacInit.class, loc).on(named("init").and(takesArguments(1).or(takesArguments(2)))));
            }
        }));
        b = b.type(named("javax.crypto.KeyAgreement")).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.AgreementInit.class, loc).on(named("init")));
            }
        }));
        b = b.type(named("javax.crypto.SecretKeyFactory")).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.SecretKeyFactory.class, loc).on(named("generateSecret")));
            }
        }));
        // Key pairs: every generator (JDK, BC, any provider): the real key, and RSA upgrade.
        b = b.type(not(isAbstract()).and(hasSuperType(named("java.security.KeyPairGeneratorSpi")))).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.KeyPairOut.class, loc).on(named("generateKeyPair").and(takesArguments(0)).and(not(isAbstract()))))
                    .visit(Advice.to(Advices.UpgradeSize.class, loc)
                        .on(named("initialize").and(takesArguments(2)).and(takesArgument(0, int.class)).and(not(isAbstract()))))
                    .visit(Advice.to(Advices.UpgradeSpec.class, loc)
                        .on(named("initialize").and(takesArguments(2)).and(takesArgument(0, java.security.spec.AlgorithmParameterSpec.class)).and(not(isAbstract()))));
            }
        }));
        // SPI objects made without a service (reflection, `new`).
        b = b.type(namedOneOf(SPI_BASES).or(not(isAbstract()).and(hasSuperType(namedOneOf(SPI_INTERFACES)))))
                .transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.Spi.class, loc).on(isConstructor()));
            }
        }));

        // Bouncy Castle, any package (shaded copies too).
        b = b.type(nameEndsWith(".crypto.CryptoServicesRegistrar")).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.BcConstraints.class, loc).on(named("checkConstraints").and(takesArguments(1))));
            }
        }));
        b = b.type(nameContains(".crypto.digests.").and(hasSuperType(nameEndsWith(".crypto.Digest"))).and(not(isAbstract()))).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.BcDigest.class, loc).on(isConstructor()));
            }
        }));
        b = b.type(nameContains(".crypto.engines.")
                .and(hasSuperType(nameEndsWith(".crypto.BlockCipher").or(nameEndsWith(".crypto.StreamCipher"))
                    .or(nameEndsWith(".crypto.modes.AEADCipher")).or(nameEndsWith(".crypto.modes.AEADBlockCipher"))))
                .and(not(isAbstract()))).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.BcCipherInit.class, loc).on(named("init").and(takesArguments(2)).and(takesArgument(0, boolean.class)).and(not(isAbstract()))));
            }
        }));
        b = b.type(nameContains(".crypto.macs.").and(hasSuperType(nameEndsWith(".crypto.Mac"))).and(not(isAbstract()))).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.BcMacInit.class, loc).on(named("init").and(takesArguments(1)).and(not(isAbstract()))));
            }
        }));
        b = b.type(nameEndsWith(".crypto.macs.HMac")).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.BcHmacInit.class, loc).on(named("init").and(takesArguments(1))));
            }
        }));
        b = b.type(nameEndsWith(".crypto.PBEParametersGenerator")).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.BcPbe.class, loc).on(named("init").and(takesArguments(3))));
            }
        }));
        b = b.type(nameEndsWith(".crypto.generators.RSAKeyPairGenerator").or(nameEndsWith(".crypto.generators.ECKeyPairGenerator"))).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                DynamicType.Builder<?> y = x.visit(Advice.to(Advices.BcKeyPair.class, loc).on(named("generateKeyPair").and(takesArguments(0))));
                return y.visit(Advice.to(Advices.BcUpgrade.class, loc).on(named("init").and(takesArguments(1))));
            }
        }));
        b = b.type(nameEndsWith(".crypto.modes.ChaCha20Poly1305")).transform(t(new Visit() {
            public DynamicType.Builder<?> apply(DynamicType.Builder<?> x) {
                return x.visit(Advice.to(Advices.BcChaChaPoly.class, loc)
                    .on(named("init").and(takesArguments(2)).and(takesArgument(0, boolean.class))
                        .or(named("doFinal")).or(named("reset"))));
            }
        }));
        return b;
    }

    /**
     * Type descriptions parsed while matching, kept for the class loaders that live as long
     * as the JVM (boot, platform, system): without a cache each loaded class re-reads its
     * supertypes' class files. Other loaders get a cache per lookup, as Byte Buddy's default
     * does, so an application server's discarded loaders are never kept alive by it.
     */
    static final class SharedPoolCache extends AgentBuilder.PoolStrategy.WithTypePoolCache {
        private static final ClassLoader SYSTEM = ClassLoader.getSystemClassLoader();
        private static final ClassLoader PLATFORM = SYSTEM == null ? null : SYSTEM.getParent();
        private final TypePool.CacheProvider boot = TypePool.CacheProvider.Simple.withObjectType();
        private final TypePool.CacheProvider platform = TypePool.CacheProvider.Simple.withObjectType();
        private final TypePool.CacheProvider system = TypePool.CacheProvider.Simple.withObjectType();

        SharedPoolCache() {
            super(TypePool.Default.ReaderMode.FAST, TypePool.Default.WithLazyResolution.LazinessMode.EXTENDED);
        }

        @Override
        protected TypePool.CacheProvider locate(ClassLoader loader) {
            if (loader == null) return boot;
            if (loader == SYSTEM) return system;
            if (loader == PLATFORM) return platform;
            return TypePool.CacheProvider.Simple.withObjectType();
        }
    }
}
