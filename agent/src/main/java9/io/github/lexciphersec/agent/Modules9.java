package io.github.lexciphersec.agent;

import java.lang.instrument.Instrumentation;
import java.util.Collections;

/**
 * The agent's module calls, compiled for Java 9 and loaded only there ({@link Installer}). The
 * rest of the agent is compiled for Java 8 and would make them through reflection, whose first
 * call of the six-argument {@code redefineModule} generates a method handle form at start-up.
 */
final class Modules9 {
    private Modules9() {}

    /**
     * Opens {@code java.lang} to the boot class path's unnamed module, so that {@link Native}
     * can load the library on behalf of {@code java.base}. Java 24+ warns about JNI from
     * unnamed modules (JEP 472), and an agent cannot use the {@code Enable-Native-Access}
     * manifest attribute; granting native access to all unnamed modules would also grant it to
     * the application, which is not ours to decide.
     */
    static void openJavaLang(Instrumentation inst) {
        Module base = Object.class.getModule(), ours = Modules9.class.getModule(); // the boot class path's unnamed module, as Hooks
        inst.redefineModule(base, Collections.<Module>emptySet(), Collections.<String, java.util.Set<Module>>emptyMap(),
            Collections.singletonMap("java.lang", Collections.singleton(ours)),
            Collections.<Class<?>>emptySet(), Collections.<Class<?>, java.util.List<Class<?>>>emptyMap());
    }

    /**
     * Code inlined into named modules ({@code java.base}, {@code jdk.crypto.ec}, an application
     * module with Bouncy Castle) must be able to read the boot class path's unnamed module,
     * where {@link Hooks} lives.
     */
    static void readsAgent(Instrumentation inst) {
        Module ours = Modules9.class.getModule(); // the boot class path's unnamed module, as Hooks
        for (Module m : ModuleLayer.boot().modules()) {
            if (!inst.isModifiableModule(m)) continue;
            inst.redefineModule(m, Collections.singleton(ours), Collections.<String, java.util.Set<Module>>emptyMap(),
                Collections.<String, java.util.Set<Module>>emptyMap(), Collections.<Class<?>>emptySet(),
                Collections.<Class<?>, java.util.List<Class<?>>>emptyMap());
        }
    }
}
