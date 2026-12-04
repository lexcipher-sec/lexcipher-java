package io.github.lexciphersec.agent;

import java.io.File;
import java.lang.instrument.Instrumentation;
import java.util.jar.JarFile;

/**
 * Entry point. {@code -javaagent:lexcipher-agent.jar} runs {@link #premain}; {@code java -jar
 * lexcipher-agent.jar} runs the command line ({@link Cli}).
 *
 * <p>This class is loaded by the application class loader. Everything else is loaded from the
 * boot class path, so that code inlined into JDK classes ({@code java.base}) and into any
 * class loader's copy of Bouncy Castle can reach the same {@link Hooks}. If installing fails,
 * the exception propagates and the JVM refuses to start (fail closed).
 */
public final class Agent {
    private Agent() {}

    public static void premain(String args, Instrumentation inst) throws Exception {
        File jar = new File(Agent.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        inst.appendToBootstrapClassLoaderSearch(new JarFile(jar));
        Class.forName("io.github.lexciphersec.agent.Installer", true, null)
            .getMethod("install", Instrumentation.class, String.class, File.class)
            .invoke(null, inst, args, jar);
    }

    public static void main(String[] args) {
        System.exit(Cli.run(args, System.out));
    }
}
