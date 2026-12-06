package io.github.lexciphersec.agent;

import java.io.File;
import java.lang.reflect.Method;

/**
 * {@code liblexcipher_jni.so}: verifies {@code /etc/lexcipher/policy.bin} and decides, with the
 * same {@code lexcipher-format} code as the OpenSSL provider. If the library cannot be loaded,
 * every decision is "deny" (see {@link Hooks#check}).
 */
public final class Native {
    private Native() {}

    /** Default install locations (rpm, deb). {@code -Dlexcipher.native} overrides. */
    private static final String[] PATHS = {
        "/usr/lib64/lexcipher/liblexcipher_jni.so", "/usr/lib/lexcipher/liblexcipher_jni.so",
    };

    /** {@code null} when loaded. */
    static final String LOAD_ERROR = load();

    private static String load() {
        String p = System.getProperty("lexcipher.native");
        if (p == null) {
            for (String c : PATHS) {
                if (new File(c).isFile()) {
                    p = c;
                    break;
                }
            }
        }
        if (p == null) return "liblexcipher_jni.so not found in " + String.join(", ", PATHS);
        try {
            // As java.base (no JEP 472 warning, see Installer#openJavaLang); the library still
            // belongs to the boot loader, which also defines this class.
            Method load0 = Runtime.class.getDeclaredMethod("load0", Class.class, String.class);
            load0.setAccessible(true);
            load0.invoke(Runtime.getRuntime(), Object.class, p);
            return null;
        } catch (Throwable t) {
            // not opened (Java 8, or not running as the agent): the public way
        }
        try {
            System.load(p);
            return null;
        } catch (Throwable t) {
            return p + ": " + t + hint(String.valueOf(t.getMessage()));
        }
    }

    /** The usual reason a library is present but does not load: built for the other libc. */
    static String hint(String error) {
        boolean musl = false;
        File[] lib = new File("/lib").listFiles();
        if (lib != null) {
            for (File f : lib) musl |= f.getName().startsWith("ld-musl-");
        }
        if (musl && error.contains("libgcc_s")) {
            return " (install Alpine's libgcc package: apk add libgcc)";
        }
        if (musl) {
            return " (this system uses musl libc: install the lexcipher-java apk or the linux-musl tarball, not the glibc build)";
        }
        if (error.contains("GLIBC_")) {
            return " (this library needs glibc 2.34 or later: EL9, Debian 12, Ubuntu 22.04 or newer)";
        }
        return "";
    }

    /** Loads and verifies the policy (once per process). {@code null} = ok, else the reason. */
    static native String init(String configuredPath);

    /** {@code null} = allow, {@code "A..."} = audit, {@code "D..."} = deny (message after). */
    static native String check(int op, String alg, long a, long b, String detail);

    /** Records one audit event for a real use (deduplicated, rate-limited). */
    static native void event(int op, String alg, long a, long b, String detail);

    /** Smallest RSA key size to generate when the keygen rule is enforced, else 0. */
    static native int rsaKeygenMin();

    /** Audit deduplication window in seconds (0 = disabled or no policy). */
    static native int auditDedupSec();

    /** Layer 1 lines ({@code S|P|D key value}), or {@code null} without a policy. */
    static native String layer1();

    static native String status();
}
