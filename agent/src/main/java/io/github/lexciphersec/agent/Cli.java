package io.github.lexciphersec.agent;

import java.io.PrintStream;
import java.lang.reflect.Method;
import java.security.Security;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * {@code java -jar lexcipher-agent.jar <command>}.
 *
 * <pre>
 *   status                              policy, library, Layer 1
 *   check &lt;JcaType&gt; &lt;name&gt;              e.g. check Cipher DESede/CBC/PKCS5Padding
 *   check rsa &lt;bits&gt; &lt;PURPOSE&gt;          KEYGEN SIGNING VERIFYING ENCRYPTION DECRYPTION
 *   check ec &lt;curve&gt; &lt;PURPOSE&gt;          KEYGEN SIGNING VERIFYING AGREEMENT (SIGNING;md=SHA256)
 *   check x509 &lt;sigalg&gt; [digest]         a certificate signature in a chain (SHA256withECDSA,
 *                                       RSASSA-PSS SHA-384, Ed25519)
 *   check tls &lt;protocol&gt;
 *   check pbkdf2 &lt;prf&gt; &lt;iterations&gt; &lt;salt bytes&gt;
 *   check hmac &lt;alg&gt; &lt;key bytes&gt;
 *   gen                                 Layer 1 as a java.security file + -D flags
 *   version
 * </pre>
 *
 * Exit status: 0 allowed (or audited) / ok, 1 denied / no policy, 2 usage.
 */
final class Cli {
    private Cli() {}

    /** The native methods of whichever {@code Native} owns the library in this JVM. */
    private static final class Lib {
        final Class<?> c;

        Lib() throws Exception {
            Class<?> k;
            try {
                k = Class.forName("io.github.lexciphersec.agent.Native", true, null); // the agent is active here
            } catch (ClassNotFoundException e) {
                k = Native.class;
            }
            c = k;
        }

        Object call(String name, Object... args) throws Exception {
            for (Method m : c.getDeclaredMethods()) {
                if (m.getName().equals(name) && m.getParameterTypes().length == args.length) {
                    m.setAccessible(true);
                    return m.invoke(null, args);
                }
            }
            throw new NoSuchMethodException(name);
        }

        String loadError() throws Exception {
            java.lang.reflect.Field f = c.getDeclaredField("LOAD_ERROR");
            f.setAccessible(true);
            return (String) f.get(null);
        }
    }

    static int run(String[] args, PrintStream out) {
        if (args.length == 0 || args[0].equals("help") || args[0].equals("--help")) {
            out.println("usage: java -jar lexcipher-agent.jar (status | check ... | gen | version)");
            out.println("       java -javaagent:lexcipher-agent.jar ...   (enforce the policy)");
            return args.length == 0 ? 2 : 0;
        }
        if (args[0].equals("version")) {
            out.println("lexcipher-agent " + Cli.class.getPackage().getImplementationVersion());
            return 0;
        }
        try {
            Lib lib = new Lib();
            String le = lib.loadError();
            if (le != null) {
                out.println("native library: " + le);
                return 1;
            }
            String err = (String) lib.call("init", System.getProperty("lexcipher.policy"));
            if (args[0].equals("status")) {
                out.println("lexcipher-agent " + Cli.class.getPackage().getImplementationVersion()
                    + ", java " + System.getProperty("java.version"));
                out.println(lib.call("status"));
                if (err == null) {
                    String l1 = (String) lib.call("layer1");
                    out.println("layer 1:");
                    out.print(l1 == null || l1.isEmpty() ? "  (nothing)\n" : "  " + l1.trim().replace("\n", "\n  ") + "\n");
                }
                return err == null ? 0 : 1;
            }
            if (err != null) {
                out.println("no valid policy: " + err);
                return 1;
            }
            if (args[0].equals("gen")) {
                gen((String) lib.call("layer1"), out);
                return 0;
            }
            if (args[0].equals("check")) return check(lib, Arrays.asList(args).subList(1, args.length), out);
            out.println("unknown command " + args[0]);
            return 2;
        } catch (Exception e) {
            out.println("error: " + e);
            return 1;
        }
    }

    private static int check(Lib lib, List<String> a, PrintStream out) throws Exception {
        if (a.size() < 2) {
            out.println("usage: check <JcaType|rsa|ec|x509|tls|pbkdf2|hmac> ...");
            return 2;
        }
        String kind = a.get(0);
        int op;
        String alg = a.get(1), detail = "";
        long x = 0, y = 0;
        switch (kind.toLowerCase(Locale.ROOT)) {
            case "rsa":
                op = Hooks.RSA;
                alg = "RSA";
                x = Long.parseLong(a.get(1));
                y = 65537;
                detail = a.size() > 2 ? a.get(2) : "KEYGEN";
                break;
            case "ec":
                op = Hooks.EC;
                detail = a.size() > 2 ? a.get(2) : "KEYGEN";
                break;
            case "x509":
                op = Hooks.X509;
                detail = a.size() > 2 ? "md=" + a.get(2) : "";
                break;
            case "tls":
                op = Hooks.TLS_PROTOCOL;
                break;
            case "pbkdf2":
                op = Hooks.PBKDF2;
                x = a.size() > 2 ? Long.parseLong(a.get(2)) : -1;
                y = a.size() > 3 ? Long.parseLong(a.get(3)) : -1;
                break;
            case "hmac":
                op = Hooks.HMAC;
                x = a.size() > 2 ? Long.parseLong(a.get(2)) : -1;
                break;
            default:
                if (!Hooks.TYPES.contains(kind)) {
                    out.println("unknown type " + kind + "; one of " + Hooks.TYPES + " rsa ec tls pbkdf2 hmac");
                    return 2;
                }
                op = Hooks.JCA;
                detail = kind;
        }
        String r = (String) lib.call("check", op, alg, x, y, detail);
        if (r == null) {
            out.println("allow");
            return 0;
        }
        out.println((r.charAt(0) == 'D' ? "deny: " : "audit: ") + r.substring(1));
        return r.charAt(0) == 'D' ? 1 : 0;
    }

    /** For JVMs that cannot run the agent: Layer 1 only (no per-call decisions, no audit). */
    private static void gen(String layer1, PrintStream out) {
        StringBuilder props = new StringBuilder();
        StringBuilder flags = new StringBuilder();
        for (String line : (layer1 == null ? "" : layer1).split("\n")) {
            String[] f = line.split(" ", 3);
            if (f.length != 3) continue;
            if (f[0].equals("S")) {
                String cur = Security.getProperty(f[1]);
                props.append(f[1]).append('=').append(cur == null || cur.trim().isEmpty() ? f[2] : cur.trim() + ", " + f[2]).append('\n');
            } else if (f[0].equals("E")) {
                String cur = Security.getProperty(f[1]);
                if (cur == null || cur.trim().isEmpty()) props.append(f[1]).append('=').append(f[2]).append('\n');
            } else {
                flags.append("-D").append(f[1]).append('=').append(f[2]).append(' ');
            }
        }
        out.println("# java.security overrides generated by lexcipher-agent from the installed policy.");
        out.println("# Use: -Djava.security.properties=<this file> " + flags.toString().trim());
        out.println("# Values include this JDK's (" + System.getProperty("java.version") + ") defaults; regenerate per JDK.");
        out.print(props);
    }
}
