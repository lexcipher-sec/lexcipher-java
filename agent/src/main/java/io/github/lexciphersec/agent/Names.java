package io.github.lexciphersec.agent;

import java.security.Provider;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The canonicalisation the coverage proof assumes ({@code tools/inventory/resolve.py}; keep
 * the two in step): an alias (including an OID or a different case) becomes the provider's
 * own service name; a service registered under an OID becomes its named sibling with the same
 * implementation class, else a name derived from that class.
 */
final class Names {
    private Names() {}

    private static final Pattern OID = Pattern.compile("^(OID\\.)?[0-9]+(\\.[0-9]+)+$");
    private static final Pattern WORD_BITS = Pattern.compile("^([A-Za-z]+?)(\\d*)$");
    private static final String[] MODES = {"CBC", "ECB", "CFB", "OFB", "CTR", "GCM", "CCM", "WRAPPAD", "WRAP", "GCFB", "OCB"};

    static boolean isOid(String s) {
        return OID.matcher(s).matches();
    }

    /** {@code Camellia$CBC128} → {@code CAMELLIA_128/CBC}; {@code AES$Wrap256} → {@code AESWRAP_256}. */
    static String fromClass(String type, String className) {
        String simple = className.substring(className.lastIndexOf('.') + 1);
        int d = simple.indexOf('$');
        if (d < 0) return null;
        String outer = simple.substring(0, d), inner = simple.substring(d + 1);
        if (inner.contains("with")) return inner.replace("AndSharedInfo", "");
        Matcher m = WORD_BITS.matcher(inner);
        if (!m.matches()) return null;
        String word = m.group(1).toUpperCase(Locale.ROOT), bits = m.group(2);
        String o = outer.toUpperCase(Locale.ROOT);
        if (type.equals("KeyGenerator") && (word.equals("KEYGEN") || word.equals("KEYGENERATOR"))) {
            return !bits.isEmpty() && word.equals("KEYGEN") ? o + "_" + bits : o;
        }
        if ((type.equals("Cipher") || type.equals("KeyGenerator")) && Arrays.asList(MODES).contains(word)) {
            String b = bits.isEmpty() ? "" : "_" + bits;
            return word.startsWith("WRAP") ? o + word + b : o + b + "/" + word;
        }
        return null;
    }

    private static final ConcurrentHashMap<String, String> SERVICE = new ConcurrentHashMap<String, String>();

    /** The name the policy decides on for a provider service. */
    static String serviceName(Provider.Service s) {
        String a = s.getAlgorithm();
        if (!isOid(a)) return a;
        String key = System.identityHashCode(s.getProvider()) + "|" + s.getType() + "|" + s.getClassName() + "|" + a;
        String r = SERVICE.get(key);
        if (r != null) return r;
        String best = null;
        Hooks.enter();
        try {
            for (Provider.Service x : s.getProvider().getServices()) {
                if (x.getType().equals(s.getType()) && x.getClassName().equals(s.getClassName()) && !isOid(x.getAlgorithm())
                    && (best == null || x.getAlgorithm().compareTo(best) < 0)) {
                    best = x.getAlgorithm();
                }
            }
        } finally {
            Hooks.exit();
        }
        if (best == null) best = fromClass(s.getType(), s.getClassName());
        if (best == null) best = a;
        SERVICE.put(key, best);
        return best;
    }

    /** An application-supplied name (alias, OID, any case) → the service name, if a provider has it. */
    static String resolve(String type, String alg) {
        for (Provider p : Hooks.providers()) {
            Provider.Service s;
            Hooks.enter();
            try {
                s = p.getService(type, alg);
            } finally {
                Hooks.exit();
            }
            if (s != null) return serviceName(s);
        }
        return alg;
    }

    private static final ConcurrentHashMap<String, String> TRANSFORMATION = new ConcurrentHashMap<String, String>();

    /** {@code "aes/cbc/PKCS5Padding"} or an OID → {@code "AES/cbc/PKCS5Padding"}. */
    static String transformation(String t) {
        String r = TRANSFORMATION.get(t);
        if (r != null) return r;
        int i = t.indexOf('/');
        r = i < 0 ? resolve("Cipher", t) : resolve("Cipher", t.substring(0, i)) + t.substring(i);
        if (TRANSFORMATION.size() < 4096) TRANSFORMATION.put(t, r);
        return r;
    }

    // ---- SPI implementation class → (type, service name), for SPIs made without a service

    private static volatile Map<String, String[]> spis = new HashMap<String, String[]>();
    private static volatile Provider[] seen = new Provider[0];
    private static final ConcurrentHashMap<Class<?>, Boolean> UNKNOWN = new ConcurrentHashMap<Class<?>, Boolean>();

    static String[] spiService(Class<?> c) {
        String[] r = spis.get(c.getName());
        if (r != null || UNKNOWN.containsKey(c)) return r;
        Provider[] now = Hooks.providers();
        if (!Arrays.equals(now, seen)) {
            synchronized (Names.class) {
                Map<String, String[]> m = new HashMap<String, String[]>();
                Hooks.enter();
                try {
                    for (Provider p : now) {
                        for (Provider.Service s : p.getServices()) {
                            if (Hooks.TYPES.contains(s.getType()) && !m.containsKey(s.getClassName())) {
                                m.put(s.getClassName(), new String[] {s.getType(), serviceName(s)});
                            }
                        }
                    }
                } finally {
                    Hooks.exit();
                }
                spis = m;
                seen = now;
                UNKNOWN.clear();
            }
            r = spis.get(c.getName());
        }
        if (r == null) UNKNOWN.put(c, Boolean.TRUE);
        return r;
    }
}
