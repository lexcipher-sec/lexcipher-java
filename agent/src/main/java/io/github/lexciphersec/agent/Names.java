package io.github.lexciphersec.agent;

import java.security.Provider;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The canonicalisation the coverage proof assumes ({@code tools/inventory/resolve.py}; keep
 * the two in step): an alias (including an OID or a different case) becomes the provider's
 * own service name; a service registered under an OID becomes its named sibling with the same
 * implementation class, else a name derived from that class.
 */
final class Names {
    private Names() {}

    private static final String[] MODES = {"CBC", "ECB", "CFB", "OFB", "CTR", "GCM", "CCM", "WRAPPAD", "WRAP", "GCFB", "OCB"};

    private static boolean isAsciiLetter(char c) {
        return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z';
    }

    /** Matches {@code ^(OID\.)?[0-9]+(\.[0-9]+)+$} without allocating a regex {@code Matcher}. */
    static boolean isOid(String s) {
        if (s == null) return false;
        int len = s.length();
        if (len < 3) return false;
        int i = 0;
        char c0 = s.charAt(0);
        if ((c0 == 'O' || c0 == 'o') && len > 4 && s.regionMatches(true, 0, "OID.", 0, 4)) {
            i = 4;
        }
        int dots = 0;
        int digits = 0;
        for (; i < len; i++) {
            char c = s.charAt(i);
            if (c >= '0' && c <= '9') {
                digits++;
            } else if (c == '.') {
                if (digits == 0) return false;
                dots++;
                digits = 0;
            } else {
                return false;
            }
        }
        return dots > 0 && digits > 0;
    }

    /** {@code Camellia$CBC128} → {@code CAMELLIA_128/CBC}; {@code AES$Wrap256} → {@code AESWRAP_256}. */
    static String fromClass(String type, String className) {
        String simple = className.substring(className.lastIndexOf('.') + 1);
        int d = simple.indexOf('$');
        if (d < 0) return null;
        String outer = simple.substring(0, d), inner = simple.substring(d + 1);
        if (inner.contains("with")) return inner.replace("AndSharedInfo", "");
        // ^([A-Za-z]+)([0-9]*)$ without java.util.regex (22 classes at start-up).
        int n = 0;
        while (n < inner.length() && isAsciiLetter(inner.charAt(n))) n++;
        if (n == 0) return null;
        for (int i = n; i < inner.length(); i++) {
            char c = inner.charAt(i);
            if (c < '0' || c > '9') return null;
        }
        String word = inner.substring(0, n).toUpperCase(Locale.ROOT), bits = inner.substring(n);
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
        if (SERVICE.size() >= 4096) SERVICE.clear();
        SERVICE.put(key, best);
        return best;
    }

    private static final ConcurrentHashMap<String, ConcurrentHashMap<String, String>> RESOLVED =
        new ConcurrentHashMap<String, ConcurrentHashMap<String, String>>();

    /** An application-supplied name (alias, OID, any case) → the service name, if a provider has it. */
    static String resolve(String type, String alg) {
        ConcurrentHashMap<String, String> byAlg = RESOLVED.get(type);
        if (byAlg != null) {
            String cached = byAlg.get(alg);
            if (cached != null) return cached;
        }
        String resolved = null;
        for (Provider p : Hooks.providers()) {
            Provider.Service s;
            Hooks.enter();
            try {
                s = p.getService(type, alg);
            } finally {
                Hooks.exit();
            }
            if (s != null) {
                resolved = serviceName(s);
                break;
            }
        }
        // Only cache real provider services so random/unknown algorithm names cannot fill or evict the cache.
        if (resolved == null) return alg;
        if (byAlg == null) {
            if (!Hooks.TYPES.contains(type)) return resolved;
            byAlg = new ConcurrentHashMap<String, String>();
            ConcurrentHashMap<String, String> prev = RESOLVED.putIfAbsent(type, byAlg);
            if (prev != null) byAlg = prev;
        }
        if (byAlg.size() >= 2048) byAlg.clear();
        byAlg.put(alg, resolved);
        return resolved;
    }

    private static final ConcurrentHashMap<String, String> TRANSFORMATION = new ConcurrentHashMap<String, String>();

    /** {@code "aes/cbc/PKCS5Padding"} or an OID → {@code "AES/cbc/PKCS5Padding"}. */
    static String transformation(String t) {
        String r = TRANSFORMATION.get(t);
        if (r != null) return r;
        int i = t.indexOf('/');
        r = i < 0 ? resolve("Cipher", t) : resolve("Cipher", t.substring(0, i)) + t.substring(i);
        if (TRANSFORMATION.size() >= 2048) TRANSFORMATION.clear();
        TRANSFORMATION.put(t, r);
        return r;
    }

    /** Clears provider-dependent caches when JCA providers are added or removed at runtime. */
    static void clearProviderCaches() {
        RESOLVED.clear();
        TRANSFORMATION.clear();
        UNKNOWN.clear();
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
