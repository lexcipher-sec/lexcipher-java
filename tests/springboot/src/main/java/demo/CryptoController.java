package demo;

import java.io.FileInputStream;
import java.io.InputStream;
import java.net.URL;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class CryptoController {

    private static final String PKI_DIR = System.getProperty("test.pki.dir", "/w/pki");
    private static final String MOCK_HOST = System.getProperty("test.mock.host", "mock-tls");

    @GetMapping("/health")
    public Map<String, Object> health() {
        return Map.of("status", "ok");
    }

    /** Compliant hot path for strict-mode verification and load testing (SHA-384 + AES-256-GCM). */
    @GetMapping("/compliant")
    public Map<String, Object> compliant() throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-384").digest("lexcipher-sre".getBytes());
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[32], "AES"), new GCMParameterSpec(128, new byte[12]));
        byte[] ct = cipher.doFinal("ok".getBytes());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("digest", "SHA-384");
        out.put("sha384Prefix", HexFormat.of().formatHex(digest, 0, 8));
        out.put("ciphertextLen", ct.length);
        return out;
    }

    /** Compliant RSA-3072 key generation. */
    @GetMapping("/rsa3072")
    public Map<String, Object> rsa3072() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(3072);
        KeyPair kp = kpg.generateKeyPair();
        int bits = ((RSAPublicKey) kp.getPublic()).getModulus().bitLength();
        return Map.of("requested", 3072, "bits", bits);
    }

    /** Non-compliant: MD5 digest (blocked in strict, audited in audit). */
    @GetMapping("/md5")
    public Map<String, Object> md5() throws Exception {
        byte[] d = MessageDigest.getInstance("MD5").digest("lexcipher-md5".getBytes());
        return Map.of("alg", "MD5", "hex", HexFormat.of().formatHex(d));
    }

    /** RSA-2048: upgraded to 3072 when rsa.upgrade=true, denied when rsa.upgrade=false, 2048 in audit. */
    @GetMapping("/rsa2048")
    public Map<String, Object> rsa2048() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        int bits = ((RSAPublicKey) kp.getPublic()).getModulus().bitLength();
        return Map.of("requested", 2048, "bits", bits);
    }

    /** Non-compliant: PBKDF2 with 100 iterations (< 10000 minimum in strict). */
    @GetMapping("/pbkdf2-weak")
    public Map<String, Object> pbkdf2Weak() throws Exception {
        SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] key = skf.generateSecret(new PBEKeySpec("password".toCharArray(), new byte[16], 100, 256)).getEncoded();
        return Map.of("alg", "PBKDF2WithHmacSHA256", "iterations", 100, "keyBytes", key.length);
    }

    /**
     * Outbound HTTPS against the local MockTlsPeer:
     *   - tls13-ok     (port 9443): TLS 1.3 + SHA-384 leaf chain (200 in strict & audit)
     *   - sha256-chain (port 9444): TLS 1.3 + SHA-256 leaf chain (denied by x509.chain_signature in strict)
     *   - dhe          (port 9445): TLS 1.2 + DHE-only suite (denied by Layer 1 DHE in strict; java-tls in audit)
     */
    @GetMapping("/https-outbound")
    public Map<String, Object> httpsOutbound(@RequestParam(name = "case", defaultValue = "tls13-ok") String testCase)
            throws Exception {
        int port;
        switch (testCase) {
            case "tls13-ok":
                port = 9443;
                break;
            case "sha256-chain":
                port = 9444;
                break;
            case "dhe":
                port = 9445;
                break;
            default:
                throw new IllegalArgumentException("unknown case: " + testCase);
        }

        SSLContext ctx = buildTrustContext();
        URL url = new URL("https://" + MOCK_HOST + ":" + port + "/");
        HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
        conn.setSSLSocketFactory(ctx.getSocketFactory());
        conn.setHostnameVerifier((host, session) -> true);
        conn.setConnectTimeout(5000);
        conn.setReadTimeout(5000);
        int status = conn.getResponseCode();
        String cipher = conn.getCipherSuite();
        String body;
        try (InputStream in = conn.getInputStream()) {
            body = new String(in.readAllBytes()).trim();
        }
        conn.disconnect();

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("case", testCase);
        out.put("status", status);
        out.put("cipher", cipher);
        out.put("peerBody", body);
        return out;
    }

    private SSLContext buildTrustContext() throws Exception {
        KeyStore ts = KeyStore.getInstance(KeyStore.getDefaultType());
        ts.load(null, null);
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        for (String name : new String[] {"root.pem", "rsa-root.pem"}) {
            try (InputStream in = new FileInputStream(PKI_DIR + "/" + name)) {
                X509Certificate ca = (X509Certificate) cf.generateCertificate(in);
                ts.setCertificateEntry(name, ca);
            }
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
        tmf.init(ts);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, tmf.getTrustManagers(), null);
        return ctx;
    }

    @ExceptionHandler(Throwable.class)
    public ResponseEntity<Map<String, Object>> onError(Throwable t) {
        Throwable root = t;
        while (root.getCause() != null) root = root.getCause();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", root.getClass().getSimpleName());
        body.put("message", String.valueOf(root.getMessage()));
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(body);
    }
}
