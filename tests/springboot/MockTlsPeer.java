import java.io.FileInputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

/**
 * Standalone local TLS peer (runs WITHOUT lexcipher-agent) serving three endpoints on a Docker
 * bridge network so Spring Boot's /https-outbound tests are 100% deterministic and offline:
 *   - 9443: TLS 1.3 + SHA-384 leaf chain (leaf384.p12)
 *   - 9444: TLS 1.3 + SHA-256 leaf chain (leaf256.p12)
 *   - 9445: TLS 1.2 + DHE-only suite (TLS_DHE_RSA_WITH_AES_256_GCM_SHA384) with leaf384.p12
 */
public final class MockTlsPeer {
    private static final char[] PW = "changeit".toCharArray();

    private static void serve(String pkiDir, String p12, int port, String[] protos, String[] suites, String label)
            throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (FileInputStream in = new FileInputStream(pkiDir + "/" + p12)) {
            ks.load(in, PW);
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, PW);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), null, null);
        SSLServerSocket ss = (SSLServerSocket) ctx.getServerSocketFactory().createServerSocket(port);
        if (protos != null) ss.setEnabledProtocols(protos);
        if (suites != null) ss.setEnabledCipherSuites(suites);

        Thread t = new Thread(() -> {
            byte[] resp = ("HTTP/1.1 200 OK\r\nContent-Length: " + label.length()
                    + "\r\nConnection: close\r\n\r\n" + label).getBytes(StandardCharsets.UTF_8);
            while (true) {
                try (SSLSocket s = (SSLSocket) ss.accept()) {
                    s.setSoTimeout(5000);
                    s.startHandshake();
                    s.getInputStream().read(new byte[1024]);
                    OutputStream out = s.getOutputStream();
                    out.write(resp);
                    out.flush();
                } catch (Throwable ignored) {
                    // client refused handshake (expected in strict mode)
                }
            }
        }, "tls-" + port);
        t.start();
        System.out.println("MockTlsPeer listening on :" + port + " (" + label + ")");
    }

    public static void main(String[] args) throws Exception {
        String pkiDir = args.length > 0 ? args[0] : "/w/pki";
        serve(pkiDir, "leaf384.p12", 9443, new String[] {"TLSv1.3"}, null, "tls13-ok");
        serve(pkiDir, "leaf256.p12", 9444, new String[] {"TLSv1.3"}, null, "sha256-chain");
        serve(pkiDir, "rsaleaf.p12", 9445, new String[] {"TLSv1.2"},
                new String[] {"TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"}, "dhe-tls12");
        Thread.sleep(Long.MAX_VALUE);
    }
}
