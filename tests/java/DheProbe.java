import java.io.FileInputStream;
import java.net.InetAddress;
import java.security.KeyStore;
import javax.net.ssl.*;

/**
 * One TLS handshake on loopback, both ends in this JVM with the agent. The server's suites come
 * from {@code -Djdk.tls.server.cipherSuites} (read by the JDK itself, not set by application
 * code); the client keeps the JDK defaults. Prints {@code NEGOTIATED <protocol> <suite>} or
 * {@code REFUSED <reason>}. With {@code -Dprobe.implicit=true} neither side calls
 * {@code startHandshake()}: the first read / write performs the handshake (on Java 11+ through
 * the private {@code startHandshake(boolean)}).
 *   DheProbe <pki dir/>
 */
public class DheProbe {
    public static void main(String[] a) throws Exception {
        char[] pw = "changeit".toCharArray();
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (FileInputStream in = new FileInputStream(a[0] + "rsaleaf.p12")) { ks.load(in, pw); }
        KeyStore ts = KeyStore.getInstance("PKCS12");
        try (FileInputStream in = new FileInputStream(a[0] + "rsatrust.p12")) { ts.load(in, pw); }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, pw);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
        tmf.init(ts);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        final SSLServerSocket ss = (SSLServerSocket)
            ctx.getServerSocketFactory().createServerSocket(0, 1, InetAddress.getLoopbackAddress());
        ss.setSoTimeout(20000);
        final boolean implicit = Boolean.getBoolean("probe.implicit");
        final String[] serverErr = {null};
        Thread server = new Thread(() -> {
            try (SSLSocket s = (SSLSocket) ss.accept()) {
                if (!implicit) s.startHandshake();
                s.getOutputStream().write(1);
                s.getOutputStream().flush();
            } catch (Exception e) {
                serverErr[0] = String.valueOf(e);
            }
        });
        server.start();
        try (SSLSocket c = (SSLSocket) ctx.getSocketFactory().createSocket(InetAddress.getLoopbackAddress(), ss.getLocalPort())) {
            c.setSoTimeout(20000);
            if (!implicit) c.startHandshake();
            c.getInputStream().read();
            System.out.println("NEGOTIATED " + c.getSession().getProtocol() + " " + c.getSession().getCipherSuite());
        } catch (Exception e) {
            Throwable r = e;
            while (r.getCause() != null) r = r.getCause();
            System.out.println("REFUSED " + e + " | root: " + r);
        }
        server.join();
        ss.close();
        if (serverErr[0] != null) System.out.println("server: " + serverErr[0]);
    }
}
