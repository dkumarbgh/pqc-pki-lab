// Step 6: a minimal Java TLS client for the interop tests.
// Run with the JDK source launcher (no javac step):
//   java TlsProbe.java <host> <port>
// Trust store: the JVM default (cacerts), or pass
//   -Djavax.net.ssl.trustStore=lab-trust.p12 -Djavax.net.ssl.trustStorePassword=changeit
// It checks the hostname like a browser (endpoint identification "HTTPS")
// and prints the protocol, cipher suite and the server's chain.
import javax.net.ssl.*;
import java.security.cert.*;

public class TlsProbe {
    public static void main(String[] a) throws Exception {
        try (SSLSocket s = (SSLSocket) SSLSocketFactory.getDefault()
                .createSocket(a[0], Integer.parseInt(a[1]))) {
            SSLParameters p = s.getSSLParameters();
            p.setEndpointIdentificationAlgorithm("HTTPS");
            s.setSSLParameters(p);
            s.startHandshake();
            SSLSession x = s.getSession();
            System.out.println("Protocol: " + x.getProtocol());
            System.out.println("Cipher: " + x.getCipherSuite());
            for (Certificate c : x.getPeerCertificates()) {
                X509Certificate k = (X509Certificate) c;
                System.out.println("Cert: " + k.getSubjectX500Principal()
                        + " | issuer: " + k.getIssuerX500Principal()
                        + " | sig: " + k.getSigAlgName());
            }
        } catch (Exception e) {
            System.out.println("FAILED: " + e);
        }
    }
}
