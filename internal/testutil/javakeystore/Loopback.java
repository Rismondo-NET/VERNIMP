import java.net.InetAddress;
import java.nio.file.Paths;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

/** Test fixture. Accept exactly one TLS connection on a fresh IPv4 loopback port. */
public final class Loopback {
    public static void main(String[] args) {
        try {
            SSLContext context = CheckKeyStore.load(Paths.get(args[0]), Paths.get(args[1]));
            InetAddress local = InetAddress.getByAddress(new byte[] {127, 0, 0, 1});
            try (SSLServerSocket server = (SSLServerSocket)
                    context.getServerSocketFactory().createServerSocket(0, 1, local)) {
                server.setSoTimeout(10000);
                System.out.println(server.getLocalPort());
                try (SSLSocket connection = (SSLSocket) server.accept()) {
                    connection.setSoTimeout(10000);
                    connection.startHandshake();
                    connection.getOutputStream().write(1);
                }
            }
        } catch (Exception failure) {
            System.exit(1);
        }
    }
}
