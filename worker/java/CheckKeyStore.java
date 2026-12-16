import java.io.InputStream;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/** Local pkcs12_unit preflight for a single RSA or EC TLS identity. */
public final class CheckKeyStore {
    private CheckKeyStore() {}

    public static void main(String[] args) {
        try {
            if (args.length != 2) throw new IllegalArgumentException();
            load(Paths.get(args[0]), Paths.get(args[1]));
        } catch (Exception failure) {
            // Provider diagnostics can include local paths or credential information.
            System.err.println("Cannot load the service TLS identity.");
            System.exit(1);
        }
    }

    private static char[] password(Path file) throws Exception {
        // One byte beyond the maximum including a possible CRLF.
        byte[] raw = new byte[259];
        try (InputStream input = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            int length = 0;
            while (length < raw.length) {
                int count = input.read(raw, length, raw.length - length);
                if (count < 0) break;
                length += count;
            }
            if (length > 0 && raw[length - 1] == '\n') {
                length--;
                if (length > 0 && raw[length - 1] == '\r') length--;
            }
            if (length == 0 || length > 256) throw new IllegalArgumentException();
            for (int i = 0; i < length; i++) {
                if (raw[i] < 33 || raw[i] > 126) throw new IllegalArgumentException();
            }
            char[] result = new char[length];
            for (int i = 0; i < length; i++) result[i] = (char) raw[i];
            return result;
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    static SSLContext load(Path store, Path secret) throws Exception {
        if (!store.isAbsolute() || !secret.isAbsolute()
                || !Files.isRegularFile(store, LinkOption.NOFOLLOW_LINKS)
                || !Files.isRegularFile(secret, LinkOption.NOFOLLOW_LINKS)) throw new IllegalArgumentException();
        // A delivery to a different name in this directory must not pass by
        // opening an old, still valid store. Grants themselves cover directories.
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(store.getParent())) {
            for (Path entry : entries) {
                if (!store.equals(entry)) throw new IllegalArgumentException();
            }
        }
        char[] pass = password(secret);
        try {
            KeyStore keys = KeyStore.getInstance("PKCS12");
            try (InputStream input = Files.newInputStream(store, LinkOption.NOFOLLOW_LINKS)) {
                keys.load(input, pass);
            }
            if (keys.size() != 1) throw new IllegalArgumentException();
            String alias = keys.aliases().nextElement();
            if (!keys.entryInstanceOf(alias, KeyStore.PrivateKeyEntry.class)) throw new IllegalArgumentException();
            PrivateKey key = (PrivateKey) keys.getKey(alias, pass);
            X509Certificate leaf = (X509Certificate) keys.getCertificate(alias);
            if (leaf.getBasicConstraints() >= 0) throw new IllegalArgumentException();
            String algorithm;
            switch (key.getAlgorithm()) {
                case "RSA": algorithm = "SHA256withRSA"; break;
                case "EC": algorithm = "SHA256withECDSA"; break;
                default: throw new IllegalArgumentException();
            }
            Signature proof = Signature.getInstance(algorithm);
            byte[] challenge = new byte[32];
            new SecureRandom().nextBytes(challenge);
            proof.initSign(key);
            proof.update(challenge);
            byte[] signature = proof.sign();
            proof.initVerify(leaf);
            proof.update(challenge);
            if (!proof.verify(signature)) throw new IllegalArgumentException();

            KeyManagerFactory managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            managers.init(keys, pass);
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(managers.getKeyManagers(), null, null);
            return context;
        } finally {
            Arrays.fill(pass, '\0');
        }
    }
}
