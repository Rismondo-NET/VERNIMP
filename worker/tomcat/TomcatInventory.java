// Optional offline collector for the local administrator. JDK 17+.
// No Tomcat classes, plugins, scripts or external XML resources are loaded.
import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.function.Function;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Element;
import org.xml.sax.helpers.DefaultHandler;

public final class TomcatInventory {
    private final Path base;
    private final Function<String, char[]> passwordReader;
    private final List<String> uses = new ArrayList<>();
    private boolean partial;
    private boolean truncated;

    TomcatInventory(Path base, Function<String, char[]> passwordReader) throws IOException {
        this.base = base.toRealPath();
        this.passwordReader = passwordReader;
    }

    private InputStream source(String name, int limit) throws IOException {
        String variable = "${catalina.base}";
        String relative = name.startsWith(variable + "/") || name.startsWith(variable + "\\")
                ? name.substring(variable.length() + 1) : name;
        // Do not open network paths or expand variables supplied by the configuration.
        if (relative.contains("${") || relative.contains(":") || relative.startsWith("\\")
                || relative.startsWith("/") || relative.isBlank()) throw new IOException();
        Path file = base.resolve(relative).normalize();
        if (!file.startsWith(base)) throw new IOException();
        Path current = base;
        for (Path part : base.relativize(file)) {
            current = current.resolve(part);
            if (Files.isSymbolicLink(current)) throw new IOException();
        }
        if (!file.toRealPath().startsWith(base) || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)
                || Files.size(file) > limit) throw new IOException();
        try (InputStream input = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            byte[] data = input.readNBytes(limit + 1);
            if (data.length > limit) throw new IOException();
            return new ByteArrayInputStream(data);
        }
    }

    private static String label(String s) {
        return s.substring(0, Math.min(80, s.length())).replaceAll("[^a-zA-Z0-9 ._:\\[\\]*()-]", "_");
    }

    private void add(String place, X509Certificate cert) throws GeneralSecurityException {
        if (uses.size() >= 64) { truncated = true; return; }
        String fingerprint = cert == null ? "" : HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
        if (cert == null) partial = true;
        uses.add("{\"place\":\"Tomcat " + place + "\",\"fingerprint\":\"" + fingerprint + "\"}");
    }

    private void inspect(Element entry, String place, boolean legacy) throws GeneralSecurityException {
        String alias = entry.getAttribute(legacy ? "keyAlias" : "certificateKeyAlias");
        String path = entry.getAttribute(legacy ? "keystoreFile" : "certificateKeystoreFile");
        String type = entry.getAttribute(legacy ? "keystoreType" : "certificateKeystoreType");
        String pem = entry.getAttribute("certificateFile");
        try {
            if (!pem.isBlank() && path.isBlank()) {
                try (InputStream input = source(pem, 1 << 20)) {
                    add(place + " PEM", (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(input));
                }
                return;
            }
            if (!pem.isBlank() || path.isBlank() || (!type.isBlank() &&
                    !type.equalsIgnoreCase("JKS") && !type.equalsIgnoreCase("PKCS12"))) throw new IOException();
            KeyStore store = KeyStore.getInstance(type.isBlank() ? KeyStore.getDefaultType() : type);
            try (InputStream input = source(path, 16 << 20)) {
                char[] password = null;
                try {
                    if (passwordReader != null) {
                        password = passwordReader.apply(place);
                        if (password == null) throw new IOException();
                    } else partial = true; // no integrity check with a null password
                    store.load(input, password);
                } finally {
                    if (password != null) Arrays.fill(password, '\0');
                }
            }
            if (!alias.isBlank()) {
                X509Certificate cert = store.isKeyEntry(alias) ? (X509Certificate) store.getCertificate(alias) : null;
                add(place + " alias " + label(alias), cert);
                return;
            }
            // JSSE's automatic selection is provider-dependent. Never claim an active key.
            partial = true;
            int before = uses.size();
            Enumeration<String> aliases = store.aliases();
            while (aliases.hasMoreElements()) {
                if (uses.size() >= 64) { truncated = true; break; }
                String candidate = aliases.nextElement();
                if (store.isKeyEntry(candidate)) {
                    add(place + " candidate " + label(candidate), (X509Certificate) store.getCertificate(candidate));
                }
            }
            if (before == uses.size()) add(place + " unresolved", null);
        } catch (IOException | GeneralSecurityException | RuntimeException ignored) {
            add(place + " unavailable", null);
        }
    }

    String collect() throws Exception {
        var factory = DocumentBuilderFactory.newInstance();
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        var builder = factory.newDocumentBuilder();
        builder.setErrorHandler(new DefaultHandler());
        try (InputStream input = source("conf/server.xml", 1 << 20)) {
            var connectors = builder.parse(input).getElementsByTagName("Connector");
            int inspected = 0;
            outer: for (int i = 0; i < connectors.getLength(); i++) {
                Element c = (Element) connectors.item(i);
                if (!"true".equalsIgnoreCase(c.getAttribute("SSLEnabled"))) {
                    if (c.getAttribute("SSLEnabled").contains("${")) partial = true;
                    continue;
                }
                String port = "port " + label(c.getAttribute("port"));
                var entries = c.getElementsByTagName("Certificate");
                if (entries.getLength() == 0) {
                    if (++inspected > 64) { truncated = true; break; }
                    inspect(c, port, true);
                }
                for (int n = 0; n < entries.getLength(); n++) {
                    if (++inspected > 64) { truncated = true; break outer; }
                    Element entry = (Element) entries.item(n);
                    String host = ((Element) entry.getParentNode()).getAttribute("hostName");
                    inspect(entry, port + " " + (host.isBlank() ? "default" : label(host)), false);
                }
            }
        }
        String coverage = truncated ? "truncated" : partial ? "partial" : "read";
        return "{\"coverage\":\"" + coverage + "\",\"uses\":[" + String.join(",", uses) + "]}";
    }

    public static void main(String[] args) {
        if (args.length < 1 || args.length > 3 || (args.length >= 2 && !args[1].equals("--prompt"))) {
            System.err.println("Usage: java TomcatInventory.java CATALINA_BASE [--prompt [NEW_REPORT_FILE]]");
            System.exit(2);
        }
        try {
            Function<String, char[]> prompt = null;
            if (args.length >= 2) {
                if (System.console() == null) throw new IOException();
                prompt = place -> System.console().readPassword("Local store password for %s: ", place);
            }
            String report = new TomcatInventory(Path.of(args[0]), prompt).collect();
            if (args.length == 3) Files.writeString(Path.of(args[2]), report, StandardOpenOption.CREATE_NEW);
            else System.out.println(report);
        } catch (Exception ignored) {
            System.out.println("{\"coverage\":\"unavailable\",\"uses\":[]}");
            System.exit(1);
        }
    }
}
