import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;

public final class TomcatInventoryTest {
    private static void check(boolean value) {
        if (!value) throw new AssertionError("Unexpected inventory result");
    }

    private static void store(Path conf, String type) throws Exception {
        Path path = conf.resolve("site." + type);
        String random = UUID.randomUUID().toString();
        Process p = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", "server", "-keyalg", "RSA", "-keysize", "2048",
                "-keystore", path.toString(), "-storetype", type, "-dname", "CN=localhost")
                .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        try (PrintWriter input = new PrintWriter(p.getOutputStream())) {
            input.println(random);
            input.println(random);
            input.println();
        }
        check(p.waitFor() == 0);
        KeyStore ks = KeyStore.getInstance(type);
        try (InputStream input = Files.newInputStream(path)) { ks.load(input, random.toCharArray()); }
        byte[] der = ks.getCertificate("server").getEncoded();
        String fp = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(der));
        String xml = """
          <Server><Service><Connector SSLEnabled="true" port="8443">
            <SSLHostConfig hostName="site.invalid"><Certificate certificateKeystoreFile="conf/site.%s"
             certificateKeystoreType="%s" certificateKeyAlias="server" certificateKeystorePassword="never-export"/>
            </SSLHostConfig></Connector></Service></Server>
          """.formatted(type, type);
        Path config = conf.resolve("server.xml");
        Files.writeString(config, xml);
        String report = new TomcatInventory(conf.getParent(), place -> random.toCharArray()).collect();
        check(report.contains(fp) && report.contains("site.invalid alias server") &&
                report.contains("\"read\"") && !report.contains(random) && !report.contains("never-export"));
        Files.writeString(config, xml.replace("certificateKeyAlias=\"server\"", ""));
        String candidates = new TomcatInventory(conf.getParent(), place -> random.toCharArray()).collect();
        check(candidates.contains("candidate server") && candidates.contains(fp) && candidates.contains("\"partial\""));
        Files.writeString(config, xml.replace("certificateKeyAlias=\"server\"", "certificateKeyAlias=\"missing\""));
        String missing = new TomcatInventory(conf.getParent(), place -> random.toCharArray()).collect();
        check(!missing.contains(fp) && missing.contains("\"partial\""));
        Files.writeString(config, xml.replace("conf/site.", "../other/"));
        String escaped = new TomcatInventory(conf.getParent(), place -> { throw new AssertionError(); }).collect();
        check(escaped.contains("unavailable") && !escaped.contains("../"));
        Files.writeString(config, """
          <Server><Service><Connector SSLEnabled="true" port="8443"
             keystoreFile="${catalina.base}/conf/site.%s" keystoreType="%s" keyAlias="server"/>
          </Service></Server>
          """.formatted(type, type));
        String legacy = new TomcatInventory(conf.getParent(), place -> random.toCharArray()).collect();
        check(legacy.contains(fp) && legacy.contains("\"read\""));
        String unverified = new TomcatInventory(conf.getParent(), null).collect();
        check(unverified.contains("\"partial\""));
        String refused = new TomcatInventory(conf.getParent(), place -> new char[] {'x'}).collect();
        check(refused.contains("\"partial\"") && !refused.contains(fp));
        Files.writeString(conf.resolve("public.pem"), "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder().encodeToString(der) + "\n-----END CERTIFICATE-----\n");
        Files.writeString(config, """
          <Server><Service><Connector SSLEnabled="true" port="8443">
            <SSLHostConfig><Certificate certificateFile="conf/public.pem"/></SSLHostConfig>
          </Connector></Service></Server>
          """);
        String pem = new TomcatInventory(conf.getParent(), null).collect();
        check(pem.contains(fp) && pem.contains("\"read\"") && pem.contains("default PEM"));
        Files.delete(path);
        System.out.println(type + " fingerprint, alias, ambiguity, path, legacy, password and PEM checks passed");
    }

    public static void main(String[] args) throws Exception {
        Path base = Files.createTempDirectory("vernimp-java-test");
        Path conf = Files.createDirectory(base.resolve("conf"));
        try {
            store(conf, "JKS");
            store(conf, "PKCS12");
            Files.writeString(conf.resolve("server.xml"), "<!DOCTYPE Server><Server/>");
            try {
                new TomcatInventory(base, null).collect();
                throw new AssertionError("Accepted DTD");
            } catch (org.xml.sax.SAXException expected) {
                System.out.println("DTD refused");
            }
        } finally {
            for (String file : List.of("site.JKS", "site.PKCS12", "public.pem", "server.xml"))
                Files.deleteIfExists(conf.resolve(file));
            Files.delete(conf);
            Files.delete(base);
        }
    }
}
