# Tomcat connector inventory

This optional collector runs locally with JDK 17 or newer. It reads one trusted Catalina base at a time, including `conf/server.xml`, and reports public leaf fingerprints and connector labels. Neither the agent nor the server runs Java on demand. The collector does not install certificates, retrieve private keys, change a connector or reload Tomcat.

1. Use a protected local copy of `TomcatInventory.java` and a local administrator terminal. Confirm that the intended Tomcat instance uses this base and that untrusted users cannot change its configuration or stores during collection. Use the agent's protected state directory for output. On Windows this is normally `%ProgramData%\VERNIMP-Worker` with access restricted to Administrators and SYSTEM. On Linux use `/var/lib/vernimp-agent` as root with `umask 077`.
2. From the collector source directory, run the following, substituting the actual paths. The destination must be a new file.

   ```sh
   java TomcatInventory.java /opt/tomcat --prompt /var/lib/vernimp-agent/tomcat-inventory.new
   ```

   Enter store passwords only at the local hidden prompts. The collector ignores password attributes in XML. Without `--prompt` the report goes to standard output and keystores are read without a password, which can hide entries and omits the integrity check. Treat those results as partial.
3. Check for success and review coverage locally. Replace `tomcat-inventory.json` atomically with the new file in the same protected directory. Use a regular file, no symlinks or hard links, mode 0600 on Linux. Preserve the worker's ACL on Windows. Do not copy the underlying configuration or keystore into the agent directory.
4. Run host inspection. Refresh after every change and before the snapshot is 24 hours old. A missing snapshot provides no coverage. A failed refresh can leave an older report until expiry, so check the collection time. Remove the snapshot to stop reporting it.

## What the report means

The collector examines explicitly TLS-enabled connectors, nested SSL host certificates and legacy connector keystore attributes. It reads local JKS and PKCS#12 key entries and PEM certificate files. Paths must be relative to the base or begin with `${catalina.base}/`. External paths, arbitrary variable expansion, DTDs and remote resources are excluded. Limits are 1 MiB for XML or PEM, 16 MiB per store, 64 reported uses and 64 KiB for the agent file.

An explicit alias identifies a configured entry. With automatic selection, the entries are candidates and coverage is partial. A missing alias, unreadable store or unresolved property requires a separate check. One snapshot cannot cover multiple independent bases. A live TLS check with the expected host, port and SNI is still required. Never infer that a key is unused from a missing row.

See the [Tomcat connector certificate attributes](https://tomcat.apache.org/tomcat-10.1-doc/config/http.html#SSL_Support_-_Certificate) and [Java KeyStore](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/KeyStore.html).

## Local regression test

Compile `TomcatInventory.java` and `TomcatInventoryTest.java` into a temporary directory with `javac -d`. Run `java -cp <temporary-directory> TomcatInventoryTest`. The test generates its own short-lived stores.
