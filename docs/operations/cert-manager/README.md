# Issue a lab or staging TLS certificate with cert-manager

Use the built-in ACME **Issuer** in one namespace. VERNIMP acts as the ACME server. The controller registers an account, proves control of one DNS name, generates the workload key and renews the certificate. No Kubernetes credentials or workload keys go to VERNIMP.

## Check the profile and trust

1. Under **Settings → ACME enrollment**, choose an active lab or staging profile on a VERNIMP issuing CA. Verify its environment, HTTPS directory, allowed names, key types, challenge methods, hourly limits and validity. Set **Server address** and private **DNS servers for enrollment** under **Settings → Server settings**. Keep all resources, DNS permissions and credentials in the selected environment.
2. Use a CA that allows TLS server authentication. Check the CA name policy and constraints throughout the chain. For the [HTTP-01 request](http01.json), allow `portal.example.test`, ECDSA P-256, HTTP-01 and the private ingress address `10.20.30.40`. The example profile lasts 14 days. The entire chain must cover that period. A profile wildcard such as `*.example.test` also permits one label below the suffix. It excludes the apex and deeper names.
3. Confirm the installed cert-manager.io/v1 CRDs and controller support the fields in the [Issuer](issuer.json) and [Certificate](certificate.json) examples and your chosen solver. The example directory and EAB ID are synthetic. The server supplies the profile-specific directory. Leave the optional ACME `profile` field unset. VERNIMP selects the policy by directory path.
4. Confirm the controller trusts the **HTTPS directory** and can reach it under its configured hostname. Set `systemTrust` to true only for an already trusted endpoint. For a private trust anchor, omit that flag and provide `directoryCaPem` with one current public CA certificate in canonical PEM, up to 32 KiB. Obtain and verify it independently. The preview encodes that certificate into `spec.acme.caBundle`. Check the installed CRD supports this field. Never disable TLS verification. The preview cannot test the endpoint or establish that a supplied CA signed its TLS certificate.
5. Separately distribute the **workload issuing root** to clients through your trust-management process. The ACME server returns the leaf and its issuing chain through the root. Inspect the chain actually installed and served. Keep trust anchors independent of the leaf Secret.

## Prepare existing Secrets in the workload namespace

Restrict Secret access and permission to create or alter Issuers, Certificates and CertificateRequests. Use a protected provisioning process. Keep all names distinct. The examples use the namespace `edge-lab`.

| Secret name | Key | Purpose |
| --- | --- | --- |
| `portal-account` | `tls.key` | Dedicated, persistent ACME account private key in PEM. Use a new P-256 key for ES256. Account key generation is disabled in this Issuer. |
| `portal-binding` | `hmac` | Exact unpadded base64url text from the one-time VERNIMP EAB handoff. No newline, padding, decoding or extra encoding of the text consumed by cert-manager. |
| `portal-tsig` | `tsig` | DNS-01 only. The RFC 2136 server's HMAC-SHA256 TSIG secret in the base64 text form expected by the solver. |
| `portal-tls` | Managed by cert-manager | Reserve a fresh output name. Keep the controller's workload key and certificate separate from every input Secret. |

Create a dedicated EAB credential for the chosen profile. Transfer the one-time `hmacKey` directly to protected provisioning. Pass only the corresponding public credential ID as `eabId`. Kubernetes Secret storage encoding is a separate layer. Never paste the credential creation response, Secret contents or account key into the preview, files under version control, shell arguments or logs. VERNIMP verifies HS256 and binds one credential to one account on this profile. Preserve that account key across renewals.

## Choose a solver and preview

- **HTTP-01** uses [http01.json](http01.json). Supply one ingress class and every expected A and AAAA address. The preview checks those addresses against the profile's private validation networks. The controller and VERNIMP must reach the solver path under `/.well-known/acme-challenge/` on TCP 80. Check split DNS, authentication middleware and redirects. A redirect to HTTPS also needs a trusted listener. The addresses are for preflight only. The solver uses DNS when it runs.
- **DNS-01** uses [dns01.json](dns01.json). This example requires explicit permission for `*.example.test` and RSA-3072. Use a private RFC 2136 update server on port 53, a TSIG key name without a trailing dot, and a Secret scoped to the required TXT updates. Check that the controller can discover the authoritative zone, create and remove the record, and that VERNIMP's validation resolvers can see `_acme-challenge.example.test`. The solver uses its own DNS credential. A VERNIMP DNS provider profile does not supply it.

Use exactly one solver per preview. Wildcards require DNS-01. TLS-ALPN-01 is supported by VERNIMP but unavailable through these solvers. This preview excludes IP SANs, multiple SANs and client-only CAs. Choose a permitted leaf key from ECDSA P-256, ECDSA P-384, RSA-3072 or RSA-4096. The default RSA-2048 leaf would be rejected. Leave CSR usage encoding disabled. VERNIMP derives usages from the CA policy and rejects unsupported critical CSR extensions.

Use lower-case DNS labels of up to 63 characters for resource names, namespace, ingress class and Secret names.

1. As a global administrator, open **Settings → ACME enrollment** and select the profile.
2. Choose **Preview cert-manager resources…**. If the button is missing, check the message under **cert-manager**.
3. Review **DNS name** and **Certificate key**.
4. Enter **Namespace** and check **Issuer and Certificate name**.
5. Under **Unused EAB credential**, select the ID that matches the binding Secret.
6. Confirm the account and binding Secret names. Reserve a fresh name for **New TLS Secret**.
7. Choose how the controller trusts the HTTPS directory.
8. Select **Validation method** and enter the solver details above.
9. Choose **Preview resources**. Expand both JSON previews. If you change a field, preview again to update both files.
10. Choose **Download Issuer** and **Download Certificate**.

### Deploy the reviewed resources

1. Confirm the directory, account, trust, namespace, name, key size, duration and solver in your normal deployment review.
2. Install the Issuer in the selected environment through your approved cluster process. Wait for its Ready condition and match the account in VERNIMP.
3. Install the Certificate. If it stalls, check the CertificateRequest, Order and Challenge conditions.
4. Check the issued SAN, expiry and TLS Secret. Compare the workload's served fingerprint and check trust separately. A Ready condition does not set VERNIMP's live verification status.

### Optional API workflow

From an authenticated global administrator console session, submit the adapted JSON example as `application/json` to `POST /api/v1/acme-profiles/{id}/cert-manager`, using the session's usual CSRF header. Use the profile ID from `GET /api/v1/acme-profiles` and metadata from `GET /api/v1/acme-profiles/{id}/eab`. Save `issuer` and `certificate` separately and follow the same deployment review above. For example, with a local response in `preview.json`, use the following offline PowerShell commands in a new directory.

   ```powershell
   $preview = Get-Content -Raw -LiteralPath ./preview.json | ConvertFrom-Json
   $preview.issuer | ConvertTo-Json -Depth 20 | Out-File -NoClobber -Encoding utf8 ./issuer.json
   $preview.certificate | ConvertTo-Json -Depth 20 | Out-File -NoClobber -Encoding utf8 ./certificate.json
   ```

## Recovery and limits

A successful preview reads a snapshot. It makes no reservation, network check, DNS change or cluster write. It does not inspect Secret contents, controller configuration, quota availability or current cluster objects. If registration is uncertain, check account metadata and orders before retrying. Recover the same account key when already bound. A revoked or bound EAB cannot register another account. Investigate solver visibility and rate limits before initiating more orders. Check both the profile and the CA if an identifier or CSR is refused.

For rollback, restore the workload's previous TLS Secret reference first. Stop reconciliation of the new Certificate and remove its dedicated Issuer through your change process after checking dependencies and Secret ownership. Preserve working keys and audit evidence. Revoking the EAB deactivates the associated account and stops its pending orders. Handle revocation of any issued leaf separately.

Production profiles are outside this preview. Existing named activation approvals and time-limited enrollment grants remain mandatory there. This path supplies no External Issuer controller, custom issuer CRDs, RBAC installation, CertificateRequest approval integration or bridge to manual CSR signing. An External Issuer would need its own controller, identity, authorization, reconciliation and lifecycle review.
