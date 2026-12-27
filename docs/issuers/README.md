# Connecting certificate issuers

This guide shows how to connect VERNIMP to the services that sign your certificates. It covers public and private ACME certificate authorities, DNS validation, Microsoft AD CS, a VERNIMP CA and manual signing. It also covers how to test a source before you rely on it and how to hand a certificate on to delivery.

It assumes a running VERNIMP server and an administrator account. If you don't have them yet, start with the [installation guide](../installation/README.md). For an overview of the product, see the [main README](../../README.md).

## Choose a source

| Source | Use it when | Proves the names by | Unattended renewal | Where to set it up |
| --- | --- | --- | --- | --- |
| ACME with DNS-01 | Your CA speaks ACME (RFC 8555): Let's Encrypt, Google Trust Services, ZeroSSL, SSL.com, a commercial or private CA | A TXT record that VERNIMP writes through a DNS provider | Yes | **Settings → Certificate authorities → Add an ACME CA**, then **Settings → DNS providers** |
| ACME with HTTP-01 or TLS-ALPN-01 | You cannot change DNS automatically, and the names lead to VERNIMP or to a proxy in front of it. No wildcards | An answer that VERNIMP gives the CA on port 80 or 443 | Yes, while the names keep leading to VERNIMP | Same CA profile. **Settings → DNS providers → Add a DNS provider**, then **HTTP-01 through this server** or **TLS-ALPN-01 through this server** |
| ACME with names the CA has already validated | The CA validates your domains in advance, for example through an account-level domain validation | The CA's existing validation. VERNIMP changes no DNS records | Yes, while the CA keeps accepting the validation | Same CA profile. Choose **Use only names already validated by the CA** on the certificate |
| Microsoft AD CS | An enterprise CA in Active Directory signs your internal certificates | The CA template and the enrolling computer's permissions | Yes | **Settings → Certificate authorities → More → Add Microsoft AD CS…** |
| VERNIMP CA | You want a private root or subordinate CA managed by VERNIMP | The CA's own name policy | Yes | **Settings → Certificate authorities → More → Create VERNIMP CA…** |
| Manual CSR | Your CA has no supported automation, or signing is offline | Whatever process your CA uses | No. VERNIMP prepares each renewal request and you return the signed certificate | **Certificates → More → Create a manual CSR…** |

In **Settings → Setup guide → Certificate source**, choose the kind of CA first. Expand **Optional details** for additional settings. The next step, **Domain proof**, offers DNS providers.

## Before you start

**Who can do what.** Creating CA profiles and DNS providers, defining certificates, issuing, reissuing and approving production work all require the **Administrator** role. An **Operator** can follow orders, recheck CAA and work with deliveries. A **Viewer** can read.

**Environments decide what needs approval.** Every CA profile, DNS provider and certificate is **lab**, **staging** or **production**. VERNIMP works out the environment from the object itself and you cannot label a production object as staging.

- An ACME CA profile is staging only if its directory URL is listed under **Settings → Server settings → Certificate authorities → Test directories**. By default that list holds the Let's Encrypt and Google Trust Services staging directories. Every other public directory is production.
- A DNS provider is staging only if every one of its zones is listed under **Settings → Server settings → DNS → Staging zones**. That list is empty by default, so every DNS provider starts out as production.
- A certificate's environment must be at least the highest environment of the CA and DNS providers it uses.

Production work waits for a named approval from an administrator before VERNIMP orders a certificate, writes a DNS record or changes a target. To test without approvals, an administrator adds a dedicated test zone under **Settings → Server settings → DNS → Staging zones** **before** you create the DNS provider. With tenants, this is a platform administrator, and the zones apply only to the first tenant. In an added tenant every DNS provider counts as production, so test with a CA of your own. If a zone later leaves that list, VERNIMP refuses to use a staging DNS provider saved with that zone. Create a new provider instead.

**DNS views.** The CA validates through public DNS. If the VERNIMP server's own resolvers give different answers for your zones, set **DNS servers** under **Settings → Server settings → DNS** to public resolvers. VERNIMP then sees the same records as the CA when it checks propagation and follows CNAMEs.

**Secrets.** API tokens, TSIG secrets, acme-dns passwords and EAB HMAC keys are stored encrypted. VERNIMP never shows them again. To change one, replace it. Never put a secret in a directory URL, a name or a note field. Those values appear in the history.

## Walkthrough: Let's Encrypt staging with Cloudflare DNS

This walkthrough issues an untrusted test certificate for `app.example.test` from the Let's Encrypt staging directory and proves the name through Cloudflare. It needs no approvals if `example.test` is a staging zone in the server settings. Replace `example.test` with a test domain that you control and host at Cloudflare.

### 1. Create a Cloudflare API token

In the Cloudflare dashboard, create a custom API token for the zone with exactly these permissions:

| Permission | Why |
| --- | --- |
| Zone · DNS · Edit | Create and remove the `_acme-challenge` TXT record |
| Zone · Zone · Read | Find the zone by name. Not needed if you enter the zone ID in VERNIMP |

Limit the token to the one zone. If your plan allows it, restrict the token to the VERNIMP server's outbound IP addresses. Copy the token once. You will paste it into VERNIMP and nowhere else.

### 2. Add the DNS provider

1. Open **Settings → DNS providers → Add a DNS provider**.
2. Enter `Cloudflare test` in **Name**.
3. Choose **Cloudflare** under **Provider**.
4. Enter your test zone in **Zones**, one zone per line. This guide uses `example.test` as a placeholder.
5. Paste the token into **API token**. Leave the zone ID empty unless you skipped Zone · Zone · Read. A zone ID is only valid for a profile with one zone.
6. Select **Add DNS provider**. Check that the confirmation says staging. If it says production, stop and [check the staging zones](#before-you-start) before creating a replacement.

### 3. Test the DNS provider

1. In the provider’s row, select **Test…**.
2. Check that **Zone** shows your test zone.
3. Select **Run the test**. Follow the write, visibility check and removal of the test TXT value under `_acme-challenge`. If cleanup is pending, use **Review cleanup…** on the provider before another test.

| Result | What it means |
| --- | --- |
| **Test passed** | The record was written, observed and cleaned up |
| **Not observed during test** | The write succeeded but the name servers had not served it yet. Issuance waits for propagation, so this is not a failure on its own |
| **Visibility unchecked** | VERNIMP could not ask an authoritative server. Check **DNS servers** under **Settings → Server settings → DNS** |
| **Test failed** | Read the failed step. Most often the token lacks a permission or covers a different zone |

A test on a production zone asks for a single-use approval first.

### 4. Add the CA profile

1. Open **Settings → Certificate authorities → Add an ACME CA**.
2. Under **Start from**, choose **Let's Encrypt (staging)**. Check the directory URL. Browsers do not trust this CA.
3. Enter `LE staging` in **Name**.
4. Enter an address your team reads in **Contact email**.
5. Leave **Environment** at **Let the server decide from the address**.
6. Select **Add certificate authority**.

The profile shows **Configured**. VERNIMP registers the ACME account with the CA on the first order. After that the profile shows **Account registered**.

### 5. Define the certificate

1. Open **Certificates → More → Certificate without a system…**. This lets you test issuance before choosing a service.
2. Enter a **Display name**, for example `Test site`.
3. Choose **LE staging (Staging)** under **Certificate authority**.
4. Under **DNS SANs**, enter the name of your test site, for example `app.example.test`. To test two values at one challenge name, enter the base domain and its wildcard on separate lines, for example `example.test` and `*.example.test`.
5. Select **Cloudflare test** under **DNS providers**. Check which provider answers each name in the plan.
6. Under **Key**, keep **ECDSA P-256** if every destination accepts it. ACME profiles also support ECDSA P-384, RSA 3072 and RSA 4096.
7. For **When to renew**, keep **Use the default renewal time**.
8. Check that **Environment** is **Staging**. If it is production, check both profiles before continuing.
9. Select **Create certificate**. The certificate page opens.
10. Expand **Technical details**. Check **How the names are proven** and **CAA pre-flight**. Expect `Cloudflare test` for each name. **Cannot check** leaves the CA permission unknown. For **Forbidden**, correct the CAA record or choose another CA before issuing.

### 6. Issue and verify

1. Select **Issue**. Review the order before confirming **Issue**.
2. Follow **Latest order** while the order runs. For the job record, use **Activity → Jobs**.
3. Open **Versions**. Expect version 1 with its fingerprint and expiry. The CA profile now shows **Account registered**.
4. Check TXT records at the challenge name, for example `_acme-challenge.app.example.test`. VERNIMP’s values should be gone. Other tools’ values should still be there.

### 7. Prove a renewal

1. On the issued test certificate, choose **More → Edit automatic renewal… → Renew now**. This starts a new order once confirmed and counts against the CA’s rate limits.
2. With no destinations yet, confirm **Renew only**. If the dialog lists destinations, choose **Renew only, deliver later** to keep their current versions in use.
3. In **Versions**, check for a new fingerprint and a later expiry. Check DNS cleanup again.

This tests a manual renewal. To prove unattended renewal, [follow the next scheduled cycle](../operations/README.md#from-order-to-verified-delivery) after [delivery](#hand-off-to-delivery).

## Other recipes

### acme-dns, for DNS without an API

Use acme-dns when your DNS host lets you create a permanent CNAME but has no supported API. VERNIMP updates TXT records on an acme-dns server you choose.

1. Register once per certificate name with your acme-dns server (`POST /register`). Store the full JSON response in a password manager. It contains the password. One registration covers both `example.org` and `*.example.org`.
2. Open **Settings → DNS providers → Add a DNS provider** and choose **acme-dns**.
3. Enter a **Name** and the **Zones** that contain your certificate names, such as `example.org`.
4. Enter the HTTPS base URL in **API address**, for example `https://auth.example.test`.
5. If the API uses a private CA, paste the public CA certificates into **HTTPS CA certificates (PEM)**. Otherwise leave it empty.
6. Set **DNS server and port** only if the acme-dns DNS server is not on the API host at port 53, for example `ns.example.net:53`.
7. Under **acme-dns registrations**, enter `example.org` as **Certificate name** and use **Paste registration JSON**. Select **Copy CNAME** and create that record in your regular zone, for example `_acme-challenge.example.org. CNAME 1f2e3d4c-0000-4000-8000-000000000000.auth.example.net.` Use **Add another registration** for each other name.
8. Save, wait for the CNAME to propagate, then run **Test…**. Expect **Record retained**. acme-dns cannot delete values. Each account keeps its two newest values until later updates replace them.

If the CNAME is missing or wrong, VERNIMP names the exact record to create in the DNS plan, the test and the failed order. Don't let other clients update the same acme-dns account.

### Other DNS providers

VERNIMP writes challenge records through Cloudflare, Amazon Route 53, Azure DNS, Google Cloud DNS, Windows DNS Server, Hetzner, IONOS, OVHcloud, GoDaddy and more than twenty other services. [DNS providers for DNS-01](../DNS-PROVIDERS.md) lists all of them with the access each one needs, its limits and how far it has been tested.

1. Create the credential as described there. Use a dedicated validation zone where you can, and give the credential access to that zone only.
2. Open **Settings → DNS providers → Add a DNS provider** and select the **Provider** field. Search by name or choose from the list. The most used services come first.
3. Fill in the fields. Their descriptions name the permissions to grant.
4. Save and run **Test…**. It is not available for Windows DNS Server. Test that provider by issuing a certificate.

If your service is not in the list, use signed dynamic updates (RFC 2136), acme-dns or the [HTTPS webhook](../DNS-WEBHOOK.md).

A safer layout is to delegate validation with a CNAME: point `_acme-challenge.www.example.com` at a record in a separate validation zone and give VERNIMP a credential for that zone only. VERNIMP follows the CNAME when the server has a resolver. The DNS plan on the certificate shows the record it will write.

Most of these integrations have only been tested against local stand-ins for the provider's API. The form shows this below the provider. Run the staging test in [Test before you rely on it](#test-before-you-rely-on-it) with your own account before you depend on them.

### Without DNS changes: HTTP-01 and TLS-ALPN-01

VERNIMP can answer the CA under the name itself. The server administrator first opens a listener, see [Validate names without DNS](../RUNBOOK.md#validate-names-without-dns-http-01-and-tls-alpn-01) in the runbook.

1. In **Settings → DNS providers → Add a DNS provider**, choose **HTTP-01 through this server** or **TLS-ALPN-01 through this server**. If the listener is off, the form names the setting that opens it.
2. Enter the names, one per line. An entry also covers the names below it.
3. Choose **Test…** and enter a host name. The result says what to correct: no address, a closed port, another server or a redirect.
4. Select the profile in the certificate form. Add a DNS provider as well if the certificate has a wildcard. The most exact zone or name decides who answers for each name.

VERNIMP checks every name before each order, so a name that does not lead to it uses no attempt at the CA. CAA records apply as with DNS-01. With several tenants, only the default tenant can use the listeners.

### Names the CA has already validated

Some CAs validate domains for an account in advance and accept orders without a new challenge. AWS Certificate Manager's ACME endpoint works like this. So can HARICA and others, depending on the account.

1. As an administrator, open **Certificates → More → Certificate without a system…**.
2. Choose the ACME CA profile, then select **Use only names already validated by the CA**. The DNS providers field disappears. Changing the CA clears the choice.
3. Choose **Create certificate**. Under **Technical details**, review **Validation by the CA** and **CAA pre-flight** before you issue.

VERNIMP makes no DNS changes for this certificate. The CA checks every name, including each wildcard separately, on every order. If the CA asks for fresh validation, the order stops with **the CA needs fresh domain validation**. Validate the names again in your CA account and retry. If the CA requires a challenge on every order, create a new certificate with a DNS provider and move its destinations over. Keep any validation records the CA relies on, such as validation CNAMEs, in DNS for future renewals.

### Commercial ACME CAs and External Account Binding

Many commercial CAs require External Account Binding (EAB). It is a key ID and an HMAC key from your CA account that link the new ACME account to your contract.

1. In your CA account, create ACME or EAB credentials. Use a dedicated credential for VERNIMP.
2. Open **Add an ACME CA** and choose your CA under **Start from**. The form shows where that CA keeps the credentials and links to the vendor's documentation. Where the CA issues an account-specific directory, such as DigiCert, Sectigo or AWS Certificate Manager, paste that URL as well.
3. Enter **EAB key ID** and **EAB HMAC key**. The key ID stays visible to administrators. The HMAC key is write-only.
4. Add the profile and test it with a certificate in a test zone. A public CA's directory is production, so the order and its DNS writes need an approval.

The credential is used once, to register the account. Until then you can change it with **Add EAB credential…** or **Replace EAB credential…** in the profile row, if necessary under **More**. Once the account exists, the credential can't be changed. For another account or another CA, add a new profile and define new certificates that use it.

**Start from** covers public CAs (Let's Encrypt, Google Trust Services, ZeroSSL, SSL.com, Certum, Sectigo, DigiCert, GlobalSign Atlas, HARICA), certificate management platforms (DigiCert Trust Lifecycle Manager, CyberArk, AppViewX, Keyfactor Command, SwissSign CLM, SecuriTLS, AWS Certificate Manager) and self-hosted CAs (Smallstep step-ca, HashiCorp Vault PKI, OpenBao PKI, EJBCA, Caddy, Red Hat IdM). Each entry is a starting point based on the vendor's documentation. Confirm with your CA that your account allows DNS-01, the names and wildcards you need, and the key type you choose.

### Another or private ACME CA

1. Choose **Another ACME CA (enter the details)** under **Start from**.
2. Enter the full HTTPS directory URL, for example `https://ca.example.test/acme/team/directory`. The CA must support DNS-01, unless you use names it has already validated.
3. If the CA requires EAB, ask its operator for the key ID and HMAC key. If you leave them out and the CA requires a binding, the first order stops with **the CA needs an EAB credential**. Add it with **Add EAB credential…** and retry the order.
4. For a CA with private trust, open **Advanced** and paste both **Roots that vouch for the CA’s own server** and **Roots that issue the certificates**. Fill in both, even if they are the same root.

A directory on a private network address must be entered first under **Settings → Server settings → Certificate authorities → Private ACME directories**, with the exact directory URL and its single IP address. With tenants, a platform administrator does this. The host name must resolve only to that address, and the CA must be able to resolve your DNS-01 records. A test CA you run elsewhere becomes staging only when its URL is listed there under **Test directories**.

### Microsoft AD CS

VERNIMP generates the key and the signing request. A VERNIMP Windows agent on a domain-joined member server submits the request to your enterprise CA with its computer account.

1. [Enroll the Windows agent](../agents/README.md#install-with-the-wizard) and confirm its identity in **Systems → Agents**.
2. Have a local administrator [allow AD CS requests on that computer](../agents/README.md#certificate-requests-to-ad-cs). The console cannot grant this permission.
3. [Review the computer before allowing delivery](../agents/README.md#inspect-and-confirm-before-delivery). An agent that only inspects cannot submit requests.
4. On the CA, duplicate the **Web Server** template. Set **Subject Name** to **Supply in the request**. Keep **Server Authentication** and remove client authentication and enrollment agent policies.
5. On **Security**, grant the agent’s computer account **Read** and **Enroll**. Remove **Enroll** and **Autoenroll** from broad groups.
6. Publish the template on the CA.

In VERNIMP, add the CA in the same tenant as the agent.

1. Open **Settings → Certificate authorities → More → Add Microsoft AD CS…**.
2. Enter a **Name** and choose the **Environment**.
3. Under **Windows agents**, choose **Add an agent…** and select the computer. Wait for it to read Active Directory.
4. Under **CA and template**, choose the **CA**.
5. Select the **Template** by display name. Check its internal name below it. Expand the list of unusable templates for the reasons. The check covers **Enroll** on the template. If the CA refuses a request, check its permissions and look for differences between domain controllers. A change to the computer’s group membership usually takes effect at its next restart.
6. Compare the **Root certificate** fingerprint with your CA. Check the environment again. The form fills in the trust anchor, renewal period and client authentication setting when available.
7. Under **Allowed names**, enter **Allowed DNS names**, **Allowed DNS suffixes** or both, with 1 to 256 entries in total. VERNIMP refuses other names before approval or ordering.
8. Choose **Add CA**. Check its environment and agent availability in **Certificate authorities**.
9. [Define a certificate](#5-define-the-certificate) with this CA and an allowed DNS name. No DNS provider is needed. Choose RSA 3072, RSA 4096, ECDSA P-256 or ECDSA P-384 according to the Windows template and the receiving service.
10. Choose **Issue** and review the order. Production needs approval. Check **AD CS request** for a pending request and **Versions** for the issued certificate.

**A CA counts as production unless its root is listed.** The form explains the classification when you choose the CA. For a lab or staging CA, enter the SHA-256 fingerprint of the root's public key (SPKI) under **Settings → Server settings → Certificate authorities → Roots of internal CAs**. For AD CS, the form shows this value under **This is a test CA**, below the root certificate. If the CA has more than one root, list all of them, one on each line. For any other root, this command prints it:

```bash
openssl x509 -in root.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256
```

If your CA requires a manager to approve requests, the order waits and polls for up to 24 hours. The certificate's **AD CS request** panel shows the request ID and any denial. Keep the template server-only. A template that accepts a subject from the request and allows client authentication with broad enrollment rights lets requesters impersonate other identities.

**Enter the names yourself.** Choose **Enter the names** if the agent is older than worker 1.1.41, if the CA is in a forest that the agent does not belong to, or if the read failed. The form says which. Enter the **CA configuration** as `certutil -dump` shows it, for example `ca01.example.test\Example Issuing CA`, and the internal name of the template. Then paste the CA chain's root under **Trust anchors (PEM)**.

**Use several agents.** Add up to eight agents and put them in order with the arrows. Each needs **Enroll** on the template. The first available agent sends the request. The next one takes over if an agent is offline, removed, only allowed to inspect or not allowed to use the template, or if it leaves a request for 5 minutes. It does so only when it is certain that the CA did not receive the request. As soon as an agent may have sent it, the request stays with that agent until its outcome is known, even if the agent goes offline or the server restarts. This prevents a second certificate for the same order. If that computer is gone for good, see [An AD CS request waits or has no result](../RUNBOOK.md#an-ad-cs-request-waits-or-has-no-result). The **AD CS request** panel names the agent.

- The list of CAs shows when some agents are not available, before the last one fails.
- With several agents, an approval names all of them. An agent added later is not used under an earlier approval. Renew the standing approval to include it.
- An agent with an open request cannot be removed from the CA. Wait for the result, or settle the request on the certificate page.
- A lab or staging CA takes only agents of its own environment. Every agent must belong to the same tenant as the CA.

#### AD CS certificates for SCEP and EST devices

Devices can enroll through a SCEP or EST profile and get their certificate from this CA. The device keeps its key, and the agent sends its request to the CA unchanged. Prepare a template of its own for them:

1. Install the Windows updates of April 2025 or later on the CA (KB5055523 for Windows Server 2025). They close CVE-2025-27740. A CA without them copies the subject key identifier from the request into the certificate, and Active Directory can map a certificate to an account by this value. VERNIMP and the agent accept a request with a foreign identifier, because certmonger sends one, and an updated CA replaces it. If the CA copies it into the certificate, the agent and VERNIMP withhold the certificate and the profile stops. Such a certificate is still valid at the CA, and others may be able to get it there. Revoke it at once, and install the updates before you choose **Go on…** on the profile page. Leave **Publish certificate in Active Directory** off in the template, so that a withheld certificate does not appear there. Other ways to the CA do not have this check.
2. Update every agent of the CA to worker 1.1.42 or later. The server gives a device request to no older agent.
3. Duplicate **Workstation Authentication** for client certificates or **Web Server** for server certificates. Set **Subject Name** to **Supply in the request**. Under *Extensions → Application Policies*, keep only the uses the devices need. Under **Cryptography**, set a minimum key size that the devices can meet, for example RSA 2048. Remove every other policy, above all **Any Purpose** and **Certificate Request Agent**.
4. On **Security**, grant only the computer accounts of the agents **Read** and **Enroll**. Remove **Enroll** and **Autoenroll** from every other group. Publish the template on the CA. **CA certificate manager approval** under **Issuance Requirements** is possible: the device then waits until somebody issues the request.
5. Allow certificate requests on each agent, see [Certificate requests to AD CS](../agents/README.md#certificate-requests-to-ad-cs). Add a local file with [limits for devices](../agents/README.md#limits-for-devices) if a template or name must stay out of reach even for somebody who controls the VERNIMP server. Email addresses, user principal names and Windows account identifiers always need this file.
6. Add the CA as described above. The template of the CA profile is for the certificates that VERNIMP orders itself. Each SCEP or EST profile chooses its own.
7. If Windows devices enroll through SCEP, also with Intune, create a certificate from this CA with the name of the VERNIMP server. Its template needs an RSA key and the purpose **Signature and encryption**, as **Web Server** has. The profile uses it as its [registration certificate](../RUNBOOK.md#registration-certificate-for-windows-and-intune).
8. Create the profile under **Settings → SCEP and EST**, see [Certificates from Microsoft AD CS](../RUNBOOK.md#certificates-from-microsoft-ad-cs).

**Client authentication needs care.** With **Supply in the request**, whoever may enroll chooses the name, and Windows can accept the certificate as the sign-in of the account with that name. VERNIMP checks every request against the profile, and the agent checks it again. Any other account with **Enroll** goes around both. Allow user principal names only where they are needed.

**Domain sign-in.** Active Directory needs a [strong mapping to the account (KB5014754)](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers). With **Supply in the request**, you cannot rely on AD CS to add the account's security identifier (SID). VERNIMP and the agent refuse a request that supplies the SID extension (`1.3.6.1.4.1.311.25.2`). Use one of these mappings.

- For a synchronized user or a hybrid-joined Windows device, set the [Intune URI alternative name](https://learn.microsoft.com/en-us/intune/intune-service/protect/certificates-profile-scep) to `{{OnPremisesSecurityIdentifier}}`. Intune adds the tag. Allow `tag:microsoft.com,2022-09-14:sid:` only with **Microsoft Intune** authorization, both in the profile and in the agent's `uri_prefixes`. A prefix ending partway through the SID never matches.
- Have the domain administrator set an explicit strong mapping, such as issuer and serial number, in the account's `altSecurityIdentities`.

For [user sign-in with NPS](../DEVICE-CERTIFICATES.md#user-sign-in-with-nps), check domain trust, the issuing CA in NTAuth and access to the revocation list even when a VERNIMP CA signs the certificate. A RADIUS server that checks certificates without Active Directory does not need an AD mapping.

### VERNIMP CA

1. Open **Settings → Certificate authorities → More → Create VERNIMP CA…**.
2. Under **What is it for?**, choose **Servers**, **Devices and people** or **Both**. Prefer a separate CA for each use.
3. Enter a **Name**.
4. Under **Signed by**, choose **Itself, as a new root** or **Another CA**. Choose the root’s **Environment**. A subordinate inherits it from the parent chain.
5. Set **Allowed names** and **Longest validity in days**. A DNS allowlist rules out IP addresses, user names and device names without a domain.
6. Under **Advanced**, review **Signing key of the CA**, **DNS names only within** and **DNS names never within**. These limits apply to DNS names and stay in the CA certificate. A name must meet every limit.
7. Check the publication addresses for the CA certificate and revocation list. Use custom addresses if clients reach them elsewhere. Keep both reachable for the lifetime of every certificate that references them. After creating the CA, [test the addresses](../RUNBOOK.md#test-the-addresses-of-a-vernimp-ca) in the activation review or under **Addresses** on its page.
8. Review **What you get** before choosing **Create VERNIMP CA**.

Lab and staging roots are active immediately. For a production draft, select **Activate CA** and confirm the single-use approval. For a subordinate, choose **Download CSR**. Have the parent CA sign it. Under **Upload signed certificate**, supply the signed CA certificate and the parent chain through the root. Choose **Review activation** before **Activate CA**.

Test both publication addresses from another computer, for example with `curl`. **Up to date** under **Addresses** means the local list is current. A browser can silently switch to HTTPS, where VERNIMP serves the same files.

[Define a certificate](#5-define-the-certificate) with this CA and an allowed name. No DNS provider is needed. The CA checks its policy when you issue. You can [change use, names and validity](../RUNBOOK.md#change-what-a-vernimp-ca-may-issue) within the limits of the CA certificate.

Install the root as a trust anchor only on the clients that should trust it. An active VERNIMP CA can also serve your own ACME clients, set up under **Settings → ACME enrollment**, and sign requests from other systems under **Certificates → More → Sign a CSR…**.

### Manual CSR

Use this when VERNIMP cannot reach the CA or the CA needs a human step.

1. Open **Certificates → More → Create a manual CSR…**.
2. Enter the **Certificate name**.
3. Enter **DNS names and IP addresses**, one per line.
4. Choose the **Key** (RSA 3072, RSA 4096, ECDSA P-256 or ECDSA P-384).
5. Choose the **Environment**.
6. Set **Prepare renewal this many days before expiry**. Allow time for your CA to respond.
7. Choose **Generate CSR**.
8. Select **Download CSR** and send it to your CA. The private key never leaves VERNIMP.
9. Select **Upload signed certificate…** and paste or choose the signed leaf and its issuer chain in PEM. Never upload a private key. For lab or staging, include a root that is trusted for that environment. If the server cannot verify the chain against its system roots, VERNIMP shows the trust result and asks you to acknowledge it.

At the renewal threshold VERNIMP prepares a fresh key and CSR, and reminds you while it is unsigned.

## Test before you rely on it

A registered account or a passing DNS test does not prove that renewal will work. Before you depend on a source, run these checks against a staging or test CA in a test zone:

1. Issue a certificate for a base name and its wildcard together, with an unrelated TXT value already at the challenge name.
2. Confirm that both challenge values were removed and that the unrelated value is still there. acme-dns is the exception and keeps its newest values.
3. Reissue once and check for a new fingerprint and a later expiry.
4. Stop VERNIMP during an order, start it again and check that the same order completes without a second certificate.
5. After delivery, connect to each destination and check the served fingerprint, the host name and the chain.
6. For short-lived certificates, open **More → Edit automatic renewal…** on the certificate. Compare **Renewal starts** with the CA's renewal window and make sure renewal, delivery and recovery fit before expiry.

Repeat the checks with the production directory and production zones under named approvals before you turn on unattended renewal for production certificates.

## When something fails

Failed orders show a cause in plain language on the certificate, in **Latest order** and in **Activity → Alerts**. Fix the cause, then use **Retry original order** or **Retry issuing** on the certificate. A retry resumes the same order. It never orders a second certificate while the first might still be issued.

| What you see | What to check |
| --- | --- |
| DNS authentication failed | The token or key and its access to the zone. Replace it with **Replace credential…** on the provider. Nothing uses a rejected credential until it is replaced |
| The DNS server refused the update | The TSIG key name, algorithm and secret, and the update policy for the exact `_acme-challenge` name |
| The challenge name is not delegated | Create the CNAME named in the message, then retry |
| The DNS provider asked VERNIMP to wait | Nothing. VERNIMP waits and retries |
| A CAA record forbids issuance | The CAA record shown. Allow the CA in DNS, then retry |
| The CA needs an EAB credential, or refused it | Create a new EAB credential at the CA, add it with **Add EAB credential…** or **Replace EAB credential…**, then retry the stopped order. A refused credential is never sent again |
| The CA refused a requested name | The names and wildcards your CA account, role or product allows |
| The CA refused the signing request | The key type and size your CA's policy allows for these names |
| The CA needs fresh domain validation | Validate every name again in the CA account, or create a certificate with a DNS provider |
| No approval covers a production action | An administrator approves the order once or gives a standing approval. The work then resumes where it stopped. See [Hand off to delivery](#hand-off-to-delivery) |

Unattended renewal retries with growing, randomized waits. After the last attempt the certificate shows **Needs attention** and one alert explains why. Alerts update in place instead of repeating. If you resolved the cause of a CA-wide problem, such as a rate limit or an abandoned order, use **Reset…** on the CA profile so VERNIMP uses it again. Reset orders nothing by itself. For deeper recovery, see the [operations guide](../operations/README.md).

## Hand off to delivery

1. On the issued certificate, choose **Add to a system…**. If the certificate already has places, look under **Where it is used** or **More**.
2. [Choose the system and review the places](../consumers/README.md#add-a-certificate-in-one-go). Use test listeners for staging certificates. Check every place that receives the private key before approving production delivery.
3. Choose **Deliver** for the existing version. Follow **Activity → Deliveries**. **Verified** means VERNIMP observed the expected fingerprint on the wire.
4. For production, check **Unattended renewal** on the certificate. Choose **Approve unattended renewal…** if there is no standing approval. If only delivery needs approval, choose **Approve delivery…**. Review the names, CA and selected destinations before confirming. Without coverage a renewal can wait for **Approve this renewal once…**.

[Check the next renewal and each live service](../operations/README.md#from-order-to-verified-delivery).
