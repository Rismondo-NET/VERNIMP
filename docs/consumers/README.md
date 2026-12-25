# Delivering certificates to your systems

This guide is for administrators who connect VERNIMP to firewalls, appliances, cloud services and servers so that renewed certificates reach them without manual work. It explains how VERNIMP models a destination and how it decides that a delivery worked. It also lists what each supported kind of system can do, gives step-by-step connection recipes and says where VERNIMP cannot undo a change.

Related guides:

- [Product overview](../../README.md)
- [Certificate authorities and issuance](../issuers/README.md)
- [Windows and Linux host agents](../agents/README.md)
- [Installation, server configuration and operations](../operations/README.md)

All names, addresses and identifiers in this guide are examples.

## Contents

1. [Connections, consumers and bindings](#connections-consumers-and-bindings)
2. [Trusting the management interface](#trusting-the-management-interface)
3. [Environments and approvals](#environments-and-approvals)
4. [Scopes: what each object can reach](#scopes-what-each-object-can-reach)
5. [Endpoints and live verification](#endpoints-and-live-verification)
6. [Supported systems](#supported-systems)
7. [Connection recipes](#connection-recipes)
8. [Testing safely](#testing-safely)
9. [Rollback and its limits](#rollback-and-its-limits)
10. [Troubleshooting](#troubleshooting)

## Connections, consumers and bindings

VERNIMP describes every destination with three objects. Each one answers a different question.

| Object | Question it answers | Where you manage it | Holds |
| --- | --- | --- | --- |
| **Connection** | How does VERNIMP reach and authenticate to this management interface? | **Systems**, on the page of the system | Kind of system, environment, management address and port, the trusted key or CA, the credential and the device identity recorded at first contact |
| **Consumer** | Which system receives certificates? | **Systems** | A name, the connection it uses and its environment, which it takes from the connection |
| **Binding** | Where on that system is a certificate selected, and how do we prove it is served? | The page of the system, **Add a certificate…** | One certificate, one place on the system (for example the admin listener, a site binding or a profile), and the endpoints to check |

The three objects relate like this:

```text
Connection  "fw01 management"   https://fw01.example.net:8443, pinned key, API token
  └─ Consumer  "fw01"
       ├─ Binding  admin HTTPS listener       ← certificate "fw01.example.net"
       │            check fw01.example.net:8443
       └─ Binding  SSL inspection profile      ← certificate "www.example.com"
                    (no endpoint: ends at "bound")
```

Things worth knowing:

- **A new connection adds its consumer.** **Add a consumer with the same name** (under **Advanced**) is selected when you add a connection for a system that needs one, and the form for the first binding opens with the address, port and server name filled in. Clear the box to add only the connection.
- **A connection can be shared by several consumers.** The connection carries the credential and the trust. If you replace the API token or the pinned keys once, every consumer that uses that connection picks up the change.
- **Windows and Linux hosts get their connection by enrolling.** You do not add a connection for them by hand. Enroll the host under **Agents**. Once it is active, choose **Host agent** as the kind of system and pick it under **Enrolled host**. See [Windows and Linux host agents](../agents/README.md).
- **Pairing a certificate with a binding authorizes its private key to go to that system.** Every kind of system that VERNIMP currently delivers to receives the private key. The pairing dialog says so, and pairing needs an approval where your policy asks for one (see [Environments and approvals](#environments-and-approvals)).
- **Removing a binding stops management. The system is left unchanged.** **Remove this place…** stops delivery and live checks for that place. It does not remove the certificate from the system, does not revoke it and does not change any selection there. Removing one binding can prevent rollback of an earlier delivery that included other bindings.
- **One certificate can serve many bindings, and one consumer can hold bindings for different certificates.** A delivery of a new version covers the bindings of that certificate on one consumer together.

### Add a certificate in one go

**Add a certificate…** on the overview, under **Certificates**, under **Systems** and in the setup guide creates the connection, the certificate, the consumer and its bindings for you. Use it for a system that VERNIMP does not manage yet, or for another place on one that it does.

1. Choose the system, or **Add a system** with its kind, address and credential. VERNIMP shows the certificate of the system before it sends the credential. A Windows or Linux server appears here once its agent is enrolled.
2. VERNIMP reads which certificates the system uses. Tick the places that should get a certificate. If the system cannot be read, the page says why and lets you choose the place yourself.
3. If a certificate that VERNIMP already renews fits, it is selected. Otherwise the page suggests the names of the certificate in use and says which of them no DNS provider can validate.
4. Choose **Review**. Nothing has changed up to here. The review names what is ordered, where it goes, whether a service restarts, how the result is checked and which approvals you give. Untick **Renew and install by itself** if each new version in production should wait for an approval.
5. Confirm. The same page follows the order, the installation and the live check. You can close it: VERNIMP goes on, and **Add a certificate…** lists it under **Not finished**.

If a step stops, the page shows the cause and the action that solves it, and goes on from there. If you may not approve, send the address of the page to an administrator. After the approval it goes on by itself, with the rights you have at that time. **Stop following this** ends only the guided run. The certificate, its bindings and running work stay.

### Add a certificate to a consumer

Open **Systems**, choose the system, then **Add a certificate…**. The page lists the places VERNIMP found. A place that is not listed is chosen under **The place is not listed**. A certificate that fits is selected already. If you manage a team, only the team's certificates are offered. The review shows everything before one confirmation covers it.

What else a place needs stands under its row once you tick it: the password of a PKCS#12 file, a choice such as the kind of controller, or the commands that allow VERNIMP to change it. The password is stored encrypted when you choose **Review**.

Windows destinations come from the latest host inspection. Services the inspection found missing are not listed. If a service says **not confirmed**, run **Inspect now** before selecting it.

For a certificate and private key without a service change, choose [Windows Certificate Store](../agents/README.md#windows-certificate-store). It installs and reads back, selects nothing for a service, needs no endpoint and ends at **Bound**, never at verified.

For **Active Directory LDAPS**, the domain controller name is taken from the enrolled host of the consumer and cannot be typed. A domain controller can only receive its own LDAPS certificate, and the certificate must contain that exact DNS name. VERNIMP checks this when you pair and again before every delivery, ahead of the import that sends the private key. A binding stored by an earlier release with another domain controller shows the problem on the consumer, and its deliveries stop before anything reaches the host. VERNIMP does not change or remove such a binding. Remove it and add LDAPS on the consumer of the intended domain controller. See [Active Directory LDAPS](../agents/README.md#active-directory-ldaps) for the name rules and what the inspection reports.

VERNIMP renews LDAPS only from the one certificate selected in `NTDS\My`. Before the first delivery, and after a delivery or first setup stopped for a reason a first setup addresses (for example `binding_ldaps_store_empty`), the LDAPS binding shows **LDAPS first setup** with **Check LDAPS setup…** for a global administrator. A first setup adopts what port 636 already serves, or activates one version, once, under its own single-use approval. Worker 1.1.34 and later can select the current certificate with the existing LDAPS delivery permission. First activation and earlier agents require separate local consent. Unlike a delivery, a first setup has no rollback. See [Set up LDAPS on a domain controller for the first time](../RUNBOOK.md#set-up-ldaps-on-a-domain-controller-for-the-first-time).

### Rename, remove or pause a consumer

In **Systems**, open the row’s **More** menu. **Remove…** opens the current dependency check and leaves the consumer in place until you confirm a separate action. A team manager with access to the connection can pause or resume scheduling directly in the row. None of these actions changes what the system serves.

| You want to | Use | Allowed when |
| --- | --- | --- |
| Give the consumer a clearer name | **More** → **Rename…** | Global administrators, except for the console's own consumer |
| Remove an unused consumer | **Remove…** | Nothing uses it and any recorded attempts were retired before a write |
| Remove a consumer that has received certificates | **Remove from inventory…** | It has no bindings and all deliveries are closed. The history is kept. |
| Stop automatic delivery of new versions | **Pause scheduling** | Always. **Resume scheduling** undoes it. |

**Rename.** An administrator chooses **Rename…**, enters the new name and confirms. Names follow the same rules as new consumers and must be unique. The consumer keeps its bindings, renewal and delivery schedules, history, approvals and team access. If another administrator renamed it in the meantime, the console shows the current name and changes nothing. The audit log records each rename with the previous name.

**Remove.** If the page offers **Review stopped delivery**, [retire that attempt](#retire-a-stopped-delivery) and choose **Open system**, which opens the page of the system. Check any remaining bindings, open jobs or certificate requests, active approvals, drafts from Discovery and preauthorized request rules. The page names each one and links to it. Once the consumer is free, choose **Settings and removal → Remove…**, type its name and confirm. Removal closes its open alerts and keeps its host, certificates and audit history. Its connection stays in place and can be removed separately if unused.

Only a global administrator can remove a consumer, and only an administrator's view of the consumer says what holds it; others see that an administrator removes consumers. The consumer's page and the removal itself use the same check, so **Remove consumer…** is not offered while DELETE would refuse. That includes a rule for automatic review (removed under **Settings → Server settings → Certificate requests**), an active approval stored in a form the server cannot read (revoke it in **Approvals** or let it expire), and a platform update or a restore that holds changes for now.

**Remove from inventory.** When all that remains is a record of successful deliveries or imports, completed rollbacks and any retired attempts, choose **Remove from inventory…**. Previous deliveries still show the original name and team. VERNIMP frees the name and leaves the certificates on the host. Adding the same name later creates a separate consumer. To deliver there again, set up new bindings.

**Pause.** Choose **Pause scheduling** to stop automatic delivery for a while. It does not free the consumer for removal. New versions are then not delivered there automatically, and what the system serves now stays. A paused consumer can still show a failed or unverified binding.

The console's own consumer, under **Settings → Console address**, can be neither renamed nor removed.

## Trusting the management interface

Before VERNIMP sends a credential to an appliance, it has to know that it is talking to the right device. Every connection with a management address must have at least one of the following:

- **Public key pins.** Each pin is the SHA-256 of a public key (SPKI), 64 hexadecimal characters. A connection accepts at most 8. A new certificate that keeps the same key still matches.
- **Trusted CA certificates.** These are PEM certificates of a CA that signs the management certificate.

With both, either one is enough.

### First connection

1. In **Systems → More → Add a connection…**, choose the **Kind of system** and the **Environment**.
2. Enter the **Address**. `fw01.example.net`, `fw01.example.net:8443` and a URL copied from the browser all work. The usual port of the kind is filled in. **Change port** corrects it.
3. VERNIMP reads the certificate of that address by itself. It sends no credential and saves nothing. If the chain is trusted and the name matches, there is nothing to confirm.
4. Otherwise the form shows the name, the issuer, the expiry and what is wrong. **How do I compare it?** shows the fingerprint (SHA-256). Compare it with the one the system shows over a connection you already trust, such as its local console. Stop if they differ. If they match, select **This is `address`. Trust this key.**
5. Enter the credential and save. **How do I get it?** lists the steps on the system. VERNIMP stores credentials encrypted, never shows them again and sends them only once the certificate is trusted.

VERNIMP pins the public key it has read, also when its chain is trusted. If the system later uses another key, replace the pin on the connection.

Kubernetes is different: it asks for the CA certificate of the cluster and offers no pin, because a cluster replaces the certificate and key of its API server itself.

If you already hold the pins or the issuing CA, or the system does not answer yet, choose **Enter pins or CA manually** beside **Read again**. A changed address, port, kind or environment drops the confirmation, and VERNIMP reads the certificate again.

### Device identity

At first contact VERNIMP records what the device reports about itself, for example a serial number, a host ID or a node name, depending on the product. Every later call is checked against it before anything is written. If the address answers as a different device, or as a device that another connection already reaches, nothing is written and an alert opens. A device identity is evidence inside a trusted connection. For some products (for example Proxmox node names) it is not a hardware-unique value.

### When the management certificate itself changes

Some bindings change the certificate that VERNIMP uses to manage the system: a FortiGate admin listener, the web interface of a MikroTik router, the Proxmox or TrueNAS web interface, a FLYTIMP console, a BMC, vCenter. For these, VERNIMP adds the new key as an accepted pin before the change and removes the replaced key once it sees the new certificate served. Pins that you added for other keys stay.

If the certificate changes outside VERNIMP, verify the new fingerprint out of band and replace the pins under **Pinned keys → Edit pinned keys…**. A production connection needs a single-use approval for this. Observing a new key never grants trust by itself.

#### Replace the CA certificate of a connection

A connection that trusts a CA certificate stops when the system gets a certificate from another CA. No credential is sent then. A global administrator can replace the CA certificate and keep the connection, its consumers and bindings:

1. Get the new CA certificate and its SHA-256 fingerprint from the administrator of the system.
2. Open the system in **Systems** and choose **CA certificate…** in the menu of its access. A connection that also has pinned keys shows **Pinned keys…** there. Both open the same page.
3. Choose **Replace CA certificate…** and paste the new certificate in PEM format. It replaces every CA certificate the connection accepts now. If the system changes over later, paste the current one and the new one together, and remove the old one afterwards.
4. Choose **Compare…**. The dialog shows the certificates accepted now and afterwards, with fingerprint, issuer and expiry. Compare the new fingerprint with the one from step 1.
5. Choose **Test and replace**. A production connection needs a single-use approval first.

VERNIMP then connects with the new certificate alone and reads the identity of the system with the saved credential. Pinned keys do not count in this test. Only if the system's certificate leads to the new CA and the same system answers is the certificate saved. If the test fails, nothing changes, and the message says why. **History** records the test and the change with the fingerprints before and after.

The action exists only for connections that have a CA certificate. For the others, replace the pinned keys.

### Cloud connections

Microsoft Entra Application Proxy, Azure Key Vault and AWS Certificate Manager use fixed service addresses and the operating system's trust. You do not enter a host, port or pin for them. Their environment is fixed to **Production**.

## Environments and approvals

Every connection has an environment: **Lab**, **Staging** or **Production**. A consumer takes the environment of its connection. Certificates and certificate authorities have environments too.

| Environment | Intended for | What it means in practice |
| --- | --- | --- |
| Lab | Throw-away systems | Writes need no production approval. The address must be in the server's lab network list. |
| Staging | Test systems you care about | The default. The address must be in the staging network list. |
| Production | Real certificates or real systems | Nothing is ordered, delivered or changed until an administrator has named it in an approval. |

**An action is a production action if any object it involves is production.** That includes the certificate, its CA, a DNS provider, the consumer and the connection. Only administrators approve, and they confirm with their password or a fresh sign-in.

| Action | Approval needed |
| --- | --- |
| Pair a certificate with a binding (the key may go there) | Single-use, in every environment including lab, because every supported target receives the private key |
| Deliver, redeploy, retry or roll back on production | Single-use for that action, or a standing approval |
| Unattended renewal and delivery | A **standing approval** for one certificate and the named bindings: on the certificate page choose **Approve unattended renewal…** |
| Replace pinned keys, the CA certificate or the credential of a connection that production uses | Single-use |
| Import only, on production | Single-use |

Things worth knowing about standing approvals:

- A standing approval covers renewal, delivery and retry for one certificate to the bindings named in it. Undoing a delivery is covered by the approval that allowed it.
- **Adding a binding does not extend it.** After pairing, review the new destination under **Approve unattended renewal…**. A delivery that groups several bindings on one consumer waits until all of them are covered.
- When the next renewal or delivery will not be covered, VERNIMP raises an alert ahead of time. An unapproved production renewal stops before it orders anything.

Single-use approvals expire after one hour by default and after 24 hours at most.

## Scopes: what each object can reach

Least privilege applies at five levels. Set each one as narrowly as the job allows.

1. **Credential scope on the system.** Give each connection a dedicated account or API key limited to certificate management on that system. The recipes below name the access each product needs. Do not grant broader rights to work around a refusal. Ask why the narrower right failed.
2. **Network scope on the server.** **Settings → Server settings → Device networks** holds one address list per environment: lab, staging and production. A connection's management address, and every endpoint checked for it, must fall inside the list of its environment. Empty lists allow nothing, and there are no defaults. Some ranges are always refused, among them shared address space (100.64.0.0/10), link-local and cloud metadata addresses, and loopback outside lab. Changing these lists restarts VERNIMP for a few seconds. Single addresses can be added without a restart under **Settings → Device addresses**. See [Server settings](../RUNBOOK.md#change-server-settings).
3. **Object scope on the system.** Some bindings select an object that other things on the system also use, such as a FortiGate certificate object, a NetScaler certkey with all its virtual servers, an F5 client SSL profile, a PAN-OS TLS profile or an Entra external host shared by several applications. Changing such a binding changes everything that uses the object.
4. **Team scope in VERNIMP.** A new connection is available to no team. Under **Settings → Teams → Target connection access → Edit access**, list the teams that may build consumers on a connection. Only global administrators manage connections.
5. **Approval scope.** A standing approval names one certificate and specific bindings, and nothing else.

## Endpoints and live verification

VERNIMP keeps four facts about a delivery apart:

| Fact | Source | Shown as |
| --- | --- | --- |
| The system accepted and selected the certificate | Read back through the system's own API after the write | **bound** |
| The expected certificate is served | A TLS connection **opened by the VERNIMP server** to the binding's endpoint, comparing the SHA-256 of the served leaf | **verified** |
| The chain is trusted | The same connection | A separate chain result |
| The name matches | The same connection, using the server name (SNI) | A separate name result |

**Only the server's own live check sets *verified*.** A saved selection, a successful import, a read-back or a matching fingerprint seen by someone else does not. A fingerprint match with a broken chain or a wrong name is reported as such and is not hidden behind the verified state.

#### An intermediate certificate is missing or outdated

Some systems report the chain they store. On those, a delivery compares the chain too, even if the right certificate is already selected:

| System | If the stored chain lacks an intermediate |
| --- | --- |
| PacketFence, Proxmox Backup Server, AWS Certificate Manager, Kubernetes | **Preview** names it, and **Deliver** writes the same certificate again with its complete chain. |
| PAN-OS | Every delivery checks each intermediate and imports a missing one. |
| Other systems | They do not report their chain. The live check shows an incomplete chain as a separate result. To write the chain again, renew the certificate and deliver the new version. |

VERNIMP writes the chain once per delivery and then reads it back:

- **The system confirms the write but still reports an incomplete chain.** The delivery keeps its result, and its history names what is missing. Nothing is written again.
- **The system does not answer.** VERNIMP reads the chain back first. If it is still incomplete, VERNIMP sends the same certificate one more time. If that is not answered either and the chain is still incomplete, the delivery needs attention. Check that the system is reachable, then choose **Retry delivery**. A retry reads the chain again and writes only if it is still incomplete.
- **The system shows changes late,** as AWS Certificate Manager can. VERNIMP reads for up to one hour before it decides either of the above.
- **The system stops reporting its chain after the write.** History then says that the chain was not reported, not that it is complete.

VERNIMP does not search for such chains by itself, so an update starts no deliveries.

### Where endpoints come from

How a binding gets its endpoint depends on the kind of system:

| Binding gets its endpoint… | Examples | What you enter |
| --- | --- | --- |
| **From you** | FortiGate admin listener, IIS site bindings, Linux nginx, F5, NetScaler, PAN-OS, OPNsense services, MikroTik API, reverse proxy and SSTP | **Endpoints to check**: **Host**, **Port** and an optional **Server name** (empty means *same as host*). Up to 8. |
| **From the connection** | Proxmox, TrueNAS, FLYTIMP, vCenter, Redfish BMC, MikroTik WebFig | Nothing. VERNIMP checks the management address of the connection. |
| **From the system** | Entra Application Proxy (the external URL of the application), Windows LDAPS (the domain controller name, port 636) | Nothing, or only the identifying parameter |
| **Not checkable** | FortiGate SAML and inspection certificates, OPNsense OpenVPN, PacketFence RADIUS, RDS deployment roles, Linux files without a service, VPN and RADIUS servers on Linux, cloud stores without an endpoint | Optional or nothing. The binding ends at **bound, not probed (no endpoint)** and is never shown as verified. |

### Choosing a good endpoint

- **Name the address clients use, as the VERNIMP server can reach it.** An endpoint the server cannot reach fails like a wrong certificate. With automatic rollback on, it can cause a rollback.
- **Set the server name when one listener serves several names.** IIS with SNI, reverse proxies and gateways choose the certificate by name. Check `portal.example.com` on 443 with server name `portal.example.com`, not the bare IP.
- **Distinguish the management address from the served address.** A FortiGate can serve its admin interface on `fw01.example.net:8443` and its IKE SAML port on another address and port. Each binding checks its own place.
- **Do not check through a proxy or load balancer by accident.** If preview or the check reports a different certificate than the system has selected, look for a proxy, a load balancer or a pending service restart in front of the listener.
- **Public endpoints are checked against public DNS only.** Entra Application Proxy, Azure Key Vault and AWS Certificate Manager bindings are probed through the resolvers configured for public endpoints on the server. Answers that are private, loopback or otherwise disallowed are refused. VERNIMP does not fall back to local DNS. **If no public resolvers are configured, these checks cannot pass.** A record that exists only on your internal DNS does not change the result.

You can change a binding's endpoints after pairing. The change writes nothing to the system and needs no approval. If an endpoint is an IP address that the certificate does not contain, the check asks for a name instead: the first name you entered for the certificate, or for an older binding the first name of its certificate. The binding shows this name after the address. A name you entered stays through renewals and a change of the certificate. A certificate that does not cover this name, or another certificate at the address, still opens the alert. With a wildcard only, the served certificate is compared with the wildcard. **Check live** on a binding repeats only the TLS check. It never writes, issues or rolls back.

## Supported systems

The table lists every kind of system in the current release, as the console names it under **Kind of system**. "Where on the system" is the choice offered under **Where on the system** when you add a binding.

The last column says how far each kind has been exercised against the real product. **Simulated** means VERNIMP's own test suite exercises the adapter against a local model of the vendor API. That proves VERNIMP behaves correctly against that model. It does not prove the vendor behaves the same way on your version, edition or permission set. No kind of system has been tested across all versions or hardware models. Treat your first delivery to any system as an acceptance test (see [Testing safely](#testing-safely)).

| Kind of system | Where on the system | Endpoint check | Undo notes | Exercised against the real product |
| --- | --- | --- | --- | --- |
| FortiGate (FortiOS REST API) | Administrative HTTPS listener · authentication portal and IKE SAML port · SAML service-provider certificate of one SAML entry · server certificate of one SSL/SSH inspection profile | Endpoints you name. SAML and inspection usually have none. | Re-selects the previous certificate object, which stays on the device | A production delivery was reported. Import and re-binding were tested on one real device with FortiOS 8.0.3. Rollback on a real device: not yet. |
| Microsoft Entra Application Proxy | Published application | The application's external URL, via public DNS. Up to 15 minutes for propagation. | Only if VERNIMP still holds the previous version and its key | A production delivery was reported. Upload, selection and thumbprint read-back were tested with one tenant (Microsoft Graph beta). Rollback tested with a simulator. |
| Host agent: Windows Certificate Store | Local Computer → Personal with the private key | Agent read-back only, ends at Bound | Previous versions remain in the store | Simulated only |
| Host agent: Windows | RD Gateway listener · IIS HTTPS site binding · RDP-TCP listener · Active Directory LDAPS · WinRM HTTPS listener · RRAS SSTP VPN · Remote Desktop deployment role · HTTP.sys registration of another application · SQL Server instance · report server · IIS Management Service · AD FS farm · Web Application Proxy · network policy of Network Policy Server · mail services of Exchange | Endpoints you name. LDAPS uses the domain controller name. RDS roles may have none, network policies never have one. | The agent restores the previous binding | RD Gateway, IIS, RDP listener and network policy observed on real systems. LDAPS, WinRM, SSTP, RDS roles, HTTP.sys applications, SQL Server, report servers, the IIS Management Service, AD FS, Web Application Proxy and the mail services of Exchange tested with simulators. |
| Host agent: Linux | PEM files · PKCS#12 file · PKCS#12 service · nginx · Apache · HAProxy · systemd service · OpenClaw Gateway | Endpoints you name. File-only kinds may have none. | The agent restores the previous file set. It keeps only the latest previous set for each path. | nginx in an isolated lab. Other profiles: simulated only. |
| TrueNAS Community Edition / SCALE 25.04+ (JSON-RPC) | Web UI and API over HTTPS | From the connection | Re-selects the previous certificate, which must still exist on the appliance | Simulated. A production delivery to a TrueNAS was reported without naming the edition. |
| TrueNAS CORE (REST v2) | Web UI and API over HTTPS | From the connection | As above | Simulated only |
| FLYTIMP console (0.57.0 or later) | Console HTTPS certificate | From the connection | Installs the retained previous version again. The certificate that was there before VERNIMP cannot be restored by VERNIMP. | Simulated only |
| Kubernetes (1.28 or later) | Certificate and key in one `kubernetes.io/tls` secret | Optional: the ingress, gateway or load balancer that serves it | Writes the retained previous version again. The certificate that was there before VERNIMP cannot be restored by VERNIMP, and a secret is never deleted. | Simulated only |
| Proxmox VE | Node HTTPS certificate | From the connection | Re-uploads a retained version, or restores the node's factory certificate when it is known | Simulated only |
| Proxmox Backup Server | Node HTTPS certificate | From the connection | Without the previous key: restore your own backup of the certificate and key | Simulated only |
| Proxmox Mail Gateway | Node HTTPS (API) certificate | From the connection | As Backup Server | Simulated only |
| OPNsense | Captive Portal zone · OpenVPN server instance (read-back only) · HAProxy frontend default certificate · Caddy reverse proxy custom certificate | Endpoints you name. OpenVPN has none. | Re-selects the previous certificate | Simulated only |
| PacketFence | Shared portal, admin and API HTTPS certificate · RADIUS EAP certificate (read-back only) | Endpoints you name. RADIUS has none. | The first replacement can only be undone from your PacketFence backup | Simulated only |
| MikroTik RouterOS 7 (7.19 or later) | WebFig and REST API (www-ssl) · RouterOS API over TLS (api-ssl) · reverse proxy, default certificate · SSTP server (RSA key only) | WebFig: from the connection. The others: endpoints you name. | Re-selects the previous certificate, which stays on the router | WebFig, API and SSTP on one virtual router (7.24.8), with roll back. Reverse proxy simulated. |
| Palo Alto PAN-OS | Management SSL/TLS profile · SSL/TLS service profile (GlobalProtect) · SSL Inbound Inspection rule | Endpoints you name. Inbound inspection is checked through the firewall. | Re-selects the previous certificate and commits | Simulated only |
| F5 BIG-IP | Existing client SSL profile | Endpoints you name | Re-selects the previous certificate and key | Simulated only |
| Citrix NetScaler ADC | SSL certkey (with all its virtual servers and services) | Endpoints you name | Re-selects the previous certificate | Simulated only |
| VMware vCenter | Machine SSL certificate | From the connection | No automatic rollback when VERNIMP does not hold the current certificate and key | Simulated only |
| Redfish BMC | BMC management HTTPS | From the connection | No automatic rollback when VERNIMP does not hold the current certificate and key. Some controllers activate only after a manual BMC reset. Lenovo XCC3 is refused, because it accepts only a certificate signed from a CSR it generated itself. | Simulated only |
| Azure Key Vault | Vault certificate | Optional, public DNS | Imports the retained version again as the latest version. A first import has nothing to restore. | Simulated only |
| AWS Certificate Manager | Existing imported certificate ARN, or a name for a first import | Optional, public DNS | A first import cannot be undone | Simulated only |
| VERNIMP console | A host name of this console | The console itself | Restores the previous console certificate | Simulated only. Managed from **Settings → Console address**. |

When you add a binding, the form says when the chosen place changes the certificate of the connection VERNIMP uses to manage the system, and when VERNIMP can only read back the selection.

## Connection recipes

Each recipe starts from a staging or lab certificate on a non-critical system. Before you begin:

- Make sure the system's management address is in the server's network list for the environment you will choose. See [Scopes](#scopes-what-each-object-can-reach).
- Have a certificate ready that covers the names clients use. See [Certificate authorities and issuance](../issuers/README.md).
- Keep a second way to administer the system, such as a local console or a second admin session, for the first change of a management certificate.

### FortiGate (FortiOS)

**What you need on the FortiGate**

- A dedicated REST API administrator for VERNIMP, restricted to the VERNIMP server's address as a trusted host.
- Permission to read certificates and their references, to import local and CA certificates, and to change the certificate settings you plan to bind. Check the exact admin profile rights on your firmware.
- The current certificate kept on the device, so that rollback can re-select it.

**Connect**

1. **Systems → More → Add a connection…**. Choose **Kind of system: FortiGate (FortiOS REST API)**.
2. Choose the environment and enter the address, for example `fw01.example.net`. Add the port if your admin GUI does not listen on 443, for example `fw01.example.net:8443`.
3. If the certificate is not trusted, compare the fingerprint with the FortiGate GUI (**System → Certificates**), confirm, and enter the API token.
4. Choose **Add a certificate…** on the page of the system.

**Bind**

On the page of the system, choose **Add a certificate…**. Choose one of these places:

| Choice | Parameter | Endpoint to check |
| --- | --- | --- |
| Certificate of the administrative HTTPS listener | none | Required: the management address and port, for example `fw01.example.net:8443` |
| Certificate of the authentication portal and the IKE SAML port | none | Optional: the IKE SAML address and port if you use dial-up IPsec with SAML. Without it, the binding ends at *bound*. |
| SAML service-provider certificate of one SAML server entry | **entry**: the SAML server entry name | None. It signs SAML messages and is not served on a TLS listener. |
| Server certificate of one SSL/SSH inspection profile | **entry**: the profile name | Optional. Name a protected server only if it really presents this certificate. |

**Deliver**

- **Start with Import only…** on one binding. It uploads the certificate and key as a new object named after the certificate's fingerprint, imports any missing intermediate CA certificates, reads the result back and selects nothing. Nothing that the FortiGate serves changes.
- Then **Preview** and **Deliver**. Deliver the admin listener last, because it changes the connection VERNIMP uses. VERNIMP never overwrites an existing object of the same name that holds a different certificate. It stops instead.
- A served SAML port certificate proves only what is served. Whether a FortiClient SAML sign-in still works is a test a person has to make.
- Superseded certificate objects stay on the device. Automatic removal of unused imports is off by default (**Systems → More → Old certificates**). Leave it off until you have validated it on your firmware.

### Microsoft Entra Application Proxy

VERNIMP uploads the custom-domain certificate of applications published through Entra Application Proxy and reads back what Entra has configured. It signs in with a certificate whose private key never leaves VERNIMP. No client secret is used.

**What you need in Entra**

1. An app registration for VERNIMP, single tenant, with no redirect URIs.
2. The Microsoft Graph **application** permission `Application.ReadWrite.OwnedBy`, with admin consent. Grant nothing broader. `Application.ReadWrite.All` in particular can allow credential changes across the tenant.
3. The VERNIMP service principal added as an **owner** of each published application it may update. Ownership is the per-application permission. Start with one test application.

**Connect**

1. **Systems → More → Add a connection…**. Choose **Kind of system: Microsoft Entra Application Proxy**.
2. Enter the **Directory (tenant) ID** and **Application (client) ID** of the registration, for example `11111111-2222-3333-4444-555555555555`. The environment is fixed to **Production**.
3. Save. On the connection page, choose **Download certificate** and upload that public certificate to the app registration under **Certificates & secrets**.
4. Choose **Test connection**. It signs in with the current key and checks the identity reached.
5. Choose **Read what is published…**. It lists the published applications with their configured certificates. This is a read and changes nothing. Inventory never adds or removes bindings.

**Bind and deliver**

1. In **Systems**, open the page of the connection.
2. Choose **Add a certificate…**, then **Published application**, and enter the **application object id**. VERNIMP takes the external host, port 443 and the server name from Entra. Compare object IDs as well as host names, because applications can share an external host.
3. Pairing and every delivery need an administrator's approval, because this connection is production.
4. After the upload, VERNIMP probes the external host through public DNS until the new certificate is served or 15 minutes pass. If the window ends first, the binding stays **bound, not yet verified**, an alert opens and nothing is rolled back. Use **Check live** to look again.

**Things to know**

- Applications on the same external host change together. Treat every application on a shared host as affected and check each one.
- The sign-in certificate lasts one year. A warning opens 30 days before it expires. Use **Prepare a replacement…**, register the new public certificate next to the old one, then **Activate the replacement…** under approval. Remove the old certificate from the registration afterwards.
- The publishing settings come from a Microsoft Graph **beta** API. Microsoft may change it.
- Rollback works only while VERNIMP still holds the previous version and its key. A certificate uploaded by someone else cannot be restored by VERNIMP.

### Proxmox VE, Backup Server and Mail Gateway

Each connection talks directly to **one node** and manages that node's HTTPS certificate. Cluster aliases, load balancers and forwarding a write from one node to another are not supported. Make one connection per node.

**Credentials**

| Product | Default port | Value in the **API token** field | Access |
| --- | --- | --- | --- |
| Proxmox VE | 8006 | `vernimp@pve!certs=<token secret>` | Read the cluster status and node configuration (`Sys.Audit` on `/`), and replace the node certificate (`Sys.Modify` on the node's certificate path). With privilege separation, grant both the token and its user. |
| Proxmox Backup Server | 8007 | `vernimp@pbs!certs:<token secret>` | `Sys.Modify` on `/system/certificates` |
| Proxmox Mail Gateway | 8006 | `vernimp@pmg:<password>` | An account with the Administrator role that can sign in without a second factor |

Check the privilege paths in the API viewer of your release. They can differ between versions.

**Connect**

1. **Add connection**, choose **Proxmox VE**, **Proxmox Backup Server** or **Proxmox Mail Gateway**.
2. Choose the environment and enter the node's management DNS name, for example `pve01.example.net`. The port of the product, 8006 or 8007, is filled in.
3. If the certificate is not trusted, compare the fingerprint with the node's certificate view in the Proxmox web interface or its local console, confirm, and enter the credential.

**Bind and deliver**

1. On the page of the system, choose **Add a certificate…**. Enter **node** exactly as Proxmox reports it, for example `pve01`. The endpoint is the connection's address.
2. **Preview** shows the current selection and what can be recovered. If VERNIMP does not hold the current certificate's key, the delivery dialog asks you to acknowledge each affected binding. A changed selection needs a new preview.
3. Upload and the proxy reload are one step. A brief reload can leave the outcome unknown. VERNIMP then reads the configuration back before it considers another upload.

**Things to know**

- **Proxmox VE refuses delivery when the node has ACME domains configured.** Either remove them or let the node manage its own certificate. Otherwise the node's own renewal could replace VERNIMP's certificate and its key, and VERNIMP would lose its pinned connection.
- On Backup Server and Mail Gateway, deleting the certificate on the node generates a new self-signed key. Verify the new fingerprint out of band before updating the connection's pinned keys.
- On Mail Gateway, VERNIMP manages the API (web) certificate only. The SMTP certificate is separate.

### TrueNAS Community Edition and CORE

The binding changes the certificate of the TrueNAS Web UI and API together. It does not configure apps, ingress, sharing protocols or a reverse proxy in front of TrueNAS.

**Choose the right kind**

| Your system | Kind of system | API |
| --- | --- | --- |
| TrueNAS Community Edition, or SCALE 25.04 and later | **TrueNAS Community Edition / SCALE 25.04+ (JSON-RPC)** | WebSocket JSON-RPC at `/api/current` |
| TrueNAS CORE 13, or SCALE before 25.04 | **TrueNAS CORE (REST v2)** | REST at `/api/v2.0` |

VERNIMP never switches between the two on error. If you pick the wrong one, the connection fails, and you need to create a connection of the other kind.

**What you need on TrueNAS**

- A dedicated API key that can read the host ID, certificates, general settings and import jobs, import certificates, change the UI certificate and restart the Web UI. On some versions these permissions also expose certificate data or job arguments. Treat the key as access to private keys.
- No pending Web UI setting changes. A UI restart applies them.
- The current UI certificate kept on the appliance, so that rollback can re-select it.

**Connect, bind and deliver**

1. **Add connection** with the matching kind. Use the **direct** management address and HTTPS port, for example `nas01.example.net:443`, not a proxy.
2. If the certificate is not trusted, compare the fingerprint with the certificate list in the TrueNAS web interface, confirm, and enter the API key.
3. On the page of the system, choose **Add a certificate…** and choose **TrueNAS Web UI and API over HTTPS**. There are no parameters, and the endpoint comes from the connection.
4. **Preview**, then **Deliver**. Each certificate version is imported under a name derived from its fingerprint, and a matching import is reused. VERNIMP saves the UI certificate selection and restarts the Web UI only if the old certificate is still served. The restart can disconnect open Web UI sessions.

**Things to know**

- If an import job is still pending, check **Jobs** on TrueNAS and let it finish before you retry.
- If the restart result is unknown, VERNIMP reads the selection and the listener first. A read can confirm activation without another restart.
- VERNIMP never deletes certificate objects on TrueNAS. Rollback needs the previous certificate to still exist there and to be valid.

### FLYTIMP console

The binding changes the HTTPS certificate of a FLYTIMP console through its automation API. No agent is needed on the FLYTIMP server. FLYTIMP changes the certificate while it runs, so sessions and running jobs continue.

**What you need on FLYTIMP**

- FLYTIMP 0.57.0 or later with its own HTTPS listener. If a proxy serves HTTPS in front of FLYTIMP, install the certificate on the proxy instead.
- A **Console HTTPS address** in the FLYTIMP settings. The certificate must cover its host name.
- An API credential that allows exactly two actions. In FLYTIMP, open **Automation → API access & reviews → Create credential** and select only **platform-certificate:read** and **platform-certificate:write**. These actions give no access to customers. Choose the expiry, at most 366 days ahead, and copy the token. FLYTIMP shows it once.

**Connect, bind and deliver**

1. **Add connection** with **Kind of system: FLYTIMP console**. Enter the address and port of the FLYTIMP listener itself, for example `packages.example.net`. Port 8443 is filled in.
2. A new FLYTIMP serves a self-signed certificate, so it is not trusted yet. Compare the fingerprint with the certificate on the FLYTIMP server, confirm it, and enter the token. VERNIMP pins that key and follows every certificate it installs later.
3. After saving, VERNIMP leads to **Add a certificate**. The console's HTTPS certificate and a certificate that covers the address are selected already.
4. **Review**. It names the certificate FLYTIMP uses now, because VERNIMP cannot bring it back. Keep a backup of that certificate and key if you need them.
5. Confirm. FLYTIMP installs the certificate, checks it over a new connection and answers. VERNIMP then checks the listener itself.

**Things to know**

- While FLYTIMP runs an update, a restore or a storage operation, it refuses a delivery without a change. VERNIMP waits and tries again, up to 8 times.
- If FLYTIMP cannot serve the new certificate, it puts the previous one back by itself. The delivery then stops and says so. It is not repeated until you retry it.
- If FLYTIMP cannot say which certificate it uses, the delivery needs attention. Check the certificate on the FLYTIMP server before you retry.
- A lost answer never leads to a second installation. VERNIMP asks FLYTIMP for the result of the delivery by its ID.
- The token expires. Preview says when it expires before the new certificate does. **Read certificate and token expiry…** on the connection shows the date at any time. VERNIMP does not send a warning before it. To replace the token, create a new credential in FLYTIMP, use **Replace credential…** on the connection, then revoke the old one.

### Kubernetes TLS secret

VERNIMP updates `tls.crt` and `tls.key` of one named secret through the API server. It installs nothing in the cluster.

1. **Add connection** with **Kind of system: Kubernetes**. The form shows the service account to create and the commands that print the CA certificate and the token.
2. On the page of the system, choose **Add a certificate…** and enter the namespace and secret name. The form shows the role that allows exactly this secret.
3. Enter the address of the ingress or gateway under **Endpoints to check**. Without it a delivery is never shown as verified.
4. **Preview**, then **Deliver**.

VERNIMP refuses secrets that cert-manager, Argo CD, Flux, Helm or another recognised tool manages, and never overwrites a concurrent change. The role, the signs of other tools and recovery are described in [Kubernetes TLS secret](../adapters/kubernetes.md).

### Windows (IIS, RD Gateway and other roles) and Linux services

Windows and Linux hosts are reached through the VERNIMP agent. The agent polls the server over mutually authenticated TLS, so the server holds no host credential and needs no inbound access to the host. In outline:

1. Enroll the host under **Agents** and confirm its identity. A new host starts in **Inspect only**, with delivery off. Allowing delivery is a separate, approved step. It can start waiting deliveries at once, so check the host's bindings first. See [Inspect and confirm before delivery](../agents/README.md#inspect-and-confirm-before-delivery).
2. In **Systems**, open the computer and choose **Add a certificate…**. The list shows Windows or Linux services according to the host's operating system. Examples:
   - IIS: **site**, **ip**, **port**, **hostname**, and **IIS HTTPS binding mode** (`Auto`, `IP:port` or `SNI`). Check the site on its real host name, for example `portal.example.com:443` with server name `portal.example.com`.
   - Linux nginx, Apache, HAProxy or a systemd service: absolute file paths in directories the host allows, and a systemd unit from the host's local allowlist. The agent runs the service's configuration test before it reloads, and keeps the previous files if the test fails. After an inspection, the host page lists the services that use a certificate and fills in the binding for you. See [Linux services and their certificates](../agents/LINUX-SERVICES.md).
   - Under **Other systemd service (PEM files)**, [Caddy, Dovecot and Postfix](../agents/README.md#caddy-dovecot-and-postfix-on-linux) templates require an existing generic service grant and separate files. Caddy and Dovecot use direct TLS on 443 and 993 respectively. Choose **Postfix SMTP STARTTLS** for an SMTP listener on 25. The server checks its certificate without signing in or sending mail. Confirm the local test and service account first. Coverage is synthetic.
   - If [Traefik or Envoy](../agents/README.md#traefik-and-envoy-on-linux) terminates TLS, choose its **Service template** under **Other systemd service (PEM files)**. Confirm the local test and activation, separate PEM paths and dedicated service UID. Check the proxy instance's actual TLS port and the site's server name. Preview, approve and deliver, then compare **Served on the wire** with the intended version. Only a live server check can verify the binding.

The agent guide covers installation, the local allowlists, PKCS#12 passwords, role prerequisites and updates: [Windows and Linux host agents](../agents/README.md).

### MikroTik RouterOS 7

The router needs RouterOS 7.19 or later, the service `www-ssl` with a certificate, and a user in a group with the policies `read,write,ftp,api,rest-api`. The credential is `username:password`. [MikroTik RouterOS 7](../adapters/routeros.md) has the commands, the places, what to do after each refusal and what cleanup of former certificates checks.

### Other kinds

OPNsense uses an API key and secret entered as `key:secret`. Its bindings take the **uuid** of the captive portal zone, OpenVPN instance, HAProxy frontend or Caddy reverse proxy entry. Read the uuid from the OPNsense API. F5, NetScaler, PAN-OS, PacketFence, vCenter and Redfish follow the same pattern as FortiGate: a dedicated least-privilege account, a pinned first connection, one binding per profile or object, **Preview** before **Deliver**. Azure Key Vault and AWS Certificate Manager are cloud connections, like Entra. Their connection forms ask for the identifiers they need, and the credential is entered once and stored encrypted.

## Testing safely

A first delivery to any system is an acceptance test of that product version in your environment. Use this sequence:

1. **Use a staging certificate first.** Issue from a staging or test CA (see [Certificate authorities and issuance](../issuers/README.md)) on a lab or staging connection. Lab and staging writes need no production approval, but the address must be in the matching network list.
2. **Start with one binding on a non-critical place.** On a firewall, that means a certificate that is not the management listener.
3. **Use Import only where it is offered.** On appliances that keep certificate objects separate from their selection, such as FortiGate, it proves that the system accepts VERNIMP's certificate, key format and chain, and serves nothing new.
4. **Preview.** It reads the live selection and shows the plan: what will change, what can be recovered, and any acknowledgement needed. Previewing writes nothing.
5. **Deliver and read the evidence.** Open the delivery and compare the intended, configured and served fingerprints, the chain result and the name result. Only *verified* means the server saw the certificate served.
6. **Test the application.** VERNIMP checks TLS. It does not test VPN sign-in, SAML, RADIUS authentication or application behavior.
7. **Practice a rollback** while the system is still a test system, and confirm the previous certificate is served again.
8. **Move to production by approval.** Create the production connection, pair, and give a standing approval for unattended renewal only after the steps above worked.

Keep the **Roll back by itself when a delivery cannot be verified live** setting on (**Settings → Renewal policy**, on by default). It restores and re-checks the previous selection after a failed check, once the outcome of every write is known.

## Rollback and its limits

**Roll back…** on a binding restores what the newest delivery replaced and checks it live again. With automatic rollback on, this happens by itself after a failed check. A completed rollback shows as *rolled back*. VERNIMP then repeats an automatic delivery by itself with growing waits, see [Automatic retries](../RUNBOOK.md#automatic-retries-during-renewal-and-delivery). If the rollback itself fails, the delivery is parked as *needs attention* with both causes. Check the system first, because it may be serving either certificate.

Rollback is not always possible:

| Situation | What happens |
| --- | --- |
| VERNIMP did not hold the previous certificate's key (it was installed by hand or by another tool) | Systems that need the key to restore, such as Entra, Proxmox, Kubernetes, FLYTIMP, vCenter and Redfish, cannot be restored automatically. Preview says so, and some kinds ask you to acknowledge it before delivery. Keep your own backup of the certificate and key. |
| The previous certificate was removed from the system, replaced or has expired | Systems that re-select a retained object, such as FortiGate, TrueNAS, RouterOS and OPNsense, cannot restore it. VERNIMP never deletes those objects itself unless you enable retention cleanup. |
| First import into AWS Certificate Manager, first replacement on PacketFence | Cannot be undone by VERNIMP. Restore from your own backup. |
| Proxmox Backup Server or Mail Gateway without the previous key | Restore your saved certificate and key on the node. |
| Proxmox VE without the previous key | VERNIMP can restore the node's known factory certificate after you acknowledge it. Clients may need to trust that certificate separately. |
| The outcome of a write is unknown (lost reply, timeout) | Automatic rollback is held back. VERNIMP reads the system before any further write. **Retry delivery** reads first. An administrator can **Roll back** after reviewing the current selection. |
| Entra did not verify within 15 minutes | No rollback. The binding stays bound and an alert opens. |
| The binding has no endpoint | Nothing triggers a rollback, because nothing is checked. |
| A shared object or shared host | Rolling back restores the object for everything that uses it. |

Retry and redeploy never order a new certificate. **Redeploy a version…** sends an existing valid version again. Ordering a new certificate is a separate action on the certificate page. Expired versions are never delivered.

### When Retry is the wrong answer

**Retry delivery** repeats a stopped delivery to the places that are still paired. Use it after fixing access, credentials or the system itself, when the destination is still wanted.

If the delivery stopped because a binding is wrong or no longer wanted, for example an LDAPS binding that names another domain controller, Retry cannot fix it. It would stop again for the same reason, or deliver to bindings you did not mean. Remove the binding instead:

- **The delivery only planned that place and changed nothing.** Removing the last paired place retires the stopped delivery. Its job is cancelled and its record stays under **Retired deliveries**. The consumer's delivery alert closes when nothing else is unresolved.
- **The delivery had started to change that place.** Removal is refused and names the delivery. Open it in **Deliveries** and resolve it there, for example with **Roll back…**, before you remove the binding.
- **The binding is already gone.** An earlier release could leave a stopped delivery whose binding was removed and which still waits with its alert open. Retrying it does nothing useful. Retire it instead, as described below.

Then add the correct binding and deliver through it.

#### Retire a stopped delivery

Open the delivery in **Deliveries**. **Retire delivery…** appears only when the server offers it for that delivery (`actions.retire` in its view), and then takes the place of **Retry delivery**. Over the API, use `POST /api/v1/deployments/{id}/retire`.

- **Offered only when nothing is left to do.** The delivery stopped, every place it planned is removed, and it never started to change the system.
- **Offered only to whom it would work for.** A global administrator, as the route requires; no team role covers it. While a platform update or a restore holds changes, it is not offered and the reason is shown.
- **Checked again when you confirm.** VERNIMP refuses with the reason when a place is still paired, the delivery put a certificate on the system or changed a place, a step after its plan started, or an agent operation is offered, leased, has an unknown outcome or wrote. An unclear write state always blocks retirement. Resolve it in the delivery first.
- **Reads that never ran do not block.** A delivery from an earlier release can hold an agent read that its plan offered and that no agent ever picked up before the job stopped. It changed nothing and can no longer run. The audit event `deployment.retired` counts such reads as `invalidatedPlanReads`.
- **What retiring does.** The job is cancelled. The original failed state and plan stay in **Deliveries → Retired deliveries**. The API marks the attempt with `retired: true`. The consumer's delivery alert for the certificate closes when nothing else is unresolved. Nothing is sent to the system and no approval is used.
- If the outcome of the request is unknown, reload the delivery before you try again.

#### Close a delivery that was replaced or rolled back

A delivery can stop, and a later delivery then replaces it, or it is rolled back. Its job can stay open with **needs attention**, although there is nothing left to retry. While it is open, VERNIMP keeps the older versions and keys that it names.

Open the delivery and choose **Close delivery…**. It takes the place of **Retire delivery…** and uses the same request.

- **What closing does.** The open job is cancelled with the reason, for example that a later delivery replaced it. The delivery keeps its state. Nothing is sent to the system.
- **When it is refused.** Work of the delivery is still queued or running, an agent may still carry out one of its operations, a service activation is open, or the result of a change is unknown at a place that no later delivery covers. The button is missing then, and the delivery and its job say what has to happen first.
- **An unknown result stays visible.** If the last change was never confirmed, the dialog, the reason of the job and the entry `deployment.closed` in **History** say so. Versions whose result is unknown stay protected from deletion.

To remove the consumer, choose **Open system** after retiring the delivery. If **Review stopped delivery** appears, another attempt can be retired. Once all attempts are retired and no other dependencies remain, choose **Remove…** and type the name. This works for retirements recorded by 0.1.27 too. A failed or cancelled job alone does not qualify. The name becomes available again. Historical deliveries keep the original ID, name and team visibility and show the consumer as removed. They never point at a new consumer with the same name.

## Troubleshooting

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| A connection or endpoint is refused as not allowed | The address is outside the network list for the connection's environment | Ask the server administrator to add it to the right list. See [Operations](../operations/README.md). Never put a production address in a lab or staging list. |
| **How do I compare it?** shows a fingerprint you do not recognize | A proxy or load balancer in front of the device, the wrong port, or an unexpected device | Stop. Connect to the direct management listener and compare again. |
| Every delivery stops, and the certificate of the system is not trusted | The system got a certificate from another CA | Replace the CA certificate. See [Replace the CA certificate of a connection](#replace-the-ca-certificate-of-a-connection). |
| An alert says the device identity differs | The address now answers as another device, or as one another connection already reaches | Find out why before doing anything else. Nothing is written until the identity is resolved. If the device was exchanged, follow [A device was exchanged or got a new address](../RUNBOOK.md#a-device-was-exchanged-or-got-a-new-address). |
| HTTP 401 or 403 from the system | A missing or rejected credential, or missing rights | A rejected credential stops further attempts at once, so the account is not locked by retries. Fix the rights, then use **Replace credential…** if needed. |
| Bound, but not verified | The endpoint is not reachable from the server, the certificate is served by something in front of the system, the service has not reloaded yet, or public DNS is not configured for a public endpoint | Check the endpoint, the server name and the path from the VERNIMP server, then **Check live**. |
| A delivery stops waiting for a service restart decision | The restart reply was lost | Check the service on the system, then choose **Confirm the service was restarted** or **Restart again…** on the job. |
| Automatic delivery after renewal does not happen | The standing approval does not cover a new or changed binding | On the certificate page, review **Approve unattended renewal…**. |
| A Proxmox VE delivery is refused | ACME domains are configured on the node | Remove them, or leave that node to its own ACME client. |
| A stopped delivery keeps failing for a binding you no longer want | Retry repeats the same places | Remove the binding instead. See [When Retry is the wrong answer](#when-retry-is-the-wrong-answer). |
| A replaced or rolled back delivery still needs attention | Its job was never ended | Use **Close delivery…**. See [Close a delivery that was replaced or rolled back](#close-a-delivery-that-was-replaced-or-rolled-back). |
| A stopped delivery waits although its binding is gone | Left by an earlier release | Use **Retire delivery…**. See [Retire a stopped delivery](#retire-a-stopped-delivery). |
| An endpoint on an agent host is refused with `endpoint_not_allowed` | The endpoint's address is outside the network list of the host's environment. A host adopted from an unassigned network does not extend that list. | Use a binding without an endpoint, or have the address added to the right list. In an added tenant the platform administrator assigns the network for connections. See [What an adopted unassigned address allows](../agents/README.md#what-an-adopted-unassigned-address-allows). |
