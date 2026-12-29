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
| **Binding** | Where on that system is a certificate selected, and how do we prove it is served? | The system’s **Certificates here** section | One certificate, one place on the system (for example the admin listener, a site binding or a profile), and the endpoints to check |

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

- **A connection can exist before its first delivery.** After **Add connection**, choose the places and certificate. A system that signs in with a certificate first shows how to set up its credential.
- **A connection can be shared by several consumers.** The connection carries the credential and the trust. If you replace the API token or the pinned keys once, every consumer that uses that connection picks up the change.
- **Windows and Linux computers join through an agent.** [Install and confirm the agent](../agents/README.md#install-an-agent). The computer then appears in **Systems**.
- **Check who gets the private key.** Review each place before approval. A key made and kept on one computer stays there. For server-held keys, pairing authorizes delivery to the system. See [Environments and approvals](#environments-and-approvals).
- **Removing a binding stops management. The system is left unchanged.** **Remove this place…** stops delivery and live checks for that place. It does not remove the certificate from the system, does not revoke it and does not change any selection there. Removing one binding can prevent rollback of an earlier delivery that included other bindings.
- **One certificate can serve many bindings, and one consumer can hold bindings for different certificates.** A delivery of a new version covers the bindings of that certificate on one consumer together.

### Add a certificate in one go

For a new certificate start at **Certificates → Add a certificate…**. For one you already issued, open it and choose **Add to a system…**. The setup guide opens the same system list in **First delivery**.

1. Choose a system. If it is missing, choose **Add a system** and [check the connection](#first-connection). Windows and Linux computers appear after agent enrollment.
2. Select the places that should receive the certificate. If VERNIMP cannot read the system, check the reason before entering a place yourself.
3. Check the selected certificate. If none fits, review the suggested names, issuer and proof. Correct any name no provider can validate.
4. Choose **Review**. Check what will be ordered, where the certificate goes, any restart, the checks and the approvals. The connection or a password may already be saved. Delivery has not started.
5. For production, review **Renew and install by itself** when offered. Clear it if each new version should wait for approval.
6. Choose **Deliver** for an existing version or **Order and deliver** for a new one. If you need an administrator, choose **Start and wait for approval** and share the page address with them.
7. Follow the order, installation and live check. To return later, open **Certificates → Add a certificate… → Not finished**.

If a step stops, the page shows the cause and the action that solves it, and goes on from there. After the approval it goes on by itself, with the rights you have at that time. **Stop following this** ends only the guided run. The certificate, its bindings and running work stay.

### Add a certificate to a consumer

Under **Systems**, open the system. Choose **Add a certificate…** for its first place or **Certificates here → Add another place…** for the next one. **More → Add a certificate here…** also opens the list. If the service is missing, look under **The place is not listed**. Team managers see only their team’s certificates. [Review the places and confirm delivery](#add-a-certificate-in-one-go).

What else a place needs stands under its row once you tick it: the password of a PKCS#12 file, a choice such as the kind of controller, or the commands that allow VERNIMP to change it. The password is stored encrypted when you choose **Review**.

Windows destinations come from the latest host inspection. Services the inspection found missing are not listed. If a service says **not confirmed**, run **Inspect now** before selecting it.

For a certificate and private key without a service change, choose [Windows Certificate Store](../agents/README.md#windows-certificate-store). It installs and reads back, selects nothing for a service, needs no endpoint and ends at **Bound**, never at verified.

For **Active Directory LDAPS**, the domain controller name is taken from the enrolled host of the consumer and cannot be typed. A domain controller can only receive its own LDAPS certificate, and the certificate must contain that exact DNS name. VERNIMP checks this when you pair and again before every delivery, ahead of the import that sends the private key. A binding stored by an earlier release with another domain controller shows the problem on the consumer, and its deliveries stop before anything reaches the host. VERNIMP does not change or remove such a binding. Remove it and add LDAPS on the consumer of the intended domain controller. See [Active Directory LDAPS](../agents/README.md#active-directory-ldaps) for the name rules and what the inspection reports.

VERNIMP renews LDAPS only from the one certificate selected in `NTDS\My`. Before the first delivery, and after a delivery or first setup stopped for a reason a first setup addresses (for example `binding_ldaps_store_empty`), the LDAPS binding shows **LDAPS first setup** with **Check LDAPS setup…** for a global administrator. A first setup adopts what port 636 already serves, or activates one version, once, under its own single-use approval. Worker 1.1.34 and later can select the current certificate with the existing LDAPS delivery permission. First activation and earlier agents require separate local consent. Unlike a delivery, a first setup has no rollback. See [Set up LDAPS on a domain controller for the first time](../RUNBOOK.md#set-up-ldaps-on-a-domain-controller-for-the-first-time).

### Rename, remove or pause a consumer

Open the system in **Systems**. Choose the smallest change that fits.

| You want to | Use | What changes |
| --- | --- | --- |
| Rename the system | **More → Rename…** | An administrator can change the name. Consumer names must be unique within the tenant. For an enrolled computer, only the display name changes. History records the previous name. |
| Stop automatic delivery temporarily | **More → Pause deliveries** | New versions wait. Current certificates stay in use. A failed or unverified place can still need attention. Use **Resume deliveries** to start again. |
| Stop managing one place | **… → Remove this place…** beside that place | Delivery and live checks stop for that place. Check the [rollback limits](#rollback-and-its-limits) first. |
| Remove the whole system | **Settings and removal → Remove this system…** | The dialog checks dependencies before it offers **Remove system**. |

**Removing the whole system ends the agent’s access or deletes the connection and its stored credential.** It also removes the listed places and delivery settings. Installed certificates and history remain. Uninstall the agent separately if needed.

1. As an administrator, review the list of dependencies. Follow each link to resolve outstanding work. If the system still needs delivery, close the dialog.
2. Check exactly what will be removed. A stopped delivery that changed nothing can be closed during removal.
3. Type the system name to confirm.
4. Choose **Remove system**. If removal stops partway through, [check what remains](../RUNBOOK.md#remove-a-consumer-and-keep-its-delivery-history) before continuing.
5. Check renewal approvals for any certificate also used elsewhere.

The console's own consumer, under **Settings → Console address**, can be neither renamed nor removed.

## Trusting the management interface

Before VERNIMP sends a credential to an appliance, it has to know that it is talking to the right device. Every connection with a management address must have at least one of the following:

- **Public key pins.** Each pin is the SHA-256 of a public key (SPKI), 64 hexadecimal characters. A connection accepts at most 8. A new certificate that keeps the same key still matches.
- **Trusted CA certificates.** These are PEM certificates of a CA that signs the management certificate.

With both, either one is enough.

### First connection

1. For a first system, open **Systems → Add a certificate… → Add a system**. If you already have systems, **Systems → More → Add a connection…** also opens the connection form. Choose **Kind of system** and check **Environment**.
2. Enter the **Address**. `fw01.example.net`, `fw01.example.net:8443` and a URL copied from the browser all work. The usual port of the kind is filled in. **Change port** corrects it.
3. VERNIMP reads the certificate of that address by itself. It sends no credential and saves nothing. If the chain is trusted and the name matches, there is nothing to confirm.
4. Otherwise the form shows the name, the issuer, the expiry and what is wrong. **How do I compare it?** shows the fingerprint (SHA-256). Compare it with the one the system shows over a connection you already trust, such as its local console. Stop if they differ. If they match, select **This is `address`. Trust this key.**
5. Enter the credential. **How do I get it?** lists the steps on the system. VERNIMP stores credentials encrypted and sends them only after it trusts the certificate.
6. Choose **Add this system** in the guided flow or **Add connection** in the separate form. Check the system name before selecting a place. For a certificate credential, finish sign-in on the connection page first.

VERNIMP pins the public key it has read, also when its chain is trusted. If the system later uses another key, replace the pin on the connection.

Kubernetes is different: it asks for the CA certificate of the cluster and offers no pin, because a cluster replaces the certificate and key of its API server itself.

If you already hold the pins or the issuing CA, or the system does not answer yet, choose **Enter pins or CA manually** beside **Read again**. A changed address, port, kind or environment drops the confirmation, and VERNIMP reads the certificate again.

### Device identity

At first contact VERNIMP records what the device reports about itself, for example a serial number, a host ID or a node name, depending on the product. Every later call is checked against it before anything is written. If the address answers as a different device, or as a device that another connection already reaches, nothing is written and an alert opens. A device identity is evidence inside a trusted connection. For some products (for example Proxmox node names) it is not a hardware-unique value.

### When the management certificate itself changes

Some bindings change the certificate that VERNIMP uses to manage the system: a FortiGate admin listener, the web interface of a MikroTik router, the Proxmox or TrueNAS web interface, a FLYTIMP or STYRIMP console, a BMC, vCenter. For these, VERNIMP adds the new key as an accepted pin before the change and removes the replaced key once it sees the new certificate served. Pins that you added for other keys stay.

If the certificate changes outside VERNIMP, verify the new fingerprint out of band and replace the pins under **How VERNIMP reaches it → More → Pinned keys… → Edit pinned keys…**. A production connection needs a single-use approval for this. Observing a new key never grants trust by itself.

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

Microsoft Entra Application Proxy, Azure Key Vault, AWS Certificate Manager and AWS Secrets Manager use fixed service addresses and the operating system's trust. You do not enter a host, port or pin for them. Their environment is fixed to **Production**.

## Environments and approvals

Every connection has an environment: **Lab**, **Staging** or **Production**. A consumer takes the environment of its connection. Certificates and certificate authorities have environments too.

| Environment | Intended for | What it means in practice |
| --- | --- | --- |
| Lab | Throw-away systems | Writes need no production approval. The address must be in the server's lab network list. |
| Staging | Test systems you care about | The default. The address must be in the staging network list. |
| Production | Real certificates or real systems | By default, nothing is ordered, delivered or changed until an administrator has named it in an approval. Administrators can allow MCP tokens to act without this step. |

**An action is a production action if any object it involves is production.** That includes the certificate, its CA, a DNS provider, the consumer and the connection. Only administrators approve, and they confirm with their password or a fresh sign-in.

| Action | Approval needed |
| --- | --- |
| Pair a certificate with a binding (the key may go there) | Single-use, in every environment including lab, because every supported target receives the private key |
| Deliver, redeploy, retry or roll back on production | Single-use for that action, or a standing approval |
| Unattended renewal and delivery | A **standing approval** for one certificate and the named bindings. Review it under **Unattended renewal** on the certificate. |
| Replace pinned keys, the CA certificate or the credential of a connection that production uses | Single-use |
| Import only, on production | Single-use |

Things worth knowing about standing approvals:

- A standing approval covers renewal, delivery and retry for one certificate to the bindings named in it. Undoing a delivery is covered by the approval that allowed it.
- **Adding a binding does not extend it.** After pairing, review the new destination under **Unattended renewal → Edit unattended renewal…**. A delivery that groups several bindings on one consumer waits until all of them are covered.
- When the next renewal or delivery will not be covered, VERNIMP raises an alert ahead of time. An unapproved production renewal stops before it orders anything.

Single-use approvals expire after one hour by default and after 24 hours at most.

## Scopes: what each object can reach

Least privilege applies at five levels. Set each one as narrowly as the job allows.

1. **Credential scope on the system.** Give each connection a dedicated account or API key limited to certificate management on that system. The recipes below name the access each product needs. Do not grant broader rights to work around a refusal. Ask why the narrower right failed.
2. **Network scope on the server.** **Settings → Server settings → Device networks** holds one address list per environment: lab, staging and production. A connection's management address, and every endpoint checked for it, must fall inside the list of its environment. Empty lists allow nothing, and there are no defaults. Some ranges are always refused, among them shared address space (100.64.0.0/10), link-local and cloud metadata addresses, and loopback outside lab. Changing these lists restarts VERNIMP for a few seconds. Single addresses can be added without a restart under **Settings → Device addresses**. See [Server settings](../RUNBOOK.md#change-server-settings).
3. **Object scope on the system.** Some bindings select an object that other things on the system also use, such as a FortiGate certificate object, a NetScaler certkey with all its virtual servers, an F5 client SSL profile, a PAN-OS TLS profile or an Entra external host shared by several applications. Changing such a binding changes everything that uses the object.
4. **Team scope in VERNIMP.** A new connection is available to no team. Under **Settings → Teams → Target connection access → Edit access…**, list the teams that may build consumers on a connection. Only global administrators manage connections.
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
| PacketFence, Proxmox Backup Server, AWS Certificate Manager, AWS Secrets Manager, Kubernetes | **Preview a delivery…** names it, and **Deliver** writes the same certificate again with its complete chain. |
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
| **From the connection** | Proxmox, TrueNAS, FLYTIMP, STYRIMP, vCenter, Redfish BMC, MikroTik WebFig | Nothing. VERNIMP checks the management address of the connection. |
| **From the system** | Entra Application Proxy (the external URL of the application), Windows LDAPS (the domain controller name, port 636) | Nothing, or only the identifying parameter |
| **Not checkable** | FortiGate SAML and inspection certificates, OPNsense OpenVPN, PacketFence RADIUS, RDS deployment roles, Linux files without a service, VPN and RADIUS servers on Linux, cloud stores without an endpoint | Optional or nothing. The binding ends at **bound, not probed (no endpoint)** and is never shown as verified. |

### Choosing a good endpoint

- **Name the address clients use, as the VERNIMP server can reach it.** An endpoint the server cannot reach fails like a wrong certificate. With automatic rollback on, it can cause a rollback.
- **Set the server name when one listener serves several names.** IIS with SNI, reverse proxies and gateways choose the certificate by name. Check `portal.example.com` on 443 with server name `portal.example.com`, not the bare IP.
- **Distinguish the management address from the served address.** A FortiGate can serve its admin interface on `fw01.example.net:8443` and its IKE SAML port on another address and port. Each binding checks its own place.
- **Do not check through a proxy or load balancer by accident.** If preview or the check reports a different certificate than the system has selected, look for a proxy, a load balancer or a pending service restart in front of the listener.
- **Public endpoints are checked against public DNS only.** Entra Application Proxy, Azure Key Vault, AWS Certificate Manager and AWS Secrets Manager bindings are probed through the resolvers configured for public endpoints on the server. Answers that are private, loopback or otherwise disallowed are refused. VERNIMP does not fall back to local DNS. **If no public resolvers are configured, these checks cannot pass.** A record that exists only on your internal DNS does not change the result.

You can change a binding's endpoints after pairing. The change writes nothing to the system and needs no approval. If an endpoint is an IP address that the certificate does not contain, the check asks for a name instead: the first name you entered for the certificate, or for an older binding the first name of its certificate. The binding shows this name after the address. A name you entered stays through renewals and a change of the certificate. A certificate that does not cover this name, or another certificate at the address, still opens the alert. With a wildcard only, the served certificate is compared with the wildcard. **Check live** on a binding repeats only the TLS check. It never writes, issues or rolls back.

## Supported systems

The table lists every kind of system in the current release, as the console names it under **Kind of system**. "Where on the system" is the choice offered under **Where on the system** when you add a binding.

The last column says how far each kind has been exercised against the real product. **Simulated** means VERNIMP's own test suite exercises the adapter against a local model of the vendor API. That proves VERNIMP behaves correctly against that model. It does not prove the vendor behaves the same way on your version, edition or permission set. An entry covers only the operations and editions that it names. A live check that saw the new certificate says nothing about signing in to the service. No kind of system has been tested across all versions or hardware models. Treat your first delivery to any system as an acceptance test (see [Testing safely](#testing-safely)).

| Kind of system | Where on the system | Endpoint check | Undo notes | Exercised against the real product |
| --- | --- | --- | --- | --- |
| FortiGate (FortiOS REST API) | Administrative HTTPS listener · authentication portal and IKE SAML port · SAML service-provider certificate of one SAML entry · server certificate of one SSL/SSH inspection profile | Endpoints you name. SAML and inspection usually have none. | Re-selects the previous certificate object, which stays on the device | One real device with FortiOS 8.0.3: import and selection for all four places. The administrative listener and the authentication portal then served the new certificate with a trusted chain. Both listeners later served a replacement as well. SAML and inspection were read back from the configuration only. Not confirmed: unattended renewal, rollback on a real device and signing in through SAML after a change. |
| Microsoft Entra Application Proxy | Published application | The application's external URL, via public DNS. Up to 15 minutes for propagation. | Only if VERNIMP still holds the previous version and its key | One tenant (Microsoft Graph beta): upload, selection and thumbprint read-back for several applications, most of them also seen live. Rollback tested with a simulator. |
| Host agent: Windows Certificate Store | Local Computer → Personal with the private key | Agent read-back only, ends at Bound | Previous versions remain in the store | Simulated only |
| Host agent: Windows | RD Gateway listener · IIS HTTPS site binding · RDP-TCP listener · Active Directory LDAPS · WinRM HTTPS listener · RRAS SSTP VPN · Remote Desktop deployment role · HTTP.sys registration of another application · SQL Server instance · report server · IIS Management Service · AD FS farm · Web Application Proxy · network policy of Network Policy Server · mail services of Exchange | Endpoints you name. LDAPS uses the domain controller name. RDS roles may have none, network policies never have one. | The agent restores the previous binding | Lab results are from Windows Server 2025. Windows Server 2019 and 2022: not tested. Observed on real systems: RD Gateway, IIS, RDP listener, WinRM, an HTTP.sys application and network policy (PEAP only). IIS Management Service: delivery and rollback, seen live. With a key made by Windows, IIS, WinRM, HTTP.sys and network policy were also renewed once, the RDP listener got its first certificate. LDAPS: one first delivery, seen live. Exchange Server Subscription Edition on one server: receive connectors, IMAP and POP, also after interruptions. Send connectors: not confirmed. SSTP, RDS roles, SQL Server, report servers, AD FS and Web Application Proxy tested with simulators. Exchange Server 2019 and hybrid deployments not tested. |
| Host agent: Linux | PEM files · PKCS#12 file · PKCS#12 service · nginx · Apache · HAProxy · systemd service · OpenClaw Gateway | Endpoints you name. File-only kinds may have none. | The agent restores the previous file set. It keeps only the latest previous set for each path. | Debian 13 in an isolated lab: nginx with delivery and renewal. HAProxy was used there too, but the operations were not recorded. MariaDB 11.8.9 and MySQL 8.4.9 ([service `mysql`](../agents/LINUX-SERVICES.md#mysql-and-mariadb)): replacement, refused reload and recovery with the delivery code of the agent, not yet from the console through an installed agent. Other profiles: simulated only. |
| TrueNAS Community Edition / SCALE 25.04+ (JSON-RPC) | Web UI and API over HTTPS | From the connection | Re-selects the previous certificate, which must still exist on the appliance | One first delivery over the JSON-RPC API, seen live. The edition and version were not recorded. Renewal and rollback: simulated only. |
| TrueNAS CORE (REST v2) | Web UI and API over HTTPS | From the connection | As above | Simulated only |
| FLYTIMP console (0.57.0 or later) | Console HTTPS certificate | From the connection | Installs the retained previous version again. The certificate that was there before VERNIMP cannot be restored by VERNIMP. | Simulated. Delivery, renewal and rollback also ran once by hand against the FLYTIMP server code. An installed FLYTIMP service: not yet. |
| STYRIMP console (0.2.0 or later) | Console HTTPS certificate | From the connection | Installs the retained previous version again. The certificate that was there before VERNIMP cannot be restored by VERNIMP. | Delivery, renewal and rollback on one installed development build (0.2.0-dev), each seen live. A release build: not yet. |
| Kubernetes (1.28 or later) | Certificate and key in one `kubernetes.io/tls` secret | Optional: the ingress, gateway or load balancer that serves it | Writes the retained previous version again. The certificate that was there before VERNIMP cannot be restored by VERNIMP, and a secret is never deleted. | Simulated only |
| Proxmox VE | Node HTTPS certificate | From the connection | Re-uploads a retained version, or restores the node's factory certificate when it is known | Simulated only |
| Proxmox Backup Server | Node HTTPS certificate | From the connection | Without the previous key: restore your own backup of the certificate and key | Simulated only |
| Proxmox Mail Gateway | Node HTTPS (API) certificate | From the connection | As Backup Server | Simulated only |
| OPNsense | Captive Portal zone · OpenVPN server instance (read-back only) · HAProxy frontend default certificate · Caddy reverse proxy custom certificate | Endpoints you name. OpenVPN has none. | Re-selects the previous certificate | Simulated only |
| PacketFence | Shared portal, admin and API HTTPS certificate · RADIUS EAP certificate (read-back only) | Endpoints you name. RADIUS has none. | The first replacement can only be undone from your PacketFence backup | Simulated only |
| MikroTik RouterOS 7 (7.19 or later) | WebFig and REST API (www-ssl) · RouterOS API over TLS (api-ssl) · reverse proxy, default certificate · SSTP server (RSA key only) | WebFig: from the connection. The others: endpoints you name. | Re-selects the previous certificate, which stays on the router | WebFig, API and SSTP (RSA key) on one virtual router (7.24.8), with unattended delivery after a renewal and roll back. Reverse proxy simulated. No physical router. |
| Palo Alto PAN-OS | Management SSL/TLS profile · SSL/TLS service profile (GlobalProtect) · SSL Inbound Inspection rule | Endpoints you name. Inbound inspection is checked through the firewall. | Re-selects the previous certificate and commits | Simulated only |
| F5 BIG-IP | Existing client SSL profile | Endpoints you name | Re-selects the previous certificate and key | Simulated only |
| Citrix NetScaler ADC | SSL certkey (with all its virtual servers and services) | Endpoints you name | Re-selects the previous certificate | Simulated only |
| VMware vCenter | Machine SSL certificate | From the connection | No automatic rollback when VERNIMP does not hold the current certificate and key | Simulated only |
| Redfish BMC | BMC management HTTPS | From the connection | No automatic rollback when VERNIMP does not hold the current certificate and key. Some controllers activate only after a manual BMC reset. Lenovo XCC3 is refused, because it accepts only a certificate signed from a CSR it generated itself. | Simulated only |
| Azure Key Vault, also for [Application Gateway and App Service](#azure-application-gateway-and-app-service-through-azure-key-vault) | Vault certificate | Optional, public DNS | Imports the retained version again as the latest version. A first import has nothing to restore. | Simulated only |
| AWS Certificate Manager | Existing imported certificate ARN, or a name for a first import | Optional, public DNS | A first import cannot be undone | Simulated only |
| [AWS Secrets Manager](#aws-secrets-manager) | Full ARN of one existing secret | Optional, public DNS | Move AWSCURRENT back to the recorded previous version. The first value cannot be undone. | Simulated only |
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

1. [Open the connection form](#first-connection). Under **Kind of system**, choose **FortiGate (FortiOS REST API)**.
2. Choose the environment and enter the address, for example `fw01.example.net`. Add the port if your admin GUI does not listen on 443, for example `fw01.example.net:8443`.
3. If the certificate is not trusted, compare the fingerprint with the FortiGate GUI (*System → Certificates*), confirm, and enter the API token.
4. Save the connection. VERNIMP opens the list of places.

**Bind**

For a saved system, [open the list of places](#add-a-certificate-to-a-consumer). Choose the service you intend to change.

| Choice | Parameter | Endpoint to check |
| --- | --- | --- |
| Certificate of the administrative HTTPS listener | none | Required: the management address and port, for example `fw01.example.net:8443` |
| Certificate of the authentication portal and the IKE SAML port | none | Optional: the IKE SAML address and port if you use dial-up IPsec with SAML. Without it, the binding ends at *bound*. |
| SAML service-provider certificate of one SAML server entry | **entry**: the SAML server entry name | None. It signs SAML messages and is not served on a TLS listener. |
| Server certificate of one SSL/SSH inspection profile | **entry**: the profile name | Optional. Name a protected server only if it really presents this certificate. |

**Deliver**

- For a saved place, **… → Copy to the system only…** lets you test the import separately when offered. It uploads the certificate and key as a new object named after the certificate's fingerprint, imports any missing intermediate CA certificates, reads the result back and selects nothing. Nothing that the FortiGate serves changes.
- For a new place, [review and confirm the delivery](#add-a-certificate-in-one-go). For a saved place, check **… → Preview a delivery…** first. Deliver the admin listener last, because it changes the connection VERNIMP uses. VERNIMP never overwrites an existing object of the same name that holds a different certificate. It stops instead.
- A served SAML port certificate proves only what is served. Whether a FortiClient SAML sign-in still works is a test a person has to make.
- Superseded certificate objects stay on the device. Automatic removal of unused imports is off by default (**Systems → More → Old certificates**). Leave it off until you have validated it on your firmware.

### Microsoft Entra Application Proxy

VERNIMP uploads the custom-domain certificate of applications published through Entra Application Proxy and reads back what Entra has configured. It signs in with a certificate whose private key never leaves VERNIMP. No client secret is used.

**What you need in Entra**

1. An app registration for VERNIMP, single tenant, with no redirect URIs.
2. The Microsoft Graph **application** permission `Application.ReadWrite.OwnedBy`, with admin consent. Grant nothing broader. `Application.ReadWrite.All` in particular can allow credential changes across the tenant.
3. The VERNIMP service principal added as an **owner** of each published application it may update. Ownership is the per-application permission. Start with one test application.

**Connect**

1. [Open the connection form](#first-connection). Under **Kind of system**, choose **Microsoft Entra Application Proxy**.
2. Enter the **Directory (tenant) ID** and **Application (client) ID** of the registration, for example `11111111-2222-3333-4444-555555555555`. The environment is fixed to **Production**.
3. Save. On the connection page, choose **Download certificate** and upload that public certificate to the app registration under **Certificates & secrets**.
4. Choose **Test connection**. It signs in with the current key and checks the identity reached.
5. Choose **Read what is published…** and confirm **Read inventory**. It lists the published applications with their configured certificates. This is a read and changes nothing. Inventory never adds or removes bindings.

**Bind and deliver**

1. Find the intended application in **Published applications**. Compare object IDs and host names. Applications can share an external host.
2. Choose **Manage this certificate here** when offered. Check the external host, port 443 and server name from Entra.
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

1. [Open the connection form](#first-connection) and choose **Proxmox VE**, **Proxmox Backup Server** or **Proxmox Mail Gateway**.
2. Choose the environment and enter the node's management DNS name, for example `pve01.example.net`. The port of the product, 8006 or 8007, is filled in.
3. If the certificate is not trusted, compare the fingerprint with the node's certificate view in the Proxmox web interface or its local console, confirm, and enter the credential.

**Bind and deliver**

1. Save the connection and choose the place. Enter **node** exactly as Proxmox reports it, for example `pve01`. The endpoint is the connection's address.
2. Choose **Review**. Check the current selection and what can be recovered. If VERNIMP does not hold the current certificate's key, the delivery dialog asks you to acknowledge each affected binding. A changed selection needs a new preview.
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

1. [Open the connection form](#first-connection) and select the matching kind. Use the **direct** management address and HTTPS port, for example `nas01.example.net:443`, not a proxy.
2. If the certificate is not trusted, compare the fingerprint with the certificate list in the TrueNAS web interface, confirm, and enter the API key.
3. Save the connection and choose **TrueNAS Web UI and API over HTTPS**. There are no parameters, and the endpoint comes from the connection.
4. [Review and confirm delivery](#add-a-certificate-in-one-go). Each certificate version is imported under a name derived from its fingerprint, and a matching import is reused. VERNIMP saves the UI certificate selection and restarts the Web UI only if the old certificate is still served. The restart can disconnect open Web UI sessions.

**Things to know**

- If an import job is still pending, check **Jobs** on TrueNAS and let it finish before you retry.
- If the restart result is unknown, VERNIMP reads the selection and the listener first. A read can confirm activation without another restart.
- VERNIMP never deletes certificate objects on TrueNAS. Rollback needs the previous certificate to still exist there and to be valid.

### FLYTIMP console

The binding changes the HTTPS certificate of a FLYTIMP console through its automation API. No agent is needed on the FLYTIMP server. FLYTIMP changes the certificate while it runs, so sessions and running jobs continue.

[Create the credential and add FLYTIMP](../adapters/flytimp.md#create-the-credential-in-flytimp). Keep a backup of the current certificate and key before [first delivery](../adapters/flytimp.md#first-delivery). If FLYTIMP is busy, puts the previous certificate back or loses the reply, check [results and recovery](../adapters/flytimp.md#results-and-recovery) before retrying. [Replace the token before it expires](../adapters/flytimp.md#replace-the-token-before-it-expires).

### STYRIMP console

The binding changes the HTTPS certificate of a STYRIMP console through its certificate API. No agent is needed on the STYRIMP server, and sessions continue. Connect with the internal host name of the console, not its IP address.

[Create the credential and add STYRIMP](../adapters/styrimp.md#create-the-credential-in-styrimp). The certificate needs every host name of the console, the external one of Entra application proxy too.

### Kubernetes TLS secret

VERNIMP updates `tls.crt` and `tls.key` of one named secret through the API server. It installs nothing in the cluster.

[Create the service account](../adapters/kubernetes.md#create-the-service-account), [allow one secret](../adapters/kubernetes.md#allow-one-secret) and [add the target](../adapters/kubernetes.md#add-the-target). Supply a live endpoint for verification.

VERNIMP refuses secrets that cert-manager, Argo CD, Flux, Helm or another recognised tool manages, and never overwrites a concurrent change. The role, the signs of other tools and recovery are described in [Kubernetes TLS secret](../adapters/kubernetes.md).

### Windows (IIS, RD Gateway and other roles) and Linux services

Windows and Linux hosts are reached through the VERNIMP agent. The agent polls the server over mutually authenticated TLS, so the server holds no host credential and needs no inbound access to the host. In outline:

1. Enroll the host under **Systems → Agents** and confirm its identity. A new host starts in inspection mode, with delivery off. Allowing delivery is a separate, approved step. It can start waiting deliveries at once, so check the host's bindings first. See [Inspect and confirm before delivery](../agents/README.md#inspect-and-confirm-before-delivery).
2. In **Systems**, open the computer and choose **More → Add a certificate here…**. The list shows Windows or Linux services according to the host's operating system. Examples:
   - IIS: **site**, **ip**, **port**, **hostname**, and **IIS HTTPS binding mode** (`Auto`, `IP:port` or `SNI`). Check the site on its real host name, for example `portal.example.com:443` with server name `portal.example.com`.
   - Linux nginx, Apache, HAProxy or a systemd service: absolute file paths in directories the host allows, and a systemd unit from the host's local allowlist. The agent runs the service's configuration test before it reloads, and keeps the previous files if the test fails. After an inspection, the host page lists the services that use a certificate and fills in the binding for you. See [Linux services and their certificates](../agents/LINUX-SERVICES.md).
   - Under **Other systemd service (PEM files)**, [Caddy, Dovecot and Postfix](../agents/README.md#caddy-dovecot-and-postfix-on-linux) templates require an existing generic service grant and separate files. Caddy and Dovecot use direct TLS on 443 and 993 respectively. Choose **Postfix SMTP STARTTLS** for an SMTP listener on 25. The server checks its certificate without signing in or sending mail. Confirm the local test and service account first. Coverage is synthetic.
   - If [Traefik or Envoy](../agents/README.md#traefik-and-envoy-on-linux) terminates TLS, choose its **Service template** under **Other systemd service (PEM files)**. Confirm the local test and activation, separate PEM paths and dedicated service UID. Check the proxy instance's actual TLS port and the site's server name. Preview, approve and deliver, then compare **Served on the wire** with the intended version. Only a live server check can verify the binding.

The agent guide covers installation, the local allowlists, PKCS#12 passwords, role prerequisites and updates: [Windows and Linux host agents](../agents/README.md).

### MikroTik RouterOS 7

The router needs RouterOS 7.19 or later, the service `www-ssl` with a certificate, and a user in a group with the policies `read,write,ftp,api,rest-api`. The credential is `username:password`. [MikroTik RouterOS 7](../adapters/routeros.md) has the commands, the places, what to do after each refusal and what cleanup of former certificates checks.

### Azure Application Gateway and App Service through Azure Key Vault

VERNIMP delivers to a vault. Application Gateway and App Service take each new version from there by themselves, without another delivery and without access for VERNIMP to the gateway or the app. This recipe follows Microsoft's documentation. It has not been tried with VERNIMP on real Azure resources.

1. Connect the vault: **Systems → Add a system**, kind **Azure Key Vault**. VERNIMP signs in with its own app registration in Microsoft Entra ID, which needs the role **Key Vault Certificates Officer** in this vault. This recipe assumes a vault with Azure roles (RBAC), not with access policies.
2. Add the certificate with a **certificate name** in the vault and deliver it. As the endpoint, enter the public name and port that the gateway or the app serves. Without an endpoint, VERNIMP can only confirm that the vault holds the certificate. VERNIMP starts to check the endpoint after this first delivery, so go on with step 3 at once.
3. Connect the service to the vault once. It reads the vault with an identity of its own, not with the one of VERNIMP:

| | Application Gateway | App Service |
| --- | --- | --- |
| Needs | SKU v2 and a user-assigned managed identity | Plan Basic or higher |
| Read access to the vault | **Key Vault Secrets User** for the managed identity | **Key Vault Certificate User** for the App Service resource provider |
| Connect | Assign the identity to the gateway. Add the certificate as a reference to the secret identifier **without a version**, for example `https://myvault.vault.azure.net/secrets/site/`, with PowerShell, the CLI or a template. The portal cannot do this for a vault with Azure roles. Then select the certificate on the HTTPS listener. With a version in the identifier, the gateway stays on the old certificate | *Certificates → Bring your own certificates (.pfx) → Add certificate → Import from Key Vault*, then bind it to the custom domain. An uploaded file never renews by itself |
| Takes a new version | It looks every 4 hours, and after any change to the gateway | Within 24 hours. **Sync** beside the certificate starts it earlier |
| Microsoft's guide | [Key Vault certificates](https://learn.microsoft.com/en-us/azure/application-gateway/key-vault-certs) | [Certificates in App Service](https://learn.microsoft.com/en-us/azure/app-service/configure-ssl-certificate) |

4. After the next delivery, the place stays on **bound** until the endpoint serves the new certificate. VERNIMP waits up to 24 hours before it reports a problem. If App Service needs the whole day, that can be just too short: choose **Sync**, then check again.

- **Do not remove the read access.** If the gateway can no longer read the certificate, it switches the listener off.
- **A vault with a firewall:** VERNIMP must reach it over the network as well. For the gateway, allow its subnet in the vault with the service endpoint **Microsoft.KeyVault** and allow trusted Microsoft services. Or give the vault a private endpoint and link the private DNS zone `privatelink.vaultcore.azure.net` to the network of the gateway. For App Service, allow trusted Microsoft services.
- **The key must be exportable in the vault.** That is what Key Vault does with an imported certificate, unless somebody gave this vault certificate a policy that forbids it.
- **The endpoint keeps the old certificate:** check that the vault has the new version, then the role, the firewall and the binding of the service. For App Service choose **Sync**. Then check the place again in VERNIMP.
- **One vault certificate can serve several gateways and apps.** Enter an endpoint for each, so that each one is checked.

### AWS Secrets Manager

Create a dedicated secret without an initial value. Leave rotation off and give only VERNIMP permission to write versions. In **AWS Secrets Manager**, enter the commercial AWS region and account ID. Supply the access key as JSON with `access_key_id`, `secret_access_key` and, for temporary credentials, `session_token`. Use credentials for that account. Copy the full secret ARN including its six character suffix into **Secret ARN**. A name or partial ARN is insufficient. VERNIMP does not list, create or delete secrets or change their configuration.

Grant the signing identity these actions on the exact ARN. Replace the example with your ARN.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "secretsmanager:DescribeSecret",
      "secretsmanager:GetSecretValue",
      "secretsmanager:PutSecretValue",
      "secretsmanager:UpdateSecretVersionStage"
    ],
    "Resource": "arn:aws:secretsmanager:us-east-1:111122223333:secret:certificates/shop-aBc123"
  }]
}
```

[GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html) needs no IAM grant. Only for a customer managed [KMS key](https://docs.aws.amazon.com/secretsmanager/latest/userguide/security-encryption.html), allow `kms:GenerateDataKey` and `kms:Decrypt` on that key ARN and ensure its key policy permits this use.

The application reads `AWSCURRENT` and decodes `SecretString` as one JSON object. The three values are PEM strings. `tls.crt` holds the leaf alone, `ca.crt` holds the supplied chain in order, or an empty string, and `tls.key` holds the matching unencrypted PKCS#8 private key. Concatenate the leaf and chain for a server that needs a full chain. Protect read access as access to the private key. The complete JSON must fit in 65,536 bytes.

Preview the first delivery and acknowledge that it cannot be undone. Later deliveries accept only the exact format and version ID pattern VERNIMP writes. Binary values, edited JSON, extra fields and mismatched keys stop delivery. VERNIMP reserves the `VERNIMP` label for staging. It checks the staged version before moving `AWSCURRENT` from the version it read. AWS assigns `AWSCURRENT` automatically for the first value. After a lost answer VERNIMP reads the labels and reuses the same operation token. If someone moved the selection, inspect the versions in AWS before retrying.

Rollback requires the recorded version to still have `AWSPREVIOUS` and the certificate and key to be retained and usable in VERNIMP. It moves `AWSCURRENT` back without writing another copy. A successful read confirms storage only. Arrange for the application to reload the value. Add a public endpoint to check the certificate it serves.

### Other kinds

OPNsense uses an API key and secret entered as `key:secret`. Its bindings take the **uuid** of the captive portal zone, OpenVPN instance, HAProxy frontend or Caddy reverse proxy entry. Read the uuid from the OPNsense API. F5, NetScaler, PAN-OS, PacketFence, vCenter and Redfish follow the same pattern as FortiGate: a dedicated least-privilege account, a pinned first connection, one binding per profile or object, [review before delivery](#add-a-certificate-in-one-go). Azure Key Vault, AWS Certificate Manager and AWS Secrets Manager are cloud connections, like Entra. Their connection forms ask for the identifiers they need, and the credential is entered once and stored encrypted.

## Testing safely

A first delivery to any system is an acceptance test of that product version in your environment. Use this sequence:

1. **Use a staging certificate first.** Issue from a staging or test CA (see [Certificate authorities and issuance](../issuers/README.md)) on a lab or staging connection. Lab and staging writes need no production approval, but the address must be in the matching network list.
2. **Start with one binding on a non-critical place.** On a firewall, that means a certificate that is not the management listener.
3. For a saved place, use **… → Copy to the system only…** when offered. On appliances that keep certificate objects separate from their selection, such as FortiGate, it proves that the system accepts VERNIMP's certificate, key format and chain, and serves nothing new.
4. On a saved place, choose **… → Preview a delivery…** when available. It reads the live selection and shows the plan: what will change, what can be recovered, and any acknowledgement needed. Previewing writes nothing.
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
| VERNIMP did not hold the previous certificate's key (it was installed by hand or by another tool) | Systems that need the key to restore, such as Entra, Proxmox, Kubernetes, FLYTIMP, STYRIMP, vCenter and Redfish, cannot be restored automatically. Preview says so, and some kinds ask you to acknowledge it before delivery. Keep your own backup of the certificate and key. |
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
- **The delivery had started to change that place.** Removal is refused and names the delivery. Open it in **Activity → Deliveries** and resolve it there, for example with **Roll back…**, before you remove the binding.
- **The binding is already gone.** An earlier release could leave a stopped delivery whose binding was removed and which still waits with its alert open. Retrying it does nothing useful. Retire it instead, as described below.

Then add the correct binding and deliver through it.

#### Retire a stopped delivery

Open the delivery in **Activity → Deliveries**. **Retire delivery…** appears only when the server offers it for that delivery (`actions.retire` in its view), and then takes the place of **Retry delivery**. Over the API, use `POST /api/v1/deployments/{id}/retire`.

- **Offered only when nothing is left to do.** The delivery stopped, every place it planned is removed, and it never started to change the system.
- **Offered only to whom it would work for.** A global administrator, as the route requires; no team role covers it. While a platform update or a restore holds changes, it is not offered and the reason is shown.
- **Checked again when you confirm.** VERNIMP refuses with the reason when a place is still paired, the delivery put a certificate on the system or changed a place, a step after its plan started, or an agent operation is offered, leased, has an unknown outcome or wrote. An unclear write state always blocks retirement. Resolve it in the delivery first.
- **Reads that never ran do not block.** A delivery from an earlier release can hold an agent read that its plan offered and that no agent ever picked up before the job stopped. It changed nothing and can no longer run. The audit event `deployment.retired` counts such reads as `invalidatedPlanReads`.
- **What retiring does.** The job is cancelled. The original failed state and plan stay in **Activity → Deliveries → Retired deliveries**. The API marks the attempt with `retired: true`. The consumer's delivery alert for the certificate closes when nothing else is unresolved. Nothing is sent to the system and no approval is used.
- If the outcome of the request is unknown, reload the delivery before you try again.

#### Close a delivery that was replaced or rolled back

A delivery can stop, and a later delivery then replaces it, or it is rolled back. Its job can stay open with **needs attention**, although there is nothing left to retry. While it is open, VERNIMP keeps the older versions and keys that it names.

Open the delivery and choose **Close delivery…**. It takes the place of **Retire delivery…** and uses the same request.

- **What closing does.** The open job is cancelled with the reason, for example that a later delivery replaced it. The delivery keeps its state. Nothing is sent to the system.
- **When it is refused.** Work of the delivery is still queued or running, an agent may still carry out one of its operations, a service activation is open, or the result of a change is unknown at a place that no later delivery covers. The button is missing then, and the delivery and its job say what has to happen first.
- **An unknown result stays visible.** If the last change was never confirmed, the dialog, the reason of the job and the entry `deployment.closed` in **History** say so. Versions whose result is unknown stay protected from deletion.

After retiring a delivery, choose **Open system**. [Check the effects of removal](#rename-remove-or-pause-a-consumer) before deleting anything. Retirement works for attempts recorded as retired by 0.1.27 too. A failed or cancelled job alone does not qualify. Historical deliveries keep the original ID, name and team visibility. They never point at a new system with the same name.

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
| Automatic delivery after renewal does not happen | The standing approval does not cover a new or changed binding | On the certificate, open **Unattended renewal**. If only delivery needs approval, choose **Approve delivery…** and review the places. |
| A Proxmox VE delivery is refused | ACME domains are configured on the node | Remove them, or leave that node to its own ACME client. |
| A stopped delivery keeps failing for a binding you no longer want | Retry repeats the same places | Remove the binding instead. See [When Retry is the wrong answer](#when-retry-is-the-wrong-answer). |
| A replaced or rolled back delivery still needs attention | Its job was never ended | Use **Close delivery…**. See [Close a delivery that was replaced or rolled back](#close-a-delivery-that-was-replaced-or-rolled-back). |
| A stopped delivery waits although its binding is gone | Left by an earlier release | Use **Retire delivery…**. See [Retire a stopped delivery](#retire-a-stopped-delivery). |
| An endpoint on an agent host is refused with `endpoint_not_allowed` | The endpoint's address is outside the network list of the host's environment. A host adopted from an unassigned network does not extend that list. | Use a binding without an endpoint, or have the address added to the right list. In an added tenant the platform administrator assigns the network for connections. See [What an adopted unassigned address allows](../agents/README.md#what-an-adopted-unassigned-address-allows). |
