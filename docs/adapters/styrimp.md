# STYRIMP console

Use this target for a STYRIMP console. VERNIMP renews its HTTPS certificate through the certificate API of STYRIMP. It needs no agent on the STYRIMP server and no access to customers in STYRIMP.

STYRIMP offers the same API as FLYTIMP at another address. [Results, recovery and rollback](flytimp.md#results-and-recovery) are the same. This page names what differs.

## Requirements

- STYRIMP 0.2.0 or later with its certificate service. The service is `styrimp-certificate.service` on the STYRIMP server. New installations and the update script set it up.
- The host name of the console. STYRIMP does not answer to its IP address. VERNIMP must reach the console directly, not through Entra application proxy or a load balancer.
- A certificate with **every** host name of the console. If STYRIMP has an external host name for Entra application proxy, the certificate needs that one too. The preview names a missing one.
- RSA with at least 2048 bits, P-256 or P-384.

## Create the credential in STYRIMP

1. Sign in as **Partner.Admin** and open *Settings → Certificate*.
2. Create a credential with **Read** and **Replace**. Choose the expiry, at most one year ahead.
3. Copy the token. STYRIMP shows it once. It begins with `stycert_`.

## Add the target

1. [Open the connection form](../consumers/README.md#first-connection). Under **Kind of system**, choose **STYRIMP console**. Enter the internal host name and the port, usually 443.
2. VERNIMP reads the certificate by itself. Compare the fingerprint under **How do I compare it?** with the one under *Settings → Certificate* in STYRIMP, over a connection you already trust. Confirm the public key only if they match. This first check sends no token.
3. Enter the token and save the connection. VERNIMP records the instance ID of STYRIMP as the device identity. A different ID at this address stops every write.
4. Choose **Review**. Check which certificate will be replaced before [confirming delivery](../consumers/README.md#add-a-certificate-in-one-go).

**With the self-signed certificate of a new STYRIMP, finish these steps in one go.** STYRIMP renews that certificate by itself several times a day, with a new key. If that happens before the first delivery, VERNIMP reports that the certificate is outside the approved trust. Compare and confirm the new one. This ends with the first delivery.

STYRIMP installs the certificate in its running web server and does not restart. Sessions continue. If the new certificate is not served, STYRIMP puts the previous one back.

VERNIMP cannot restore the certificate that was there before its first delivery. Keep a backup of that certificate and key if you need them.

## Replace the token before it expires

Preview says when the token expires before the new certificate does. On the system, choose **How VERNIMP reaches it → More → Read when certificate and token end…** to check the date. VERNIMP sends no warning before that date.

Create a new credential in STYRIMP, use **Replace credential…** in the same menu, test it, then revoke the old credential in STYRIMP.

## When STYRIMP moves to another server

The instance ID stays with updates and with a restore on the same server. A STYRIMP that is installed on another server has a new ID, and VERNIMP stops before it writes: the address answers as another device. Add the new installation as a new system.

## API and evidence

VERNIMP calls three fixed routes below `/api/v1`: `GET /platform-certificate`, `POST /platform-certificate/deployments` and `GET /platform-certificate/deployments/{id}`. Key, leaf and chain travel as a PKCS#12 file with AES-256 and SHA-256, inside the pinned TLS connection. The file, its password and the token do not appear in logs, errors, the job or the audit log.

The tests use a local model of this API with a real TLS listener. They cover delivery, renewal, rollback, a lost answer, the common refusals, answers of the web server without a code and the external host name. Requests built by VERNIMP were also checked once with the certificate checks of the STYRIMP source code, those of its API and those of its certificate service. On 28 December 2026 VERNIMP 0.1.52 delivered, renewed and rolled back a certificate on an installed STYRIMP development build (0.2.0-dev). Each step was confirmed by reading the certificate that STYRIMP served.
