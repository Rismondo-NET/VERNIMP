# FLYTIMP console

Use this target for a FLYTIMP console that serves HTTPS itself. VERNIMP renews the certificate through the FLYTIMP automation API. It needs no agent on the FLYTIMP server and no access to customers in FLYTIMP.

## Requirements

- FLYTIMP 0.57.0 or later with its own HTTPS listener. Without one, FLYTIMP refuses the certificate. Install it on the system that serves HTTPS instead.
- A Console HTTPS address in the FLYTIMP settings. The certificate must cover its host name.
- A complete chain. VERNIMP sends the leaf and its intermediates. If a root signed the leaf directly, VERNIMP adds the root recorded for the certificate authority.

## Create the credential in FLYTIMP

1. Open **Automation → API access & reviews → Create credential**.
2. Select exactly two actions: **Read the console certificate** (`platform-certificate:read`) and **Replace the console certificate** (`platform-certificate:write`).
3. Choose the expiry, at most 366 days ahead. The default request limit is sufficient.
4. Copy the token. FLYTIMP shows it once. It begins with `pfa_`.

FLYTIMP cannot add an action to an existing credential. If one is missing, create a new credential and replace the token in VERNIMP.

## Add the target

1. In **Systems → More → Add a connection…**, choose **FLYTIMP console**. Enter the address and port of the FLYTIMP listener itself, not of a proxy.
2. VERNIMP reads the certificate by itself. A new FLYTIMP uses a self-signed certificate, so it is not trusted yet. Compare the fingerprint under **How do I compare it?** with the certificate on the FLYTIMP server over a connection you already trust. Confirm the public key only if they match. This first check sends no token.
3. Enter the token, save and test the connection. VERNIMP records the instance ID of FLYTIMP as the device identity. A different ID at this address stops every write. A FLYTIMP restored from a backup keeps its ID.
4. After saving, VERNIMP leads to **Add a certificate** with the console's HTTPS certificate selected. Choose the certificate, then **Review**. The review names the certificate FLYTIMP uses now, because it cannot be brought back.

## First delivery

**Preview** reads FLYTIMP and changes nothing. It stops with a reason if the credential lacks one of the two actions, FLYTIMP is too old, the console host name is missing or not covered, or another system answers at the address.

VERNIMP does not hold the private key of a certificate it did not issue. The review of the first delivery therefore names the present certificate, and confirming it agrees to replace exactly that one. Keep a backup of that certificate and key on the FLYTIMP server if you need them.

FLYTIMP installs the certificate in its running listener. It does not restart. Sessions, open connections and running jobs continue. The pinned key of the connection follows every certificate VERNIMP installs. **Verified** comes only from VERNIMP's own TLS check of the listener.

## Results and recovery

| Result | What VERNIMP does | What you do |
| --- | --- | --- |
| FLYTIMP is busy or installs another certificate | Waits with increasing intervals, up to 8 attempts. Nothing was changed. | Nothing. If the attempts run out, finish the work in FLYTIMP and retry. |
| The answer is lost, or VERNIMP restarts | Asks FLYTIMP for the result by the ID of the delivery. A repeat uses the same ID, so FLYTIMP installs once. | Nothing |
| The served certificate is not the one from the plan | Stops and does not overwrite it | Check who changed it, then deliver again |
| FLYTIMP put the previous certificate back | Stops and does not repeat the delivery | Check the FLYTIMP log, then retry |
| FLYTIMP cannot say which certificate it uses | Stops. Automatic rollback is held back. | Check the certificate on the FLYTIMP server, then retry |
| The certificate is refused | Stops and shows the reason FLYTIMP gives | Correct the certificate |

**Roll back…** installs the previous version again through the same API. This needs a version that VERNIMP issued or imported, with its private key, and that has not expired.

## Replace the token before it expires

Preview says when the token expires before the new certificate does. **Read certificate and token expiry…** on the connection shows the date at any time. VERNIMP sends no warning before that date.

Create a new credential in FLYTIMP with the same two actions, use **Replace credential…** on the connection, test it, then revoke the old credential in FLYTIMP.

## API and evidence

VERNIMP calls three fixed routes below `/api/automation/v1`:

| Call | Action | Purpose |
| --- | --- | --- |
| `GET /platform-certificate` | `platform-certificate:read` | Instance ID, host name, served certificate, expiry and actions of the token |
| `POST /platform-certificate/deployments` | `platform-certificate:write` | Deliver one certificate |
| `GET /platform-certificate/deployments/{id}` | `platform-certificate:read` | Result of one delivery |

Key, leaf and chain travel as a PKCS#12 file with AES-256 and SHA-256, inside the pinned TLS connection. VERNIMP creates a new password for every request. The file, the password and the token do not appear in logs, errors, the job or the audit log. The delivery ID is recorded in the job and the audit log before the first request.

The tests use a local model of this API with a real TLS listener. They cover lost requests and answers, restarts of VERNIMP, every refusal, both ways a delivery can fail, renewal and rollback. First delivery, repeat, renewal, a hard stop of FLYTIMP and rollback were also run once by hand against the FLYTIMP server code on one PC. A delivery to an installed FLYTIMP service has not been tested.
