# MikroTik RouterOS 7

Use this target to keep the certificates of a MikroTik router current. VERNIMP uses the REST API of the router. It installs nothing on it.

Delivery, renewal and roll back for WebFig, `api-ssl` and the SSTP server were tried on one virtual router with RouterOS 7.24.8. [API and evidence](#api-and-evidence) says what was tried there and what only against a local model of the REST API. Test a complete renewal on a router that is not critical first.

## Requirements

- RouterOS 7.19 or later. Earlier releases send an intermediate certificate only if it is marked as trusted, so clients could miss a part of the chain.
- The service `www-ssl` turned on, with a certificate selected. Without one, the router offers only connections that do not prove its identity, and VERNIMP refuses them. A certificate that the router signed itself is enough: you confirm its key once, and the first delivery replaces it.
- A network path from VERNIMP to the port of `www-ssl`, usually 443. The address must be allowed for the environment, and in tenant mode for the tenant.

If `www-ssl` has no certificate yet, create one in a terminal of the router:

```ros
/certificate/add name=webfig-local common-name=router.example.test subject-alt-name=DNS:router.example.test days-valid=365
/certificate/sign webfig-local
```

Signing takes a moment. Wait until the certificate shows a fingerprint under *System → Certificates*. Only then select it:

```ros
/ip/service/set www-ssl certificate=webfig-local disabled=no
```

## Create the user

1. Create the group. Open a terminal in WinBox or WebFig (**New Terminal**) and enter:

   ```ros
   /user/group/add name=vernimp policy=read,write,ftp,api,rest-api
   ```

2. Under *System → Users*, add a user in the group `vernimp`. Give it a long password. As the allowed address enter the address of VERNIMP, so that the router accepts this user from nowhere else.

| Policy | Why VERNIMP needs it |
| --- | --- |
| `read` | Read the version, services, certificates and the menus that can use one |
| `write` | Import a certificate and select it |
| `ftp` | Write the certificate file that the import reads |
| `api`, `rest-api` | Sign in to the REST API |

RouterOS has no smaller right for certificates alone: `write` allows other settings to be changed too. VERNIMP sends only the requests listed under [API and evidence](#api-and-evidence). Do not use the group `full`. It also allows user management and reading passwords.

## Add the system

1. [Open the connection form](../consumers/README.md#first-connection). Under **Kind of system**, choose **MikroTik RouterOS 7**. Enter the address and port of `www-ssl`.
2. VERNIMP reads the certificate by itself. If it is not trusted yet, compare its fingerprint with *System → Certificates* in WinBox, over a connection you already trust. Confirm the key only if they match. This first check sends no password.
3. Enter the credential in the form `username:password`, then save the connection. Check the system identity under **How VERNIMP reaches it**. VERNIMP records the serial number of the router, or the license ID of a virtual router. Another router at this address stops every write. After you copy a virtual router, give the copy a license ID of its own (`/system/license/generate-new-id`).

## Choose the places

Select the places below and [review the delivery](../consumers/README.md#add-a-certificate-in-one-go). For a saved place, **… → Preview a delivery…** checks what would change.

| Place | What it is | How VERNIMP checks it |
| --- | --- | --- |
| **WebFig and REST API (www-ssl)** | The web interface, and the way VERNIMP itself comes in | At the address of the connection |
| **RouterOS API over TLS (api-ssl)** | The API for management programs, usually port 8729 | At the endpoint you name |
| **Reverse proxy, default certificate** | The certificate of the service `reverse-proxy`. Rules with a certificate of their own keep it. | At the endpoint you name |
| **SSTP server (RSA key only)** | The VPN server for SSTP | At the endpoint you name |

A service that is turned off or cannot use its port is refused before anything is written. VERNIMP checks this in the preview and again right before each upload.

The SSTP server needs a certificate with an RSA key. With its default settings it cannot use an ECDSA key, and no client could connect. VERNIMP refuses such a certificate for this place. Issue a certificate with an RSA key, or leave the SSTP server out.

## What a delivery does

1. The preview reads the version, the certificates and the selected places. It changes nothing.
2. VERNIMP imports the certificate as `vernimp-` and the first 24 characters of its fingerprint, together with its key. The key is marked so that it cannot be exported from the router. Missing intermediate certificates follow as `vernimp-ca-…`. None of them is marked as trusted. If the router already holds the certificate with its key under another name, VERNIMP uses that entry.
3. It selects the certificate at the places and reads the selection back. Before each selection it compares the fingerprints. If someone put another certificate under the same name, VERNIMP stops.
4. It connects to each place and compares the certificate that is served. Only this counts as verified.

Between upload and import the certificate and its key are in a file on the router. The key in it is encrypted with a random password that VERNIMP makes for this one upload and keeps only in memory. The router deletes the file with the import. After a failed import VERNIMP deletes it. Before every upload VERNIMP also deletes files that earlier attempts left, for any certificate. If it cannot delete one, the result names it. Its own files are named `vernimp-….crt`; it touches no others.

**Roll back…** selects the certificate that was there before. If a place other than `www-ssl` had none, it has none again. A former certificate that was replaced under its old name or has expired is not selected. VERNIMP counts it as expired an hour early, because the router gives the time in its own time zone and summer time can shift it.

## Former certificates

Replaced certificates stay on the router until retention cleanup removes them. It is off by default: **Systems → More → Old certificates → Automatically remove unused imports on supported systems**. For production, each removal needs its own approval.

VERNIMP removes only a certificate that it imported itself. It has to stand on the router under its name, with its fingerprint and its private key, and be the same entry before and after the check. One that was renamed or replaced stays, and the job says so. The current one, the one that **Roll back…** needs, intermediate certificates and certificates of other origin stay. If the one for **Roll back…** has lost its private key, nothing is removed.

RouterOS does not stop anyone from removing a certificate that is still in use, so VERNIMP looks for uses first. It reads these menus and keeps the certificate if any setting in them holds its name, or a certificate setting holds its ID. A comment with the name counts too:

| Area | Menus |
| --- | --- |
| Services | `/ip/service`, `/ip/reverse-proxy`, `/ip/hotspot/profile`, `/user-manager`, `/radius`, `/certificate/scep-server` |
| VPN | `/interface/sstp-server/server`, `/interface/sstp-client`, `/interface/ovpn-server/server`, `/interface/ovpn-client`, `/ip/ipsec/identity` |
| Wi-Fi and 802.1X | `/interface/wifi` with `configuration`, `network`, `security`, `cap` and `capsman`; `/cmr/wifi`; `/caps-man` with `manager`, `security`, `configuration`, `interface` and `actual-interface-configuration`; `/interface/wireless` with `security-profiles` and `cap`; `/interface/dot1x/client` |
| Management and other | `/tr069-client`, `/openflow`, `/tool/netwatch`, `/system/keymat-provider`, `/iot/mqtt/brokers`, `/iot/lora/servers`, `/iot/wiliot/servers` |

VERNIMP reads the complete entries of these menus and stores none of them. Leave the policy `sensitive` out of its group; it is not needed.

A menu that the router does not have is skipped. If any other menu cannot be read, or its answer leaves out the certificate setting, nothing is removed, and the job names the menu. VERNIMP reads the services last, checks its own rules once more and then removes the certificate.

RouterOS has no lock. A selection made by hand in the few seconds before the removal is not noticed. From the first menu to the removal at most 5 seconds may pass; a virtual router took 2.4 seconds for the menus. If it takes longer, nothing is removed, and VERNIMP repeats the check later.

**Not checked:** scripts, the scheduler, and settings that a newer RouterOS release adds. Do not name a `vernimp-…` certificate in a script: the name changes with every renewal.

## Results and recovery

| Result | What VERNIMP does | What you do |
| --- | --- | --- |
| The answer to an import or a selection is lost | Reads the certificates and the selection, then goes on where it stopped | Nothing |
| The router is restarting or busy | Waits with increasing intervals | Nothing |
| RouterOS is too old | Stops before anything is written | Update to 7.19 or later, then retry |
| The user lacks a right | Stops | Give the group the five policies above, then retry |
| The router refuses the sign-in | Stops all deliveries of this connection | Check the password, the policy `rest-api` and the `address` of the user |
| The REST API is turned off | Stops | `/ip/service/webserver/set rest-secure=yes`, then retry |
| The service is turned off or its port is taken | Stops before anything is written | Turn it on or give it a free port, or remove the place |
| Another certificate answers at the address | Stops before anything is written | Enter the port of `www-ssl`, not the port of the reverse proxy or of a device behind the router |
| The certificate has no RSA key, but the SSTP server is selected | Stops before anything is written | Issue the certificate with an RSA key, or remove the place |
| The router refuses the import | Stops and deletes its file | Look at the topic `certificate` in the log of the router, then retry |
| The import is confirmed, but the certificate does not appear | Stops | The router probably holds another certificate with the same key. Issue the certificate with a new key, or remove the other one if nothing uses it, then retry |
| VERNIMP cannot delete its file | Stops and names the file | Delete it under **Files**, then retry |
| The selection changed after the preview | Stops and does not overwrite it | Check who changed it, then preview again |
| An old certificate is possibly still in use, or a menu cannot be read | Keeps the certificate and names the menu, and for a use also the field | Select another certificate there, take its name out, or restore the access, then retry the job |
| The check before a removal takes longer than 5 seconds | Keeps the certificate and repeats the check with increasing intervals | Nothing. If the job stops, check the load of the router and the connection, then retry |
| An old certificate was renamed or replaced on the router, or has lost its private key | Keeps it | Remove it under *System → Certificates* if nothing uses it, then retry the job |

## API and evidence

The writes below are the only ones VERNIMP can send. Everything else is refused before it leaves the server.

| Request | Purpose |
| --- | --- |
| `PUT /rest/file`, `DELETE /rest/file/<id>` | Its own files `vernimp-….crt` |
| `POST /rest/certificate/import` | Import such a file, with `trusted=no` and `no-key-export=yes` |
| `PATCH /rest/ip/service/<id>` | The setting `certificate` only |
| `POST /rest/interface/sstp-server/server/set` | The setting `certificate` only |
| `DELETE /rest/certificate/<id>` | Cleanup of its own certificates |

"Measured" means: seen on one virtual router with RouterOS 7.24.8. No physical router and no other release was tried.

| Fact | Basis |
| --- | --- |
| Connection, confirmed key, serial number, preview, import, selection for `www-ssl`, `api-ssl` and the SSTP server, unattended delivery after a renewal, roll back | Measured |
| A new selection is served at once, without a restart | Measured |
| One file with the certificate and its encrypted key is imported and then deleted by the router. RSA and ECDSA. | Measured |
| The answer to an import is one record of counts. A refused import answers without an error, all counts are 0, and the file stays. | Measured |
| A second certificate with the same key is counted, but gets no entry | Measured |
| The SSTP server does not work with an ECDSA key, but does with RSA. It then offers only a key exchange with RSA, without forward secrecy; the live check of VERNIMP accepts that. | Measured with the default ciphers |
| A stop when somebody else changed a selection, and the removal of leftover files | Measured |
| `invalid-after` is the local time of the router. `/system/clock` gives the offset. | Measured |
| RouterOS removes a certificate that is in use without a warning | Measured |
| How the router answers for a menu it does not have, and for a user without a right | Measured |
| Cleanup of former certificates: one that an SSTP client still names stays and the job names the menu, one that nothing uses is removed, and **Roll back…** works afterwards | Measured |
| Selection for the reverse proxy, lost answers, a restart during a delivery | Local model only |
| Menus that can name a certificate | Documented: every setting of the type certificate in the CLI reference. Measured for the base package: no menu is missing. Packages that were not installed there are not measured: wireless, caps-man, user-manager, iot, tr069-client, openflow, cmr. |
| The name of a selected certificate stands in the answer | Measured for `/ip/service` (`www-ssl`), `/radius`, `/ip/ipsec/identity`, the SSTP and OpenVPN clients, the OpenVPN server, the 802.1X client, Wi-Fi security, CAPsMAN and CAP, the hotspot profile and Netwatch |
| Passwords in these answers come as `*****` | Measured |
| A menu without records states its certificate setting also when nothing is selected | Measured for the base package: `none` for the SSTP server, CAP, `api-ssl` and `reverse-proxy`, `auto` for CAPsMAN. For other packages not measured. If a router leaves it out, cleanup removes nothing |
| Requests, answers and errors of the REST API, the 60 second limit, rights | Documented: manual.mikrotik.com, Developer guides → REST API; User |
| `trusted`, `no-key-export` | Documented: manual, Certificates; CLI reference `/certificate/import`; changelogs 7.15 and 7.16 |
| Services, `none`, dynamic entries of the same name, `rest-secure` | Documented: CLI reference `/ip/service`, `/ip/service/webserver` |
| Intermediate certificates are sent without being trusted | Documented: changelog 7.19 |

Not offered: certificates of single reverse proxy rules, hotspot, User Manager, OpenVPN, IPsec, CAPsMAN and Wi-Fi.
