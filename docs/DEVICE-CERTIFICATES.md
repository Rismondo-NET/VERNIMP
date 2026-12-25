# Device and user certificates through Intune

Choose **Device** for a computer or phone. For Wi-Fi, wired 802.1X or VPN access by domain account, choose **User** and [configure NPS](#user-sign-in-with-nps). The private key stays on the device.

Start with one enrolled device in a pilot group. As administrator, select the correct VERNIMP tenant. Check that the device can reach and trust the HTTPS endpoint. Use the public Microsoft cloud.

In a new profile Intune manages the common name. The subject in Intune then has to contain the ID of the VERNIMP profile once, as `OU=scp_…`. The profile page shows it with a **Copy** button, and the script for Windows enters it. A request without it is refused. If you choose **Only names on this list** instead, leave the `OU` out and allow the common names yourself. See [Names managed by Intune](RUNBOOK.md#names-managed-by-intune).

## Windows device with a VERNIMP CA

1. In **Settings → Certificate authorities**, choose an active [VERNIMP CA](issuers/README.md#vernimp-ca) for **Devices and people**. Check that it allows names without a DNS suffix.
2. In **Settings → SCEP and EST → New profile**, choose **SCEP**, the CA, **Microsoft Intune** and **Create with a script**. Leave **Names managed by Intune** selected. Allow RSA 2048 and **Client authentication**. Save. Expect **Connect to Intune**. Expand **What the script needs and changes** and check for `CN={{AAD_Device_ID}},OU=` followed by the ID of the profile.
3. Choose **Copy script** and [run it in PowerShell 7](RUNBOOK.md#devices-managed-by-intune). Verify the tenant before confirming. Expect an app registration and unassigned Windows profiles, one **Trusted certificate** per CA in the chain and one **SCEP certificate**.
4. Paste the last line into **Result of the script**. Choose **Save and check connection**. Expect **VERNIMP can sign in**. For production choose **Approve enrollment…**. Check for **Active**. Extend the grant before it expires (90 days by default). Renewal needs a valid production grant and a new Intune challenge.
5. In **Intune → Devices → Configuration**, assign all these profiles to the same pilot group. Sync the PC. In VERNIMP open the **Issued** certificate under **Enrollments**. In `certlm.msc` under **Personal → Certificates**, compare the serial number, issuer, subject, client authentication and expiry. Check that Windows has the private key.

### If a Windows CA signs instead

1. Update VERNIMP first, then the Windows agent on the CA server and every other agent for this CA. Check for **1.1.51** or later on each before syncing the PC. The VERNIMP profile can show **Needs an agent update** while requests wait.
2. Prepare the [AD CS device template and agent permissions](issuers/README.md#ad-cs-certificates-for-scep-and-est-devices). In Windows step 2 choose Microsoft AD CS, the template and a dedicated RSA [registration certificate](RUNBOOK.md#registration-certificate-for-windows-and-intune). Check the CA fingerprint. Windows requires the same issuing certificate to sign both registration and device certificates.
3. The template needs **Supply in the request** as its subject, and the CA has to keep the `OU`. If it leaves the field out, VERNIMP withholds the certificate and stops the profile. Resume at Windows step 3. Check Intune's validity and renewal threshold against the template before assignment. The script assumes one year if it cannot read the validity. Expect **Waiting for AD CS**, then **Issued** and a matching certificate on the PC.

## Android Enterprise work profile

1. Activate the **personally owned work profile** in Company Portal. Look for work apps with a briefcase badge. For an internal SCEP server, check DNS on the phone's network. **Private DNS → Automatic** can select a DNS-over-TLS resolver that returns a public address. Check that the phone gets the internal address.
2. Follow Windows steps 1–2 for a separate profile. Instead of running the Windows script, open [Set up by hand](RUNBOOK.md#devices-managed-by-intune). Connect the app, choose **Check connection** and approve production enrollment if applicable. Expect **Active**.
3. In Intune choose **Android Enterprise → Personally-Owned Work Profile**. Create **Trusted certificate** profiles for the root and any intermediates. Create a **SCEP certificate** profile of type **Device**. As **Subject name format** paste the text from the VERNIMP profile page: `CN={{AAD_Device_ID}},OU=` and the ID of this profile. Select the trusted root and paste the HTTPS **SCEP URL** into **SCEP Server URLs**. Match key usage, RSA size, SHA-2, client authentication and renewal threshold to VERNIMP's **Certificate profiles in Intune**.
4. Assign all profiles to the **same group** with identical filters. In Company Portal choose **Settings → Sync**. Look for the root under work trusted credentials. The device certificate installs silently. Personal credentials may stay empty. If available, match the work KeyChain log's thumbprint to the issued certificate. Intune's status can lag behind.

## User sign-in with NPS

Use a Windows user synchronized from Active Directory to Microsoft Entra ID. Register Network Policy Server (NPS) in the domain and check that the access point, switch or VPN gateway appears under **RADIUS Clients**.

1. **Check domain trust.** [Enterprise NTAuth](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/import-third-party-ca-to-enterprise-ntauth-store) authorizes a CA to issue sign-in certificates across the forest. First review who can request which identities from this CA. Have an authorized domain administrator verify the public CA fingerprints and [publish](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil#-dspublish) any missing certificates.

   ```powershell
   certutil -dspublish -f root.cer RootCA
   certutil -dspublish -f issuing.cer NTAuthCA
   ```

   If the root signs directly, use its public file in both commands. After replication, check the root in **Trusted Root Certification Authorities** on NPS and domain controllers and the issuer in **Enterprise NTAuth**. Confirm that NPS can fetch a current [certificate revocation list](https://learn.microsoft.com/en-us/windows-server/networking/technologies/nps/network-policy-server-certificate-revocation-list-overview) from the distribution point in each non-root certificate.
2. **Limit the VERNIMP profile.** Create a separate SCEP profile for **Microsoft Intune** and **Client authentication**. Under **Advanced**, set **User principal name domains** to the allowed suffix (for example `example.test`) and **URI prefixes** to `tag:microsoft.com,2022-09-14:sid:`. A partial SID never matches. For AD CS also set `upn_suffixes` and `uri_prefixes` in the [agent's local limits](agents/README.md#limits-for-devices). Follow [Set up by hand](RUNBOOK.md#devices-managed-by-intune). Check for **Active** after any required approval.
3. **Create the [Intune SCEP profile](https://learn.microsoft.com/en-us/intune/intune-service/protect/certificates-profile-scep) manually.** Select **User**, subject `CN={{UserPrincipalName}},OU=` followed by the ID of the VERNIMP profile, **Client Authentication**, the trusted root profile and the new SCEP URL. Match the key settings to VERNIMP. Add both subject alternative names (SANs).

   | SAN type | Enter in Intune | Expect in the certificate |
   | --- | --- | --- |
   | User principal name (UPN) | `{{UserPrincipalName}}` | The user's AD sign-in name |
   | URI | `{{OnPremisesSecurityIdentifier}}` | `tag:microsoft.com,2022-09-14:sid:` followed by the user's full AD security identifier (SID) |

   Intune adds the tag. Assign the trusted root, any intermediates and the SCEP profile to the same pilot user group. Sync and check both SANs and the private key in **Current User → Personal** (`certmgr.msc`).
4. **Configure access.** In **NPS → Policies → Network Policies**, grant access to the pilot AD group for the intended connection type. Under **Constraints → Authentication Methods** choose [Microsoft: Smart Card or other certificate (EAP-TLS)](https://learn.microsoft.com/en-us/windows-server/networking/technologies/extensible-authentication-protocol/network-access). Select the NPS [server authentication certificate](https://learn.microsoft.com/en-us/windows-server/networking/technologies/nps/nps-manage-cert-requirements). Configure the client's network profile to validate its name and trusted CA and use the user certificate. Connect as the pilot user. Expect **Access-Accept** and Security event **6272** on NPS.
5. **If the exchange stalls at the server certificate**, check for dropped fragments. In the matching policy under **Settings → RADIUS Attributes → Standard**, add [Framed-MTU](https://learn.microsoft.com/en-us/windows-server/networking/technologies/nps/nps-np-configure) at **1344 bytes or less** to fit the path. Reconnect and check for 6272.

## Where to look when it fails

1. **Intune and device.** Compare assignments, last check-in and per-device status for each profile. In Windows Event Viewer open **Microsoft → Windows → DeviceManagement-Enterprise-Diagnostics-Provider → Admin**. Event [306](https://learn.microsoft.com/en-us/troubleshoot/mem/intune/certificates/troubleshoot-scep-certificate-profile-deployment) means policy arrived. Event [39](https://learn.microsoft.com/en-us/troubleshoot/mem/intune/certificates/troubleshoot-scep-certificate-delivery) means installation succeeded. On Android check Company Portal's work profile logs for installation. Keep logs private.
2. **VERNIMP → Settings → SCEP and EST → profile → Enrollments.** Match time and name. If the request is missing, check DNS, HTTPS trust and the full URL. For **Refused**, read **Cause**. Only a real request tests Intune challenge validation. **Reporting to Intune** holds delivery while VERNIMP retries. For **Issued, not delivered**, revoke the certificate at its CA.
3. **AD CS.** In the lab Windows polled three times, a minute apart. A later sync can start another request while the CA still issues the first. Check the CA request number and device store before enrolling again. A final refusal needs fresh enrollment after the fix. For a [stopped profile](RUNBOOK.md#when-a-profile-stops-after-a-wrong-certificate), revoke the named certificates at the CA even if VERNIMP withheld them.
4. **NPS and the domain controller.** In the lab a missing SID URI with no other strong mapping produced **Access-Reject**, [NPS Security event 6273](https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/802-1x-authentication-issues-troubleshooting) with **reason 16**, and [KDC System event 39](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) on the domain controller. Reason 16 alone is inconclusive. Compare the issued UPN and SID with the AD account, correct the profile and check the replacement certificate.

## What has been tested

| Platform | Enrollment or check | CA | Evidence |
| --- | --- | --- | --- |
| Windows 11 | Intune device, earlier build | VERNIMP | tested on real systems — one PC, first certificate and report to Intune |
| Windows | Intune device, 0.1.49 | VERNIMP or AD CS | not tested — no live enrollment on this version |
| Windows | Intune device, 0.1.46–0.1.48 | AD CS | tested on real systems — **failed** on one PC, policy received, no certificate installed |
| Windows | Windows SCEP client in a lab, outside live Intune | AD CS | tested on real systems — first certificate installed with the 0.1.48 fix after the agent update |
| Android 17 | Intune device, personally owned work profile, common names from a list | VERNIMP | tested on real systems — one VM on a development build, live Intune report and matching work KeyChain thumbprint. App sign-in untested |
| Windows Server 2025 | SCEP user certificate, NPS and domain controller, EAP-TLS | VERNIMP | tested on real systems — accepted with SID URI, rejected without it. This tested sign-in separately from Intune |
| Windows | Intune user enrollment followed by NPS sign-in | VERNIMP or AD CS | not tested |
| Simulated device | Intune validation and reporting | VERNIMP or simulated AD CS | covered by automated tests — simulated Intune, including agent compatibility checks for AD CS |
| Simulated device | Names managed by Intune, with the profile ID as `OU` | VERNIMP or simulated AD CS | covered by automated tests — no real device, Intune tenant or Windows CA has seen this subject |
| Simulated device | Intune renewal | VERNIMP | covered by automated tests — a fresh challenge was required |
| All platforms | Automatic renewal through live Intune | VERNIMP or AD CS | not tested |
| Android Enterprise | Intune device, personally owned work profile | AD CS | not tested |
| Android Enterprise | Intune, fully managed, dedicated or corporate-owned work profile | VERNIMP or AD CS | not tested |
| iPhone, iPad, macOS | Intune device or user | VERNIMP or AD CS | not tested |
