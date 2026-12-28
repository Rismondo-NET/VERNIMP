# Device and user certificates through Intune

Choose **Device** for a computer or phone. For Wi-Fi, wired 802.1X or VPN access by domain account, choose **User** and [configure NPS](#user-sign-in-with-nps). The private key stays on the device.

Start with one enrolled device in a pilot group. As administrator, select the correct VERNIMP tenant. Check that the device can reach and trust the HTTPS endpoint. Use the public Microsoft cloud.

Every name that a device may request has to be on the list of the VERNIMP profile. Intune checks each request too, but VERNIMP does not leave names to Intune alone.

## Windows device with a VERNIMP CA

In **Settings → Certificate authorities**, check that the [VERNIMP CA](issuers/README.md#vernimp-ca) is active, supports **Devices and people** and allows names without a DNS suffix. For AD CS, [prepare the Windows CA first](#if-a-windows-ca-signs-instead).

### Create the SCEP profile

1. Open **Settings → SCEP and EST → New profile**.
2. Enter a **Profile name** for this pilot.
3. Set **Protocol** to **SCEP**.
4. Choose the **Issuing CA**. For a Windows CA, choose the **AD CS template** for devices here.
5. Under **Authorization of new devices**, choose **Microsoft Intune**.
6. Under **App registration in Entra ID**, leave **Create with a script** selected. You can also [connect by hand](#connect-by-hand) after creating the profile.
7. For AD CS on Windows, select the dedicated **Registration certificate**. Check the CA fingerprint.
8. Allow `Device-*` under **Common names**. To leave the common name to Intune, select **Allow any common name** instead.
9. Under **Certificate use**, select **Client authentication**.
10. For AD CS, check **Key usage** against the template.
11. Under **Device keys**, allow **RSA 2048**.
12. Choose **Create profile**. Expect **Connect to Intune**.

### Connect Windows with the script

1. Expand **What the script needs and changes**. Check for `CN=Device-{{AAD_Device_ID}}`, or `CN={{AAD_Device_ID}}` with **Allow any common name**. If the script only creates the app registration, follow **Certificate profiles in Intune** for the remaining work.
2. Choose **Copy script**.
3. [Run it in PowerShell 7](RUNBOOK.md#devices-managed-by-intune). Verify the tenant before confirming. For the Windows pilot expect an app registration and unassigned profiles, one **Trusted certificate** per CA in the chain and one **SCEP certificate**.
4. Paste the last line into **Result of the script**.
5. Choose **Save and check connection**. Expect **VERNIMP can sign in**. This checks access. Only a real request tests challenge validation.

### Approve and check enrollment

For production, choose **Approve enrollment…**. Review the duration (90 days by default), then choose **Continue to approval**. Check the named profile and CA before **Allow enrollment**. Use **Production grant → Extend…** before the grant ends. Renewal needs a valid production grant and a new Intune challenge.

1. Check for **Active** on the profile. For AD CS, check Intune’s validity and renewal threshold against the template before assignment. The script assumes one year if it cannot read the validity.
2. In *Intune → Devices → Configuration*, assign all profiles to the same pilot group.
3. Sync the PC.
4. Under **Enrollments**, find **Issued** in **Outcome**. Open the link under **Requested names**. If it is missing, [check the request](#where-to-look-when-it-fails).
5. In `certlm.msc` under *Personal → Certificates*, compare the serial number, issuer, name (`Device-` and the Entra device ID, or the ID alone with **Allow any common name**), client authentication and expiry. Check that Windows has the private key.

### If a Windows CA signs instead

1. [Update VERNIMP first](operations/README.md#platform-updates).
2. Update the Windows agent on the CA server and every other agent for this CA. Check for **1.1.51** or later on each before syncing the PC. The profile can show **Needs an agent update** while requests wait.
3. Prepare the [AD CS device template and agent permissions](issuers/README.md#ad-cs-certificates-for-scep-and-est-devices). The template needs **Supply in the request**. VERNIMP cannot verify device key attestation. If your policy requires it, use an enrollment method that verifies it. TPM key storage without attestation is unaffected.
4. Prepare a dedicated RSA [registration certificate](RUNBOOK.md#registration-certificate-for-windows-and-intune). Windows requires the same issuing certificate to sign both registration and device certificates.
5. [Create the SCEP profile](#create-the-scep-profile) with that CA. After the pilot sync, expect **Waiting for AD CS**, then **Issued** and a matching certificate on the PC.

### Connect by hand

1. On the VERNIMP profile page, expand **Microsoft Intune → Set up by hand**.
2. Follow the [app registration instructions](RUNBOOK.md#devices-managed-by-intune), including uploading the public certificate and granting consent.
3. On the profile, choose **Edit…**.
4. Select **Use an existing one**. Enter the **Directory (tenant) ID** and **Application (client) ID** from the app registration.
5. Choose **Save profile**.
6. Choose **Check connection**. Expect **VERNIMP can sign in**. For production, [approve enrollment](#approve-and-check-enrollment) before assigning profiles. Check for **Active**.

## Android Enterprise work profile

1. Activate the **personally owned work profile** in Company Portal. Look for work apps with a briefcase badge.
2. For an internal server, check on the phone that the name in the **SCEP URL** resolves to the internal address of VERNIMP. With *Private DNS → Automatic*, Android can prefer the DNS server offered by DHCP that supports DNS over TLS. If that server returns the public address, check its internal DNS records before syncing.
3. [Create a separate SCEP profile](#create-the-scep-profile).
4. [Connect by hand](#connect-by-hand). The Windows script does not create Android profiles.
5. In Intune choose *Android Enterprise → Personally-Owned Work Profile*.
6. Create **Trusted certificate** profiles for the root and any intermediates.
7. Create a **SCEP certificate** profile of type **Device**. Under **Subject name format** paste `CN=Device-{{AAD_Device_ID}}`.
8. Select the trusted root.
9. Paste the HTTPS **SCEP URL** into **SCEP Server URLs**. Match key usage, RSA size, SHA-2, client authentication and renewal threshold to VERNIMP’s **Certificate profiles in Intune**.
10. Assign all profiles to the same group with identical filters.
11. In Company Portal choose *Settings → Sync*. Look for the root under work trusted credentials. The device certificate installs silently. Personal credentials may stay empty. If available, match the work KeyChain log’s thumbprint to the issued certificate. Intune’s status can lag behind.

## User sign-in with NPS

Use a Windows user synchronized from Active Directory to Microsoft Entra ID. Register Network Policy Server (NPS) in the domain and check that the access point, switch or VPN gateway appears under **RADIUS Clients**.

1. **Check domain trust.** [Enterprise NTAuth](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/import-third-party-ca-to-enterprise-ntauth-store) authorizes a CA to issue sign-in certificates across the forest. First review who can request which identities from this CA. Have an authorized domain administrator verify the public CA fingerprints and [publish](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil#-dspublish) any missing certificates.

   ```powershell
   certutil -dspublish -f root.cer RootCA
   certutil -dspublish -f issuing.cer NTAuthCA
   ```

   If the root signs directly, use its public file in both commands. After replication, check the root in **Trusted Root Certification Authorities** on NPS and domain controllers and the issuer in **Enterprise NTAuth**. Confirm that NPS can fetch a current [certificate revocation list](https://learn.microsoft.com/en-us/windows-server/networking/technologies/nps/network-policy-server-certificate-revocation-list-overview) from the distribution point in each non-root certificate.
2. **Limit the VERNIMP profile.** [Create a separate SCEP profile](#create-the-scep-profile) for **Microsoft Intune** and **Client authentication**. Before choosing **Create profile**, under **Advanced**, set **User principal name domains** to the allowed suffix (for example `example.test`) and **URI prefixes** to `tag:microsoft.com,2022-09-14:sid:`. A partial SID never matches. For AD CS also set `upn_suffixes` and `uri_prefixes` in the [agent's local limits](agents/README.md#limits-for-devices). Then [connect by hand](#connect-by-hand).
3. **Create the [Intune SCEP profile](https://learn.microsoft.com/en-us/intune/intune-service/protect/certificates-profile-scep) manually.** Select **User**, subject `CN={{UserPrincipalName}}`, **Client Authentication**, the trusted root profile and the new SCEP URL. Match the key settings to VERNIMP. Add both subject alternative names (SANs).

   | SAN type | Enter in Intune | Expect in the certificate |
   | --- | --- | --- |
   | User principal name (UPN) | `{{UserPrincipalName}}` | The user's AD sign-in name |
   | URI | `{{OnPremisesSecurityIdentifier}}` | `tag:microsoft.com,2022-09-14:sid:` followed by the user's full AD security identifier (SID) |

   Intune adds the tag. Assign the trusted root, any intermediates and the SCEP profile to the same pilot user group. Sync and check both SANs and the private key in *Current User → Personal* (`certmgr.msc`).
4. **Configure access.** In *NPS → Policies → Network Policies*, grant access to the pilot AD group for the intended connection type. Under *Constraints → Authentication Methods* choose [Microsoft: Smart Card or other certificate (EAP-TLS)](https://learn.microsoft.com/en-us/windows-server/networking/technologies/extensible-authentication-protocol/network-access). Select the NPS [server authentication certificate](https://learn.microsoft.com/en-us/windows-server/networking/technologies/nps/nps-manage-cert-requirements). Configure the client's network profile to validate its name and trusted CA and use the user certificate. Connect as the pilot user. Expect **Access-Accept** and Security event **6272** on NPS.
5. **If the exchange stalls at the server certificate**, check for dropped fragments. In the matching policy under *Settings → RADIUS Attributes → Standard*, add [Framed-MTU](https://learn.microsoft.com/en-us/windows-server/networking/technologies/nps/nps-np-configure) at **1344 bytes or less** to fit the path. Reconnect and check for 6272.

## Where to look when it fails

1. **Intune and device.** Compare assignments, last check-in and per-device status for each profile. In Windows Event Viewer open *Microsoft → Windows → DeviceManagement-Enterprise-Diagnostics-Provider → Admin*. Event [306](https://learn.microsoft.com/en-us/troubleshoot/mem/intune/certificates/troubleshoot-scep-certificate-profile-deployment) means policy arrived. Event [39](https://learn.microsoft.com/en-us/troubleshoot/mem/intune/certificates/troubleshoot-scep-certificate-delivery) means installation succeeded. On Android check Company Portal's work profile logs for installation. Keep logs private.
2. In **Settings → SCEP and EST**, open the profile and find **Enrollments**. Match time and name. If the request is missing, check DNS, HTTPS trust and the full URL. For **Refused**, read **Cause**. Only a real request tests Intune challenge validation. **Reporting to Intune** holds delivery while VERNIMP retries. For **Issued, not delivered**, revoke the certificate at its CA.
3. **AD CS.** In the lab Windows polled three times, a minute apart. A later sync can start another request while the CA still issues the first. Check the CA request number and device store before enrolling again. A final refusal needs fresh enrollment after the fix. For a [stopped profile](RUNBOOK.md#when-a-profile-stops-after-a-wrong-certificate), revoke the named certificates at the CA even if VERNIMP withheld them.
4. **NPS and the domain controller.** In the lab a missing SID URI with no other strong mapping produced **Access-Reject**, [NPS Security event 6273](https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/802-1x-authentication-issues-troubleshooting) with **reason 16**, and [KDC System event 39](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) on the domain controller. Reason 16 alone is inconclusive. Compare the issued UPN and SID with the AD account, correct the profile and check the replacement certificate.

## What has been tested

| Platform | Enrollment or check | CA | Evidence |
| --- | --- | --- | --- |
| Windows 11 | Intune device, earlier build | VERNIMP | tested on real systems — one PC, first certificate and report to Intune |
| Windows 11 | Intune device, 0.1.49 | AD CS | tested on real systems — one PC, first certificate with the key in the TPM. Renewal not tested |
| Windows 11 | Intune device, 0.1.49 | VERNIMP | not tested on this version |
| Windows | Intune device, 0.1.46–0.1.48 | AD CS | tested on real systems — **failed** on one PC, policy received, no certificate installed |
| Windows | Windows SCEP client in a lab, outside live Intune | AD CS | tested on real systems — first certificate installed with the 0.1.48 fix after the agent update |
| Android 17 | Intune device, personally owned work profile, common names from a list | VERNIMP | tested on real systems — one VM on a development build, live Intune report and matching work KeyChain thumbprint. App sign-in untested |
| Windows Server 2025 | SCEP user certificate, NPS and domain controller, EAP-TLS | VERNIMP | tested on real systems — accepted with SID URI, rejected without it. This tested sign-in separately from Intune |
| Windows | Intune user enrollment followed by NPS sign-in | VERNIMP or AD CS | not tested |
| Simulated device | Intune validation and reporting | VERNIMP or simulated AD CS | covered by automated tests — simulated Intune, including agent compatibility checks for AD CS |
| Simulated device | Intune renewal | VERNIMP | covered by automated tests — a fresh challenge was required |
| All platforms | Automatic renewal through live Intune | VERNIMP or AD CS | not tested |
| Android Enterprise | Intune device, personally owned work profile | AD CS | not tested |
| Android Enterprise | Intune, fully managed, dedicated or corporate-owned work profile | VERNIMP or AD CS | not tested |
| iPhone, iPad, macOS | Intune device or user | VERNIMP or AD CS | not tested |
