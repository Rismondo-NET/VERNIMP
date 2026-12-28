# VERNIMP agents for Windows and Linux

The VERNIMP agent lets a VERNIMP server deliver certificates to services on Windows and Linux hosts. It asks for work over its own mutually authenticated HTTPS connection. The server never connects to it. This guide covers installing, enrolling, binding, updating and removing the agent.

Every example uses placeholder names such as `web01.example.net` and `vernimp-worker.example.net`. Replace them with your own values. Placeholders such as `HEX` stand for values that you must verify yourself first. Never paste an enrollment code into a command line.

- Back to the [VERNIMP overview](../../README.md)
- Server setup: [Installation](../installation/README.md)
- Where certificates come from: [Issuers](../issuers/README.md)
- Where certificates go: [Consumers](../consumers/README.md)
- Day-to-day work: [Operations](../operations/README.md)

## How the agent stays safe

The agent changes nothing until three separate checks have passed.

1. **The host enrolls, and an administrator confirms it.** A new host sends its public key and waits in **Systems → Agents** as pending. It receives no work and no keys until an administrator compares its name, source address, environment and full key fingerprint with the machine, then confirms it.
2. **The host starts in Inspect only.** A confirmed host may report what is installed, but it may not change anything. An administrator switches it to **Allow delivery** when it is ready.
3. **The local administrator decides the scope.** On Linux, the agent writes only to directories and controls only systemd units that a local root user has allowed. The console can see this scope but cannot change it. On Windows, the agent changes only the service bindings that you create in the console, and it refuses any binding whose current state it did not expect.

Deliveries also follow the console's approval rules. A production host, certificate or binding always needs a named approval. VERNIMP marks a binding as verified only after its own server has connected to the service and seen the new certificate served.

## Requirements

| Platform | Supported | Notes |
| --- | --- | --- |
| Windows | Windows Server 2019 or later, x64 | Setup uses Windows PowerShell 5.1 and .NET Framework 4.8. Keep script and logging policies enabled. |
| Linux | systemd hosts, amd64 or arm64 | The agent runs as a hardened systemd service. |

Install, update, check and remove the agent **inside the computer that will run it**. Ask your provider for a supported guest if a requirement is missing. Setup needs no access to the virtualization platform or its management network. Keep the provider’s security settings in place.

Before starting, have these ready:

- **Access.** Use a local administrator on Windows or root on Linux. Windows needs an approved policy that permits the supplied PowerShell scripts and Windows APIs. Linux needs a running systemd with systemctl and permission to run the hardened service and watchdog. The recommended Linux line also needs curl and sha256sum.
- **Name and network.** Know the computer’s full DNS name, for example `web01.example.net`, its direct source address and environment. Use the agent address in **Systems → Agents → Install an agent…**. The computer must resolve that name and reach it over outbound HTTPS, for example `https://vernimp-worker.example.net:9443` on TCP 9443. The console may use a different name, port and certificate. No inbound port or public DNS is required. Keep both clocks within five minutes. The agent gets updates from VERNIMP.
- **Resources.** Use the CPU architecture above. As a starting estimate for a small lab guest, budget 2 CPUs, 2 GiB of RAM and 1 GiB of free disk beyond the operating system. These are planning estimates, not measured minimums. Allow extra space for certificate copies, updates, logs and backups. Linux setup checks space for three copies of the executable. The Windows wizard checks space for the program on the Program Files drive.
- **Recovery.** Before changing an existing installation, make a protected guest backup of its configuration and persistent state. Preserve permissions and the Windows machine key store. Exclude temporary enrollment files and the Linux request code file. Restore only on the same computer, with the service stopped. Never run two copies of an identity. Check the latest contact and mode after recovery.

**Tested separately.** The installer walkthrough used Debian 13 and Ubuntu 24.04 on amd64 under systemd-nspawn. These are local systemd fixtures. Windows, ARM64 and other virtualization platforms need their own checks.

## Install an agent

1. As an administrator, open **Systems → Agents → Install an agent…**. If the agent port is off, a server administrator must enable it. Wait for the restart.
2. Choose **Windows** or **Linux**. Leave the dialog open.
3. On Windows, choose **Download for Windows** and [run the wizard](#install-with-the-wizard) on the computer. On Linux, [run the line shown](#install-with-one-line) on the computer.
4. In the console, compare the computer name and source address. For adoption, [compare the match code](#adopt-a-host). For enrollment with a code, choose **Compare and confirm…** and compare the full public key fingerprint. Use a separate trusted channel. Stop on any mismatch.
5. Confirm the match and choose **Confirm computer**. Check any requested approval. The dialog says the computer is connected after its first authenticated contact.
6. [Inspect the computer before allowing delivery](#inspect-and-confirm-before-delivery).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/install-agent-dark.png">
  <img src="../images/install-agent.png" width="700" alt="Install an agent with Windows selected, the agent address, root fingerprint and the option to switch to Linux">
</picture>

If no computer appears, open **Nothing arrives?** for the address, port and checks. If you closed the dialog, find the pending computer under **Systems → Agents**.

The Windows setup is the same file on every VERNIMP server of one release, so its SHA-256 is the one in the release record. The dialog shows it. Only the name of the file belongs to your server, for example `VERNIMP-Setup_vernimp-worker.example.net_9443_0123456789abcdef.exe`: the agent address, its port and the first 16 digits of the root SHA-256. This guide calls the file `VERNIMP-Setup.exe`. Setup asks the server in the name for the public settings: the agent address, the root certificate and its SHA-256. It uses them only if the address and the digits match the name, and shows them to you before it does anything. They contain no enrollment code, private key or permission.

Keep the name. An addition like ` (1)` or ` - Copy` does no harm. If the file has another name, setup takes the settings from a file `vernimp-setup.json` beside it. Without one it asks for the agent address and the root SHA-256, which the dialog shows.

The Linux line loads a script from the agent address and starts it only if its SHA-256 is the one that the line names. The script checks the SHA-256 of the agent in the same way before it runs it. Both digests come from the console, so the line needs no trust in the network. It belongs to one version of VERNIMP. After an update of the server, copy it again. The computer needs `curl` and `sha256sum`. Without them, use the ZIP under **Other ways** and see [Install by hand](#install-by-hand).

## Choose how a host enrolls

| Method | Where to start | Best for |
| --- | --- | --- |
| **Adoption** | No code. Leave the code blank or use `--adopt`. Open the computer in **Systems → Agents** and choose **Compare and confirm…**. | Individual hosts. On a network the server knows, the server derives the environment from the source address. From any other network the request waits as **Unknown network** and you choose the environment when you adopt it. Both follow the device addresses as they are now, also for a computer that already waits. |
| **One-use code** | **Systems → Agents → Install an agent… → Other ways → Code for one computer…** | One prepared host. The code is tied to that host name, source address and environment, and lasts ten minutes. |
| **Bulk code** | **Systems → Agents → Install an agent… → Other ways → Code for many computers…** | A fleet rollout. One code serves many hosts in one environment. |

When you create a bulk code, give it a descriptive name and choose one environment. Then choose either **Expires at a set time** or **No expiry**. A code without expiry works until you revoke it. The code value is shown once, so store it in your deployment system's secret store at once.

- When the expiry passes, the code accepts no new requests. Requests it already sent still wait for review.
- **Revoke…** stops the code and rejects its outstanding requests. Hosts that are already confirmed stay active.
- Every host enrolled with a bulk code still waits in **Systems → Agents** until an administrator confirms its key.

Under **Systems → Agents → Codes for many computers**, choose **Manage…**. Expand the count under **Devices** to see the computers that used it. Follow the host link to review the request or the current identity. The list distinguishes an expired request from an expired identity. A host paused after a restore requires review before it can resume. **Uses** counts accepted submissions, including requests that were later rejected. Codes with the same name have separate device lists.

**Delete…** immediately invalidates the code and rejects pending requests, including those for an expired code. Confirmed hosts remain enrolled, and a host that used the code still shows its name. The code itself is gone for good. **Activity → History** keeps the record of the deletion. To remove an individual host's access, revoke the host separately.

Over the API, `POST /api/v1/hosts/enrollment-codes` takes `name`, `environment` and an optional RFC 3339 `expiresAt`. Leave out `expiresAt` for a code that is valid until it is revoked. Administrators can list the codes with `GET /api/v1/hosts/enrollment-codes`. Use `DELETE /api/v1/hosts/enrollment-codes/{id}` for revocation or `DELETE /api/v1/hosts/enrollment-codes/{id}/record` for permanent deletion. A host that used a deleted code still names it as `bulkCodeName`.

Your server administrator can turn adoption off. In that case every host needs a one-use or bulk code.

### Adopt a host

When the computer asks to join, check **Confirm the computer** in the open dialog. If you closed it, choose **Compare and confirm…** on the pending computer under **Systems → Agents**. Check the host name, source address, environment and **match code**. The code shows the first 16 characters of the public key fingerprint in four groups, for example `44C8 50E9 EBF6 A393`. The Windows wizard and `vernimp-agent enroll` show the same code. Compare the name, address and match code with the computer, tick the confirmation and choose **Confirm computer**. You do not type the fingerprint. The full fingerprint is under **Full key fingerprint**, and the console submits the exact key it shows. If the computer sent a new request in the meantime, adoption is refused and you review the new request.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/confirm-computer-dark.png">
  <img src="../images/confirm-computer.png" width="700" alt="Pending request from web01.example.test with its source address and four groups to compare before confirming">
</picture>

While the computer waits, its environment follows **Settings → Device addresses**. Add its network there and the open dialog shows the environment within seconds. An address in the lists of several environments is refused until only one of them has it. The confirmation checks the list again.

A request from a source address that belongs to no configured environment shows **Unknown network** in **Systems → Agents**. Compare the name, the address and the match code with the computer, then choose its environment in the dialog. Adopting it always needs a single-use approval that names the host and the chosen environment, also for lab and staging. Production needs a production approval. The server limits outstanding unassigned requests to 64, and to 4 per address. To refuse them, turn off **Computers outside known networks** under **Settings → Server settings → Computer enrollment**. Requests from configured networks are not affected.

#### What an adopted unassigned address allows

- **Only the network membership is replaced.** After adoption this host, from exactly this one address, may use the worker channel. Another address of the same network, or another host, gains nothing. Your network settings do not change.
- **Every other address rule of the environment still applies**: blocked ranges such as shared address space, link-local and metadata addresses, loopback only for lab, and no public addresses for lab.
- **It grants no outbound checks.** The server's live checks of endpoints still follow the environment's network list. An endpoint at this address is refused with `endpoint_not_allowed` when you add or change it, and nothing is written to the host. Use a binding without an endpoint, such as the [Windows Certificate Store](#windows-certificate-store), or ask the server administrator to add the address to the network list of the host's environment.
- **A configured network always decides.** If the host's own environment later lists the address, that list applies. If another environment lists it, the host is refused from that address. Enroll it again for that environment.

Adopted computers start with **Inspect only** under **May do**. They receive no keys until you allow delivery, which is a separate action with its own approval.

Setup on the computer only sends a request. It cannot approve anything. Every decision is made in the console, and an approval names the host it covers. LDAP administrators enter their password for each approval so VERNIMP can check the current role. Local and Microsoft administrators confirm with their password or Microsoft sign-in, or reuse an eligible [recent confirmation](../RUNBOOK.md#confirming-an-approval).

A local administrator can instead tick **Host adoption and confirmation** under **Session approval options (administrators only)** when signing in. In that session, a single-use approval to adopt or confirm one named host is confirmed with the sign-in.

- It is a separate choice. **Certificate orders and platform updates**, and sessions started before this release, never include it.
- It never covers allowing delivery, pairing or delivering.
- It ends with the session, and when the account's role, status or credentials change.

## Windows

### Install with the wizard

Setup checks the Windows PowerShell script policy for the LocalSystem service before sending a request. **Restricted** and **AllSigned** prevent installation. A policy set only for the person or process running setup does not apply to the service. Setup does not change policy.

1. In PowerShell, use `Get-FileHash` on the downloaded setup. Compare all 64 SHA-256 digits with **Other ways → Setup program (.exe)**. Stop on any difference. Open the checked file and approve elevation. Its name says which server it asks, so keep it. If the address of your server is too long for a file name, the file is called `VERNIMP-Setup-Manual.exe`: the dialog then shows the address and the root SHA-256 to copy. Setup asks for both before it looks at the computer, and so does every setup whose name does not say its server. Setup has no publisher signature. Follow your organization’s policy if Windows warns about an unknown publisher. If Windows says **Access is denied**, see [Microsoft Defender blocks the setup or the agent](#microsoft-defender-blocks-the-setup-or-the-agent).
2. Compare **Address** and **Root certificate SHA-256** with **Systems → Agents → Install an agent…** in your trusted console. Tick **Both values match the ones in VERNIMP** only if they do. The box starts empty, and nothing can be sent before. If setup cannot reach the server, it names the address and offers **Try again**. Nothing has changed on the computer then.
3. Check the proposed DNS name.
   - Without a code, choose **Ask to join**. Setup sends the request, installs the Windows service and shows **Waiting for approval** with the match code. You can close setup at once. If you leave it open, it goes on by itself after the confirmation. The service finishes in the background after you confirm the computer in **Systems → Agents**. If the wizard says the request **may have been sent**, check **Systems → Agents**. Confirm only a match. If it is missing, check the connection and reopen setup. Choose **Connect again** only if offered. If the service could not be installed, choose **Install service** to try again; setup never sends a second request.
   - To use a code, open **Enrollment code and certificate requests**, enter a one-use or bulk code and choose **Connect with code**.
4. In the console, the open dialog shows the computer. Otherwise open the computer under **Systems → Agents** and choose **Compare and confirm…**. For adoption, compare the host name, source address and match code. For a code, compare the full public key fingerprint. Confirm only a match, and reject anything you did not expect.
5. With a code, return to the wizard to finish installing the Windows service. Wait for the first contact in **Systems → Agents**.

On a computer that already had an agent, setup first says what it found and changes nothing before your choice:

| Setup shows | When | What it does |
| --- | --- | --- |
| **Install the agent again** | The agent was uninstalled and its server still accepts this computer. | Installs the service with the kept identity. Nothing has to be confirmed again. |
| **The agent trusts another root certificate** | Setup and the agent trust different roots. | If this is the same server or customer, leave the agent running and connected. It takes the new root by itself, at the earliest one hour after the server started. Run setup again later. If the service isn't installed yet, the page explains how to finish or cancel a pending request. To change servers, choose [**Review removal**](#windows-remove-the-agent-completely). |
| **Connect this computer again?** | The server does not accept this computer now: it was removed there, its request was rejected or expired, or its customer is suspended. | Names every change that the agent left unfinished. After **Connect again** it [sets the former agent aside](#windows-the-former-agent-after-connect-again), and the computer connects like a new one. |

Certificates in use stay in every case. If the customer of the computer is only suspended, choose **Cancel**. A running agent continues by itself when the customer is active again. If its service is stopped, start **VERNIMP Agent** in Windows Services. If the service is missing, run setup again then, unless the page says that setup can't install it again. If it is disabled, for example after an uninstall that was cut off, a setup of the same version does not start it: set **VERNIMP Agent** to **Automatic** in Windows Services and start it. The page says which of these applies.

The service is named `VERNIMPAgent` and runs as LocalSystem. The tray icon starts at each Windows sign-in and shows the connection, mode and last contact.

Select the tray icon to open the agent window with the pages **Status**, **Certificates** and **Requests**. **Status** names the current state first, says what still works and what helps, and lists the server, the console address, the last contact, the version and how updates start. The menu of the tray icon shows the state without opening anything. Light, dark and high contrast colors and the size of text follow the Windows settings. With the keyboard, use the arrow keys, **Home** and **End** to change the page, **Tab** to reach the lists and buttons, **Enter** to choose a button and **Esc** to close the window. The agent service keeps running when you close it.

After the service is installed, interactive setup tries once to start the tray as the signed-in user, without administrator rights. The last page says what happened. If setup could not confirm the start, it shows a command to run with **Windows+R**. Otherwise the tray starts at the next Windows sign-in. Silent setup never starts the tray.

### Silent installation on Windows

For many computers, distribute the downloaded `VERNIMP-Setup.exe` with Intune, Configuration Manager, a startup script or Ansible and run it elevated. **Many computers** in the dialog shows the complete line for your server, with the name of your file. The examples here name the server with `/SERVER`, so they work with any file name. The switches are case-sensitive. `HEX` stands for the 64 hexadecimal digits of the root SHA-256. It is always needed and decides which server setup trusts.

For adoption, leave out `/CODEFILE`. From an address in one configured environment the environment is derived. If enrollment outside known networks is allowed, an address in no environment appears as **Unknown network** under **Systems → Agents**. The root fingerprint identifies the server and is public.

```text
VERNIMP-Setup.exe /S /SERVER=https://vernimp-worker.example.net:9443 /ROOTSHA256=HEX
```

For code enrollment, pass only the path to the protected file. A code in a command line could be recorded in shell history and deployment logs. If you are installing by hand, open the wizard and enter the code directly. This silent example also sets the host name explicitly.

```text
VERNIMP-Setup.exe /S /SERVER=https://vernimp-worker.example.net:9443 /ROOTSHA256=HEX /HOSTNAME=web01.example.net /CODEFILE="C:\VernimpDeploy\enrollment.txt"
```

Leave out `/HOSTNAME` to use the computer's DNS name. Setup accepts each switch once and refuses anything else.

You can leave out `/SERVER` if the file keeps the name that it was downloaded with.

The code file must be a regular local file that holds only the code. Only SYSTEM, Administrators and the account running setup may own it or have access to it. Setup refuses the file otherwise. One way to prepare such a folder:

```powershell
New-Item -ItemType Directory -Path C:\VernimpDeploy | Out-Null
icacls C:\VernimpDeploy /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
```

Have your deployment system write the code into `C:\VernimpDeploy\enrollment.txt`, and delete the file after setup. Keep the code off command lines, out of environment variables, transcripts and logs, and out of the ZIP.

Silent setup installs and starts the service while the host waits for review. It does not start the tray, which starts at the next Windows sign-in. An administrator must still confirm each host. To read the fingerprint on the machine, open the installer interactively on that host.

| Exit code | Meaning | What to do |
| --- | --- | --- |
| 0 | Request accepted, service installed | Review the host in **Systems → Agents**. |
| 1 | Unexpected failure | Check the host and **Systems → Agents** before you retry. |
| 10 | Invalid command line | Check the switches. Nothing was changed. |
| 11 | Requirements not met | Check x64, elevation, Windows PowerShell 5.1, .NET Framework 4.8 and local policy. |
| 12 | Setup does not know its server, or the server does not know the root | Keep the name of the downloaded file or pass `/SERVER`. If the name is right, download the setup again. A damaged name or a damaged `vernimp-setup.json` also ends with 12. |
| 13 | Root SHA-256 missing, or not the root of this server | Compare all 64 digits with **Systems → Agents → Install an agent…**. |
| 14 | Code file refused | Check the file's path, owner and access list. |
| 15 | No usable DNS name | Pass `/HOSTNAME`. |
| 16 | An agent, worker task or agent state already exists, trusts another root certificate than this setup, or its server no longer accepts it | Check the existing installation and **Systems → Agents** first. To update an agent or to connect the computer anew, open setup interactively. It says so if the root is another one, and [what to do then](#install-with-the-wizard). An empty folder `C:\ProgramData\VERNIMP-Worker` does not count as an agent. |
| 17 | The server could not be reached for its settings, also when they are in a file beside the setup | Check that the computer reaches the agent address and port, then run setup again. |
| 20 | Request not sent | Check connectivity and trust. Local setup state was removed. |
| 21 | Request refused | Check the enrollment method and the [source address](../RUNBOOK.md#the-host-does-not-appear-after-setup). Local setup state was removed. |
| 22 | Service not installed, request may have been accepted | Open setup interactively on the host to finish. It names what Windows said. A possible cause is a [block by Microsoft Defender](#microsoft-defender-blocks-the-setup-or-the-agent). Do not enroll again. |
| 23 | Outcome unknown | The service checks its saved receipt. It cannot create a missing request. Check **Systems → Agents**. If the computer is missing, check the connection and reopen setup. Choose **Connect again** only if offered. Do not reuse the code. |

If the agent was uninstalled before and its server still accepts the computer, silent setup installs it again with the kept identity and ends with 0.

Silent setup checks for an existing service or task before cleanup. After it verifies the server, root and computer name, a fresh install can clear an empty agent folder and an unused `.removing` folder containing only empty locks. This can leave the maintenance lock in Program Files, even if the installer subsequently refuses the code file (14). An active lock or other records in the unfinished removal block fresh installation (16). Open setup interactively to review them.

### Microsoft Defender blocks the setup or the agent

Windows then says **Access is denied** or that an administrator blocked the program. Defender is one possible cause, and the event log below shows whether it was. The setup and `vernimp-agent.exe` have no publisher signature and are not widely known. Two attack surface reduction rules of Microsoft Defender can block such programs:

| Rule | ID |
| --- | --- |
| Block executable files from running unless they meet a prevalence, age, or trusted list criterion | `01443614-cd74-433a-b99e-2ecdc07bfc25` |
| Use advanced protection against ransomware | `c1db55ab-c21a-4637-bb3f-a12568109d35` |

To see which rule it was, open the event log *Applications and Services Logs → Microsoft → Windows → Windows Defender → Operational* on the computer. Event 1121 names the rule and the file.

The person who manages Defender in your organization can let the programs pass in one of two ways. Leave the rules themselves on.

- **Allow the files by SHA-256.** Add an indicator with the action **Allow** for the setup and one for `vernimp-agent.exe`. The dialog shows both values under **Nothing arrives?**. They are the same on every server, but each release has new ones, so add them again before an update.
- **Exclude the paths from these two rules.** This stays valid after an update. Use exclusions for the single rule, not for the whole antivirus:

  | Path | What it is |
  | --- | --- |
  | The folder of the setup, for example `C:\VernimpDeploy\VERNIMP-Setup_*.exe` | The downloaded setup. Use a folder that only administrators can write to. |
  | `C:\Program Files\VERNIMP Setup *\vernimp-agent.exe` | The agent while setup runs. The folder has a new name each time and is deleted afterwards. |
  | `C:\Program Files\VERNIMP Agent\vernimp-agent.exe` | The installed agent |
  | `C:\Program Files\VERNIMP Agent\tray\vernimp-agent.exe` | The tray icon |

Microsoft lists both ways for both rules in its [overview](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview) and describes the rules in its [reference](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference). VERNIMP has not tested them, so try one computer first.

Then run the setup again. If only the service was blocked, setup says so, and **Install service** goes on from there without a second request.

### Check the Windows agent

Open **Certificates** in the agent window and choose **Show certificates…**. Windows then asks for local administrator access, because only administrators can read the settings of the services. The window reads the installed certificates and service references on this computer, even when the console is offline. Close it and open it again for a new reading. Closing the prompt cancels the inspection. The report stays local.

**Certificates** lists each certificate with the services that use it and the end of its validity. Used ones come first. **No use found** doesn’t prove that a certificate is unused. An **NTDS candidate** is only a certificate in the Active Directory service store. Windows decides whether LDAPS uses it. Select an entry for its places, issuer, validity, SHA-256 and names. **Shared** marks a registration that other places use too. To copy a value, press **Tab** until it is selected, then press **Ctrl+C**. **What was checked** lists every service, whether it could be read, and its places. A place with a match shows the name of the certificate, the start of its SHA-256 and the end of its validity. Compare the SHA-256 when several certificates have the same name.

To prepare a renewal or adoption, select the certificate and choose **Request a new certificate…**, then a **Service** and a **Purpose**. The line beside the buttons names what is still missing. If no request is possible, it says so instead. See [Request renewal or adoption of an installed certificate](../RUNBOOK.md#request-renewal-or-adoption-of-an-installed-certificate).

If the window doesn't open, the page **Certificates** names the reason. In every case below, nothing was inspected and nothing was sent.

| Message | What to do |
| --- | --- |
| Administrator access wasn’t allowed | The Windows prompt was declined or closed, or this account can’t approve it. Choose **Try again** and allow access, or ask an administrator. |
| Windows didn’t open the certificates | Choose **Try again**. If it keeps failing, give an administrator the Windows error number from the message. Error 1260 means that a Windows policy blocked the start. |
| The agent was updated | This tray is still the previous version. It closes and starts again as the installed version within a few seconds. Then choose **Show certificates…** again. |
| The updated tray didn’t start | Choose **Try again**, or exit the tray and start the installed one as described below. Otherwise it starts at the next Windows sign-in. |
| This isn’t the installed tray | Exit this copy. Only the installed tray can show the certificates and your requests. To start that one without signing in again, press **Windows+R** and enter `"%ProgramFiles%\VERNIMP Agent\tray\vernimp-agent.exe" tray`. |
| The installed tray can’t be checked | The agent may be updating. Wait a minute, then choose **Try again**. If this stays, exit the tray and start it again as described above. |

To view the last report in the console, open **Systems → Agents**, choose the computer and select **The agent on this computer → Inspect now** for a fresh read. A partial inspection can omit bindings. Neither action starts delivery.

For the local command-line report, run the following in an administrator PowerShell window on the computer with the updated Windows agent.

```powershell
& "$env:ProgramFiles\VERNIMP Agent\tray\vernimp-agent.exe" diagnostics
```

The command reads the local service status and starts a separate read-only inventory. Match the certificate numbers in the binding list to the names, expiry dates and SHA-256 values above it. A reference can have only a fingerprint when its certificate is outside the reported store. The inspection lists the sources it could not read. It does not submit a job or send a report to the console. Keep the output private because it can identify internal services.

For just the agent version and connection status, use the commands below.

From an ordinary PowerShell session:

```powershell
& "$env:ProgramFiles\VERNIMP Agent\tray\vernimp-agent.exe" status
Get-Service -Name VERNIMPAgent
```

`status` shows the host, agent address, version, mode, condition and last successful contact. The installer and service record their steps in `%ProgramData%\VERNIMP-Worker\agent-install.log`.

In File Explorer, *Properties → Details* of `vernimp-agent.exe` shows the product name, file version and product version of the agent. This information is embedded in the file. It is not a signature and does not show who built it. Verify the download with its SHA-256 as described above. An Authenticode signature, if your publisher added one, appears on its own **Digital Signatures** tab. See [Windows agent version information and icon](../WINDOWS-AGENT-RESOURCES.md).

## Linux

### Install with one line

Run the line from **Systems → Agents → Install an agent… → Linux**. Review the destination and outbound address on that computer. Type `yes` to install or press Enter to cancel before downloading. Root needs no `sudo`; for others the line uses it and asks for the password. It installs the service, sends the request and prints the match code. If the computer does not know its complete DNS name, it asks for it. To set another name, add `--hostname web01.example.net` directly after `vernimp` in the line.

For many computers, **Many computers** shows a command without a confirmation prompt. Review the service and network settings before deploying it as root. The output has the match code of the computer. While the request waits, `sudo vernimp-agent enroll --adopt` shows it again without sending a second request. If every computer needs a code, the line reads it from `/run/vernimp/enrollment`, under the rules for [code files](#silent-installation-on-linux).

On a computer that already has an agent of this server, the line updates it and keeps its key and its name.

If the agent trusts another root certificate than the line, the line stops before it changes anything and shows both addresses and both root SHA-256 values. If the agent belongs to this server or customer, it takes the new root by itself while it runs and has contact, at the earliest one hour after the server started. Run the line again later. To use the server of the line instead, [release the computer](#linux-release-the-computer-from-its-server) first, then run the line again. The line names the same way if the settings, the identity or the root of the agent are missing or cannot be read.

The same root at another address is accepted only if the server there proves to have that root, so the computer must reach it.

### Install by hand

Download **Agent with the settings of this server (.zip)** under **Other ways** and extract it into a directory that only root can change. Use the executable for your architecture. Substitute `arm64` for `amd64` on ARM64.

```sh
sha256sum ./vernimp-agent-linux-amd64
```

Compare all 64 digits with **Other ways → SHA-256 of the agent** for that architecture. Stop on any difference. Then run:

```sh
chmod +x ./vernimp-agent-linux-amd64
sudo ./vernimp-agent-linux-amd64 install --setup ./vernimp-setup.json
```

The installer shows the agent address, host name and root SHA-256. Compare them with **Systems → Agents → Install an agent…** in your trusted console, and type `yes` only if they match. Nothing is written before that. If Linux reports only a short name, enter the full name when asked. Type `name` at review to correct a new computer’s name, or press Enter to cancel. You can also supply `--hostname web01.example.net`. A fresh interactive installation checks the pinned agent address before writing. If the check fails, press Enter, correct the setting and repeat the command. If the server is due to come online later, type `offline` to install now and enroll later. Always stop if the fingerprint differs. Correct a clock warning before enrollment.

You can repair an existing installation offline at the same address. A change of address for an enrolled agent requires a connection to verify the server. If setup cannot verify that a service stayed active, run the `systemctl status` command it shows.

If interrupted after writing starts, keep the files and rerun the same verified setup. Check **Systems → Agents** for a pending request first. Use `sudo vernimp-agent enroll` to check a saved receipt. A refused or expired receipt needs review before you use `--new-code`. For support, report the version, failed step and error. Keep enrollment and match codes, tokens, private keys and state files out of the report.

The installer creates the configuration, protected state, the agent service and an update watchdog. `/usr/local/bin/vernimp-agent` points to a root-owned executable in `/usr/local/lib/vernimp-agent`.

**A host that already has an agent** takes the same command, with the current downloads. It updates the agent and keeps its key, its identity and its local scope, so there is nothing to enroll again. The installer says what comes next, for example that an administrator has to reinstate the host. It refuses to put an older version over a newer one. Only if the identity is of no more use, for example after you removed the host in the console, it asks whether to start again with a new key. `--silent` never does that by itself. If the agent belongs to another server or customer, the installer changes nothing and names the command that [releases the computer](#linux-release-the-computer-from-its-server).

Then enroll a new host:

```sh
sudo vernimp-agent enroll --adopt
```

Or, with a one-use or bulk code, enter it at the hidden prompt:

```sh
sudo vernimp-agent enroll
```

Compare the printed match code, source address and host name with the pending host in **Systems → Agents** before adopting or confirming it. The full public-key fingerprint is printed below the match code. The service then claims its identity and renews it before it expires.

### Silent installation on Linux

```sh
sudo ./vernimp-agent-linux-amd64 install --setup ./vernimp-setup.json \
  --silent --root-sha256 HEX --hostname web01.example.net
```

Replace `HEX` with the root SHA-256 that you obtained separately from a trusted console. The installer checks the root before it writes anything, then sends an adoption request.

To use a one-use or bulk code instead, add `--code-file /run/vernimp/enrollment`. The file must be a regular file owned by root, mode `0400` or `0600`, with no links, holding the code alone on one line. Have your deployment system create it, and delete it after use. Never pass the code itself as an argument or in an environment variable.

If installation succeeded but enrollment did not, resume with one of these:

```sh
sudo vernimp-agent enroll --adopt
sudo vernimp-agent enroll --code-file /run/vernimp/enrollment
```

### Check the Linux agent

```sh
sudo vernimp-agent status
journalctl -u vernimp-agent.service
```

`status` prints the connection, mode, last contact and the local delivery scope as JSON.

### See which certificates the Linux agent downloaded

Run this on the host, even if the agent is stopped or the server is unreachable.

```sh
sudo vernimp-agent diagnostics
```

The command reads local state and the files named by delivery receipts. It makes no network requests, changes no files and runs no service commands. Compare the full SHA-256 across the two sections. When available, each certificate includes its common name, up to four DNS SANs, issuer and expiry in UTC.

| What you see | What it means |
| --- | --- |
| **Staged** | The agent has a usable copy in its encrypted cache. It could be waiting for a binding or left over from an earlier delivery. Check the delivery in VERNIMP for queued work. |
| **Installed locally** | The current PEM certificate and the complete file set match a recorded change. The path and systemd unit identify the binding. **Files only** means the binding has no unit. |
| **Pending change** | The agent has an unfinished file change, an uncertain service activation or a change still waiting to be recorded. The intended SHA-256 describes the requested result. |
| **Unconfirmed** or **unavailable** | The agent cannot establish the installation. Compare the current and recorded SHA-256, check the other files and review the local scope. A PKCS#12 file can match its receipt even though the agent has no offline password to read the certificate. |

This is a snapshot. Expired downloads can disappear from the cache while the file remains installed. The command checks up to 64 cached entries and 64 receipts, marks partial output and omits unsafe display names. It does not search for unrelated certificates.

To see other certificates in allowed PEM files and in service configurations, choose **Inspect now** on the page of the computer. The report can include files installed by someone else. The server sees neither the local download list nor pending changes through that inspection. Only **Check live** on the binding shows what a client receives.

### Local delivery scope

Grant each certificate directory and each service unit separately. Use a dedicated directory with root-owned parents and no group or world write access.

```sh
sudo install -d -o root -g root -m 0755 /etc/web-tls
sudo vernimp-agent allow --path /etc/web-tls
sudo vernimp-agent allow --unit nginx.service --profile nginx
```

- A directory grant covers files directly inside it. Add `--recursive` only if the service reads certificate files from subdirectories.
- A unit reloads by default. Add `--action restart` for a service that must restart.
- For one of the [services the agent knows](LINUX-SERVICES.md), `sudo vernimp-agent allow --service ID` sets the profile, the action and the test. `sudo vernimp-agent services` lists the services on the host, their certificate files and the commands that are still needed. If the service uses a symbolic link, a reserved directory or a JKS keystore, see [Prepare a service on the host](LINUX-SERVICES.md#prepare-a-service-on-the-host).
- Supported profiles: `nginx`, `apache`, `haproxy` (with `--haproxy-config PATH`), `generic_unit` (with your own test command after `--`), `pkcs12_unit`, `openclaw_gateway` and `unchecked_unit`. The last one is for a service whose certificate VERNIMP cannot check over the network, see [Services without a live check](LINUX-SERVICES.md#services-without-a-live-check).
- For one container, use `sudo vernimp-agent allow --container NAME` for Docker or `--quadlet UNIT` for a Podman Quadlet. A delivery then restarts only that container. [Containers](LINUX-SERVICES.md#containers) has the rules.
- To let VERNIMP change the trusted roots of this computer, use `sudo vernimp-agent allow --trust-roots on`, and `off` to take it back. It is off by default and works on Debian, Ubuntu, Red Hat Enterprise Linux and systems based on them. Every root still needs an approval in the console. `sudo vernimp-agent status` shows it as `trust_roots`. See [Trust a root certificate on computers](../RUNBOOK.md#trust-a-root-certificate-on-computers).
- **Add a certificate…** shows the same commands beside a place that is not allowed yet, with **Copy**. It only shows them. Once you ran them on the computer, the page finds the place by itself with the next contact of the agent. It asks for ten minutes; then **Read again** does it.
- `allow` never silently overwrites or narrows an existing `--path`, `--unit`, `--service`, `--container` or `--quadlet` entry. Running the same command twice stays harmless, and renewing a container whose identity changed (`--container` on an existing Docker grant or `--quadlet` on an existing Quadlet grant) works directly. For any other difference — or a path already covered by a recursive parent rule — `allow` changes nothing, prints what is currently allowed and what would be lost or changed, and requires `--replace` to replace the entry on purpose (include every option you want to keep, such as `--recursive` and all UIDs and GIDs). Because older agents still replace silently and do not know `--replace`, the console omits `allow` commands for directories and units that already have a grant and points you to `sudo vernimp-agent status` first. The agent does not report a change of owners only, so choose **Read again** afterwards.
- To withdraw a grant: `sudo vernimp-agent allow --remove --path /etc/web-tls` or `sudo vernimp-agent allow --remove --unit nginx.service`.

The console shows the new scope after the next poll. System trust directories, such as `/etc/ssl` and `/etc/pki`, and their parents are reserved.

## Inspect and confirm before delivery

1. Open the computer in **Systems → Agents**. Expand **The agent on this computer** and check **Last contact**, **Agent** and **May do**. For Linux, check **Technical details → Local certificate delivery scope**.
2. Choose **Inspect now**. This only reads the computer. Wait for a new inspection time.
3. Open **Certificates and services found on it**. On Linux, **Services with certificates** lists what each service still needs. See [Linux services and their certificates](LINUX-SERVICES.md).
4. Review the places under **Certificates here**. For a saved place, use **… → Preview a delivery…** when offered. For a new one, [choose the service and review delivery](../consumers/README.md#add-a-certificate-in-one-go). See [binding examples](#binding-examples) for service-specific requirements.
5. Check every place and waiting version before enabling delivery. **A waiting version can start delivering immediately** to all approved places on this computer. The confirmation does not list them.
6. Under **The agent on this computer**, choose **More → Allow delivery…**. Confirm **Allow delivery** for the named computer. Production needs its own approval for this change and separate coverage for delivery.
7. In **Activity → Deliveries**, check what started before requesting another delivery. Compare the live fingerprint, name and chain separately. A store import has no listener to check.

To stop delivery, choose **The agent on this computer → More → Switch to inspect only…**. Confirm **Switch to inspect only**. If the server sends no mode or an invalid one, the agent stays read-only.

### Installed certificates

After **Inspect now**, the host page lists the certificates the agent reported, soonest expiry first, with where the inspection saw each one in use. Newer Windows agents also report a name, the issuer and up to four DNS names for each certificate.

- These details are display text from the host. They identify nothing: the fingerprint identifies the certificate, and VERNIMP never selects, pairs or verifies by name.
- The name is one simple name, normally the common name. It is not a guaranteed subject or common name.
- **Name not reported** means the agent or the inspection supplied no details. Older agents report fingerprints only. Inspect the host again after an agent update.
- With more than five certificates, a filter searches name, issuer, DNS names and fingerprint.

### Windows services and their certificates

**Inspect now** reads which services on a Windows host use a certificate. It changes nothing, reads no private key and no password, and runs no command from the console. Services with a delivery binding are listed under **Certificate use on this computer**. All others are listed under **Other services with certificates** with their place, certificate, expiry and way of renewal. Those need Windows agent 1.1.40 or later.

The **Tested** column says how each entry was tested. *Stand-in* means automated tests with substitutes for the Windows interface. No entry of the second table was tested on a server with the real role.

**Services VERNIMP can switch.** All need Windows Server 2019 or later. The server's live check decides whether a delivery is verified.

| Service | How the agent finds it | How the certificate is activated | Check and undo on the host |
| --- | --- | --- | --- |
| IIS website | HTTPS bindings of every site | The HTTP.sys registration is updated, without a restart | IIS and HTTP.sys are read back. The previous certificate is restored on a rollback. |
| Remote Desktop Gateway | Gateway WMI settings | Gateway WMI method | Read back, previous selection restored |
| Remote Desktop listener | `RDP-Tcp` WMI settings | WMI setting, new sessions use it. The key becomes readable for NETWORK SERVICE. | Read back, previous selection restored |
| LDAPS on a domain controller | `NTDS\My` and the certificate on ports 636 and 3269 | Service store and a rootDSE renewal request, without a restart | Read back and local handshake, previous selection restored |
| WinRM HTTPS | WinRM listeners | WinRM listener setting | Read back, previous selection restored |
| SSTP VPN | Routing and Remote Access settings | Settings and HTTP.sys registration | Read back, previous selection restored |
| RD Web Access, Connection Broker publishing and redirector | RDS snapshot | Remote Desktop deployment cmdlets | Read back, previous selection restored |
| Other HTTP.sys applications, such as DNS over HTTPS, Work Folders, Citrix Delivery Controller or a WCF service | HTTP.sys registrations with an application ID of their own | The existing HTTP.sys registration is updated, without a restart. Needs agent 1.1.40 or later and the service role **HTTP.sys application**. Delivery and one renewal were tested with one application on Windows Server 2025. | Entry, settings and the other entries of the port are read back. The previous certificate is restored on a rollback. |
| SQL Server | Registry selection of each instance | The selection of the instance is changed. It serves the new certificate after a restart, which the agent does only with the service role **Restart SQL Server**. Needs agent 1.1.41 or later. Tested with stand-ins only. | Selection read back, service checked after a restart. The previous selection is restored. |
| SQL Server Reporting Services and Power BI Report Server | WMI provider of the report server | All bindings of the report server are removed and created again with the new certificate, without a restart. Needs agent 1.1.41 or later. Tested with stand-ins only. | Its own list and HTTP.sys are read back and must agree. The previous certificate is restored. |
| IIS Management Service (Web Deploy, port 8172) | Registry selection and port | The HTTP.sys registration and the selection that IIS Manager shows are changed, without a restart. Needs agent 1.1.41 or later. Tested with the service of Windows Server 2025. | Both are read back and must agree. The previous certificate is restored. |
| AD FS | `Get-AdfsSslCertificate`, `Get-AdfsCertificate` | `Set-AdfsSslCertificate` or `Set-AdfsAlternateTlsClientBinding` on the primary server, for every server of the farm, without a restart. The service communications certificate follows if it is the same one. Needs agent 1.1.43 or later. Tested with stand-ins only. | Bindings of every server read back and compared. The previous certificate is restored. |
| Web Application Proxy | HTTP.sys registrations of the proxy | `Set-WebApplicationProxySslCertificate` on this proxy, without a restart. Published applications keep their own selection. Needs agent 1.1.41 or later. Tested with stand-ins only. | Bindings read back, previous certificate restored |
| Network Policy Server | EAP settings of each policy in `ias.xml`. Shared secrets in the same file are not kept or reported. Microsoft does not document the file. | One place for each network policy with Protected EAP (PEAP). The configuration is exported, changed in 20 bytes and imported, without a restart. Needs agent 1.1.46 or later. Delivery, renewal and roll back were tried on Windows Server 2025. | Configuration read back and compared after 20 seconds, then the service checked. If it does not run, the delivery says so and nothing is undone. No check of a sign-in. |
| Exchange Server 2019 and Subscription Edition: receive and send connectors (SMTP), IMAP and POP | The agent reads the connectors and asks the mail ports on the server itself. Needs agent 1.1.46 or later. See [Exchange Server](#exchange-server). | One place for all mail services with the same certificate. The new certificate comes in sight and the old one goes out of sight, without a restart. The settings of Exchange stay as they are. Needs agent 1.1.48 or later. | Every mail port that the agent can ask shows the new certificate, otherwise the previous state is restored |
| Windows Certificate Store | Personal store | Import only. No service is switched. | Read back. There is no rollback. |

**Services VERNIMP only reports.** For most of them, add a **Windows Certificate Store** binding to renew and install the certificate, then select it in the service yourself.

| Service | How the agent finds the certificate | Why there is no delivery, and what a test would need | Tested |
| --- | --- | --- | --- |
| WSUS, Configuration Manager site system, RD Web Access, AD CS web services, Citrix StoreFront | Application path in IIS, then the HTTPS bindings of that site | Delivered through the **IIS HTTPS site binding** of the site | Stand-in |
| IIS FTP | FTP SSL settings of each site with an FTP binding | The live check has no FTPS probe. Needs an FTP site and an explicit-TLS check. | Stand-in |
| IIS central certificate store | Registry, only whether it is on | The certificates are files on a share with its own account | Stand-in |
| AD FS token signing and token decryption | `Get-AdfsCertificate` | AD FS renews them itself unless somebody turned that off. A change also changes what every partner trusts. | Stand-in |
| Exchange: authentication (OAuth) and federation certificates, Edge servers and versions before 2019 | IIS applications and the Exchange snapshot | They have rules of their own that nobody has tried with VERNIMP. | Not tested |
| Network Policy Server: policies with smart card or certificate sign-in (EAP-TLS), with several certificates, and connection request policies | EAP settings of each policy | The form of these settings has not been measured, and NPS takes a wrong one without an error. Needs an NPS server and a client that authenticates. | Stand-in |
| Hyper-V Replica | WMI replication settings | The host and each replicated machine select the certificate, and the partner must accept it. Needs two hosts. | Stand-in |
| SMB over QUIC | SMB certificate mapping | The live check has no QUIC probe. Needs a file server and a QUIC client. | Stand-in |
| DirectAccess (IP-HTTPS) | HTTP.sys registration with a known application ID. That ID is not documented by Microsoft. | Clients can lose the connection that manages them. Needs a DirectAccess server. | Stand-in |
| Routing and Remote Access (IKEv2) | Service is running. The certificate is not read. | Needs a VPN server and an IKEv2 client | Stand-in |
| Microsoft Entra private network connector | `TrustSettings.xml` of the connector names the certificate in use and its store: the one of the computer, or the one of Network Service. Certificates of the connector registration service that it replaced are reported as **Replaced certificate** (payload 1.1.44). | The connector renews it itself, so VERNIMP only shows it. It warns where an administrator chose **Warn about this service…**. | Stand-in |
| PRTG | `cert\prtg.crt` in the program folder. The key file is not opened. | The service reads files and needs a restart. Needs a PRTG server. | Stand-in |
| Horizon Connection Server | Friendly name `vdm` in the personal store | Needs a restart and a Connection Server | Stand-in |
| Windows Admin Center, Microsoft Entra Connect, Veeam Backup & Replication, Citrix Delivery Controller | Service is installed. The certificate is not read. | No confirmed way to read the selection | Stand-in |
| Web Hosting store and the stores of services such as AD LDS | Certificates in those stores | IIS bindings that use the Web Hosting store are refused for delivery | Stand-in |

Not covered yet: Apache, nginx and Tomcat configuration files on Windows (Tomcat connectors appear only when a local Tomcat snapshot was supplied), Java keystores, Milestone and other products that keep certificates in their own files. A certificate that no known service uses still appears under **Installed certificates** with its expiry and the note **Not seen in a service binding**. That note does not prove that it is unused.

#### Exchange Server

Tested on Exchange Server Subscription Edition with seven receive connectors, IMAP and POP. Exchange Server 2019 is not tested. An explicit inspection (**Inspect now**) lists each mail service of the server with its certificate and expiry. To renew them, see [Mail services of Exchange](#mail-services-of-exchange). The website of Exchange is a place of **IIS** like any other website and can be renewed.

- **Receive connectors** that offer TLS have one row for each port, with the certificate that the port presents. The agent asks from the server itself. A connector for certain addresses only may not answer the server, or another one takes the same call. Then the page shows the issuer and subject that `TlsCertificateName` names, without an expiry, or says that it names none. A certificate that an earlier inspection saw there stays on watch. With more than 24 connector ports the list is cut, and the agent asks only ports that one connector uses.
- **Send connectors** show the issuer and subject that they name, because they have no port to ask. VERNIMP does not warn about them. Those without a name are not listed.
- **IMAP and POP** are listed while their service runs.
- **A new certificate for the website reaches the mail services.** In a test on Subscription Edition these took it within seconds and kept TLS: receive connectors that name the same issuer and subject, those that name none, IMAP and POP. So the new certificate should hold every name that mail clients use. After a renewal choose **Inspect now** and compare the mail services.
- **Microsoft does not support how the agent reads the connectors.** It loads the Exchange snap-in directly in Windows PowerShell on the server, in a process that ends after its answer. An inspection runs only commands that read. The Exchange Management Shell, the supported way, refused the account of the agent (SYSTEM) in a test on Subscription Edition.
- **Could not read** means that the Exchange commands failed or took longer than 30 seconds. Check that the Exchange Management Shell opens on the server and that the Exchange services run, then choose **Inspect now**.
- **The agent could not read a certificate**: the port was closed, refused STARTTLS for now or presented none. A certificate that an earlier inspection saw there stays on watch. Check that the Exchange services run, then inspect again.
- **STARTTLS was not advertised to this agent**: the port answered, but offered no encryption to a caller on the server itself. Other callers can get another answer.

## Request a certificate from the host

A certificate for an enrolled host can start in two ways:

- **An administrator acts in the console.** Open the computer and choose **More → Add a certificate here…** (see [Binding examples](#binding-examples)). No request is involved.
- **Someone on the computer asks.** The agent sends or prepares a *device request*. It states only which computer asks and, optionally, a destination such as IIS or nginx. An administrator then decides in the console. A device request authorizes nothing by itself.

The host must be **active**. A request can be made while the agent only inspects, but the certificate is installed only after **Allow delivery…** and the usual approvals. The ten-character request code used here is separate from the enrollment code used during installation.

### Ask from the computer

- **Windows.** Open **Requests** in the agent window and choose **Request a certificate…**. Check **Computer**. Under **What is it for?**, choose the service. Nothing is chosen in advance, and **Send request** stays unavailable until you choose. The list starts with the services the latest inspection could read, marked **found here**, then the Windows certificate store, then **An administrator decides**. Services and the store appear only for a local Windows administrator and only if [Windows tray suggestions](../RUNBOOK.md#windows-request-destinations) are allowed. They start out allowed. The console applies the computer's own setting first, then its Windows host group, then the system default. Otherwise **An administrator decides** is the only entry, and the page says why: suggestions are off for this computer, this Windows account is not a local administrator, the last check-in is too old, or the inspection found no service. Choose **Send request** to submit. The agent uses this computer’s enrolled identity. You need no code, browser, console address or sign-in. An administrator decides whether to continue and where the certificate goes. Opening the page sends nothing. While a request from this computer waits for approval, the page says so and offers no new one.
- **Windows with a browser.** Choose **request it in the browser** below the list, or **Request in the browser** when the agent is not connected or too old, to use a code or a console account. A code identifies only the computer, so a console administrator always chooses the destination for a Windows code request. The tray shows a one-use code when available. You can enter the code in the browser or sign in. The link needs an HTTPS address in **Settings → Console address** and a reported host name.
- **Linux with a browser.** Run `sudo vernimp-agent request` in a terminal. It prints a link to open in a trusted browser on any computer and, when one is available, the request code. Redirected output contains only the link, never the code.
- **Linux without a browser.** Run `sudo vernimp-agent request --submit`. The agent sends the request with its enrolled identity, so no code or browser is needed. To suggest a destination, add `--destination nginx`, `tomcat`, `openclaw` or `files`. Without the option, the administrator chooses. Windows has no `--submit`; use the tray.

### Enter the request in the console

**Without a console account**, enter the request code shown by the agent and choose **Continue**. Check that the console shows the same computer name. Select a destination if offered, then choose **Send request**. A code works once, only for that computer, and for at most ten minutes. It also stops working when the server restarts. If it is refused, get the current code from the tray or run `sudo vernimp-agent request` again. The link never contains the code.

**Continue** only looks the code up and lists the destinations. It never uses the code up. **Send request** decides:

| Result of **Send request** | HTTP | The code |
| --- | --- | --- |
| Request sent | 202 | Used up |
| The same request was already waiting. It is kept and no second one is made. | 202 | Used up |
| A request for another destination is waiting | 409 | Stays valid |
| The destination is not offered for this computer now | 409 | Stays valid. Choose again from the list. |
| Unknown destination name | 400 | Stays valid |
| The code was entered with another computer's name | 403 | Used up |
| Unknown, used or expired code | 403 | — |

The tray and `sudo vernimp-agent request` show the code from the agent's latest contact with the server. A used code stays on screen until the next contact, which can take a minute, and then a new code appears. The time shown next to the code is an estimate from that contact. The server can end the code sooner, for example on restart.

**With a console account**, choose **Sign in to continue without a code**. An existing session goes straight to the choices your role permits. Administrators can select **New certificate…** or **Use existing certificate…**. If the host has no consumer yet, continuing creates one for it. People with team access can submit a team request. If no team destination matches, use **Request with an agent code**.

### What the person who asked sees

The tray and Linux command show whether VERNIMP accepted the request for review. Sending installs nothing.

In the Windows tray, open **Requests**. The page lists what you asked for on this computer with the time and the state. Select a request to see its details and the next step. **Back** returns to the list. Closing the window keeps the list. If you exit and reopen the tray during the same Windows sign-in, a compatible service can restore up to eight accepted or uncertain sends, even if the service was restarted or updated in between. Recovered proposals show the purpose and destination without the original short reference. The tray checks progress without sending again.

Signing out of Windows, restarting the computer or uninstalling the agent ends the list. A later sign-in never sees it. The service saves the list for the 32 sign-ins with the most recent submissions and drops a sign-in 30 days after its last one. The list also starts empty after the computer is enrolled with another server or under another name, and can be lost after a large change to the Windows clock. The saved copy is readable only by SYSTEM and administrators. It holds receipts and Windows sign-in identifiers, never certificate selections, codes or decisions. If the list is missing or progress is **Unknown**, wait for the next check-in and ask an administrator to check the console before sending another request.

| Decision | Next step |
| --- | --- |
| Waiting for approval | Wait for administrator review. |
| Approved | Ask an administrator about delivery. Approval alone never issues or installs a certificate. |
| Declined | Ask why before sending another request. |
| Sent | VERNIMP received the request. Its state is not known here yet. If it stays, ask an administrator to check before resending. |
| Decision unknown | It is not known whether VERNIMP received the request. Wait for the next check-in. If the result stays unknown, ask an administrator to check before resending. |

A lost reply, an older server or a stale connection can leave the decision unknown. **Latest request**, shown while your list is empty, can include browser requests or other users’ requests. It never confirms your send. With an older service, the tray shows only whether the request was sent. Treat **The result is unknown** like **Unknown**. Only administrators can list or decide requests in the console.

On Windows, the service sends at most one direct request between successful check-ins, while it has time before the next one. If it is busy, nothing is queued. Wait a few seconds, choose **Back**, check what it is for, then choose **Send request**. If the destination is no longer available, review the new choices first. If VERNIMP may have received the request, ask an administrator to check **Approvals → Requests → From enrolled computers** before sending another. The tray never sends again on its own.

- **Sending again** while a request is waiting keeps the original. A new tracked attempt receives a conflict (HTTP 409) even for the same destination. Older clients may receive an acknowledgement for the existing request.
- **A different destination** while one request is waiting is refused (HTTP 409). Ask an administrator to decide the waiting request first. The request code stays valid.
- **A suggestion no longer allowed** is refused even if the tray showed it earlier. Wait for the next check-in. If the choice is still missing, ask the console administrator to review the setting or inspect the host.
- **After a decline** no request is waiting for the computer. A new request is accepted, so first ask the administrator why it was declined.

### Review a request

Open **Approvals → Requests → From enrolled computers → Review…**. Only administrators see this list.

1. Check the computer and the destination. The request proves which computer asked, not who asked. Anyone signed in to a shared Windows host can ask, so confirm separately who needs the certificate.
2. Choose **Decline** to close it, or **Approve and continue**. Approval requires an active host and certificate requests that are on under **Settings → Server settings → Certificate requests**.
3. Choose **New certificate…** or **Use existing certificate…** for that computer. Approval records the decision and opens the choices. It issues and installs nothing. [Review the service and delivery](../consumers/README.md#add-a-certificate-in-one-go) before approving changes. To continue later, open the request link again while signed in.

If certificate requests are off under **Settings → Server settings → Certificate requests**, agents receive no codes and new requests are refused. Administrators can still review and decline the requests already waiting.

Treat the code as temporary private data. Keep it out of tickets, logs and scripts. Exclude the root-only Linux file `/var/lib/vernimp-agent/request-code.json` from backups.

## Binding examples

### Windows Certificate Store

Choose **Windows Certificate Store (Local Computer → Personal)** to install a certificate and private key in `LocalMachine\My` without changing any service. It needs Windows Server 2019 or later and takes no parameters or endpoints. The binding does two things only: import, then read back. After each import the agent reads the store back and reports the certificate only if it is its own import with a matching private key. A copy someone installed by hand does not count, and VERNIMP imports its own. Success ends at **Bound** and is shown as installed, read back only. It is never shown as verified, because there is no listener to check, and no service selection is made.

You can pair different certificates with the same store. Renewal adds the new version and keeps previous versions. **Redeploy a version…** delivers the same version again without a new order. This binding does not change application access to the private key, switch a listener or remove old certificates. There is no store rollback.

**Store only or a service binding?**

| | Windows Certificate Store | Service binding (IIS, LDAPS, RDP, RD Gateway, WinRM, SSTP, RDS role) |
| --- | --- | --- |
| What changes on the host | The certificate and key are added to `LocalMachine\My` | The certificate is imported and the service is switched to it |
| Proof | The agent reads the store back. Ends at **Bound**. | Read-back, then the server's live check of the endpoint. Can reach **verified**. |
| Undo | None. Previous certificates stay in the store. | The agent restores the previous selection. |
| Use when | An application picks its certificate from the store itself, or you configure it yourself | VERNIMP should switch the service and prove what it serves |

If a service should use the certificate, add a binding for that service instead of, or in addition to, the store.

### Active Directory LDAPS

On a domain controller, run **Inspect now** first, then choose **Active Directory LDAPS (TCP 636)** on that host's consumer. VERNIMP fills in the domain controller's DNS name from the enrolled host name. You cannot type another name.

- **The host must be enrolled with its full DNS name**, for example `dc01.corp.example`. With a short name, LDAPS cannot be added, and an existing LDAPS binding parks with `binding_ldaps_host_name_unknown`. Enroll the domain controller again with its full name.
- **The certificate must contain that exact name** as a DNS name. A certificate without DNS names counts only if its common name is that exact name. Windows does not use a wildcard name alone for LDAPS. A wildcard next to the exact name is fine. Otherwise VERNIMP refuses the pairing, and before every delivery it parks with `binding_ldaps_certificate_name_missing`. In both cases this happens before the private key is sent.

What the inspection reports for LDAPS:

| On the domain controller | In the binding list |
| --- | --- |
| No Active Directory Domain Services | LDAPS is not listed. |
| Certificates in the `NTDS\My` store, or a TLS answer on port 636 or 3269 | **found on this host** |
| An empty `NTDS\My` store and no TLS answer on 636 or 3269 | **not confirmed** |
| An empty `NTDS\My` store, on an agent that does not test the ports | **no certificate in use yet** |

An empty `NTDS\My` store does not mean that LDAPS is off. Windows can still serve LDAPS with a certificate it picks from `LocalMachine\My`. In that case the TLS answer shows that a listener is active.

Delivery renews LDAPS only from the one certificate selected in `NTDS\My`, and checks that store and port 636 again right before the import. It stops at the first such answer, without retries and before the private key is sent:

| On the domain controller | Delivery parks with | What to do on the host |
| --- | --- | --- |
| `NTDS\My` is empty | `binding_ldaps_store_empty` | Use **Check LDAPS setup…** on the binding for a [first setup](#first-ldaps-setup), or put the certificate that port 636 serves into `NTDS\My` yourself, then deliver again. |
| `NTDS\My` holds more than one certificate | `binding_ldaps_store_ambiguous` | Leave one LDAPS certificate there, then deliver again. |
| `NTDS\My` and port 636 show different certificates | `binding_ldaps_selection_uncertain` | Check what port 636 serves with **Check live**, settle `NTDS\My`, then deliver again. |

Do not retry these deliveries unchanged. They stop again for the same reason. After a delivery, check the served certificate on port 636. A store import alone does not prove which certificate the listener serves.

A stopped or starting NTDS service gives `binding_ldaps_dc_unavailable`. That one is retried a bounded number of times before the delivery parks with it. Before every import to a domain controller, the server has the agent read the selection again in the same step; an import whose read is more than 5 minutes old is not handed out (see [Worker protocol: import gate](../WORKER-PROTOCOL.md#first-setup-of-an-ldaps-binding)).

#### Service roles on Windows

Windows service worker 1.1.35 reports its service roles. A global administrator can change them with **Edit service roles** under **The agent on this computer → Services the agent may change** on the page of the computer. [Review the scope and confirmation](../RUNBOOK.md#change-windows-service-roles). IIS Management Service, Report server, SQL Server, its restart and Web Application Proxy can be allowed only there. The local settings never allow them, so a worker that runs as a scheduled task cannot deliver to them. From worker 1.1.35 a local administrator can block service changes with the service installer’s `-ReadOnly`. A refusal on an older worker left no block marker. Reapply that restriction using the updated installer before anyone assigns console roles to this host. The local `-EnableDelivery` choice removes that block. An existing console selection still limits which services the agent can change. A block or read-only mode also stops the agent from putting a certificate back after an interrupted change. See [When a change is unfinished or held](#when-a-change-is-unfinished-or-held).

#### First LDAPS setup

When `NTDS\My` is empty, choose **Check LDAPS setup…**. The [runbook](../RUNBOOK.md#set-up-ldaps-on-a-domain-controller-for-the-first-time) covers an existing Windows certificate, adoption and first activation.

On a server that requests `ldaps-served-names`, Windows payload 1.1.32 or later can identify the certificate on port 636 by its Windows friendly name, subject CN, issuer and up to four DNS SANs. The agent reports these only for the matching local certificate during the explicit check. Names outside the display rules are omitted. Use a descriptive friendly name without sensitive information. The Windows thumbprint helps locate the entry in MMC. SHA-256 still identifies the leaf. An older agent can show a subject and DNS names from the last inspection when its fingerprint matches.

If Windows already serves a certificate outside VERNIMP, start with **Check LDAPS setup…**. When the service store is empty and the agent can use that local certificate, use the existing LDAPS delivery permission with worker 1.1.34 or later. Older agents require local consent as described below. Choose **Review selection…** and check the controller and the certificate on port 636. **Select current certificate…** selects that certificate in the service store. It sends no key and leaves the new version on hold.

After the console checks the selection, choose **Review delivery…** to review the intended version and all destinations. **Resume delivery** continues a stopped delivery. If the console directs you to Windows instead, follow the manual steps in the [runbook](../RUNBOOK.md#set-up-ldaps-on-a-domain-controller-for-the-first-time) and choose **Check NTDS selection**.

- **Check LDAPS setup…** only reads. If one certificate is already selected in `NTDS\My` and port 636 serves it, no first setup is needed: ordinary delivery rotates it.
- **Adoption** pins the certificate port 636 already serves. Nothing is imported. **First activation** is offered only when port 636 serves nothing and Windows has no other certificate it could select; only then is the version imported with its private key.
- **Local consent for first activation or older agents.** Run `VERNIMP-Setup.exe` again as an administrator. On **First LDAPS setup on this domain controller**, type `INITIALIZE` and choose **Allow for 24 hours**. **Revoke consent** withdraws it. If the page says that this failed, another program uses the file and the consent may still count: try again. It ends after 24 hours or with the first setup that completes. Renewals do not need it.
- **Delivery to LDAPS must be allowed.** To renew only LDAPS, allow delivery for this computer in the console and select only LDAPS under **Edit service roles**. Nothing has to be allowed on the computer for that.
- **The decision on the computer.** On the LDAPS page of setup, **Delivery…** opens **Delivery to services on this computer**. Every Windows computer has this page. Without the domain controller role, **Delivery…** is on the page for certificate requests. It has three states:
  - **Set in VERNIMP**: nothing is set on the computer. The selection in the console counts. Without one, only IIS, Remote Desktop Gateway and the Remote Desktop listener may be changed.
  - **Stopped**: the agent changes the certificate of no Windows service, whatever is selected in the console. Setup then opens with this page.
  - **Allowed on this computer**: the services that the page lists. On a domain controller this is more than LDAPS. A selection in the console counts instead of it.

  To lift a stop, run `VERNIMP-Setup.exe` again as an administrator on that computer. The console can't do it.

  **Stop delivery** also withdraws the permissions for the first LDAPS setup and for certificate requests. Requests listed in `adcs-operations.json` stay allowed until that file is removed. To allow delivery on the computer, type `ENABLE` and choose **Allow delivery**. An earlier selection in the console then counts again at once. Setup refuses to allow it while Module Logging or Transcription of PowerShell is on.
- The start in the console asks for a reason and a fresh password or Microsoft sign-in, and creates a single-use approval that is spent on that one job at once. A first setup has no rollback.
- If a first setup stays unfinished after its job has ended, and `NTDS\My` holds no entry of the agent, close the record in an elevated console with `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Clear-WorkerHold.ps1" -LdapsSetup` (type `CLEAR`). It checks the store and port 636 again and changes nothing but the agent's journal.

### IIS site on Windows

This example renews the certificate on an existing HTTPS binding of the IIS site `Example Web` for `www.example.net` on port 443.

1. In IIS, make sure the site already has the HTTPS binding. For an SNI binding (**Require Server Name Indication**) or a specific IP address, assign its first certificate by hand. VERNIMP replaces certificates on existing registrations. It does not create them.
2. In **Systems**, open the computer and choose **More → Add a certificate here…**. Tick the site. If it is not in the list, open **The place is not listed** and choose **IIS HTTPS site binding**.
3. Enter the binding values:

   | Field | Value |
   | --- | --- |
   | site | `Example Web` |
   | ip | `*` |
   | port | `443` |
   | hostname | `www.example.net` |
   | IIS HTTPS binding mode | `SNI` (or `Auto` to follow the binding's current setting) |

4. Under **Endpoints to check**, enter host `www.example.net` and port `443`. VERNIMP connects there after delivery to see which certificate is served.
5. Preview, approve and deliver.

The agent refuses a write that could change another service's certificate. This covers, for example, a shared non-SNI endpoint, an HTTP.sys registration owned by another application, or an RD Gateway port. The refusal names the reason in the console.

A site can answer on all addresses and on the computer's own `127.0.0.1` at the same port. The website of every Exchange server has `*:443` and `127.0.0.1:443`. HTTP.sys has an entry for each, so the agent changes one and leaves the other as it is (Windows agent 1.1.46 or later, earlier ones refuse both). **Add a certificate** lists both, and ticks them together if they use the same certificate. If `127.0.0.1` has no entry of its own, it uses the one for all addresses, and the agent refuses. Select a certificate for it in IIS once. `*:443` and `[::]:443` count as one, and any other single address beside all addresses is refused, because the live check of the one could be answered by the other. Only the computer itself reaches `127.0.0.1`, so this place has no live check: the agent reads its certificate back, and it is never shown as seen live.

IIS TLS settings such as **Disable legacy TLS** are kept and checked after the change from worker 1.1.40. Extended HTTP.sys settings, such as HTTP/2 limits, are compared, and a difference is reported as a failed delivery. A binding with such settings needs its first certificate assigned by hand. Earlier workers refuse these bindings. After each write the agent reads IIS and HTTP.sys back. If anything is not as expected, it places a hold on that address and port and stops further IIS writes there until an administrator has checked the bindings and cleared the hold in an elevated console with `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Clear-WorkerHold.ps1"`. If the file is not there, see [A script of the agent is missing](#a-script-of-the-agent-is-missing).

### Another application on HTTP.sys

An application that registered its certificate with HTTP.sys itself, for example DNS over HTTPS or a self-hosted service, has an entry like this in `netsh http show sslcert`:

```text
IP:port          : 0.0.0.0:8443
Application ID   : {7f3c1a52-0b6e-4d18-9c47-2a5d8e6b9f10}
```

1. Update the Windows agent to 1.1.40 or later. On the page of the computer, under **The agent on this computer → Services the agent may change**, allow **HTTP.sys application**.
2. Choose **Inspect now**. Under **Other services with certificates**, choose **Manage with VERNIMP** next to the registration. **Add a certificate** opens with the registration chosen from the inspection. You can also add it by hand: **Where on the system** is **HTTP.sys application (existing registration)**, with address `0.0.0.0`, port `8443` and the application ID.
3. Enter an endpoint to check, then preview, approve and deliver.

- `0.0.0.0:8443` and `[::]:8443` are two registrations. Add a binding for each one the application uses.
- VERNIMP replaces the certificate of an existing registration. It never creates one and never restarts the application.
- An application can keep its own copy of the thumbprint and set the old certificate again when it starts. Restart it once in a maintenance window after the first delivery and choose **Check live**. If the old certificate returns, change it in the application as well.
- IIS, WinRM, SSTP, RD Gateway, AD FS, Web Application Proxy, the IIS Management Service, Reporting Services and Power BI Report Server are refused here, also while WinRM, Routing and Remote Access or the report server is stopped.
- A registration on an IPv6 link-local address (`fe80::…`) cannot be delivered.
- Extended settings, such as HTTP/2 limits set with `netsh http update sslpropertyex`, are compared before and after the change. If Windows cannot return them, the agent refuses before the write. If they are different afterwards, the delivery fails and the port is held. Windows does not return TLS session ticket keys. If you set such keys on a registration, check them after each delivery: the agent cannot tell whether they are still there, and notes that in `worker.log` on the host. The [protocol](../WORKER-PROTOCOL.md) lists what can be compared on which Windows version.
- An IIS hold on the port stops this delivery too (`binding_iis_write_held`), and an unfinished change here stops IIS deliveries on the same port. Release each with its own command, in an elevated console: `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Clear-WorkerHold.ps1"` for IIS, and the same with `-HttpSysApp` at the end for this one.

**The port is held** (`binding_http_sys_app_unsettled`). An earlier change is unfinished and the port no longer shows the registrations recorded before it. To see the record, run `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Status-Worker.ps1"` on the host in an elevated console. Nothing is written on this port until one of these is done:

1. Compare `netsh http show sslcert` with the intended registrations. Restore what is changed or missing, then read the binding again in VERNIMP. The record closes itself when the port is as recorded.
2. If the port is right as it is now, run `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Clear-WorkerHold.ps1" -HttpSysApp` in an elevated console and type `CLEAR`. It changes only the agent's journal. Then read the binding again and deliver.

Do this before installing an agent older than 1.1.40 or removing the agent. While the record is open, the older release is refused. **Uninstall** in Installed apps warns you and keeps the record. The script that [removes the agent completely](#windows-remove-the-agent-completely) refuses.

### Services with their own certificate selection

These services keep their own setting for the certificate. The agent changes that setting, gives the account of the service read access to the new private key and reads the setting back. They need Windows agent 1.1.41 or later, AD FS needs 1.1.43, Network Policy Server 1.1.46, Exchange 1.1.48. **Apart from the IIS Management Service, Network Policy Server and Exchange they have been tested with stand-ins for the Windows interfaces only, never on a server with the real service.** Try the first delivery in a maintenance window.

1. On the page of the computer, under **The agent on this computer → Services the agent may change**, allow the service. Local consent on the computer is not enough. Allow its restart only if the agent may interrupt it whenever a new certificate is delivered.
2. Choose **Inspect now**, then **Manage with VERNIMP** next to the service, or add the binding by hand.
3. Preview. The preview says whether the service is restarted and what that ends for its users. Then approve and deliver.

**Each of these services needs a consumer of its own**, one for each binding. A delivery reads and changes all bindings of a consumer together, and an agent before 1.1.43 stops all of them when it holds one. VERNIMP refuses to add such a binding to a consumer that has one, and to add any other binding beside it (`binding_needs_own_consumer`). Choose **Add a certificate…** and select the same host and service. VERNIMP sets up the separate consumer itself. The certificate can be the same.

A consumer from before that has such a service together with others needs no change. From agent 1.1.43 on, a service that the agent holds gets a delivery of its own and the others go on. With an older agent the consumer shows **Update the agent on …**. See [A host holds one service](../RUNBOOK.md#a-host-holds-one-service).

Change the certificate of the service in one place at a time. The agent compares the complete configuration directly before it writes and refuses if somebody else changed it (`binding_service_changed`). Windows has no way to lock these settings, so do not use the configuration tool of the service during a delivery.

- **Without the restart role** SQL Server keeps serving the previous certificate. The delivery waits with **the service still serves the previous certificate**. Restart the service yourself, then retry the check.
- **With the restart role** the agent stops every running service that depends on SQL Server, then SQL Server itself, and starts them in reverse. The service must run as a new process and still be that process five seconds later. Only a process that started after the agent saw the new selection counts. A restart by somebody else before that does not. If the service does not keep running, the agent puts the previous selection back and starts the services again. The delivery then fails with `binding_service_restored`.
- If a service does not stop, or another service began to depend on it in the meantime, the agent puts the previous selection back and starts what it had stopped (`binding_service_stop_refused`).
- A service that was stopped before the delivery stays stopped. It takes the new certificate at its next start, and `worker.log` says so. If somebody starts it during the delivery, the agent restarts it once more, because it can have read the previous certificate.
- SQL Server needs read access to the private key. The agent gives it to the instance's own identity, `NT SERVICE\MSSQLSERVER` or `NT SERVICE\MSSQL$<instance>`, not to the logon account, which other services can share. It takes the access back when the instance no longer uses the certificate: after a delivery that did not take effect, and after a later certificate or a rollback once SQL Server has restarted. A rollback gives it again. A right that was there before stays. Taking back its own right is also allowed while the host is blocked or read-only.

##### When a change is unfinished or held

The agent records the exact state before and after each change. If the agent or the computer stops in the middle, the agent settles the change after its next start: it completes it, or it puts the previous certificate back. It starts services that it had stopped itself, in reverse order, also when it holds the change. It never stops one at that point. If it ended after it asked a service to stop and before it saw the service stopped, it does not know who stopped it. It then starts neither that service nor one that depends on it, and names them. It also never starts a service that ended by itself or that somebody else stopped.

The agent closes a change only if one of the two certificates is selected, the service runs in a process that has it, and every service that ran before runs again. Otherwise it holds the change and names each service that does not run, in the order to start them. Another start of the agent does not clear the hold while this is still the case.

The agent puts a certificate back only on a host that it may change: in deliver mode, with the role of the service and without a local block. It asks VERNIMP first, so without a connection it writes nothing. Until then it holds the change with `binding_service_blocked` and continues by itself when it may write. It checks the block and the role **Restart SQL Server** again directly before it stops the first service. It starts services that it had stopped itself also on a host that is blocked or read-only, because they would stay down otherwise.

If the service shows a state that the agent did not leave behind, the agent leaves the selection alone. It holds the change until somebody has looked at it. No delivery to this service, no agent update and no removal of the agent goes ahead until then.

1. On the host, run `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Status-Worker.ps1"` in an elevated console. It shows the service, the reason, each place with its certificate before and after the change, and the services that ran before and do not run now. It says which of them the agent stopped or possibly stopped. The delivery names these services too.
2. Correct the cause:

| Reason | What to do on the host |
| --- | --- |
| `binding_service_changed` | Somebody else changed the configuration. Set the certificate you want with the configuration tool of the service. Check and start every service that is named. |
| `binding_service_unreadable` | Check that the service and its management interface answer. Check and start every service that is named. |
| `binding_service_not_restored` | Set the certificate of the service now. The previous one could not be put back. |
| `binding_service_blocked` | The previous certificate has to be selected again. Set the host to deliver mode, allow the role of the service and remove a local block. The agent then continues by itself. If the host is to stay as it is, set the certificate yourself. |
| `binding_service_restart_left` | The agent cannot prove that the service runs with the selected certificate. It did not see the service restart, or something was written to the same registry key since: another certificate that was selected in between, or another network setting of SQL Server such as **Force Encryption**. Restart the service and change nothing there before step 3. If you know that it uses the selected certificate, go to step 4 instead. A delivery to a host with the role **Restart SQL Server** restarts it too. |
| `binding_service_down` | Start the service at once, then the others that are named. Its event log says why it does not run. If it does not start with the selected certificate, select the previous one. |
| `binding_service_dependents` | Start the dependent service that is down. |
| `binding_service_stop_uncertain` | Check the services that are named and start them. If SQL Server does not start, set the previous certificate and start it again. |
| `binding_service_settings_changed` | The agent tried to put the settings back and they still differ. Compare `netsh http show sslcert` with the settings you want, such as client certificates or TLS limits, and restore them. |

3. Restart the agent service or deliver again. The agent checks once more, and closes the change if the service shows the state before or after it.
4. If you chose a third certificate, or want to keep the present state, first check that every named service runs. Then run `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Clear-WorkerHold.ps1" -ServiceChange` in an elevated console. Check every service it lists before you type `CLEAR`. It releases all of them. It changes only the agent's journal and starts nothing.

##### A script of the agent is missing

The commands in this guide use the scripts in `C:\ProgramData\VERNIMP-Worker\agent-code`. An agent with a worker before 1.1.46 has none there.

1. In the console, open **Systems → Agents → Install an agent…**, choose **Windows** and then **Download for Windows**.
2. Run this `VERNIMP-Setup.exe` on the computer and choose **Update agent**. This works while a change is held. The agent refuses an update from the console while a change of a service or an HTTP.sys application, or a first LDAPS setup, is unfinished.
3. Run the command again.

An agent that runs as a scheduled task has no `agent-code`: leave `agent-code\` out of the path. The setup does not update such an agent once it may deliver.

#### SQL Server

The binding names the instance, `MSSQLSERVER` for the default instance. Upper and lower case count.

- Each instance needs a consumer of its own.
- The certificate needs an RSA key. VERNIMP refuses to pair SQL Server with an ECDSA certificate. Use a certificate of its own for SQL Server then.
- The agent stores the key in the older Windows key provider, because Microsoft requires an exchange key (`AT_KEYEXCHANGE`) for SQL Server. IIS and the other services on the host keep working with the same certificate, and their key is stored there too from the next renewal on. If the certificate was installed before you added SQL Server, its key is in the newer provider. SQL Server then refuses it (`binding_service_key_type`), and the other services are not affected. Renew the certificate and deliver the new version.
- The server connects to the TCP port you enter, usually 1433, starts encryption the way a SQL Server client does and reads the certificate. It does not sign in. An instance that forces strict encryption (TDS 8.0) cannot be checked this way.
- The instance needs an identity of its own, which SQL Server setup gives it. If somebody turned that off, the delivery is refused before any change (`binding_service_identity`). Check it with `sc.exe qsidtype`, set it with `sc.exe sidtype <service> unrestricted` and restart the instance.
- The restart ends every connection to the databases of the instance. SQL Server Agent and other dependent services restart with it.
- An instance with Always On availability groups is never restarted, because that would fail the group over. Restart its nodes in turn.
- Instances of a failover cluster are refused. Use SQL Server Configuration Manager on the cluster.
- If the agent cannot tell whether an instance belongs to a cluster or an availability group, it does not restart it. With the restart role it then refuses before any change (`binding_sql_topology_unknown`). Remove the role **Restart SQL Server**, deliver again and restart the instance yourself.

#### Report server

The binding names the instance as Report Server Configuration Manager shows it, for example `SSRS` or `PBIRS`. One binding covers the web service and the web portal. A report server is not restarted.

- The report server keeps its bindings in its own configuration and in HTTP.sys. It has no way to change a binding, only to remove and create one. Existing connections stay, new HTTPS connections fail for that moment.
- Both copies must name one certificate before the change (`binding_service_copies_differ`) and show the new one after it. If a step fails, the agent creates the previous bindings again.
- VERNIMP creates no first binding (`binding_service_unbound`). Use Report Server Configuration Manager.
- The port must belong to this report server alone: every HTTP.sys registration there has its application ID, and every URL is reserved for its own account. Otherwise the agent refuses (`binding_service_shared_port`). This also covers a report server that runs as `NETWORK SERVICE` or another account that several programs share. Give it an account of its own, or change its certificate with Report Server Configuration Manager.
- The report server creates the new registration with its default settings. From agent 1.1.43 on the agent puts back the ones that were there before, such as client certificates or TLS limits, and reads them back. It holds the change with `binding_service_settings_changed` only if they still differ. Set them yourself then, and start the agent service again or deliver again.

#### IIS Management Service

The binding takes no values. There is one management service per host, on port 8172 unless you changed it.

- HTTP.sys holds the certificate that Web Deploy clients and IIS Manager see. It takes the new one at once, for new connections. The service is not restarted.
- The registry holds the selection that IIS Manager shows. The agent changes both. If they differ before a delivery, it refuses (`binding_service_copies_differ`). Select the certificate once under **Management Service** in IIS Manager.
- Microsoft documents a restart of the service after a change of its registry settings. If **Check live** still shows the previous certificate, restart the service once.
- A port with a registration or a URL reservation of another program is refused (`binding_service_shared_port`). The setup of the service registers the port without an application ID. From agent 1.1.42 on this is accepted if the HTTPS reservation of the port lets this service listen and names nobody else. Do not change the port with another tool during a delivery.

#### AD FS

One binding on the primary server changes the TLS certificate of the whole farm. AD FS 2016 or later is needed, with a farm behavior level of 2016 or later.

1. Enroll **every** server of the farm with its complete DNS name and allow delivery on each.
2. On the primary server allow **AD FS** under **Services the agent may change** on the page of the computer. `Get-AdfsSyncProperties` names the primary server. In a farm on SQL Server, choose one server and always use that one.
3. On every other server add a **Windows Certificate Store** binding for the certificate. It needs no service role.
4. On the primary server add the **AD FS farm** binding in a consumer of its own. Enter every server of the farm, as `Get-AdfsFarmInformation` lists them. Under **Endpoints to check**, enter each server by its own address with the name of the federation service as SNI. A load balancer shows only one of them.
5. If you have proxies, add their bindings too (see below).
6. Preview and deliver, the first time in a maintenance window.

**Check the sign-in mode first.** AD FS takes user certificates in one of two ways, and each has its own command. The wrong command does not fail: it switches the whole farm to the other way and restarts AD FS. The agent therefore changes a farm only if `Get-AdfsSslCertificate` shows exactly one of these on its servers, besides `sts.example.com:443`:

| Place | Way | Command that keeps it |
| --- | --- | --- |
| `certauth.sts.example.com:443` | certauth on port 443 | `Set-AdfsAlternateTlsClientBinding` |
| `sts.example.com:49443`, or another port that you chose | a port of its own | `Set-AdfsSslCertificate` |

If both or neither are there, nothing is changed and the delivery needs attention with **The sign-in mode of AD FS is not certain** (`binding_adfs_mode_unclear`). The console shows each place with its certificate, its expiry and the port that AD FS is set to.

- **Both.** The farm was switched once, and the place of the old way stayed. No later command updates it, so it still has its old certificate. If the set port (`TlsClientPort` in `Get-AdfsProperties`) and the expiry dates point to the same place, the console recommends which one to remove and gives the command, for example `netsh http delete sslcert hostnameport=sts.example.com:49443`. If they disagree, it recommends nothing: find out which way your users need. The recommendation comes from what was read, not from who signs in, and VERNIMP never runs the command. Run it on every server, check that `Get-AdfsSslCertificate` no longer shows the place, and select **Check again** in the delivery. VERNIMP then reads first and continues the delivery. AD FS has no command of its own for this. Do it in a maintenance window: this step was not tried on a real farm.
- **Neither.** Set the certificate once yourself with the command for the way you want.

- The certificate needs an RSA key and every name that AD FS uses now, such as `sts.example.com` and `certauth.sts.example.com` (`binding_certificate_names`).
- The agent changes AD FS only when every other server has the certificate with its key. Until then the delivery waits with **Another AD FS server does not have the certificate yet** and tries again by itself. The delivery shows when it checks again and until about when. After that it needs attention. Deliver the certificate to the other server, then select **Check again**. Deliveries to other services of the primary server do not wait for it. If the maintenance window of the consumer closes in that time, the change waits for the next window.
- The service communications certificate changes with it if it is the same one today. If it is another one, it stays, and you renew it in AD FS yourself. It cannot use a key of the newer Windows key provider, so VERNIMP stores the key of this certificate in the older one on every server. If the certificate was installed before you added AD FS, the change is refused with `binding_service_key_type`. Renew the certificate and deliver the new version.
- The AD FS command gives the AD FS service of each server read access to the key. The agent checks this on every server before it changes the service communications certificate. If the right is missing, the previous certificate comes back (`binding_adfs_key_access`).
- Token signing and token decryption certificates are not touched.
- The agent never restarts AD FS. The servers change one after the other, so sign-ins can fail for a moment. If a server still serves the previous certificate, restart its service `adfssrv` once.
- **After a change of the service communications certificate**, Windows asks for a restart of AD FS on every server. In a test on Windows Server 2025 the running server took the certificate over by itself after three seconds and wrote event 358 to the log **AD FS/Admin**. For the other servers of a farm this is not confirmed. Look for that event on each of them. If it is missing, restart `adfssrv` there, one server after the other. That settles it. The agent writes `adfs_communications_changed` to its own log when this is due.
- If the command ends without an error but a server did not take the certificate, the previous one comes back everywhere, and the delivery names the server (`binding_adfs_node_unchanged`). If the farm took so long that the time of the operation was over halfway, the previous certificate comes back too (`binding_adfs_out_of_time`). If the time is over before the change starts, VERNIMP orders it again by itself.
- The agent reads every server for each check. While one does not answer or has another certificate, VERNIMP does not call the farm current, even if the primary server has the new certificate.
- After an incomplete restore of the state folder, the agent can say `binding_adfs_record_missing`: the record of AD FS changes, `service-changes-2.jsonl`, is missing. Restore that file. If you do not have it, compare the certificate on every server, set the one you want, and run `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Clear-WorkerHold.ps1" -ServiceChange` in an elevated console. The agent cannot notice a folder that was restored completely from an earlier time. Check the farm yourself then.
- The agent works as SYSTEM. AD FS has to accept that account for its administration, which it does by default (`AllowLocalAdminsServiceAdministration` or `AllowSystemServiceAdministration` is on), and the other servers have to accept PowerShell remoting (TCP 5985) from the computer account of the primary server. If not, the delivery ends with `binding_adfs_farm_unreadable`, before any change. Check `Get-AdfsProperties | Select-Object *Administration*` and `Test-WSMan <server>`. Even a read of the binding connects from the primary server to every server of the farm with that computer account. The account needs administrator rights on the other servers, so whoever controls the primary server controls the whole farm: protect it like the most sensitive of them.
- If the farm gets another server or loses one, the next delivery is refused with `binding_adfs_farm_differs` and the present servers. Create the binding again: an approval covers only the servers it names.
- VERNIMP refuses a farm with an enrolled server that is in inspect-only mode, suspended or blocks deliveries in its local settings, and a production server behind a primary server that is not enrolled as production (`binding_adfs_node_restricted`). It checks this again directly before the change and before a rollback. If a server became protected after the change, a rollback writes nothing. The delivery and its alert then say that the farm still uses the new certificate and which server is in the way.
- A server enrolled with a short name such as `fs2` counts as the farm server `fs2.example.com`, and the change is refused (`binding_adfs_node_short_name`). Enroll that host again with its complete name.
- It cannot know the settings of a server that is not enrolled. The preview and the approval name each of them.
- If another server becomes the primary one, move the AD FS binding to it.

#### Network Policy Server

Network policies that use **Protected EAP (PEAP)** for Wi-Fi, VPN or wired sign-in. Delivery, unattended renewal, roll back and an agent that ended during the export were tried on one server with Windows Server 2025. Versions before it were not. Go through [the checklist](#first-test-on-a-real-network-policy-server) before you rely on it.

1. On the page of the computer allow **Network Policy Server** under **Services the agent may change**.
2. Choose **More → Add a certificate here…**. The agent lists the policies with the certificate each one uses.
3. Select a policy. Clear any other policies selected with it that should keep their current certificate.
4. Choose the certificate to deliver.
5. Review and approve the selected policies. Renewals then go to those policies.

What to know:

- **Devices decide whether they accept the new certificate.** They have to trust its issuer, and those that expect a certain server name need the same name. Set this first with your device management or Group Policy, above all if the issuer changes. Before a delivery VERNIMP names both issuers if they differ. For a new certificate **Add a certificate…** shows only the present issuer, because the new one is not known before it is issued.
- **VERNIMP does not check a sign-in.** The agent reads the setting back after 20 seconds and looks whether the service still runs. Connect one device after the first delivery.
- **The service is not restarted.** It uses the new certificate for new sign-ins within about 15 seconds. A restart would also stop Remote Desktop Gateway on the same computer.
- **If the service does not run after a change,** the policy keeps the new certificate and the delivery says so. The agent never starts the service. Start it with `Start-Service -Name IAS`, and read its event log if it does not keep running. Then open the delivery and choose **Check again**. The delivery needs attention as soon as the agent has said so. VERNIMP never continues a delivery or a roll back to this service by itself, and it confirms no certificate while the service does not run.
- **If you selected the former certificate in `nps.msc`,** the policy keeps it. Each delivery and each roll back changes the policy once. If it has another certificate after that, VERNIMP stops with **Somebody else changed the network policy afterwards** and waits for you. **Check again** reads the policy and, if it has the former certificate, selects the new one once more, because you asked for it. To keep the former one, choose **Roll back**, or leave the delivery as it is. To keep it at the next renewal too, roll back first and then choose **Remove this place…** on the page of the system. Otherwise the renewal selects its new certificate. **Check again** on a roll back selects the former certificate once more. The agent refuses that if VERNIMP never delivered it. Select it in `nps.msc` then.
- **If the agent or the computer stops during the import,** and you select the former certificate by hand before the agent runs again, the agent cannot tell this from an import that never happened. The delivery can then select the new certificate. Check the policy after such a stop.
- **Shared secrets.** Windows can only export and import the whole configuration, with the shared secrets of all RADIUS clients in clear text. The agent keeps this file for moments in a new folder in `C:\Windows\System32\config\systemprofile` and deletes it after each step, at every start and when it is removed. The name of the folder is `VERNIMP-Worker-NPS-` and 32 hexadecimal digits, and it holds only `configuration.xml`. Only SYSTEM can read that file. An administrator can list and delete the folder. If something else lies in such a folder, the agent leaves it there and the delivery says so. Look at it before you remove it. If you do not want that, leave the role **Network Policy Server** off and select the certificate in `nps.msc`.
- **Do not edit in `nps.msc` during a delivery.** The agent reads the configuration directly before it writes, but an edit in that moment is lost: Windows cannot lock it. Wait until the delivery is done, which takes about a minute. If the configuration is another one afterwards than the agent wrote, even by a harmless edit, it holds the change and says what to compare. Until you release it, the agent changes no policy on this server, because each import replaces the configuration of all of them. Every delivery then names the policy with the open change (`binding_nps_held`). In an elevated console on the server, `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Status-Worker.ps1"` shows that change. After you have compared the policy, `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Clear-WorkerHold.ps1" -ServiceChange` releases it. A console that was open before shows the old state until you refresh it.
- **Logging to SQL Server** is not part of the export. Check that setting after the first delivery.
- **Several servers.** Each Network Policy Server has its own agent and gets its own delivery. If you copy the configuration from one server to another, the copy names a certificate that has to be there too.
- The certificate needs the usage server authentication and a common name. Policies with smart card or certificate sign-in (EAP-TLS), with several certificates and connection request policies with their own EAP settings are listed, but not changed.
- **Names.** A policy can have any name of up to 256 characters, and VERNIMP uses it exactly: `Büro` and `büro` are two policies. A name with a control or hidden character or a space at the end cannot be used. The policy stays in the list with this reason. Rename it in `nps.msc` and read the computer again. Policies that an older agent reported can be chosen after the agent is updated and the computer is read again.
- A place keeps the name of its policy. After renaming the policy, add the new name and remove the old place.

##### First test on a real Network Policy Server

Use a server that no user needs, with one client that can sign in with PEAP. If Remote Desktop Gateway runs there, note its state too.

1. Before: `Get-Service IAS,TSGateway`, `netsh nps show np`, the certificate of each policy in `nps.msc`, and the settings under **Accounting**. Keep a backup with `Export-NpsConfiguration` in a protected folder and delete it at the end: it holds the shared secrets.
2. **Inspect now**: every PEAP policy appears as **Network policy …** with its exact name and the right certificate. Policies with smart card sign-in cannot be ticked and say why, and neither can connection request policies, which appear as **Policy …**. The service runs as LocalSystem: `(Get-CimInstance Win32_Service -Filter "Name='IAS'").StartName`.
3. Without the role the delivery is refused and says that the service is not allowed.
4. Deliver to one of two policies with the same certificate. Only this one changes in `nps.msc` after a refresh. The next inspection shows it. `IAS` and `TSGateway` have the same process as before.
5. The client signs in and sees the new certificate, about 15 seconds after the change. Every other policy, RADIUS client, shared secret and the settings under **Accounting** are as before.
6. During a delivery watch the folder `VERNIMP-Worker-NPS-…` in `C:\Windows\System32\config\systemprofile`: an administrator cannot read a file in it, and it is gone afterwards. No log of the agent or Windows has a shared secret: search for one, also in the event log **PowerShell/Operational** if script block or module logging is on.
7. End the agent process between export and import. After its start the folder is gone, and the policy has the old or the new certificate. If the delivery needs attention, choose **Check again**.
8. Change a policy in `nps.msc` while a delivery waits, then let it go on. Both changes are there.
9. Roll back. The client sees the previous certificate again.
10. Stop `IAS` and deliver. Nothing changes. Start it and choose **Check again**: the delivery goes on. Then stop it within 20 seconds after a change: the new certificate stays, and the delivery says that the service does not run. Select the former certificate in `nps.msc`, start the service and wait half an hour: the policy keeps it. **Check again** then selects the new one. Do the same with a roll back. At last deliver without stopping the service and select the former certificate directly after the change: the policy keeps it too.
11. A policy name with an umlaut and `&`, such as `Büro & Gast`, beside one that differs only there, such as `Bäro & Gast`: both appear with their exact names, and a delivery changes only the chosen one.
12. Let one renewal run unattended.

#### Mail services of Exchange

One place renews the certificate of every receive connector, of IMAP, of POP and of the send connectors of one server that use the same certificate. It needs Windows agent 1.1.48 and Exchange Server 2019 or Subscription Edition with the mailbox role. **How Exchange chooses a certificate and the delivery were tested on one server with Subscription Edition.** Mail flow with Exchange Online ([hybrid](#hybrid-with-exchange-online)) is not tested. Go through [the checklist](#first-test-on-a-real-exchange-server) before you rely on it.

1. On the page of the computer allow **Exchange** under **Services the agent may change**, then choose **Inspect now**.
2. Choose **More → Add a certificate here…**, then **Mail services of Exchange**. If the mail services have several certificates, choose the one to replace. Each one says who uses it.
3. Keep every name that a connector uses. Read the review: it lists the services that get the new certificate, the names that are gone and the connectors that Exchange can change as well. It comes from the settings of Exchange at the last inspection, so it also has send connectors, which no port shows. If a connector names its certificate, the review says so, with the commands for it. Then approve.

What the agent does: it installs the new certificate where Exchange does not see it, checks what every service would take, gives Exchange read access to its key, brings it in sight and puts the old one out of sight. It changes no setting of Exchange. Exchange follows within seconds and nothing restarts. If a port does not show the expected certificate after 15 seconds, or does not answer, the agent goes back to the old certificate. That has ended only when every port shows its former certificate again. Until then the agent keeps the change open, asks again and changes no other mail service. If it cannot read something, it writes nothing more and looks again.

What to know:

- **Exchange looks for exact names.** A connector without a chosen certificate takes one that has exactly its FQDN. A wildcard counts only for IMAP and POP. If a service would lose its certificate, the agent changes nothing and names the service.
- **A service with another certificate keeps it.** If the new certificate has its name too, Exchange would move it, and the agent refuses. The connectors between servers (transport role HubTransport, normally ports 2525 and 465) are the exception: they may move, because servers accept each other's certificates there, and the review lists them.
- **Every running service has to answer first.** The agent asks each port before it changes anything. If one does not answer, it changes nothing, because it could not check that port afterwards either. IMAP and POP that are stopped do not count.
- **At most 60 connector ports and send connectors.** With more the inspection does not list the services completely, and VERNIMP does not offer Exchange for a change.
- **The computer has to trust the new certificate.** Install the root and intermediate certificates of your authority first.
- **The old certificate is hidden, not deleted.** It keeps its key and still works for websites, Remote Desktop and everything else that has its thumbprint. Windows shows it in `certlm.msc` under *View → Options → Archived certificates*. Programs that search the certificate store do not find it.
- **The access to the key stays.** Exchange reads keys through the Windows account NETWORK SERVICE. The agent gives this account read access to the key of the new certificate and never takes it back. After a delivery that was taken back, the new certificate is hidden again, unless IIS or the connection between Exchange servers uses it. If it stays visible, check the connectors between servers.
- **The website is a place of its own.** Tick it as well if it uses the same certificate. IIS can get the new certificate first: then the mail services may follow at once, and the delivery to Exchange goes on from there.
- **IIS or Remote Desktop on the same computer after Exchange.** If Exchange is waiting, for example after a refusal, these services use the new certificate while it is still hidden. That works.
- **Connectors that name their certificate** need a new one with the same issuer and subject. See [below](#connectors-that-name-their-certificate).
- **Send connectors** cannot be checked: no port shows their certificate. The review says so.
- **The check is local.** The agent asks the ports from the server itself, and another receive connector can take that call than the one that takes mail from outside. A finished delivery proves what these ports show. It does not prove the mail flow with other organizations or with Exchange Online.
- **The internal transport certificate** is never hidden. If a connector would keep it for that reason, the agent refuses. It also refuses if Exchange does not say which one it is. The agent reads this again directly before it hides anything.
- **One place for each server.** Several servers behind one name each need the agent and a place, all with the same certificate. A second certificate of the mail services on the same server cannot have a place of its own.
- **Roll back** gives each service the certificate it had before the last delivery, also a connector that had moved by itself. If the new certificate was visible before, for example for IIS, a connector between servers can keep it.
- Do not change connectors or certificates in Exchange during a delivery. The agent reads everything again before each step. If the old certificate must not be hidden any more, it goes back.
- Exchange authentication (OAuth), federation certificates and Edge servers are not covered.

##### A certificate for another service on the same computer

When the agent installs a certificate for IIS, Remote Desktop, WinRM, HTTP.sys or the Windows certificate store, Exchange can see it too. Mail services can start serving it within seconds, even if the agent has no permission to change Exchange. This can happen again at each renewal. Only a delivery to **Mail services of Exchange** starts with a hidden import and checks what the mail services would take.

If the certificate covers the computer’s registered name, the review and the standing approval list the mail services that might switch. An exact name can match a receive connector, IMAP or POP. A wildcard counts only for IMAP and POP. The inspection reports connector ports and labels, without the DNS name each connector uses. A connector that names its certificate selects by issuer and subject. Exchange decides what it serves.

Open the computer and choose **Inspect now** if the list is incomplete, missing or at least eight days old. An agent before version 1.1.46 does not report Exchange: update it first. A member of a team sees the warning without the mail services, because the inventory of the computer is closed to teams. If the last inspection found no Exchange installation, there is no warning, however old that inspection is. Inspect again after installing Exchange. Check any other names used by the mail services yourself. To manage the switch, deliver to **Mail services of Exchange** on purpose. Otherwise use a certificate that does not cover the names used for mail, or continue if a switch is acceptable.

##### Connectors that name their certificate

An administrator can name a certificate at a connector, by its issuer and subject (`TlsCertificateName`). The Hybrid Configuration Wizard does this. VERNIMP does not write to connectors. If the new certificate has the same issuer and subject, everything works. If not, the agent refuses before it imports or changes anything, and names the connectors.

**Is the server part of a hybrid deployment with Exchange Online? Then do not run these commands at its connectors.** Read [Hybrid with Exchange Online](#hybrid-with-exchange-online) first.

The place page and the review show these connectors before you save, with the commands. An Exchange administrator runs them in the Exchange Management Shell:

```powershell
Get-ReceiveConnector -Server $env:COMPUTERNAME | Where-Object TlsCertificateName | Format-List Name,Guid,Fqdn,TlsCertificateName
Get-SendConnector | Where-Object TlsCertificateName | Format-List Name,Guid,Fqdn,TlsCertificateName

Set-ReceiveConnector -Identity '<Guid>' -TlsCertificateName $null
Set-SendConnector -Identity '<Guid>' -Fqdn '<name in the certificate>' -TlsCertificateName $null
```

- Without the name Exchange looks for the FQDN of the connector. That name has to be in the certificate.
- A send connector belongs to the whole organization. The change counts for every server that uses it, and other servers see the name after `-Fqdn`.
- A public certificate authority with ACME can change its issuer at any renewal. VERNIMP cannot renew this server by itself while a connector names an issuer.
- If a connector has to keep a name, enter the one of the new certificate before you choose **Check again**. Until the delivery ends, that connector has no certificate.

##### Hybrid with Exchange Online

**Not tested with VERNIMP.** The Hybrid Configuration Wizard names a certificate at the receive connector that takes mail from Exchange Online and at the send connector **Outbound to Office 365**. Exchange Online expects a certificate of a public authority there. A certificate of an internal authority does not work for this.

- **Same issuer and subject:** the connectors need no change. VERNIMP can deliver the certificate.
- **Another issuer or subject:** VERNIMP refuses and names the connectors. Do not clear the name. Follow Microsoft's guide [Renew TLS certificates in an Exchange Hybrid deployment](https://learn.microsoft.com/en-us/exchange/renew-certificates-exchange-hybrid-deployment): install the new certificate, then run the wizard again and choose it. With several servers or an Edge server, the guide has more steps.
- **Before you change anything,** note `Name`, `Guid`, `Fqdn` and `TlsCertificateName` of both connectors. Keep the old certificate with its key until mail works in both directions.
- **Afterwards** send a message in each direction. Then compare the thumbprint in the [protocol logs](https://learn.microsoft.com/en-us/exchange/mail-flow/connectors/analyze-protocol-logs) of the send and the receive connector with the new certificate. VERNIMP cannot see this.

##### If the agent refuses or stops

| Cause | What to do |
| --- | --- |
| `binding_exchange_loses` | Issue the certificate with every name of the old one, or remove the other certificate that Exchange would take. |
| `binding_exchange_moves` | Leave the name of that service out of the certificate, or give the service another name in Exchange. |
| `binding_exchange_unclear` | Two certificates with this name began at the same moment, or one has ended and is still there. Remove the one that nothing needs. |
| `binding_exchange_untrusted` | Install the certificate of the authority that is named. |
| `binding_exchange_named` | These connectors name another issuer or subject. Nothing was imported or changed. In a hybrid deployment do not clear the name, see [Hybrid with Exchange Online](#hybrid-with-exchange-online). A long list ends with `and N more`: the first command there shows all of them. See [Connectors that name their certificate](#connectors-that-name-their-certificate). |
| `binding_exchange_internal` | Exchange does not say which certificate its servers use between each other. Check that `Get-TransportService -Identity $env:COMPUTERNAME` shows an `InternalTransportCertificateThumbprint`. |
| `binding_exchange_not_used` | No mail service uses the certificate to replace or the one of the last delivery any more. The agent does not guess which one is meant. Inspect the computer, remove the place and add it again. |
| `binding_exchange_unexpected` | The port shows another certificate than the settings say. Restart that service at a suitable time. |
| `binding_exchange_no_answer` | The port did not answer, and nothing was changed. Check that its service runs. Remove the port from the connector if nothing uses it. |
| `binding_exchange_not_back` | The settings from before are back, but this port does not show its former certificate yet. The agent asks again by itself. If it stays like this, restart the service of this port. |
| `binding_exchange_shell` | Check that the Exchange services run and that the Exchange Management Shell opens. |
| `binding_exchange_not_taken` | The previous certificate is in use again. The new one is hidden again, unless IIS or the connection between Exchange servers uses it. If it stays visible, check the connectors between servers. The access to its key that the agent gave NETWORK SERVICE stays. The event log says why Exchange refused the certificate. |
| `binding_exchange_unreadable` | Check that the Exchange services run and the Exchange Management Shell opens. If a connector is missing, let Exchange finish starting and choose **Check again**. **Repeat of a completed delivery** — there is nothing to release. A permanently removed connector prevents confirmation of the old list. The next certificate version uses the current connectors. **Unfinished change** — the change stays on hold. When the Front End Transport service is running, the agent checks again automatically, at most once every two minutes. If a connector was permanently removed, check the remaining connectors, IMAP and POP before using the release command below. |
| `binding_exchange_record_missing` | Restore `service-changes-4.jsonl` in the state folder. If you do not have it, check each connector, IMAP and POP, and release the change with `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Clear-WorkerHold.ps1" -ServiceChange`. Check every service it lists before you type `CLEAR`. It releases all of them. |
| `import_exchange_leaf` | The new certificate is in the store without its key. Remove it there, then deliver again. |

##### First test on a real Exchange Server

Use a server that no user needs.

1. Before: note `Get-ReceiveConnector` and `Get-SendConnector` with `Name`, `Fqdn` and `TlsCertificateName`, `Get-ExchangeCertificate`, and the certificate that each port shows.
2. Choose **Inspect now**, then **More → Add a certificate here…**. The certificates to choose from name the right services.
3. Without the role **Exchange** the delivery is refused.
4. Deliver a certificate with the names of the old one. Every service in the review shows it, every other one is as before, and no service of Exchange has restarted. Send and receive a message.
5. Leave out a name that a connector uses. The delivery is refused with the name of that connector, and nothing has changed.
6. Let a connector name the old certificate. A new one with the same issuer and subject is delivered. One with another issuer is refused with the name of the connector, and it is not in the certificate store.
7. Roll back. Every service is as before.
8. End the agent process during a delivery. After its start every service has either the old or the new certificate, never a mixture.
9. After a delivery that was taken back, `certlm.msc` shows the new certificate only under **Archived certificates**, unless IIS or the connection between Exchange servers uses it. NETWORK SERVICE still has the read access to its key that the agent gave.
10. Let one renewal run unattended.

#### Web Application Proxy

The binding takes no values. It changes the certificate for AD FS sign-in on this proxy only.

1. Deliver the new certificate to AD FS first, with an **AD FS farm** binding or with `Set-AdfsSslCertificate` on the primary server.
2. Add a **Web Application Proxy** binding on every proxy, all for the same certificate. Under **Endpoints to check live**, enter each proxy by its own address with the name of the federation service as SNI.
3. Deliver to the proxies.

- The certificate must contain every name that the proxy has a binding for now (`binding_certificate_names`).
- Assign the new certificate to published applications with `Set-WebApplicationProxyApplication`. That setting applies to all proxies, so install the certificate on all of them first.
- If the certificate of a proxy has already expired, its command can fail. Microsoft then asks for a new setup of the proxy with `Install-WebApplicationProxy`.

### nginx on Linux

nginx reads:

```nginx
ssl_certificate     /etc/web-tls/fullchain.pem;
ssl_certificate_key /etc/web-tls/server.key;
```

1. Grant `/etc/web-tls` and `nginx.service` as shown in [Local delivery scope](#local-delivery-scope).
2. In **Systems**, open the computer and choose **More → Add a certificate here…**. Tick the nginx site. If it is not in the list, open **The place is not listed** and choose **Linux nginx certificate files and reload**.
3. Enter:

   | Field | Value |
   | --- | --- |
   | Systemd unit | `nginx.service` |
   | Full chain path | `/etc/web-tls/fullchain.pem` |
   | Private key path | `/etc/web-tls/server.key` |

   Leave owner, group and mode blank to use root and the defaults: `0644` for public files, `0600` for keys.
4. Under **Endpoints to check**, enter host `www.example.net` and port `443`.
5. Preview, approve and deliver.

The agent writes each file to a temporary file in the same directory, then renames it into place. It then runs `/usr/sbin/nginx -t` in a sandboxed test unit and reloads nginx only if the test passes. If the test fails, the agent restores the previous files and reports `linux_config_test_failed`.

### Java PKCS#12 service on Linux

Use the existing **Service that reads a PKCS#12 file** binding (`pkcs12_unit`) for a Java service that terminates TLS itself. The setup guide already covers the host and binding. The service configuration, credentials and local test stay under host administrator control. Try the entire sequence in staging first.

1. Configure the service to load a dedicated PKCS#12 file on startup, with automatic selection of its only key and one password for the store and key. Use a static non-root account and private group. Exclude file watchers, JKS, shared stores, fixed aliases, multiple keys, client trust stores and certificate managers that could overwrite this file. Keep a working copy and confirm restart is acceptable. A restart can interrupt clients.
2. Provision the same high-entropy password locally through your secret manager and with **Store PKCS#12 password…** on the page of the computer. This example uses a root-owned regular file at `/etc/portal-private/store.pass` readable only by root and the service group (`0640`, parent `0750`), outside the agent's grant. The Java check accepts 1 to 256 printable ASCII characters without spaces. Use at least 32 randomly generated characters. Enter the value without a line ending in VERNIMP. Only the local file may end with one LF or CRLF, and only if the service strips it too. Never pass the value in command arguments, JVM options, environment variables or logs. Save the returned **Password reference** for the binding.
3. Compile [CheckKeyStore.java](../../worker/java/CheckKeyStore.java) with a JDK supporting `--release 8` on a trusted build machine. Deploy only the class to a dedicated root-owned directory. The check opens the store as the service user, verifies a signature with the leaf and initialises Java's TLS key managers. It cannot check routing or the running listener.

   ```sh
   javac --release 8 CheckKeyStore.java
   sudo install -d -o root -g root -m 0755 /usr/local/lib/portal-check
   sudo install -o root -g root -m 0644 CheckKeyStore.class /usr/local/lib/portal-check/
   ```

4. Replace the sample user and group IDs (`1201`), unit and paths below with the service's actual values. Keep all parent directories root-owned and unwritable by the service. The service group needs read and search access on the keystore directory. The Java check refuses any extra entry there, including backups and hidden files. Confirm the configured JVM and `setpriv` paths. The agent starts the local test as root, so drop privileges before Java starts.

   Before granting delivery, run the command starting at `/usr/bin/setpriv` as root against a working store and confirm exit status zero. If the destination is empty, test a working copy in a separate, equally protected directory outside the grant. Substitute its absolute path for this trial only. Keep the approved command pointed at the final destination. Plan how to restore service if that destination becomes empty again.

   ```sh
   sudo install -d -o root -g 1201 -m 0750 /etc/portal-tls
   sudo vernimp-agent allow --path /etc/portal-tls --uids 0 --gids 1201
   sudo vernimp-agent allow --unit portal.service --profile pkcs12_unit --action restart -- \
     /usr/bin/setpriv --reuid=1201 --regid=1201 --clear-groups -- \
     /usr/bin/java -cp /usr/local/lib/portal-check CheckKeyStore \
     /etc/portal-tls/service.p12 /etc/portal-private/store.pass
   ```

5. After the next poll, confirm **PKCS#12 activation allowed** for the unit. On the page of the system, choose **More → Add a certificate here…**. Under **The place is not listed**, select the service, the unit and `/etc/portal-tls/service.p12`. Enter the password in the row of the place. Set UID `0`, GID `1201` and mode `0640`. An existing store must also have the permitted owner and group and open with the same password in the agent's PKCS#12 decoder. Use the actual host, TLS port and SNI under **Endpoints to check**.
6. **Before approval, compare the exact absolute keystore path in the application, the local test command and the binding preview.** Stop on any difference. VERNIMP checks the directory grant and the unit separately. A delivery to another allowed directory could leave a working old file under test. Once all three paths match, approve and deliver. Under **Check live**, compare the served fingerprint with **Intended** and review the name and chain separately.
7. On renewal, keep the same binding and password. Confirm the standing approval covers this certificate and binding where required. The agent replaces the file, checks it and restarts the unit on success. Repeat the live check. For failure or rollback, follow [the Java runbook](../RUNBOOK.md#check-a-java-keystore-binding).

#### Recover a Java keystore

For `linux_activation_unknown`, stop further deliveries. Check the service, listener, files and agent journal before deciding whether to undo the change. Determine whether a keystore existed **before** this delivery. If uncertain, keep the application running and investigate before recovery.

- **Previous file available.** To undo a pending activation, run `sudo vernimp-agent recover-files`. On successful restoration the agent stays stopped. It runs neither the Java test nor the application restart. Confirm the restored bytes, ownership and mode. Run the full `setpriv` check as in step 4 with the final paths. Only after it passes, restart the application under supervision.
- **Previously empty path.** Recovery removes the new keystore, which may be the only copy the running application can load. Arrange a tested way to restore service and its credentials before using `recover-files`. Never restart with the file missing. Restore a working configuration and keystore, confirm permissions and run the same check as the service user before any controlled restart.

If recovery reports a mismatch or the check fails, keep deliveries paused and reconcile the files and service. After a successful restoration and controlled restart, check the listener's fingerprint, name and chain with **Check live** and test application health separately. Then start the stopped agent with `sudo systemctl start vernimp-agent.service`, confirm contact and review any pending work.

#### Test the Java setup

From the repository root, put `javac` from JDK 21 and the target `java` on PATH. The first command prints both versions and exercises JSSE over loopback with temporary keys and an isolated CA. Run it explicitly for each target runtime. The Linux tests use a simulated systemd and model the local check with the Go decoder.

```sh
go run ./internal/testutil/javakeystore
go test ./internal/agent -count=1 -run '^TestLinux(JavaKeystoreLifecycle|PKCS12DeliveryReadsLeafAndRestoresExactPreviousFile)$'
```

In an isolated lab, use the actual application, test unit, JVM, service UID, private GID, cleared supplementary groups and file modes. Record the following checks before rollout.

1. Preview a different filename in the same allowed directory. Reject the mismatch before approval. In a separate test directory, confirm the checker refuses an extra file alongside a working store.
2. Exercise first delivery, renewal and approved rollback. For each, confirm the local test precedes the restart, observe the expected listener with the VERNIMP server probe and check application health.
3. Give the local test an incorrect lab password during renewal. Confirm `linux_config_test_failed`, byte-for-byte restoration, unchanged listener and no restart. Restore the correct password.
4. Rehearse interrupted activation with and without a predecessor. Follow [Java recovery](#recover-a-java-keystore) for both cases and confirm that restoration alone leaves the agent stopped.

### Caddy, Dovecot and Postfix on Linux

These are setup templates for an existing `generic_unit` grant. They help you pair a certificate with an already configured service. They cannot install a service, change its configuration, grant access, or send a command to the host.

| Template | Required local setup | Server live check |
| --- | --- | --- |
| Caddy HTTPS | `caddy.service` uses a dedicated static account and an explicit certificate and key in its Caddyfile. The approved activation must reread the files even if the configuration text has not changed. Exclude automatic certificate management for this site. | HTTPS on TCP 443 |
| Dovecot IMAPS | `dovecot.service` runs a master that reads the full chain and separate key as root, then serves implicit TLS to IMAP clients. | IMAPS on TCP 993 |
| Postfix SMTP STARTTLS | `postfix.service` reads separate full chain and key files as root. The SMTP listener advertises STARTTLS and loads those files after local activation. | SMTP STARTTLS on TCP 25 |

The Postfix template has only synthetic coverage. Confirm the unit, configuration test, file format, ownership and reload behavior for your installed version in a lab. The template does not configure Postfix. Submission on 587 and implicit TLS on 465 are outside this template.

1. Check the [local delivery scope](#local-delivery-scope) with the host administrator. Use a dedicated root-owned directory for each service, with two distinct, regular PEM files. Keep the existing working pair for the first preview. Confirm the service accepts the agent's PKCS#8 key format and that no other process rotates these files.
2. Verify the unit's **local** configuration test against the same trusted configuration the service loads. For example, a host administrator might have pinned `/usr/bin/caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile` or `/usr/bin/doveconf -n -c /etc/dovecot/dovecot.conf`. Check the installed paths and version locally. The test runs as root under the agent's test unit with a limited environment. Only use trusted binaries, modules and configuration files. Keep test output private. A configuration parse alone cannot prove that the service account can read the key or that the listener serves it.
3. After the next poll, open the system and choose **More → Add a certificate here…**. Under **The place is not listed**, choose **Other systemd service (PEM files)**, then the unit. A matching unit and at least one directory must appear in the active host's report. The report cannot confirm a generic unit's exact profile, test or activation action. Check these on the host. A restart can interrupt clients.
4. Enter the actual **Full chain path** and **Private key path**. For Caddy, enter the dedicated account's numeric **Service account UID**. The key uses that UID for Caddy or root for Dovecot and Postfix, group 0 and mode `0600`. The chain uses root and mode `0644`. Check that directory traversal and local ownership rules permit this layout.
5. Under **Endpoints to check**, enter the service's own address and TLS server name. Keep the port shown above. A proxy that terminates TLS needs its own binding. Only the Postfix template and the service list of the host select another protocol, for example for PostgreSQL, FTP or Zabbix, in `option.probe_protocol`. Manual and older bindings continue to use direct TLS, even on TCP 25. Discovery results never verify delivery.
6. [Inspect and preview before allowing delivery](#inspect-and-confirm-before-delivery). After delivery, compare the live fingerprint, name and trust results. See [recovery for these templates](../RUNBOOK.md#check-a-caddy-dovecot-or-postfix-binding) if the live result differs.

### Traefik and Envoy on Linux

Use these templates for a systemd service that terminates client TLS on this host. They create ordinary `generic_unit` bindings. VERNIMP supplies the two PEM files. It cannot configure routing, change a proxy's certificate source, install a validator or issue a proxy command. Coverage is synthetic. Test your installed version and recovery procedure in an isolated lab first.

| Service template | Check on the host before pairing |
| --- | --- |
| **Traefik HTTPS** | `traefik.service` uses the file provider. Trace the site's TLS configuration to the exact `certFile` and `keyFile`. Exclude TLS passthrough and sites where an ACME resolver owns the certificate. Confirm the local test includes the dynamic configuration. |
| **Envoy HTTPS** | `envoy.service` terminates downstream TLS. Trace the server name to the listener's filter chain and its local certificate chain and key files. Exclude upstream client credentials, inline keys and secrets supplied by the Secret Discovery Service (SDS). |

1. Start with a working pair of regular files in a dedicated [allowed directory](#local-delivery-scope). Confirm a static, non-root service account, directory traversal, PKCS#8 key support and a local `generic_unit` grant for that exact unit. Check that the existing test validates the live configuration and the permitted reload or restart rereads both files even when configuration text is unchanged. A restart can interrupt clients. The agent replaces files individually before testing. Exclude setups where a watcher can activate a partial or untested pair.
2. In **Systems → Agents**, open the Linux computer. Under **The agent on this computer**, check its last contact and scope, then choose **Inspect now**. Suggestions use the reported unit and directory scope. A unit name alone cannot establish the exact local profile, file ownership rules, test, activation or installed software. Confirm those locally.
3. On the page of the system, choose **More → Add a certificate here…**. Under **The place is not listed**, choose **Other systemd service (PEM files)** and select the unit of the proxy. Enter its **Full chain path**, **Private key path** and numeric **Service account UID**. The full chain uses root and mode `0644`. The key uses that UID and mode `0600`. Both use group 0. Check the local rules for both existing and replacement files.
4. Under **Endpoints to check**, use the address of this proxy instance as reachable from VERNIMP. For example, use host `edge01.example.test`, port `8443` and server name `shop.example.test` if that is where the site terminates TLS. Port `443` is a suggestion. The server name defaults to the host, so enter the actual client DNS name when it differs. Avoid the backend, admin interface and any load balancer that terminates TLS elsewhere.
5. Review the pairing and choose **Create place**. [Inspect, preview and check queued deliveries before allowing delivery](#inspect-and-confirm-before-delivery). Obtain the named approvals required in production. After delivery use **Check live**. Compare the intended SHA-256 with the certificate served at every endpoint. Only the server's live probe can verify delivery. Review the name and chain trust separately. Test the application route independently. See [proxy recovery](../RUNBOOK.md#check-a-traefik-or-envoy-binding) for a mismatch.

### OpenClaw Gateway on Linux

Use this binding when an OpenClaw Gateway system service with a static account terminates TLS itself. If a reverse proxy terminates TLS, bind the proxy instead.

1. In the gateway configuration, enable `gateway.tls.enabled`, set `autoGenerate` to `false`, and point `certPath` and `keyPath` at separate files in a dedicated directory, for example `/etc/openclaw/tls/fullchain.pem` and `/etc/openclaw/tls/gateway.key`. See the [OpenClaw gateway TLS settings](https://docs.openclaw.ai/gateway/config-gateway#gatewaytls). Keep a working certificate in place for the first start.
2. Grant the directory and the gateway's systemd unit. Use the unit name your installation actually uses:

   ```sh
   sudo vernimp-agent allow --path /etc/openclaw/tls
   sudo vernimp-agent allow --unit openclaw-gateway.service --profile openclaw_gateway
   ```

   By default the agent runs no service command, because the gateway watches its TLS files. If your gateway does not watch them, add `--action restart`. A restart interrupts clients.
3. After the next poll, check **Local certificate delivery scope** on the page of the computer for **OpenClaw Gateway TLS allowed**.
4. In **Systems**, open the computer and choose **More → Add a certificate here…**. Under **The place is not listed**, choose **OpenClaw Gateway TLS (Linux)**. Check the **Approved systemd unit**, then enter the same two paths. Leave the key owner, group and mode blank. The key then belongs to the service account with mode `0600`. If there is already a certificate, its private key must be beside it with mode `0600`, `0640`, `0400` or `0440`, and the service account must be able to read both files. Otherwise a rollback could not restore them, and the agent refuses the delivery with `linux_previous_files_not_restorable` before it changes anything.
5. Under **Endpoints to check**, enter the address and port where the gateway itself serves TLS, as set in its configuration. Preview, approve and deliver.

## Certificate requests to AD CS

A Windows agent on a domain-joined computer can request certificates from Microsoft AD CS with its computer account. [Microsoft AD CS](../issuers/README.md#microsoft-ad-cs) in the issuer guide describes the CA side. This needs Windows worker 1.1.41 or later.

**Allow it on the computer.** Only a local administrator can allow requests. Without this permission or a local list of allowed pairs, the agent refuses every request.

- In the setup wizard, open **Enrollment code and certificate requests** and select **Allow certificate requests to Microsoft AD CS through this computer**. It is off by default. Silent setup never turns it on.
- With Windows scripts 1.1.55 or later, right-click the VERNIMP tray icon. Under **Certificate requests to AD CS**, choose **Allow…** or **Stop allowing…**. Approve the Windows prompt, check the computer and server, then choose **Allow requests** or **Stop allowing** on the page. Declining the prompt or closing the page without choosing leaves the setting alone.
- If the tray has no such command, run setup again from **Systems → Agents**. While delivery is stopped, setup opens with the page for delivery. On a domain controller it otherwise opens with the page for the first LDAPS setup. Choose **Certificate requests…** there first.

The tray menu and **Status** show **allowed**, **not allowed** or **unknown**. Choose **Review…** if the tray cannot tell. The service may be stopped, the permission may be unreadable, or a local file may decide which requests are allowed. **Stop allowing** withdraws the setup permission only. The pairs in `adcs-operations.json` still apply while that file is present.

The page records the decision and the administrator’s Windows account in `%ProgramData%\VERNIMP-Worker\worker.log`. The console shows **AD CS certificate requests** at the next contact with the service. Start **VERNIMP Agent** in Windows Services if it is stopped.

If Windows ends while the page opened from the tray is still open, a folder whose name starts with `.consent-` can stay in `C:\Program Files\VERNIMP Agent`. It holds a copy of the page and no secrets. A local administrator can delete it when no such page is open.

**How often such an agent asks.** An idle agent asks the server every 30 to 35 seconds. If its CA is used by an enabled SCEP or EST profile and the agent may request certificates, it waits at the server instead: the server answers after 6 seconds, or as soon as a device needs a certificate, and the agent asks again a second later. This is one outgoing connection at a time to the same address and port as before, about 500 requests an hour instead of 110. A proxy or firewall in between must allow an answer to take 6 seconds. The agent needs the version that came with this server. All other computers keep their interval.

**The agent must not be read-only.** An agent that runs as a Windows service follows the mode in the console, so **Allow delivery…** on the host is enough. An agent that runs as a scheduled task, installed with `Install-Worker.ps1`, also has a mode of its own on the computer. It starts read-only, and the console cannot change or show that. Such an agent reads the templates and reports that requests are allowed, but refuses each request with `worker_read_only`. In an elevated console, `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\Status-Worker.ps1"` shows it as **Local mode**. To change it, a local administrator extracts the Windows agent ZIP from **Agents**, opens Windows PowerShell as administrator in that folder and runs the installer again with the values of the installation:

```powershell
.\Install-Worker.ps1 -ServerUrl 'https://vernimp.example.test:8443' -HostName 'enroll01.example.test' -RootFile "$env:ProgramData\VERNIMP-Worker\root.cer" -RootFingerprint '<SHA-256 of the root>' -EnableDelivery
```

It asks for the word `ENABLE`. This also allows deliveries to this computer, as far as the console allows them.

Which CAs and templates the agent uses then follows from the CAs in the console that name it. The server sends the pair and the allowed names with each request, and the agent checks the names in the request against them.

**Limit it further with a file.** The file `adcs-operations.json` in the protected data directory of the agent, `%ProgramData%\VERNIMP-Worker`, is optional. If it exists, the agent uses only the pairs in it, with or without the step above:

```json
{"enrollment":[{"ca_config":"ca01.example.test\\Example Issuing CA","template":"ExampleTLS","allowed_suffixes":["svc.example.test"]}]}
```

`allowed_suffixes` is optional. When it is set, the agent refuses names outside those suffixes and refuses wildcards. A file that cannot be read stops every request. Use the file where a compromised VERNIMP server must not be able to reach other templates: without it, the server decides which pairs and names an agent that allows requests will use. Agents before 1.1.41 need the file.

### Limits for devices

Requests of SCEP and EST devices need worker 1.1.42 or later. The server sends the names and uses of the profile with each request, and the agent refuses everything outside them. It also refuses extensions it does not know, requests for a CA or enrollment agent certificate, and the Windows account extension `1.3.6.1.4.1.311.25.2`. It does not hand over a certificate whose subject key identifier is not computed from its key.

If `adcs-operations.json` exists, a pair serves devices only with its own `devices` limits. A request must then fit both. Without the file, a request with an email address, also in the subject, a user principal name or a Windows account identifier is refused, because such a name can stand for a Windows account.

```json
{"enrollment":[{
  "ca_config":"ca01.example.test\\Example Issuing CA",
  "template":"ExampleDevices",
  "devices":{
    "usages":["client_auth"],
    "dns_suffixes":["devices.example.test"],
    "subject":["O=Example"]
  }
}]}
```

| Limit | What it allows |
| --- | --- |
| `usages` | `client_auth`, `server_auth` or both |
| `common_names` | Common names. An asterisk stands for any text. A common name that equals an allowed alternative name needs no entry. |
| `dns_names` | Exact DNS names. Enter a wildcard name to allow exactly that one. |
| `dns_suffixes` | DNS names below these domains |
| `ip_ranges` | Addresses or ranges such as `192.0.2.0/24` |
| `email_domains`, `upn_suffixes` | Email addresses and user principal names of these domains |
| `uri_prefixes` | URIs that start with these parts |
| `subject` | Further subject fields, one `FIELD=value` each, with an asterisk for any text |

A kind of name without an entry is refused. A pair with `devices` and without `allowed_suffixes` holds these limits for every other request too.

**Check it.** Open the computer under **Systems**. **AD CS certificate requests** shows **Allowed**, **Not allowed**, **Limited by a local file** or **Local file cannot be used**. For **Not allowed**, it also says what a local administrator does there and offers the setup. `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Status-Worker.ps1"` shows the same on the computer, in an elevated console.

**What the agent reads.** For the AD CS form, the agent reads the enrollment services and certificate templates of its own forest over signed and encrypted LDAP. This changes nothing and works even if the agent may only inspect and lacks the permission above. It reports names, usages, periods, key settings, CA certificates and whether its computer account may enroll.

## File protection

| | Windows | Linux |
| --- | --- | --- |
| Agent state | `%ProgramData%\VERNIMP-Worker`, owned by SYSTEM or Administrators and accessible only to them | `/etc/vernimp-agent` and `/var/lib/vernimp-agent`, mode `0700`. The identity key and state files are mode `0600`. |
| Delivered keys | Imported as non-exportable keys in the machine store. No PFX or key file is written to disk. | Temporary files are created with mode `0600` at most. The final mode, `0600` or `0640`, and the owner are set before the file is renamed into place. |
| Keys made on the computer | With Windows scripts 1.1.53 or later. If you chose this for a certificate, the agent makes a non-exportable machine key in the Microsoft Software Key Storage Provider. The server gets only the certificate request. A key whose certificate never arrives is removed after 90 days, if the agent can prove that nothing uses it. [Supported services and recovery](../RUNBOOK.md#make-the-private-key-on-the-computer) | If you chose this for a certificate, the agent makes the key and keeps it encrypted in `/var/lib/vernimp-agent` (mode `0600`) until its certificate arrives. The server gets only the certificate request. A key whose certificate never arrives is removed after 90 days. |
| Destination checks | The agent refuses a certificate whose key it did not deliver. | The agent refuses symlinks, hard links, POSIX access ACLs and paths outside allowed directories. |
| Change record | A journal records each intent before it happens and each result afterwards. | The agent records the previous bytes, owner, mode and SHA-256 of every file before replacing it. |

A key that was made on the computer never leaves it through VERNIMP. It is still a file: root and the service that uses it can read it. See [Make the private key on the computer](../RUNBOOK.md#make-the-private-key-on-the-computer).

The Linux service runs with `ProtectSystem=strict`, `NoNewPrivileges` and a system-call filter. It can write only to its own state and the allowed certificate directories. Both agents run with full system rights (root or SYSTEM), so treat the host's administrator accounts as part of your certificate trust.

## Updates

Open the computer under **Systems → Agents**. Expand **The agent on this computer** to see the running version. Under **Technical details → Agent updates**, compare **Version in this release** with the installed version and review **Update policy**. Choose **How the agent is updated…** to change the policy. To update manually, choose **Update the agent to** followed by the version shown. This needs a single-use approval naming the computer, version and SHA-256.

Update the server before the agents. An older server can refuse what a newer agent sends, see [Update the server before the agents](../RUNBOOK.md#update-the-server-before-the-agents).

The agent downloads the new executable over its own connection and checks the digest. A watchdog then restarts the agent and waits up to ten minutes for an authenticated contact from the new version. If none arrives, the watchdog restores the previous executable automatically. Identity, journal and mode stay as they were.

On Linux, a root user must also allow each update locally with the version and SHA-256 taken from a release record you trust:

```sh
sudo vernimp-agent allow --update-sha256 HEX --update-version 1.2.3
```

On Windows you can also run the current `VERNIMP-Setup.exe` on the host and choose **Update agent**, for example when the agent is too old to connect or [a script of the agent is missing](#a-script-of-the-agent-is-missing). The service keeps its key, its identity and what the computer allows. If the new version does not start, setup puts the previous one back. If it starts too late and has already changed the identity of the computer, it stays installed; run setup again.

**Release signing is optional.** It applies only if your server and hosts are configured with publisher pins and you install signed releases. In that case the agent checks the release signature for the exact version and SHA-256 before it downloads anything, and refuses on any mismatch. Without pins, the agent trusts the digest it receives from its pinned server over mutual TLS. The Windows executable has no Authenticode signature unless your publisher signs it.

## License texts

Every agent contains its license, the copyright notice and the licenses of the third-party components. Run `vernimp-agent licenses` on Linux or `vernimp-agent.exe licenses` on Windows to print them.

## Roll back safely

- **A failed agent update** rolls back by itself, as described above. A digest that was rolled back is not offered again without a specific manual approval.
- **An older agent by hand** must be 1.1.43 or later once the Windows agent trusts [the root of its tenant](../RUNBOOK.md#the-root-that-agents-trust). Earlier releases do not know that root and cannot connect with it. The current installer refuses them, also with `-AllowDowngrade`. The installer of an earlier release does not know this, so never use `-AllowDowngrade` with one.
- **A failed configuration test on Linux** restores the previous files before any reload.
- **A failed reload or restart on Linux** has special handling for [MySQL and MariaDB](../RUNBOOK.md#check-a-mysql-or-mariadb-binding). After a first reload rejection the agent checks the live certificate and sends no second reload. For other services the agent restores the previous files and activates the unit once more. For a service without a live check, a unit that does not keep running after the restart counts as failed too. Check the unit with `systemctl status` before you retry. The agent does not repeat the failed activation until the server has confirmed its report.
- **An approved rollback** puts back the previous certificate set. It changes nothing if the files or binding were changed outside VERNIMP since the last delivery. On Linux the agent then reports `linux_file_set_changed`. On Windows it refuses the rollback.
- **An interrupted service reload or restart on Linux**, or one that also fails with the previous files, holds further writes as `linux_activation_unknown`. Check the files and the service. For Java, follow [Java recovery](#recover-a-java-keystore). To restore a pending activation, `sudo vernimp-agent recover-files` stops the agent and restores only files that still match the recorded change. Files absent before delivery are removed. Check that the restored configuration is usable before reloading or restarting the service yourself. Confirm the served certificate before starting the agent again. For MySQL and MariaDB, leave the delivered files in place and follow [the database checks](../RUNBOOK.md#check-a-mysql-or-mariadb-binding).
- **To stop deliveries**, [switch the computer back to inspection](#inspect-and-confirm-before-delivery). This affects every place on the computer. Check any work already under way.

Retry and redeploy never issue a new certificate.

## Remove the agent

Before you remove an agent, pause deliveries to the host and let running operations and updates finish.

### Windows: Programs and Features

On a domain controller, run `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Status-Worker.ps1"` in an elevated console before removal. If the first LDAPS setup is unfinished or its record cannot be read, the confirmation warns you. Removing the agent keeps the journal but stops recovery. Resolve the setup first. An unfinished certificate change of an HTTP.sys application gives the same kind of warning on any server. The quiet command writes the warning to standard error and continues without asking.

1. Open *Control Panel → Programs and Features* (on newer Windows versions also listed under **Installed apps**).
2. Select *VERNIMP Agent → Uninstall* and approve elevation.
3. Read what stays on the computer and select **Uninstall**. **Cancel** leaves the agent installed. Where Windows has no such dialog, the button is called **OK**.

For unattended removal, run the registered quiet uninstall command from an elevated PowerShell:

```powershell
& "$env:ProgramFiles\VERNIMP Agent\tray\vernimp-agent.exe" uninstall
```

The service, tray and program files are removed. Windows may remove files in use at the next restart.

### Windows: remove the agent completely

Use this when the computer is leaving its server or customer. To reinstall with the same identity, use **Installed apps** as described above. For a new root on the same server, leave the agent running so it can take the root itself.

1. Run the new server's Windows setup as an administrator. Choose **Review removal**. On a first enrollment, finish or close the enrollment page. Reopen setup to review an installed agent, a waiting request or a previous uninstall.
2. Check the computer name, server address and public key fingerprint. **Cancel** keeps the agent. **Release agent** removes the service, task, program, local permissions, request history and delivery records. Setup checks the identity and unfinished changes again after stopping the agent. It removes the sign-in certificate and key only when the key matches the public key in the reviewed identity.
3. Choose **Connect…** to join as a new computer, or **Close** to leave it disconnected. An administrator confirms the new request. Certificates in use, their settings and any [former agent set aside](#windows-the-former-agent-after-connect-again) stay. Remove the old entry in **Systems → Agents** separately. Its assignments do not move.

If setup can't read `identity.json`, choose **Check again**. If the file is missing, restore it from a backup of this computer. For a damaged file with no backup, **Review removal** still works after the service is gone, even when program files remain in `agent-code`. Check the file's SHA-256, choose **Continue**, then confirm with **Release agent**. Setup refuses a missing or changed file, more than one spelling of its name and unreadable or unfinished records. It leaves keys and certificates in Windows when the identity is damaged or the key cannot be verified. Note the key names shown after removal. A name alone does not establish which agent owned the key. Check your records and the certificates that use it before deciding what to keep.

If setup reports unfinished work, let the agent finish or resolve the change it names. Restore damaged records before retrying. If the Windows service or task could not restart, check the reported state in Windows Services and Task Scheduler. With a readable identity and no remaining task, **Check again** can offer **Install agent**. If the task or program files remain after a failed uninstall, choose **Review removal** only if you intend to remove the identity too.

The running agent normally holds `instance.lock`. If setup cannot verify the holder, check the named file and the registered service or scheduled task. Close other programs using it and retry. Never delete a busy lock. If setup or the uninstall script says it cannot open an ordinary file such as `worker.log`, close programs using the named file, check its permissions and retry.

If setup cannot verify a file or directory, move only the named item to a protected backup outside the agent folder and choose **Check again**. Keep the backup accessible only to Administrators and SYSTEM. This includes local policy files such as `adcs-operations.json` and `release-keys.json`, and an externally supplied `tomcat-inventory.json`. Moving a policy file changes what the running agent allows. Stop the agent safely before moving it and restore the policy if you cancel removal.

Setup also leaves files that only resemble agent records, including names with extra characters, and unfinished `.new` and `.old` files. Finish any pending upgrade before moving its files. If setup names `removal.json` in the active folder, back it up separately. Only the decision in `VERNIMP-Worker.removing` can finish a removal.

#### Finish an interrupted removal

Use the current setup. Older installers can create a second agent during recovery.

1. Close programs using files in `C:\ProgramData\VERNIMP-Worker.removing` and reopen setup. When this is the only folder, setup checks the saved removal decision against the remaining files and finishes the approved removal. Without that decision, it reviews the identity and work again. Keep `removal.json` with its original files. Setup clears empty and unused lock-only remnants automatically.
2. If both `VERNIMP-Worker` and a populated `VERNIMP-Worker.removing` exist, keep the active folder in place. Check its computer, server and fingerprint against **Systems → Agents**. You can still check and update the active agent or choose **Install agent** to return with a retained identity that the server accepts. If the server refuses the identity, **Connect again** requires the protected backup in step 3 first. So does removing the active agent. Keep both sets of keys. Never combine the folders or copy an identity between them.
3. As administrator, rename only the inactive `VERNIMP-Worker.removing` folder on the same volume to a unique backup name such as `VERNIMP-Worker.removing-backup-1`. Verify that only Administrators and SYSTEM can access it. Reopen setup and check the active agent again. Keep the backup until you have identified its owner. To finish that older removal later, first release the active agent when it is due for retirement. Only with no active agent, service or task, restore the backup's original `.removing` name and run setup again.

If only `removal.json.new` was written, move that unfinished file to a protected backup and review removal again. If setup cannot confirm the result after an interruption, check the listed keys and any remaining sign-in certificates in Windows. Some certificates may already have been removed.

#### Remove an older agent with the support scripts

Uninstall the service first. Download **Agent and scripts (.zip)** under **Systems → Agents → Install an agent… → Other ways**, extract it to a folder only administrators can change and run `powershell -ExecutionPolicy Bypass -File .\Uninstall-Worker.ps1` there as administrator. Starting a removal this way needs a readable identity. The script also removes shared secrets left by an interrupted Network Policy Server delivery.

If `operation.lock` cannot be opened, check permissions and which program holds it. A delivery may still be running. Wait for it to finish. If the **VERNIMP Worker** task appears stuck, check the affected services and delivery first. Arrange a controlled restart only when it is safe, then check the journal again in an elevated console with `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\Status-Worker.ps1"`. Use `-Force` only after you have checked the services yourself and accept the loss of unfinished or unreadable records. Repeating it cannot clear a lock or correct permissions.

### Windows: the former agent after Connect again

**Connect again** in the setup removes the service of the former agent and deletes none of its records. Its folder `C:\ProgramData\VERNIMP-Worker` is emptied into one beside it, whose name ends in `.before-` and the first 16 digits of the former agent's key (`public_key` in `identity.json`). The page **Connect this computer** shows the full path. What was allowed on this computer belongs to the former agent, so allow it again for the new one.

If setup named an unfinished change, check it yourself. The new agent does not know of it. Root certificates that the former agent added stay trusted, and the new agent does not remove them, see [Trust a root certificate on computers](../RUNBOOK.md#trust-a-root-certificate-on-computers).

VERNIMP never deletes such a folder. Delete it when the computer works again and nothing in it is needed. Its `identity.json` names the two things that stay in Windows: the private key of the former agent (`key`) and the SHA-256 of its certificate in *Local Computer → Personal* (`client`). `client` is empty if the agent was never confirmed: then there is no certificate. The new agent uses neither. The list of certificate requests in the tray goes with the service, as with every uninstall.

To return to the former agent instead, uninstall **VERNIMP Agent**, move the folder `VERNIMP-Worker` out of the way if there is one, give the former folder its old name and run the setup of its server. This works only if that server accepts the former agent again, its private key is still in Windows, setup named nothing unfinished, and the records of the agent could be read.

Otherwise do not go back. With an unfinished certificate import, unreadable records or an upgrade of the agent that was cut off (`upgrade.pending`), setup can't install the service again. Any other unfinished change would be taken up again by the former agent, whatever was changed on the computer since. If you have already tried, uninstall **VERNIMP Agent** if it is installed, give both folders the names they had before, and run the setup of the new agent's server: it installs the new agent again with its own identity.

### Linux: command line

```sh
sudo vernimp-agent uninstall
```

Type `yes` to confirm, or add `--silent` for unattended removal. An unfinished change or update blocks removal. The command removes the systemd units and installed executables.

### Linux: release the computer from its server

Do this only to connect the computer to another server or customer. An agent that only has to take a new root of its own server does that by itself.

1. Release the computer:

   ```sh
   sudo vernimp-agent release
   ```

   It shows the name, the server and the SHA-256 of the key of the agent, what moves where, and what stays. The console shows the same SHA-256 as **Key fingerprint** on the page of the computer. Type `yes` to go on. For scripts, add `--key SHA256` with that value: then nothing asks, and another agent is refused.
2. Run the setup of the other server. The computer joins as a new one. You do not have to remove the old entry in the console first.

If the installed agent does not know the command yet, or is gone, extract **Agent with the settings of this server (.zip)** from the current console into a directory that only root can change, and run it there: `sudo ./vernimp-agent-linux-amd64 release`, or `sudo ./vernimp-agent-linux-arm64 release` on ARM64.

A release removes the service and the program, as `uninstall` does. It deletes no data. It renames these folders, all with the UTC time of the release:

| Folder | Holds | New name |
| --- | --- | --- |
| `/etc/vernimp-agent` | Settings, what the agent may do here, publisher pins, root certificate | `/etc/vernimp-agent.released-…` |
| `/var/lib/vernimp-agent-roots`, only if changes of trusted roots were allowed | Record of the root certificates that the agent added | `/var/lib/vernimp-agent-roots.released-…` |
| `/var/lib/vernimp-agent` | Key, identity, journal, records of deliveries and updates | `/var/lib/vernimp-agent.released-…` |

Delivered certificates stay where they are, and so do the services that use them. The command removes no root certificate that the agent added. It names each of them, and the new agent does not remove them either, see [Trusted roots on Linux](../RUNBOOK.md#trusted-roots-on-linux). The new agent gets nothing of the old one, and no publisher pins either. Do not copy `release-keys.json` alone from the old folder: the record of later key changes can be in the other folder, and without it an old publisher key counts again. If the new server needs pins, use the current ones of your publisher.

Reports that the old server does not have yet do not stop a release, also if that server no longer exists. They are kept in the folder, and the command names them. These stop it. Unless the table says otherwise, nothing has changed then:

| It says | What to do |
| --- | --- |
| Unfinished agent work (`files-pending.json`) | Finish the delivery before release. For MySQL and MariaDB, follow [the database checks](../RUNBOOK.md#check-a-mysql-or-mariadb-binding). For an interrupted change to another service, use `sudo vernimp-agent recover-files`. |
| The agent service is still running | A process of the agent runs outside its service. Stop it or restart the computer. |
| A mount point | A folder of the agent, or something in it, is a file system of its own, so it cannot be renamed. Move its files into a normal folder of the same name. |
| An update is in progress | Wait until it has ended, at most a few minutes, and run it again. |
| `/usr/local/bin/vernimp-agent` does not point to the installed agent | This command is not from the setup. The service and its programs are removed already, the data is still in place. Move the command away and run release again. |
| The agent changed meanwhile | The folders, the settings, the root certificate or the record of trusted roots are not the ones that it showed. Run it again and read what it shows now. |
| The new name exists already | Two releases in the same second. Run it again. |

**If a release is interrupted,** run it again, with the program of the ZIP if the command is gone. What happens until then depends on how far it came:

- **All folders are still in place.** The service and the program can be gone already. The setup of the same server brings the agent back with its key. The setup of another server stops and names `release`.
- **`/var/lib/vernimp-agent` is not renamed yet, but `/etc/vernimp-agent` is.** Every setup, `status` and `uninstall` stop and name `release`. What was left then gets a later time than the first folder.
- **All are renamed.** The release is finished. `release` says that there is no agent, and any setup can run.

**To undo a release:**

1. If the computer has another agent by now, release that one too.
2. Move the folders back, `/etc/vernimp-agent` last. Leave out the first line if there is no such folder. Use the time in your own names:

   ```sh
   sudo mv -T /var/lib/vernimp-agent-roots.released-TIME /var/lib/vernimp-agent-roots
   sudo mv -T /var/lib/vernimp-agent.released-TIME /var/lib/vernimp-agent
   sudo mv -T /etc/vernimp-agent.released-TIME /etc/vernimp-agent
   ```

3. Run the setup of the old server. The agent goes on with its key and what it was allowed to do. If the computer was removed in that console in the meantime, the setup asks whether to start again with a new key.

Only root can read these folders. They hold a private key that the old server accepts until you remove the computer there. Delete them when it is removed in the console of the old server and you do not want to undo the release.

### What stays

On both platforms, uninstalling keeps the host identity, the journal and every certificate the agent delivered. On Linux, `/etc/vernimp-agent`, `/var/lib/vernimp-agent` and `/var/lib/vernimp-agent-roots` also stay, and so do root certificates that the agent added: `uninstall` names them. Your services keep running with their current certificates, and a later setup picks the identity up again. Keep these directories protected, because they contain private key material.

To retire a host permanently, also open the computer in the console, choose **Remove the agent…** under **The agent on this computer → More** and type the host name. This revokes the agent's identity. The host then stays under **Systems → Agents → Removed computers** until an administrator chooses **Delete permanently…** there. To connect the same computer again, run the setup. It finds that the server does not accept the key any more. On Windows choose **Connect again**, on Linux type `yes`. The setup keeps the previous state aside and starts with a new key.

## Troubleshooting

| You see | Check |
| --- | --- |
| Windows setup says that the identity of the agent can't be read | Choose **Check again** first. Then restore `C:\ProgramData\VERNIMP-Worker\identity.json` from a backup of this computer. To discard a damaged identity when no backup is available, choose [**Review removal**](#windows-remove-the-agent-completely). Keep the folder intact so setup can check for unfinished changes. |
| The tray says **Service stopped** with a reason | See [The Windows agent stops by itself](#the-windows-agent-stops-by-itself). |
| Host stays pending | An administrator must confirm it within 24 hours. Compare the fingerprint on the host. |
| Linux `server_hold` in `status` | The host waits for a decision. Open it in the console and follow the notice at the top, usually **Compare and resume…**. The agent asks again within five minutes. |
| Linux `clock_wrong` in `status` | Correct the time on the host. `status` shows how far it is off. The agent keeps its present identity and goes on by itself. |
| The Windows agent says that the clock of this computer is wrong | Correct the time. The agent keeps its present identity and goes on by itself. |
| Linux `authentication_refused` in `status` | Open the host in the console first and follow the notice at the top. If the host is not there any more, run the current setup again. If it still waits for its first confirmation, run `sudo vernimp-agent enroll` again. It reuses the saved key and receipt. Use `--new-code` only after **Systems → Agents** shows no matching host. |
| Windows says **Access is denied** or that an administrator blocked the setup or `vernimp-agent.exe` | See [Microsoft Defender blocks the setup or the agent](#microsoft-defender-blocks-the-setup-or-the-agent). |
| Windows exit 22 or 23 | Do not enroll again. Open setup interactively, or check **Systems → Agents**. |
| Tray icon has an amber mark with a slash | The agent is waiting, updating or disconnected. A gap of more than 15 minutes counts as disconnected. |
| Delivery refused with a cause code | Open the delivery in the console. The cause names the check that failed. |
| **Send request** is unavailable | Choose an entry under **What is it for?** first. |
| No **Request a certificate…** in the Windows tray | Read what **Requests** says, and check **Status**. A request from this computer may be waiting for approval. The service must be connected and support direct requests. If the agent needs an update, ask an administrator or use **Request in the browser** when available. |
| The request page offers no way over the browser | Ask an administrator to set an HTTPS address in **Settings → Console address** and check that the host reports its full DNS name. Direct requests work without this setting. |
| The console refuses the request code | The code was used, expired or withdrawn by a server restart. Wait for the agent's next contact and use the new code. A waiting request for another destination is refused separately, and the code stays valid. See [Enter the request in the console](#enter-the-request-in-the-console). |
| `request --submit` reports HTTP 409 | A request for another destination is waiting, or the host's state does not allow requests. Ask an administrator. |
| Deliveries started right after **Allow delivery…** | A version issued while the host was in Inspect only was waiting. See [Inspect and confirm before delivery](#inspect-and-confirm-before-delivery). |
| An endpoint is refused with `endpoint_not_allowed` on a host adopted from an unassigned network | The adopted address allows only the worker channel, not live checks. See [What an adopted unassigned address allows](#what-an-adopted-unassigned-address-allows). |
| AD CS: certificate requests are not allowed on the Windows agent | Right-click the tray icon on that computer and choose **Allow…** under [Certificate requests to AD CS](#certificate-requests-to-ad-cs). On an older agent, run setup again. |
| AD CS: the Windows agent is set to read-only on its computer | The agent runs as a scheduled task and its local mode is read-only. Run `Install-Worker.ps1` again there with `-EnableDelivery`. For a Windows service, choose **Allow delivery…** on the host. See [Certificate requests to AD CS](#certificate-requests-to-ad-cs). |
| AD CS: the local file does not allow this CA and template | Add the pair to `adcs-operations.json` on the agent. |
| AD CS: the agent has no limits for this device request | Add `devices` with every kind of name to the pair in `adcs-operations.json`. Email addresses, user principal names and account identifiers need this file. See [Limits for devices](#limits-for-devices). |
| LDAPS delivery parks with `binding_ldaps_store_*` or `binding_ldaps_selection_uncertain` | Settle `NTDS\My` on the host. See [Active Directory LDAPS](#active-directory-ldaps). |
| LDAPS is missing or **not confirmed** | Run **Inspect now** on the domain controller. See [Active Directory LDAPS](#active-directory-ldaps). |

### The Windows agent stops by itself

The tray names the reason and the next step. The same text is in `C:\ProgramData\VERNIMP-Worker\agent-install.log`, in the line `service_stop`. Windows starts the service again every few seconds, so the log repeats the same reason at most once an hour. Windows also keeps the number: event 7024 of **Service Control Manager** in the **System** log, or `sc.exe queryex VERNIMPAgent` as the service-specific exit code.

| Number | Reason | What to do |
| --- | --- | --- |
| 20001 | The agent could not use its identity or its records. | Run `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Status-Worker.ps1"` in an elevated console to see how far they can be read. Restore them from a backup of this computer. |
| 20002 | The record of certificate changes can't be read. | Restore it from a backup. It can name an unfinished change. |
| 20003 | Windows does not meet the [requirements](#requirements). | Install .NET Framework 4.8, or allow Windows PowerShell without Constrained Language Mode. |
| 20004 | Windows PowerShell did not run the scripts of the agent. | Check the execution policy, AppLocker and the virus scanner. |
| 20005 | The protected folder has contents or permissions that the agent does not accept. Nothing is written to its log then. | Check what was changed in `C:\ProgramData\VERNIMP-Worker`. |
| 20006 | The agent could not write its scripts. | Check free disk space and whether a virus scanner blocks `agent-code`. |
| 20007 | Another program keeps the records open. | Close a running VERNIMP script or setup. |
| 20000 | The agent can't name the reason. | Read the lines before it in the log. |

After the repair Windows starts the service by itself. If this happens during an update from the console, the former version comes back after ten minutes.

Never delete agent state, reuse a one-use code or clear a journal to get past an error. For more on daily work, see [Operations](../operations/README.md).
