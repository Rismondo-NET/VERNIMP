# Recovery runbook

[Operations](operations/README.md) · [Installation](installation/README.md) · [Host agents](agents/README.md)

The menu has eight entries. **Systems** holds every server and device with a certificate in one list. Consumers, connections and hosts of earlier versions are parts of the page of a system: its places, **How VERNIMP reaches it** or **The agent on this computer**, and **Settings and removal**. **Needs you** shows only the systems where a person has to do something, and **Next** says what: a link opens the page of the system, where you start it, and grey text is what VERNIMP does by itself. The bell lists the same matters as the overview, with the same number, and each row opens the page with the repair. After a failed delivery that VERNIMP repeats by itself, the page of the system says when the next attempt runs, and of which delivery, and offers **Deliver again…** if you do not want to wait. The tab **Agents** installs and updates agents. **Activity** holds Deliveries, Jobs, History and Alerts. **Approvals** holds Approvals and Requests. Press Ctrl K and type a name to find any of them. Links and bookmarks of earlier versions still work.

Choose **Collapse menu** below the navigation links to make more room, or **Expand** to restore the full sidebar. At 701–900 pixels the menu starts compact. Your choice overrides that default across tabs and visits in this browser when storage is available. At 700 pixels or less, the **Menu** button opens the navigation instead, and this choice has no effect.

Change your password, choose the appearance and sign out with the account button at the top right. On a phone they are in the menu.

## Send a customer a certificate report

The report answers one question for its reader: were the certificates in order? Page 1 says it in the first sentence, then what the reader has to do, then one line for each certificate that was replaced. It carries your name and logo and prints on A4 or Letter. The compliance and live check reports below are internal evidence.

**The first report.** Open **Reports**. The report on your own certificates is already there. Enter an address and choose **Send every month**. If no mail server is set up, VERNIMP asks for it in the same place. For customers choose **Report for a customer instead…** or **Add customer…** and enter the name and the certificates: all names under certain domains, all certificates of a team, or all certificates on this server or in this tenant. Name and logo of the sender are under **Sender and logo…** and also in **Settings → Customer reports**.

**Every month.** The first line of **Reports** says how many reports went out and how many wait for you. What waits is at the top of the list, with one button that solves it.

| State | What it means | What to do |
| --- | --- | --- |
| **Sent** | The mail server accepted it. Not that somebody received it. | Nothing. You see and download the exact copy that was sent. |
| **Held** | A service showed an expired certificate and nobody wrote down why. You got one alert. | **Explain the cause…** The report then leaves at once, one time. |
| **Refused** | The mail server refused the address named. Nobody received the report. | **Correct the address…** |
| **Not certain** | The mail server broke off after it had the message. The reader may have it. | Ask a recipient or read the log of the mail server before you choose **Send again…** |
| **Not sent** | Nothing was sent, or a sending failed. The reason stands above the report. | **Send report…** or **Send again…** |

- Under **Every month → Change…** you choose recipients, month or quarter, the day, language, paper, and whether the list of all certificates is attached. Reports leave at 08:00 in their time zone. **Only when you send it** stops the schedule. Clear **Hold the report after an interruption** if a report should never wait for you. It then says that the cause is still being looked into.
- The email carries the report as PDF and all records as CSV. The server and the sender address come from the mail server under **Settings → Notifications**. The recipients entered there get alerts, not reports. Up to 7 MB are sent. If a report is larger, leave out the list of all certificates.
- The text of the email has the same layout as every mail of VERNIMP, with your name in place of its own. Above it stands your logo if that is a PNG or JPEG. Mail programs do not show an SVG, so the email then has the name only; the PDF shows the logo in any case. The logo is part of the message. Nothing is loaded from the internet, and nobody learns when the email is opened.
- **Send a test to me…** in the sending dialog sends the complete email to you, with **TEST** in the subject. The state of the report does not change.
- The copy is stored before anything leaves, and exactly these bytes are sent, also when the same report is sent again. To send corrected contents, select **Write the report again from today’s records**. Copies stay 1,095 days. Change that, or keep them without limit, under **Copies are kept**. After that, VERNIMP still knows that a period was sent, when and for which customer, and never sends it again on its own.
- What you correct applies to a report that still waits for the mail server: it is written again, with the new recipients, and the old one never leaves. One that you sent by hand is taken back with a reason. Send it again. If the mail server is taking the report at that moment, the change is refused. Try again after a minute.
- If the report was sent in another tab or on schedule while your dialog was open, nothing is sent. Look at the new state and decide again.
- If somebody else changed the report while your dialog was open, nothing is sent, saved or deleted. The dialog then shows the report as it is now, for example for another customer, and keeps what you typed. Check it and confirm again. PDF and CSV are not written either; load the page again. The API refuses to send, explain, change or delete a report unless the request names the `revision` last read.
- Under **Certificates → Change…** you correct the name of the customer or choose other certificates. The same dialog shows who gets the report. Correct the addresses there if the report is now for somebody else. If you leave them empty, it is not sent any more. The API refuses such a change unless it names the recipients last read in `seenRecipients`.
- If you enter another customer, the explanations and service names written so far are deleted, and copies made for the previous customer never leave again. Names and explanations appear only in the report for which they were written.
- A period is sent once, also if you change the channel or the day later. After a longer interruption of the server only the newest missed period follows. If the mail server is not reachable, VERNIMP tries again. If the report cannot be written, it tries again five times within nine hours, then raises an alert.
- A restore pauses sending until you end the quarantine. If the backup is older than the last sending, that report can be sent again. A mail server that a report uses cannot be deleted.
- With the first update to these reports, the message printed on every report becomes the message of the next report only. A report that was waiting to be sent is written in the new form.

**What the report says, and what it does not.**

- With **certain domains** a certificate is included only when each of its current names equals a listed domain or lies below one. The page shows how many were left out because only some names match. Add the missing domain, use a team, or replace the certificate by one for each customer.
- If any name was once outside those domains, the CSV and the optional list of certificates show only the current details, even for an earlier month. The report leaves out the certificate's entire history, linked monitors and planned work. The report says so after the result for the other certificates, and it leaves out “You don’t need to do anything.” Once archived, the certificate has no row. In periods that begin after that, the report no longer mentions it. A change between names within the selected domains keeps the history. An order alone does not change the names.
- After a name change, check the message you wrote for the period. It belongs to the whole report. Saved copies stay as they were. To send a fresh copy, select **Write the report again from today’s records**.
- If the chosen team was deleted, the report stops until you choose the certificates again. It never falls back to a wider selection.
- A team report uses the owner on the certificate when you make the report. A missing transfer record can leave a gap in its history. A certificate that has returned uses its current names. Saved copies stay as they were.
- If a certificate has left the team, the report uses the DNS names on the last version recorded before it left, even for an earlier reporting period. If that version is missing or its order is uncertain, the row says **Former certificate**. The report checks each stay separately against the audit log. It leaves out issues, deliveries, live checks and alert changes it cannot place in that stay, including overlapping times after a clock correction. A delivery keeps its own live check only if the log confirms in the same stay that every place was seen live. Otherwise it is **Not confirmed**. Its replaced or stopped state also counts only from the same stay. A later check cannot prove a repair for the former team. The previous expiry is blank when a handover breaks the record of what was replaced.
- **Seen live** needs a live check of every configured address that found the new certificate. Where no check is possible, the report says so. It contains no availability figure and no statement on compliance.
- An interruption is the time in which a service showed an expired certificate, as seen by a delivery or by monitoring. It ends with a delivery to the same place, or when a later check there saw a valid certificate. The real times can lie up to one check interval earlier. Without either, the report says when the expired certificate was last seen, not that it is repaired. If one name leads to several places, all of them must be repaired. Two checks belong to the same place only if host, port and TLS name are the same. Enter the host in the monitor as in the delivery target if a delivery is to end the interruption there. A name and its IP address count as two places.
- A certificate that was replaced after its expiry, but that nobody saw in use, is named as replaced late. No interruption is claimed. If no replacement was recorded, the report says that.
- A certificate counts as checked only if a check saw it at every one of its places in the period. A monitored address that never answered is one of them.
- When a certificate leaves a customer or a team, the report says since when. It says nothing about the time after that.
- A key reported as leaked and a revoked certificate are named until the certificate is replaced.
- Certificates of phones, laptops and other clients are counted in a section of their own. Only the CSV file names each, see [Servers and services, clients and devices](#servers-and-services-clients-and-devices).
- The PDF has Latin, Greek and Cyrillic letters. The console refuses a name or text with other characters and names them.
- If the records begin within the period or were shortened, the report says so in its first sentence.
- An address outside the names of the certificate appears as an internal address. System names appear only in the CSV file, and only with **Name the systems in the CSV file** under **Advanced**.
- Global readers can read and download reports. Administrators change and send them. Accounts limited to teams have no access, because a report has its own selection. The audit log records `customer_report.created`, `.updated`, `.deleted`, `.explained`, `.send` with the SHA-256 of the files, `.provider.updated`, `.retention.changed`, and `report.export.requested` for each download.

## Get one mail a week that says whether anything needs you

Open **Reports → Weekly mail**. The page shows the mail as it would be now, when the next one goes out, and whether the mail server accepted the last one.

**Turn it on.** If a mail server is set up, choose **Turn on…**, check the day and time and confirm. Without one, choose **Set up mail and turn on…**, enter the server and the recipients once, and the mail goes out every Monday at 07:00 in the time zone of your browser. The first notification channel has always come with a weekly summary. That summary is this mail, so on most installations it is already on. Turning on makes a rule of its own and leaves the summaries of other channels as they are.

**What it says.** The first sentence and the subject say how many things need you, with the same number as the Overview. Then follow the certificates that end without a planned renewal, what was solved or cleared, what was renewed and delivered, and what is due before the next mail, including approvals that end. **Done** has every renewal that is complete and every delivery that was seen live. It adds **started by a person** where that is so. A renewal is complete once it is delivered everywhere it is required, and only the mail of that period calls it renewed. A mail covers the time from the last accepted mail to the moment it is written, so a late one has the current state and the next one continues from there. The last line has the head of the audit log. If all is well, it says **Nothing needs you.** and stays short. If a part could not be read, the mail names that part and does not say that all is well. It never quotes text from a device or a CA. The mail has text and HTML in the [look of the console](#what-a-mail-looks-like), no attachment and no tracking. Its only picture is the logo, which is part of the message.

- **Every week → Change…** offers every day, every week or every month, with the hour and the time zone. The next mail still has everything since the last one. Other events or another channel start afresh. **Recipients → Change…** opens the mail server. Its recipients get the alerts too. For other recipients, add another mail channel under **Settings → Notifications** and select it here.
- **Send one now to me…** sends the mail as it is now to one address. Nobody else gets it, and the schedule stays.
- **Turn off…** ends the mail. One that still waits for another attempt is cancelled, also when you delete the rule under **Settings → Notifications**. Alerts are not affected. If other summaries go out by mail, the page names them and leaves them on. Turning it on again starts with Monday at 07:00.
- **The last mail was not sent** means that VERNIMP gave up on it, with the cause below. It writes one new mail six hours later, or soon after a mail to you or a test message got through. It does not send the old one as well. If the regular time comes first, the regular mail takes its place. An alert stays open until the channel works.
- After a mail that was not sent, **Send one now to me…** says for the chosen mail server whether VERNIMP then also sends the mail that it could not send through it.
- **It is not known whether the last mail arrived** means that the mail server broke off after it had the message. VERNIMP repeats that message at most once, with the same Message-ID. It writes no new one, even if the repeat is refused. Use **Send one now to me…** to see whether mail gets through, or ask a recipient.
- Certificates of phones, laptops and other clients have a section of their own with numbers, see [Servers and services, clients and devices](#servers-and-services-clients-and-devices).
- Teams, Slack, ntfy, Gotify and syslog channels of the same rule get the same text. A webhook gets it in `overview`, next to `summary`.
- A summary rule with an owner team, an environment or selected certificates is not this mail. It keeps its list of events.
- Links in the mail need the server address under **Settings → Server settings → Console access**.
- Each tenant has its own mail with its own data. Global readers see the page, administrators change it. Accounts limited to teams have no access.

**After the update to 0.1.44**, every weekly or monthly summary without a filter is this mail. The day, the time and the recipients stay as they were.

## Save a compliance or live check report as PDF

In **Reports → All certificates → Downloads**, choose **Print / PDF** for **Certificate compliance** or **Live check history**. The report opens in a new tab. Check the UTC snapshot or period and the totals. Select **Print or save PDF…** or use the browser’s Print command. Choose a local PDF destination, landscape orientation and all pages. Turn off browser headers and footers to keep the console URL out of the page margins. Check the preview for repeated column headings and **End of report** on the last page. If the report is incomplete, reopen it before printing. For a large history, try a shorter period.

The console audits the HTML export when it opens. The browser prints that same copy locally. Saving, cancelling and printing again do not generate server events. Reopen the report to refresh evidence and permissions. Keep saved copies in an approved location and close the tab after use.

## Review certificate compliance

Open **Reports → All certificates → Downloads → Certificate compliance**. Choose **Print / PDF** to review the snapshot or **CSV** for a spreadsheet. Each request reads the current inventory, including rows outside the dashboard filter. A later download can reflect newer evidence. Treat both files as internal inventory. Each export records `report.export.requested` for `compliance` before returning data.

- Global readers see all non-archived certificates. Team readers see their readable certificates and only bindings to consumers they can read. **No visible binding** also covers certificates with no bindings. Endpoint numbers follow the saved delivery plan, starting at 1 per binding. A certificate can appear in several rows.
- The **Served version** totals count each evidence row once. A binding without endpoints or a certificate with no visible binding contributes one **Unknown** row. Compare those counts to the **Served** column. Chain trust is separate.
- **Latest expiry** and **Renewal** use the certificate inventory and its renewal plan. Times are UTC. A planned date can remain visible during a pause. For manual certificates it is the CSR preparation date. For **On hold**, review the CA subscription and profile if renewals keep failing to extend expiry. Check **Approvals** and **Jobs** for outstanding work. A due date alone does not establish that renewal ran.
- **Configured** uses the last recorded configuration read-back. **None selected** means that read found no selected leaf. **Served** uses the last usable server probe for that endpoint. **Latest** matches the newest stored leaf. **Outdated** matches an older leaf for this certificate. **Other** matches no stored version of this certificate. Compare both columns and the served expiry before deciding whether to redeploy an existing version.
- **Chain and probe** describes trust at the recorded check time. A trusted chain can belong to an outdated leaf. **Unknown** means evidence is unavailable. Check the delivery when a probe failed, predates a read-back or was superseded by rollback. A binding without a live probe can still have configuration evidence. The report never probes a target, changes verification or starts renewal.
- Import the CSV as comma-delimited UTF-8 with text columns to preserve identifiers. Formula-like values carry a leading apostrophe. A failed export is incomplete. Refresh and retry, then check the server and audit log if it fails again.

## Review live check history

Open **Reports → All certificates → Downloads → Live check history**. Choose **From** (inclusive) and **Before** (exclusive) in UTC. For a full calendar day, set **Before** to the following day. Leave both blank for the last 30 days. The maximum range is 366 days and the report stops at server time. Choose **Print / PDF** and follow a service name to its checks in time order, or choose **CSV** for the same calculation in a spreadsheet.

The summary adds passes, failures and unknown results across the visible services. **Services without checks** counts services separately. No samples are inferred for gaps. On continuation pages, use the source, ID, protocol, address and TLS name to match checks to the service table.

- A delivery service groups a current binding, address and TLS name across deliveries, including earlier addresses with readings in the period. It requires read access to both the non-archived certificate and its consumer. Removed bindings, imports, rollback probes, configuration read-backs and job outcomes are excluded. The report starts no probes and does not change delivery verification.
- Global readers also see **Monitor** rows for each endpoint’s current connection revision. Monitoring keeps the latest readings, the last one of each week for 400 days, and up to 50 fingerprint changes. It can discard older failures after recovery. Even a high pass rate can reflect incomplete history. Delivery and monitoring are separate sources even when they check the same address.
- **Pass rate** is the number of passes divided by passes plus failures. A pass requires a leaf, no probe error, a trusted chain, a matching TLS name and the expected fingerprint. A monitor with no recorded target version has no fingerprint requirement. **No leaf** counts as a failed check and may reflect a network or probe problem. A known mismatch or trust failure also fails the check. Otherwise incomplete results are **Unknown** and excluded from the denominator. Without classified checks the CSV rate stays blank.
- **Longest gap** shows the largest interval without a retained check, including the start and end of the period. It can include pauses or time before monitoring began. **No checks** covers the entire period. The state between samples is unknown. Do not use this report to claim uptime, downtime or outage duration. Inspect individual failures in the service history and compare them with independent monitoring.
- Both formats log `report.export.requested` for `history` with the period and format before returning data. Each request reads the current evidence and permissions. Treat exports as internal inventory. Import the comma-delimited UTF-8 CSV with text columns to preserve identifiers. Formula-like cells have a leading apostrophe. Each row repeats the service totals, so count them once per source, service ID, address, TLS name and protocol. A request over 50,000 input rows (endpoints and checks) fails in full. Choose a shorter period and discard any interrupted download.

## Change the version on several managed services

1. Open **Certificates**, choose the certificate and choose **More → Change version…**. Choose a stored version by number, fingerprint and expiry. This starts no CA order. For first delivery or a stopped job, finish setup or resolve the existing job separately.
2. Select consumers. Each selection covers **all bindings of this certificate on that consumer**, including services sharing a host. Compare the last delivery with the served versions and the target. For each endpoint, **Certificate dependencies** shows configuration, live evidence, name and trust separately. A paused or unavailable destination has a reason beside it. Changing the version clears the selection.
3. Choose **Review selection**. The list stays in this tab while you navigate within the same sign-in. Reloading the browser or signing out clears it. Jobs and delivery history remain on the server. **Close list** leaves submitted jobs running and starts no further jobs.
4. Choose **Review** for the next consumer. Check the preview, all affected locations, the previous selections, the connection and any limits on rollback. Confirm **Redeploy** only for this consumer. The usual permission, approval and rollback acknowledgement rules apply. If the bindings or the last delivery changed, review the new state first.
5. Use **Refresh results** to read progress. For each consumer already changed in this list, the delivery and job must match. Every endpoint needs a successful live check within the last 24 hours, a trusted chain and a matching name. If a check is older, open the affected binding, choose **Check live**, then return to the certificate and choose **Refresh results**. A read-back alone leaves the list stopped. Each further consumer needs another explicit confirmation. The console reads the list again before granting a new approval and before sending the delivery request. If the results change or cannot be read, close the review and refresh results.

If the answer was lost, check **Jobs**, **Deliveries** and the binding evidence before starting another change. Never repeat an uncertain write. A pending, failed, unverified, superseded or rolled-back delivery stops progress. For a changed binding set before planning, inspect the stopped job and review the current destinations before making a new list.

### Restore the services changed in this list

1. As an administrator, choose **Review rollback order** on the open version change. This pauses forward reviews and shows submitted deliveries in reverse order. Opening the list starts no jobs. **Back to version change** is available until you submit a rollback. A planned place, a certificate store or a service that already had the selection needs no restore. A delivery with an uncertain result blocks earlier steps.
2. Choose **Review rollback for…** for the next consumer. Compare the affected services and the server’s **What is put back** list. The previous delivery is a reference. Rollback restores the actual selections recorded at those places, which may differ from that previous version. Confirm **Roll back** for this one delivery only. The usual single-use approval is required for a production action. No certificate is ordered or deleted.
3. Use **Refresh results** and open **Rollback job** to follow the result. The next consumer needs a separate review. An already completed rollback, including an automatic one, is checked without submitting another job. The list advances only when every changed service has matching rollback probes for its endpoints, the previous fingerprint, trusted chains and matching names. A read-back alone leaves the list stopped.
4. If the list stops, open **Delivery details** and **Original job**. Check any newer delivery, changes to bindings, uncertain writes, pauses and permissions. The guided review rejects configuration evidence or prior verification older than 24 hours, future checks and live checks predating a later read-back. Rollback probes must also be within 24 hours and at least as recent as the reviewed delivery and the latest delivery probe. A missing reply, an existing job returned instead of a new one, or a different job ID requires investigation in **Jobs**. Never repeat an uncertain write or choose an earlier delivery by guessing from the consumer.

For separate recovery, use **Review delivery and rollback** or open the exact delivery in **Deliveries**. Check whether automatic rollback already ran. An administrator can choose **Roll back delivery** when the server offers it for a stopped or successful delivery that still holds changed places. Review the current scope and approval, then check the rollback job, live results, names and trust. A restored selection without a live check remains unverified. Closing the list, reloading the browser or signing out discards the checklist and leaves all submitted jobs and history on the server.

## Convert the existing installation from the console

An ordinary update keeps the existing single installation, including when upgrading directly from 0.1.36. It does not create a tenant or require another volume. Conversion is a separate, optional maintenance action after setup. It changes how the service starts, updates and backs up its data, so it is outside the setup guide.

1. Sign in as an active VERNIMP administrator with a local account or Microsoft Entra (SAML or OpenID Connect) on a standard managed Linux installation with the updater enabled. Open **Settings → Platform → Tenants**. This check is read-only. It lists everything in the way at once, with the records concerned, what clears each point and a link to the page for it. Clear them in any order, then use **Check again**. [What the conversion carries over](#what-the-conversion-carries-over) explains what does not matter. Never clear audit, account or recovery data to qualify.
2. Make and verify a recovery backup before the maintenance window. Keep it and the matching key safe. Keep an enabled local administrator for recovery. The other sessions come last: once nothing else is in the way, review the other unexpired sessions under **Settings → Tenants** by account, sign-in method, sign-in time, last activity and expiry. Idle sessions and closed browsers can still count. Wait for expiry or ask users to save their work, then choose **Sign out all other sessions** and confirm with your password or Microsoft. Your current session stays signed in. If the list changes, choose **Check again** and review it. This does not start conversion or remove accounts. If asked to sign in again, sign out and back in without enabling optional session confirmations.
3. **Storage defaults to local.** The databases, start records and cold copy can all live inside the container or VM. A complete snapshot restore can roll all three back together. VERNIMP cannot detect this and previously deleted keys or revoked access can reappear. For independent rollback protection choose the [external storage procedure](#linux-supervisor-service) **before** conversion. Never move an existing installation between modes by editing the marker or drop-in.
4. Choose **Convert to tenants…**, enter the first tenant name and acknowledge the backup and snapshot warning. For Microsoft Entra, confirm with the same account at Microsoft. The confirmation is valid once for that session and name. Confirm promptly so the five-minute proof covers the two-minute handoff. After a refusal, confirm again before resubmitting. Local administrators confirm with their current password. Do not retry after an uncertain response.
5. The running service hands the approved inventory to the installer. Acceptance means processing has begun. Expect downtime. The whole change has to end within the two minutes of the approval. The check measures how fast this server reads its database and reports **The conversion would take too long on this server** before anything stops. The same measurement is repeated on the stopped service, right before the point of no return. If it fails there, the service starts again as a single installation with nothing changed. Check again when the server is less busy. After a successful switch the supervisor starts automatically. Sign back in and check the first tenant under **Settings → Platform → Tenants**. The ordinary update and backup triggers stay disabled. Use the supervised offline procedures below.

Existing accounts keep their identities and history. Active local administrators become platform administrators. Other local roles apply to the first tenant. Disabled and retired accounts stay inactive. A disabled local administrator gets no platform membership even if re-enabled later. Conversion carries over the Microsoft Entra configuration (SAML or OpenID Connect), including app role and group mappings. A configuration that is switched off stays switched off. Entra administrators receive platform access only after a fresh sign-in confirms their administrator role. A changed role, incomplete required claims or a missing account blocks sign-in. Cached group memberships and sessions do not transfer. Activate or discard a prepared sign-in certificate before converting. Accounts from an earlier Entra directory move without any access. The conversion does not carry over LDAP sign-in yet. Note the servers, group mappings and CA certificates, switch LDAP sign-in off and choose **Remove LDAP connection…** first. The LDAP accounts then move without any access. After the conversion, set the same directory up again as the [directory of the installation](#ldap-sign-in-with-tenants) and choose the first tenant for its groups. People get their former accounts back at their next sign-in, because VERNIMP recognizes them by the object ID of the directory. If you set it up as the directory of a tenant instead, they get new accounts.

Keep a local administrator available. If a migrated role stops matching, check the original role and group assignments in Entra and restore them only if still authorized. Other tenants use their own verified assignments. A denial with reason `tenant_check` means the service could not verify a tenant. Check tenant health, pending work and audit history before a fresh sign-in. The tenant console cannot yet rotate a migrated SAML signing certificate or OIDC client credential. Check expiry before converting and stay in single mode if you need that operation.

### What the conversion carries over

The whole database of the installation becomes the first tenant. Certificates and their keys, internal CAs, ACME accounts and server profiles, connections, saved device addresses with their environment, DNS providers, agents, notifications, templates, teams, MCP tokens, policies and open alerts continue there without a change. The installation keeps its own CA and console certificate, the sign-in configuration, the console addresses and the update settings. Agents keep their enrollment, need no action and [change to the root of the first tenant](#the-root-that-agents-trust) by themselves. A managed certificate that the console uses stays selected and is renewed in the first tenant.

- **History.** Every audit entry moves as it is. The chain is verified against its anchor before the copy and again in the result.
- **Ended jobs.** Jobs that failed, were cancelled or need attention don’t block the conversion, even when a step has no confirmed result. They arrive in the first tenant in the same state. A change whose result is unknown is never marked as done. Open the job there and check the device before you repeat it. Only work that is still running has to finish first. The check shows when a waiting job tries again. Open the job and choose **Try now** to have it go ahead at once. An unconfirmed result is still read back before anything is repeated. While the other side has asked for a pause, the job keeps its time.
- **Erased keys.** The record of erased keys (`vernimp.db.erasures`) stays beside the database. The first tenant takes it over at its first start and records that in its audit log (`key.erasures_adopted`). If this start is interrupted, the next one finishes the takeover. From then on it belongs to the new tenant identity, so a backup from before the conversion can’t be restored onto that path. Use an empty directory for it. A certificate version whose key was erased converts, and so does one whose certificate was deleted according to the audit log. A missing key that no record explains matters only while its version is the current one of an active certificate, is still served, or is kept as a rollback copy. The check lists those with the reason. Open the certificate, choose **More → Edit automatic renewal… → Renew now**, and deliver the new version. If it is no longer needed, choose **Remove from inventory…** and then **Delete permanently…** under Archived certificates.
- **Credentials that can’t be opened.** The check names each one with its page and what to choose there, for example **Replace credential…** for a DNS provider or a connection. Replacing a credential deletes the stored one if it can’t be opened, along with older leftovers. A readable one is kept until the next replacement, because a running job may still use it. Some DNS providers keep the destination inside the credential, for example the hosted zone of Route 53. VERNIMP then can’t compare the new one and refuses it: add a new DNS provider, choose it on the certificates, then retire the old one. The key of an internal CA, the key of an enrollment profile that has issued certificates and a stored PKCS#12 password of a Linux host can’t be entered again. They need a backup that still has them.
- **Deleted certificates.** Certificates that were deleted remain in the audit log and don’t matter. If the audit log shows an issued certificate that is gone without a recorded deletion, the check lists it.
- **Large databases.** There is no fixed size limit, but the change has to end within two minutes. On fast storage that was enough for about 500 MB. If this server is too slow for its database, the check says so and nothing changes. The check also names the free space it needs: about four times the size of the database in the data directory, and about twice its size in `/tmp`, where the backup is unpacked and checked. Both are checked again on the stopped service, right before the point of no return.
- **Not carried over.** Sessions, unfinished sign-ins, cached group memberships and the setup token end with the conversion.

If the check names a table or a credential that this version does not know, the database was written by another version. Install the current version and check again.

### An earlier conversion is in the way

The check names the files that an earlier attempt left in the data directory. They can hold the only copy of what that attempt changed, so nothing removes them automatically.

1. Stop the service and copy the whole data directory, including the named files, to a protected place.
2. Restore a backup from before that attempt into an empty data directory, as described under [Restore an archive](#restore-an-archive). Don’t copy the named files there.
3. Start the service, sign in and complete the review under **Settings → Backup**.
4. Open **Settings → Platform → Tenants** and check again.

If the service runs normally on the present database and you have no backup from before the attempt, create a new backup now, keep the protected copy and restore the new backup in the same way. If VERNIMP refuses the new backup because a conversion is recorded, only a backup from before that attempt can be converted.

The local installer creates a root-controlled marker at `/etc/vernimp/tenant-local`, start records under `/srv/vernimp`, conversion evidence under `/var/lib/vernimp-conversion` and a private cold copy under `/srv/vernimp-backup`. Allow room for the original, cold copy and staging. Protect the cold copy like a backup and apply your deletion and retention policies to it. For this layout references below to the independent mount and backup volume mean the corresponding local directories, without protection from a rollback of the entire machine.

A confirmed refusal before admission keeps the combined service or restores it with its previous triggers. The local marker can remain even after refusal. Choose independent storage before the first local attempt. Protect retained copies under `/srv/vernimp-backup/declined-<id>` like other backups. A nonempty copy under the original request ID blocks a new attempt until its outcome is investigated. If the outcome is unclear, inspect `vernimp-tenant-console.service` and `vernimpd.service` and preserve all files. If admission may have committed, leave the service stopped and inspect the conversion evidence offline. Never delete records, repeat the request, start the original binary against converted data or remove the drop-in to roll back.

## The root that agents trust

An agent trusts one root certificate and accepts only a server that shows a certificate under it. Without tenants this is the root of the installation. With tenants every tenant has its own root, and its agents trust nothing that belongs to another tenant or to the installation. One agent address serves all of them. The agent names its root in the TLS connection with a random name that says nothing about the customer and needs no DNS entry. This name is not encrypted: whoever can watch the network can see which connections belong to the same tenant, but not to which one. A proxy or firewall in between must pass the TLS connection on unopened and unchanged.

**Change from the root of the installation.** Agents that were set up before change by themselves. The offer starts one hour after the server started, so that an update that is taken back moves nobody. An agent tries the new root before it gives up the old one, and works on during that time. **Settings → Platform → Tenants** shows for every tenant how many agents have changed and why the others have not. To find them all, also those that are not known yet, choose **Not on the tenant’s root yet** in the state filter of **Agents**. The page of a host says it under **Agent trusts**:

| Reason | What to do |
| --- | --- |
| Needs an agent update | Update the agent, on Windows to 1.1.43 or later. With the update policy **Manual**, an administrator opens the computer under **Systems → Agents** and chooses **Update the agent to** the version shown in the menu. Older versions keep working with the root of the installation. |
| Is about to change | Nothing. |
| Cannot connect with it, or gets another certificate | Look for a proxy or firewall that opens TLS or refuses unknown server names. The agent works as before and tries again every hour at the latest. |
| Has a wrong clock | Correct the time on the host. The agent works as before and tries again. |
| Was refused | Open **Alerts** for the host and look for a second computer with its key. |
| Is not known yet | The host was confirmed, but its agent has not asked for work yet. Start it. |

**Setup.** The download and the Linux line in **Systems → Agents → Install an agent…** hold the root of that tenant only, and the dialog shows its SHA-256. For a setup by hand, **Certificate file (.pem)** under **Other ways** gives the same root. The agent address serves the script and the agent for the Linux line to everybody who knows the SHA-256 of a root. Both are public, and a suspended tenant gets neither. The root of the installation is available to platform administrators only.

**The key of the installation CA is the most valuable key of this server.** The roots of all tenants are calculated from it, so nothing about them has to be backed up or restored. Whoever has a backup together with its key can calculate them too and pose as this server to every agent. Protect both accordingly, and also copies from before the conversion to tenants: they hold the same key.

**How long roots last.** The root of a tenant is valid for 30 years from the creation of the tenant. The CA of the installation is valid for 10 years and nothing replaces it yet. Its end does not change the roots of the tenants, because they depend on its key and not on its validity. Agents that still trust the root of the installation cannot connect after that, and the console certificate of the installation ends as well.

**Before you delete a tenant, remove its agents.** After the deletion this server does not answer them any more, but an agent that keeps running would still trust the old root.

**The console** has one certificate for all tenants. Use a publicly trusted one. While the console still uses the CA of the installation and there are several tenants, **Tenants** says so.

### Agent identity

An agent identity is valid for 30 days and the agent renews it from 20 days before its end. **Agent identity expires soon** opens when less than 10 days are left. Start the agent or restore its connection and it renews by itself, which closes the alert. After the expiry **Agent identity expired** opens, the host shows **Cannot connect**, and its page says which of these applies. Two things come first, in the alerts as well, because nothing else helps before them: another computer that uses the same key, and the pause after a restore.

| The host page says | What happens |
| --- | --- |
| Start the host and its agent | The identity ended less than 30 days ago. The agent gets a new one by itself as soon as it reaches the server, and keeps its mode. |
| Resume it | It ended longer ago. Compare the key fingerprint and choose **Compare and resume…**. The host starts in inspect only. |
| Run the current setup on the host | Nothing shows that this version of the agent can get a new identity. The setup updates the agent, which keeps its key, and then one of the two lines above applies. |

A delivery that stopped because the identity ended, or because a restore paused the host, waits and uses up no attempt. When the host has a valid identity again and allows delivery, it continues by itself, like the deliveries that were rolled back. With **Deliver again after a rollback** turned off, retry it.

**A host came back after its identity had ended** opens when an agent got a new identity in the first way. The host works again, but somebody should know why it was away. If nobody switched this computer on again, remove the host. The notice stays until you clear it.

What this means for a stolen image of a computer: whoever has its key and reaches the server from the recorded address can come back in the same way while the original is off. The address may be shared by a whole site behind address translation. This works for up to 30 days after the end of the last identity that the server issued for this key. If the answer with a newer identity never arrives, that identity counts, so repeated lost answers extend the time without a limit. Every return is reported as above. The host returns in its previous mode, so in delivery mode it also receives private keys. Removing the host in the console ends this at once.

**Two computers use one key** opens when a second computer asks with the key of a host and an older identity. This is usually a cloned or restored virtual machine. The computer that fetched the newer identity first goes on, the other gets nothing. The server cannot tell which one is the right one, and both show the same address. Find the right one and switch the other off. The alert closes after a day without a further attempt, or when you reinstate the host. A renewal does not close it. If the right one is refused, then choose **Compare and resume…**. If you do not know the other computer, remove the host and set it up again with a new key. Reinstating does not help against a stolen key.

**Clock wrong** appears when the clock of a host is more than five minutes off. New identities are then not valid there yet, or not any more. The agent keeps its present identity and tries again. Correct the time on the host. On Linux, `vernimp-agent status` says the same with the difference, on Windows the agent window.

### When an agent needs a new setup

An agent that was switched off, cut off, restored or updated comes back by itself or after **Compare and resume…**, see [Agent identity](#agent-identity). In all other cases download the current setup in **Systems → Agents** and run it on the host. On Linux, that is `sudo ./vernimp-agent-linux-amd64 install --setup ./vernimp-setup.json`, also where an agent is installed already. The setup updates the program and keeps the key, the identity and the local scope, so the host stays the same one in **Systems → Agents**. It asks the server at once and says what comes next.

On Windows, run `VERNIMP-Setup.exe` and choose **Update agent**. It replaces the program, and the service goes on with the key, the identity and what the computer allows. If the new version does not start, setup puts the previous one back. If it starts too late and has already changed the identity of the computer, it stays installed; run setup again. An older setup never replaces a newer agent. `/S` changes nothing on a host that has an agent.

If the server does not know the key any more, or the key or configuration on the computer is lost, the Linux setup says so and asks whether to start again with a new key. The server also refuses the key while the tenant is suspended. Do not start again then: the agent goes on when the tenant is active. After `yes` it keeps the previous state beside the new one, under a name that ends in `.before-` and the time, and the host has to be confirmed in **Agents** again. Remove the old entry there. Delete the previous state when the host works. On Windows, setup asks **Connect this computer again?** and names every change that the agent left unfinished. After **Connect again** it keeps the previous state in the same way and [shows where](agents/README.md#windows-the-former-agent-after-connect-again). If the agent trusts another root certificate than the setup, nothing is changed and setup says what to do. See [Install with the wizard](agents/README.md#install-with-the-wizard).

This applies when:

- The version of the agent is older than the change of roots, and it was off until its identity ended. The page of the host then says so. The key stays.
- The backup that was restored is from before the host was enrolled, from the moment of its enrollment, or from before its tenant was added. The first tenant is not affected by the last case. If the backup is from before the conversion, convert again, and the agents of the first tenant return by themselves.
- The key of the installation CA is lost, together with every backup of it.
- The host lost its own key, was reinstalled, or was removed in the console.
- Somebody installed an older agent by hand after the agent had changed to the root of its tenant.

**A Linux computer moves to another server or customer.** Run `sudo vernimp-agent release` on it, then the setup of the new server. Confirm the computer in the new console and remove it in the old one. A release deletes no data: it sets the folders of the agent aside, under a name that ends in `.released-` and the time. It also works if the old server no longer exists. If it stops or was interrupted, the guide says what to do. The folders hold the old key: delete them when the computer is removed in the old console. What each message means and how to undo a release: [Linux: release the computer from its server](agents/README.md#linux-release-the-computer-from-its-server).

If the server goes back to a version that does not know tenant roots, agents that have changed wait. They return when the server is updated again.

## Supervised tenant sessions

The Linux entry `tenant-supervisor -config FILE -authority DIRECTORY` requires absolute paths. Use the installer procedure below on a standard installation. For optional external rollback protection use a protected, independently mounted directory outside the VM and its backup set. The mount must support exclusive file locks, atomic rename and durable file and directory sync. Protect its parent against replacement. A missing mount must leave no usable local copy.

While the service is stopped, run `vernimpd tenant-check-start -config FILE -authority DIRECTORY` under the service identity with the same credential paths and mounts. Exit status zero means the launch record, configured listen address and current first-start or restart evidence passed the supervisor's checks. The command holds the supervisor lock during verification. It leaves the launch record and start receipts available, opens no listener and makes no reservation. Check port availability separately. The supervisor repeats verification on every actual start. If the check fails, keep the service stopped and inspect the original records.

The provisioner supplies a private directory (0700) containing only an empty `supervisor.lock` and the initial `ready.json` (both 0600). The supervisor renames the launch record to `in-use.json` and syncs the directory before starting a child. During normal shutdown it publishes the next record after checking the child's successful exit and the corresponding stop evidence. A leftover `in-use.json` means that the last run did not stop cleanly. The next start of the service handles it as described in [Start after a crash or power loss](#start-after-a-crash-or-power-loss). Never rename a claim back, delete a record or copy in an older launch record.

During a supervised stop, an active tenant can retain queued jobs and retries or polls with a matching schedule. A known retry or waiting step can remain after a job is parked, failed or cancelled. It does not schedule another attempt. An open ACME order may remain with its queued or parked issuance job and already created DNS records. TXT records can stay visible while the server is offline and authorizations may expire. Check the order and approvals on return. Do not start a second issuance to clear a pending operation. Suspension and ordinary registry reload still require idle tenants.

If publication was interrupted after a clean stop, keep the service stopped and exclude concurrent maintenance. Verify the independent mount and preserve the original evidence. Only when the authority directory contains exactly `supervisor.lock`, `in-use.json` and `ready.json`, run `vernimpd tenant-finalize-stop -config FILE -authority DIRECTORY` on Linux with the original absolute paths and matching binary. This command checks the already published successor against the claim, the immediately preceding entry in the independent history and the stopped databases. On success it removes only the old claim. Start the supervisor separately.

If verification fails, the result is uncertain. Inspect the directory again before taking any action. A lone claim, a staged `next.json` or a pending local stop cannot establish that the service exited cleanly. Do not retry the command or delete evidence by hand. Start the service instead: it verifies the databases itself.

Before stopping the supervisor, check all tenants for running jobs, unresolved effects, orders being created or finalized, pending worker operations and DNS cleanup. These can prevent the clean stop record. The next start then takes the longer way of a start after a crash. Do not rotate the installation key during supervised operation. The existing stop history requires the original key version. Send SIGTERM to the supervisor and allow the child to drain. Never manufacture a successor or reuse a claim. Windows refuses this entry before claiming a launch record.

#### Start after a crash or power loss

The installed service comes back by itself after a crash, a forced stop, an out-of-memory kill, a restart of the machine or a power loss. Nothing has to be entered. Before it opens the console it checks:

- the stop and start records against their independent history,
- every database for integrity, schema, role, tenant, installation and key,
- every audit chain against the audit head stored outside the database, and
- that no database is older than the last state the service recorded. A database that was rolled back or swapped is refused.

A delivery, order or other step that was running keeps its unknown outcome. The service checks it with the system it was sent to and does not repeat it blindly. The audit log of the platform records `service.recovered`.

The checks read every database completely, so a large installation needs longer. Allow free space for one more copy of all databases. The start has a limit of 30 minutes.

systemd starts the service again 15 seconds after a failure, at most five times in one hour. After that the unit stays stopped. Read the reason, correct it and start it again:

```sh
journalctl -u vernimpd.service -n 50 --no-pager
systemctl reset-failed vernimpd.service
systemctl start vernimpd.service
```

The line `the tenant service did not start` names the reason. If it concerns the platform database, the start records or the installation key, the whole service stays closed. The same applies to `a verified database could not be closed`, even if only one tenant's file can't be written: the service then can't tell which later state of that file is genuine. Check the disk, its free space and the permissions of the files in the database directory, then start the service again. Keep all files as they are. Never replace a database with an older copy to get past the check.

An installation that was converted with an earlier version starts this way as soon as the new version runs. Its unit gets the automatic restart when the [tenant upgrade](#upgrade-the-installed-tenant-service) is confirmed.

What the check cannot see: a rollback of the whole machine together with `/srv/vernimp`, and changes from the last moments before the crash. The service records the audit heads about 50 milliseconds after a change. A copy that lacks only changes from that moment, or only changes that write no audit event, is accepted after a crash.

#### A tenant stays closed after a start

If only one tenant fails its checks, that tenant stays closed and the others work. Platform administrators see the banner **Tenant is closed** after they sign in or reload the console. **Settings → Tenants** shows the status **Closed** with the reason, for example a missing file, a failed integrity check or a database older than the last recorded state. Every page of the closed tenant, and an attempt to switch to it, shows the same reason. The alert **Tenant is closed** appears in every tenant, but only to platform administrators, and goes to the [channels of the installation](#alerts-about-the-whole-installation). Users who are not platform administrators only learn that the tenant is closed and whom to ask. A user whose only tenant is closed cannot sign in. In the API, these requests answer 503 with the code `tenant_closed`.

1. Do not delete, rename or replace files yet. Copy the tenant's database, its `-wal` file, its audit head file and, if present, its record of deleted keys (`.erasures`) to a protected place.
2. Correct the reason named in the alert. Put a missing or misplaced file back where it was. Check the storage if the integrity check failed. If the reason names the saved networks, do not replace any files: assign the networks of the tenant again, as described under **When the list shows Damaged** in [Networks of added tenants](#networks-of-added-tenants). If the reason names the record of permanently deleted keys, put back the current `.erasures` file of this tenant. Never use an older one, create an empty one or remove it: the tenant stays closed so that deleted keys cannot come back unnoticed.
3. Restart the service with `systemctl restart vernimpd.service`. The tenant opens and the alert closes when all checks pass. No restart is needed if the reason says that the tenant opens by itself, see [what ends access](#ldap-sign-in-with-tenants).

While a tenant is closed, the service cannot write a clean stop record. Its next start checks everything again. Changing the console address and tenant upgrades are refused until the tenant is open. This version has no command to replace a closed tenant with an older backup.

#### Recover an idle checkpoint after a hard stop

A normal start does this by itself. Use the command only to prepare the start records while the service stays stopped, for example before an export.

Before maintenance, a platform administrator can read `recoveryCheckpoint` from `GET /api/v1/tenants`. The installed supervisor reports `published` after recording an idle image, `pending` when no current checkpoint has been confirmed, and `blocked` on a storage failure. This observation can change immediately. The service logs a warning after a minute without observing publication. Check running work, file sizes and the external mount. Use a clean stop even when the last observation was `published`.

The service waits up to three seconds for each live publication or invalidation. Failure blocks further commits and initiates shutdown. An underlying filesystem operation may still be outstanding. Verify that every process has exited and storage has settled before examining the independent records. Never resume VM memory snapshots. Rolling back both the evidence and the VM defeats the protection.

The installed Linux service can record an authenticated checkpoint under `/srv/vernimp/records` while the installation is idle. It covers the current claim, platform, every registered tenant, database images including committed WAL pages, audit anchors and each tenant's record of deleted keys. Database files and WAL stay inside the VM. The service invalidates the checkpoint before a database commit. A failed invalidation blocks commits. An exact checkpoint also proves that nothing changed after it. Without one the start uses the recorded audit heads.

Stop and fence the entire service, including any previous VM and child process. Exclude all other writers and preserve the original files. Verify the independent mount and the matching binary and credentials. Only proceed with exactly `supervisor.lock` and `in-use.json` in the authority directory. The offline unit checks the current independent receipt, replays each WAL into a private copy on the data volume and compares the complete image before checkpointing originals. Allow space for the largest database and its WAL. There is no fixed size limit.

```sh
systemd-run --wait --collect --unit=vernimp-tenant-recover.service \
  -p User=vernimp -p Group=vernimp -p UMask=0077 \
  -p LoadCredential=kek:/etc/vernimp/kek \
  -- /opt/vernimp/current/vernimpd tenant-recover-stop
```

Require exit status zero and a new `ready.json` with no outstanding claim before starting the service separately. The command cannot recover an unconfirmed change. A crash during work, or after invalidation but before a fresh checkpoint, can leave no usable receipt. If recovery is interrupted after recording the stop but before publishing its successor, the pending history entry alone cannot authorize startup. If the command refuses, start the service: it uses the longer check described above. Preserve any partial publication and confidential `.vernimp-recovery-*` directories for inspection. Never fall back to an older checkpoint or copy a database over a mismatch.

#### Restore one running tenant

A local platform administrator signed in to a different tenant can restore an idle tenant on the supervised service. Keep the installation under exclusive service ownership. Local records cannot detect a rollback of the entire VM or container together with its evidence. For independent protection, keep the supervisor authority outside the snapshot boundary. Continue taking offline backups.

1. Before damage, send `POST /api/v1/tenants/restore` with `{"id":"tenant-a","operation":"checkpoint"}`. Use the session cookie, CSRF header and `X-VERNIMP-Tenant` of the active administrator tab. Save the returned `pointId`. Queued jobs, unresolved effects and unverified journals prevent capture.
2. The service keeps one image in memory per target, up to 64 MiB. A new capture, any subsequent target commit attempt (even a read transaction that commits), reload or restart can invalidate it. Idle maintenance transactions with no changes roll back to preserve the point. Other tenants can keep working. If the point expires, never substitute a file or an older backup.
3. For damage to that same open database, send the same request with `"operation":"restore"` and the saved `pointId`. The platform checks the point against the running generation, records `tenant.restore_intent`, quarantines the target and ends its sessions. The service verifies the original audit anchor and creates a private temporary directory beside the tenant database for the copy. It verifies the image, keys, journal and outstanding work before recording `tenant.restored` and reopening access.
4. Before the tenant opens, it takes over what changed on the platform since the recovery point. Accounts that were disabled, retired or deleted have no access, and their unused single-use approvals are revoked. The same applies to local accounts that lost their role. The unused approvals of a directory account that lost only its role are not revoked. Revoke them in the tenant. MCP tokens from before a password reset or another change of the account end. The networks are those that are assigned now. The history of the tenant records withdrawn access as `user.access_withdrawn`. If this cannot be completed, the request fails, although the platform history shows `tenant.restored`, and the tenant stays closed. Restart the service then. Until that start you can still disable accounts that have a role in the tenant. A clean stop is not possible in this state, so the start takes the way described in [Start after a crash or power loss](#start-after-a-crash-or-power-loss).
5. Require the matching point ID and `restored: true`. On conflict, check the last `tenant.restore_checkpoint` and tenant health. After a lost response or failure, inspect platform history for the matching intent, completion and hold. Never repeat an uncertain restore. If completion cannot be proved, preserve the files for offline recovery. A process crash can leave a private `vernimp-image-*` directory. Treat it as confidential and never import it.

#### Copy or repair the last confirmed stop on Linux

Stop the service and exclude all maintenance, storage replacement and other writers. Check that the independent authority holds only the lock and the current `ready.json` after a clean stop. These commands do not handle a first launch, an interrupted generation or a missing authority. Keep the installation key and the independent history separately protected. Neither is included in the copy.

Mount a private encrypted filesystem at `/srv/vernimp-backup`, separate from both the database and `/srv/vernimp`. Its root must belong to root without group or public write permission. Protect its parent. Create an empty directory on that volume owned by `vernimp` with mode 0700. Use its name alone in place of `stop-1` below. Use 1 to 64 lowercase letters, digits, hyphens or underscores, starting with a letter or digit.

```sh
systemd-run --wait --collect --unit=vernimp-tenant-export.service \
  -p User=vernimp -p Group=vernimp -p UMask=0077 \
  -p LoadCredential=kek:/etc/vernimp/kek \
  -- /opt/vernimp/current/vernimpd tenant-export-stop -copy stop-1
```

Require exit status zero. The export contains the platform, a separate database per tenant, their audit anchors, the record of deleted keys of each tenant that has one, and a stop digest. Protect the entire set as confidential. It contains session and directory data. The digest helps identify a copy. Only the independent external history authorizes its use.

After the copy is checked, the export leaves its time in `copy.json` beside the start records. The next start of the service reads it and counts the age of the backup from there. An export that fails leaves no time. If `copy.json` is damaged or belongs to another installation, the service starts, logs `the record of the last installation export cannot be used` and does not count that copy.

If exactly one database, audit anchor or record of deleted keys is absent before the next start, the matching export can supply it. Preserve all remaining files. Never delete or rename a damaged file to make it qualify. Check for storage faults first. Use the same name as for export.

```sh
systemd-run --wait --collect --unit=vernimp-tenant-repair.service \
  -p User=vernimp -p Group=vernimp -p UMask=0077 \
  -p LoadCredential=kek:/etc/vernimp/kek \
  -- /opt/vernimp/current/vernimpd tenant-repair-stop -copy stop-1
```

The `-copy` option refuses more than one missing file. If several of these files are absent, inventory the loss first. Confirm the original directories, lock files, independent history, installation key, conversion evidence and mounts are intact. Reserve enough space to stage all missing files. Keep the service fenced. To supply all absent files from the same confirmed stop, use the following command.

```sh
systemd-run --wait --collect --unit=vernimp-tenant-repair.service \
  -p User=vernimp -p Group=vernimp -p UMask=0077 \
  -p LoadCredential=kek:/etc/vernimp/kek \
  -- /opt/vernimp/current/vernimpd tenant-repair-stop -all-missing-from stop-1
```

Repair checks every exported file and all surviving files against the current stop. It refuses to overwrite an existing destination. It stages the missing files before publishing any of them. Each rename requires atomic no-replace support on the data filesystem. A failure can leave some files published and confidential `.repair_*` files in the original directories. Keep the service offline, preserve the partial files and inspect the destinations and independent history before taking further action. Never manually promote a temporary file. After a successful repair run the independent start check before starting the service. Neither operation grants a start or restores an earlier generation. After the next start the old copy is ineligible for repair. Apply the retention and erasure policy to expired copies.

#### Linux supervisor service

For the optional external storage procedure on a fresh installation use the [answers file](installation/REFERENCE.md#answers-file) from the outset. Use the standard data directory and include both `"prepare_tenant_service": true` and `"update_repository": ""` for preflight and installation. The ordinary defaults enable an immediate update check and daily backups. Either can change the history required for conversion. With this option the installer starts only the combined server for bootstrap. It leaves the backup timer and updater units disabled, including when resuming interrupted setup. Confirm that the installer reports this. If you abandon the conversion, restore ordinary maintenance only after verifying that the installation is still combined and has no pending conversion.

If setup was interrupted, resume with the original archive and recorded answers. An uninstall that keeps the data also keeps an unfinished preparation. Reinstall without changing the answers. Do not purge to clear the preparation flag. Check that the installer confirms the backup timer and updater remain disabled.

To abandon preparation **before running tenant-prepare**, first confirm that installation completed, the combined server starts normally, no conversion was attempted and no update is pending. For the standard public update source, run the following as root. Use the installer's interactive `reconfigure` command to set `update_repository` to `Rismondo-NET/VERNIMP`, retaining the existing names and network settings. Review the proposed changes before confirming. Enable the updater service for boot without starting an update manually.

```sh
/opt/vernimp/current/vernimp-installer reconfigure
systemctl enable vernimp-updater.service
systemctl enable --now vernimp-updater.path vernimpd-backup.timer
systemctl is-enabled vernimp-updater.service vernimp-updater.path vernimpd-backup.timer
systemctl is-active vernimp-updater.path vernimpd-backup.timer
```

Verify readiness and check the next backup and update check. If conversion might have started, keep maintenance stopped and preserve the files for offline inspection.

Open the link from the end of the installation and create the administrator. With this option the server knows that it is being prepared: the page signs nobody in and says so. Stop there. Check for pending work and follow the shutdown procedure below. Preserve an independently verified offline copy of the stopped database and anchor and separately protect the key.

Permanent certificate deletion works in tenant mode with the same confirmation as an approval. Each tenant has its own record of deleted keys next to its database, with `.erasures` added to the database name; see [Certificate key erasure](#certificate-key-erasure). A clean stop and an idle checkpoint record its exact content, and an upgrade carries it over. After a crash the start checks it against the tenant's database and audit history and finishes a deletion that was interrupted. If the record is missing, older than its database, damaged or from another tenant, [only that tenant stays closed](#a-tenant-stays-closed-after-a-start). Never remove a record to clear a refusal.

Prove conversion and recovery with synthetic data before scheduling the outage. Leave the base service unchanged on combined installations. The installer offers an explicit `tenant-service` command for the standard Linux layout. It requires an intact installed stable release matching the recorded manifest, the `vernimp` account, the default database and credential paths, and no existing service overrides. Keep the ordinary updater, scheduled backup and restore units disabled for the split installation. They cannot maintain the complete set of tenant databases and independent records.

First verify that there is no update, backup, restore or other maintenance in progress or pending. Wait for any such work to finish. Disable and stop the ordinary service and triggers with `systemctl disable --now vernimpd.service vernimpd-backup.timer vernimp-updater.path vernimp-updater.service`. Verify that the associated backup and restore services are also inactive. Do not interrupt a running update.

The supervised installation receives no automatic updates. Schedule offline upgrades for security fixes. An existing `hardening.conf` override blocks installation. This profile does not provide that optional hardening. Leave hardened installations intact and use a separate disposable instance.

To abandon a failed conversion, keep all services and triggers stopped. Preserve the split files, external history and unit configuration for investigation. To return to combined mode, use a separate recovery copy from before admission with its matching key and account for all later erasures. Any work since that backup will be lost. On a recovered host with a tenant override, remove only the verified installer-created `/etc/systemd/system/vernimpd.service.d/tenant.conf`, run `systemctl daemon-reload` and verify the effective combined unit before starting it with the restored combined data. Never point it at a split database. Verify the audit history and invalidate restored sessions before opening access.

If conversion stopped after admission but you can independently establish that no tenant service has ever started, you can recover to **combined restore quarantine**. Fence the original host against startup. If the launch history is uncertain, keep both copies offline. The migration archive contains an open order and cannot be used for this procedure.

1. Use a separate isolated recovery host with the same release and the matching original key. Verify the pre-admission cold copy against the independent records made before approval. It contains an active session. Never serve it directly.
2. Copy `database`, `database.audit-anchor` and, if present, `database.erasures` into an empty private working directory. Compare them byte for byte with the protected originals. In a separate working configuration set `database` to the absolute path of the copied database and `kek_file` to the protected key file. Use the original key version. Never operate on the only copy.
3. Run `vernimpd backup -config WORK_CONFIG -out EMPTY_ARCHIVE_DIRECTORY`. This changes the working copy. Use only its newly verified archive. Provide a recovery configuration pointing to a fresh empty destination with the matching key, key source and service user. Run `vernimpd restore -config RECOVERY_CONFIG -from ARCHIVE`.
4. Verify the installation ID, combined role, empty conversion register, zero sessions, restore audit event and open restore quarantine. If any check fails, leave the destination offline. Follow the ordinary restore review before enabling access. Reconcile all later operations and key deletions first.

Prepare a dedicated mount at `/srv/vernimp` outside the VM and its restore set. Verify its storage identity and durability independently. The unit checks that a mount is present but cannot establish its origin. Keep the mount root under administrator control. Provision the private sibling directories `authority`, `history`, `first`, `records` and `state` there with mode 0700 and the service account as owner. Use these paths from the outset for the supervisor, external enrollment, first-start record, stop records and conversion evidence respectively. Keep the independent cold copy elsewhere. Do not relocate any existing evidence.

Before conversion, create the private `/var/lib/vernimp-conversion` directory and its empty `backup` subdirectory on the database filesystem inside the VM. They hold the attempt and its confidential migration archive. On the external mount create `state/reserved` and `state/restart`. All four directories must belong to `vernimp:vernimp` with mode 0700. Leave `history`, `first` and `records` empty. Prepare only the empty file `authority/supervisor.lock` owned by `vernimp:vernimp` with mode 0600. Preserve a tested recovery backup from before the operation. Keep its installation key separately protected.

#### Interactive Linux conversion

Stop the combined service, automatic updates, backups and other maintenance. Keep exclusive control of the paths and mount for the entire operation. Provide the service account with the same configured credential, database and issuing CA trust anchors it uses for startup. Never loosen access to the original key. The controller requires a private controlling terminal without session recording. Use a release build. Development versions are rejected.

The mount root must be owned by root, traversable by the service account and free of group or other write access. One suitable setting is `root:vernimp` with mode 0750. The controller checks that it is on a different filesystem from its parent and the database. Verify the actual external storage independently. Prepare a fresh empty directory with mode 0700 owned by the service account for the cold copy, outside the mount and outside the database and key directories. Check that the service account can traverse every parent of this directory.

Provide a protected, writable temporary filesystem for the backup restore rehearsal. Check available capacity for a full restore. The controller tests temporary file creation, sync and cleanup before login and after confirmation, including in `/tmp` for the isolated writer. The test reserves no space. Keep the installation stopped if storage fails later.

Run `vernimpd tenant-prepare -config FILE -root /srv/vernimp -cold DIRECTORY -profile first` as the service account. Use absolute paths throughout. `-profile existing` is also accepted and means the same.

For an installed conversion, mount the separate backup volume described above and use a new empty private directory directly under `/srv/vernimp-backup` (for example `/srv/vernimp-backup/before-conversion`). Verify a separate pre-login backup and fence other writers first. The installation key stays with systemd. The standard service credential exists only while its unit is running. Use the fixed transient unit below as root, replacing `DIRECTORY` with the protected cold-copy directory. The process runs as the service account. Never copy the installation key into that account's home directory or change its permissions.

```sh
systemd-run --pty --wait --collect --unit=vernimp-tenant-prepare.service \
  -p User=vernimp -p Group=vernimp -p UMask=0077 \
  -p LoadCredential=kek:/etc/vernimp/kek \
  -- /opt/vernimp/current/vernimpd tenant-prepare \
  -config /etc/vernimp/vernimpd.json -root /srv/vernimp -cold DIRECTORY -profile first -installed
```

1. Type `OPERATE` after verifying exclusive access, independent storage and the backup. For an isolated rehearsal omit `-installed` and type `REHEARSE` instead. Enter the local administrator name, the new tenant name and the password at the terminal. Repeat the password to catch typing errors. Mismatched entries are discarded before authentication. A matching pair of incorrect passwords stops the command before the conversion. The denial stays in the history. Never remove the event.
2. The login is audited. The controller closes the writer, checks the audit anchor and creates an exclusive copy of the database and anchor under the same lock. Protect this copy as live session data. When the source has a record of erased keys, the copy also contains `database.erasures`. Verify every file independently against the stopped source before typing `CHECKED`. The entire command has a twelve-minute limit. Reserve the last two minutes for the conversion.
3. Compare the installation, administrator, tenant, audit head and operation with the intended change. Type the displayed plan-specific confirmation, enter the current password again and repeat it. The plan lasts at most two minutes within the overall limit. Enter alone cancels the conversion.
4. Exit status zero means the first launch was verified and published. The service remains stopped. Verify the independent history and use `tenant-check-start` before starting the service. In a standard installation use the installer's automatic check or the transient check unit described below so the credential is available.

On cancellation, interruption or any error, keep the service offline. A refusal before sign-in leaves the source untouched. A failure during sign-in or backup can leave a login, denial or partial copy. A stop before approval leaves a session and a cold copy. An unknown outcome can include a reservation or committed conversion. Preserve all records and check the original database and external evidence before taking another action. Restore only through an independently verified recovery procedure. A restored copy can contain an active session that must be invalidated before opening access.

After a successful offline conversion, with the original service stopped, run `/opt/vernimp/current/vernimp-installer tenant-service` as root. The installer checks the launch under the service account in `vernimp-tenant-check.service`, installs the embedded drop-in at `/etc/systemd/system/vernimpd.service.d/tenant.conf` without replacing an existing file, and reloads the unit definitions. It leaves the service stopped and disabled. A failure may leave the drop-in on disk. Inspect the files and effective unit before taking further action.

Check that the only start command runs `tenant-supervisor`, the pre-start command runs `tenant-check-start`, and the protected mount is available. The supervisor repeats verification before claiming the record. Start `vernimpd.service` separately and check console health. Ordinary single-database installer and update operations are blocked while the drop-in is present.

For the interrupted publication case described above, use `systemd-run --wait --collect --unit=vernimp-tenant-finalize.service -p User=vernimp -p Group=vernimp -p UMask=0077 -p LoadCredential=kek:/etc/vernimp/kek -- /opt/vernimp/current/vernimpd tenant-finalize-stop -config /etc/vernimp/vernimpd.json -authority /srv/vernimp/authority`. This cannot recover an unconfirmed stop. For a separate offline check use the same command with `vernimp-tenant-check.service` and `tenant-check-start`. The transient unit paths identify temporary copies of the service credential. All durable records remain bound to the regular service.

Stop the service through systemd. The unit signals the supervisor first and allows 330 seconds for the child to drain and the supervisor to verify the stop. Confirm a clean exit and a fresh launch record before maintenance. Without them, preserve both storage locations and start the service: it follows [Start after a crash or power loss](#start-after-a-crash-or-power-loss). Removing the drop-in cannot undo conversion.

#### Take a tenant server offline

The installer refuses both `uninstall` and `uninstall --purge` on a server with separate tenants. It cannot verify the full list of tenant databases, keys and backup locations. Keep `/etc/systemd/system/vernimpd.service.d/tenant.conf` in place. Removing it would let single-database maintenance run on converted data.

1. Check all tenants for unfinished work as described above. Keep a verified installation backup and its key elsewhere. Confirm the supervisor with `sudo systemctl cat vernimpd.service`.
2. To stop all tenants and prevent automatic startup, run `sudo systemctl disable --now vernimpd.service`. Check `sudo systemctl status vernimpd.service` and the fresh launch record. If the stop is uncertain, preserve everything and follow [Start after a crash or power loss](#start-after-a-crash-or-power-loss).
3. Keep the installation intact to restart it later. For retirement, account for the program in `/opt/vernimp`, configuration and key in `/etc/vernimp`, platform and tenant data in `/var/lib/vernimp`, conversion records in `/var/lib/vernimp-conversion`, start records in `/srv/vernimp` and cold copies in `/srv/vernimp-backup`. Check the mounts and any separate backup destinations before retiring the computer. These paths can include independently managed storage. Apply the retention policy for each tenant.

For a server **without separate tenants**, follow [Remove VERNIMP](installation/REFERENCE.md#remove-vernimp). The current release is recorded in `/etc/vernimp/.install-state.json`. New installers and updaters keep version and manifest digests in `/etc/vernimp/.release-history.json` and record each signature separately by its digest. Older versions can still read the main record. A missing or unreadable history leaves earlier releases and unproven signatures in place. Never rebuild it from the folders being removed.

If a warning names **`.release-history.json`**, wait until installation and update work has finished. Run `sudo ls -la -- /etc/vernimp /opt/vernimp/releases`. If the history is damaged, preserve it with `sudo mv -n -- /etc/vernimp/.release-history.json /root/vernimp-release-history.damaged`. Choose a new destination if that name already exists. Leave `.install-state.json` in place. The next verified install or update starts a new history. It cannot recover proof for older files. Compare those with trusted release archives before moving them aside.

#### Upgrade the installed tenant service

Use a newer stable release with the same service units. Verify its origin, archive digest and extracted files independently. Stop and disable the service and all maintenance triggers, confirm a clean stop, and fence other writers. Check the start records and the backup directory. On an externally protected installation verify both mounts. Allow space for a complete cold copy and a second copy of every database on its data volume. Keep both versions and all evidence until recovery has been verified.

Run the installer from the unpacked **target** release as root. Supply `--signature SIGNATURE_FILE` when signing keys are pinned.

```sh
./vernimp-installer tenant-upgrade --release RELEASE_DIRECTORY --archive RELEASE_ARCHIVE --expect-sha256 EXPECTED_SHA256
```

The old release checks and exports the stopped set before the installer changes the release link. The target migrates separate copies, exchanges each tenant database and then the platform, and verifies the whole set before publishing the next start. No service may start with a partially exchanged set. The offline copy remains under `/srv/vernimp-backup` in the upgrade directory named by the installer.

If interrupted, keep the service stopped. Inspect the installer journal and external records. Resume with the identical command and media. To return to the original set while the original stop is still unspent, append `--rollback` to that command. The target checks and reverses the exchanges before the original release verifies the set. Once the original stop has been consumed, finish the verified forward change. A confirmed upgrade cannot be downgraded this way. Preserve incomplete copies and receipts on any refusal. Never change the release link, records or database files by hand.

After confirmation verify the reported version, effective service unit and start record. Start the service separately. Check the console, every tenant, certificate bindings and audit history before resuming service.

If rollback was refused after the original stop was spent, repeat the same verified command without `--rollback`. The installer can return to the forward path only after the target proves that the original stop was already consumed for this package. If interrupted before the first database exchange, a retry may need space for new private copies. Preserve partial copies for diagnosis.

Before attempting the same package again after a **completed** rollback, confirm that no upgrade is pending. With the service stopped, move its previous `upgrade-<first 32 hexadecimal characters of the archive SHA-256>` directory as root to an unused protected name on the same backup volume. Keep its contents intact. Never move a copy belonging to an unfinished operation.

The internal `tenant-service` entry runs one generation under an external supervisor. It accepts a single launch record over a private pipe. The supervisor must provide an independent enrollment and either the first-start location or the confirmed digest of the preceding clean stop. An ordinary configuration file cannot enable tenant service. The optional installer drop-in starts the supervisor, which launches this child. Never invoke the child directly.

The internal Linux entry `tenant-convert -config FILE -authority DIRECTORY` requires a stopped combined installation, an independent cold copy, an empty external enrollment directory and an authority directory containing only the precreated lock. A trusted local controller must supply the launch paths, selected profile and local administrator session through private pipes. It must present the returned plan for explicit confirmation and send the digest of that exact plan and the current password privately. Never place either credential on a command line, in a file or in a log. The exchange has a two-minute deadline. Use the separate interactive command for manual rehearsals.

After confirming the password, the controller retains the new enrollment in `next.json` before the admission transaction commits. The internal Linux supervisor starts the same executable in `tenant-writer` mode for one offline conversion. The writer loads the configuration again and rejects a different database or key path. It cannot authorize itself to commit. Only a verified completed conversion can publish the initial `ready.json`. The service stays stopped. A failed or interrupted exchange requires offline inspection of the original, staging area and external records. Never start the writer by hand.

The controller must own the child process, exclude concurrent restore and startup, and keep the latest confirmation outside the VM and its backups. Accept a new confirmation only after a successful exit and independent readback. A reload also requires a fresh process. On an unexpected exit, a lost response, unavailable storage or a failed check, keep the installation offline. Never infer authorization from a pending stop file, recreate an empty enrollment or switch to ordinary startup.

The supervised installation serves the console at `/` and tenant administration at `/#settings/tenants`. Only a signed-in platform administrator can manage the registry. The console uses files compiled with the server, ignores local static and brand directories, and sends no-store responses. A cell listener, an unbound platform and a split fixture without a verified start do not serve this console. The installed combined service continues to use its configured files.

### Directory access on a supervised tenant installation

Use each Microsoft group object ID once across all assignments. Sign-in checks every tenant for conflicting identities, revocation evidence and audit continuity. A directory viewer assigned to one tenant can sign in while a different tenant has running jobs or unresolved work. The assigned tenant must have no running jobs, unknown outcomes or inconsistent schedules. A platform administrator needs this work check across all tenants. Correctly scheduled retries can remain queued. Suspended or unavailable tenants and concurrent sign-ins can still prevent a new session. Check tenant health and pending work as a local administrator. Start a fresh sign-in after the conflict clears. Never replay a callback or cancel a renewal to let a viewer sign in.

Keep a working local platform administrator account. Use it at the registered HTTPS console address for configuration and registry changes. Test in isolation before enabling access. These guest setup instructions apply only to installations without migrated Entra settings. For existing accounts, use the sign-in method carried over during conversion.

1. Read `GET /api/v1/tenants/saml` as the local platform administrator with the current `X-VERNIMP-Tenant` header. Record the version and the exact callback URL. The initial version is zero. Configure the SAML application to use that reply URL, an exact HTTPS identifier, signed responses and assertions, and the assigned group object IDs. Include the guest's object ID in the provider directory. Obtain the public signing certificate through a trusted channel.
2. Send `POST /api/v1/tenants/saml` over HTTPS in the same session with the tenant and CSRF headers. Follow the request schema in OpenAPI. Supply the entire replacement policy, the observed version and the current local password in the JSON body. Never put the password in arguments, environment variables, files or logs. Each of up to 32 distinct group IDs selects either one active tenant or `platform`. The latter grants the administrator a view across all active tenants. Keep the two kinds of assignment disjoint.
3. Check the returned version and active state. If the response is lost, read the version again and inspect the platform audit for `directory.saml_platform_configured` before making another change. A successful change ends the current directory sessions and clears prior verification. Local login stays available. To disable directory access, send the current version, the local password and `disable` set to true.
4. Test with separate browser sessions for the administrator and a guest. Each sign-in requests fresh authentication. Exactly one mapped group must match. A guest sees certificate metadata only in the assigned tenant. A directory platform administrator can list and switch tenants. Both have viewer access within a tenant and read-only sessions lasting at most five minutes. Use the plain certificate list and detail URLs without query parameters. Export, changes, host inventory, team grants and MCP are unavailable to these sessions. Use a local administrator for writes.

Limit group claims to groups assigned to this application before the first sign-in. VERNIMP stores all verified group IDs in the platform database. Protect its backups accordingly. Registration binds the entire set of group IDs, including unmapped groups, and checks the display name on later sign-ins. An authenticated change to either, an incomplete group list, multiple mapped groups, a new tenant generation or a changed assignment can disable the identity. Keep a local platform administrator available.

To restore a withdrawn assignment, first correct the directory and verify the original display name, complete group list, application and grant. As the local platform administrator, read the current policy version. Send a separate authenticated `POST /api/v1/tenants/saml` with only `password`, `expectedVersion`, the provider's `tenantId` and `unlockSubject` (the original object ID in lowercase UUID form). Use the same HTTPS and header precautions as for configuration. A successful unlock advances the policy version and revokes **all directory sessions**. It records `directory.saml_platform_unlocked` and issues no session. Require a fresh sign-in. A different grant or generation cannot be accepted this way. For a conflict, read the policy and audit history again before taking any action.

Use the same directory, application identifier, assignments and group memberships when rotating the public signing certificate. A verified change or loss of the original grant can disable the account. There is no automatic reactivation. Group changes at the provider are observed on the next verified sign-in. Disable the configuration to end existing directory sessions immediately. Missing generation evidence, a suspended or unavailable cell, or pending work can block sign-in. Inspect the affected tenant and the audit records before continuing. Never replay a callback or edit the databases to clear a refusal.

The supervisor refuses to start the whole platform if its audit log contains `directory.saml_revocation`. Each intent records work for a specific tenant generation. A denied sign-in, a newer generation or a local revocation event does not close it. Startup also stops for an unfinished first guest: either `directory.saml_guest_prepared` is present, or directory user creation is immediately followed by an anonymous unreconciled sign-in denial without a user ID. This second case covers interruption before the handoff receipt. An ordinary denied login alone does not trigger this hold. There is no supported completion procedure yet. Preserve the platform and cell databases and their audit anchors for offline inspection. Do not edit the audit log or retry sign-in to clear the hold. The installed combined service does not use this split sign-in path.

Ordinary startup refuses a combined database with a recorded tenant conversion attempt, even if the attempt appears terminal. The supervisor also refuses an activated migration platform without coordinator verification. A recorded intent, a backup, or a completed database row alone does not establish a safe restart. Keep the service stopped, preserve the original files, sidecars, audit anchors, staging directory, backup and coordinator records together, and escalate for offline inspection. Do not clear the register, remove files or repeat the conversion. No installed recovery command is available yet.

The conversion supports a new installation and one that has been in use, with the same checks as [in the console](#what-the-conversion-carries-over). It requires an active local administrator and a fresh password check. All other accounts must be signed out. Conversion does not issue, renew or deploy a certificate. After starting, compare the certificates and bindings in the first tenant with the inventory from before, and check the jobs and audit history before permitting unattended delivery.

Prepare and verify an independent cold copy with the service stopped before conversion. A regular backup records a backup event. Never remove records to qualify. If rejected before sign-in, keep the installation in combined mode. After any sign-in attempt follow the interruption procedure above.

The external audit anchor must match the current head at preview and admission. It is read as a stream with a limit of 64 MiB. Never truncate an anchor.

Before admission, an intact anchor may lag behind the verified audit log. If no migration has started and the only issue is a lagging anchor, an orderly shutdown of the original combined service can record the current head. Verify the result offline. If the last line is incomplete, keep the service stopped and preserve the evidence for investigation. Starting the service can append to the damaged line.

Admission ends the only session in the same transaction that records the order and spends the approval. Before committing, the app checks the inventory, login history and sealed order, then publishes and reads back the handoff. On rollback the session remains valid and no order is committed. A handoff file can survive a rollback. Treat any uncertain result as requiring offline inspection, preserve the file and do not retry. The migration archive already contains an open order and cannot replace an independent backup from before admission.

Before the original database can change roles, the offline writer locks the original and the staged database. It checks the handoff, the backup, both database snapshots and the external anchor against the supervisor's expectations. It writes the sealed tenant key to the private attempt directory once. A previous transfer or an unexpected file in that directory blocks publication.

The transfer seals tenant values and the key check under fresh data keys. The installation retains its own platform credentials. This changes storage protection only. The credentials themselves remain valid, and an older backup together with its original keys may still disclose them. Protect the cold copy and all earlier backups accordingly. This step does not extend eligibility to existing certificate inventories.

The offline check reports `certificate_versions_unverified` if a stored version cannot be matched to its private key or its encoded certificate and recorded fingerprint, serial and validity dates. Preserve the source and investigate offline. An expired historical version may still match. This check neither establishes certificate trust nor contacts the issuing authority.

The migration test supervisor independently checks the proposal against the prepared database, backup evidence, external anchor and redundant tenant key. It reserves the change and saves the restart reference in separate private directories. It reads both records back before acknowledging the writer. After acknowledgement the writer checks the redundant key, handoff, proposed change, backup and anchor again before commit.

If the waiting writer never receives acknowledgement, it rolls back. If the supervisor loses contact after sending acknowledgement, the commit outcome is unknown. The reservation alone or both records can survive a rollback. A restart reference without a reservation is unexpected. Preserve all records. The supervisor must dispatch the work only once and protect the evidence against rollback.

After the writer exits, the same supervisor must reopen the original and the staged platform under both offline locks. It confirms the committed role change only after verifying the actual database roles, inventories, audit chains and backup against the retained proposal. The confirmation can survive an interrupted anchor update. In that case stop before compaction and preserve the original files for inspection.

The private writer exchange has one two-minute I/O deadline covering process launch, retention of the proposal, acknowledgement and exit. The supervisor must own both pipe endpoints exclusively and stop the child on cancellation. The writer requires the reply to its current challenge and a clean end of input. A timeout after sending the reply can still leave a committed role change. Preserve the evidence and keep the service stopped.

The internal supervisor dispatches the prepared role change once. The transport must return the original in-memory receipt from the acknowledged proposal together with a successful writer exit. A late acknowledgement cannot authorize completion. The coordinator holds both locks through compaction, publication and the final handoff. A separate supervisor must verify and retain the proposed first-start heads before acknowledging the last transaction. Even a failed lock acquisition consumes the coordinator's opportunity to continue. If completion or acknowledgement is uncertain, keep serving disabled and preserve all files and independent records. Never repeat the operation to recover a missing response. Successful completion leaves the service stopped.

If only the reservation exists, the restart reference is missing, or a record is incomplete, keep the service stopped and retain all evidence for offline inspection. There is no supported automatic abort or resume. Even with both records present, the committed database role and audit heads must be checked independently. Never try to fill in a missing record.

The supervisor later checks the proposed completion against the original writer's committed predecessor. It records the plan digest and both expected audit heads in a private directory before acknowledging the commit. Protect supervisor storage independently against replacement and rollback. Before any real use, the supervisor must ensure private access and durable creation of the state directory and its children, including synchronization of their parent directories. The local path checks do not prove these properties. Recovery after power loss and Windows directory durability remain unverified.

The first start checks the supervisor record, archive, migration records, database identities and external anchors while holding the platform, staging and original database locks. It marks the record used before opening runtime writers. If the handoff fails, preserve the supervisor directory with the other evidence for offline inspection. Never recreate the record or clear the marker to retry. A later process restart needs a separate recovery procedure.

The internal migration test can admit a new tenant during a controlled reload in the same process. Stop listeners and scheduling first and exclude file replacement and restore throughout. The supervisor keeps the original locks and takes a lock for each new tenant. Before closing the runtime it checks the tenant registry against the creation and state events, the prepared files and the loaded cells. Active requests, state changes, queued jobs or unresolved work in any loaded tenant block the handoff and leave prior suspensions in place.

The supervisor holds the additional locks across reloads. It checks the closed database and anchor of each new or suspended tenant against their retained contents before reopening them. A failure after the handoff starts can leave the entire service stopped. Preserve the files and supervisor records for offline inspection. A pending directory operation still blocks startup. Process exit loses the in-memory evidence and ends this handoff.

The separate process-start test covers a clean stop of first-generation tenants. It checks each active database checkpoint, closes the writers and binds the exact database and anchor contents to a new local stop record. A suspended tenant must have completed its controlled reload. Its closed database and anchor remain locked and are checked without opening a writer. The service must account for the suspended tenant on restart and keep it unavailable until an authorized reactivation.

The test supervisor accepts the stop confirmation only after a clean process exit. If listener shutdown fails, handlers may still be using keys or database locks. Exit the process without retrying, closing the application or releasing locks in place. Keep automatic restart disabled and preserve the evidence for offline inspection.

The supervisor must retain the current digest in dedicated storage outside the VM and its backup and restore domain. Provision it once under exclusive offline control before acknowledging the proposed first start. Retain the enrollment identity and both paths independently of the VM. The first-start receipt binds these values and they remain bound across reloads, stops and restarts. A new enrollment at the original path cannot replace the old one. Never initialize an empty replacement automatically.

The supervisor must exclude concurrent writers, deletion, replacement and rollback. An earlier valid copy of the same enrollment can still look authentic. Before first start and clean shutdown, the supervisor checks that both locations accept an exclusive write. A pending probe blocks the operation. Preserve it for inspection. A successful probe cannot guarantee space or continued access. If the stop is unconfirmed, keep the service stopped and preserve both histories.

The supervisor must independently retain the digest returned by a successful stop outside the VM and its backups. The external store may have accepted a publication even if the stop later failed. A pending record alone never authorizes a restart. The next process requires the supervisor's confirmation to match the latest unconsumed digest. It verifies the closed files, schema, integrity, tenant histories, installation keys and migration records before consuming that digest and opening runtime writers. A missing acknowledgement or any failure after consumption requires independent inspection. Never reuse a previous record or derive the expected digest from the publication history or a restored directory.

The tests simulate separate storage using local directories. They do not establish remote durability, crash recovery or safe recovery after VM rollback. A pending tenant or an incomplete state transition prevents this clean-stop handoff. Preserve any unexpected SQLite sidecars and the deletion ledger for investigation. Do not remove them to force startup.

Ordinary installations use one combined database. Supervised Linux installations use a platform database and one database per tenant. The console shows the tenant selector when a session has a choice of tenants. Switching changes the active tenant only. Finish or discard edits first. If another tab changed the tenant, reload and verify the active tenant before starting the action again.

In a split fixture, a platform administrator can read `GET /api/v1/tenants` to inspect registry IDs, names and states. A tenant administrator does not gain this permission by administering a tenant. Registry state does not establish availability: check platform alerts for a failed cell. Use the session's permitted tenant IDs, not the registry, to choose a destination.

In **Settings → Platform → Tenants**, a platform administrator can create a tenant with a unique display name, an existing enabled local administrator's username and an explicit backup retention period (0–36500 days). `POST /api/v1/tenants/create` grants that account administration of the new tenant, not platform administration. Private networks are optional and can be assigned later, see [Networks of added tenants](#networks-of-added-tenants). No directory grants are added. The tenant opens within seconds, without a restart. If the outcome is uncertain, look for the tenant in the list and for the `tenant.created` platform audit event before another attempt. Never attach an unregistered directory or reuse its ID.

To suspend, reactivate, delete or restore a tenant, and to watch its size, see [Suspend, delete and watch tenants](#suspend-delete-and-watch-tenants).

`POST /api/v1/tenants/state` requires a platform administrator, the current tab and CSRF headers, the target `id`, `previousState` and `state`. It accepts `active` → `suspended` (the answer is `suspending`), `suspending` → `active` (undo), `suspended` → `active` and `deleting` → `suspended` (restore). On conflict or lost response, read the registry and platform audit before any further change. Do not replay the request. The platform records each change at commit; the tenant receives its matching entry when it next opens. Use the opposite operation to reverse a confirmed change, not a database edit.

To rename an active or suspended tenant, a platform administrator posts `id`, the exact `previousName` and a new `name` to `POST /api/v1/tenants/rename` with the current tab's tenant and CSRF headers. Only the display name changes. The platform audit records `tenant.renamed` by ID without either name. If the request conflicts or the outcome is uncertain, read the registry again rather than replaying the write. To undo, submit the reverse change against the current spelling if the old name is still free.

For backup retention, read `backupRetentionDays` from the registry. Zero means no automatic pruning. A platform administrator can post `id`, `previousDays` and `days` to `POST /api/v1/tenants/retention` with the same headers. Send zero explicitly to disable pruning. The platform records `tenant.retention_changed` with both periods; the request does not delete archives. The policy continues to govern the archives of a deleted tenant and can still be changed then. Reload after conflicts or uncertain outcomes. Resetting the period cannot recover archives already pruned. This policy is outside setup because it applies only after tenant provisioning.

A split fixture must already have an active platform beside the configured database, a default registry entry, and previously provisioned tenant files, keys and audit evidence. The split opener does not provision, migrate or repair these files. A failed platform check stops startup. For a failed cell, look for the platform alert `tenant_unavailable`. Check the registry generation and installation link, the matching key and database, and the last trusted audit head. Restore a verified matching set offline, then restart to retry. Do not remove the anchor, replace keys or reissue a certificate to clear the alert. Healthy cells continue independently. A successful reopen closes that alert.

The split harness supports local sign-in and selected session APIs. For supported worker operations, see [Agents in split installations (test configuration only)](#agents-in-split-installations-test-configuration-only). The harness refuses directory sign-in. Approvals and other confirmed actions follow [Confirming approvals in tenant mode](#confirming-approvals-in-tenant-mode). For accounts, tokens and public addresses see [Daily work in tenant mode](#daily-work-in-tenant-mode). Non-default tenants do not inherit private resolver settings, lab or private CA exceptions, or platform-only capabilities. An empty network assignment grants no private range. A device claim conflict stops delivery; investigate the platform alert rather than retrying against another tenant.

In a prepared test fixture, sign-in selects the last tenant entered if still allowed, otherwise the first active assignment by ID. Read `GET /api/v1/session` to get `activeTenantId` and the permitted `tenantIds`. A platform administrator is an administrator in every active tenant, and the history of a tenant records each time one of them enters it. Keep the ID the tab loaded and send it as `X-VERNIMP-Tenant` on authenticated reads and writes, in addition to the normal CSRF header on writes. This header can only refuse a request.

To change the selection, send `POST /api/v1/session/switch` with the old tab ID in the header and the destination `tenantId` in JSON. Use the replacement cookie and CSRF token. The original expiry still applies. Pending confirmations at Microsoft for that session end. A confirmation that still counts stays with the session if you have the same role in the destination, for the time that the destination allows. The platform audit records `session.tenant_entered` and `session.tenant_switched`.

On `409 tenant_changed`, discard the old form and reload. Do not retry it with a different header. After a lost switch response, read the session again; sign in if it returns 401. Loss of active access also requires a fresh sign-in. A tenant without a wired cell cannot serve customer data; the session can still switch back or sign out. Only a new split sign-in can fall back from an unavailable preference to the first available permitted cell by ID. Sign-in, switching and sign-out do not wait for the history of a tenant. It receives the entry later.

### Reading the split audit and recovering a cell (test fixtures only)

- Sign-in, sign-out and refusals before tenant selection are platform events. Platform entries, including quarantine releases, do not inherit a cell's `actingTeamId`. When authentication detects loss of access, `session.ended` with reason `tenant_access_lost` commits once with session removal on the platform. If that write fails, the request fails and removal rolls back; retry invalidation before restoring access.
- Match entries, switches and tenant membership or mapping changes by `correlationId`. Only the platform `ok` row proves completion. It commits with the session or grant. The destination is its object ID; a switch also records `from`. Entries, switches and exits need the platform only: a tenant whose database is locked, slow or closed delays nobody. Each affected tenant copies the platform row into its own history afterwards, exactly once: normally at once, otherwise in its next background pass or before it opens again. On access removal an interruption can leave conservative local approval revocations.
- Each successful tenant backup records the snapshot sequence and hash as `backup.tenant_head` with its set ID on the platform before the platform snapshot. A failed member does not replace its previous checkpoint. Restore the platform first for a full recovery. With the platform held stable offline, use `backup.RestoreTenant` to check a candidate against it before publication. Standalone `backup.Restore` is independent extraction, not admission. Startup checks both anchors and requires the latest checkpoint to exist unchanged in the tenant history. Later rows are allowed. A mismatch raises `tenant_unavailable` for that cell; use a matching copy, not an older database and anchor pair. This check cannot detect rollback of both platform and tenant evidence together or changes after the last checkpoint without other evidence.
- A runtime chain failure immediately stops the cell locally and opens a separate platform hold, `tenant_audit_chain`. If the platform write fails, restore platform write access. Each anchor pass (every 10 minutes) and orderly shutdown retry the pending hold without walking the stopped cell. Retries check the stored occurrence first and do not reopen a released incident. Shutdown reports failure if the hold still cannot be saved.
- A tenant with an audit hold can use a [current recovery point](#restore-one-running-tenant) in the same supervised process. Otherwise preserve the affected files and matching platform evidence offline. Never clear a hold to force a start.
- A crash before the platform commits the hold can lose the in-memory stop. If persistence is uncertain, keep the cell offline and verify the platform record and matching files. The absence of a hold does not establish recovery.

### Other entry points in split fixtures

These are not setup options. The harness needs a prepared platform index and cell data. Installed systems keep their existing URLs, clients, tokens, metrics and message links.

- **MCP:** `POST /mcp` uses the bearer digest, never a tab or query parameter. An administrator of the tenant creates the token in the console, which publishes its route. The cell checks its enabled setting, token and team grants; the platform checks current sign-in policy and membership. Missing, revoked, expired and unroutable credentials give the same 401. Only permitted reads are offered. Directory tokens, host tools and mutations are unavailable.
- **ACME and public files:** Use the profile directory URL and the published HTTP `.crt` and `.crl` URLs as issued. A missing or misrouted profile, account, order, challenge or CA generation gives 404. Non-default cells cannot validate proofs: the validator requires private destinations and there is no tenant grant for that purpose. Do not grant another kind of network access to work around this.
- **Index and recovery:** Creating a profile, an issuing CA or a token publishes its address in the platform index before the object exists. Each start compares the index with the tenant's objects, adds what is missing and removes what no longer exists. An entry that belongs to another tenant is never redirected: the address stays with its owner, the tenant stays closed and the platform alert `tenant_unavailable` opens. Never repeat issuance or recreate a CA to repair the index.
- **Metrics:** A separately provisioned platform scrape credential enables `GET /metrics`. Cell and combined scrape tokens do not apply. Only `vernimp_active_tenants` is exposed, a label-free count of active registry entries, not a health check. Tenant sessions cannot change the scrape credential.
- **Heartbeat:** Check heartbeat status and network permissions in the affected cell. Its endpoint, schedule and results are independent of other cells.
- **Message links:** The fragment carries an opaque `linkHint`. After sign-in, pass it to `GET /api/v1/session?linkHint=…` to obtain `linkTenantId` for a current assignment. Unknown and inaccessible hints return the same 404. If that ID differs from the active tenant, ask before switching using the normal session switch above. Never open the object in the old tenant. The harness provides the API, not a browser switch prompt.

## Sign-in is slowed down after wrong passwords

VERNIMP counts wrong passwords per account and address. Five are free. After that each further attempt waits longer, up to 10 seconds, or is refused with **429** and the time to wait. A correct password clears the count.

Two wider counts catch someone who tries many accounts from one address, or one account from many addresses. They allow 50 wrong passwords and forget one per minute. An account that has signed in from an address before is not slowed down there by the mistakes of others at the same address. Someone who signs in there for the first time can be, for example behind a shared proxy: wait a few minutes. Confirming an action with a password has its own count for each account, so a mistake there does not affect sign-in.

Setup tokens, device codes and other public attempts keep their own tight limit for each address.

The counts are in memory and start again with the service. They are not a setting.

## Change a password or remove local access

For your own local account, select **Change password** beside **Sign out**. Enter the current password and the new password twice. Use at least 12 characters. Sign in again with the new password. All sessions and MCP tokens for that account end. Create replacement tokens only where still needed.

When a Microsoft session ends, **Sign in with Microsoft** opens a small window, so that what you typed stays on the page. The window shows only the sign-in and its result, and closes by itself. If the sign-in was refused or cancelled, it says why and offers **Try again**. The page goes on when the server confirms the session. If another person signs in there, or the role or tenant changed, the page starts again without what was typed. If the browser opens no window, use **Open the sign-in page** on the page that waits.

For another account, a global administrator opens **Settings → Users**. Every change needs a new confirmation, except disabling an account: there your [last confirmation](#confirming-an-approval) counts. Keep at least one enabled local administrator with a tested recovery password. Another administrator cannot reset, demote or retire that last account.

- **Reset password** replaces a local password. Give the user a unique password privately and ask them to change it after signing in. The reset does not enable a disabled account.
- **Change role** replaces global access. Review **Settings → Teams** separately because team memberships stay in place. Both password resets and role changes end all sessions and revoke MCP tokens for this account.
- **Disable** blocks sign-in until another administrator enables the account. Use this when the person might return or a directory account needs to be blocked here. LDAP and Microsoft passwords belong to the directory. Review their group mappings under **Settings → Sign-in**.
- **Directory groups stored at sign-in.** Each Microsoft or LDAP sign-in stores, with the account, the group values the directory reported for it and, for Microsoft, its app roles. Groups that have no role mapping are stored too. A Microsoft sign-in that reports more than 200 groups (150 with SAML) or no complete list stores none. The list is replaced at the next sign-in and does not change what the account may do in this version. It is part of the database and of every backup made after that sign-in.
- **Retire** permanently disables another local account and removes its password hash. The account moves to **Retired accounts**, and its user name stays reserved until you delete it. History and references remain available. This cannot be undone. Create a different account and explicitly assign its access if needed.
- **Delete permanently** removes a retired local account, or a disabled directory account, from the list for good. It ends all sessions and removes the account's MCP tokens, team memberships and sign-in details. The user name becomes free. The audit log and other history keep showing the person's name with “(deleted)” added, and a new account with the same name starts without any of it. This cannot be undone. Your own account and the last usable local administrator cannot be deleted, because neither can be retired or disabled first.
- **Deleting a directory account does not block the person.** If they still hold a group or app role that is mapped here, their next sign-in creates a new account with that role. Remove the access in the directory first, or keep the account disabled instead of deleting it.

Disabling, retiring or removing global administrator access revokes unused single-use approvals. Standing approvals stay in force. The **Disable** and **Retire** dialogs list what will continue. Cancel to leave the account and approvals unchanged. Review each alert under **Approvals** as a global administrator.

- For unattended certificate renewal, choose **Re-confirm** to take responsibility without changing the certificate, bindings, actions or end date. If you opened an earlier preview, review the new one first.
- For an **ACME enrollment grant**, check the linked enrollment profile and expiry. Replace the grant through the profile using a new single-use approval or revoke it. The new grant lasts 90 days unless you choose another duration, at most 36500 days. Re-confirmation and removal of the end date are unavailable.

Restoring global administrator access closes the account's outstanding review alerts. It does not restore revoked approvals, sessions or tokens.

## Recover administrator access

Before the first administrator exists, `sudo /opt/vernimp/current/vernimp-installer setup-link` makes a new [one-time link](installation/REFERENCE.md#the-link-for-the-first-administrator) instead. Use this procedure when no local administrator can sign in. It works in combined and tenant installations and needs root access to the server. The service must be running and is not restarted.

1. In a private root terminal on the server, run the following command with your installation's configuration file. It refuses to write to a pipe or file.

   ```sh
   /opt/vernimp/current/vernimpd admin recover -config /etc/vernimp/vernimpd.json
   ```

2. Copy the code. It works once within 15 minutes and is not shown again. A second call replaces the first code.
3. On the console's sign-in page open the sign-in with a name and password, then choose **Recover administrator access**. Enter the code, the user name of an enabled local administrator and a new password of at least 12 characters. In a tenant installation this is a platform administrator.
4. Sign in with the new password. If the user name was wrong, the page lists the enabled local administrators and the code stays valid.

All sessions and MCP tokens of that account end. In a tenant installation the tokens end in every tenant: at once in the open ones, and at the next start in a tenant that is suspended or closed. If an open tenant cannot do it, the recovery still succeeds and the service log says `a tenant did not end the MCP tokens of a recovered administrator`. VERNIMP refuses these tokens at once. The next start of that tenant ends them for good; a suspended tenant starts when you resume it. An update from a version that did not record when a token was created can also end tokens of accounts whose password, role or status has changed. Create these tokens again. The audit log records `user.recover` with the operating system account that ran the command. The code is stored only as a digest in `admin-recovery.json` beside the database and is removed before the password changes. If that change fails, create a new code. The command does not enable a disabled account and does not change Microsoft or LDAP accounts.

## Agents in split installations (test configuration only)

Combined installations keep their current listener, enrollment codes, installed identities and update protocol. Do not reinstall agents. The following only applies to the separate platform and tenant databases; it is not an activation procedure.

- Create the code in the intended tenant. In **Systems** or **Agents**, choose **Compare and confirm…** next to the new computer and check its key fingerprint before confirming. Adoption without a code works when exactly one tenant has the network of the host, see [Networks of added tenants](#networks-of-added-tenants). Agents of an added tenant require a direct connection from a private address in a network assigned to it. Do not use a relay, proxy, address translation or a host on the server itself. If local interface addresses cannot be determined, non-default enrollment is refused.
- Inspect a host, change its display name or Windows roles, store a PKCS#12 password and switch it between **Inspect only** and delivery on its page under **Systems** in its own tenant. Allowing delivery on a production host needs a single-use approval from an administrator of that tenant. Agent downloads are the same release for every tenant. An administrator of any tenant can download them.
- On an interrupted enrollment, check the tenant's pending hosts before issuing a replacement code. Restart repairs the index from committed cell records. Retry collection with the original receipt within 24 hours. A lost one-time code cannot be displayed again; retire an unused bulk code. Never copy an identity or edit routing rows to move a host.
- A suspended, deleted or unavailable tenant cannot use the channel. Check tenant availability and the platform tenant alert before replacing credentials. After restart, obtain a new device request code from the agent. Requests and update offers belong to the host's tenant. Production update halts apply locally; a platform halt on the same version and digest also blocks production offers and downloads. A tenant cannot clear a platform halt.

## Pause requests or enrollment without a code

Open **Settings → Users → Requests and computer enrollment** as a global administrator. Confirm each change separately. The server applies the restriction immediately and keeps it across restarts. If another administrator changes a setting while you review it, reload Users first.

- **Certificate requests** controls portal and agent submissions, request codes and approvals. While paused, **Requests** still lets you **Decline** a computer request or **Reject** a portal request with a reason. A pause or inactive host can prevent approval while the request stays pending. Check the host in **Agents** or resume requests and refresh the list before approving.
- **Windows tray suggestions** sets the default for new requests from Windows computers. It starts on, so a local Windows administrator can suggest a destination in the tray. When it is off, a console administrator chooses unless the computer or its group allows suggestions. Every request still needs review. See [Windows request destinations](#windows-request-destinations).
- **Automatic review** only permits the exact nonproduction rules listed under **Settings → Server settings → Certificate requests**. Turning it off requires a person to review new requests. A previously approved request that loses its required authorization before execution can fail. Check the request status before resubmitting.
- **Enrollment without a code** controls both new and pending adoptions. **Computers outside known networks** also requires enrollment without a code to be on. These settings leave existing enrolled agents and code-based enrollment alone.

Turn the same setting back on to restore access. Reopening a parent restores its previous subordinate choice within server limits. What is off under [Server settings](#change-server-settings) (certificate requests, enrollment without a code, hosts outside known networks or the agent listener) cannot be turned on here. The exact rules for automatic review with requester, reviewer, team, template, destination and name are also changed there. Production approvals always apply separately.

## Check machine TLS enrollment

Open **Settings → Certificate authorities**. Select a VERNIMP CA and read **Machine TLS certificates**. This read-only check uses the CA policy, active generation, expiry, CRL status and ACME profiles for that CA. It makes no contact with a device or external CA. **Directory configured** describes the saved URL only. It does not confirm reachability, a valid account or grant, an allowed request, trust or a successful TLS connection. If the profile list cannot be read, retry under **Settings → ACME enrollment**. Manual signing is independent of that list.

1. Start with a dedicated staging VERNIMP CA. Choose **Devices and people** under **What is it for?** and restrict **Allowed names** to the intended machines. **Both** permits server and client certificates. **Servers** alone cannot issue a client certificate through these paths, but you can [change what the CA may issue](#change-what-a-vernimp-ca-may-issue). Manual signing and inbound ACME use the CA defaults. Selecting a named certificate template elsewhere cannot change them. Check the active generation, the whole chain’s remaining lifetime and the published revocation list.
2. Generate a separate key on each machine and keep it there. Independently confirm the machine’s identity and the exact DNS name it may use, such as `node01.lab.example.test`. A CSR signature or an ACME challenge alone cannot establish that the machine belongs to your fleet.
3. Choose one enrollment path.
   - **Manual signing** — In **Machine TLS certificates**, an administrator chooses **Request machine certificate**. The form keeps the selected VERNIMP CA and shows its environment, default use and allowed names. For another CA, return to **Certificate authorities**. No ACME profile is needed.
     1. Enter the independently confirmed **Expected machine DNS name** and a validity within the CA limit. Paste or upload one PEM CSR (up to 16 KiB). Include only this exact DNS subject alternative name. Omit the subject or use the same name as the common name. Keep the private key on the machine.
     2. Choose **Review request**. The server checks the signature, name, CA policy and chain constraints. An extra name, wildcard, IP address or mismatch fails the machine check. Correct the CSR on the machine if needed. The general **Certificates → More → Sign a CSR…** form does not ask for an expected machine name.
     3. **Unsigned draft** lasts 24 hours. Save the review link to check status. Check the DNS identity, client-only or dual use, CA, environment, key type and validity. **Sign certificate…** opens the existing confirmation. Production needs single-use approval for this request. If the response is lost, reload the review link and check the inventory and History before retrying. If a draft expired, check that no certificate was issued before preparing another request.
     4. At **Certificate signed**, download the PEM chain or DER certificate for this request. **View certificate** opens the inventory entry, which may contain several versions. Install the certificate with the original key on the machine. Plan a fresh CSR before expiry. Signing does not install, verify or renew the certificate.
   - **ACME client renewal** — Open a linked profile. Check the environment, directory URL, allowed identifiers, key types, validity and challenge methods. For example, a machine with an EAB-capable ACME client can request its exact staging DNS name using DNS-01 if it can complete the challenge. An explicit CA DNS allowlist excludes IP addresses even when the profile enables them. Register with a dedicated External Account Binding credential using a protected handoff. The client handles installation and renewal. For production, profile activation and creation of a standing enrollment grant require single-use approvals. Check the account and grant before each rollout. A grant lasts 90 days unless you choose another duration when you approve it.
4. Configure the receiving service to trust the intended issuer and authorize the exact machine identity. Check the issued Client Authentication usage, chain and revocation status. Test mutual TLS in staging with the intended machine, confirm rejection of an unauthorized identity and rehearse renewal. If a check fails, stop rollout and review the CA and profile before replacing any working identity.

For printers and other devices that speak SCEP, use a [SCEP profile](#enroll-devices-through-scep), and for devices that speak EST an [EST profile](#enroll-devices-through-est). The isolated SCEP lab below is separate from the server. Agent enrollment codes are for the VERNIMP worker channel. On Microsoft AD CS profiles, **Allow client authentication** only permits that additional usage when the Windows template supplies it. VERNIMP still requires Server Authentication on that path.

### Check a synthetic SCEP machine profile offline

Use the source tree on an isolated test machine with the pinned Go toolchain and dependencies already cached. This source-only tool reads one synthetic JSON object from standard input. It opens no listener, contacts no device and stores nothing. It has no console setting or setup step. Never supply real device exports, passwords, private keys or enrollment codes.

From the repository root in PowerShell, build in a temporary directory and try both expected names.

```powershell
$env:GOPROXY = 'off'
$env:GOTOOLCHAIN = 'local'
$env:GOTELEMETRY = 'off'
$env:GOMAXPROCS = '2'
$checker = Join-Path $env:TEMP 'scep-profile.exe'
go build -p=1 -o $checker ./tools/scep-profile
if ($LASTEXITCODE -ne 0) { throw 'Profile checker build failed' }
$sample = Get-Content -Raw ./tools/scep-profile/machine.json
$sample | & $checker device.scep.test
$sample | & $checker other.scep.test
```

The first check returns **0** for a compatible declaration. The second returns **1** and lists both the DNS SAN and common name mismatch. Supply the expected name independently. Compare each reported field with [the synthetic profile](../tools/scep-profile/machine.json). Use exactly one literal DNS name under `.test` for both fields. Wildcards, IP addresses, aliases and user identities are outside this exercise. The lab issues a digital-signature certificate for TLS client authentication only. The client must generate and keep an RSA-3072 key, support AES, POSTPKIOperation and SHA-256, and allow separate approval of the exact request. Exit **2** indicates incorrect arguments or malformed input. Use one object up to 8 KiB with unique, case-sensitive field names and no extra fields.

To exercise the actual lab handler, run the following command separately. It uses a fixed synthetic machine, independent of any JSON you checked.

```powershell
go test -p=1 -count=1 -v ./internal/scep ./tools/scep-profile
```

Expect both packages to pass. `TestLoopbackEnrollment` starts temporary HTTPS on loopback, reads capabilities and the CA, checks the CA fingerprint, reviews the signed CSR and requires a separate approval bound to that CA, CSR and exact POST. Before approval the lab returns HTTP 403. A second key for the same name cannot authorize the first request. The test checks the encrypted reply, chain, key, identity and client usage. An identical retry receives the same response within the five-minute approval window. The disposable CA expires after fifteen minutes. `TestSignedRefusal` checks that an out-of-scope name receives a signed SCEP failure even with HTTP 200. If a test fails, stop and inspect the failing check. Do not install the lab root or use its certificates.

An eligible profile describes declared capabilities only. The checks cannot establish device ownership, key custody, interoperability, installation, renewal or live TLS status. This lab has no challenge passwords, renewal or Intune validation. Those belong to the supported [SCEP profiles](#enroll-devices-through-scep). For EST, see [Enroll devices through EST](#enroll-devices-through-est).

## Enroll devices through SCEP

A SCEP profile gives printers, network devices and managed clients an address where they request their own certificate. The device keeps its private key. As a global administrator, open **Settings → SCEP and EST**. For devices that speak EST, see [Enroll devices through EST](#enroll-devices-through-est).

If someone else saves a SCEP or EST profile while you edit it, the console keeps your entries and shows the latest settings. Choose which value to keep for each setting you both changed. Review the combined form and choose **Save profile** again.

API clients should send the `revision` from the profile they opened on every PUT, including when turning it on or off. A 409 with `code` set to `scep_profile_changed` means nothing was saved. Read the profile again and compare the changes before retrying. Older clients that omit `revision` still replace the settings unconditionally and can overwrite another person's changes.

### Create a profile

1. Choose **New profile**. **Devices managed by Microsoft Intune** uses SCEP and requires a registration certificate with AD CS. **Intune devices: certificate with the Entra device ID** makes a certificate for network sign-in that names only the device, see [Certificates with the Entra device ID](#certificates-with-the-entra-device-id). **Printer or other device that uses SCEP** uses a one-time password for each device. For EST, choose **Device that uses EST**. For Windows with AD CS without Intune, manual approval or other combinations, choose **All options**. Select the issuing CA. An active VERNIMP CA issues at once and remains the outer limit with its policy and the name constraints of its chain. For Microsoft AD CS see [Certificates from Microsoft AD CS](#certificates-from-microsoft-ad-cs). An ACME CA such as a public one is offered when a DNS provider exists, see [Certificates from a public CA](#certificates-from-a-public-ca). The CA sets the environment and stays fixed for this profile.
2. With **All options**, choose how a new device is authorized.
   - **One-time challenge** — Create a password for each device. It works once, only for the names you enter, for one hour to 30 days.
   - **Shared challenge** — Every device uses the same password. Anyone who learns it can enroll every allowed name. Keep the allowed names narrow.
   - **Manual approval** — Each new request waits for an administrator. Up to 100 requests wait at a time, for up to 7 days.
   - **Microsoft Intune** — Intune gives each managed device its own challenge, and VERNIMP asks Intune about every request. See [Devices managed by Intune](#devices-managed-by-intune).
3. Enter the allowed names. A kind of name with no entry is refused. `*.example.test` allows every name one level below. IP addresses, email domains, user principal name domains, URI prefixes and **Other subject fields** are under **Advanced**. A URI prefix covers whole parts only: `https://example.test/printers` allows `https://example.test/printers/7`, but neither `https://example.test/printers-2` nor another host. The parts of a URI such as `tag:…:sid:…` end at a colon, so a prefix cannot stop inside a security identifier. If a Windows SID ends in a hyphen, saving the profile names the prefix to correct. Enter the complete SID. A certificate request with any name outside this list is refused as a whole.

   With **Microsoft Intune** and a VERNIMP CA or AD CS, you can select **Allow any common name** instead of listing them. VERNIMP then asks Intune about each request and takes the common name as the device sends it. Any SCEP certificate profile in the Intune tenant that points to this address can get a certificate this way. Alternative names and other subject fields still need their entries, or VERNIMP refuses the request. For a profile that exists, choose **Edit…**. In production, approve it again after the change.

   Many devices add fields to the subject. Under **Other subject fields**, enter one allowed value per line, for example `O=Example`. An asterisk stands for any text. The possible fields are `O`, `OU`, `C`, `ST`, `L`, `SERIALNUMBER`, `EMAILADDRESS` (Windows shows it as `E`), `UID`, `DC`, `UNSTRUCTUREDNAME` and `UNSTRUCTUREDADDRESS`. Cisco devices often send the last two and the serial number, and they need a common name too: set `subject-name CN=…` in the trustpoint. A subject such as `DC=example,DC=test` needs a line for each part. A VERNIMP CA puts the fields into the certificate as the device sent them. An email address in the subject does not become an alternative name. A refusal names the field that is missing here.
4. Check the certificate use, device keys, validity, hourly limit and renewal window. SCEP encrypts its replies to the device key, so only RSA keys from 2048 to 4096 bits work.
5. For a shared challenge, copy the value when it is shown. It is stored encrypted and cannot be shown again. **Replace challenge…** ends the old one for new devices.

For a production profile, choose **Approve enrollment…**. This creates a standing grant for exactly this profile through a single-use approval. **Duration (days)** starts at 90. Choose 1 to 36500 days; the form shows the date on which the grant ends. A grant always ends and is never extended by itself. For more than 90 days the approval names the duration, and it covers only that duration. The approval names the profile with its settings as they are at that moment. If somebody changes them before the approval is used, it covers nothing and you have to approve again. Without an active grant the profile refuses every enrollment and renewal. Any change to the policy of the profile ends the grant. VERNIMP raises an alert before it expires. Extend it in time, because devices renew unattended under the same grant.

### Certificates from a public CA

VERNIMP can take the request of a device and order the certificate from an ACME CA. The device keeps its key, and its certificate request goes to the CA unchanged. VERNIMP proves each name with a DNS record through the DNS providers of the profile.

- A public CA issues DNS names only, and only names under your own public domains. It does not issue user names, email addresses, IP addresses, internal names such as `printer.local`, or certificates only for client authentication. VERNIMP refuses a profile that asks for these. Use a VERNIMP CA for them.
- Every allowed name must lie in a zone of a selected DNS provider. The CA decides the validity. VERNIMP checks the signed certificate before the device receives it. The key and DNS names must match the request. If the CA adds a name such as `www.example.test`, VERNIMP withholds the certificate and names the addition in **Enrollments** and the alert. The CA can omit subject fields, use an approved DNS name as the common name and add its own policies, key identifiers and revocation information. Organization and extended validation certificates may include the organization's name, identifier, unit, address, serial number, business category and jurisdiction supplied by the CA.
- An ACME profile requests server authentication. The certificate must explicitly allow server authentication and can also allow client authentication. No other extended use is accepted. The same rule applies to Microsoft application policies if present. The CA can omit the key usage extension. If present, it must allow digital signature, key encipherment or key agreement and no other use. What the device requests cannot expand these limits.
- A different key, a CA flag or an extra email address, IP address or URI also ends the request with a refusal. You can revoke a CA certificate through VERNIMP only if the CA issued it to the approved device key and VERNIMP withheld it for the CA flag. Contact the authority about a CA certificate for another key.
- **Device certificate withheld** means the CA issued a certificate that failed this check. **Enrollments** shows **Refused** and the reason. The alert pauses new orders for the same DNS names on this profile, even with a new key or a fresh challenge. Devices can still collect accepted certificates. Other names and other profiles are unaffected. Only an authorized order can start this pause.
- Open the certificate from the alert. Under **Versions**, find the version number in the alert and decide whether to revoke it. VERNIMP never revokes it automatically. Hiding the alert or revoking the version leaves orders paused.
- Correct the CA or template. In **Alerts**, an administrator chooses **Resume enrollment** on the open alert. This closes the alert for everyone. It starts no order. The next request counts as new, even with the same CSR. A device can renew with its existing valid certificate. For a new enrollment the ordinary checks still apply, including manual approval or a fresh one-time challenge or EST secret as appropriate.
- A shared challenge is not offered, because the device sends it inside the request and the CA would receive it. A one-time challenge is spent before the order starts. A withheld certificate does not free it. If you close an uncollected order by hand, check the CA first. VERNIMP can treat the challenge as reusable even if the CA issued a certificate that VERNIMP never collected.
- The device waits while the order runs and asks again by itself. **Enrollments** shows **Waiting for the public CA**, and the certificate page shows the steps. If an order stops for a missing approval or a DNS problem, fix the cause and retry the job there. A production order also stops when the profile is turned off or no longer allows its names or key type. No other approval replaces the grant. The device then receives the certificate of the same order if it passes the check. A failed order ends the request as **Refused** once VERNIMP knows there is no certificate left to collect.
- If the public CA refuses an order for good, the device gets a refusal, the certificate alert opens once and **Enrollments** names the cause. VERNIMP orders nothing more for this device for an hour, then for 2, 4, 8, 16 and at most 24 hours after each further refusal. Correct the cause at the CA or in DNS. A device that keeps asking then gets its certificate without further help. The same request may use its spent one-time challenge again until 7 days after the challenge expired. To order at once, create a new challenge for the device. That works for every device, also for one that keeps its key or signs with the certificate it has. A new Intune challenge that Intune accepts orders at once too. With manual approval your approval orders at once. Every order counts towards the hourly limit, also a refused one.
- SCEP needs a certificate to encrypt requests to. A public CA provides none, so devices receive a registration certificate of VERNIMP as the CA certificate. Once the CA has issued a certificate through VERNIMP, devices also receive its issuing certificates. Compare its fingerprint with **Registration certificate fingerprint (SHA-256)**. VERNIMP renews it. Devices that stored the old one can use it until it expires, and then have to fetch the new one.
- **The SCEP client of Windows cannot use such a profile, and neither can Windows devices managed by Intune.** Windows accepts a certificate only if exactly the same issuing certificate also signed the registration certificate. A public CA such as Let's Encrypt issues from several intermediate certificates in turn, and VERNIMP cannot choose which one signs. Use a VERNIMP CA or Microsoft AD CS for them.
- Under **Versions**, **Checking** means VERNIMP is still checking the certificate. **Withheld** identifies a refusal. Neither can be downloaded. **Newest** marks the latest accepted version. Its expiry warning still applies. Only accepted versions can supply the CA chain to devices or count as completed renewals in notifications and summaries.
- If you revoke a withheld certificate for **Key compromise**, the device needs a new key. **Resume enrollment** leaves the compromised key blocked.
- A private ACME directory must also return a chain valid for server authentication. If that check fails, the order can stop before VERNIMP stores a version. Check the order and confirm issuance with the CA before closing it.

Public CAs limit how many certificates they issue for a domain. Set **Certificates per hour** with that in mind.

### Certificates from Microsoft AD CS

VERNIMP can take the request of a device and get the certificate from an enterprise CA. The device keeps its key. A Windows agent sends the request to the CA unchanged. This works for SCEP and EST and replaces the Network Device Enrollment Service, see [Replace NDES](#replace-ndes).

Before the first profile, prepare the template and the agents as described under [AD CS certificates for SCEP and EST devices](issuers/README.md#ad-cs-certificates-for-scep-and-est-devices).

1. Choose the AD CS CA as **Issuing CA**, then the **AD CS template**. The list shows the templates of this CA that fit devices, as the agents read them from Active Directory. Those that do not fit are listed with the reason. It can be another template than the one of the CA profile. Choose **Enter the name** if the agent cannot read the list.
   VERNIMP cannot verify device key attestation. If your policy requires it, use an enrollment method that verifies it. A template with **Preferred** can be used only if it suppresses the attestation policy in the certificate.
2. The choice fills in **Certificate use**, the key usage and the renewal window. Keep every use that the template gives. Enter the allowed names. If an agent has a local file, they must also fit [its limits for devices](agents/README.md#limits-for-devices).
3. For production, choose **Approve enrollment…**. The grant names the profile, the CA with the template, and every agent of the CA. It lasts 90 days unless you choose another duration. The profile page says in how many days it ends, and from 14 days before the end it offers **Extend…** at the top, and the list of profiles shows the days left. Extending makes a new grant that replaces the present one, and its days count from the approval. It also ends when the CA or the template changes or when none of these agents is left. An agent added later sends nothing until you approve again. The profile then says so. VERNIMP checks the grant again just before the request goes to an agent.

#### Check a Windows CA's revocation list

The server reads the revocation list of each Microsoft AD CS CA by itself, about once an hour. It starts once the CA has issued a certificate through VERNIMP. After an update it also starts for CAs added earlier, unless somebody had turned the checks off. Checks revoke nothing and never stop a renewal or delivery.

An administrator sees the state in the CA's row under **Settings → Certificate authorities**. For details, open **More** there and choose **Revocation list…**.

| State | What to do |
| --- | --- |
| **Current** | Nothing. |
| **Last check failed** | The last signed list still counts until the date shown. Correct the cause before then. |
| **Expired** | Publish a new list at the CA and choose **Check now**. |
| **Never read** | Correct the cause that the dialog names. The server tries again about every hour. |
| **No address to read** | The certificates name no HTTP address, for example only LDAP. Enter your own address or upload the list. |
| **Checks are off** | **Turn on checks** starts them for all keys of the CA. |

**Where the list comes from.** Normally from the first HTTP address in the newest certificate that the CA issued. If the server cannot reach it, choose **Use own address…** and enter one that works. Issued certificates keep their address, and a list that names its own scope still has to fit it. **Use the certificate’s address** goes back. The server connects only to networks allowed under [Settings → Device addresses](#manage-device-addresses), follows no redirects and reads up to 16 MiB for each file over HTTP.

**Delta lists.** A delta on the same server as the full list is read with it. For one on another server, compare the address with the CA's settings and choose **Use this address**.

**Upload a list.** Export the current `.crl` file from the CA and choose **Upload a list…**, with the delta if there is one. This works without any address and while the checks are off. The server checks the files like those it reads. A newer list at the address replaces an uploaded one. Without an address, upload the next list before **Valid until**: no alert reminds you.

**Lower numbers.** The server remembers the numbers of the full and delta list for each CA key. If a number goes backwards, first look for an old copy. Only after a confirmed restore of the CA choose **Accept the lower number…**, or **Use the older list** in an upload, and compare the digest. This applies only to that exact list. Other contents under a known number need a new publication.

**Alerts.** One alert for each CA opens when a list that worked, or that you set up yourself, can no longer be read. A list that never worked by itself raises none. If the full list works and only a delta that never worked fails, the dialog shows it at once and the server tries again about every ten minutes. The alert opens if that lasts longer than an hour. Another alert names a CA with a listed certificate that is still in use: replace the certificate.

**Results.** **On the list** includes temporary holds. **Not on the list of** gives the publication time and says nothing about the validity of the certificate. **Unknown** means there is no current list for it. A permanent revocation stays with the certificate, also after the checks are turned off. **Turn off checks** only stops reading, and the last list counts until it expires. For a revoked device certificate, use **Mark as revoked…**.

**History** records every change and upload. Partitioned and indirect lists are not supported.

#### Registration certificate for Windows and Intune

SCEP needs a certificate that signs the replies and that devices encrypt their requests to, the registration certificate. Without a choice, VERNIMP makes and signs its own. strongSwan works with it. The SCEP client that is part of Windows does not, and Intune uses that client on Windows devices: it accepts a certificate only if exactly the same issuing certificate also signed the registration certificate. For Windows devices, choose one that this AD CS CA issued. EST does not need it.

1. Create an AD CS template for it, or use one that fits: an RSA key of at least 2048 bits and the purpose **Signature and encryption**, so that the key usage allows digital signature and key encipherment. A duplicate of **Web Server** does. Let the agents enroll with it.
2. In the form of a new profile, choose **Add a registration certificate…** under **Registration certificate**. The next form already has the CA, an RSA key and, if the CA allows it, the name of the VERNIMP server. After **Create certificate** you are back in the form of the profile with everything you entered. VERNIMP reserves this certificate for registration permanently, even if you abandon the draft. It cannot go on a system or the console, and its key cannot be exported.
3. Choose **Issue certificate…** and confirm the order. A production order needs its own approval. A CA manager may also have to decide. If the order is still open, choose **Check again** after approval. The draft selects that certificate only when it is usable. Review your settings and choose **Create profile**. VERNIMP never chooses a certificate by itself that was set up for a system. A certificate that exists already can be chosen directly. The list shows the certificates of this CA that fit. If exactly one fits, a new profile already has it. Several profiles of the same CA can share one.
4. For an existing profile, use **Certificates → Add a certificate… → Create a certificate without a system**. Choose the same CA, an RSA key and an allowed name. Issue it from its page and select it under **Edit…** on the profile. An ordinary certificate has no reservation until the profile uses it. Keep its key private and deliver it nowhere.
5. Let the device fetch the CA certificate again. **CA fingerprint (SHA-256)** and **CA thumbprint (SHA-1)** on the profile page now belong to the Windows CA, which Windows devices usually trust already.

VERNIMP renews it like any other certificate, and the profile uses the new version at once. Devices that stored the previous version can use it until it expires. Nobody can get a certificate with its key. Whoever has the key can read recorded requests of devices, including their challenges. While a profile uses the certificate, VERNIMP therefore refuses to add it to a system or to the console and to export its private key. Its public files can still be downloaded, and its list entry and page say **Used by SCEP profile** with the name. Members of a team only read that a SCEP profile uses it. If it was on a system before, that place keeps working and is renewed, and the pages of the certificate and of the profile warn about it. Give that system a certificate of its own. If the certificate was ever delivered, prefer a new one for the profile. A change therefore does not end the production grant, but it is recorded in **History**.

- If the certificate has expired, its key is missing or cannot be read, or a renewal returned it without key encipherment because the template changed, devices get no answer. VERNIMP does not go back to its own one by itself. The profile then shows **Needs a registration certificate** under **Settings → SCEP and EST**, with the cause on its page. An alert opens once with the cause. It closes by itself when the certificate can be used again. Correct the template and renew the certificate, or choose another one.
- A [Windows CA list check](#check-a-windows-cas-revocation-list) can show that this certificate was revoked. **Mark as revoked…** exists only for certificates of devices. The profile goes on using its registration certificate until you choose another one.
- As long as a profile names it, VERNIMP refuses to archive or delete the certificate and to move it to another CA, and the retention of keys leaves its current version alone.
- If its key may have leaked, choose another certificate in the profile. A renewal is not enough, because earlier versions of the same certificate keep answering devices until they expire.
- After a change from one chosen certificate to another, a device that is still waiting with the previous one has to start again. A change from the one that VERNIMP makes does not disturb waiting devices.
- If the CA gets a new CA certificate with a new key, renew the registration certificate too. An alert opens and the profile page says so as soon as VERNIMP has received a certificate from the new one.

#### What differs from a VERNIMP CA

- The template sets the validity. A device can renew from 30 days before expiry unless you enter another value.
- Windows devices that Intune manages also ask for the validity period of their Intune profile. VERNIMP passes that on. The CA uses it only if `EDITF_ATTRIBUTEENDDATE` is set, and then only to issue for a shorter time than the template. This needs version 1.1.51 of the Windows agent. Only a validity period in a request attribute counts. The same identifier inside an extension does not delay a request. Until an agent that may take the requests has it, these requests wait, and a profile that authorizes with Intune shows **Needs an agent update**. Requests of other devices go on. If the update takes more than 24 hours, the job of a waiting request needs attention. Retry it after the update.
- **Key attestation.** VERNIMP cannot verify key attestation for SCEP or EST devices, even with an up-to-date agent. It withholds certificates that claim an attested TPM key. Storing a key in a TPM without attestation is unaffected. If your policy requires attestation, use an enrollment method that verifies it.
- VERNIMP refuses what could make the CA issue something else than the profile allows: a template, a Windows account identifier (SID), a second list of extensions, a certificate to renew, other name and value pairs, and standard extensions that the profile does not limit, such as certificate policies. **Enrollments** names the identifier of that part. Parts that VERNIMP does not know pass, because new versions of Windows add some. An older Windows agent still refuses them. Update the agent, then let the device enroll again. AD CS copies only the extensions that its settings allow (`EnableRequestExtensionList` and `EnableEnrolleeRequestExtensionList`), without a check. If it copies one that VERNIMP does not know, the device does not get that certificate. The certificate stays valid at the CA until you revoke it there. The failure names the request number.
- A shared challenge is not offered, because the CA would see it in the request.
- The first answer to a SCEP device waits up to 12 seconds for the CA, counted from the arrival of the request. The device normally gets its certificate or the refusal with it. Otherwise the answer is "wait": the device asks again and receives the certificate as soon as the agent has it. **Enrollments** shows **Waiting for AD CS** and the request number of the CA.
- The answer is "wait" at once if somebody has to approve the request in VERNIMP, if 32 devices of the same customer wait already, or if an update of the server is about to start. If a CA manager decides, it is "wait" as soon as the CA says so. With Intune the certificate still leaves only after Intune has its report.
- Windows can start a second enrollment after the answer "wait". It uses another key, so the CA issues a second certificate, and VERNIMP does not stop that. If **Enrollments** often shows two requests of one device within a minute, check that the agent is connected and has the version of the server. An older agent asks only every 30 to 35 seconds.
- If the template needs a CA manager, issue or deny the request in the Certification Authority console. VERNIMP asks the CA for up to 24 hours. After that the job needs attention and the device keeps waiting. Issue the request at the CA and retry the job. An answer that the agent gave in time counts also if VERNIMP reads it later. As long as such an answer waits, the request cannot be closed. Retry the job to read it. Only a request that certainly never reached the CA can be closed at any time.
- VERNIMP sends a certificate request to the CA only once, whatever became of it. If a device sends the same one again after its certificate was issued, to renew or with a new secret, it is refused at once and the secret stays valid. **Enrollments** names the cause. A request with an RSA key has no random part: a device that keeps its key creates the same request again. Let such devices create a new key for each renewal, for example with `regenerate` in the auto-enrollment of a Cisco trustpoint.
- A denial is final for this request. **Enrollments** shows the text of the CA. Correct the cause and create a new challenge or secret for the device.
- VERNIMP hands out a certificate only if it has the key of the request, exactly its names, a subject key identifier that belongs to the key, and only uses that the profile allows. Otherwise the device is refused and the whole profile stops, because the template is the same for every device, see [When a profile stops](#when-a-profile-stops-after-a-wrong-certificate).
- VERNIMP cannot revoke at AD CS. Revoke the certificate in the Certification Authority console first. Then choose **Mark as revoked…** under **Versions** on the certificate page or under **Enrollments**, so that the device can no longer renew with it. **Enrollments** shows only the newest 500 requests. The certificate page always offers it. Do this even if the CA's revocation list already shows the serial.

#### When a profile stops after a wrong certificate

If AD CS issues a certificate that the profile does not allow, VERNIMP withholds it and sends nothing more of this profile to the CA. An alert opens once. The profile shows **Stopped** and names every CA request concerned. Do not revoke by template alone, because the template also has certificates that devices use. New requests and renewals are refused at once, and their challenges or secrets stay valid. Requests that were accepted but not sent yet are refused too. Devices with a valid certificate keep it.

1. Revoke the named certificates in the Certification Authority console. They are valid, although no device has them.
2. Open the certificate. The latest order says what was wrong. Correct the template: the subject must be **Supply in the request**. The template may omit or reorder ordinary subject fields. Adding a field or repeating it more often than requested stops the profile. It may give only the uses that the profile allows. Or correct the profile.
3. Choose **Go on…** on the profile page. Saving the profile does the same. VERNIMP cannot check the template first. If it is still wrong, the next request brings one more certificate to revoke, and the profile stops again.

**Several agents.** If the first agent is not available, the next one takes the request, as described for [several agents](issuers/README.md#microsoft-ad-cs). This happens only when it is certain that nothing was sent.

**When the outcome is unknown.** VERNIMP never sends the request of a device to the CA a second time. If the agent or the server stops in between, VERNIMP reads the result back from the CA. If it cannot find out what happened, the job needs attention and the device waits.

1. Open the certificate of the request, then **AD CS request**.
2. In the Certification Authority console, look under **Issued Certificates**, **Pending Requests** and **Failed Requests** for a request of the agent's computer account at that time. **AD CS request** names the agent.
3. If you find it, choose **Enter CA request ID…**. VERNIMP reads the certificate and checks it against the original request. An ID that belongs to another order in VERNIMP is refused. A device can use the same key for several requests. If the CA also has requests that this VERNIMP does not know, for example from before a restore, compare the certificate request that the CA shows with the one in VERNIMP before you enter the ID.
4. If the CA has none, choose **Close request…**. The device is refused and can enroll again with a new challenge.

**Close request…** ends every request of a device whose job stopped without a certificate, and a renewal is then possible again. The dialog says what applies:

- **The CA knows the request**, but it no longer has it, or nobody will decide it. If it still waits there, deny it at the CA first. A certificate that the CA issues later is valid and nobody receives it.
- **The request was not sent**, for example because the grant is missing. Close it if the device must not get a certificate. If it should, give the grant again and retry the job.
- **Nobody knows whether the CA has it.** Follow the steps above first.

If the CA denies a request, or VERNIMP withholds the certificate, the request ends by itself. That also holds when the server was restarted in between, and for an entered request ID whose certificate has the key of the device.

**Try it before production.** Use a template and a profile of their own with one agent and one device that you can enroll again.

1. Enroll the device. **Enrollments** shows **Waiting for AD CS**, then the certificate. Compare its names, uses and serial number with **Issued Certificates** at the CA.
2. Request a name that the profile does not allow. VERNIMP refuses it, and the CA shows no request.
3. Renew the certificate. The CA shows exactly one new request.
4. Turn on **CA certificate manager approval** for the template and enroll again. The device waits. Issue the request at the CA, and the device receives the certificate at one of its next questions. Then deny another request. **Enrollments** shows the refusal.
5. Stop the agent service and enroll again. The request waits and goes on when the service runs. The CA shows one request.
6. Remove **Enroll** from the agent's computer account and enroll again. The CA refuses the request, and **Enrollments** shows its text. Give the permission back.

### Replace NDES

A SCEP profile with AD CS takes over the work of the Network Device Enrollment Service (NDES). The CA stays the same, so nothing that trusts it has to change. Both can run at the same time.

1. **Collect what NDES does today.** On the NDES server, the registry key `HKLM\SOFTWARE\Microsoft\Cryptography\MSCEP` names the templates: `GeneralPurposeTemplate`, `SignatureTemplate` and `EncryptionTemplate`. In the Certification Authority console, filter **Issued Certificates** by the NDES service account to see which devices and names it serves, and when their certificates expire.
2. **Prepare the CA and the agent.** Create a template for the devices and prepare the agents, see [AD CS certificates for SCEP and EST devices](issuers/README.md#ad-cs-certificates-for-scep-and-est-devices). VERNIMP needs one template for the devices, not one per key usage. It needs no **Enrollment Agent** or **CEP Encryption** certificate. For Windows devices, also with Intune, it needs an ordinary certificate of this CA as [registration certificate](#registration-certificate-for-windows-and-intune).
3. **Create the profile** and approve it for production. Choose the registration certificate if Windows devices use it. Give each kind of device its own profile, with only the names it needs.
4. **Try one device.** Enter the new **SCEP URL** instead of `http://ndes.example.test/certsrv/mscep/mscep.dll`. Let the device fetch the CA certificate and compare the fingerprint with the profile page. Devices that only knew the NDES password page get a one-time challenge from the profile page. Check the certificate on the device and the entry under **Enrollments**.
5. **Move the other devices.** A device cannot renew a certificate from NDES through VERNIMP, because the profile did not issue it. Enroll each device again with a new challenge before its certificate expires. With Intune, assign a new SCEP certificate profile with the new URL, wait until the devices have the new certificate, and then remove the old assignment. The **Certificate Connector for Microsoft Intune** is not needed for this profile any more.
6. **Watch for stragglers.** NDES can be stopped when the CA has issued nothing to its service account for some time and every certificate from it has expired or was replaced.
7. **Turn NDES off.** Stop its application pool first and wait a few days. Then remove the role, and at the CA remove its service account from the templates, revoke its **Exchange Enrollment Agent (Offline request)** and **CEP Encryption** certificates and unpublish the templates that nothing else uses.

Old devices may use SHA-1, MD5, DES or 3DES, which NDES accepted. NDES on Windows Server 2025 still offers 3DES as its only encryption, so devices may be set to it. VERNIMP uses AES and refuses the old methods, except 3DES if the profile accepts it, see [Set up a printer or network device](#set-up-a-printer-or-network-device). Test such models before you turn NDES off.

### Set up a printer or network device

1. Set the clock or the time server of the device. A request signed outside the validity of its certificate is refused.
2. Enter the **SCEP URL** from the profile. VERNIMP also accepts it with `/pkiclient.exe` or `/cgi-bin/pkiclient.exe` appended, which some devices do by themselves. Leave a CA name or identifier empty.
3. Let the device fetch the CA certificate. Compare the fingerprint with the one on the profile page before accepting it.
4. Choose an allowed RSA key, AES and SHA-256. Old devices and old configurations may use other values. VERNIMP always refuses these:
   - MD5 and SHA-1 for a signature
   - DES for the encryption

   It refuses **3DES** too unless the profile accepts it. Change the setting on the device. For the `sscep` command, use `-S sha256 -E aes`. If the device has no such setting and **Enrollments** says that it used 3DES, edit the profile and turn on **Accept 3DES from old devices**. Give such devices a profile of their own with only their names. The Canon MF750C is one of them: it signs with SHA-256, encrypts with 3DES, uses only plain HTTP and has no choice for either. The certificate always comes back encrypted with AES, so the device must be able to read AES.
5. Enter a name the profile allows and the challenge password. For manual approval leave the password empty.
6. Start the enrollment and read the outcome under **Enrollments**. Every refused request states its cause. The device itself often shows only a general failure.

Before approving a request by hand, open **Approve…** and compare the key fingerprint with the device when it shows one. A request proves possession of a key. It does not prove which device sent it. The dialog also shows every subject field of the request. **Deny…** refuses this one request and does not block the device. The identical request stays refused. A changed request with another transaction ID waits for a decision again. Many devices derive that ID from their key, so they need a new key first.

### Devices managed by Intune

VERNIMP uses the interface Microsoft documents for third-party certification authorities. It was tested with a live Intune tenant. One Windows 11 computer got its first certificate from a VERNIMP CA, another one from a Windows CA. A virtual Android 17 device with a work profile got one from a VERNIMP CA. Renewal and the other platforms were only tested against a local double. [What has been tested](DEVICE-CERTIFICATES.md#what-has-been-tested) lists each case. The setup script as a whole was only tested against a copy of Microsoft Graph in memory. Its calls for the certificate, the permissions and the Intune profiles were used in that live tenant before. Creating and finding the app registration by its unique name follows Microsoft's documentation and has not run in a live tenant. Try one device per platform before a rollout. Only the public Microsoft cloud is supported.

The server opens HTTPS connections to `login.microsoftonline.com`, `graph.microsoft.com` and an address below `manage.microsoft.com`.

**Connect with the script**

1. Create a SCEP profile with **Microsoft Intune** and leave **Create with a script** selected. Most Intune profiles ask for client authentication, so select it under **Certificate use** if the issuing CA allows it. Allow a name that every device can have, for example the common name `Device-*` or the DNS name `*.devices.example.test`. The script puts the device ID of Entra ID in place of the asterisk, because the user of a device cannot choose it. With a DNS name and Microsoft AD CS, the devices request the name as common name and as alternative name, because the CA gets the request unchanged. The profile has the status **Connect to Intune** and takes no enrollment until it is connected. Devices that ask earlier get the answer to try again later.
2. If the issuing CA is Microsoft AD CS, choose a **Registration certificate** in the profile first. Without one, Windows devices cannot enroll, see [Registration certificate for Windows and Intune](#registration-certificate-for-windows-and-intune). A VERNIMP CA needs none. Windows devices cannot use a profile with a public CA.
3. On the profile page, choose **Copy script** and paste it into PowerShell 7 on your computer. It needs the module `Microsoft.Graph.Authentication`. Install it with `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser`. Windows can block a downloaded script. Read it, then start it with `pwsh -ExecutionPolicy Bypass -File vernimp-intune.ps1`, or copy it instead.
4. Sign in as a Global Administrator of the tenant that manages the devices. Privileged Role Administrator, Cloud Application Administrator and Intune Administrator together are enough too. The sign-in ends with the script.
5. Check the tenant name and answer `yes`. The script creates the app registration without a password, uploads the public certificate of the profile and grants admin consent for `scep_challenge_provider` and `Application.Read.All`. For a [device identity profile without a list](#certificates-with-the-entra-device-id) it also grants `DeviceManagementConfiguration.Read.All`. It creates a **Trusted certificate** profile for each CA certificate and a **SCEP certificate** profile for Windows devices. It assigns them to nobody and names them with their IDs at the end. With Microsoft AD CS the script takes the validity of the template from the newest reading of each agent, and the profile page says when that was. If no agent read it, if two agents read different values or if the CA no longer offers the template in a newest reading, VERNIMP does not know the validity. Then the page and the script say so, and the script assumes one year. In that case edit the profile, read the templates from Active Directory and copy the script again, or correct the validity period and the renewal threshold in the SCEP profile before you assign it. The profile page says when Windows starts to renew. The production grant has to be valid then, so extend it in time.
6. Paste the last line of the script under **Result of the script**. VERNIMP saves the two IDs, leaves all other settings as they are and checks the connection. For a new app registration Entra ID can need a few minutes. Then choose **Check connection** again.
7. A production profile needs its approval now. An approval before the connection is refused, because saving the IDs would end it.
8. In Intune, assign the new profiles to the same group. Start with one device. Only a [device identity profile without a list](#certificates-with-the-entra-device-id) waits here: assign nothing before its page asks for it, and go on there with step 2. The certificate can take some minutes: a sync on the device right after the assignment can end without it, and Intune then starts the next one by itself.

The script holds no secret. Run it again after an interruption, or when a certificate was replaced. It adds what is missing. It knows the app registration by its unique name and its Intune profiles by the profile ID in their description, so keep that text. If Microsoft Graph does not answer while the script creates the app registration or an Intune profile, the script looks for it for up to a minute, also while reading fails, and uses it instead of sending the creation again. For these creations it turns off the Graph module's own repeat after a server error (`Set-MgRequestContext -MaxRetry 0`) and sets your value back afterwards. If the object is still not shown, the script stops without a further change and asks you to run it again in a few minutes. Wait that long: a run that starts while Intune does not list the new profile yet makes a second one, and a run that starts while Entra ID does not show the new app registration yet gives it its first name and sign-in audience again and says so. If Intune has two profiles of the script, the script stops and names both. It never changes an Intune profile that exists. If one has another subject, alternative name, key usage or extended key usage than this profile needs, the script stops and names the difference. Correct it in Intune, or delete it there and run the script again.

For a profile that already has both IDs, the page offers **Set up again with a script**. It works on the app registration with that client ID and keeps its other certificates and permissions. If somebody deleted the app registration, the script changes nothing. Restore it in Entra ID under **Deleted applications**, or edit the profile and enter the IDs of another one. It creates Intune profiles of its own next to profiles made by hand, so delete the ones you do not need.

If the profile does not fit Windows devices, for example because no allowed common name has an asterisk, the page names the reason and shows what to enter in a profile that you create in Intune by hand. The script then only sets up the app registration.

**Set up by hand**

The script covers Windows devices. Profiles for macOS, iOS and Android, and certificates for users, have to be created by hand. For the app registration:

1. In the Microsoft Entra admin center of the tenant that manages the devices, create an app registration. Microsoft's guide selects **Accounts in any organizational directory**, but an app registration for this directory alone works too. A redirect URI and a client secret are not needed.
2. On the profile page, open **Set up by hand** and choose **Download certificate**. Upload the file to the app registration under **Certificates & secrets**, **Certificates**. The private key stays in VERNIMP.
3. Under **API permissions**, add two application permissions: `scep_challenge_provider` of **Microsoft Intune API** and `Application.Read.All` of **Microsoft Graph**. A device identity profile without a list needs a third one, `DeviceManagementConfiguration.Read.All` of **Microsoft Graph**. Grant admin consent.
4. Edit the profile, choose **Use an existing one** and enter the **Directory (tenant) ID** and the **Application (client) ID** from the overview of the app registration.
5. Choose **Check connection**. It proves the sign-in and finds the validation service. Whether Intune accepts `scep_challenge_provider` shows only with the first device.

For the profiles in Intune:

A [device identity profile without a list](#certificates-with-the-entra-device-id) is different: create exactly one **SCEP certificate** profile, for Windows, with its trusted certificate profiles, and assign nothing. Then go on there with step 2.

1. Create a **Trusted certificate** profile for each platform with the root certificate of the issuing CA, and another one for each CA between the root and the device certificate.
2. Create a **SCEP certificate** profile for each platform and assign it to the same groups. Select the trusted certificate profile of the root under **Root certificate**.
3. Subject, alternative names, key usage, key size and extended key usage must fit both profiles. Intune compares the request with its own profile, and VERNIMP with the SCEP profile. The page of the SCEP profile lists the matching values and the highest **Renewal threshold**. Allow RSA 2048 for Windows: larger keys are kept only in software (**Software KSP**), so the script needs it. [Microsoft recommends at least 5 days of validity](https://learn.microsoft.com/en-us/intune/intune-service/protect/certificates-profile-scep). With less time, devices may reject the certificate before installation because it is close to expiry. In Intune a certificate can be valid for at most 24 months. The script enters that limit if the profile allows more. The certificates are for TLS clients and servers, not for S/MIME.
4. Enter the **SCEP URL** under **SCEP Server URLs**. Android accepts HTTPS only. The devices must trust the certificate of this address.

**What happens for each request**

- VERNIMP checks its own rules first and then asks Intune. If Microsoft cannot be reached, nothing is issued and the device can try again.
- Every renewal needs a new challenge too. A device that has left Intune cannot renew.
- In the Windows lab, the device checked a pending SCEP request three times, one minute apart. If the request was still pending, Windows started a new request at the next Intune sync. Before approving a delayed request at the CA, check **Enrollments** for a newer one. The CA may still issue a certificate that the device never collects.
- VERNIMP reports each request that Intune confirmed before handing the certificate to the device. A request waiting for manual approval when you connect the profile stays manual. The device can collect it after approval without a report to Intune. **Reporting to Intune** means that the report is still open. VERNIMP retries the report for up to 7 days after receiving the request. **Issued, not delivered** means that Intune did not take the report. The device has no certificate then. Revoke the one that was issued.
- A profile that has issued certificates or has open requests stays with its Entra tenant. Under **Edit…** you can enter another app registration of the same tenant, and open reports go on with that one. Create another profile for another tenant.
- If you choose another authorization for a profile, VERNIMP ends its relation to Intune. Open reports are dropped, and devices with an open request get their certificate without a report, even if you connect the profile again.
- VERNIMP does not revoke a certificate when a device is wiped or leaves Intune. Revoke it under **Enrollments**.

**Take over the names from the Intune profiles**

You do not have to work out the allowed names of a SCEP profile yourself. On the page of the connected profile, an administrator chooses **Read profiles** under **Names in the Intune profiles**. **Compare names** leads there from the result of **Check connection** and from an enrollment that was refused because of a name. **Names this profile has to allow** then lists what is missing, for each Intune profile. Select the Intune profiles and choose **Add names…**. The usual form opens with the entries added to those that are there. Nothing is saved before you choose **Save profile**, and a production profile then needs its approval again as after any other edit. Afterwards choose **Read again** to compare once more.

| In Intune | Entry |
| --- | --- |
| DNS `{{DeviceName}}.ad.example.test` | DNS name `*.ad.example.test`. It allows every name one level below. |
| Email or user principal name `{{UserName}}@example.test` | The domain `example.test`. |
| URI `tag:microsoft.com,2022-09-14:sid:{{OnPremisesSecurityIdentifier}}` | The URI prefix `tag:microsoft.com,2022-09-14:sid:`, only for exactly this text. An entry ends at a whole part, so for `https://example.test/pc-{{DeviceName}}` it is `https://example.test/`. |
| Common name `PC-{{SerialNumber}}` | Common name `PC-*`. A variable alone needs **Allow any common name**. A common name that repeats an alternative name needs no entry. |
| Other subject fields, for example `O=Example` or `E=service-{{UserName}}@example.test` | The same field and value, with an asterisk for each variable: `EMAILADDRESS=service-*@example.test`. |

- Some lists cannot hold a fixed part of the text. `PC-{{DeviceName}}.example.test` becomes `*.example.test`, and an email address becomes its domain. The entry then says **Wider than** with the text in Intune.
- If the profile cannot be saved as it is, for example because its CA became stricter, there are no entries. The page names the reason. Choose **Edit**, correct it, and then choose **Read again**.
- The page also names what no entry can allow because every such request is refused: the same alternative name twice, an address or URI that is not written in the usual way, or a DNS name that the VERNIMP CA does not sign. For a profile with names managed by Intune, that includes a missing `OU=` with the ID of the profile.
- A list holds up to 200 entries. If the selected Intune profiles need more together, the form does not open. Select fewer of them.
- **Add names…** loads the profile again first. If somebody changed the allowed names after the comparison, the form does not open and the page asks for **Read again**. While the form is open, it is like any other edit: if two people save the same profile, the later one replaces the earlier one.
- **Allow any common name** can be selected in the form because of an Intune profile. If you clear it, the common names from before and the other proposed ones are there again.
- What the text in Intune does not show is not guessed. `{{UserPrincipalName}}`, `{{EmailAddress}}` and `{{FullyQualifiedDomainName}}` do not show a domain, so the page names the list and you enter the domain there. If the list has entries already, check that they cover it.
- Some names no entry can allow, for example `{{DeviceName}}` alone as a DNS name, because VERNIMP refuses a DNS name without a domain. The page then says what to change in Intune.
- Only Intune profiles whose **SCEP Server URLs** have the address of this profile are compared. One for which Microsoft Graph sent no address is shown too, but not selected. If the devices use another address than the one on the page, for example that of a proxy, the profile counts as one of another server.
- With Microsoft AD CS, a certificate with an email address, a user name or an account identifier (SID) can sign in to Windows as that account. The form says what else that needs.
- The comparison is never stored, and nothing that issues, checks or approves a certificate reads it. Device identity profiles do not have it, because their names are fixed.

**See which names the Intune profiles can request**

A system that recognizes devices by the common name, for example network access, trusts that nobody can get the Entra device ID of another device into a certificate. Whether that holds depends on the **Subject name format** of every SCEP certificate profile in Intune. On the page of a connected SCEP profile, an administrator can choose **Read profiles** under **Names in the Intune profiles**. VERNIMP then reads the SCEP certificate profiles that Microsoft Graph returns for its app registration under device configurations and says for each one:

| Result | Meaning |
| --- | --- |
| **Always the device ID** | The common name is `{{AAD_Device_ID}}` or `{{AzureADDeviceId}}` and nothing else. |
| **Never a device ID** | The common name contains an `@` as fixed text, and beside it only the user name or an ID, whose characters cannot end the name early. |
| **Could be the ID of another device** | Everything else, with the reason. Whoever holds a device can influence for example `{{DeviceName}}` and `{{SerialNumber}}`. The ready-made formats of Intune are here too, because Microsoft does not document what they never become. |
| **Unknown** | VERNIMP cannot judge the format or does not know the kind of profile, or Intune does not support a variable there, for example `{{UserName}}` in a device certificate. |

The list is information only. VERNIMP does not store it, and nothing that issues, checks or approves a certificate reads it. A [device identity profile without a list](#certificates-with-the-entra-device-id) does depend on the same Intune profiles, but VERNIMP reads them for it separately and by itself. It covers the common name, not the alternative names. It holds the SCEP profiles that Microsoft Graph returned for this app in device configurations. It does not show certificate requests in custom profiles or in other lists of Intune, for example the settings catalog. So neither an empty list nor one with only good results proves that the tenant has no other requests. If VERNIMP cannot read the whole list, it shows none of it. Only administrators of the tenant see it. The audit log records who started to read it and how it ended, without names of profiles. If somebody changes the tenant, the app registration or its certificate, turns off Intune for the profile or deletes it, the page drops the list and asks to reload. Before you change a profile in Intune: Intune can then request new certificates for its devices, so the SCEP server has to allow the new names first. Try it with one device.

Reading needs one more permission, the application permission `DeviceManagementConfiguration.Read.All` of **Microsoft Graph**. It lets the app registration read all device configuration and compliance policies of Intune with their assignments, at any time and without a signed-in user. It can change none. VERNIMP itself reads only the device configurations and keeps only the SCEP profiles. It reads them when somebody asks for the list and, for a device identity profile without a list, every few minutes. Only such a profile needs the permission to issue certificates, and only for it the setup script asks for the permission. Every other profile works without it.

- Microsoft Graph can refuse access because the permission is missing, but also because of the Intune license or a policy of the tenant. First look in the Microsoft Entra admin center under **Enterprise apps** at **Permissions** of the app. If the permission is there, do not grant it again.
- To grant it with the script that the page then offers: the script needs the app registration with exactly the client ID of the profile. It shows the name and the client ID, asks, and assigns only this permission. It creates and changes no app, certificate, other permission or Intune profile, and stops with the reason if something is missing. It can be run again. You sign in with your own account, and Microsoft can ask you to let the Graph command line tools read apps and grant permissions in your name. The app itself gets no additional rights to read apps and none to grant permissions.
- To grant it by hand: open the app registration, add only this permission under **API permissions** as an application permission, and compare the list with what the app has now under **Enterprise apps** › **Permissions**. **Grant admin consent** covers every permission in the list and [can also take away one that is granted but not in it](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/grant-admin-consent). If any other permission would be added or lost, stop and use the script: it only adds this one. Otherwise choose **Grant admin consent**. Entra ID can need a few minutes. The script does not add the permission to that list, so after a later **Grant admin consent** read the profiles once to see whether it is still there.
- To remove only this permission: under **Enterprise apps** open the app, then **Permissions** › **Admin consent**, and choose [**Revoke permission**](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/manage-application-permissions) in the menu of this permission. If it is also in the list under **API permissions** of the app registration, remove it there, or the next consent brings it back. Devices keep enrolling, except through a device identity profile without a list: that one stops within a few minutes. A sign-in from before that can still read for about an hour, but VERNIMP keeps none for this list.

VERNIMP reads this list through the beta version of Microsoft Graph, because Microsoft documents these profile types only there. It was tested against a local double, not with a live tenant.

The certificate of the app registration is valid for one year. VERNIMP raises an alert 30 days before it expires. Choose **Create new certificate…** and run the script on the profile page again, or upload the certificate by hand. VERNIMP uses the previous certificate until Entra ID accepts the new one, so devices keep enrolling. Afterwards remove the previous certificate in Entra ID.

#### Certificates with the Entra device ID

For Wi-Fi, VPN and other network sign-in that checks which device signs in, choose **Intune devices: certificate with the Entra device ID** under **New profile**. Each certificate then has the subject `CN=<device ID>` and nothing else: no alternative names, client authentication alone, digital signature alone, not a CA, and the key of the request.

A new profile needs no list of devices. Every device that gets the Intune profile can enroll. Whom you assign it to in Intune decides who that is, so somebody who can change profiles or assignments in Intune can also decide it.

**Set up a profile without a list**

1. Create the profile, run the script and paste its last line, as under [Connect with the script](#devices-managed-by-intune). The script asks for one permission more than for other profiles, `DeviceManagementConfiguration.Read.All`.
2. If the profile has the status **Needs approval**, choose **Approve enrollment…**. Until then the page does not ask for the next step. A profile outside production needs none.
3. Wait until the profile page asks you to assign the Intune profile. Assign it only then. If a device could get it before VERNIMP has checked the other SCEP profiles, the profile needs a new mark.
4. Assign the profile and its trusted certificate profiles to a group with one device. When the profile is **Active**, sync the device and compare the ID in its certificate with Entra ID. Add more devices only after that.

**What VERNIMP checks for each certificate**

- The profile has a **mark**, 26 random letters and digits. The Intune profile requests `CN=<mark>-{{AAD_Device_ID}}`, and VERNIMP refuses every request without exactly this form. The mark is never in a certificate. Administrators see it on the profile page. Treat it as internal, but not as a password: every device with the Intune profile can read it.
- VERNIMP reads the SCEP profiles that Microsoft Graph returns under device configurations. It issues only if the last reading is at most 5 minutes old, exactly one of them has the mark, that one is unchanged, and no other profile in this list can request a name with the mark.
- Other SCEP profiles are no problem if their name comes only from IDs, such as `CN={{AAD_Device_ID}}`, or is a user name with fixed text that rules out the form, such as `CN={{UserName}}@example.test`. Further VERNIMP profiles of this kind are no problem either.
- **A profile such as `CN={{DeviceName}}` or `CN={{UserName}}` stops the issuing**, also when it uses another SCEP server. A person with administrator rights on one device can give it the name `<mark>-<ID of another device>`, and Intune does not tell VERNIMP which profile a request came from. A user account can have such a name as well. The same goes for serial numbers, other values that a device reports, and formats that VERNIMP cannot judge. Fixed text beside such a device value does not help, because the value can end the name early. Request an ID or a user name with fixed text there instead, delete that Intune profile, or use a list of devices here. A list limits the certificates to the IDs on it. It does not stop such a profile from asking for one of them. Changing a profile can make Intune request new certificates for its devices, so try it with one device.

**What VERNIMP does not see.** VERNIMP sees only the profiles in the list that it reads. It does not see others, for example custom profiles or the settings catalog. If Intune confirms requests from one of them, and it lets a device or its user influence the common name, as `CN={{DeviceName}}` does, the mark does not protect against it: a device could get a certificate with the ID of another one. The mark need not be in that profile, because every device with the VERNIMP profile can know it. Microsoft describes only SCEP certificate profiles as a source of such requests and does not exclude others. VERNIMP also does not notice what somebody changes and takes back between two readings. Look for such profiles before you go without a list. A list limits the certificates to the IDs on it, and that is all it does here.

**If devices get no certificates**, the profile page names one next step. The profile shows **Check Intune** until it is done, and the alert **Intune devices get no certificates** opens. Issued certificates stay valid.

| The page says | What to do |
| --- | --- |
| VERNIMP has not read the profiles yet, or not for a while | Wait, or choose **Check now**. |
| The app registration may not read the profiles | Run the script again. It adds the missing permission. |
| The profiles could not be read | VERNIMP tries again by itself. Look at the reason if it stays. |
| No Intune profile has the mark | Run the script, or set the **Subject name format** of your profile to the value shown. |
| Assign the profile | Assign it in Intune, first to one device. The page says so too if every group was removed. |
| The assignments changed | Choose **Accept assignments…**. The question lists the groups, exclusions and filters with their IDs as VERNIMP read them. Compare them with Intune, then accept. The question stays until somebody accepts them, also when the change is taken back. If they change again before you accept, VERNIMP accepts nothing and asks about the new ones. |
| Another profile could request the ID of any device | Correct or delete that one in Intune, or use a list. |
| The profile has the mark, but other settings | Correct the subject name format and the certificate type, and remove the alternative names. |
| Another profile has the same mark | Keep one and delete the others. |
| The mark no longer counts | Create a new mark, see below. |

A device that asks while a reading is missing or too old gets the answer to try again later. If the mark no longer counts, its request is refused, and VERNIMP accepts only one with a new Intune challenge.

If several profiles belong to the same Entra tenant, every reading counts against all of them: what one finds stops each profile that it affects. A server that ended during a reading issues again only after a complete new one.

**Signed, but not collected yet.** Intune has to accept the report before a device gets its certificate. If the mark is lost or replaced in between, or the profile gets a list without this device, VERNIMP withholds the certificate, stops the profile and opens an alert, as for a certificate with wrong content. Revoke it on its page, then choose **Go on…**. A device that already got its certificate can collect it again.

**New mark.** A mark no longer counts once a device could know it while VERNIMP had no proof. That happens if another profile was open, if the Intune profile was changed or replaced, even harmlessly, if another profile changed while VERNIMP could not read Intune for a while, if the profile here gets another app registration, and after a restore. Solve what the page names first. Then:

1. Choose **New mark…** on the profile page. The old mark never counts again.
2. In Intune, replace the **Subject name format** with the new value from the page. Or delete the old profile and run the script again: it never changes a profile that exists.
3. Sync one device and check its certificate before the others follow. VERNIMP accepts requests with the new mark as soon as the profile is **Active** again. When Intune makes the devices ask again was not tested. The certificates they have stay valid until they expire or you revoke them.

**With a list.** Choose **Only the devices on a list** and enter the IDs as Entra ID shows them under **Devices**. Then only these devices get a certificate, renewals included, and VERNIMP does not depend on the other Intune profiles. The mark is needed here too. **Remove the list…** on the page of an existing profile switches it. VERNIMP then makes a new mark and accepts requests again once the app registration has the third permission and the Intune profile has the new mark. Run the script again: it grants the permission and says what to correct in the Intune profile, which it does not change itself. Wait with that until the page says that no Intune profile has the mark, or the new mark can be lost. The page names each step. In production, approve the profile again too. **Edit…** can add a list again.

**For all profiles of this kind**

- It needs a VERNIMP CA. Microsoft AD CS and public CAs are refused, and so is a CA whose policy lists allowed names, issues only server certificates or whose chain limits names. VERNIMP checks the CA again before each certificate.
- The kind, the CA and the tenant stay. The list, the app registration, the validity, the hourly limit and renewal can change. Create another profile for anything else.
- In Intune, set **Certificate type** to Device and **Subject name format** to the value on the profile page, leave **Subject alternative name** empty and choose client authentication and digital signature. The setup script does this.
- **No sign-in to Active Directory.** The certificate has no account identifier (SID), so it gives no SID-based Kerberos mapping. Microsoft adds the SID only if `{{OnPremisesSecurityIdentifier}}` is set in the Intune profile. VERNIMP refuses such a request, as it refuses any request with an alternative name.
- VERNIMP decides again right before it signs. If the settings or the app registration of the profile changed while Intune checked a request, nothing is issued and the request can be repeated. The CA and, in production, the grant have to allow the certificate at that moment. A grant that was renewed meanwhile counts.
- VERNIMP checks the signed certificate before the device gets it. If it has more than the device ID or another use, VERNIMP keeps it from the device, reports the failure to Intune, opens an alert and stops the profile. It does not revoke it: open the certificate from the profile page and revoke it there. Then correct the CA and choose **Go on…**. Turning the profile off and on does not end the stop. The refusal belongs to the old request. A request with a new Intune challenge is decided anew, unless you revoked the certificate for key compromise: then its key stays blocked. A VERNIMP CA does not sign such a certificate, so this was only tested with a test double.
- A certificate that VERNIMP kept from its device stays on the server. **Versions** lists it as **Withheld**. Nobody can download it, it goes to no system, and reports, expiry warnings and notifications do not count it. The encrypted backup contains it.
- This kind of profile was only tested against a local double of Intune and Microsoft Graph, not in a live tenant. Two things rest on Microsoft. It [documents](https://learn.microsoft.com/en-us/intune/fundamentals/certificates/ref-scep-api#scep-management-solution) that Intune compares the names of a request with what it expects, but this was not seen with a live tenant yet. That a device accepts a certificate whose subject lacks the mark it asked with is not documented. Try one device first, and compare the ID in its certificate with Entra ID.

### How SCEP tells tenants apart

All tenants share one host name. The last part of the **SCEP URL** is the ID of the profile, and each profile belongs to exactly one tenant. The address therefore selects the tenant. Its own database, keys and CAs handle the request, and the certificate and the history stay there. The device sends no tenant name, and none is needed.

- The address is not a secret. The authorization of the profile decides who gets a certificate. A device that knows only the address is refused, or waits when the profile uses manual approval.
- A challenge works only on the profile it was created for. On a profile of another tenant it is refused, and the attempt appears in the history of that other tenant.
- With Intune, each profile names the Entra tenant and the app registration of the customer. VERNIMP signs in to exactly that Entra tenant with a certificate that belongs to this profile alone, so Intune of one customer never decides about devices of another.
- An unknown profile, a profile that is turned off and a profile of a suspended tenant give the same answer: 404 over HTTPS and the usual redirect over plain HTTP. If a device suddenly gets 404, check the profile first and the state of the tenant second.
- A device with the wrong address reaches another profile, possibly of another tenant, and would trust its CA. Copy the address from the profile page and compare the **CA fingerprint** on the device.

On plain HTTP the fingerprint is the only proof that the CA certificate came from the intended tenant and was not replaced on the way. Check three things on the printer: the whole address including the profile ID, the SHA-256 fingerprint of the CA certificate before accepting it, and after enrollment the issuer of the certificate it received. If the printer cannot show a fingerprint, use HTTPS or load the CA certificate onto it by hand.

### Plain HTTP

A profile answers over HTTPS only. If a device cannot validate the console certificate or has no TLS for SCEP, turn on **Accept plain HTTP** in that profile. VERNIMP then answers that one address without TLS on the same host and port as the console. All other plain HTTP requests are redirected to HTTPS as before. SCEP encrypts the certificate request and the challenge itself. Names in issued certificates are visible on the network, and someone on the path can replace the CA certificate the device fetches. Compare the fingerprint on the device, keep the device network separate, and turn the option off when the devices no longer need it.

The SCEP client that Windows uses for Intune sends each request without TLS first, even to an `https://` address, and follows the redirect. That is normal and needs no **Accept plain HTTP**. Up to 0.1.46, VERNIMP could close that connection before Windows had read the redirect. The device then reports event 307 or 32 with `0x80072efe`, Intune shows an error for the profile, and VERNIMP shows no request under **Enrollments**. Update VERNIMP. The device can try again at its next synchronization, and nothing in Intune needs to change.

### Renew, replay and revoke

- A device renews by signing with its current certificate. It needs no challenge, except with Intune. The names must be the same, the certificate must come from this profile, still be valid and be inside the renewal window. A revoked or expired certificate cannot renew. A device that asks before the renewal window gets `badTime`, the same answer as for a wrong clock, and its log gives no reason. The enrollment history of the profile tells them apart: an early renewal names the day the window opens, and nothing is issued; only a wrong clock asks you to check the clock of the device. Intune can also ask for a new certificate with a fresh challenge. These rules do not apply to it, and it works even if **Allow renewal with the existing certificate** is off in the profile.
- Each certificate renews once. After that the device has to use the newer one. If the device lost it, enroll it again like a new device.
- Several devices can share the same names, and one device can have certificates for different keys. Each of them renews on its own. A new enrollment therefore does not stop an older certificate. **If a key is lost or stolen, revoke its certificate.** Enrolling the device again is not enough.
- A request with a valid new challenge always counts as a new enrollment. The device may sign it with an old certificate that has expired, was already renewed or is not due yet, and it may keep its key. A new one-time or Intune challenge always leads to a new certificate. A shared challenge does so for a new key. The same key gets the certificate it already has, as long as that is valid. The key of a revoked certificate is refused even then.
- Revoking a certificate also ends the renewals of the certificates that were renewed from it, and of older ones for the same names. They stay valid until they expire or you revoke them too. The reason **Superseded** says that the device went on in the ordinary way. It stops only the certificate itself. The newer certificates of the device keep renewing, also when the device kept its key. Never choose it for a lost or stolen key.
- If the device is waiting for a renewal when its old certificate is revoked, it does not receive the new one. The CA may still issue it. **Enrollments** then asks you to revoke it too. The reason **Superseded** does not stop such a renewal.
- While a public CA has not confirmed a revocation, the certificate cannot renew. It can again if the CA refused the revocation.
- With Intune the challenge decides about every renewal instead, except for a revoked certificate or key.
- While a device waits for a certificate, the same key cannot ask for other names.
- A device that repeats a request receives the same certificate again, also when the same key got a certificate for other names since. The transaction ID and the request are recorded before anything is signed, so a lost reply never leads to a second certificate.
- **Revoke…** under **Enrollments** opens the usual revocation of the issuing CA. For a public CA, **Open to revoke** leads to the certificate. The key of a revoked certificate cannot be certified again through the profile, except after the reason **Superseded**.
- **After a theft**, revoke the certificate of the device and the certificates renewed from it. Also revoke every open one-time challenge for the device. If the profile has a shared challenge, replace it. Otherwise whoever has it enrolls again with a new key.
- **Turn off…** stops enrollment and renewal at once. It also works when the CA no longer allows the settings of the profile. The address then answers like one that does not exist. A profile that issued certificates cannot be deleted.

### Check a device renewal before expiry

**Issued** means the CA signed a certificate. **Reported to Intune** means Intune accepted VERNIMP’s report. Neither confirms that the device collected, installed or uses it. Compare the fingerprint of the new version under **Certificates** with the certificate the device actually presents. Check each device separately if several use the same names.

**Overview** and **Alerts** show one expiry warning per inventory entry. The warning starts when less than the configured expiry notice or one third of the lifetime remains, whichever is shorter. For a 48-hour certificate with the default notice, that leaves about 16 hours. If the warning comes before the renewal window, warning rules send one follow-up when the window opens without a replacement. Other changes to the diagnosis update the same warning silently.

If Intune has yet to accept a renewal report or refused it, the warning follows the last certificate the device could collect. **Certificates** shows the newest issued version and explains the warning above it. For a pending report, check **Enrollments** for the retry result. After a refusal, check the assignment in Intune and sync for a fresh challenge. At the next check, a replacement available for collection outside the warning period closes the warning. A fresh enrollment with the same profile and names can also update the entry.

Open the enrollment profile and check the renewal window, whether the profile is on, and **Enrollments**. If the CA cannot sign, restore issuance and check that the device retries. For Intune, check the assignment and sync the device for a fresh challenge. After expiry, enroll again. A request signed only with the expired certificate cannot renew it.

### If a device does not get a certificate

Open **Settings → SCEP and EST**. Compare **Attempts that stopped before enrollment** with the time in the device log. A row groups attempts by cause, protocol and profile. Expand the number of addresses to see each source, its count and the last time it contacted the server. A source is an IPv4 address or an IPv6 /64 network. Several devices can share one source.

Open the profile for its attempts and **Enrollments**. Everyone who can read enrollment history can see that profile’s attempts. Only a platform administrator can see attempts without a profile, including failed EST connections, on the **SCEP and EST** page. On an installation without separate tenants, ask an administrator.

A certificate reply or an accepted renewal clears earlier failures for that source, profile and protocol. For EST it also clears the source’s handshake failures, even if another device at that address caused them. Completing the handshake alone leaves those failures in place. An initial password prompt can appear briefly during a normal enrollment. A device that connects without sending a request can leave no entry.

An administrator who can read attempts without a profile may see an EST key failure in the expiry warning. The latest failed key proof from a source must have presented that exact certificate within the last 24 hours. Anyone with a copy can present it. This does not identify the sender. Check that the device signs the TLS handshake with the private key of the current certificate, even when the new request uses a different key. A failed handshake ends before **Enrollments** can show a request.

VERNIMP keeps up to 50 rows per tenant in memory, up to eight per profile, and a separate list for attempts without a profile. Each row keeps the last 32 sources. Counts and times cover the sources still shown. Older entries drop off and a restart clears the lists. Attempts do not replace enrollment records or send alerts.

| What you see | What to check |
| --- | --- |
| No entry under **Enrollments** | The address, the network path and the console certificate as seen by the device. A profile that is turned off answers with 404. |
| No matching profile, wrong method or missing SCEP operation | Copy the full SCEP address from the profile. Send one operation per request. Use GET for `GetCACaps` and `GetCACert`. Only `PKIOperation` also accepts POST. |
| Unreadable message or unsupported encoding | Check for a truncated message. Send the complete SCEP message without HTTP compression. For GET, check the base64 and URL encoding of `message`. |
| The request could not be decrypted | The device uses a registration certificate that has expired. Let it fetch the CA certificate again. VERNIMP renews this certificate itself. |
| The signing time lies outside the validity | The clock of the device. |
| The production enrollment grant is missing, expired or revoked | Choose **Approve enrollment…** on the profile page. The device can then try again. If the request was accepted before the grant ended, its job needs attention: open the certificate and choose **Retry** after the approval. |
| A requested name is not allowed | Every common name and alternative name in the request must match the profile. |
| Waiting for the public CA for more than a few minutes | Open the certificate and read the state of its job. Fix the cause and retry the job. |
| The public CA did not issue the certificate | The job on the certificate page names the reason. Correct it. The device can ask again after an hour at the earliest, or at once with a new challenge. |
| Windows reports `0x8010002c` or `0x80096004` (TRUST_E_CERT_SIGNATURE) | The profile has no registration certificate from the issuing CA. Choose one, see [Registration certificate for Windows and Intune](#registration-certificate-for-windows-and-intune). |
| Needs a registration certificate | The chosen certificate has expired, has no key any more, or a renewal returned it without key encipherment. The profile page names the cause. Renew it or choose another one in the profile. |
| Waiting for AD CS for a long time | **Enrollments** names the cause if the job stopped. Correct it, open the certificate and choose **Retry**. Otherwise look at the request number there. A request with a number may wait for a CA manager. Without a number, open the certificate and read the state of its job. |
| Needs an agent update | Under **Systems → Agents**, update a Windows agent approved for this CA. Windows requests with a validity period need version 1.1.51 or later. Requests without one can proceed with 1.1.42 or later. Requests that have waited for less than 24 hours then go on by themselves. After a longer wait the job needs attention: choose **Retry** once for each device. The same applies if no agent was available for that long. |
| AD CS certificate requests are not allowed | On that computer, right-click the VERNIMP tray icon. Under **Certificate requests to AD CS**, choose **Allow…**, approve the Windows prompt and choose **Allow requests**. Use **Review…** if the state is unknown. For older agents and local file limits, see [Certificate requests to AD CS](agents/README.md#certificate-requests-to-ad-cs). The console shows the result at the next contact. |
| The Windows agent is set to read-only on its computer | The agent runs as a scheduled task with a local mode of its own, which the console does not show. A local administrator turns it on, see [Certificate requests to AD CS](agents/README.md#certificate-requests-to-ad-cs). |
| The Windows agent has no limits for devices, or refused a name or usage | `adcs-operations.json` on the agent. If the file exists, the pair needs `devices` with every kind of name, every subject field and every use of the request. Without the file the agent refuses email addresses, user principal names and Windows account identifiers. See [Limits for devices](agents/README.md#limits-for-devices). |
| An agent was added but takes no requests of devices | The enrollment grant does not name it. Choose **Approve enrollment…** again. |
| AD CS returned other names or uses | The template. Set the subject to **Supply in the request** and keep only the uses of the profile. Revoke the certificate at the CA. |
| Intune could not be reached | The connection from the server to the three Microsoft addresses. Choose **Check connection**. |
| Microsoft refused the app registration | Choose **Check connection**. It names the missing permission, a wrong ID or a certificate that is not uploaded. |
| The profile was changed while the CA worked on this request | The profile was edited after AD CS received the request, so the stored request no longer fits it. Revoke the named CA request at the CA. The profile stays active and the device can ask again. |
| The names, key size or key usage differ from the SCEP profile in Intune | Intune compares the request with its own profile. Correct the profile in Intune and synchronize the device. |
| The Intune challenge has expired | Synchronize the device with Intune. It receives a new challenge. |
| The hourly limit was reached | A device that repeats new requests, or a limit that is too low for a rollout. |

VERNIMP limits requests for each source address and for each profile. One message is at most 64 KiB. During a restore quarantine or a held update no certificate is issued, and devices are asked to try again.

## Enroll devices through EST

EST (RFC 7030 with the corrections of RFC 8951) is a newer way for network equipment and IoT devices to request certificates over HTTPS. An EST profile has the same choices as a SCEP profile: issuing CA, allowed names, certificate use, validity, limits, the grant for production and the enrollment history. Three things differ:

- Devices connect to a listener of their own.
- A new device proves itself with an enrollment secret, and a renewal uses the current certificate of the device. Shared challenges, manual approval and Intune are not offered.
- Besides RSA keys from 2048 to 4096 bits, ECDSA keys with P-256 and P-384 work.

VERNIMP offers `cacerts`, `simpleenroll`, `simplereenroll` and `csrattrs`. It does not offer the optional `fullcmc` and `serverkeygen`. Their addresses answer 404. A device always creates its own key.

### Turn on the EST listener

1. Enter an address such as `10.0.0.10:8446` under **Settings → Server settings → Listeners → EST** and save. An address that is not private also needs **Allow public listen addresses** under **Console access**.
2. Check that the **server address** is set under **Settings**. The enrollment address uses its host name with the port of the EST listener.
3. Open the port in the firewall for the devices. The port must be the same outside and inside.
4. Do not put a proxy that ends TLS in front of it. VERNIMP takes the client certificate only from its own TLS connection and never from a header. Forward the TCP port unchanged. The rate limits then also see the address of the device, unless the forwarding hides it.

The listener is separate because it asks each caller for a client certificate. On the port of the console, browsers would show a certificate prompt to everyone who signs in. It uses the certificates of the console and serves nothing but EST. It uses TLS 1.2 and not TLS 1.3, because EST defines the proof that a request belongs to its connection only up to TLS 1.2. A device that only allows TLS 1.3 gets no connection, neither to enroll nor to renew, and VERNIMP then shows no request. Allow TLS 1.2 on such a device before you update VERNIMP from a version up to 0.1.44. If it cannot open, VERNIMP raises an alert and tries again.

The listener holds up to 256 open connections, 16 from one public address and 128 from one private address. With IPv6 all addresses of one /64 network count as one address. The private limit is higher because many devices can share the address of a forwarder. VERNIMP closes further connections at once. If the listener is full or a private address reaches its limit, the alert **Listener is full** opens. It closes after 10 minutes without a closed connection. The listeners for HTTP-01 and TLS-ALPN-01 have the same limits.

### Create a profile and an enrollment secret

1. Open **Settings → SCEP and EST** and choose **New profile → Device that uses EST**. EST requires a server address and an EST listener address. The form names what is missing and links a platform administrator to the setting. The protocol cannot be changed later. The other fields are described under [Create a profile](#create-a-profile).
2. For production, choose **Approve enrollment…** on the profile page. Without an active grant the profile refuses every enrollment and renewal.
3. Under **Enrollment secrets**, choose **Create secret…**. A secret for one device names that device. A secret for up to 1000 devices can leave the names empty and then works for every name of the profile. It is valid for one hour to 30 days.
4. Copy the secret when it is shown. VERNIMP stores only a digest of it. **Revoke…** stops further devices from using it. Certificates already issued stay valid and can be renewed.

### Set up a device with an EST client

1. Set the clock of the device, or its time server.
2. Let the device trust the CA of the server certificate. It sends the secret over this connection.
3. Enter the **EST URL** from the profile page. Some devices ask for the host, the port and a label. The label is the last part of the URL. For Aruba access points, see [Aruba access points](#aruba-access-points).
4. Choose an allowed key, enter an allowed name, and enter the secret as the password. The user name can be anything. With strongSwan, `pki --est` takes the address without the path as `--url` and the label as `--label`.
5. Start the enrollment and read the outcome under **Enrollments**.

### A client that cannot enter a label

Some EST clients only take a host and a port and use `/.well-known/est` without a label (RFC 7030, section 3.2.2). One EST profile can answer there as well. It is off by default.

1. Open the EST profile. Under **Connection**, **Address without a label** says whether the server offers it, which profile has it and whether that one is on. A profile that is turned off cannot take the address: choose **Turn on** for it first.
2. Choose **Answer there…** and confirm. Another profile that answered there stops answering there; its own EST URL keeps working.
3. Enter the address without a label on the client. The secret, the allowed names, the approvals and every refusal are those of the profile.

To stop, choose **Stop answering there…**. Clients that use that address then get the same answer as at an address that doesn't exist, and so do they while the profile is off or after it was deleted. A profile that you turn off keeps the address, and the page says that nobody gets an answer there now.

A server with tenants doesn't offer it: the tenants share the EST listener, and without a label a request doesn't say which tenant it is for. There the page says so, and clients need the EST URL with the label. If a profile was chosen before the server got tenants, **Clear the choice…** removes that.

### Aruba access points

Tested with a cluster of AP-505H and AOS 8.13 (Instant). Each access point requests its own certificate, with its serial number and MAC address as the name: `CNXXXXXXXX::00:00:5e:00:53:01`. The profile therefore has to allow such common names, and the secret needs one use for each access point.

1. Import the CA of the EST address over HTTP, FTP or TFTP: `crypto pki-import format pem cert-type TrustedCA <URL of the file> certname vernimp-ca`. These ways don't protect the file, and the access point later sends the secret to whoever has a certificate of this CA. So compare the serial number and the names in `show cert all` with the certificate in VERNIMP before you go on, and transfer the file only in a network that you trust.
2. Assign it to EST. Without this step the access point closes the connection before it says anything, and VERNIMP shows no request.
3. Enter the label in three places, each time with a slash in front. Without the slash, the address is wrong. Without the second and third label, only the first step of the enrollment reaches the profile.
4. Apply the configuration on the conductor. All access points of the cluster take it over.

```text
configure terminal
wlan cert-assignment-profile
pki-cert-assign application est cert-type TrustedCA certname vernimp-ca
exit
est profile vernimp
server-host vernimp.example.test
server-port 8446
arbitrary-label /<label>
arbitrary-label-enrollment /<label>
arbitrary-label-reenrollment /<label>
username device
password <enrollment secret>
exit
est-activate vernimp
end
commit apply
```

`show est status` shows the result. Compare `show log ap-debug` with [the attempts on the server](#if-a-device-does-not-get-a-certificate-through-est). If the access point has stopped asking, correct the cause, then enter `no est-activate`, `commit apply` and activate the profile again.

### Enroll with openssl and curl

The profile page shows these commands with the address and a key type of the profile. In this example `switch01.example.test` is the device. The commands were tested with OpenSSL 3.0 and curl 8.5 on Linux. The curl that comes with Windows uses Schannel, which does not accept PEM files for the client certificate in step 5.

```bash
EST=https://vernimp.example.test:8446/.well-known/est/<label>

est() {  # est <operation> <certificate file> [curl options]
  local operation=$1 file=$2 status pause; shift 2
  while :; do
    rm -f answer.b64 answer.head
    status=$(printf '%s' "${secret:+user = \"device:$secret\"}" |
      curl --silent --show-error --config - --dump-header answer.head --output answer.b64 \
        --write-out '%{http_code}' --header 'Content-Type: application/pkcs10' "$@" "$EST/$operation") || return
    [ "$status" = 202 ] || break
    pause=$(sed -n 's/^[Rr]etry-[Aa]fter: *\([0-9]*\).*/\1/p' answer.head)
    echo "The certificate is being issued. Next try in ${pause:-30} seconds."
    sleep "${pause:-30}"
  done
  [ "$status" = 200 ] || { echo "HTTP $status: $(cat answer.b64)" >&2; return 1; }
  openssl base64 -d -A -in answer.b64 | openssl pkcs7 -inform DER -print_certs -out "$file.new" &&
    mv "$file.new" "$file" && echo "Saved $file."
}

# 1. CA certificates. Compare the fingerprint with the profile page.
est cacerts ca.crt && openssl x509 -in ca.crt -noout -fingerprint -sha256

# 2. Key and request.
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -keyout device.key \
  -subj "/CN=switch01.example.test" -addext "subjectAltName=DNS:switch01.example.test" \
  -outform DER -out device.csr
openssl base64 -in device.csr -out device.b64

# 3. First certificate. Enter the enrollment secret when asked.
read -rsp 'Enrollment secret: ' secret && echo && est simpleenroll device.crt --data @device.b64; unset secret

# 4. Renewal inside the renewal window: a new key and a new request.
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -keyout device-new.key \
  -subj "/CN=switch01.example.test" -addext "subjectAltName=DNS:switch01.example.test" \
  -outform DER -out device-new.csr
openssl base64 -in device-new.csr -out device-new.b64

# 5. Send it with the current certificate. If this is interrupted, repeat only this step.
est simplereenroll device-new.crt --cert device.crt --key device.key --data @device-new.b64 &&
  mv device-new.key device.key && mv device-new.crt device.crt
```

The commands need bash. `est` looks at the HTTP status before it reads an answer. It waits as long as the server asks and repeats the request while the certificate is being issued. If a request is refused, it shows the reason and leaves the certificate file as it was. The secret reaches curl through a pipe. Do not write it into a command, because other users of the machine can read it there.

curl must trust the certificate of the server. If it does not, set `CURL_CA_BUNDLE` to a file with its CA certificate. The request for a renewal must have the same names as the first one.

### Renew, repeat and revoke

- A renewal must come over a connection with a certificate that this profile issued. It must still be valid and inside the renewal window, not revoked, and not renewed already. The names must stay the same. A device whose certificate has expired needs a new enrollment secret.
- A device that lost an answer sends the same request again and gets the same certificate. A repeated first request needs its secret again. With a new secret it gets a new certificate instead, also for the same key. With Microsoft AD CS that needs a new request too.
- With an ACME CA such as a public one, the first answer is 202 while the order runs. The device repeats the request after 30 seconds. If the CA refuses the order for good, the answer is 403 and `Retry-After` says when VERNIMP orders again. The same request with the same secret then goes on, see [Certificates from a public CA](#certificates-from-a-public-ca). A new secret orders at once.
- With Microsoft AD CS the first answer is also 202, and the device repeats the request until the CA has decided. A denial is final for the request. The device then needs a new request and a new secret. The CA gets each request only once, so every renewal needs a new request too, see [Certificates from Microsoft AD CS](#certificates-from-microsoft-ad-cs).
- `cacerts` returns the issuing CA and its parents. With AD CS these are the trust anchors of the CA profile and, after the first certificate, its chain. For an ACME CA it returns the chain of the newest certificate, which may lack the root, and 404 before the first certificate.
- **After a theft**, revoke the certificate and also revoke every open enrollment secret that the device could use. A secret for several devices lets whoever has it enroll again with a new key.
- Revocation, reports, retention and turning a profile off work as [with SCEP](#renew-replay-and-revoke). The certificate list shows **EST** with a link to the profile.

With several tenants, all share the listener and the host name. The label in the address selects the profile and with it the tenant, as described under [How SCEP tells tenants apart](#how-scep-tells-tenants-apart).

### If a device does not get a certificate through EST

Start with [the attempts on the SCEP and EST page](#if-a-device-does-not-get-a-certificate). A failed TLS handshake ends before the device sends its profile label or an HTTP request. A platform administrator can look up the source and time even when the profile has no new enrollment.

| What the server saw | What to check |
| --- | --- |
| The device rejected the server certificate | The device sent a certificate alert. Check its clock, the server name, the chain the server presents and the CA the device trusts. The alert alone may not give the reason. |
| The device could not prove it holds the key for its certificate | The handshake signature did not verify. For renewal the device must sign the handshake with the private key for its current certificate, even when it requests a new key. Check that pairing on the device. Keep certificate checks enabled. |
| No TLS version in common | Enable TLS 1.2 on the device. This EST listener offers only TLS 1.2. |
| No encryption method in common | Check the device’s supported TLS 1.2 encryption methods and firmware with the vendor. |
| HTTP on the EST port | Use the full HTTPS address from the EST profile. |
| The connection ended after TLS started | The server received the start of the handshake. It cannot tell whether the device saw or accepted the certificate. Compare the time with the device log. |
| The secure connection ended before a request arrived | Confirm the EST port and compare the time with the device log. This result alone cannot identify the cause. |

In one Aruba case, three access points presented their current certificates during 11 renewal attempts. The TLS 1.2 handshake signatures (RSA-PSS with SHA-256) did not verify with the public keys in those certificates. The server ended the connections before HTTP. This evidence does not tell us which private key the devices used or prove a firmware fault. If the pairing looks correct and the failure repeats, check the device log. After a successful retry, confirm the new expiry date on the device.

| Answer | What to check |
| --- | --- |
| No connection | The EST listener under **Server settings**, the firewall and the alerts. |
| 400 | The request itself. The answer names the fault, for example a key type or other names in a renewal. |
| 401 | A first request without a password can be normal if the device then supplies it. For repeated failures at `simpleenroll`, check whether the secret is missing, wrong, used up, revoked or expired. For `simplereenroll`, use the current certificate. |
| 403 | The reason is under **Enrollments**, for example a name that the profile or the secret does not allow, a missing production grant, an order that the public CA refused, or a client certificate that is unknown, expired, revoked, replaced or not yet due. |
| 404 | The label, or a profile that is turned off. |
| 405 | Use POST for `simpleenroll` and `simplereenroll`. Use GET for `cacerts` and `csrattrs`. |
| 413 or an unreadable body | Send the complete base64 certificate request without extra data or HTTP compression. |
| 415 | The device must send the request as `application/pkcs10`. |
| 429 | The hourly limit of the profile, or too many requests from one address. |
| 503 | The server is busy, or a restore or an update holds issuance. The device can try again. |

## Prepare cert-manager for a VERNIMP ACME directory

As a global administrator, open **Settings → ACME enrollment**, select a lab or staging profile and choose **Preview cert-manager resources…** under **cert-manager**. Use an active HTTPS directory, a CA that allows TLS server authentication and an unused EAB credential. Follow the [namespaced cert-manager walkthrough](operations/cert-manager/README.md) to prepare the input Secrets separately.

After creating an EAB credential, copy its one-time values securely and select **Done**. The profile refreshes when the dialog closes. For a private IPv4-mapped IPv6 DNS server, the preview shows the same address with a dotted IPv4 suffix and port 53.

1. Check the suggested DNS name and certificate key. Enter the workload namespace and confirm the shared resource name. Match the EAB ID to the binding Secret. Check each suggested Secret name against your deployment and reserve a fresh TLS output name. Never enter Secret values.
2. Confirm that the controller already trusts the HTTPS directory or select a verified public directory CA certificate in PEM format. Keep this trust anchor separate from the CA that signs workload certificates.
3. For HTTP-01, supply the ingress class and every expected private ingress IP, one per line. For DNS-01, supply the private RFC 2136 server IP, TSIG key name and TSIG Secret name. Wildcards require DNS-01.
4. Choose **Preview resources**. Review the two JSON objects and use **Download Issuer** and **Download Certificate** separately. Editing any field clears both downloads. Preview again after corrections. If the EAB has been used or revoked, reload the profile and check the account before choosing another credential.

Check **Settings → ACME enrollment** for an existing account and order before retrying a failed registration. Preserve the account key and inspect cert-manager conditions and DNS or ingress visibility first. A preview never reserves the EAB, contacts the cluster or verifies a live service. The walkthrough covers recovery and the limits of the built-in ACME issuer.

## A DNS profile has the wrong zones

As a global administrator, open **Settings → DNS providers**. In the affected row choose **More → Edit zones…**. Review the entire list, enter one zone per line and choose **Save zones**. For a single-zone provider use **Edit zone…** and **Save zone**. The server checks the stored credential format locally. Saving keeps the provider, credential, credential status and environment. It makes no DNS change. Review the DNS plan before issuing. A production DNS test still requires its own single-use approval.

An agent-backed profile uses the agent for the actual challenge. Check its environment and delivery mode if validation fails. A staging profile must stay inside the staging zones. For another environment or an existing certificate, create a separate profile with a credential scoped to the intended zones. If another administrator changed the list, reopen it and compare before saving.

## Check a DNS test record after incomplete cleanup

A DNS provider can decline a removal, delay it or lose the reply. VERNIMP keeps the profile and credential available and blocks zone edits and deletion. Another successful test can remove only its own value. A provider that retains records by design reports that separately.

1. As a global administrator, open **Settings → DNS providers → Review cleanup…** on the affected profile. The DNS validation step in setup links here too. Check the environment, record name, exact `vernimp-dns-test-` value and any listed marker. The name can be a delegated destination.
2. Respect any provider wait time. A lost reply can precede a late write. Wait for outstanding requests to settle, then inspect the original zone at the provider. Match each listed value to this test in History. If only one half of a pair remains, verify ownership in the provider’s change history before acting. Leave anything of uncertain ownership untouched. Have an authorized DNS administrator remove only confirmed values for this test under the normal change policy. Production DNS changes still need named approval. Keep unrelated TXT values, their TTL and any CNAME intact.
3. Check again at the provider. Leave the hold in place if any listed value remains or changes might still be pending. Once all listed values are absent, confirm the checkbox and choose **Record check**. This records your check in History without making a DNS call or granting an approval. Repeat for each remaining test. Retry the zone edit or deletion separately.

Earlier failed tests may lack a separate cleanup result. Check each indicated value, including any from overlapping tests whose results cannot be distinguished. If a test has no recorded finish, wait for it to complete. For an interrupted test, find the original record and value in **History** under `dns_profile.test.started`, check the provider as above and investigate the interrupted run. An unfinished test stays blocked and cannot be acknowledged as a finished test. Do not edit History.

## Remove an unused DNS or CA profile

Choose **More → Delete profile…** under **Settings → Certificate authorities** or **Settings → DNS providers**. Check the environment and type the current name exactly. This removes the local profile and its saved DNS or EAB credentials, including superseded copies. The provider account and DNS records stay unchanged. History remains available by the original ID. Recreating the profile requires new input and gives it a new ID.

Only DNS, AD CS and unregistered ACME profiles that never issued a certificate qualify. Keep manual CAs. A VERNIMP CA that was never active can be [discarded](#discard-a-vernimp-ca-that-was-never-active), and one that was active can be [retired](#retire-a-vernimp-ca). Certificates, templates, team access, pending requests, jobs, active approvals and server request rules can block removal. Review each dependency where it is managed. For DNS test holds, follow the cleanup steps above.

### Test the addresses of a VERNIMP CA

As an administrator, open **Settings → Certificate authorities**, select a VERNIMP CA and choose **Test the addresses** under **Addresses** for the generation you want to check. The same button is available in the activation review. The first revocation list is signed at activation, so HTTP 404 can be expected during review. You can continue with activation and test again afterwards.

VERNIMP requests the exact CA certificate and revocation list addresses over plain HTTP, including custom paths. Each request allows five seconds and up to 8 MiB. The time shown is when this server checked the files. Another network can give different results. Check from a computer on each network that uses the certificates too. A browser can switch to HTTPS automatically because of HSTS. A client such as `curl` with the saved HTTP URL and redirects disabled shows what the original address serves.

- **Current file** means the bytes match the file on this server. Check **List on this server** for its expiry. During review, the reference for the certificate is the reviewed draft.
- **Older file** means the CA published that certificate in an earlier generation or signed an earlier list. Copy the current file from this generation to the publication server and refresh caches.
- **Something else** includes different bytes, HTTP errors and redirects, even to HTTPS. VERNIMP asks for the original file and rejects a `Content-Encoding` header. Serve the DER file directly without compression or sign-in.
- **No answer** means the server could not read the file. Check DNS, HTTP access and timeouts.
- **Not tested** means VERNIMP sent no HTTP request. If outbound rules block the suggested address of this server, check it from another computer. For custom addresses outside the environment’s list, review **Settings → Device addresses**. Adding an address there also permits device connections. Some destinations remain blocked regardless of that list.
- **Not confirmed** covers any file a restricted tenant could not confirm. Ask the platform administrator to check the HTTP address from another computer on the network using the certificates. A tenant network grant cannot allow access to the server’s own private address.

One test can run per CA, two per tenant on a multi-tenant installation and three across the server. If the server is busy, wait for a test to finish and try again. **History** records the results. A completed preview counts as successful even when a file is missing because the CA has yet to publish it.

Scheduled signing and storage failures update the CA’s existing publication alert as the list approaches expiry. After correcting the cause, use **Retry CRL publication** if automatic retries have stopped. If you publish at your own addresses, copy each refreshed list there and test again.

### Change what a VERNIMP CA may issue

Choose **Change what it may issue…** beside **What it may issue** on the page of the CA, or in its "…" menu in the list. An administrator can do this for every active VERNIMP CA, also for one that another CA signed. The form is the one of a new CA, with the present answers: use, allowed names, longest validity, and under **Advanced** the key usage, the revocation list and the warning before the CA expires.

1. Change the answers and choose **Review change**. The review shows each new value with the former one and names everything it means something for: certificate templates, ACME, SCEP and EST profiles and their open orders, open requests, certificates that VERNIMP renews, and orders that are not finished, also a pending change or a move to this CA.
   - **Refused from now on:** the CA signs nothing more for these. Change them before their next renewal, or go back and keep what they need.
   - **Partly refused from now on:** the CA still signs for the profile, but not all of its names. The review lists the ones that fall away.
   - **Different from the next certificate on:** the next certificate has another use, key usage or validity. If the renewal days that you set for a certificate do not fit a shorter validity, it renews at the usual time before its end, and the review says when.
   - **Still under the former limits:** an approval or a grant from before does not cover more than it did. For more, approve the certificate or create the grant again.
2. Confirm with **Change CA**. A production CA needs a single-use approval for exactly these limits. If something changed since the review, nothing is saved. Choose **Review again**.

The CA certificate, issued certificates, profiles, approvals and grants stay as they are. Narrower limits hold for all of them from the next certificate on. If a renewal waits because its approval does not cover what the CA issues now, it is under **Needs attention** with one alert: approve the certificate again, and it goes on by itself. Renaming or changing a certificate, or replacing certificates, keeps the limits that you saw when you confirmed it. The page of the CA keeps every earlier version under **What it may issue**, and **History** has the entry `issuing_ca.policy_changed` with the values before and after.

- **Not possible:** the certificate of the CA or of a parent can limit use, names and end, and no setting goes beyond that. The form names the certificate that does, and shows what is set and what is possible today side by side. For another use, **Create CA for devices and people…** (or **for servers**) opens a new CA with the same names and validity. **Replace certificates…** then orders certificates from it.
- **Signing key, DNS names never or only within, CAs below it:** these are part of the CA certificate. They need another CA.
- **Sign-in to Windows:** a certificate template of the CA turns it on. Here you can only turn it off.
- **After the update to this version:** a production approval from before does not say whether it covered sign-in to Windows. So approve unattended renewal again for every certificate whose template has it, such as **Domain controller**, and also an order that still waits. **Reports → All certificates** shows which renewals need an approval. If you do nothing, **Approval due** opens 7 days before the renewal (**Settings → Renewal policy** sets how many). Without a new approval the renewal waits under **Needs attention** and the present certificate stays until it ends. After the approval it goes on by itself. Other templates need nothing.
- **After a restore** the CA has the limits of the day of the backup. Change them again if you changed them since.

### Discard a VERNIMP CA that was never active

Choose **Discard…** in the "…" menu of the CA, in the list or on its page. An administrator can do this. VERNIMP deletes the draft, its certificate templates and its signing key for good. **History** keeps who did it, when, the name and the fingerprint of the request, under `issuing_ca.draft_discarded`.

- **A CA that was ever active stays**, because its key is needed to revoke certificates. If such a CA has a prepared renewal, **Discard renewal…** deletes only that. The active CA, its key and its revocation lists stay as they are, and you can renew again.
- **If something still needs the draft**, the dialog names it and leads there: a certificate, a team, a setup that is not finished, an open job or an approval to activate the CA. Change that first. A certificate that was removed still names its CA in the history, so that draft stays.
- **A subordinate request:** VERNIMP cannot know whether a parent CA has already signed a request. Before discarding a subordinate draft or renewal, confirm that no parent CA has signed it; if a parent CA has signed it, or if you are unsure, keep it. Withdraw any pending request at the parent CA. If the key went with the draft, a certificate signed later can no longer be used. If the discarded renewal kept the key of the active CA, a certificate signed later still fits another renewal with the same key, and uploading it needs a new approval.
- **Backups and restores:** a backup that contains the draft or renewal can bring it back, and you can then discard it again. After a restore, or after an update was undone, the server cannot know what happened in the time that is gone. Before you confirm, find out for the whole life of the draft or renewal that it was never activated and, for a subordinate CA, that no parent CA has signed its request. If you are unsure, keep it: certificates from it may be in use, and its key may be needed to revoke them. The dialog also asks when only a renewal was prepared after the restore. Preparing a root renewal again never replaces the key of such a renewal: VERNIMP refuses it until you choose **Discard renewal…** and confirm that.
- **If the answer changed** while the dialog was open, for example after another restore or a change to a template, nothing is deleted. Choose **Review again**.

### Retire a VERNIMP CA

Choose **Retire…** in the "…" menu of the CA, in the list or on its page. An administrator can do this. The CA stops issuing at once, for the console, unattended renewal, ACME, SCEP and EST, and it gets no other CA certificate. This cannot be undone. Create a new CA instead.

1. If something still needs the CA, the dialog lists all of it, each with its link: certificates that VERNIMP renews, also paused ones, ACME profiles with a credential, SCEP and EST profiles that are on, have an open request or an approval, teams, setups that are not finished, replacements, a prepared renewal, each unfinished job, each open certificate request, and approvals that name the CA. A server request rule for the CA is named too. It is in the configuration of the server (`request_policy`), so it has no link. Move or end these first. For several certificates, **Replace certificates…** orders all of them from another CA.
2. Certificates whose key is on a device do not stop it. They stay valid, but this CA does not renew them. The dialog says how many VERNIMP knows and when the last of these ends. Give these devices a certificate of another CA before then.
3. Requests that were prepared for this CA but not signed do not stop it either. The dialog lists them with a link. The CA cannot sign them after it is retired: sign them first, or prepare them again with another CA. VERNIMP removes each one a day after it was prepared.
4. Confirm with **Retire CA**. A production CA needs a single-use approval that names it. The dialog asks for it.

What stays until the certificates of the CA end: its addresses, its revocation lists, which VERNIMP keeps signing, and revoking on the page of each certificate. This covers every generation whose CA certificate is still valid, also an older one that VERNIMP had stopped publishing. The date shown is the latest end of all of them. One exception: if you chose the addresses yourself and another CA certificate now uses at least one of them, VERNIMP does not publish that generation again. The dialog and the page of the CA name it as **Not published**, with both addresses. The case of the host name and port 80 make no difference when VERNIMP compares addresses, here and when a CA certificate is activated or renewed. The case of the path does. The signing key stays encrypted in VERNIMP for the revocation lists. The CA is listed under **Retired** with that date, and its page shows what it still does. History has the entry `ca_profile.retired`. The alert about its end closes, but a failed publication of its list still raises one.

- **A subordinate CA:** revoking it at its parent makes every certificate that it issued fail. VERNIMP cannot tell you that this is safe. The page of the CA says when the last certificate VERNIMP knows of ends, and shows each valid CA certificate with its serial number and end. Before the parent CA revokes it, check on your systems that none uses a certificate whose chain contains one of these serial numbers. If you aren't sure, don't revoke it. Waiting until the CA certificate has ended is always safe.
- **A subordinate CA after a restore:** certificates that this CA issued after the backup may be missing in VERNIMP. The page says so and gives no date for the last one.
- **A root on computers:** remove it with **Trusted on computers** on the page of the CA once nothing needs it any more.
- **After a restore**, CAs are as they were on the day of the backup. Retire a CA again, and check its policy, if you changed it since. The confirmation of the restore says so too.

### Retire a profile that was used

A profile that issued certificates or is registered at a CA cannot be deleted, because the history refers to it. Choose **Retire profile…** in the same menu instead.

1. VERNIMP first checks what still needs the profile: certificates that renew with it, a SCEP or EST profile, a team, a replacement in progress, valid certificates that only this ACME account can revoke, a DNS record that only this profile can remove, or open jobs, requests, tests and approvals. The dialog names the first one found, and its main button leads to it. A revocation that is under way holds the CA until it has an answer.
   - **Certificates of a DNS provider:** choose another one under **Use instead** and select **Move … certificates**. All that the chosen provider can serve move at once. The others stay listed with the reason, for example an order that has not ended. If `_acme-challenge` of a name is a CNAME into another zone, the new provider has to manage that zone. Without an answer from DNS, VERNIMP judges by the zones of the present provider. Nothing is ordered or delivered; the next order of each certificate uses the new provider. An approval for unattended renewal names its DNS provider, so it is revoked with the move and does not come back if you move the certificate back. The list marks these certificates. Approve them again on their pages before renewal is due. If a certificate or an approval changed after the dialog opened, nothing moves and the dialog shows the new state. If no provider fits, **Add a DNS provider** leads back to this dialog.
   - **Certificates of a CA:** the main button opens **Replace certificates…**, which orders all of them from another CA.
   - **DNS records that VERNIMP cannot remove**, because the stored credential can't be opened: the dialog lists them with name and value. Remove only the records with these values at the provider, because others can have the same name. Then confirm that. The audit log keeps both.
2. When nothing needs the profile any more, confirm with **Retire profile**. VERNIMP deletes the saved credential, for an ACME CA also the account key. The account at the CA or DNS provider stays. Close it there if you no longer need it.
3. The profile moves to **Retired** below the list. It can no longer be chosen, tested or edited, and it keeps its name. Give a new profile another one. Orders, renewals, SCEP and EST profiles and agents are refused with the name of the retired profile. A form that was opened before says so when you save it. Certificates, orders and history keep their reference to it.

Retiring cannot be undone. To use the CA or provider again, add a new profile with a new credential.

## DNS checks use the wrong resolver or grant reminders arrive too late

Open **DNS and issuance settings** in **Settings → DNS providers**, **Certificate authorities** or **ACME enrollment**. Select the servers in order, leaving unwanted slots unused. Keep at least one entry in every configured list. Recursive servers answer challenge lookups and public endpoint checks. Without explicit recursive servers, challenge lookups can use host DNS, while public endpoint checks require explicit configuration. Each pinned zone keeps its own authoritative list. Incoming enrollment uses a separate private resolver list. Choose 1 to 90 days for the grant warning. The start value is 14 days unless the installation sets another. Changing a reminder does not extend an approval.

Saving affects subsequent lookups, new validation attempts and the next alert sweep. To undo a preference, select the values shown under **Server limits and trust** in their order and enter the start value of the warning interval. When the servers under [Server settings](#change-server-settings) change, the service keeps the selected ones that are still allowed for each purpose. If none remain for a list, the complete new list applies. Review the notice and save the desired choices again.

Within each server list, only the first occurrence of an address counts. Use ASCII zone names with at most one trailing dot. The service treats `Example.Test.` and `example.test` as the same zone and displays `example.test`. If startup reports a duplicate zone in `dns_zone_servers`, the configuration file lists the zone twice. Keep a single entry with the intended addresses in order and start the service.

Add trusted DNS servers, name servers of a zone and staging zones under [Server settings](#change-server-settings) → **DNS**, and test directories, private ACME directories and roots of internal CAs under **Certificate authorities** there. These entries decide what VERNIMP trusts and what counts as staging, so review them like a production change. An added tenant uses the validation servers that are [assigned to it](#networks-of-added-tenants) instead of **DNS servers for enrollment**. For a binary downgrade across migration 0077, restore the matching pre-upgrade backup and keys.

## A previous destination is no longer available

When replacing a standing approval, compare the current destinations and actions. **Show the IDs of previous places** lists old entries that are no longer available to select. Recreating a binding gives it a new ID even when its host and service look the same. The old permission cannot transfer to it. Select the new destination only if you intend to authorize it. If the approval allows delivery, check which systems will receive the private key.

The confirmation box lists current destinations or actions you are removing and any earlier end date. A historical ID alone needs no removal confirmation. If some destinations on a system remain unchecked, the dialog explains that automatic delivery to that system still needs approval. An approval that allows delivery needs at least one destination. A standing approval cannot authorize first-time LDAPS setup or unblock a platform update.

## A prepared platform update is waiting

Before upgrading to schema 0103, verify a backup and access to its matching key. Even with an empty conversion register, an earlier server cannot open the upgraded database. Rolling back requires the matching pre-upgrade data and version. Later changes may be lost. Never delete migration records or audit history to force a downgrade.

Open **Settings → Platform updates**. While installation is waiting, the verified download stays available. **Refresh status** checks again without requesting a restart.

- If a host is working, use **Open the blocking job** and wait for its report. If the outcome is unknown, check the operation and the actual host state before repeating any change. Never delete a journal entry to clear the hold.
- For an agent update, check **Systems → Agents** and wait for the update to finish. For a notification in transit, wait for the send to complete.
- An invalidated read offered by a stopped delivery during planning can stay in history. If the agent never obtained it and the record proves it was only a plan read, it does not hold installation. A lease, an uncertain write or an unidentified operation still blocks it.

Servers running 0.1.26 or 0.1.27 can report all of these conditions as a leased delivery and count even an unclaimed plan read. The running server decides whether to restart. Downloading a newer archive does not change that decision. If the only blocker is a confirmed unclaimed plan read, follow the [manual upgrade procedure](installation/REFERENCE.md#by-hand) for an installer-managed system. First ensure all actual work has finished, verify the release media and a current off-host backup, and confirm access to its key. A manual upgrade has no automatic rollback. Stop if an operation is unresolved or the updater is already installing or recovering.

## The host does not appear after setup

1. Open **Systems → Agents** and look for the computer before sending a second request. If the page says that no port is set for agents, a platform administrator chooses **Turn on the port…** there. It proposes a private address of this server with port 8444, shows the change and restarts VERNIMP. If it is pending, compare it there with what setup shows. Do not enroll it again. A computer that already had an agent for this server is updated and sends no request.
2. If setup reports that it does not reach the server, test the connection on the computer. **Nothing arrives?** in **Install an agent…** shows the command with the address and port of this server. On Windows, `TcpTestSucceeded` must be `True`. On Linux, every number other than `000` is good. Otherwise correct the name in DNS or allow the port in the firewall.
3. If the Windows wizard reports **HTTP 403**, check the source address in **History** for the refused enrollment. Adoption refuses an address that matches more than one environment, and an address in no environment while **Computers outside known networks** is not allowed under [Server settings](#change-server-settings). While it is allowed, such a request appears as **Unassigned** until one environment lists the address; a refused one may also hit the limit of 4 outstanding unassigned requests per address (HTTP 409). A source on a loopback address or in the shared address space (100.64.0.0/10) that matches no environment is refused before it is recorded, so it never appears as a waiting **Unassigned** request. Enroll such a host from an address in its environment's network list. A one-use code requires the specified address. A bulk code requires the address to belong to the code's environment. A missing address assignment prevents a pending host from appearing. In tenant mode, see also [Networks of added tenants](#networks-of-added-tenants).
4. Review the production, staging and lab networks under [Server settings](#change-server-settings) → **Device networks**. Preserve existing entries and add only the intended addresses. Saving restarts the service. For **HTTP 401**, check whether adoption is enabled or the supplied code is still valid.
5. Retry after a definite refusal and successful cleanup. If the outcome is uncertain or state remains, use [agent recovery](agents/README.md) before retrying. Never paste the code into a command line or support message.

## Retire a bulk enrollment code

Open **Systems → Agents** and choose **Manage…** beside **Codes for many computers**. The entry appears once there is a code. Expand the device count to see current states and open each host. **Revoke…** blocks further use and rejects pending requests. **Delete…** does the same and removes the code for good. Both preserve confirmed host identities and the audit history. A host that used a deleted code still names it under **Enrollment** on its own page. Revoke a host separately if it should lose access. A deleted code cannot be reactivated. For a new rollout, create a new code and replace the protected file in your deployment tool.

Going back to an earlier release usually does not keep this history. An earlier server refuses to open a database that a later release has migrated, so it never shows newer records. The exception is [0.1.50 to 0.1.49](#go-back-from-0150-to-0149). In every other case restore the backup taken just before the update, using the release that wrote it. Follow [Restore an archive](#restore-an-archive) and the rollback limits under [A platform update stopped](#a-platform-update-stopped). The restored data knows nothing that happened after the backup: deleted codes, adoptions, device requests, renamed or removed consumers and deliveries are back in their earlier state or missing. A restore revokes every bulk code. Create fresh codes for any installations still to come, and review the hosts and requests before resuming work.

## Schedule automatic deliveries in a maintenance window

Open **Systems**, choose the system and expand **Settings and removal**. A global administrator can choose **Set…** or **Change…** beside **Maintenance window** for a system outside the console itself. Set the opening days and two different times and their time zone. This optional rule belongs to an existing system, so it is outside initial setup.

Read **Queue preview** before choosing **Save window**. Changing the fields only refreshes the preview. The server shows the earliest time the proposed window would allow a new automatic delivery into the queue. **Now** means the window is open or unrestricted at the displayed check time. A pause still applies. Use **Refresh preview** if time has passed or bindings have changed. Cancel to leave the saved rule unchanged.

The preview counts each bound certificate once, even across several bindings. Review certificates already expired or expiring at or before that time, plus any without a current version or reliable expiry date. Open **Certificates** to check the latest inventory version and consider an earlier window. The version served on a device can differ. The preview never probes a device, requests a certificate, checks approvals or schedules work. If the preview is unavailable, check the dates manually before saving.

- One window covers **all current and future places of this system** that have no window of their own. A system with several groups of places has one window for each group. A replacement with a new ID starts without a window.
- Choose every day, Monday to Friday, Saturday and Sunday, or one weekday. The window needs at least 15 minutes. The start counts and the end does not. Friday 23:30 to 01:00 ends on Saturday. The window uses its **Time zone** and follows daylight saving time there. If a clock change skips the whole window, it opens at the change for its usual length. **UTC** stays fixed all year. Windows saved before the time zone existed keep UTC.
- The window limits **admission to the queue** for new automatic deliveries, including delivery after an approved reissue. A delivery that has not started when the window closes waits for the next opening. Running work and its retries, recovery, rollback, verification, manual actions and renewal continue under their usual rules. What VERNIMP repeats or continues later by itself stays inside the window: a delivery repeated after a rollback, a service that the host held, or an AD FS farm that waited for another server. The delivery says when the window opens. Nothing of this starts in the last two minutes of the window, and a change that no agent took by then waits for the next opening. The window governs when a change starts. A change that has started is finished, even if a slow service or a farm takes it past the end, because a service left half changed is worse. A window of two minutes or less that was saved with an earlier version never lets these changes through. The delivery then says that the window is too short. Make it longer, and the delivery continues in it. This also applies if a person started the delivery or chose **Check again** before: their choice counts for that attempt only. **Check again** outside the window asks the host at once. To deliver outside the window, choose [Deliver now](#deliver-although-a-period-or-a-window-holds-the-system). A window never grants an approval or requests a new certificate.

**Outside maintenance window** shows the next opening according to the server. An open window shows its closing time. These times describe an opportunity. Check the observation time, refresh the consumer and check for a pause, missing approval, a stopped attempt or an expired version if delivery is still waiting. Check certificate and approval expiry before choosing a narrow window. A scheduler pass must fall inside the interval. After downtime the scheduler checks the current eligible version and the current window again. It never makes up a missed interval outside the window.

If the saved rule is invalid, automatic admission stops for the places that follow it. Places with a window of their own go on, and an own window that is invalid stops only its certificate on this system. The button of the alert opens the window that is wrong. Save a valid schedule there. If another administrator changed it, reload before editing. Review changes in History under `consumer.delivery_window_changed`.

### A window for one place

A place can have its own window, for example a mail gateway that may only change at night on a system whose intranet site may change at any time. Open the place on the page of the system and choose **Change the maintenance window…** in its menu. Choose **Same as the system** (the default), **Any time**, or days and times as above, and read the preview: it counts only the certificate of this place. The place's own window **replaces** the one of the system for it; the system's dialog then counts only the certificates that follow the system, and under **Maintenance window** the system names the places with a window of their own.

- All places that get the **same certificate on the same system** share one window: they are written in one delivery. The dialog names them, and saving changes all of them. If somebody changes one of these places, the certificate, their window or the window of the system meanwhile, the dialog saves nothing and shows what applies now.
- A **new place** for a certificate that already has its own window on the system gets that window too. The review before you add it says so. Removing one of the places changes nothing for the others. The window goes with the last of them.
- **Use another certificate…** at a place: if the new certificate is already on the system, the place takes over the rule that applies to it there, also when that is **Same as the system**. If it is new there, it gets the window of the place. The review names the window that applies afterwards if it changes.
- **Blackout periods apply to every place**, with or without its own window. Everything else is as for the system's window: the window decides when a delivery starts, and a change that has started is finished. Only a service that is delivered apart from the others, such as an AD FS farm, still waits before its own change. **Deliver now…** delivers outside it, the warning about a certificate that expires before the next opening uses the place's window, and an AI assistant cannot change it.
- Only the global administrator who may set the system's window may set a place's. Team members and viewers see it at the place. Changes are recorded in History as `binding.delivery_window_changed`. A server predating migration 0171 cannot open the upgraded database. To downgrade across it, restore the matching pre-upgrade backup, keys and binaries; the places then follow their systems again.

To remove the restriction, choose **Maintenance window → Change… → No time restriction → Save window**. Pending work may enter the queue on the next pass. Before reverting to a build without this feature, pause affected consumers and review queued jobs. A server predating migration 0083 cannot open the upgraded database. To downgrade across 0083, restore the matching pre-upgrade backup, keys and binaries. The older server will have no maintenance windows.

## Hold deliveries during a blackout period

Use a blackout period for a time when nothing may change, such as the end of the year. Open **Settings → Blackout periods** and choose **Add a period…**, or choose **Add…** beside **Blackout periods** in **Settings and removal** of a system. Only who may set maintenance windows can add, change or delete periods. Everyone else who reads the console sees them and what they mean. Periods belong to one tenant.

1. Enter a name, the start, the end, the time zone and a reason. The times follow daylight saving time in that zone. A period lasts at most 366 days.
2. Choose all systems, also those added later, or only some.
3. Read **What this means** before you save. It names every certificate that ends before deliveries resume. Renew those before the period starts, or deliver them during the period with **Deliver now…**.

What happens in a period:

- No automatic delivery starts, and VERNIMP continues nothing by itself that would change a system. This also holds a delivery that was queued before the period and has not started, and the removal of an old import. A removal that has not started waits for the end of the period even if a person retried it. One that has started goes on, also when a person retries it. A period that you save with a start in the past counts from the moment you save it. Renewal goes on, so the new version is ready.
- A delivery that has started goes on to its end, with its retries, also when you save a period meanwhile. To hold it, choose **Pause deliveries** on the system. Only a service that is delivered apart from the others, such as an AD FS farm, still waits before its own change. A delivery that stopped, and that VERNIMP takes up again by itself, waits for the end of the period.
- A period and a maintenance window both have to allow a delivery. Periods that overlap count together. After the end, a delivery waits for the next opening of the window if the system has one.
- The system, the certificate, the delivery and the Overview say until when, and what waits.
- If a certificate would end before deliveries resume, **Certificate ends before deliveries resume** opens as an alert from 14 days before the period starts, and stays until it is solved.
- For a system without a live check, the date that counts is the end of the version that was last put in place, until a newer one is. The alert says that this was not checked live.

A period does **not** hold:

- Updates of the agents. The update policy **Manual** stops those.
- The change of the agents to the [root certificate of their tenant](#the-root-that-agents-trust).
- What a person starts: a delivery, **Check again**, a rollback, or a change on the page of a system. The same goes for an assistant that a person has approved for it.

To end a period early, change its end or delete it. What waits is then delivered by itself. History records who added, changed and deleted a period.

### Deliver although a period or a window holds the system

While a period or a closed maintenance window holds a system, **Deliver**, **Deliver again** and **Retry delivery** read **Deliver now…**. The dialogs and the approvals stay the same. They also say which rule holds the system, until when, and that this one delivery goes out anyway.

For a delivery that has not started and waits for its time, **Deliver now…** only lets it start, for the places that the dialog shows and under the approval it already has. It is refused if the places or their live addresses changed meanwhile. Reload the page and look at them again. If the delivery started in the meantime, nothing changes and the message says what it does now. A service that waits within a delivery that has started has no such button: end the period or change the window.

The next version waits again. History records the rule and who decided, as `consumer.delivered_now`.

## Remove a consumer and keep its delivery history

Open **Systems**, choose the system and expand **Settings and removal**. To remove a single place, choose **… → Remove this place…** beside it. To remove the whole system, choose **Remove this system…** and type its name.

- The dialog first lists what has to be settled, each with the page that settles it: a delivery that is running or stopped after it changed something, an open job or certificate request, an approval, a draft. While something is on this list, nothing can be removed.
- Then it lists what goes: the places, the settings for deliveries, and either the connection with its stored credential or the access of the agent. A stopped delivery that changed nothing is closed. Installed certificates stay in use, and past deliveries stay in the history. The name becomes available again.
- The removal takes several steps. If one of them fails or the server does not answer, the dialog says what is still there, and **Remove system** goes on where it stopped. After a reload the page shows what is left, and its removal starts from there.
- A service reload that the system confirmed no longer holds the system, also if an earlier version stopped its removal halfway. A reload whose result is unknown still does.
- To stop automatic deliveries while you investigate, choose **More → Pause deliveries**.

## Read certificates on the Windows computer

**Certificates** shows the name, the end of validity, the issuer, the services with their places and a selectable SHA-256 fingerprint. **What was checked** shows which services the agent could read and their places, including those with no unique matching certificate. Switching the view or the certificate clears a pending selection. These local observations do not verify what clients receive.


In the installed tray, open **Certificates** and choose **Show certificates…**. Approve the local Windows administrator prompt. If the window doesn’t open, the page names the cause and offers **Try again** where that helps. See [Check the Windows agent](agents/README.md#check-the-windows-agent). The read-only report lists local certificates, service references and inspection coverage even without a console address. Opening or closing it sends nothing to VERNIMP. **Open VERNIMP** remains available separately.

### Request renewal or adoption of an installed certificate

1. Ask a console administrator to open the computer under **Systems** and choose **More → Inspect now**. Wait for the inspection to finish and the next successful Windows check-in. The installed tray, service, worker scripts and console must support tracked proposals. [Windows request destinations](#windows-request-destinations) must allow local administrator suggestions. Older components still support their previous request options.
2. Open *Certificates → Show certificates…* in the tray and select the certificate. Choose **Request a new certificate…**. Under **Service**, choose the service and its exact location. Only a certificate with one such service has it chosen already. Under **Purpose**, choose **Renewal** or **Adoption**. The line beside the buttons names what is still missing. Check the computer, service, certificate and full SHA-256 under **Review the request**. **Review in the tray…** closes the report without sending a request.
3. Match the purpose and short reference in **Requests**. Choose **Cancel** to discard or **Send request** to submit. The agent sends the service type, purpose and a digest tied to the enrollment, inspection, leaf and place, along with a random tracking tag. It sends no note, location text, key or certificate file. No separate message is needed. The page **Requests** lists it with its time and state. **Unknown** can mean a lost reply. Wait for a check-in and ask the administrator before sending again.
4. In the console, open **Approvals → Requests → From enrolled computers → Review…**. Compare the purpose, service location, full SHA-256 and inspection time. These come from a suggestion matched to this computer's inventory. Confirm the requester and check the live service separately. **Outdated inspection** shows the original observation. **Selection unavailable** means the original match cannot be reconstructed. Inspect the host again and request a fresh selection if needed. Decline the previous request first. Approval only closes the request and opens the usual choices. Renewal, adoption, issuance and installation still require their own checks and approvals.

The picker excludes shared or ambiguous references, missing leaves, unsupported services and incomplete scans. LDAPS needs a local TLS observation, even with partial coverage. A store candidate alone is insufficient. When a request is pending, the report remains available and hides the request controls. Check **Requests** in the tray and wait for a decision and the next check-in before reopening the report. In a narrow window, scroll the preview to check the full service location and SHA-256 before continuing.

Finish within five minutes of opening the inspection. The tray needs an offer from the last minute. The server requires the latest inspection to be at most 24 hours old. A newer inspection replaces the offer even if the same certificate remains installed. If a submission is refused, check the pending request, host policy, agent versions and inspection. Refresh the inventory, wait for the next poll and select again. There is no automatic retry or fallback to a generic or browser request. Closing the review discards it. Only the short reference and purpose remain with the running tray's tracked attempts.

## Change Windows service roles

Open the computer under **Systems** and expand **The agent on this computer → Services the agent may change**. On a delivering Windows service agent with worker 1.1.35 or later, choose **Edit service roles**, select the services and choose **Review changes…**. The first save replaces the local service list for this host. Leave only LDAPS selected to grant just that service. Review every listed role before saving. A selection with no roles blocks changes to services. Store-only delivery stays separate.

The host must be active. Wait for writes to finish. A global administrator saves the selection. On a production host this needs a single-use approval that names the host and every role the change adds, **Restart SQL Server** included. It covers exactly those roles. An approval for other roles, or one given for enabling delivery, does not cover them. The first save names every selected role, also the ones that the local settings already allowed. Changing roles does not grant pairing or delivery approvals. Previously approved work may run at the next contact. Switching to inspect only stops deliveries and keeps the selected roles.

When removing roles, check the list of affected bindings in **Review changes**. It reflects the host page when you opened it. Reload before editing if another administrator changed bindings. A removed role can block a future renewal delivery or rollback, including a rollback of an LDAPS change completed earlier. Restore the required role and wait for confirmation before retrying.

Switch to **Inspect only** before downgrading an agent. If an agent already reported a local block, a poll from an older agent cannot clear it. A block never reported to the server is unknown to older agents. Before reverting the server, switch managed agents to inspection mode. A server without role management sends no role list, so local permissions apply again. Check them before enabling delivery.

For SSTP with an IIS wildcard or RD Web Access, select IIS too. For RD Redirector, also select RDP listener. The server and the agent check both roles. **IIS Management Service**, **Report server**, **SQL Server**, **Web Application Proxy** and **Restart SQL Server** appear for agents with worker 1.1.41 or later, **AD FS** for 1.1.43 or later, **Network Policy Server** for 1.1.46 or later, **Exchange** for 1.1.48 or later. **Exchange** lets the agent bring a certificate in sight of Exchange, give NETWORK SERVICE lasting read access to the key and hide the old one. It does not change the settings of Exchange. **AD FS** lets the agent on the primary server change every server of the farm that a binding names. Only this selection can allow them: local consent on the computer does not. Without **Restart SQL Server** the agent changes the certificate selection and leaves the restart to you. If a delivery to one of these services is held, run `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Status-Worker.ps1"` on the host in an elevated console. It shows the reason and both states. Correct the cause, then restart the agent service or deliver again. See [When a change is unfinished or held](agents/README.md#when-a-change-is-unfinished-or-held). See [Services with their own certificate selection](agents/README.md#services-with-their-own-certificate-selection). **HTTP.sys application** appears for agents with worker 1.1.40 or later and covers registrations of applications other than the Windows roles in this list. See [Another application on HTTP.sys](agents/README.md#another-application-on-httpsys). If a delivery to one reports `binding_http_sys_app_unsettled` or `binding_http_sys_extended_changed`, compare and repair the registrations of the port on the host. Then read the binding again, or have the host administrator run `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Clear-WorkerHold.ps1" -HttpSysApp` in an elevated console. Until then the agent writes nothing on that port, a queued agent update waits and an agent release before 1.1.40 is refused. Scheduled tasks cannot receive role changes from the console.

**Check for Exchange before approving a Windows delivery.** Even when the agent may change only IIS, Exchange can pick up a certificate for the computer’s name as soon as it is imported, including at every renewal. The review also warns when a mail service already uses an earlier version of the certificate, whatever the name of the computer: Exchange takes the new one by the same names, and a connector that names its certificate by the same issuer and subject. An earlier version with a name that the new one lacks does not count. Where the same certificate also goes to Mail services of Exchange on that computer, VERNIMP manages the change there and the review does not warn. The delivery review and standing approval show which mail services might switch. If the inspection is missing or out of date, choose **Inspect now**. Exchange makes the choice. [Deliver to Exchange explicitly, use different names or accept a possible switch](agents/README.md#a-certificate-for-another-service-on-the-same-computer).

If delivery is blocked locally or the Windows agent no longer reports roles, the saved selection remains visible and will apply again when the agent accepts it. Until then, **Edit service roles** offers only the saved services: uncheck those that must not come back, one or all of them. This leaves local restrictions intact.

Refresh the host after it contacts VERNIMP. **Agent confirmed** shows the last reported selection. A pending change has no confirmation yet. A local block set with worker 1.1.35 or later takes precedence. Older workers removed the permission without recording a refusal. Before the first console assignment on an upgraded host, check with its administrator whether that permission was withdrawn. The first save can grant a previously unavailable role. To keep the restriction, have the local administrator apply `-ReadOnly` with the updated service installer before assigning roles. An older Windows service needs an agent update. A scheduled task does not accept a console role policy. For a controller already serving a certificate, return to **Check LDAPS setup…** after LDAPS is confirmed. First activation on an empty listener still requires local consent.

Choose **More → Inspect now**. When the inspection finishes, expand **The agent on this computer → Certificates and services found on it**. For a service with a matching installed certificate, choose **Manage with VERNIMP**. Otherwise, follow the action shown beside the service.

- **Review** followed by a name opens a possible match. Check the exact service and certificate. A shared certificate can appear in more than one place. To add a place instead, expand **Set up another place…**.
- **Set up delivery…** lets you add the place to an existing group. If several groups are available, choose one.
- **Set up this computer** starts with this connection when no group can take the service.

Only a separate live check verifies what clients receive.

## Manage an installed certificate with VERNIMP

1. Open **Systems**, choose the enrolled computer and run **More → Inspect now**. After the job finishes, expand **The agent on this computer → Certificates and services found on it** and choose **Manage with VERNIMP** beside an installed certificate or a service that uses it. **Add a certificate** opens for this computer, with the place already chosen when the inspection names it exactly. Choose the names and the certificate authority there, review and start.
2. To see first what else uses the certificate, choose **See dependencies** beside it. Viewers and operators can do that too. This review needs an inspection, so it is available after enrollment, outside the setup guide. The steps below describe this review.
3. Check the host, time and full SHA-256. A saved link identifies one inspection. If the inventory has changed, select the certificate again. A failed or incomplete job cannot start setup from this review.
4. Review each reported location, including shared registrations. The same fingerprint can appear on several services. A binding read and a service reference can describe the same use. A Linux unit needs a matching public certificate path and fingerprint from the same inspection. Confirm Tomcat aliases independently. Check incomplete sources and unidentified references on the host. A missing reference never proves that removal is safe.
5. Check **Managed certificates** for current and earlier versions of visible, unarchived records. **Affected places** lists their destinations, including those on paused systems. It also shows local places with matching inspection selectors or saved endpoint fingerprints, even when paired with a different certificate. After a rollback, **Observed after rollback** requires a successful check of the same binding, host, port and TLS name at or after the configuration read-back. **Historical check** shows earlier use only. Use **Check live** separately to confirm the served certificate and check trust.
6. Under **Open services**, select one or more services. Two sites can use the same certificate. Check each site, address and port, especially for shared registrations. Services with an existing binding show **Already managed**, even if the binding pairs another certificate. Review the pairing under **Affected places**. A local block, an unknown destination, an unsupported service or an NTDS candidate alone cannot identify an available destination.
7. If the computer has no groups yet, choose **Set up this computer…**. Otherwise, choose an existing group or **New group…** under **Add the places to**. For a new group, check the computer, enter a unique name and choose **Add system**. Then choose one certificate for the selected services.
   - **Known fingerprint** identifies a visible version by SHA-256. Reuse an eligible record to keep its issuer and renewal plan. An earlier version can match while the current version differs. Pairing targets the record. Check the version before delivery. The selection shows the names, schedule and any reported gap in standing approval.
   - **Unknown fingerprint** means no visible, unarchived version matches. The host’s issuer text cannot identify a CA account. Choose an existing replacement, **Compare issuers for a replacement…** or **Create a manual CSR…**. The installed certificate and key stay on the host during setup.
   - Choose **Compare issuers…** to see each profile’s environment, name checks and renewal method. Check the AD CS template and its renewal period, or the VERNIMP CA’s activation and name policy. For ACME, verify DNS proof at every renewal. The form suggests the closest configured zones when every name has one unambiguous provider and this would not raise a lab or staging CA to production. Check delegation and select providers yourself for unresolved names. Existing CA validation requires explicit confirmation and can expire.
   - Choose **Review…** beside the intended issuer. Check the proposed names against every service, add omitted names and check the template, key, environment and renewal timing. Profile hints use the inspection. The server and CA enforce policy. Cancel and compare again if the profile changed. For a manual CSR, check the lead time for preparing the next request. You arrange signing and return the signed chain each time.
8. Choose **Review next service…** and check the proposed fields against the actual service and client address. Complete missing fields and review the normal pairing approval. Each saved binding authorizes that consumer to receive the private key. The checklist refreshes after each save. **Cancel** returns without marking the service complete. Repeat for the remaining selections. If an inspection or binding changed, reload and review the current list. After an unknown outcome, check the records and History before retrying.
9. **Open certificate** leads to the schedule, issuance or manual CSR exchange. Check all destinations before issuing because an order can start delivery. Review **Unattended renewal** where applicable and verify that any required standing approval names the intended bindings. Choose **Open the saved place** to review the last pairing once it appears on the system. After delivery use **Check live** and review the fingerprint and trust separately.
10. Leaving this view or reloading the browser clears unsaved selections. Saved definitions and bindings remain. **Other setup options** leaves the checklist for manual setup, including file or store copies that do not switch a service.

Opening the review only reads saved information. It does not retrieve the installed private key, import a certificate, order a replacement, change a service or grant approval. Host mode, service permissions, issuer policy, production approvals and binding checks still apply. If dependencies cannot be loaded, refresh the review before proceeding.

## Windows request destinations

An explicit host choice takes precedence over its group. The group takes precedence over the system default. Pausing certificate requests suspends all three settings. Resuming restores the saved choices.

1. **Windows tray suggestions** starts on for new installations: local Windows administrators can suggest a destination in the tray. On upgrade, an audited choice of the system default, a host override, a group membership or even an empty destination group preserves the previous default. To change the default, open **Settings → Users → Requests and computer enrollment** as a global administrator, set **Windows tray suggestions** and confirm.
2. To set a default for several computers, go to **Windows computer groups** on the same page. Choose **Add group…**, enter a unique name, choose who selects the destination and select the computers. Choose **Review group…** and compare the enrollment IDs and individual exceptions. Even in the same environment, two computers can have the same hostname. Confirm your identity and choose **Save group**. Groups are configured after setup and have no connection to user teams.
3. To make an exception, open **Systems**, choose an active Windows computer and expand **The agent on this computer → Technical details**. Under **This host**, expand **Certificate requests**. Choose **Console administrator chooses** or **Local Windows administrator can suggest a destination**. To remove an exception, choose **Use group default** or **Use system default**. Check the displayed default, choose **Review setting…**, confirm your identity and choose **Save setting**.
4. At the next successful check-in, a compatible tray lists the services the latest inspection could read, marked **found here**, then the Windows certificate store, then **An administrator decides**. Nothing is chosen in advance, and **Send request** stays unavailable until the person chooses. If no destination or no service is listed, the tray says why and what helps. Use **Inspect now** to refresh that list. A stale selection can be refused, so check the current setting and inspection before trying again. A Windows browser code always leaves the destination to the console administrator. Linux scope and signed-in console permissions are unchanged.

Only active Windows hosts that have checked in and whose enrollment is still valid can join. The server checks again when you save. After a restore, review and reinstate a suspended host before adding it. If a member becomes suspended, revoked or expired, it stays listed as **Inactive** so you can remove it. Expand a group's host list and follow the hostname link to review that enrollment.

Choose **Edit…** to rename a group, change its default or update membership. A host can belong to one group. Delete a group only after removing all members. Membership follows the enrollment ID. A new enrollment with the same hostname starts without a group.

To move an active member, enable certificate requests and make sure both groups exist. Under **Settings → Users → Windows computer groups**, expand the current group's host count. Check the enrollment ID and choose **Move computer…** beside that computer. Select **New group** and choose **Review move…**. Compare **Before** and **After** for new tray requests. An individual setting stays in effect even if the group defaults differ. Confirm your identity and choose **Move computer**. The server changes membership in one transaction without falling back to the system default. Other members stay in place.

If the selection is stale, refresh the page and review the current membership and settings again. If the result is uncertain, check both groups and the host's `access.configure` audit event (`moveWindowsHost`, source and destination IDs, revision) before retrying. To undo a move, review and confirm a move back to the original group while it still exists.

Changing the setting leaves pending requests, service roles and delivery permissions intact. To withdraw suggestions everywhere, turn the system default off and reset all group and host exceptions that allow suggestions. Changes appear in the audit log as `access.configure`. Migration 0082 creates no groups or memberships. Migration 0094 turns the old, off default on only if there is no audited change to the system default (`access.configure` for `access_policy` / `windowsDestinations`), every host inherits the default and belongs to no destination group, and no destination group exists (even an empty one). Otherwise the setting and its revision stay as they were. The migration changes no host or group settings, delivery permissions or waiting requests, and writes no audit event. If you kept the old default off without changing it or setting up any exceptions or groups, turn it off again after the update to keep that behavior. For a downgrade across migration 0094, 0082 or 0080, restore the matching pre-upgrade backup and keys.

## A host needs a certificate

In the Windows tray, **Requests** lists up to eight of your direct submissions in this Windows sign-in. Select one to see the decision, what it is for and the next step. **Waiting for approval** awaits review. For **Approved**, plan issuance and delivery separately. For **Declined**, explain the decision before asking for a new request. A new tracked submission conflicts with any pending request on this host, even for the same destination.

**Sent** means that VERNIMP received the request and its state is not known here yet. The tray checks it at each contact. For **Sent**, **Decision unknown** or **The result is unknown**, wait for another successful check-in. If **Sent** stays, the server knows no such request or reports a state that this agent doesn't know. The agent reads back the individual decision even when new requests are paused. It never resends automatically. A missing match, an older server or a stale connection can leave the result unknown. Compare the host, time and destination against **Approvals → Requests → From enrolled computers** and the submission and decision records in **Audit** before asking for another send. **Latest request**, shown while the list is empty, may refer to a browser request or an earlier attempt.

Closing the window retains history. After a failed read the tray retries on refresh and merges recovered receipts with local sends by tag. A change of host or worker server resets the list. Temporary loss of contact preserves receipts and clears decisions. After a tray restart, a compatible service restores accepted and uncertain tracked sends from the same Windows account, logon, session and administrator membership, even if the service was restarted or updated in between. Wait for a successful check-in. Recovered proposals show the purpose and service type without the original short reference. Progress comes from a separate read. Recovery never sends a request.

The service keeps up to eight receipts for each of the 32 sign-ins with the most recent submissions and drops a sign-in 30 days after its last one. It saves them in `%ProgramData%\VERNIMP-Worker\agent-request-history.json`, readable only by SYSTEM and administrators, so they survive a service restart or agent update. During a save, `agent-request-history.json.tmp` can appear beside it. The service never restores receipts from that file. It removes an interrupted save at startup and before the next save. Uninstall removes both history files. `request_history_cleanup_failed` in `agent-install.log` means the service could not remove the temporary file at startup. Check the protected directory and file permissions and whether another process has the file open. Do not rename the temporary file to recover receipts or delete files by pattern. Signing out of Windows, restarting the computer, uninstalling the agent or enrolling with another server or under another name ends the history. A large change to the Windows clock can also end it. If the file cannot be read, the service starts with an empty history, records `request_history_unreadable` in `agent-install.log` and replaces the file at the next submission. `request_history_write_failed` means the request was handled but its receipt will not survive a service restart until a later submission is saved. A running tray can still resume checks using its own entries. If the list is empty or the service is older, check **Approvals → Requests → From enrolled computers** in the console. The service polls up to eight recent tags across sessions. A displaced entry can show **Unknown**. Roll back the service and its embedded payload together. Older trays may show **Unknown** for newer progress values. See [Follow a request](#follow-a-request) before reverting the server.

The agent writes its protected files through a temporary file named `.agent-update-` followed by a decimal number from 0 to 4294967295 without leading zeros, in the same directory, and renames it into place. If the process stops between the two, the temporary file stays. When the service starts, it first validates `%ProgramData%\VERNIMP-Worker`. An invalid state tree, such as an unexpected directory or link in it, still stops the start, and then nothing is cleaned up and no cleanup event is written. Only after the tree passed validation does the service remove such files from that directory, matched by that exact name. It does this only if it gets the install lock on its first try; if an update, the watchdog or setup holds it, the service does not wait, records `update_temp_cleanup_deferred` in `agent-install.log` and tries again at its next start. A file that any other process has open, even only for reading, is left in place. `update_temp_cleanup_failed` means at least one such file was left or the directory could not be listed. The service starts in both cases. Check whether another process has the file open. Do not delete files by pattern.

On Windows, run this in an elevated console to check local enrollment, mode, IIS write holds and unfinished changes:

```powershell
powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Status-Worker.ps1"
```

The agent fetches no update of itself while a certificate change on the computer is unfinished. If the last inspection could not read a service, the page of the computer names it with the reason under **Agent updates**, because an unfinished change can be why. **Inspect now** brings that up to date. The script above shows every unfinished change and how to release it, also an import or a change that no inspection names. A queued update always says on the page what it waits for. If the agent has not reported that it can be updated from the console, run the current setup on the computer first.

The agent service writes its scripts for administrators into `agent-code` at every start, always in its own version. An update from the console refreshes them too. It also refreshes the copies that setup left in `C:\ProgramData\VERNIMP-Worker`. `setup_scripts_refresh_failed` in `agent-install.log` means that these copies may be old: use the ones in `agent-code`. If a script is missing in `agent-code`, see [A script of the agent is missing](agents/README.md#a-script-of-the-agent-is-missing).
If the `VERNIMPAgent` service is installed, even when stopped, the script accepts its protected `agent-code` directory after checking the directory and its files. It refuses that directory without the service, refuses nested directories and stops if it cannot determine whether the service is installed.

1. Check **Systems → Agents** for an active enrollment and a recent poll. **Inspect now** refreshes Windows service detection. An absent service is excluded. On a domain controller, look for LDAPS. For a key and certificate without a service change, choose **Windows Certificate Store**.
2. On Windows, choose *Requests → Request a certificate…* in the tray. On Linux, run `sudo vernimp-agent request --submit`. Both use the enrolled computer's identity. The console administrator chooses unless the requester suggests an available destination for review. No browser, sign-in or code is needed. For the browser flow, follow [Request a certificate from the host](agents/README.md#request-a-certificate-from-the-host). Never ask someone to send you a code.
3. Open **Approvals → Requests → From enrolled computers → Review…**. Check the computer and intended use. Verify who asked separately. **Approve and continue** opens setup. It issues no certificate by itself. If the sender did not receive confirmation, check this list before asking them to try again. Review a different pending request for the same host before submitting another. Turning off **Settings → Server settings → Certificate requests** stops new requests and code offers. Administrators can review and decline pending requests while it is off. Approval requires requests to be enabled.
4. Choose or create the certificate and pair it. Check the host and every binding on it before **Allow delivery…**: it can deliver a version that is already waiting at once. Follow production approval prompts. Confirm **Bound** for a store import or check the actual service and its live probe. Store imports keep earlier certificates and have no automatic reversal.
5. To stop automatic delivery, use **More → Pause deliveries** on the system. To undo setup, [review what removal will delete](consumers/README.md#rename-remove-or-pause-a-consumer). Removing a whole computer also revokes the agent’s access. Find attempts retired before a write in **Activity → Deliveries → Retired deliveries**.
6. If a stopped delivery belongs to a binding you no longer want, remove the binding instead of retrying. For an LDAPS certificate missing the exact domain controller name, choose **Review LDAPS place** on the delivery, then **Remove place…**. This stops future delivery through that binding and leaves the service and its installed certificate in place. If the binding is already gone, use **Retire delivery…** when offered. See [When Retry is the wrong answer](consumers/README.md#when-retry-is-the-wrong-answer).

## A guided setup stopped or waits

Open **Certificates → Add a certificate…**. **Not finished** lists each run with its state. Choose **Continue** to see its steps.

- **Waits for approval**: an administrator opens the same page. After one minute the alert **Setup waits for an approval** names the person, the system and the certificate and goes out through the notification channels, and **Approvals** lists the setup under **Needs you**. Both end when the setup goes on. The page shows the same review as the one the author saw: names, authority, owner, every place and the exact approvals. The administrator confirms it there. The run then goes on within a minute, also without an open browser.
- **The plan was changed. Review it again.**: somebody changed the plan after this page was opened. Nothing was approved or started. Read the new review and confirm that one. The same applies to a plan that two people edit: the later save is refused and the page shows the saved plan.
- **Several DNS providers cover the zone**: VERNIMP takes one that the certificate needs for another name anyway, else the one that last issued for the zone, else the one that passed its last test. The review names it. Only if none of this decides does the page ask you to choose, once for each zone. Your choice is never replaced. If two choices cannot be in one certificate, because both providers list the same zone, the name says so and you change one of them.
- **This name is refused for the team**: the message under the name says so at once. An administrator allows it under **Settings → Teams → Edit…**, in **Which names may this team use?** A team without names cannot get a certificate. If that is intended, the form asks you to say so.
- **Not finished** at a place: a certificate is planned there, but no delivery was confirmed yet. **Continue** leads to the setup that stopped. A place counts as delivered only after a confirmed delivery to it.
- **The approval ended before it was used**: it was rejected, revoked or expired. The step says which. Confirm the review again.
- **The first delivery is on hold**: someone chose to start the first delivery by hand. Start it from the step. The run never lifts the hold by itself.
- **Delivery is paused**: open the consumer or certificate from the step and resume it there. The run then goes on by itself.
- **The certificate is not valid any more**: the step shows why its renewal stopped and the action for it. The run never orders a replacement by itself.
- **Something this setup uses was removed**: a run never restores a certificate, connection or place that someone removed. Choose **Start again** for a new plan, or **Stop following this**.
- **This place has other settings in VERNIMP** or **already delivers a certificate**: the review names the existing delivery and links to it. Change it there, or leave the place out. A run never takes over a delivery with other settings.
- **Another setup is securing this place**: open that one and go on with it.
- **The person who started it may no longer do this step**: the run uses the rights its author has now. An administrator opens the page and chooses **Continue**, or restores the access.
- **… is gone** or **… needs attention** on a finished setup: something it set up was removed or no longer checks out. The heading says what is true now. **Finished on** is only history.
- **Stopped** for any other reason: the step shows the cause and one action. Nothing is ordered twice.

**Stop following this** and **Discard** delete only the record of the run. Certificates, consumers, bindings, approvals and jobs stay and are managed on their own pages. **History** records every change of a plan, the start with its names and places, each created object and the end. What the scheduler did for the author is marked **By the scheduler**.

## Keep credentials in a secret store

A credential of a DNS provider or a system can stay in OpenBao or HashiCorp Vault. VERNIMP then keeps only where it is, and reads it at every use. Typed credentials go on working as before, and you can mix both. The person who runs the store prepares a read-only access first: [Prepare OpenBao or HashiCorp Vault](SECRET-STORES.md).

1. In the form that asks for the credential, open **Use a secret store** below the field. This is the case for a new DNS provider or system, for **Replace credential…**, and for a changed address or device.
2. Choose the store. If there is none yet, **Add a secret store…** opens its form in the same place. What you typed stays. Saving a store signs in once.
3. Enter the mount and the path, and choose **Test access**. VERNIMP names the fields of the secret, never a value. Check which field belongs to which part of the credential, and save.

Only administrators see and change secret stores, and only they point a credential to one. All stores are under **Settings → Secret stores**, with what each one is read for. A store belongs to one tenant. Its address has to be in the [device networks](#manage-device-addresses) of the tenant. A store on the VERNIMP server itself (a loopback address) is not possible.

If a credential cannot be read, nothing is sent to the system or the DNS provider. The order or the delivery tries again by itself with growing waits, and stops for a decision like after any other failure.

| Message | What to do |
| --- | --- |
| The store did not answer, or is sealed or in maintenance | Start or unseal the store. Check the firewall between VERNIMP and the store. |
| The certificate of the store is not trusted | Correct the address or the CA certificate of the store in **Settings → Secret stores**. |
| The store leads to an address this server may not contact | Add the address to the device networks, or correct the address of the store. |
| The address does not answer like OpenBao or Vault | Enter the address of the API, without a path. |
| The store refused the sign-in | The secret ID has ended or was withdrawn, or the role ID is wrong. Ask for a new secret ID and enter it under **Change…**. What waits goes on at once. Until then VERNIMP itself signs in only every 20 minutes. |
| The store refuses the sign-in without checking it | After several wrong sign-ins the store locks the role for about 15 minutes. Wait or have it [unlocked](SECRET-STORES.md#if-the-store-locks-the-role), then choose **Test…** in **Settings → Secret stores**. If it stays, check the namespace. |
| The store does not let VERNIMP read the path | Add `read` for the path to the policy of the AppRole. |
| No secret at this path, or it was deleted | Create or restore it in the store, or choose another path with **Replace credential…**. |
| The secret does not have the field, or it is empty | Add the field in the store, or choose another field with **Replace credential…**. |
| The field contains a colon | The system separates user and password with a colon. Use another value. |

**A new value in the store** counts from the next use, without a step in VERNIMP. If a system refused the old value first, VERNIMP looks every five minutes for a newer version and goes on with it. It also continues the deliveries that stopped because of the refusal, under the rules of **Retry delivery**: only the latest delivery, with its approval and in the maintenance window. An order that stopped because its DNS provider refused the old value goes on as well, once for each new value, under the rules of **Retry issuing**. If the certificate is paused, its order goes on when you resume it. **History** then shows **Order tried again with the changed DNS credential** at the certificate. What has an unknown outcome or stopped for another reason waits for you, and so does an order of an archived certificate or one that was ordered again since.

**Back to a typed credential**: choose **Replace credential…**, set **Secret store** to **None, I enter it here** and enter the value. A store that is still read for something cannot be deleted. VERNIMP names what uses it.

**Backup and restore**: a backup holds the address, the role ID, the encrypted secret ID and the places, not the values. After a restore VERNIMP reads the values that the store has then.

History records who added, changed, tested or deleted a store and who pointed a credential to one. It never holds a value.

## Check a device connection and resume stopped deliveries

1. **Add connection** and the setup guide sign in to a new device right after saving it. For an existing device, choose **More → Test connection…** on its row or open its connection panel. The read uses the saved token, TLS trust and address policy. It records the device identity on first contact. Even in production this read requires no approval. It cannot prove write access or which certificate a listener serves.
2. A failed test leaves the connection saved. If the device rejects the credential, further contact stops, and the alert, the delivery and the connection show the same two buttons. **Replace credential…** stores the new credential and checks it once. Production replacement requires a separate single-use approval. **Test the stored credential again…** checks the stored one once, for when the device refused it for another reason that is solved now. If the check fails, nothing is delivered.
3. Both dialogs list the deliveries that the rejected credential stopped, with their destinations. After a successful check they continue, the oldest first. Clear **Continue the stopped deliveries after a successful check** if they should wait. A delivery that needs an approval, or whose destinations changed since you opened the dialog, stays stopped. The connection then shows how many wait: choose **Resume them…**, or open one and choose **Retry delivery…**. A delivery continues its original job with read-back before repeating a failed step. It never orders another certificate. The server continues one by itself only when the credential changed in a [secret store](#keep-credentials-in-a-secret-store). A credential that was replaced or tested through the API leaves them stopped.
4. If the connection, job or bindings have changed, reload the consumer and review the current delivery. Paused, archived, rolled back, superseded and earlier versions are outside this shortcut. Check the delivery and the live endpoint on the consumer. History records the connection test, the credential replacement and each confirmed recovery separately. To undo a credential change, replace the current token with a valid one under the same approval rules.

## Correct a management address or move a consumer

As a global administrator, open the system in **Systems**. To change only the name, choose **More → Rename…**. For a device connection, open **How VERNIMP reaches it → More** and choose the action that fits.

- **Change port…** for the same identified device on a different management port. Enter the port and its API token. VERNIMP checks the listener against the existing trust settings and device identity before changing the port and token together. All bindings and saved check addresses stay the same. Checks that follow the management address use the new port on the next delivery. The normal production credential approval applies. To undo, use the same action with the original port and its token.
- **Change address or device…** if an identified device moved or was replaced. Follow [A device was exchanged or got a new address](#a-device-was-exchanged-or-got-a-new-address).
- **Change address…** if the connection has never identified its device. Check the new address, compare the certificate fingerprint with the device or enter new trust manually, and enter a fresh token. Changing the address again clears trust and the token. **Save new connection** keeps the original connection and its credentials in place. For a shared connection, choose one system at a time.

1. To use an existing connection, choose **Move to another connection…**.
2. Under **New connection**, select a connection of the same type and environment. For an enrolled agent, check **Systems → Agents** for an active destination on the same platform. The console manages its own address separately. For a team consumer, review **Settings → Teams → Target connection access** and grant access to the new connection before moving. A consumer without a team uses a connection without team grants.
3. For an unused system, choose **Move system**. Only its connection changes. You can move it back while it remains unused. Bindings, delivery history (including retired attempts), open work, approvals, discovery claims and preauthorized request rules keep the original system on its connection. In that case, enter a **Replacement system name** and choose **Create replacement**. The replacement starts paused. Review each service, add its binding and obtain any required approvals. Check delivery before resuming scheduling.

The original schedule continues until you pause it. Check queued work separately. Keep the original target and bindings available for rollback. Neither saving a connection nor moving a consumer installs a certificate.

## A device or cluster has a new CA

If a connection trusts a CA certificate and the system gets a certificate from another CA, every delivery through that connection stops before a credential is sent. As a global administrator, open the system under **Systems** and expand **How VERNIMP reaches it**. Choose **More → CA certificate…** or **More → Pinned keys…**, then **Replace CA certificate…**. VERNIMP shows the current and the new certificate with their fingerprints and tests the connection with the new one before it saves it. If the test fails, nothing changes. Then retry the stopped deliveries as described above. See [Replace the CA certificate of a connection](consumers/README.md#replace-the-ca-certificate-of-a-connection).

## A device was exchanged or got a new address

When a different device answers at the address of a connection, VERNIMP writes nothing, raises an alert and the page of the system says so. The system can keep its places, names, certificates and history. A global administrator connects the new device in its place:

1. On the page of the system, choose **This is the replacement…**. If the new device has another address, choose **How VERNIMP reaches it → More → Change address or device…** instead and enter it.
2. Compare the certificate fingerprint with the one the new device shows on its certificate page or its local console. A serial number proves nothing, because a unit in between can repeat it. Enter a token of the new device, then choose **Check the device**. VERNIMP signs in, reads the device and changes nothing. It never sends the stored credential to it.
3. Review both devices side by side and the places that the new device does not have. Confirm with **Replace with …**. This needs a single-use approval in every environment. It names the connection, the new device, its key and every place. If another device or key answers in the meantime, or somebody else changed the connection, nothing is stored. Then choose **Check the device again…**.

Credential, identity, address and trust change in one step. For a connection with pinned keys, only the key that answered is trusted from then on. For a connection that trusts CA certificates, the dialog and the approval name each of them.

- **Deliveries.** The scheduler delivers the newest version to the new device within pauses and delivery windows, also a version that was issued to be delivered later. After that first delivery, **deliver later** waits for a person again. Open deliveries to the old device end. None of them can be retried or rolled back, so nothing that was stored from the old device is written to the new one.
- **Approvals.** Standing approvals stay valid, because they name the certificate and the places of this system. Unused single-use approvals for the connection, its consumers and bindings are revoked. Without a standing approval, the confirmation in production also covers the first delivery of each certificate to the places that do not wait for you. It has no end date, so a pause does not use it up.
- **Missing places** wait for you. Set the place up on the device, then choose **Deliver** on the page of the system, or remove the place. If the device is replaced once more and the next one has the place, VERNIMP delivers there by itself.
- **Places that you saved without delivery** keep waiting. Choose **Deliver** when ready.
- **Certificates that cannot be brought back.** An agreement to replace one counted for the old device only. If the new device holds such a certificate, its first delivery asks again.
- **Copies on the old device.** VERNIMP does not reach them any more. Versions that were delivered to the old device are not cleaned up automatically on the new one.
- **Tenants.** The new device is claimed for this tenant, and the claim of the old one stays.

If the old device is back at its address instead, for example after a wrong cable or address was corrected, open the stopped delivery and choose **Check again**. VERNIMP reads the identity first and delivers only to the recorded device.

If the recorded device itself answers at the new address, the dialog says **This is the same device at a new address**. Then only its address, credential and trust change. Deliveries, approvals and rollbacks stay, nothing is delivered again, and only production needs the approval.

To keep both devices in use, add the second connection under **Systems → More → Add a connection…**. Return to the original system and choose **How VERNIMP reaches it → More → Move to another connection…**. [Check whether the system can move or needs a replacement](#correct-a-management-address-or-move-a-consumer). If the wrong device answers because the address is wrong, correct the address in the original dialog.

## Correct DNS names on a managed certificate

Open the certificate and choose **More → Change certificate…** as a global administrator. See [Change a certificate](#change-a-certificate).

## Stop one delivery and keep its bindings

In **Deliveries**, open the delivery with the name of its certificate. Choose **Stop delivery…** if available. A global administrator can end a queued, failed or parked delivery before any write starts. The confirmation covers every binding in this attempt. All bindings and approvals stay in place. The service keeps its installed certificate. This job cannot run again, even after a restart. The next certificate version can still be delivered. To deliver the same version later, start a new delivery from the binding.

If work is already running, wait for the job to settle. If the result is uncertain, open the job, check the host and use the offered upload or activation check before deciding on recovery. Review **Roll back delivery** if the target changed. For a first setup, review the binding. **Stop delivery** never cancels a rollback or abandons a worker lease. When the original bindings are already gone, **Retire delivery…** remains available for an attempt that changed nothing.

If a later delivery replaced the stopped one, or it was rolled back, choose **Close delivery…**. This ends the job that still needs attention and records the reason. See [Close a delivery that was replaced or rolled back](consumers/README.md#close-a-delivery-that-was-replaced-or-rolled-back).

Look under **Activity → Deliveries → Retired deliveries** for the original plan, failure and job history. The delivery alert closes only if no other failure still needs attention. An earlier rollback warning or unverified restore can keep it open. If the console cannot confirm the response, reload the delivery to check the outcome before doing anything else.

If a previous delivery becomes current again, it uses the endpoints you last saved on the binding. A check of an old endpoint cannot verify a new one. Use **Check live** or wait for the next scheduled check.

## Correct verification endpoints

Open the system under **Systems** and choose at the place **… → Change the address to check…**. Enter up to eight hosts and ports. Leave the server name blank to use the host. **Save endpoints** changes future checks, including checks during retries and rollbacks. It leaves the service and its installed certificate alone. A binding with a new or changed endpoint counts as not verified until VERNIMP has checked it there. That check is due at once. Until then it raises no alert and rolls nothing back. Use **Check live** to check at once.

Only optional checks allow an empty list. A control connection needs an endpoint. The target supplies some endpoints, including LDAPS. Those cannot be edited here. Certificate stores and other read-back-only bindings have no live endpoint. If a job is working on the binding, wait for the job to finish and save again.

## How often live checks run

The server checks every binding that has an address and a delivery, however the last delivery ended. There is nothing to set.

| Last delivery | Next check |
| --- | --- |
| Succeeded, everything right | After 6 hours |
| Succeeded, but no answer, another certificate, or a chain or name problem | After 30 minutes |
| Failed, stopped, cancelled or taken back | After about 5 minutes, then after growing waits of up to about 5 hours |

At most four bindings are taken up per minute, and one at a time per connection. All addresses of a binding are checked together. **Check live** does not count towards this. With very many bindings or after a long downtime the waits are therefore longer. Work on a device goes first. A job that keeps waiting, for example for an agent that does not answer, holds the checks back for its first 6 hours, and after that only while the agent works on it. If one check cannot start because of an error, the others go on.

A check after a failed delivery only records what is served now: the wanted version, an earlier one, another certificate or no answer. The wanted version is that of the last delivery that got as far as a plan for the binding. If a newer one stopped before that, it is the version of the delivery before. A check never turns a failed delivery into a verified one, and it neither starts nor stops a retry. **Endpoint does not serve the certificate** closes when every address of the delivery serves the wanted version and the system had confirmed the selection. **Delivery failed** stays open until a delivery succeeds or you close it.

No checks run while the consumer or the certificate is paused, during an update hold or restore quarantine, and while the list of device networks for that environment is empty. The empty list does not stop checks of public addresses of a cloud service and of this console itself. Also not checked is a binding that was never delivered, that has only an imported certificate or whose only delivery was retired, and one that takes its address from the target before a delivery has read it. In all these cases the console keeps saying what is not known.

## Choose the key for a certificate

VERNIMP CAs, Windows CAs and ACME CAs support **RSA 3072**, **RSA 4096**, **ECDSA P-256** and **ECDSA P-384**. The same choices apply when you take over a certificate from Discovery, create a request to sign elsewhere or send your own request through the team portal. The issuing CA, template and receiving service must all accept the key. For an RSA signing request use public exponent 65537.

The **New certificate** form still starts with ECDSA P-256 when allowed. An API request without a key type uses RSA 3072. A managed team request uses the first key in its saved template, or RSA 3072 without a template. Editing a template leaves existing certificates on their saved version. Renewals keep the certificate’s key type. To change it, review a certificate change or replacement.

For a Windows CA, the key menu shows suggestions and the date of the last matching Active Directory report. You can still select any key allowed by the saved policy and the receiving places. If the template changed, read the directory again on the CA profile. Orders and renewals need no directory read. The Windows CA checks the request when the agent submits it. If the CA refuses it, check the reason on the job and compare the template name, algorithm and minimum key size with the CA settings.

Only managed ACME orders also accept RSA 2048 for compatibility with an existing service. The console keeps that choice for a certificate that already has it. Device enrollment follows the SCEP or EST profile.

**Before rolling back**, check for managed certificates from VERNIMP or Windows CAs that use RSA 4096 or ECDSA P-384, because the earlier release refuses orders and renewals for those key types.

The key menu disables types a selected place refuses and explains why. Both PacketFence places and the RouterOS SSTP server require RSA. For those places choose RSA 3072 or RSA 4096. A replacement involving several certificates lists incompatible places in the review. **Keep the key type of each certificate** creates a fresh key of that type for each one.

AWS Certificate Manager requires the same type and size of key when replacing an imported certificate. VERNIMP checks this at review when it knows the selected certificate from setup or a delivery read-back. If the key is unknown, check it in ACM before ordering. To use a different key type, import a new certificate and select it in the receiving service.

An older pairing that cannot use the key does not block a renewal with the same key type. This includes **Renew now**, a new order after expiry and an approved team renewal. Delivery can still succeed at other places. A place on hold stays on hold. If delivery fails at an incompatible place, check its delivery record and pair it with a suitable certificate.

## Delete an unused certificate template

In **Settings → Certificate authorities**, choose **Templates…** on the CA profile. If the row has a **More** button, it is there. An administrator can choose **Delete…** on an unused named template. Check the template and CA names before confirming. This deletes all versions of that template. The built-in CA defaults remain. If the template is assigned, use **Change template…** on each certificate first and reload the template list.

## A certificate is missing from a team binding

Check which team owns the consumer. The team binding dialog lists only certificates owned by that team. To add one, open **Certificates** and choose **More → Certificate without a system…** (or **New certificate…** if offered directly) for the same team. If that action is unavailable, ask an administrator to check your team access and the certificate sources granted to the team. Then return to **Systems**, open the system and choose **More → Add a certificate here…**.

## Monitor the certificate of an endpoint

Open **Discovery → Watched services**. An administrator adds, edits and removes endpoints, an operator can run a check.

- **Public addresses** need no entry. A **private address** must be in the scan allowlist. If it is missing, the form offers **Allow this address and save**, and the page of an endpoint offers **Allow this address…**. This adds one address to the scan allowlist, so scan jobs may check it too. In a tenant the address must also be in a network assigned to the tenant. Loopback, link-local and cloud metadata addresses are always refused, and in a tenant with assigned networks every address of this server too.
- **To stop all checks**, clear the scan allowlist under **Discovery → Networks and logs**. An empty list that was saved stops scans and every endpoint check, public addresses included. The same applies while the allowed networks wait for a review after the installation limits changed. The alert **Endpoint checks are stopped** and the page of the endpoint say which of the two it is. The checks continue at their next scheduled time after an administrator saved a list or restored the defaults. An installation that never saved a list checks public addresses.
- **Not checked** means that VERNIMP refused the call. The service was not asked, so nothing is known about it and it does not count as a failed check in a report. **Endpoint could not be reached** means that the call was made and failed.
- **Pausing** closes the open alerts of the endpoint. The next check after you resume it opens them again if the problem is still there.
- **Remove endpoint…** ends the checks, deletes the stored results and closes the alerts. The service itself is not changed. Closed alerts keep the name with **(removed)** and no link. While a check runs, the removal is refused: wait a moment and repeat it. If a certificate is linked to the endpoint, the certificate stays.

**After the upgrade**, endpoints with a public address that VERNIMP refused before are checked at their next scheduled time. Scan jobs still reach only the scan allowlist.

API: `DELETE /api/v1/discovery/monitored-endpoints/{id}`.

## Manage device addresses

Open **Settings → Device addresses** as a global administrator. One list shows every allowed address and network with its environment, its source (the installation or this console) and the saved connections, delivery checks and agents with an address inside it. A DNS name counts where it leads now. **Not reachable** appears only for a connection, check or agent whose name has no address or leads to one that is not listed or that is in a network for agents only, or that leads to this server itself (loopback) without the connection allowing it, and says which.

1. Check the environment with the device owner. Use Production for live services, Staging for trial runs with test issuers and Lab for isolated test machines. Choose **Add addresses…** and enter one item per line, up to 32: a private IPv4 or IPv6 address, a network such as `10.20.0.0/16` or `fd12:3456::/48`, or a range such as `10.20.0.10-40`. A range is saved as the networks that cover exactly it. Each environment holds up to 256 console entries, and a network counts as one. Host names, public addresses, loopback, link-local and shared addresses cannot be added here.
2. Choose **Review**. Nothing is saved yet. A line that needs a decision says why and offers a correction. For `10.20.7.4/16`, choose the network or the one address. When a network overlaps another environment, **Use the rest** enters the network without the overlap.
3. Read what the change affects: saved connections, checks and agents with an address inside it, smaller entries that a new network replaces, and names for which the server found no address. For those, it is unknown whether the change reaches them, so check them yourself. Networks larger than `/16` (IPv4) or `/48` (IPv6) show a warning. Any computer in such a network counts as a device of that environment, and an agent that asks to join from it is assigned to it.
4. Save. VERNIMP asks for your password or a sign-in at Microsoft if your [last confirmation](#confirming-an-approval) has ended. A change applies immediately to new checks, connections and agent access. It changes no Discovery, DNS or CA policy and grants no permission to issue or deliver certificates. A production delivery still needs its own approval.
5. If another administrator changes the list or its users, review again. If the save response was lost, check **Device addresses** and **History** before retrying. An identical confirmed retry of the latest change has no additional effect.
6. To correct the environment, choose **Move…**, choose the new environment and confirm. To change several entries at once, select up to 32 in one environment and choose **Move selected…** or **Remove selected…**. A network moves as a whole. To move only a part of it, remove and release it, then add the parts.
7. Only the entry moves. No credentials, connection profiles, approvals or agent identities move. A direct reference from a connection, check, agent or enrollment blocks the move. Update the old reference first. If a batch cannot move, none of it moves. Moving a removed entry activates it at the destination, and History records that separately.
8. For retired machines, use **Remove…**. This withdraws access. Existing connections may still be open. The entry appears under **Reserved addresses**, and no other environment can list any address in it. **Allow again…** restores it, **Move…** gives it to another environment and **Release…** ends the reservation. Revoke an agent that uses one of the addresses before you release them.

An address belongs to one environment. A network that overlaps an entry of another environment is refused, whether it is larger or smaller. There is no order of precedence. In the same environment, a larger network replaces the smaller console entries inside it.

An allowed network never opens protected destinations inside it. VERNIMP still resolves each name once, checks every answer, connects to that address only and refuses cloud metadata addresses. In a tenant, the list can only contain networks the provider assigned to the tenant for that environment.

Whole networks of the installation are changed under [Server settings](#change-server-settings) → **Device networks**. Preserve existing entries. After the service restarts with changed networks or private CA destinations, console entries are paused for review. Restoring a backup also pauses them. Acknowledging the restore does not reactivate them. Choose **Allow again…** only for entries still needed. Remove redundant entries if the installation already covers them.

Versions before network support read single addresses only. They stop at startup with `invalid saved device address` when the database holds a network. Before you install such a version over the current database, remove and release every network. Restoring the backup made before the update needs no preparation.

## The certificate of a new connection is not read

**Add a connection…** and **Add a certificate…** read the certificate as soon as the environment and the address are complete. If the address is not allowed there, the form says so. The server resolves the address and shows its current answers to a global administrator. No device request or credential is involved. If you picked the wrong environment for an IP, select the intended environment in this form. For a live NAS with two addresses in Staging, review both IPs and choose **Move all 2 addresses to Production…**. One confirmation moves them together. Addresses from different environments are grouped separately. To move only some addresses, or to allow a whole network, use **Settings → Device addresses**. The form checks the host again. The certificate is then read. Moving an IP alone does not save a connection or contact the NAS with a token. Select only IPs you have independently verified. Confirm the named change in the form. VERNIMP checks again and keeps the connection details, manual pins and CA certificates. A certificate that is not trusted still needs your confirmation. If the system does not answer, choose **Read again** once it does, or **Enter pins or CA manually**.

Ordinary refusal responses carry the reason and environment only. The audit records the address check and any change. The server checks every address again on save, including in manual trust mode. A save that actually sends a credential clears that field afterward.

| Reason (code) | Correct it |
| --- | --- |
| Name does not resolve (`device_name_unresolved`) | Check the spelling. The name must resolve on the VERNIMP server, not only on your computer; a multicast DNS name such as a `.local` name may not. Or enter the device's IP address. |
| No device addresses for the environment (`device_addresses_not_configured`) | Check the environment and select the verified private IPs in the form, or add their network in **Settings → Device addresses**. |
| Outside the device addresses (`device_address_outside_environment`) | Choose the correct environment or allow the missing private IPs there. |
| One address outside (`device_address_partly_outside`) | Every address of the name must be inside the list, including IPv6. Correct DNS or allow only the confirmed addresses. |
| Public address in the lab (`device_address_not_private`) | Lab devices must use private addresses. Use the private address or another environment. |
| Loopback (`device_address_loopback`) | Enter the device's own address. Only a lab connection may use loopback, and it needs both: **Allow a loopback address** on the connection and the loopback network under **Lab** in [Server settings](#change-server-settings). With the box ticked but the network missing, the refusal is `device_address_outside_environment` or `device_addresses_not_configured` for the lab. |
| Never contacted (`device_address_blocked`) | Link-local, multicast, shared (100.64.0.0/10) and platform addresses cannot be allowed by any list. Use the device's routable address. |

After a change to the device networks, read the certificate again. A changed environment, host or port discards the previous result. A save refused for one of these reasons can be sent again with the same Idempotency-Key once the cause is corrected; it is checked again, not answered from the refusal.

## An endpoint is refused for a host from an unassigned network

A host adopted from a network in no environment may use the worker channel from its one reviewed address. That does not let the server check endpoints there. Adding or changing such an endpoint is refused with `endpoint_not_allowed`, which names the address and the network setting. Nothing is written to the host.

1. Keep the binding without an endpoint where its kind allows that, for example the Windows Certificate Store. It ends at **Bound**.
2. If the endpoint must be checked live, a global administrator chooses **Allow this address…** beside the refused place in **Add a certificate…**. The setup then goes on with everything that was chosen. The review names the address even after a reload in the same tab. Discarding the draft leaves that address allowed. A whole network is added in **Settings → Device addresses** in the host's own environment. The list then decides for the host as well.
3. If the address belongs in another environment's list, the host is refused from it after the change. Enroll it again for that environment.

Do not widen a list beyond the addresses you reviewed.

## Findings for certificates in inventory

Open **Discovery → Managed certificates** to review the newest version of each active certificate. Entries with findings appear first. Each entry shows the name of the certificate with its DNS names below. To show the SHA-256 fingerprint, add it in **Columns** and choose **Apply**. Click the row, then **Open full page** to see the destinations. To find out what clients actually receive, check the service live.

## Plan a managed CA change

In **Settings → Certificate authorities**, open the VERNIMP root or subordinate CA and select **Plan CA change**. The plan reads stored evidence at `GET /api/v1/issuing-cas/{id}/change-plan`. It requires installation-wide read access. Only administrators outside MCP see archived entries. Each plan uses one database snapshot for CA generations, certificates, deliveries and probe results. Select **Refresh plan** to include changes or checks that finished while the plan was loading. The page holds its snapshot while you compare fingerprints.

1. **Resolve before switching** lists expired, revoked or soon-to-expire certificates and issues such as an old version still observed at a service. Inspect the CA chain for each generation. Review the earliest expiry across the signing certificate and its parents. The 30-day window is a planning aid and does not change renewal schedules. Keep each previous CA certificate and CRL published until its recorded deadline. Check publication failures and external mirrors on the CA page.
2. **Collect evidence** lists missing, stale or inconclusive results. **Review place** opens the exact service. Compare the configured selection with the live leaf and use **Check live** where available. Review rollback evidence separately. **Review endpoint** opens the monitor history and its probe action. The planning view flags binding checks or configuration read-backs older than 24 hours and monitor checks older than two configured intervals. A check before read-back or in the future cannot establish current use. A failed monitor attempt supersedes its earlier success.
3. **Schedule the change** with the CA, certificate and service owners. Compare SHA-256 fingerprints through a separate trusted channel. Distribute the replacement chain to each client population and test on representative clients before switching services. A server chain result, TLS name match or identical leaf cannot prove client trust. Administrators can open **Review CA renewal**. **Review certificate** opens the existing renewal and delivery controls. Their permissions, production approvals and audit rules still apply. Opening the plan issues nothing, uses no private keys, starts no probes and changes no trust stores or bindings.
4. **Review historical use** before retiring anything. Check previous versions and external installations. Keep the previous trust path available until owners confirm migration and rollback coverage. If a service fails after a separately approved change, review its existing rollback controls and check the served certificate again. Refreshing this page cannot reverse a change.

The plan joins managed CA profiles by ID and includes earlier signing generations. A descendant generation must contain the exact public CA certificate in its stored path. The signing record connects a leaf version to a generation. A configured profile alone leaves issuance unconfirmed. Binding rows reflect current pairings, including places without a live endpoint. Monitors appear through a certificate link or an exact leaf fingerprint on their latest successful check when that is also their latest attempt. Each binding endpoint and monitor counts separately. An empty plan cannot exclude other services, untracked imports, externally issued certificates or clients outside this inventory.

### Compare a client group's CA inventory offline

1. As an administrator, **Refresh plan** and expand **Compare client CA certificates offline**. Choose **Download CA plan**. The browser saves the displayed snapshot as `ca-plan.json` with profile IDs, generation numbers and status, ordered SHA-256 fingerprints, validity dates and snapshot time. It omits service and leaf records. Keep the unsigned file under your control. Match the profile ID under **Inspect CA chain** and check the fingerprints through a separate trusted channel.
2. Obtain a fresh export of **public CA certificates only** for one client group. Keep a record of the source and collection time. Save it as `client-cas.pem` in the same private local directory. Never include a private key. The inventory never enters the console. Use regular files in this directory, without paths or symbolic links. The plan limit is 1 MiB, 1,024 generations and 32 certificates per path. The inventory limit is 4 MiB and 1,024 PEM `CERTIFICATE` blocks including duplicates. Headers, other text, invalid certificates, leaves and key blocks invalidate the entire input.
3. From that directory, run `vernimpd compare-trust ca-plan.json client-cas.pem` with the local binary. It requires no server configuration, network access or elevated privileges. Compare each active and previous generation separately. Repeat with a separate inventory for each client group.

- **Root present in file** means the SHA-256 fingerprint of the complete DER certificate matches the planned self-signed root. Duplicate copies count once. The same subject or public key can belong to a different generation.
- **Root missing from file** means this exact root is absent from the supplied inventory. A matching intermediate alone cannot establish root presence. Check the export scope and the distribution process with that group's owner.
- **Unclear** means the path is incomplete, a fingerprint is unusable or repeated, the matching root cannot be confirmed as self-signed, or a CA's validity is uncertain at the snapshot time. Check **Inspect CA chain**, correct the evidence and download a fresh plan. An incomplete plan can omit dependencies even when individual roots match.

Exit status 0 means every listed path had a matching root and no flagged gaps. Status 1 means missing or unclear evidence, an incomplete plan, or a command or input error. Invalid files produce no partial report. This comparison checks file contents only. It cannot establish effective client trust, revocation status, alternative paths or successful TLS. It makes no changes to trust stores, approvals, deployments or verification status. Test the actual service on representative clients before switching. Remove local copies when no longer needed.

## Review service trust

Open **Reports → Service trust** (`#reports/trust`). This read-only view uses stored results. It starts no probes and installs no roots. Team users can open the direct link for their accessible delivery data. Global readers also see monitored endpoints. The same service can have separate delivery and monitoring checks with different times and root sets.

1. Find the service by address and TLS name. Check the timestamp and confirm that the delivery plan still names the intended endpoint. The totals count chain checks only. **Trusted** describes the VERNIMP server's result at that time. A browser, app or other machine can use different roots. Confirm its trust separately on that client.
2. Compare **Observed issuer** with **Configured CA**. The first is the issuer name in the served leaf. For deliveries VERNIMP resolves it by exact fingerprint against public versions of that certificate. An unknown leaf keeps its issuer unknown, even when a CA profile is configured. A monitored endpoint reports the observed issuer directly. Root sets are the inputs to the check and do not identify which anchor completed the chain.
3. Check **Served expiry**, **Chain at check**, **TLS name** and **Fingerprint** separately. A leaf can match the delivery version and still fail trust or name checks. A previously trusted leaf can expire after the probe. Open a delivery for the comparison with its intended version or a monitored endpoint for its linked certificate and chain history.
4. **Unknown** means evidence is missing or unusable. Review paused, unreachable or pending endpoints, rollbacks and checks older than the configuration read-back. The newest delivery plan for each current binding supplies its probe endpoints. Bindings without probes provide no trust evidence. After a failed monitor check the last known certificate remains available on the endpoint detail page. If an entire source is unavailable, choose **Try again** to reload stored results.

## Check certificate dependencies before renewal

Open **Certificates**, choose a managed certificate and open **Technical details**. Under **Certificate dependencies**, expand the comparison. Each row shows a visible consumer and service, with a separate row for each endpoint. Counts refer to bindings, even when several endpoints serve different versions. A binding can have both an older version and missing evidence. If the list is incomplete, reload before planning a change.

Compare **Intended** (the version requested for this binding) with **Configured** (the last selection read back, sometimes inferred from the system's identifier) and **Live check** (the server's observation). An import alone selects no service. **Nothing selected** is a confirmed empty selection. A missing read-back, failed check or check before the read-back leaves a gap. Read-back-only bindings have no live verification. Check the name and chain separately from the fingerprint.

**Older version** identifies a configured or served SHA-256 fingerprint matching a version before the current one. The plan alone cannot establish that an old copy is still used. After rollback, the live column uses only a rollback check for the same binding, host, port and server name. This view cannot rule out unmanaged uses or references outside your access.

Select the system and service to review the place. Use **Check live** where available. To send an existing version again, open the place menu on the system and choose **Deliver a version again…**. To check the schedule or consider a new order, open **More → Edit automatic renewal…** on the certificate. Opening the comparison starts no check, order or delivery.

**More → Edit automatic renewal…** shows the current schedule and offers **Change timing…** and **Pause renewal** or **Resume renewal**. **Renew now** opens a separate confirmation with the applicable approval requirements. A manually signed certificate offers **Edit CSR preparation…** instead. Use its CSR controls to prepare a new version.

**Renew now** is off while an order, a delivery or a rollback of the certificate is queued or running, and while the CA still holds a submitted order. The button gives the reason, and the API refuses the renewal with 409 for the same one. Wait until the work has ended, or stop the delivery. A delivery that stopped and waits for a person does not hold a renewal. Automatic renewal, approved renewal requests and a move to another CA do not wait for a delivery.

**Nothing was delivered here yet** means that no delivery has ended at a place that VERNIMP cannot check live, such as the Windows certificate store, a RADIUS server or a VPN that signs users in with SAML. The certificate and the system are then never shown as fine, even when all other places are right. **Needs you** lists the certificate when a person has to start the first delivery: open it and choose **Deliver**. The same applies to a first delivery that waits for an approval, or that stopped until someone agrees to what cannot be restored. Otherwise VERNIMP starts the delivery by itself when no pause or delivery window holds it back.

A renewal that still needs an approval does not change the state of the certificate at first. **Next** says when it renews and that it needs an approval by then, and the menu of the row and the certificate page offer **Approve unattended renewal…**. The certificate turns amber and moves to **Needs you** when the **Days of notice for a renewal that needs approval** begin (1 to 30, 7 by default). The alert opens at the same time.

### Set the default renewal time

**Settings → Renewal policy → Default renewal time** applies to every certificate without its own number of days. A tenant has its own default. Only a global administrator can change it. Choose **Change default…** to review the options.

- **Automatic** (installed value) follows the CA's renewal window (ARI) or the AD CS template renewal period. Without either, renewal starts after two thirds of the lifetime.
- **Choose a share of the lifetime** starts renewal when 17 to 66 percent of the lifetime is left. One value fits all lifetimes: 25 percent means about 100 days before expiry for a 398-day certificate, 50 for 200 days, 25 for 100 days and 12 for 47 days. A number of days would not fit such different lifetimes, so it exists only per certificate.

The order of the rules is: days set on the certificate, then the earlier of the default share and the date from the CA or the AD CS template. A CA that recommends an earlier renewal always wins, for example before a mass revocation. A later recommendation is not used while a share is set. At least a sixth of the lifetime and three days always stay for further attempts, and automatic renewal starts no earlier than after a third of the lifetime. A 10-day certificate therefore renews 3 to 6.6 days before expiry. Certificates that an ACME, SCEP or EST client renews, signing requests and manually signed certificates are not affected.

**Review change** shows how many certificates get another date and which become due at once, before anything is saved. VERNIMP does not order those in one go. It starts one every two minutes, the certificate that expires first comes first, and none starts later than it would have without the change. With more than 5,040 certificates the distance is shorter, so that the last one starts within seven days. Choose **Save default** to apply the change. Saving places no order itself, and approvals apply as before. If another administrator changed the default in the meantime, the change is refused and you see the current value. **History** records it as `policy.renewal_default_changed`.

**Renewal starts** under **More → Edit automatic renewal…** names the rule that set the date.

### Change when a certificate renews

On the certificate choose **More → Edit automatic renewal… → Change timing…**. Use the default renewal time or enter the days before expiry. Choose **Save**. For a manually signed certificate, use **More → Edit CSR preparation… → Change timing…** to set when VERNIMP prepares the next CSR. A global administrator or a manager of the owner team can change it.

Saving places no order. VERNIMP uses the new time at its next check, so a day that has already passed makes renewal due at once. Approvals apply as before. A standing approval stays valid, but check that it doesn't end before the new start. **History** records the change as `certificate.renewal_timing_set`.

Automatic timing normally waits at least a third of the lifetime. If you choose a number of days, renewal can start after a tenth of the lifetime or one day, whichever is longer. When the clocks agree, VERNIMP counts from the later of the start of validity and the order time, up to the last permitted start. Leave at least a sixth of the lifetime or three days before expiry, whichever is longer. The dialog shows the whole days that fit, up to 365, or explains why only automatic timing is possible. If validity starts when ordered, choose 15 to 81 days for a 90-day certificate, 61 to 328 for 365 days, or 8 to 42 for 47 days.

Before first issuance, choose automatic timing or 1 to 365 days. VERNIMP checks the saved number against each issued version. If it doesn't fit, **Renewal starts** under **More → Edit automatic renewal…** says so. VERNIMP keeps the setting but uses a share of that version's lifetime instead. For manual signing, choose 1 to 365 days for CSR preparation; there is no automatic option.

Clock checks and order limits can delay an order. In particular, VERNIMP allows only two unattended ACME orders per certificate in half a lifetime. Choosing a very early start can cause a later renewal to wait for that limit to clear, even when the clock is correct.

After an update from a version that limited the number to 60 days or to the last two thirds of the lifetime, a saved number that did not fit before can fit now. VERNIMP then follows it from its next check, so such a certificate can become due at once. A saved number above 365 days falls back to automatic timing. Review **Renewal starts** in **More → Edit automatic renewal…** on certificates with a saved number after the update.

## Find the certificate a service uses

Open **Systems**, choose the computer and expand **The agent on this computer → Certificates and services found on it**. If the name matches more than one enrollment, choose the correct computer from the list. For the [local Windows report](#read-certificates-on-the-windows-computer), open **Certificates** in the tray and choose **Show certificates…**. Use **Open VERNIMP** separately for the signed-in view.

**Inspect now** refreshes the report without delivering anything. Check **Last contact** and **Last inspection** first. A service can be present without a managed binding. Check **Inspection coverage** for a missing service. A partial read, a candidate in a store or an empty result cannot establish what a client receives.

On the consumer or delivery, compare **Intended**, **Configured on the system** and **Served on the wire**. The first is the requested version, the second is the last selection read back, and the third is the certificate the server actually saw. **Check live** refreshes the third column. The common name and DNS SANs come from the corresponding certificate. Up to 16 DNS names are recorded by a live check. Windows can supply a friendly name and up to four DNS names from the last inspection. A Windows friendly name is local metadata. A name marked **VERNIMP** is the inventory label.

**Prior check only** means the last check belongs to an earlier delivery or took place before the latest configuration change or read-back. If renewal issued version 2 but delivery stopped, **Served on the wire** may still show version 1 and the time it was seen. Review the stopped job. After delivery, choose **Check live** and compare the served SHA-256 fingerprint with **Intended**. Chain and name results describe the certificate seen at the time of the check.

Compare SHA-256 if two names look alike. A missing name on an old check stays unknown unless the same leaf is already identified. The new observation fields require schema 73. To return to an earlier server version, restore the backup taken before the upgrade.

### A certificate outside VERNIMP expires soon

The inspection of a computer also finds certificates that its services use and VERNIMP does not manage. **Certificate outside VERNIMP expires soon** opens for each computer and certificate when less time is left than **Warn this many days before a certificate expires**. It names the services, the host, the certificate and the date. After that date its title is **Certificate outside VERNIMP has ended**. There is no such alert if a binding or a monitored endpoint with the same certificate already warns. The Overview shows the end of this certificate. The alert stands there and on the page of the system. The certificates that VERNIMP delivers to the same computer keep their own state and next step.

One host opens at most 20 of these alerts, for the certificates that expire first. The host page lists all of them. If an inspection could not read a service completely, its last known certificates and dates stay, also in the alert, even if it found a new certificate there. Only a complete reading ends them. Repair the reading on the host and choose **Inspect now**. On a domain controller the inspection reads the certificate that LDAPS serves on port 636. As soon as that is another one, the old warning ends. If LDAPS does not answer the inspection, the warning stays. For Network Policy Server each network policy counts for itself. If the certificate of one policy has no private key on this host, only that policy keeps its warning. This needs Windows payload 1.1.43. If a service cannot be read any more, choose **Handled elsewhere…**.

- **Let VERNIMP manage it…** opens the review of this certificate on the host. It is there when VERNIMP can deliver to at least one of the services.
- **Replace it in …** has the steps for a service that VERNIMP cannot change, such as a network policy of Network Policy Server that does not use Protected EAP. After the last step choose **Inspect now**. The alert closes when no service uses the old certificate.
- **Handled elsewhere…** asks what somebody else renews: each certificate of the service, each certificate from the issuer, or only this one, on this computer or on all of them. Before saving it says how many open warnings end now, and which service on this computer uses the same certificate and still warns. What is quiet already is not offered. A choice about a service or an issuer also covers the certificates that come later, so nobody is warned if their renewal fails. VERNIMP 0.1.44 and later know the issuer after the next inspection. After a choice about one certificate, its replacement gets its own warning.
- **Turn off for this computer…** under **Agent diagnostics** on the page of the computer stops the warning for every certificate there that VERNIMP does not manage.

**A certificate that its service renews by itself is information, not a problem.** It opens no alert, changes no state and counts nowhere, unless an administrator turned on warnings about that service. The page of the computer still shows it. The only such service today is the [Microsoft Entra private network connector](#the-certificate-of-the-microsoft-entra-private-network-connector).

**Settings → Renewal policy → Certificates VERNIMP does not warn about** lists every choice with who made it, when, and how many certificates it covers now. A certificate counts once for each choice that covers it, whether an agent reported it or a scan found it. What a scan found counts for 31 days after it was last seen. **Warn again** takes it back.

### A found certificate expires soon

A scan finds certificates that nobody renews. **Found certificate expires soon** opens once for each certificate, however many places serve it, when less time is left than **Warn this many days before a certificate expires**. A short-lived certificate warns in the last third of its life. The alert names the certificate, its end, the first places and the time of the last check. After the end its title is **Found certificate has ended**.

The alert says what a place served at its last check, never what it serves now. A check counts if VERNIMP really asked, at most 31 days ago. A check that VERNIMP refused, or that has not ended, changes nothing. The cleanup of old records does not change what a place served last. After the update to this version, a place warns once its next check has really seen the certificate. The alert closes when the last check of every place saw another certificate or got no answer, when the scan is paused or deleted, when the address is taken out of the scan, or when VERNIMP manages the certificate. If VERNIMP has the certificate only in the archive, the warning stays, because nothing renews it.

There is no such alert while a watched service or a computer has an open alert about the end of the certificate. If a watched service opens its alert later, the one about the found certificate closes. If somebody chooses **Handled elsewhere…** for only one computer, a place that a scan found still warns. Certificates known only from public logs never open one.

While 20 alerts are open for certificates that expire soon, no other one opens for those. The next one to end comes first. The same counts for certificates that have ended. Open alerts stay, so there can be more than 20 after certificates end. The first alert says how many more certificates there are. A certificate that ended more than 31 days ago opens no alert. **Discovery** lists them all. Alerts that open together go out as one message from four alerts on.

VERNIMP looks after every run of a scan and every five minutes. Choose **Open found certificate**:

- **Let VERNIMP manage it…** takes the certificate over.
- **Watch this service…** checks the place regularly. The watched service then warns instead.
- **Handled elsewhere…** stops the warning, for this certificate or for each certificate from its issuer. The choice counts for all computers too, and it is in the same list under **Settings → Renewal policy**. **Warn again** takes it back.

### The certificate of the Microsoft Entra private network connector

The connector renews its certificate by itself, so VERNIMP does not warn about it. The page of the computer shows under **Other services with certificates** the last certificate that was seen, its end, when the computer was inspected, and what is not known and why.

To be warned, choose **Warn about this service…** there, for this computer or for all of them. VERNIMP then warns before the certificate in use ends, and when it cannot see whether it was renewed. **Stop warning** ends that. The choice for one computer comes before the one for all, and stays when somebody changes the one for all. A certificate, an issuer or a computer that somebody made quiet with **Handled elsewhere** stays quiet, also with warnings on. The dialog, the page of the computer and **Settings → Renewal policy** then say that no warning comes and which choice is the reason. Take it back with **Warn again** in the list there. A computer that a restore paused keeps its warnings, from what was last seen. Alerts that were open before the update to this version close within a minute, and their history says **warnings turned off**.

**The connector keeps its first certificate.** After its first renewal the Microsoft Entra private network connector uses a certificate in the store of its account, Network Service. The first one stays in the store of the computer until it has ended, and longer. From Windows payload 1.1.44 the agent reads in `TrustSettings.xml` of the connector which one is in use. The host page says about the first one: **The connector does not use it any more.** No alert opens for it, unless another service uses it. An older agent, or one that cannot read these settings, cannot tell them apart. The host page then says **Unknown whether it is still used**. If warnings are on and the last certificate it saw comes near its end, one alert for the computer says **VERNIMP cannot see whether the Microsoft Entra private network connector renewed its certificate**. Update the agent and choose **Inspect now**. The alert closes by itself when the agent sees which certificate is in use. An alert that was open before stays until an inspection sees another certificate in use. Update VERNIMP before the agents: an older VERNIMP takes the replaced certificate for one in use.

If the connector did not renew its certificate, check that the service `WAPCSvc` runs and reaches Microsoft. If the certificate has ended, run `Import-Module MicrosoftEntraPrivateNetworkConnectorPSModule` and `Register-MicrosoftEntraPrivateNetworkConnector` as administrator, restart the service and choose **Inspect now**. See [Microsoft: Troubleshoot connectors](https://learn.microsoft.com/entra/global-secure-access/troubleshoot-connectors#verify-machine-and-backend-component-certificate-support).

VERNIMP inspects each host again after 7 days so that these dates stay current. An inspection only reads. Change the number of days under **Settings → Renewal policy → Inspect each computer again after this many days**, then choose **Save policy**. With 0, VERNIMP inspects a host only when you choose **Inspect now**.

### Check a Java keystore binding

- **Unit missing.** Confirm the [Java service setup](agents/README.md#java-pkcs12-service-on-linux) and latest Linux host report. The exact unit needs a local `pkcs12_unit` grant and the path needs its own directory grant. A generic PEM service grant cannot activate a keystore. Before approval compare the exact absolute store path in the application, the local test and the binding preview. The directory grant does not enforce this match. Keep only the keystore in the dedicated directory.
- **Local test failed.** The agent attempts to restore the prior file before restart. Confirm the service UID can traverse the directories and read both files. Check the JVM, single key entry and identical store and key passwords. Keep the password file outside the delivery scope. Review the binding's host-scoped password reference without exposing the value.
- **Wrong served certificate.** Confirm the application loads this file at startup without a fixed alias. Check the terminating listener, SNI and port, then choose **Check live**. Only the server probe verifies the deployment. Compare the observed fingerprint, name and chain separately. Check application health independently.
- **Rollback.** For an uncertain restart (`linux_activation_unknown`), follow [Java recovery](agents/README.md#recover-a-java-keystore) before another write. Stop the agent first. File recovery restores the previous file state without testing or restarting Java. If the path was empty it removes the only keystore. Arrange a working fallback before recovery and never restart Java with the file missing. With a predecessor, test it as the service user, restart under supervision, check listener and application health, then restart the agent. After a successful renewal, review any automatic recovery first. With the binding, file, grants and password unchanged, an approved rollback can restore the recorded previous keystore and retest and restart the service. Check the restored listener again. A new path with no prior file has no previous service identity to restore. Stop on `linux_file_set_changed` and reconcile local edits. Retry the existing version without reissuing.

### Check a service that the Linux agent reports

- **No service list.** The list needs a new inspection by an agent that supports it. Update the agent, then choose **Inspect now**. If the page says that the inspection is off, a root administrator runs `sudo vernimp-agent allow --service-inspection on`.
- **Service missing or partly read.** Run `sudo vernimp-agent services` on the host. The row names what was not read, such as a missing include or a variable. [Linux services and their certificates](agents/LINUX-SERVICES.md) lists the units and configuration files the agent knows. Other services still work with a `generic_unit` grant.
- **Not allowed on this host.** Open **Commands for the computer** in the row, review the commands and run them on the host. After the next poll choose **Inspect now** again. If an entry already exists on the host with different recursion, owners, profile, action or test, `vernimp-agent allow` refuses without changing anything and prints what would be lost; inspect the current rule with `sudo vernimp-agent status`, then run `allow` with `--replace` and every option you want to keep. Renewing a container whose identity changed (`--container` or `--quadlet` on an existing container grant) still works without `--replace`.
- **Symbolic link, ACME client, reserved directory or JKS keystore.** Choose **Steps for the computer…** in the row. A root administrator runs the steps on the host, then you choose **Inspect now** again. [Prepare a service on the host](agents/LINUX-SERVICES.md#prepare-a-service-on-the-host) has complete examples.
- **The steps for the host are missing.** The dialog names the value the agent could not read. Correct it on the host and inspect again. If it says that the latest inspection no longer lists the certificate, reload the page.
- **The service does not start after the steps.** Open **Undo this step** in the steps from last to first. Check `sudo journalctl -k` for a refusal by AppArmor or SELinux. The previous files are unchanged.
- **`linux_activation_failed`.** The unit refused the new files. For a service without a live check, it can also mean that the unit restarted but did not keep running. The agent restored the previous files and activated the unit again, except for [MySQL and MariaDB](#check-a-mysql-or-mariadb-binding), where it sends no second reload. If the unit was already down before the delivery, it can still be down. Check `systemctl status UNIT` and the journal of the service, correct the cause and retry the existing version. No reissue is needed. If the server never received the first report, the first retry can end with the same reason without touching the service. Retry once more.
- **`linux_container_not_ready`.** The container was not restarted, and the previous files are back. Run `sudo journalctl -u 'vernimp-config-test@*' -n 20` on the host. It names the cause. If the container was created again without Compose, check it and run `sudo vernimp-agent allow --container NAME` again. If it is stopped, start it yourself first. If a file is not mounted from the host, change the definition of the container. See [Containers](agents/LINUX-SERVICES.md#containers).
- **A container is down after a failed delivery.** Run `sudo docker logs NAME`, or `sudo journalctl -u UNIT` for a Quadlet. If the agent reports `linux_activation_unknown`, the previous files are restored, but the container did not come back with them. Correct the cause, start the container and follow the recovery for an uncertain activation.
- **Delivered, never verified.** This is the last state for VPN and RADIUS servers such as OpenVPN and FreeRADIUS. VERNIMP cannot see its certificate. Connect a client and check the certificate there. If clients refuse it, roll the delivery back, which restarts the service again. See [Services without a live check](agents/LINUX-SERVICES.md#services-without-a-live-check).
- **OpenVPN does not start with the new files, or ends shortly after.** The agent checks for 8 seconds that the instance keeps running. If it does not, the agent restores the previous files and restarts the instance once more. Read `sudo journalctl -u openvpn-server@site.service -n 50` on the host. If the instance ends later, the new files stay. Correct the cause or roll the delivery back.
- **OpenVPN shows No single unit.** The name of the configuration file cannot be part of a unit name, for example because of a space. Rename the file, start the instance under the new name and inspect again.
- **The test of FreeRADIUS fails.** The previous files are back, and the service was not restarted. Run the same command on the host: `sudo runuser -u freerad -- freeradius -Cx -lstdout`, or with `radiusd` for both names on Red Hat systems. The last lines name the cause. Often the user of the service cannot read the key. The output can contain secrets, so do not share it unchecked. See [FreeRADIUS](agents/LINUX-SERVICES.md#freeradius).
- **Devices lose access to the network after a delivery to FreeRADIUS.** They do not trust the issuer or the name of the new certificate. Roll the delivery back, distribute the issuer to the devices, then deliver again.
- **389 Directory Server has no expiry date.** The agent does not read its NSS database. An administrator chooses **Monitor expiry…** beside it on the page of the host. VERNIMP then checks the LDAPS port and warns before the expiry. If VERNIMP refuses a private address, choose **Allow this address and save**. See [389 Directory Server](agents/LINUX-SERVICES.md#389-directory-server).
- **strongSwan still uses the previous certificate.** Existing tunnels keep it until they authenticate again. For new tunnels, run `sudo swanctl --load-creds --noprompt` on the host and look for a line about a file that was not loaded. `sudo swanctl --list-certs` shows the loaded certificates and whether each has a private key. See [strongSwan](agents/LINUX-SERVICES.md#strongswan).
- **Harbor keeps the previous certificate.** VERNIMP only writes the files. Open **Steps for the computer…** beside the certificate of Harbor and run the step for each delivery on the host. See [Harbor](agents/LINUX-SERVICES.md#harbor).
- **A container keeps the previous certificate.** Its application may copy the certificate into a volume or read another path. Check the path inside the container and the port of the live check.
- **Not allowed after an agent rollback.** An earlier agent ignores grants for containers, GitLab and services without a live check. Update the agent, run `sudo vernimp-agent status`, and allow missing entries again.
- **Cannot be checked over the network.** VERNIMP has no live check for this certificate, so the agent offers no command to allow a delivery that activates the service. Use **Linux PEM certificate and key files** and restart the service yourself.
- **No verified test and activation for this unit.** The agent knows the service but not the right commands for this unit. Use `allow --unit` with `--profile generic_unit` and your own test command.
- **PostgreSQL or FTP check failed.** The server sends only the TLS request of the protocol and signs in nowhere. Check the address, the port and that the service accepts TLS from the VERNIMP server.
- **Zabbix check failed.** For an agent, check that `TLSAccept` lists `cert`. For agent 2, also check that `Server` contains the address of the VERNIMP server. A log entry in Zabbix about a missing peer certificate is normal, because the check has no certificate of its own. See [Zabbix](agents/LINUX-SERVICES.md#zabbix).
- **GitLab keeps the previous certificate.** Run `sudo gitlab-ctl status nginx` and read `/var/log/gitlab/nginx/current` on the host. `gitlab-ctl` reports only that it sent the signal. If a delivered certificate is replaced later, turn off the Let's Encrypt integration in `/etc/gitlab/gitlab.rb`. Never restart `gitlab-runsvdir.service` for a certificate, because that restarts all of GitLab. See [GitLab](agents/LINUX-SERVICES.md#gitlab).

### Check a Caddy, Dovecot or Postfix binding

- **Template missing.** On the page of the computer, choose **More → Add a certificate here… → The place is not listed → Other systemd service (PEM files)**. Check that the active Linux host has reported a directory and the exact unit in [the template requirements](agents/README.md#caddy-dovecot-and-postfix-on-linux). Confirm the local `generic_unit` grant, then wait for the next poll and reopen the page. The template only fills in the port and the kind of live check. The saved binding remains `generic_unit`.
- **Configuration test failed.** The agent attempts to restore the previous files before activation. Check the local test, active configuration, both paths and key owner. Never publish validator output. For `linux_activation_unknown`, stop and reconcile the files and running service using [Linux recovery](agents/README.md#roll-back-safely) before another write.
- **Postfix check failed.** Confirm the binding shows **SMTP STARTTLS** and each endpoint is the SMTP listener on port 25. Editing the port alone cannot change an older binding's protocol. The server expects a 220 greeting, an explicit STARTTLS capability after EHLO and a 220 upgrade response. It then checks TLS on the same connection. It sends no credentials or mail and never falls back to plaintext. A missing offer, invalid reply, timeout or failed handshake leaves the certificate unobserved. Confirm the local activation and SMTP configuration before retrying. Real Postfix compatibility still requires lab validation.
- **Wrong certificate or failed live check.** Compare the service's configured files with the binding. Check whether Caddy reread the files and whether Dovecot serves implicit TLS. Verify the address and server name from the console's network, then choose **Check live**. Only a live server probe verifies delivery. Compare the fingerprint with the expected version and review the name and chain separately. A TLS-terminating proxy needs its own binding. Use the existing version for retry or approved rollback.

### Check a MySQL or MariaDB binding

- **`linux_file_owner_not_allowed`.** Check `sudo journalctl -u vernimp-agent.service -n 20` for the file and service IDs. Verify the allowed directory, owner, group and mode. The agent checks owner bits first, then the matching group, otherwise other. For example, `mysql` in the file group cannot read a `root:mysql` chain at `0604` or key at `0600`. Use `0640` only if that group should read the file.
- **`linux_certificate_not_seen`.** No new files were written. Check that the database runs, `ssl_cert` and `ssl_key` name these files and the key matches the certificate. Check for settings changed with `SET PERSIST`. Run `sudo vernimp-agent status` and check `database_accounts`. Repeat `allow --service mysql` with that account to test [socket sign-in](agents/LINUX-SERVICES.md#the-account-for-the-agent).
- **`linux_activation_failed`.** The database rejected the first reload. The agent restored the previous files without another reload. Check the database journal and `sudo journalctl -u vernimp-agent.service -n 20` for the cause, including key read access or a missing reload privilege. Check the certificate on a fresh connection, especially after a restart. Correct the cause and retry the delivery.
- **`linux_database_unconfirmed`.** Leave the files in place. Check `sudo vernimp-agent diagnostics` and the agent journal. If the database stopped, check the files and start it when safe. The agent checks the running settings, files and certificate again on delivery polls. After a lost reply it can repeat the reload with increasing waits. After a first reload rejection it sends no second reload. A restart may already have loaded the new pair, so the agent checks before and after restoring files.
- **`linux_database_needs_attention`.** Check that the unit and directory are still allowed, including owner and group. Restore missing permissions and correct any changed paths or files. If diagnostics shows a rejected reload, restore socket access and check the running settings. The agent can finish on a later observation even after the eighth attempt. For an unanswered reload after retries ended, a database administrator can load the checked files with `ALTER INSTANCE RELOAD TLS` (MySQL) or `FLUSH LOCAL SSL` (MariaDB). Compare the fingerprint on a new connection with the intended SHA-256 in diagnostics. After the next successful poll, retry a parked delivery in the console.
- **Another delivery, uninstall or release is waiting.** Finish the open delivery first. `recover-files` cannot undo a database reload. To return to an earlier certificate, deliver that version after confirmation.
- **`unit_not_allowed` after an agent update.** Check `allow_again` in `sudo vernimp-agent status`. Repeat the service permission in **Commands for the computer**. A static `User=mysql` works directly. For a root launcher add `--uids UID --gids GID` with the numeric IDs of the non-root user that reads the files. For `DynamicUser=yes`, set a static service account first.

### Check a Traefik or Envoy binding

- **Template missing.** Follow [Traefik and Envoy on Linux](agents/README.md#traefik-and-envoy-on-linux). On the page of the computer, choose **More → Add a certificate here… → The place is not listed → Other systemd service (PEM files)**. VERNIMP needs a Linux agent that accepts private keys, separate PEM and key UID fields, and a required live endpoint. Check the active host's latest report for a directory and exactly `traefik.service` or `envoy.service`. A PKCS#12 or OpenClaw unit cannot qualify. Confirm the actual `generic_unit` profile, account and test on the host, then reopen the page after the next poll.
- **Wrong certificate.** Compare **Intended**, **Configured on the system** and **Served on the wire**. Confirm that the proxy terminates TLS and rereads this pair. Check Traefik's file provider or Envoy's downstream listener for the site's server name. Check the instance address, actual TLS port and SNI under **Endpoints to check**, then use **Check live**. A backend or another TLS terminator can serve a different leaf.
- **Verified with a name warning.** The server can observe the intended fingerprint even when a default listener returns that leaf for the wrong SNI. Check the name match and chain trust separately. Correct the endpoint or site configuration and check again. Test HTTP routing independently.
- **Failed or uncertain activation.** The agent attempts to restore the previous files if the local test fails. For `linux_activation_unknown`, reconcile the files and running listener using [Linux recovery](agents/README.md#roll-back-safely) before another write. Review any automatic rollback first. Use the existing version for retry or an approved rollback and verify the resulting listener again. No reissue is needed.

### Check a Linux download while the host is offline

1. On a host running Linux agent 0.1.29 or later, run `sudo vernimp-agent diagnostics`. Find the intended SHA-256 under **Certificates fetched by this agent**. A staged copy can be an earlier version. Check the delivery in VERNIMP to see if work is queued.
2. Under **Local files and service bindings**, compare the path, unit and SHA-256. A changed companion file or a withdrawn grant prevents confirmation. A matching PKCS#12 file still needs a binding read with its password. For an unfinished activation, check the files and the service before following [Linux recovery](agents/README.md#roll-back-safely). Leave the journal and cache in place.
3. When the host reconnects, run **Inspect now**. **Certificates in files** (**Certificates in allowed PEM files** with an older agent) can include unmanaged certificates. Compare the binding read time with the inspection time. Use **Check live** on the binding to verify the service.

See [Linux certificate diagnostics](agents/README.md#see-which-certificates-the-linux-agent-downloaded) for the limits of each result.

## Review LDAPS across domain controllers

Open **Systems → Agents → More → LDAPS overview** with global read access. Team-only sessions keep the limited Hosts list. The overview reads saved VERNIMP records. Opening it or choosing **Refresh overview** never contacts a domain controller, runs a check, changes roles or starts delivery.

Choose a group to work through it. Return with Back to keep the filter. A host appears in one group, with a row for each visible LDAPS binding. The most urgent step determines its group. **LDAPS not confirmed** lists Windows hosts without enough evidence, outside the progress count. An inspection reporting LDAPS absent excludes a host unless other records need review. Removed, pending and Linux hosts are excluded.

1. Compare the enrolled DNS name and environment with the intended certificate. **Observed on port 636** gives the source, time and SHA-256. A local inspection or setup check can identify a certificate. **Last place read** shows the agent’s last saved selection for that name, even if an earlier binding was removed. Neither that selection, an NTDS candidate nor a global catalog observation on port 3269 establishes what port 636 serves. Only a server check can verify it.
2. Under **Needs attention**, review the named host, binding or job. If a read failed, refresh before adding anything. Check **Services the agent may change** on the page of the computer for a local block or a pending selection. Keep the roles other services need. **Inspect only** still permits a setup check. Do not enable delivery just to inspect.
3. Under **Set up LDAPS**, add a consumer or binding on the indicated connection if needed. If several consumers are available, choose the intended one. For an existing binding, open **LDAPS first setup**. A global administrator can choose **Show the last check** for a matching saved result or **Check LDAPS setup…** to request a new one. Recent jobs may omit older results. A superseded check, one over an hour old or one for a different version needs a new review. See [first setup](#set-up-ldaps-on-a-domain-controller-for-the-first-time).
4. Under **Review certificate change**, compare the version waiting for delivery with the newest version. To resume a waiting delivery keep its version selected. Selecting the certificate currently served is a separate step. Review all affected bindings and approve any delivery separately. Follow running work under **In progress**.
5. Under **Check live**, open the binding and choose **Check live** with operator access. The overview flags inspections and live results aged 24 hours or more. A host counts as **Verified and trusted** only when all visible LDAPS bindings have a current server verification of the intended version, matching TLS name and trusted chain, with no outstanding blockers. This progress measure does not change the recorded delivery status.

## LDAPS delivery stops after Windows selects the certificate

An older Windows worker can report a successful bind and then fail to read back the single matching NTDS entry with `PropertyNotFoundException`. Check the job steps and the live certificate on port 636 before changing anything. A failed read does not prove that the earlier change failed. The certificate appearing in the machine store alone does not prove what the service presents.

Update the worker to 1.1.38 or later. If the certificate on the wire matches the intended version and the delivery is parked, use **Retry delivery** on the same job to reconcile it. Check the resulting live fingerprint, trust and name. If the certificate differs or the selection is unclear, inspect the binding and the NTDS selection first. Keep the existing certificates in place.

## An LDAPS binding names the wrong domain controller

An LDAPS binding can only name the domain controller its consumer delivers to. The certificate must contain that exact DNS name. A binding stored by an earlier release with another `dc_fqdn` is shown on the consumer with **the LDAPS binding names another domain controller**. Its deliveries park with `binding_ldaps_host_mismatch` before the import. No private key, import or selection change reaches the host. A certificate without the exact name parks with `binding_ldaps_certificate_name_missing`. A host enrolled with a short name parks with `binding_ldaps_host_name_unknown`; enroll the domain controller again with its full DNS name.

**After an update from 0.1.26.** A delivery covers every binding of one certificate on one consumer. One LDAPS binding stored with the wrong domain controller therefore stops the whole delivery, including the other places of that certificate on that consumer. A wildcard name alone does not count as the domain controller's name.

1. Open the consumer and read the binding's problem. It names the domain controller in the binding and the enrolled host.
2. Remove the binding. The host keeps what it serves.
3. Add LDAPS on the consumer of the intended domain controller. If needed, first add the exact name to the certificate.
4. Deliver through the new binding. VERNIMP never rebinds or deletes the old binding for you. Do not retry the parked delivery. Removing the binding ends it if it changed nothing. A stopped delivery whose binding is already gone can be ended with **Retire delivery…**.

An empty `NTDS\My` store on the domain controller does not prove that LDAPS is idle. Windows can serve a certificate from `LocalMachine\My`. Check what port 636 serves before you change the store, and follow [Active Directory LDAPS](agents/README.md#active-directory-ldaps) for the store conditions that stop a delivery.

## Set up LDAPS on a domain controller for the first time

A queued check is still on the server. Other work on the host can delay it. Once offered, the agent can collect it on its next check-in. After collection, wait for the result. If an attempt fails while the job is queued or running, follow the same check. After the wait ends, **Check for the result** reads that request again.

To leave the dialog and keep the result available, follow **Open the binding for this check** if shown. If you are already on that binding with the check selected, close the dialog. Choose **Show the last check** on the binding to return without starting another check. When a host inspection reports an empty NTDS Personal store, the inspection stops immediately so first setup can proceed. Temporary failures still retry.


VERNIMP rotates the certificate selected in `NTDS\My`. When that store is empty, a delivery waits with `binding_ldaps_store_empty`. LDAPS may already be running. Check the selection before retrying or ordering another certificate. See [Active Directory LDAPS](agents/README.md#active-directory-ldaps) for the store rules.

1. As a global administrator choose **Check LDAPS setup…** on the certificate, the waiting delivery or the LDAPS binding. With one valid version the read starts immediately. With several, choose the version to evaluate. The agent reads port 636 and the local certificate stores. This works in **Inspect only** mode. Keep that mode until you have reviewed the result. If the agent cannot perform the check, choose **Update the Windows agent** and return after it reports the new version. A stopped delivery stays on hold. Ordinary preview and delivery remain available for new bindings on older agents.
   - Before resuming a delivery that stopped before planning, review every listed service and endpoint. One retry can change several services. If the list fails to load, choose **Review delivery again…**. This only reloads the list.
   - If the bindings change before the plan is saved, the server refuses the retry or parks it with `binding_review_changed`. Reopen the consumer, check LDAPS again and review the new list before confirming. The generic job retry cannot replace this review.
2. Follow the result.
   - **Select the current certificate first.** LDAPS already serves a different certificate. The agent found that exact certificate and a usable private key in Local Computer Personal. NTDS Personal is empty or absent. Keep the waiting delivery’s version selected. Compare **In use now on port 636** with **For delivery later**. Expand **Certificate details and fingerprints** to check both SHA-256 fingerprints. If anything is unexpected, stop.
     1. With Windows worker 1.1.34 or later and LDAPS delivery already allowed, continue here. If an older agent shows **Allow first setup on the domain controller**, ask the host administrator to give the one-time permission in step 4 and choose **Check again after consent**. No manual copying is needed.
     2. Choose **Review selection…** and check the controller and certificate. Resolve any blockers. Choose **Select current certificate…**, supply the reason and confirm as in step 5. This approves only the current selection (`pin_current`). The agent checks again, selects the existing certificate in NTDS Personal and checks its key link. No key is sent. The waiting delivery and its alert stay open.
     3. Keep the window open. On success the console checks LDAPS again. **Current certificate selected** means that the agent found the same certificate on port 636 and in NTDS Personal with its key link. It says nothing about delivery or live verification of the intended version. Choose **Review delivery…**, check every destination and confirm **Resume delivery** for a waiting delivery or **Deliver** for a new one. The normal delivery approvals apply. Only the server’s live check can mark the binding verified.
     4. If you closed the window, open the selection job in **Jobs**. After it succeeds, open the binding and choose **Check LDAPS setup…**. If the read fails or the result is out of date, choose **Check again**. If the binding, version or destination changed, open the binding and review its current delivery before proceeding. Never reorder the certificate to repeat this check.
   - **Select the current LDAPS certificate in Windows.** This manual fallback is for a check that cannot offer agent selection. NTDS Personal may be empty or may not exist yet (`absent`). If the agent cannot read the store (`unavailable`), leave it unchanged. Check AD DS and the agent’s access, then run the check again.
     1. On the named controller, open MMC and add the Certificates snap-in for Local Computer. In *Local Computer → Personal*, use **Compare fingerprints** to match the served certificate’s Windows thumbprint exactly. Older agents may show **Find the Windows thumbprint** with a read-only lookup. Names and issuer are hints. The agent sends `served_names` only for a standalone preflight. Internal delivery checks reject the field.
     2. Add Certificates for the Active Directory Domain Services service account on the same host. Open *NTDS → Personal*. Stop if it will not open, already contains an entry, the certificate changed or the match is uncertain. If the match is unique and has its private key, copy only that certificate with its key association. Keep the originals in place. Choose **Check NTDS selection**. This only reads the stores and port 636.
   - **Check the NTDS private key link.** A matching fingerprint alone is insufficient. If the NTDS copy lacks its own link (`binding_ldaps_ntds_key_missing`), ask the host administrator to check the association with the existing private key in MMC. Leave the original in place. Choose **Check NTDS selection** again after the correction.
   - **NTDS Personal matches port 636.** The one NTDS entry matches the served fingerprint and Windows reports a private key link. Choose **Review delivery…** when offered. For a stopped delivery, **Resume delivery** continues the same job with the same version. The usual delivery permissions apply. This path needs no first-setup consent, adoption or another certificate order. Only the server’s live endpoint check establishes verification.
   - **Port 636 already serves a certificate that VERNIMP can adopt.** Choose **Review adoption…**. Adoption pins the served certificate in `NTDS\My`. Nothing is imported and no key is sent.
   - **Nothing is served or selected yet: this needs a first activation.** Choose **Review first activation…**. Only a first activation imports the version with its private key into Local Computer Personal before pinning it.
   - **A first setup is not safe here yet**, **The check could not establish enough to decide** or **An earlier first setup is unfinished on the host**: follow the next step shown. No first setup is offered.
   A check older than one hour, or one followed by a newer check, is **out of date**. Check again.
3. **Review.** The review lists everything that stands in the way, each with its action. If it names `worker_initialize_consent_required`, ask the host administrator for the local consent (step 4), then check again.
4. **Local consent for first activation or older agents.** The host administrator runs `VERNIMP-Setup.exe` again as an administrator. On **First LDAPS setup on this domain controller** they type `INITIALIZE` and choose **Allow for 24 hours**. The consent ends after 24 hours or with the first setup that completes. **Revoke consent** withdraws it. If the page says that this failed, another program uses the file and the consent may still count: try again. Delivery to LDAPS must be allowed as well. If the computer has a selection in the console, under **Edit service roles**, that selection must include LDAPS. Without one, delivery must be allowed on the computer itself. If delivery was stopped on the computer, setup first shows **Delivery to services on this computer**. Type `ENABLE` and choose **Allow delivery** there. It allows more than LDAPS, and the page says what. Setup then goes on to the first LDAPS setup.
5. **Start.** With nothing in the way, choose **Select current certificate…**, **Activate version N…** or **Adopt certificate…** as shown. Enter the reason, and your password or the sign-in at Microsoft if your [last confirmation](#confirming-an-approval) has ended. Starting creates a single-use approval for exactly this binding, version and mode, valid for 10 minutes, and spends it on the one job in the same transaction. If **Nothing was started** appears, choose **Check again**. If the password was wrong, type it again in the cleared password field. The reason stays.

   If the answer to a start was lost (the connection dropped, or the window was closed), do not start again from a new check. A second start of the same binding is refused while the first one runs: **No second setup was started.** Choose **Open job** and follow that job.
6. **Follow the job.** Selecting the current certificate before delivery has just two steps. The agent reads the binding again and selects the current certificate. Continue with the separate delivery in step 2. Adoption and first activation also include **Check live from this server**. First activation alone imports the version with its private key. Only the live check marks the binding verified. After adoption or activation the window says **Verified** only if this server saw port 636 serve the version. Otherwise it says **Not verified yet** and what the binding shows. Then choose **Check live** on the binding. It only reads. After verification, the binding no longer shows **LDAPS first setup**, even from an old link.

Before any import to a domain controller, for a first activation and for every delivery that includes an LDAPS binding, the agent reads the selection again in the same step. An import is offered and leased only while that read is at most 5 minutes old and nothing was written on the host since. Without such a read nothing is offered and the step reads again. An offered import whose read is no longer current when the agent polls is withdrawn before any key is handed out, and the audit log records `worker.offer_withdrawn`.

A stopped or starting NTDS service (`binding_ldaps_dc_unavailable`) is retried a bounded number of times and then parks with that cause. An empty store, more than one entry, a store that disagrees with port 636, or an unfinished first setup park at once: retrying does not change them.

### When a first setup stops

- **Lost response or interrupted selection.** Open **Activity → Jobs → Select the current LDAPS certificate** for that binding before starting anything else. If it is still running, wait for the result. If it stopped, follow the cause on that job. When offered, a global administrator can choose **Resume first setup** and then **Retry** within 24 hours after the original approval was spent. This resumes the same operation under the same approval. No retry approval, standing approval or MCP token can resume it.
- **Changed certificate or expired approval.** Run **Check LDAPS setup…** again. A fresh review can replace a stopped preparation only if the agent never took the write or conclusively reported its failure. The review tells you if starting will cancel the stopped preparation. An unresolved write keeps the binding reserved. Do not remove the binding, start another setup or clear the agent’s journal to bypass it. After 24 hours the old job cannot retry. If its result remains unknown, ask the host administrator to check the agent journal, NTDS Personal and port 636 and escalate the unresolved change.
- **No rollback.** A first setup cannot be rolled back (`binding_initialize_no_rollback`). If the agent cannot confirm its change, it tries to remove its own entry from `NTDS\My` when safe. A missing reply does not tell you whether the entry is still there. Check the selection before making another change. Once setup succeeds, only the host administrator can remove the entry.
- **Return not shown** (`binding_ldaps_initialize_return_unproven`). The agent removed its own entry, but port 636 or `NTDS\My` does not show the state from before the setup. The job parks and is not sent again. Check what port 636 serves and what Local Computer Personal holds, then check the LDAPS setup again.
- **Unfinished on the host** (`binding_ldaps_initialize_pending`). Nothing else is written to LDAPS until the same job is retried. If that job has ended and `NTDS\My` holds no entry of the agent, the host administrator runs `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Clear-WorkerHold.ps1" -LdapsSetup` in an elevated console and types `CLEAR`. It checks the store and port 636 again, changes only the agent's journal and withdraws the local consent. It refuses while the agent's entry is in the store, while port 636 does not show the state from before, and while the store cannot be read. Then start again from **Check LDAPS setup…**; approve the new operation and renew local consent if required.
- While a first setup may be open on a host, a queued agent update for it waits, the page of the computer says so under **Agent updates**, and the Windows installer refuses an older release (`worker_ldaps_initialize_open`).

## Change server settings

**Settings → Server settings** holds the settings of the server itself: console address and names, listeners, host enrollment, device networks, allowed scan networks, test and private ACME directories, roots of internal CAs, DNS servers, staging zones, certificate requests, the source of updates and the check interval. Administrators see the page. In an installation with tenants, only platform administrators do, and the settings apply to every tenant.

The configuration file of the server holds the **start values**. A value saved in the console replaces the start value and stays through restarts and updates. The page shows one group at a time. **Find a setting** searches all groups by name and by common words such as port, proxy or DNS server. A setting that differs from its start value is marked **Changed** and shows the start value, who set it and when. The list of groups marks its group too. An installation that has never saved a server setting keeps the values of its file.

1. Open the group and choose its button, for example **Change listeners…**. A group with a single value opens it for editing in place. Enter the values and choose **Review changes**. For a listener, the addresses of this server are offered. The server checks them first. A listen address is opened as a test. A refused value is named at its field and nothing is saved.
2. Read what changes and what is affected. The review names what the change allows: a very large network, public addresses, and everything that then needs no approval for production. Settings that decide about access, trust or production ask you to confirm with your sign-in, and so does every change that opens a listener, lets more computers reach it or opens the enrollment of hosts.
3. Choose **Save and restart**. Deliveries and orders finish their current step, then VERNIMP restarts itself. The console, agents and enrolling devices have no connection for a few seconds. Until the restart, a changed value shows **Restart pending** and the value that follows.

**Back to start value…** takes a saved value back. If someone else changed a setting while the dialog was open, nothing is saved and you read the page again. The audit log records every change with the previous and the new values. Everyone who reads the audit log sees which settings changed. Only administrators see the values.

An address in the configuration file can contain a user name, a password, a query or a fragment. VERNIMP never shows these parts and says that something is hidden. In the console such an address is refused. Enter it without them.

### Change the address of the console

A change of the listen address, the public address permission, the allowed names or the server address is tried first. Open the new address, sign in and choose **Keep this address** within 5 minutes. Without that, or with **Restore previous values**, the previous values return by themselves. They also return if the server cannot start with the change. The five minutes do not change when the clock of the server is corrected. If the server restarts in between and the remaining time makes no sense, the previous values return at once.

If somebody else started another change while your page was open, your answer is not used. The page says so and shows the change that waits now.

- The certificate of the console must cover every new name. Change it under **Settings → Console address**.
- Open the new port in the firewall before you start. The review shows the command. The previous address does not answer during the trial if the listen address changed.
- The service may open ports below 1024 itself. An installation gets this permission with the update that brings this page.
- Changing the server address does not move ACME clients, EST devices or agents that already use the old one.

### A saved value is not used

The top of the page says so and leads to the setting. It shows the saved value, the value in use and the reason. **Use saved value…** saves it again.

- **The start value changed.** Someone edited the configuration file, or ran `vernimp-installer reconfigure`, after the value was saved. The server uses the file. Save the setting again to use your value, or choose **Back to start value…**.
- **The server cannot use the value here**, for example a listen address that does not belong to this computer after a backup was restored on another one. The server uses the start value and the console stays reachable.
- **The start value is not used.** A value of the configuration file would close the console at its confirmed address, for example because both use the same port. The server leaves out the value of the file and says so.
- **A listener could not be opened.** The server tries the address again after growing pauses of up to 10 minutes, and restarts for it only when the address opens and would really be used. After five restarts within 24 hours it stops. The alert names the listener. Correct the cause, then save the value again or restart the service.

### Decide about settings after a restore

A backup contains what administrators allowed on the server it was made on. After a restore, every saved setting that allows something the configuration file does not waits for you. This can concern device and scan networks, private and test CAs, roots of internal CAs, DNS servers, staging zones, request rules, the source of updates, host enrollment, listeners and public addresses. The start values apply until you decide. One alert and the top of the page name them, and so does the restore review.

What counts is the meaning, not the spelling. A network inside a listed one, a zone below a listed one or a listener that fewer computers reach allows nothing more. Such a value applies at once, so a restore never brings back a wider value of the file that you had narrowed. A listener on another address of the server counts as more, also for the console itself. After a restore the console can therefore answer at the listen address of the configuration file until you decide.

In **Settings → Server settings**, choose **Decide…**, tick what this server should use and confirm once with your sign-in. Values you do not tick are discarded. A public address of the console is then tried like any other change of the console address. The audit log records that this was the decision after a restore, what was used and what was discarded. A change of the console address that nobody had confirmed when the backup was made is dropped.

With tenants, the source of updates has no effect and takes no part in the decision. The saved value stays stored. If the setting can be used again one day, it waits for its own decision then.

The way back to the previous version after a failed update, and the restore of a single tenant, change nothing about these settings.

### The console cannot be reached

Run these commands as root on the server. The first one only reads and also works while the service is stopped:

```sh
/opt/vernimp/current/vernimpd settings show -config /etc/vernimp/vernimpd.json
/opt/vernimp/current/vernimpd settings reset -config /etc/vernimp/vernimpd.json listen
```

`show` lists every setting with the value in use, where it comes from and why a saved value is not used. `reset` takes back the saved value of one setting, named as in the list. The command waits for a running service and says whether the value was taken back. The service then restarts itself. A stopped service does it at its next start, up to the time the command prints. You can give several commands one after the other. Each one is carried out.

After a change that waits for its restart, `show` lists the value now and the value after the restart. Both commands read the files of the service with the rights of its account, not as root. The audit log records the operating system account that ran it.

### Installer, updates and rollback

- The configuration file is never written by the console. `vernimp-installer reconfigure` still changes the values in it and says first which settings are saved in the console. `status`, health checks and updates find the console at the address saved there.
- An update keeps the saved settings. Going back to a release without this page restores its database and uses the values of the configuration file. If you moved the console in the meantime, it answers at the address of the file again.
- A backup contains the saved settings. The configuration file is not part of it.

### What stays on the server

The database, the encryption key, the service account, the certificate files and the files of the console are listed under **Set at installation** with the reason. A source of updates other than the public releases can only be entered with the installer, because updates run with full rights. With tenants, updates are installed on the server, so the source is changed there too.

To turn updates off for good, whatever the console says, run `systemctl disable --now vernimp-updater.path vernimp-updater.service` as root: the service itself cannot start or enable them. `vernimp-installer status` then reports both units as inactive, and `install` or `repair` with the installer turns them on again.

## Check server settings and agent access

Open **Settings → Server settings** as an administrator. Compare the console address, the allowed names and the listeners with what the affected computer uses, and check from that computer that it can reach them. The server address is only the address in links. Changing it leaves the listeners as they are.

- On a managed host, `/opt/vernimp/current/vernimp-installer status` as root shows drift and the state of the service. For startup failures, check `journalctl -u vernimpd.service -n 50 --no-pager`.
- If **Agents** under **Listeners** is **Off**, enter a separate private address and port of the server there. See [the agent listener](installation/REFERENCE.md#set-the-address-device-ranges-and-agent-listener).
- Open the computer under **Systems**, expand **The agent on this computer → Technical details** and then **Local setup and removal**. Check [Linux directory, unit and release grants](agents/README.md#local-delivery-scope) or [Windows domain controller consent](agents/README.md#active-directory-ldaps) locally. Removing a host revokes its identity. Follow [Remove the agent](agents/README.md#remove-the-agent) separately.

## Recover a missing metrics scrape

Use the [monitoring integration guide](operations/README.md#choose-a-monitoring-integration) to identify which collector reads the console. If Prometheus and a Checkmk collector share access, check both before rotating the token. Grafana reads Prometheus directly.

For the [Checkmk local check](operations/checkmk/README.md), **UNKNOWN** means the agent could not establish a valid current snapshot. Check the collector exit status and the agent's read access to `/run/vernimp-checkmk/metrics.prom`. Verify the file was published within the last 120 seconds and the host clock is correct. Restore a complete, fresh scrape before interpreting the counts. Never touch the file to reset its age.

In the [Grafana dashboard](operations/grafana/README.md), check **Scrape status** for the affected instance. A missing target remains visible for up to 24 hours. Treat missing counts and empty tables as unknown until the instance reports again.

Open **Settings → Monitoring → Prometheus metrics**. Compare the displayed scrape URL and token change time with the [collector configuration](operations/prometheus/README.md). Check the target's last error before changing credentials.

| Observation | Next step |
| --- | --- |
| No target or a redirect | Check that the job is loaded and points directly to the console's HTTPS host, port and `/metrics`. Check the certificate name and trusted CA if TLS fails. |
| HTTP 401 or 429 | Stop repeated failed requests. Respect the retry delay. Verify the scraper can read its token file and uses one bearer header. A rotation invalidates the previous token immediately. |
| HTTP 404 | Check the path and whether metrics are enabled. Restore disables scraping. Coordinate a new token with the administrator and all scrapers before resuming. |
| HTTP 503 | Check server health and storage. A failed collection returns no partial results. Treat the monitored state as unknown. |
| HTTP 200 without `vernimp_build_info` | Check the destination and filtering. A healthy proxy or a different exporter can respond successfully. |

For Prometheus, confirm `up{job="vernimp"} == 1` and `vernimp_build_info{job="vernimp"} == 1` for the same instance. For Checkmk, confirm a fresh snapshot produces one **VERNIMP** service with counts. Check active conditions again after collection recovers. A missing series during an outage cannot confirm recovery.

## Update the server before the agents

A newer server works with older agents. An older server can refuse what a newer agent sends.

Units without a live check, such as OpenVPN, strongSwan and FreeRADIUS, are an example. A server that does not know them refuses the whole poll of the agent. The agent then leaves these units out, so the host stays online and all other deliveries continue. While the server is older:

- The console does not list the units, and a delivery to them is not possible.
- The first poll after a start of the agent fails, and the next one works. The journal of `vernimp-agent` contains `unchecked_units_not_known_to_server` once.
- **Inspect now** can fail if one of these services is installed, because the older server refuses its report.

To correct this, update the server. The units appear with the next polls of the agent, without a change on the host. If the server must stay on the older version, remove each grant with `sudo vernimp-agent allow --remove --unit UNIT`.

## Run a changed version for other people

The license asks you to offer the source of exactly the version you run to everyone who uses it over the network. Open **License and source** on the sign-in page and follow the source link without signing in. If the page says that the version does not name its exact source, or the link does not lead to your changes, correct this before others use the build. See [License and source](operations/README.md#license-and-source).

## Change the update source

In **Settings → Platform updates**, expand **Technical details and update policy** to check the release source. Finish recovery or resolve an outstanding preparation first. To use the public VERNIMP releases, or to turn update checks off, choose **Change source** under [Server settings](#change-server-settings) → **Updates**. Any other source is entered on the server, because updates run there with full rights. On a managed host, use `/opt/vernimp/current/vernimp-installer reconfigure` as root to keep the repository and installer record consistent. Enter the approved GitHub `owner/repository`, retain unrelated settings and review the restart. Leave publisher trust unchanged. Refresh status and check the new repository before configuring its access in **Edit update policy**. A token for the previous source cannot authorize the new one.

## A platform update stopped

Check the installed version, service state and updater journal from a trusted root terminal on the server.

```sh
/opt/vernimp/current/vernimp-installer status
/opt/vernimp/vernimp-updater recover status
systemctl status vernimpd.service vernimp-updater.path vernimp-updater.service
journalctl -u vernimp-updater.service -u vernimpd.service -n 100 --no-pager
```

A managed update holds new work, drains active operations, stops the server, takes a backup, switches the release and tests readiness before committing. A slow backup or cold start can extend the outage. Preserve the journal and backup while the updater is working. If startup fails before commit, the updater tries to return to the previous release and database. After commit it finishes the switch on retry. Do not start a manual downgrade during either operation.

- **Request unconfirmed.** The console cannot find an outcome and no request is waiting in the inbox. This can follow a lost reply or a large clock correction. Check the server clock, installed release, updater journal and service state. Once you know no update is running or waiting for recovery, choose **Dismiss request**. This clears the request without repeating it.

- **Rolled back.** Confirm the previous version is ready and inspect the failed phase before retrying.
- **Metrics token and rollback.** Updaters through 0.1.36 cannot prove their own rollback when the pre-update backup holds a metrics token: the database is restored and the token revoked, but the update stops at `rollback_data` with **Recovery required**, and `recover rollback` repeats that result. The fix takes effect only after a successful update, because a failed update is rolled back by the updater that was installed before it. Before updating a server from 0.1.36 or earlier, revoke the metrics token in **Settings → Monitoring → Prometheus metrics**, update, then generate a new token. Without a metrics token nothing changes.
- **Recovery required.** Leave the hold and boot protection intact. Confirm which release and data snapshot belong together. Read the recovery options from the matching updater. Preserve both releases and the backup until recovery is complete. The status check can run an offline inspection helper. It does not apply a recovery choice. If the journal belongs to another installation, check the instance ID and recover the matching inventory before continuing.
- **Database changes after 0083.** Before upgrading, verify a backup and access to the matching keys and binaries. Migrations 0085 through 0093 add delivery holds, notification routing, request tracking, certificate revisions, binding switches, revocation records and indexes. Numbers 0084 and 0091 are unused. The upgrade records the existing destinations for pending deliveries without a plan. Reconcile all external changes, especially revocations and unresolved orders, before resuming from a restored backup.
- **Manual downgrade.** From 0.1.52 follow [Go back from 0.1.52](#go-back-from-0152). From 0.1.51 follow [Go back from 0.1.51](#go-back-from-0151). From 0.1.50 to 0.1.49 follow [its own section](#go-back-from-0150-to-0149). For every other pair of releases use a backup. An update can change the database, and an earlier release then refuses to start on it with `database schema … is newer than this release`. In that case, keep the older server offline. Use a compatible backup taken just before the update, its matching key material and the earlier release, and follow [Restore an archive](#restore-an-archive) on an isolated host. Keep the newest intact erasure ledger with the database. Releases through 0.1.36 ignore it; see [Updates, rollback and earlier releases](#updates-rollback-and-earlier-releases). Restoring loses database changes after the snapshot. It does not undo orders already placed or changes already written to targets. An earlier release may lack the delivery and renewal checks below. Compare live certificates with the inventory and check the CA’s order history before restarting automation.

### Go back from 0.1.52

0.1.52 changes the database (all migrations from `0169` on). No earlier version can use it afterwards, so the way back is 0.1.51 with a backup from before the update. If the update has not finished, follow [A platform update stopped](#a-platform-update-stopped) first.

**What you lose.** Everything after the backup is missing: certificates, systems, settings, users and history. Certificates that 0.1.52 issued stay on your systems, but VERNIMP no longer has them or their keys. Orders at a CA and changes on systems are not undone. If you can wait for a correction, stay on 0.1.52.

**How.** There is no in-place downgrade. The only way back is the validated restore of a backup taken before the update, exactly as in [Go back from 0.1.51](#go-back-from-0151), with the versions moved up by one:

- You are leaving **0.1.52**. Set `suffix=.0.1.52` once in step 3. Use that ending for the saved paths in steps 6 and 7. A backup made by 0.1.52 does not work on 0.1.51.
- You install **0.1.51** as the way back (step 5), with the same console name and port.
- If you return to the original data, set the temporary installation aside with `.0.1.51`. Use `suffix=.0.1.52` and the original publisher records for both checks in step 4, then reinstall 0.1.52.
- The checks, the restore command, the key `/etc/vernimp/kek` and the erasure ledger `vernimp.db.erasures` are the same.
- The note in step 5 about 0.1.49 and earlier putting an older certificate over a newer one does not apply here, because you return to 0.1.51.

**If you have a profile for certificates with the Entra device ID**, do this before step 3. 0.1.51 does not know this kind, its mark or a profile without a list. A profile of this kind that reached 0.1.51 would be an ordinary Intune profile there: without a list it issues nothing, and with a list it issues for a listed device ID without checking the mark. The backup from before the update cannot contain one, so use only that backup. Never change the schema number in the database to make 0.1.51 start.

1. In Intune, remove the assignments of the SCEP profiles that belong to these profiles. Devices would only get errors, because their address no longer exists after the way back.
2. Turn off these profiles in VERNIMP and wait until **Enrollments** has no open request.
3. Revoke what must not sign in any more, and write down the serial number and the CA of **every** certificate of these profiles that is still valid. After the way back, VERNIMP does not know them. It cannot revoke them, and its revocation list no longer has what you revoked since the backup.
4. After the restore, compare your notes before you choose **Review acknowledgement…**. If a revoked certificate must stay refused, the systems that check it have to refuse it themselves, or stop trusting that CA. Otherwise stay on 0.1.52.

Do not build a replacement in 0.1.51 with an allowed name that fits every device ID. There, any other Intune profile with a name that a device can choose could get the ID of another device.

**Go forward again** with a normal update to 0.1.52 or later. It keeps the restored data.

### Go back from 0.1.51

0.1.51 changes the database. No earlier version can use it afterwards, so the way back is 0.1.50 with a backup from before the update. If the update has not finished, follow [A platform update stopped](#a-platform-update-stopped) first.

**What you lose.** Everything after the backup is missing: certificates, systems, settings, users and history. Certificates that 0.1.51 issued stay on your systems, but VERNIMP no longer has them or their keys. Orders at a CA and changes on systems are not undone. If you can wait for a correction, stay on 0.1.51.

**Check first.** These steps are only for a server without separate tenants, with its data in `/var/lib/vernimp` on the same volume as `/var/lib`:

```sh
sudo /opt/vernimp/current/vernimp-installer status
sudo grep '"database"' /etc/vernimp/vernimpd.json
findmnt /var/lib/vernimp
```

The first command shows phase `installed`, the second names `/var/lib/vernimp/vernimp.db`, the third prints nothing. Otherwise restore on another server, see [The server is lost](#the-server-is-lost).

1. Find the backup. A console update can leave a pre-update copy alongside the regular backups.

   ```sh
   sudo find /var/lib/vernimp -mindepth 2 -maxdepth 2 -type f \
     \( -path '/var/lib/vernimp/update_*/before.vbackup' -o -path '/var/lib/vernimp/backups/*.vbackup' \) -ls
   ```

   Choose a verified copy from before the update. Compare its instance, release and UTC time with your records at the restore prompt. File times alone can mislead after a clock correction. A backup made by 0.1.51 is too new for 0.1.50.
2. Keep the backup, a verified copy of the configuration including publisher trust files but excluding `kek`, and the newest `vernimp.db.erasures` (if present) off this server. Preserve ownership and permissions. Store the matching key and its version separately. Have the verified installation media for both versions ready. Finish any pending update, stop incoming work and isolate the server from systems and agents.
3. Set `suffix` once to the version you are leaving. Use ordinary removal. **Never add `--purge`.** Set `keys` to the SHA-256 digest of `release-keys.json` from your independently verified records. If you have a recorded `release-rotation.json`, set `rotation` to its digest too. Use lowercase hex. Stop if you cannot establish which files to expect.

   **No publisher pins.** Only if your records confirm neither file was configured, set both `keys=none` and `rotation=none`. The earlier installer can then run without checking the publisher.

   ```sh
   sudo sh -eu -c '
     suffix=.0.1.51
     keys=REPLACE_WITH_SHA256
     rotation=none
     src=/etc/vernimp$suffix
     check_only=
     stop() { echo "Stop. Check $1" >&2; exit 1; }
     verify() {
       [ ! -L "$1" ] || stop "$1"
       if [ "$2" = none ]; then [ ! -e "$1" ] || stop "$1"; return; fi
       [ -f "$1" ] && [ "$(stat -c %h -- "$1")" = 1 ] || stop "$1"
       hash=$(sha256sum < "$1")
       [ "${hash%% *}" = "$2" ] || stop "$1"
     }
     check() {
       [ -d "$1" ] && [ ! -L "$1" ] || stop "$1"
       verify "$1/release-keys.json" "$keys"
       verify "$1/release-rotation.json" "$rotation"
     }
     [ "$keys" != none ] || [ "$rotation" = none ] || stop "the publisher pins"
     if [ -n "$check_only" ]; then
       check "$check_only"
       echo "Publisher settings checked in $check_only."
       exit 0
     fi
     [ ".$(cat /opt/vernimp/current/VERSION)" = "$suffix" ] || stop "the installed version"
     check /etc/vernimp
     for d in /etc/vernimp /opt/vernimp /var/lib/vernimp; do
       [ -d "$d" ] && [ ! -L "$d" ] && [ ! -e "$d$suffix" ] && [ ! -L "$d$suffix" ] || stop "$d and $d$suffix"
     done
     /opt/vernimp/current/vernimp-installer uninstall
     for d in /etc/vernimp /opt/vernimp /var/lib/vernimp; do
       mv -nT -- "$d" "$d$suffix"
       [ ! -e "$d" ] && [ ! -L "$d" ] && [ -d "$d$suffix" ] && [ ! -L "$d$suffix" ] || stop "$d$suffix"
     done
     mkdir -m 755 /etc/vernimp
     check "$src"
     if [ "$keys" != none ]; then cp -pP -- "$src/release-keys.json" /etc/vernimp/; fi
     if [ "$rotation" != none ]; then cp -pP -- "$src/release-rotation.json" /etc/vernimp/; fi
     check /etc/vernimp
     echo "Folders moved. Publisher settings checked against $src."
   '
   ```

4. Continue only after **The console no longer runs on this server** and **Folders moved. Publisher settings checked** with the correct folder. Leave agent folders and earlier `.before-restore-…` copies alone. If removal failed, follow its message and check the services.

   **If a move or copy failed**, stay offline. Inspect all three path pairs and preserve any partial new configuration separately. For each check below, run step 3 with the same independent digests and set `check_only` to the folder. This exits before removal.

   - Before returning a moved configuration, check it with `check_only=$src`. Keep any rejected source as evidence. Never change it or put it back.
   - **Only the publisher files were rejected.** Repair a private copy of that folder. Do not return the copy from step 2: its installer record predates the removal, and the installer would not set up the service again. Set `saved` to that copy, use it only to compare, and run these commands with the version you left:

     ```sh
     src=/etc/vernimp.0.1.51 new=/etc/vernimp.recovered saved=REPLACE_WITH_FOLDER
     sudo mkdir -m 700 $new && sudo cp -aT $src $new &&
       sudo grep -E '"(version|phase)"' $new/.install-state.json && sudo diff -qr "$saved" $new
     ```

     Go on only if the record names the version you left and phase `removed`, and nothing differs except the publisher files, `kek`, `.install-state.json`, `.release-history.json` and `update`. Compare `kek` with your separate copy using `sudo cmp`. Then remove each rejected publisher file from the copy and put the one from your independent records in its place. The commands show the pins. Use `release-rotation.json` the same way. If the records expect no such file, only remove it:

     ```sh
     sudo rm -f $new/release-keys.json
     sudo install -m 644 REPLACE_WITH_RECORDED_FILE $new/release-keys.json
     ```

     Check the copy with `check_only=/etc/vernimp.recovered`, then return it with `sudo mv -nT $new /etc/vernimp && [ ! -e $new ] || echo "Not moved"`. After `Not moved`, step 3 left an empty `/etc/vernimp`. Move that aside and repeat.
   - **The record is missing, names another phase, or anything else differs.** Stay offline and [restore a verified backup on a clean replacement](#the-server-is-lost).
   - Return only the folders just moved or the checked copy, only into absent paths. Check again with `check_only=/etc/vernimp`. Resume on the original data with verified media for the version you left only after this check succeeds. Otherwise keep the server offline.

5. Install 0.1.50 with the same console name and port, also if the backup is from an older version. 0.1.49 and earlier can put an old certificate over a newer one after a restore. Do not create an administrator.

   ```sh
   curl -fsSL https://raw.githubusercontent.com/Rismondo-NET/VERNIMP/main/deploy/get-vernimp.sh | sudo sh -s -- --version 0.1.50
   ```

6. Compare the settings of the server:

   ```sh
   sudo diff /etc/vernimp.0.1.51/vernimpd.json /etc/vernimp/vernimpd.json
   ```

   Keep the installed `listen`, `allowed_hosts`, database, key paths and TLS settings. Use `reconfigure` for changes to managed settings before restoring. Review any extra settings for compatibility with the earlier version. If the saved file sets `kek_version`, put the same number in the new file last. Do not restart between that edit and the restore.
7. Restore the backup. Give the path that you found, now below `/var/lib/vernimp.0.1.51`:

   ```sh
   sudo /opt/vernimp/current/vernimp-installer restore --archive /var/lib/vernimp.0.1.51/update_…/before.vbackup
   ```

   For the key type `/etc/vernimp.0.1.51/kek`. For the list of deleted keys type `/var/lib/vernimp.0.1.51/vernimp.db.erasures`, if that file exists. It keeps certificate keys deleted since the backup from coming back.
8. Sign in with your previous account and do [what waits after the restore](#after-the-restore). Compare **Live check** before you resume a system: it can show a newer certificate that 0.1.51 delivered. Computers with an agent wait as well. Compare the key of each one and allow delivery again. Connect computers again that were added after the backup.

[When renewal starts again after a restore](#restore-an-archive) lists what is ordered and when. Current versions clear an outstanding request brought back by a restore when there is no corresponding active update. Earlier versions may show **Installing** for ten minutes, then **Request unconfirmed**. Check the installed version and updater journal as [described above](#a-platform-update-stopped) before dismissing it.

**Go forward again** with a normal update to 0.1.51 or later. It keeps the restored data.

**Return to the data of 0.1.51** only if you have not acknowledged the restore, resumed a system or deleted a certificate in 0.1.50. Nothing checks this for you. 0.1.51 would go on where it stopped, could order again and could put an older certificate back. Run step 3 with `suffix=.0.1.50` and the matching publisher settings. End the quoted script after the second `done`, before `mkdir`. Check that all three moves succeeded. Follow the checks in step 4 with `suffix=.0.1.51` and the original publisher records before and after returning the three `.0.1.51` folders to absent paths. Only then install with the command in step 5 and `--version 0.1.51`.

Once you have verified recovery, remove only the folders you set aside and no longer need, including any superseded `/var/lib/vernimp.before-restore-…` copy. They contain keys and data. Preserve rejected sources and any other evidence under investigation.

### Go back from 0.1.50 to 0.1.49

Both releases use the same database format. If 0.1.50 does not work for you and you cannot wait for a correction, you can temporarily start 0.1.49 on the current data under the conditions below. If an update is unfinished, follow [A platform update stopped](#a-platform-update-stopped) first.

The installer cannot do this. `install.sh` of 0.1.49 refuses data of a newer release, and its `restore` refuses a backup made by 0.1.50. Do not work around that with `--purge`.

**All of these must be true.** If one is not, stay on 0.1.50.

| Condition | How to check | Otherwise |
| --- | --- | --- |
| This server was updated from 0.1.49, and it has no separate tenants. | `ls /opt/vernimp/releases` lists `0.1.49`. | There is no release to go back to. Separate tenants are not tested. |
| No restore is unfinished. If you restored a backup with 0.1.50, every system that the restore paused is resumed, and each of its certificates has a version issued after the restore. | **Settings → Backup**, **Systems**, and **Versions** of each certificate | 0.1.49 can order again and put an older certificate back on a system. |
| No certificate of a Windows CA is withheld. | Open alerts. Revoke the certificate at the CA first, as the alert says. | 0.1.49 shows only that the request was refused. |
| The clock of the server is right. | `timedatectl` | Renewals can start early or late. |

1. In **History**, choose **Check the history**. Go on only if it says **The history is intact.**
2. Open each certificate and compare **Configured** and **Live check** of its systems with **Intended**. If an order is waiting, check at the CA whether the certificate was already issued.
3. Choose **Back up now** under **Settings → Backup**. Confirm success, copy the backup, configuration and latest erasure ledger if present off the server and store the matching key separately. Verify that no update or backup is in progress.
4. Stop the server, switch the program and start it again. In a test on Debian 13 this took a few seconds. A backup that is running is stopped and starts again at its next time.

   ```sh
   sudo systemctl stop vernimpd-backup.timer vernimpd-backup.service vernimp-updater.path vernimpd.service
   sudo ln -sfn releases/0.1.49 /opt/vernimp/current
   sudo systemctl start vernimpd.service vernimpd-backup.timer
   ```

5. Sign in. The version at the bottom of the menu is 0.1.49. Compare **Live check** with **Intended** again. Work that was running goes on.

**While 0.1.49 runs:**

- Do not retry a delivery that dates from before a restore. 0.1.49 does not check it.
- Do not restore a backup with 0.1.49. Go forward to 0.1.50 first.
- Do not start an update in the console and do not run `vernimp-installer repair`. The installer still has 0.1.50 on record. `status` therefore reports drift at `/opt/vernimp/current`.
- Windows agents keep their version and go on working.

**Go forward again** with the same checks and the same three commands and `releases/0.1.50`, then run `sudo systemctl start vernimp-updater.path`. After that, updates work as usual.

## Free disk space

VERNIMP opens the alert **Server disk space is low** while it can still write. It checks every minute.

| Volume | Alert below |
| --- | --- |
| The data directory | 1 GiB, or twice the size of all databases if that is more |
| The start records under `/srv/vernimp` in a tenant installation | 128 MiB |

The alert names the directory, its free space at that moment and the threshold. It closes by itself when 25 percent more than the threshold is free. In a tenant installation only platform administrators see it, in every tenant. Move verified backups off the server, then free space or enlarge the volume. Never delete database, `-wal`, audit head or start record files.

## Create and check a backup

1. As a global administrator, open **Settings → Backup** and choose **Back up now**. The running service uses its own credential and the same authenticated archive checks as the backup command. The archive stays in `backups/` beside the database. The console never downloads it or its key.
2. Read **Manual backup** for the result of the latest console request. If the answer is lost, choose **Refresh status**. The server may still be verifying the snapshot. **Backup history** shows the last recorded archive from any source, including a scheduled job. Match the filename before using the time or audit position shown there.
3. If creation is blocked, finish restore review or update recovery first. For a storage error, check free space and service-account access to the backups directory. Use a real directory. For an audit or credential failure, preserve the original files and investigate on the host.
4. Copy confirmed archives, configuration and the latest [record of deleted keys](#certificate-key-erasure), if present, to protected, versioned storage off the server. Keep a copy of `/etc/vernimp/kek` separately, with its version if `kek_version` is set. Archive metadata, inventory and audit history are readable. Confirm the external job and rehearse a restore independently. See [Back up the data and the key](installation/REFERENCE.md#back-up-the-data-and-the-key).

**The server could not verify an issuing CA key against its certificate or signing request.** No backup was saved. Keep earlier backups and check CA generations and pending requests. Preserve the original database and keys. For a never-active draft or a prepared renewal, [review eligibility and the parent CA’s signing status](#discard-a-vernimp-ca-that-was-never-active). Keep the request if a parent signed it or you are unsure. Never discard an active generation to make a backup. If the records cannot be recovered, [restore an intact earlier copy](#the-server-is-lost).

**How many archives to keep.** On an ordinary installation, a manual backup never removes earlier archives. The next scheduled pass counts manual archives too. By default it keeps the newest 14 through the new backup’s time, including that backup even on a tie. After a clock correction it also keeps up to 14 with later dates, newest first. Further corrections share the same limit. Allow space for both groups and the next snapshot. Other instances, unreadable manifests and archives published after this run are outside its count. A readable manifest alone does not establish that an older backup will restore.

If retention stops because the new archive could no longer be verified, keep earlier backups. Compare the named file with **History** and check storage before relying on it. A recorded creation alone cannot prove the file still exists. If an overlapping run has already replaced it with a verified archive, use the later copy.

A cleanup that stops opens the alert **Backup cleanup stopped**. The page **Backup** shows it too. It names the archive that was just made, the folder, what was deleted and what to check. Backups fill that storage until a later cleanup succeeds. There is one alert for each backup folder. The next stopped cleanup of the folder updates it, and the next successful scheduled cleanup closes it. A manual backup on an ordinary installation removes nothing, so it leaves the alert as it is. For a folder that you no longer use, run the scheduled backup once more with that folder to close it.

**Last manual backup unconfirmed** means an archive may already exist. Preserve it and compare the displayed filename with the server directory and the administrator’s `backup.requested` and `backup.unconfirmed` events in **History**. A request without an outcome also shows this warning, with no filename. Investigate disk space, directory access and the audit log before asking for a new copy. Only a matching `backup.created` records success. A file alone cannot establish that result. Scheduled jobs, refreshing the page and restarting the server leave the manual result intact. A new console attempt replaces it. Restore starts a new history for manual attempts.

API clients read `manualBackup.revision` from `GET /api/v1/backup-status` when its state is `ready`. Send only that revision to `POST /api/v1/backups` with the session CSRF header. The server rechecks the active global administrator when recording the request. Each admitted attempt consumes its revision and runs alone among console requests. A restart invalidates old revisions. After publication, `recent` indicates recorded success and `unconfirmed` indicates uncertainty during the one-minute wait. Once `ready`, check `manualBackup.lastResult` for the outcome (`created`, `failed` or `unconfirmed`), audit time and optional basename. After a lost response or HTTP 409, always read status before starting another backup. An unconfirmed attempt never resets the backup age warning.

An open audit-chain alert blocks console backups. Preserve the existing anchor and compare **History** with independent records. If the chain itself fails verification, restore a trusted archive. Only after an independent investigation can the host administrator decide whether to accept a verified head with the server stopped. The console cannot make that decision.

## The audit chain does not match

The alert opens when the audit log in the database doesn’t match the audit head that is stored beside it. The usual reason is that only one of the two files was replaced or restored. While it is open, a conversion to tenants is refused.

1. Find out which file was replaced. Compare the times of `vernimp.db` and `vernimp.db.audit-anchor` in the data directory with your restores and copies.
2. If the matching file still exists, stop the service, put it back, and start the service. The alert closes when both match again.
3. If the database is the right one and only the stored head is out of date, stop the service and accept the audit log as it is. Run as root:

   ```sh
   systemctl stop vernimpd
   /opt/vernimp/current/vernimpd audit accept-head -config /etc/vernimp/vernimpd.json
   systemctl start vernimpd
   ```

   The command records this decision in the audit log and closes the alert. It refuses a log whose entries were changed. In that case restore the last good backup.

## Certificate key erasure

When you choose **Delete permanently…** for an archived certificate, VERNIMP records each private key's ID before deleting the key. This protection does not cover other key cleanup, such as cancelling a pending manual signing request or discarding a key after an invalid AD CS issuance. The erasure ledger is next to the database with `.erasures` added to its name, normally `/var/lib/vernimp/vernimp.db.erasures`. In tenant mode every tenant has its own, next to its database. Each entry lists the key ID, the certificate version ID and fingerprint if available, and the time. Entries are authenticated with a key derived from the installation's key-encryption key and bound to this installation. The ledger contains no key material or certificate names. VERNIMP appends entries without changing earlier complete entries. Every new backup includes the ledger.

At startup, at the end of a restore and on permanent deletion, VERNIMP checks the ledger. If it verifies, VERNIMP deletes any listed key that the database still holds. An offline restore or update rollback stops before publishing the database if the check fails. History shows the deletion itself as `key.erased`, next to `certificate.deleted`. A key deleted again shows as `key.erasure_reapplied`. `key.erasure_preserved` records that the last key in the ledger was already absent.

A backup stops if the erasure ledger is empty or ends with an incomplete entry. This applies both when the snapshot is taken and before publication. Keep the original file in place. If an append was interrupted on the live installation, restart the original server and check the erasure alert and History. The server verifies the database history before repairing an interrupted append. If the alert remains open, keep the files for investigation. Never trim a copy to make a backup or restore pass.

Keep the ledger:

- Treat it like the audit anchor. Do not edit, shorten, rotate or replace it. After deleting certificates, copy it together with a new backup to your off-host storage.
- It only works with this installation's key-encryption key. VERNIMP has no way yet to carry it over to a new key-encryption key.
- It holds at most 64 MiB, about 300,000 deleted keys.

**Erasure ledger cannot be trusted** (console: *Record of deleted keys needs repair*, condition `erasure_ledger_invalid`). The ledger is missing although the history records a deletion, it does not authenticate, it belongs to another installation, or it lacks entries that the history records. VERNIMP keeps running: renewals, deliveries and the console go on. It deletes nothing because of the ledger, refuses **Delete permanently…** (HTTP 409) and refuses backups, and the alert stays open. A deletion that was recorded but not finished before the damage stays unfinished: VERNIMP cannot tell which keys a damaged ledger means, so those keys stay in the database and usable until the ledger is repaired. To repair, stop the service and keep all files as they are. Put back the latest intact ledger of this installation from your off-host storage, owned by the service account with mode `0600`, then start the service again. The next start or permanent deletion checks the ledger, finishes the deletions it lists and closes the alert. A backup checks the ledger but cannot finish a pending deletion. If a listed key is still present, restart the service with the intact ledger before retrying the backup. Do not create an empty file and do not remove lines.

**Interrupted write on the live server.** At startup VERNIMP checks the complete entries against the database history before repairing an interrupted header or removing an unfinished final line. That line must be at most 512 bytes and contain only characters allowed in an entry. If a committed deletion is missing from the complete entries, the server leaves the file untouched and raises the alert. An offline restore or rollback cannot tell an interrupted write from a short copy and refuses either.

Startup stops if VERNIMP cannot record the alert, cannot read or write the database, finds an entry for a secret that is not a certificate key, or cannot delete a listed key. The log then says `certificate key erasure recovery` and the cause. Keep all files as they are and investigate before you start again.

**Write-ahead log not emptied after a key deletion** (console: *Deleted key may remain on disk*, condition `erasure_wal_unconfirmed`). The deletion is done. Until SQLite's log file next to the database (`-wal`) is emptied, it can still hold the encrypted key. VERNIMP tries again at the next key deletion and at the next start, and closes the alert once emptying succeeds. A long read, such as a backup, usually holds the log. Restart the service at a quiet time if the alert stays open.

What the deletion does on disk: SQLite overwrites the space of deleted rows, and VERNIMP empties the write-ahead log afterwards. Space freed before this release, snapshots of the storage, and copies made by backup tools outside VERNIMP are not overwritten.

### Restore and keys deleted after the backup

- **Supply the newest ledger.** `vernimp-installer restore` asks for it. For `vernimpd restore`, put the newest copy of the ledger at the destination database path with `.erasures` added, owned by the service account with mode `0600`. The restore compares it with the ledger in the archive and uses the longer one, if one begins with the other. Keys it lists are deleted from the restored database before it is published. If the histories disagree or the supplied file is incomplete (even missing only the final newline), restore stops before publishing the database. Preserve the file and obtain an intact copy. After a late restore failure, check the destination: a verified ledger may already be in place.
- **Without a newer ledger,** keys deleted after the backup may be back. If you cannot obtain an intact copy and accept this risk, an ordinary restore can use a fresh destination with no `.erasures` file. An empty file is not a substitute. This is not an update rollback procedure. The restored server opens the warning *Deleted keys may be back after restore* (`erasures_after_backup_unknown`). Look for `certificate.deleted` events in an audit copy newer than the backup and delete those certificates again before their keys are used. Acknowledging the restore closes the warning.
- A certificate whose keys were deleted again comes back as it was in the backup, without its keys. If it was archived then, delete it permanently once more to finish. If the backup is older than the archiving, the certificate comes back active: archive it, then delete it permanently again.

### Updates, rollback and earlier releases

- Earlier servers do not recognize the reservation of a SCEP registration certificate before its first profile uses it, so never pair it with a system or export its key after a downgrade.
- New archives have format 3 and contain the ledger, also while it is empty. Releases up to 0.1.36 refuse to restore them. Archives of 0.1.36 and earlier (format 2) restore with this release.
- An update's backup is taken, and restored on rollback, by the updater helper of the release installed before the update. The helper is replaced only after the update is committed. While an update holds the server, no new permanent certificate deletion is admitted.
- From this release on, the helper includes the ledger in the update's backup and applies the live ledger when it rolls back.
- **Going back to 0.1.36 or earlier.** Version 0.1.36 cannot open the upgraded database or restore a format 3 archive. Restore a verified pre-upgrade format 2 backup with the matching earlier binaries and keys on an isolated host. An earlier server ignores the ledger and can use keys restored from before a deletion. Review all later deletions before allowing access. Keep the newest intact ledger next to the database. The next ledger-aware startup removes the listed keys again. Keys missing from that record are unprotected.

### Backup with separate tenants

The running service makes this backup itself, because nothing else can read all databases while it runs. `vernimpd-backup.timer` stays off.

- **When.** Once a day, and whenever a platform administrator chooses **Back up now** under **Settings → Backup**. After a failure the service tries again every hour. The first one follows ten minutes after a start if the last complete backup is older than a day.
- **What.** One archive of the installation, one of every tenant, also of a suspended one, and the records that a start needs. They lie in the folder `backups` beside the database: `set_….vset` is the list of a backup, `set_….start` holds its start records (confidential, like the archives: it can hold tenant names in plain text), and each `tenant-…` folder holds the archives of one tenant. Always copy the whole folder. A single file from it restores nothing.
- **How long.** The last 14 complete backups stay. This number cannot be changed yet. Of incomplete backups only the last useful one stays. An older backup stays longer only while it holds the last usable archive of the installation or of a tenant. If older backups cannot be deleted, **Back up now** says so beside the finished backup, and the daily backup writes it to the log of the service.
- **When a tenant fails.** The page and the alert **Backup is incomplete** name it. The last complete backup stays, and an incomplete one never counts as the last copy. A tenant that is closed because of a fault cannot be backed up. Correct the fault or [restore the tenant](#restore-one-running-tenant), then make a new backup.
- **A tenant that an earlier restore left out.** It has no database on this server, so the backups are complete without it. Their list says that it was left out, and the next restore shows it again.
- **Space.** Allow for 16 times the size of all databases together, and more for a new tenant.

No backup has the private keys that [a computer made itself](#make-the-private-key-on-the-computer).

Keep the key `/etc/vernimp/kek` in another place than the folder. The archives cannot be opened without it.

## Planned maintenance and recovery

### The server is lost

Use a verified archive (`….vbackup`) and its matching key from `/etc/vernimp/kek`. Without that key a backup cannot be opened. Also bring the saved configuration, publisher trust files and newest intact `vernimp.db.erasures`, if present. For separate tenants use [the whole folder](#a-lost-server-with-separate-tenants).

1. Make sure the lost server cannot start again. Two servers would act on the same certificates. Isolate the replacement and check its clock, free space and console port.
2. [Install VERNIMP](installation/REFERENCE.md) on the replacement at the backup’s version or later. Give it the old console name and port so the restored internal CA can sign for the name and agents can find it. Do not create an administrator. Compare the saved configuration with the new one. Keep the new database and key paths. Use `reconfigure` for managed settings. If the old server set `kek_version`, set the same number in `/etc/vernimp/vernimpd.json` last and do not restart before the restore.
3. Copy the archive, latest list of deleted keys and matching original key file into a protected location outside the new data directory, for example under `/root`. Restrict access to root. Run the following command with the actual archive name.

   ```sh
   sudo /opt/vernimp/current/vernimp-installer restore --archive /root/ARCHIVE.vbackup
   ```

   Enter the path to the saved key file when asked. Give the newest copy of `vernimp.db.erasures` if available. Without it, [keys deleted after the backup can return](#restore-and-keys-deleted-after-the-backup). The installer checks the backup while the new server runs. Compare the verified instance, version and UTC time with your records before confirming. The installer names the folder where it keeps the previous data and key.
4. Open the address it shows and sign in with your previous account. Then do [what waits after the restore](#after-the-restore).
5. Delete the copy of the key from `/root`. Once the restored server is fine, delete the folder with the former data as well.

The new server keeps its own address and port. If the address differs from the old one, let the old name lead to the new server, because agents look for it there.

- **The command was interrupted.** Run the same command again. Nothing has to be cleaned up. If you had already confirmed the restore, the command names it and asks whether to finish it. It does not read the archive for that. Until it is finished, the other installer commands refuse to change this server. If you had not confirmed it, the command starts over.
- **What the server had before.** Its data, local backups and key are set aside beside the data directory, normally in `/var/lib/vernimp.before-restore-…`. The command never deletes them. If the server was in use, or that cannot be ruled out, it asks for the instance ID. It looks again after the service has stopped, so the question can come at that point too. Without the right answer the restore is given up. What was running or enabled before is so again. If a unit cannot be switched on again, the command names it and keeps it on record. `restore`, `repair` and `reconfigure` still work then. Each of them tries the unit again, before its own work and after it. If a run was cut off while it switched a unit on, the next one looks at the unit first. If the unit is off, the command asks before it starts it, because somebody can have stopped it since. Without a terminal it leaves the unit alone.
- **Certificate keys were deleted on this server in the meantime.** When a server gets its own older backup, the command compares the list of deleted keys once more after the stop. If the restore would bring a deleted key back, the server starts again as it was. Run the command again and accept its own list.
- **The restored internal CA does not sign for this server.** The command stops before any change. It shows the `reconfigure` command and the names to type there.
- **The lost server used another key version.** If its configuration set `kek_version`, set the same number in `/etc/vernimp/vernimpd.json` on the new server before you run the command. Do not restart the service in between.
- **The backup is from a newer version.** The command names the version. Update the new server to it first.
- **The installer cannot authenticate a legacy archive.** Look for an authenticated backup from the same server first. If this is the only copy, see [Restore an archive](#restore-an-archive).
- **The data folder is a disk of its own.** The command cannot exchange a mounted folder. Install into a folder inside that disk, for example `--data-dir /mnt/vernimp/data` with the disk at `/mnt/vernimp`.
- **An update is waiting or in progress.** Check **Platform updates** and let the updater finish before trying the restore again. If recovery is required, [inspect the active update](#a-platform-update-stopped). When another instance takes over, the installer discards the former server’s idle update status and journal.
- **An update marker exists but the journal has no active update.** Keep this computer offline. Preserve the hold or stop marker, journal if present, update records, matching installation inventory, data and key. If a restore was interrupted, inspect both paths in the message before choosing a copy. The folder set aside can hold the former data under `data` and staged replacements under `new`. Do not remove a marker to force a retry. If you cannot resume or recover the update safely, [restore a verified backup on a clean replacement](#the-server-is-lost), even if you know which update left the marker.
- **The restored server does not start.** Keep the former data and key. Check `sudo systemctl status vernimpd.service`, the reported log lines, available space, console port, time and configuration. Fix the cause and repeat the restore command. If the exchange is complete and this ordinary installation still cannot start, answer no to finishing that restore to choose another archive.
- **The lost server had separate tenants.** Its backup is a folder. See [the next section](#a-lost-server-with-separate-tenants).

### A lost server with separate tenants

Use the entire `backups` folder of the lost server and its matching key. Check the proposed tenant list before confirming. A tenant left out stays closed.

1. Make sure the lost server cannot start again.
2. Install **the version of the backup** on a new server with the original console name and port, the standard data folder and the default key version (1). The command names the version if it differs. Update after the restore. Do not create an administrator, and do not convert the new server.
3. Copy the folder and the key file to the new server and name the folder:

   ```sh
   sudo /opt/vernimp/current/vernimp-installer restore --archive /root/backups
   ```

   The command takes the newest complete backup in the folder. To take another one, name its list, for example `--archive /root/backups/set_….vset`, and leave the other files where they are. It checks every part, shows each tenant with its state and asks before it changes anything.
4. Sign in with your previous account, local, Microsoft or LDAP. The first start checks every database and can take some minutes.
5. Open **Settings → Backup**. A platform administrator compares the tenants and platform administrators with their records and chooses **Release the installation…**. An administrator of each tenant does [the review](#after-the-restore) of that tenant on the same page. Until then nothing is issued or delivered for it.
6. Copy new backups off this server again. It makes them by itself every day.

- **A tenant is marked NOT RESTORED.** Its part is missing, damaged or belongs to another backup. The other tenants can be restored without it. It then stays closed, **Settings → Tenants** shows the reason, and it cannot be added later. If you have an intact copy of its folder `tenant-…`, answer no, put the copy in place and run the command again.
- **A tenant was left out by an earlier restore.** The command says so before it asks. Nothing in this folder can bring that tenant back. It stays closed on this server as well.
- **The part of the installation itself is missing or damaged.** Nothing can be restored from this backup. The command names the list of the next older backup that is intact, if there is one. Run the command again with that list if you accept the older time.
- **A file could not be read or written.** The command stops, names the path and changes nothing. Check free space (also in `/tmp`) and permissions there and run it again. A storage error never leaves a tenant out. If one archive in the backup folder can never be read again, move it away. The command then shows its tenant as missing.
- **A tenant was waiting to be deleted.** A restore never deletes a tenant. The tenant is suspended and its date is gone. The review of the installation names it with that date. If it is to go after all, order the deletion again after the release.
- **Certificate keys were deleted after the backup.** They can be back, because the command takes no newer lists of deleted keys here. Each tenant that is affected or cannot rule it out shows *Deleted keys may be back after restore*. Delete those certificates again before you release the tenant.
- **The command was interrupted.** Run the same command again, as for an ordinary server.
- **The restored server does not answer.** The command shows its log. Mend the cause and run the same command again. A server with separate tenants cannot be the target of another restore, and `repair` and `uninstall` refuse it as well. If it cannot be mended, start again on a new server. The backup folder is not changed.
- **The start records.** The restored server keeps them on its own disk under `/srv/vernimp`, also if the lost server had them on a separate protected disk. The command refuses a backup whose start records lay in other folders.

These things are not possible: restoring over a server that already has separate tenants, restoring one tenant from the folder, and restoring into another version than that of the backup. To return one tenant of a running server to an earlier time, use [Restore one running tenant](#restore-one-running-tenant).

### After the restore

In **Settings → Backup**, check **Restore review** or, for a tenant, **Restore of this tenant**. While quarantine is active nothing is issued or delivered.

1. Compare the restored orders, pairings and queued work with live systems and the CA’s records. Check what changed since the backup.
2. Record missing revocations before acknowledging. If a version is missing, keep quarantine in place.
3. [Decide about the server settings from the backup](#decide-about-settings-after-a-restore) that allow more than the configuration file.
4. Choose **Review acknowledgement…**. Confirm the checks you completed.
5. Choose **Acknowledge restore**. Expect **Quarantine was acknowledged**. Deliveries stay paused.
6. Recreate required approvals and bulk codes. Pending receipts from the backup cannot complete an enrollment.
7. A device identity profile without a list issues nothing until it has a [new mark](#certificates-with-the-entra-device-id), because VERNIMP does not know what happened in Intune since the backup. One with a list goes on.
8. For each paused computer, compare its key fingerprint before **Compare and resume…**. Review the agent in inspection mode before allowing delivery.
9. Resume deliveries one system at a time. Check each live endpoint.
10. Replace any metrics token and enable the external heartbeat again if used. Verify the next backup and its off-server copy.

### Move the server or plan an outage

VERNIMP has one active server. Plan an outage. A second installation cannot take over automatically. For a managed release change, use **Platform updates** and its own hold and drain procedure. For a host move or a recovery rehearsal, use the following checks.

1. Agree who can stop and restart the service, the maximum outage and how much work may be lost. Name one person to control the handover. Record the version, instance ID, CA fingerprint and audit head independently. Check renewal deadlines and obtain the required named approvals before any production action.
2. As a global administrator, open **Settings → Backup → Planned maintenance**. Choose **Refresh status** under **Manual backup**. The timestamp comes from the server. An unavailable check, an active restore, an unresolved manual backup or an update hold needs investigation before handover. Keep quarantine in place until the [restore review](#after-the-restore) is complete.
3. Review **Jobs**. The counts cover all queued jobs (including delayed retries) and jobs recorded as running. Local engine work can overlap with these counts. Do not add them. Let work finish. If a job is blocked, investigate before rescheduling the window. **Other operations** shows the first outstanding host lease or unknown outcome, agent update in progress or notification being sent, using the platform update check. Follow the job link when present. Read back the external result before retrying. Refresh to see the next blocker.
4. [Create and check a backup](#create-and-check-a-backup). Missing, unauthenticated or old archives require a fresh authenticated copy. If age warnings are off, check the time against the agreed recovery point yourself. Confirm the off-host copy, configuration and separate original key and version are accessible. Require a successful isolated rehearsal with the matching release. Archive metadata alone cannot prove any of these.
5. Freeze incoming change requests and external automation using the site's approved controls. Refresh again. These reads are separate observations. They neither drain nor block new work and cannot detect every client, external job, in-flight request or other server. Finish any update recovery first. Stop the managed writers as in [After a restore or storage move](#after-a-restore-or-storage-move), step 2. Verify shutdown and prevent automatic restart. Account for work admitted after the last check.
6. For a move, with the old daemon stopped, take the final application backup using the [scheduled backup service](installation/REFERENCE.md#back-up-the-data-and-the-key) once. Require a new verified archive and successful service exit. Confirm the service has stopped again. Protect the exact archive off-host and record the cutoff. Never share a live SQLite directory between hosts. Isolate the source from storage, clients, agents and targets and verify it cannot restart as a writer. If isolation is uncertain, **do not start the replacement**.
7. [Restore the archive](#the-server-is-lost) on the isolated replacement. Check audit continuity up to the saved head and the recorded restore fork. Reconcile all work since the snapshot with the CA, agents and live systems, including unknown outcomes and revocations. Change routing only with the source still isolated. Verify one writer, expected identity, health, agent reports, served fingerprints and trust separately. Confirm the next backup and record elapsed downtime and the actual recovery point.

**Abort or return.** Before the replacement can affect external systems, isolate and stop it, verify the original data and identity are intact and resume only the original managed services. Once either side may have made changes, keep the old host isolated. Preserve both histories and reconcile external effects before selecting a single authoritative recovery point. Treat a return as another planned recovery. Never merge databases, replay uncertain writes or resume an old scheduler on stale state.

The administrator's `GET /api/v1/backup-status` response includes `maintenance` when the work check succeeds. An omitted object means unknown for an administrator. The console uses the existing age policy, manual result and restore indicators alongside this observation. No setup setting is required. See the [future HA and isolation design](operations/HA-AND-ISOLATION.md) for what remains unimplemented.

### Rehearse a cold restore on a replacement host

Before scheduling the outage, use the matching verified binary on an isolated candidate host. Run as an unprivileged user with a private local temporary directory, free space and hard-link support. Leave the replacement service and its automation stopped. The command accepts no arguments.

```sh
vernimpd rehearse-restore
```

Each run builds a small synthetic lab database, a new key and an authenticated archive in temporary storage. It first requires a truncated copy to be rejected before the destination is created. It then restores the intact archive into a fresh directory, checks the instance, audit anchor, fork record and sealed test credential, and opens the database twice read-only. Both reads require quarantine, a paused consumer, a revoked test permission and a queued job detached from that permission. The command starts no daemon, scheduler or listener. It loads no installation config and contacts no client, CA or target.

Keep the JSON report and exit status with the host and release record. Require exit zero, `syntheticOnly: true`, `outcome: passed` and `stage: complete`. The `checks` list contains completed observations. `snapshotAt`, `restoreMs` and `elapsedMs` describe the synthetic snapshot, offline restore and whole drill. They cannot establish production recovery time or data loss. A second database open only tests persistent state. Startup, service permissions, real key custody, network isolation and live certificate checks still require separate evidence.

Press Ctrl+C to cancel. A two-minute deadline also requests cancellation. Allow local I/O and cleanup to finish. A nonzero exit, missing report, `cancelled` or `failed` leaves the drill incomplete. Check the reported stage. At `prepare` or `backup`, check temporary storage and permissions. At `damaged_archive`, stop and investigate the refusal check. At `restore`, `inspect` or `reopen`, investigate the release and filesystem before another run. At `cleanup` or after a forced stop, secure any temporary remnants and confirm ownership and process exit before removing only that run's files. Never start or promote a temporary database. Repeat from scratch after resolving the cause.

The global administrator's `GET /api/v1/backup-status` includes the command and the same `missingEvidence` list under `maintenance.recoveryDrill` when maintenance observations are available. Reading it never executes the command or collects reports. The list always stays open. Collect the following independently before authorizing a handover.

| Evidence | What to record |
| --- | --- |
| `named_approvals` | Owner, approved objects and actions, change window and abort authority. |
| `work_drained` | Change freeze, jobs and leases accounted for, last confirmed operation and any outstanding agent reports. |
| `source_fenced` | Independent proof the old host cannot restart, write storage, issue work or reach agents and targets. |
| `final_off_host_archive` | Authenticated final copy outside the failure domain, cutoff and matching verified release and configuration. |
| `original_key_and_version` | Successful isolated recovery of that archive with separately held key material. Keep the key out of the record. |
| `replacement_identity_and_audit` | Expected instance and CA fingerprints, independent audit head, restored fork and active quarantine on the actual replacement. |
| `external_outcomes_and_revocations` | Read-back of uncertain orders, deliveries, inventory, revocations and changes after the cutoff. |
| `recovery_point_and_downtime` | Agreed loss and outage limits, measured rehearsal against representative data and a return plan. Record actual times after recovery. |

If any proof is missing, keep the replacement isolated. VERNIMP has no cross-host lock, replicated writer election or automatic failover. A successful drill grants no permission, lifts no quarantine and cannot replace the [planned maintenance procedure](#move-the-server-or-plan-an-outage).

### Rehearse a lab order and restore from source

On an isolated test machine with the pinned Go toolchain, cached modules and a private temporary directory, run this one test from the source root in a fresh PowerShell session. It needs loopback and local hard links. It takes no installation configuration, archive or credentials as input.

```powershell
$env:GOTOOLCHAIN = 'local'
$env:GOPROXY = 'off'
$env:GOTELEMETRY = 'off'
$env:GOMAXPROCS = '2'
$env:GOWORK = 'off'
go test -mod=readonly -buildvcs=false -count=1 -timeout 3m -v -run '^TestRestoreRehearsalInIsolatedDestination$' ./internal/e2e
```

Require a named `PASS` for that test and exit code zero. A run with no matching tests provides no evidence. Each run creates a temporary instance, keys and archive. Only the API, Pebble CA, challtestsrv DNS and a simulated device on ephemeral ports at `127.0.0.1` participate. The API must reject a second loopback address outside the lab's `/32`. The two TLS names are `fw.lab.example.test` and `vpn.lab.example.test`. The server checks the issued fingerprint, name and trust separately on both listeners.

The test orders once using DNS-01 and checks TXT cleanup. It queues one renewal before taking an authenticated backup. Missing and incorrect keys must fail before creating the destination. After recovery into fresh storage, quarantine must survive a restart without dispatch, CA requests, TXT changes or device writes. An administrator reviews the inventory and acknowledges the restore. The queued renewal runs once. Delivery waits for separate consumer activation. The simulated CA, DNS and device remain alive during recovery. The test removes its temporary state on normal exit.

**Before using any physical or virtual lab device**, record these checks independently. Keep using simulation if any evidence is missing.

1. Start a dedicated instance from empty storage. Give it its own service identity, encryption key, trust roots, CA account, lab-only DNS zone and scoped credentials. Exclude copied installation data, production secrets and shared backup locations.
2. Compare the full inventory of issuers, DNS profiles, certificates, connections, consumers, bindings and workers with a named lab allowlist. Check addresses, resolver answers, ports, service names and trust anchors. Verify routing and outbound rules independently, including denial of non-lab destinations, using policy inspection or isolated controls. Never probe production to prove separation.
3. Demonstrate a lab order, TXT cleanup and a verified backup with a separately held key. Restore into an empty isolated destination with the original writer stopped. Check identity, audit continuity, quarantine and outstanding work before acknowledging. Leave consumers paused.
4. Record the approved device, version, action, reversal procedure and alternate access before enabling delivery. Confirm the served leaf and trust on each listener. A passing simulation grants no device approval.

## Restore an archive

**Very old archives without authentication.** The installer requires an authenticated backup. Only the offline `vernimpd restore` command accepts `-unauthenticated-archive`. Checksums alone cannot establish origin or rule out deliberate changes. If you have no authenticated copy, first verify the source and custody independently. If either is uncertain, stop. Use an isolated computer, a fresh destination and the matching original key and version. Keep the original archive intact and check the restored audit history against independent records before trusting the data.

Ordinary backup, restore and update rollback cannot complete a tenant conversion. A recorded attempt blocks these operations even if its phase says it finished. Keep the affected installation offline and preserve the database, sidecars, audit anchors, erasure ledger and external recovery records together. Do not clear the register or repeat a conversion. For offline recovery, use a verified backup from before admission with its matching key and account for any later key deletions.

During update rollback, keep the current database and its SQLite sidecars together. If the updater cannot inspect the database or finds an unexpected file type at the WAL path, it can stop before replacement. Keep the service stopped and preserve the original files. Check storage access and the matching erasure ledger before recovery. Never remove a WAL to make rollback proceed. A missing database or a standalone file that SQLite identifies as a non-database can still be replaced.

The updater checks the conversion register, installation identity and deletion history in one read transaction. An unreadable installation identity stops the rollback. If the identity row is missing or the identifier is blank, the updater still checks the deletion history against the selected ledger. Preserve the current database and its sidecars for offline inspection if either check fails.

A lost server comes back with [one command](#the-server-is-lost). Use the steps below only on a server that was not set up with the installer.

**Separate tenants.** These steps do not work for them. Use the installer on a new server, see [A lost server with separate tenants](#a-lost-server-with-separate-tenants). To return one tenant of a running server to an earlier time, see [Restore one running tenant](#restore-one-running-tenant).

1. Retire the original instance or isolate the rehearsal network. Two servers must not act on the same inventory.
2. On the replacement host, provide the matching release, the service account, the systemd units, the configuration and the original key with its version. The key file belongs to root with mode `0600`. Stop the service, the backup timer and all other writers. Never run `init` here.
3. Keep the database folder free of a database, its sidecars and an audit anchor. Put the newest erasure ledger there first, see [Restore and keys deleted after the backup](#restore-and-keys-deleted-after-the-backup).
4. Run the matching server binary as root. A root restore requires `service_user` to name an existing account.

   ```sh
   /opt/vernimp/current/vernimpd restore -config /etc/vernimp/vernimpd.json -from /root/recovery/ARCHIVE.vbackup
   ```

   The command never overwrites. It names the files that are in its way. If it is interrupted, run it again. Until it has finished, the service and `init` refuse to start. If it says that the database is already in place, that restore is complete.
5. Start the server and continue with [what waits after a restore](#after-the-restore).

Review each system before you resume it. A backup has no private key for a certificate renewed later. VERNIMP cannot manage that certificate from the backup alone. Once you resume the last system that the restore paused for a certificate, VERNIMP follows the backup’s schedule. If renewal is due, it orders one new certificate and delivers it to the systems you resumed. A live check alone does not release the pause. Check the CA’s order history for work missing from the archive.

The certificate API lists the systems that still hold renewal in `renewalAfterRestore` and shows the date in `renewalStartsAt`. Even if those systems stay paused, the wait ends when the final sixth of the archived certificate’s lifetime begins. Delivery stays paused. VERNIMP withdraws queued automatic renewals that have never started so **Renew now** remains available. It keeps submitted orders for collection. The wait does not delay an early replacement requested by the CA, a replacement after revocation or key exposure, or an order you start yourself. A system paused before the restore or paused again after you resumed it does not hold renewal. A certificate without a system follows its normal schedule.

Restoring a single tenant from a recovery point pauses no systems. The first due renewal can order one new certificate immediately. Both recovery points and archive restores protect against an old automatic delivery replacing an unfamiliar newer certificate.

Before resuming delivery, compare **Served** and **Configured** with the proposed version. A job from the archive or an automatic delivery of a version from before the restore stops if the system has an unfamiliar certificate for the same names that expires later or at the same time. The delivery alert identifies both fingerprints and dates. To keep the current certificate, pause delivery to the system. To replace it, review both certificates and start a new delivery of the chosen version, or use **Renew now** for a fresh version. A retry of the old job keeps the check and never orders a certificate. An ordinary first delivery or switch without a restore works as before.

If the server time was wrong, correct it and let the next pass run. For a clock step of more than five minutes, the running server uses elapsed time to count the remaining retry delay. After a restart a retry that appears to have started in the future can wait its full interval once. Check the existing job and its next run time. A submitted order stays with that job. Do not force a renewal to collect it. Check approvals and leases separately because their expiry dates stay fixed.

## After a restore or storage move

Use this procedure only when the managed installer reports that it cannot identify the data directory. A copied directory can have a new filesystem identity. First prove that the configured path, storage, owner and instance ID are the ones you intended. Stop if the directory contents or identity are uncertain.

1. Complete or recover any interrupted update. Use the verified installer for this release. Make a separate backup before repairing the installation.
2. Stop all managed writers as root.

   ```sh
   systemctl stop vernimpd.service vernimpd-backup.timer vernimpd-backup.service vernimp-updater.path vernimp-updater.service vernimp-update-backup.service vernimp-update-restore.service
   ```

3. Run `/opt/vernimp/current/vernimp-installer repair --rebind-data` on a terminal. Compare the database identity with your independent record before typing it. The installer checks the directory and records its new identity. Keep space beside the directory for a temporary database copy.
4. Run `/opt/vernimp/current/vernimp-installer repair` and check `status` again. Once the installation is consistent, start the managed units.

   ```sh
   systemctl start vernimpd.service vernimpd-backup.timer vernimp-updater.path
   ```

5. Check health, backup scheduling and quarantine. Repairing the directory identity does not reconcile changes made outside VERNIMP.

### Check renewal coverage

Open the system in **Systems**. Under **Certificates here**, check each place and the certificate it uses. Where offered, choose **… → Preview a delivery…** to check a planned replacement for references outside those places.

FortiGate supports the administrative HTTPS listener, the authentication portal and its shared IKE SAML port, individual SAML service-provider entries, and individual SSL/SSH inspection profiles. The inventory can report other references. A renewal does not configure them. Check unsupported uses such as IPsec phase-1 interface certificates separately.

**SAML service-provider signing** ends at **Delivered, cannot be seen live**. Check the selection and fingerprint on the page of the system. A TLS check cannot prove which certificate signs a SAML message. The IKE SAML port uses the authentication portal selection. Use that binding to check its TLS certificate.

After an upgrade, earlier signing-binding addresses appear as inactive. Delivery, retry and rollback ignore them. Earlier observations remain in delivery history and earlier audit entries stay intact. Current status and reports exclude those checks. An old stopped job still needs review. For independent monitoring, review the address and add it under **Monitored endpoints** if needed. The upgrade creates no monitors and leaves existing independent monitors in place.

As an administrator, open the system under **Systems** and choose at the place **… → Preview a delivery…**. The same comparison appears when reviewing delivery or redeployment. Under **What may still use another certificate**, find the device object and check each service. The comparison includes objects selected for replacement and objects matching another stored version by fingerprint, even after the planned services have switched. Operator, team and MCP responses omit this additional review.

- **Replaced by this delivery** means the plan switches this selection. **Place included, this entry stays** means the same binding keeps this object in a list. Use **Review place** and check the full list on the device.
- **Bound on another consumer** or **Bound to another certificate** means a separate binding owns the location on this connection. Follow **Review place** to its owner. The current delivery leaves that location alone.
- For **Needs a separate place**, choose **Review new place** only if this service should use the same certificate. Check the preselected certificate, service and entry, then supply any required endpoints. For example, the authentication portal and IKE SAML port share one selection. An individual SAML service provider has its own signing selection. Pairing requires its usual approval. Preview again after saving and review the scope of any standing approval.
- For **Selection or place uncertain**, check the device and preview again. Resolve unsupported or unrecognized uses on the device. Opening a link leaves the preview without starting a delivery. A binding alone cannot establish what clients receive.

FortiGate omits some uses from its usage report, including the management listener. VERNIMP reads supported selections separately. It requests up to 64 usage reports per inventory for objects with a reported reference count. A missing count or zero can leave a report unavailable. A table and field can explain a reference without identifying its exact entry. Check missing or inconsistent results, unfamiliar names and truncated lists directly on the device. The preview shows up to 128 objects and use rows combined. An empty list cannot establish that removal is safe. Preview neither changes delivery scope nor replaces retirement checks.

### Rename a host, connection or consumer

In **Systems**, choose **… → Rename…** in the row of an active computer to give an enrolled computer a display name. Clear it to go back to just the hostname. The agent's DNS name stays visible and continues to identify the computer for LDAPS. This leaves its target connection unchanged.

For a system without an agent, choose **… → Rename…** in its row. The connection has a name of its own under **How VERNIMP reaches it → More → Change name or environment…**. A global administrator can change labels. A label change does not move a binding or contact the device. For certificates see [Rename a certificate](#rename-a-certificate).

In the row of a system, **… → Pause deliveries** and **Resume deliveries** take effect immediately. The page of the system has them under **More**, together with **Remove this system…**. That opens the current dependency check first and removes nothing before you type the name.

For an active agent, an operator or administrator can choose **… → Inspect now** in the row of the computer, under **Systems** or **Systems → Agents**. The page of the computer opens with the inspection status. The inspection reads the host inventory and leaves delivery settings unchanged.

### Read the Overview

The strip at the top has one cell for each part. Each cell counts one thing and leads to the list with the same number. A cell without such a list is no link.

- **Certificates**: how many are valid and were seen live. Once a device got a certificate through SCEP or EST, this is **Servers and services**, and **Clients and devices** stands beside it with its own count and its own sign. See [Servers and services, clients and devices](#servers-and-services-clients-and-devices). The two counts add up to the total under the title, which leads to the complete inventory.
- **Systems**: how many of those with a certificate were checked and show the right one.
- **Computers**: how many of the computers with an agent report in. A new, suspended or revoked one does not count as reporting.
- **Safety**: the last verified backup, and whether failures reach somebody. They do if a rule without a limit to a team, environment or certificate sends them to a channel that works. In a tenant the cell speaks of the channels of that tenant, and for a platform administrator also of those of the installation. It names the first problem and opens the settings where that is solved.

One rule gives every cell its sign. It is red or amber only if a row under **Needs you** is about this part. It is green only if all that the cell counts is good, and a backup is good for 7 days. One paused, failed or unchecked item takes the green away. Without a sign nothing is wrong that VERNIMP knows of, but not all of it is proved. You see only the cells whose source your role may read.

**Coming up** shows the next ten events by date. Green is a renewal that VERNIMP does by itself. Blue is an order or a delivery under way, whoever started it. A grey ring waits for somebody: an approval, a renewal by hand or a paused renewal. What waits for a repair stands only under **Needs you**, and so does an overdue approval that has a row there. Any other overdue approval stays in this list, also after the certificate has ended. It holds only servers and services. Devices of one profile with the same problem are one row under **Needs you**, and its button lists exactly them. **Done in the last 7 days** lists what VERNIMP finished by itself and counts the devices that got a certificate. The last line counts the certificates that Discovery found and VERNIMP does not manage, those from public logs and from earlier scans included.

### Hide a CT warning on Overview

On **Overview**, use the button of the row to check the unknown certificates for a watched domain. To hide the warning for your account, open the row and choose **Hide for me**. It leaves your list and the number at the bell, and returns if the alert changes or reopens. Only Overview can hide something.

The alert stays open under **Alerts**, and on Overview under **hidden by you**. Hiding leaves the issuances unacknowledged and preserves alert history, monitoring, notifications, renewal status and everyone else’s view. Errors, failed CT polls and other work stay on Overview. If there is no response, refresh Overview to check the result before trying again.

For watches with more than 20 unknown issuances, use **Discovery → Public logs → View issuances** for the full list. The alert includes the total and the newest 20 entries. If an issuance outside the preview changes, the warning returns even if the total stays the same.

### Inventory public certificate files over SSH

A file on disk tells you which certificate was saved there. Use **Watched services** to check what a service actually presents. SSH observations never prove delivery, mark a certificate in use or start a renewal. Discovery matches the public certificate to managed certificates as usual.

1. On the host, create a dedicated unprivileged account with no password login, sudo rights or access to private keys. Give it directory traversal and read access only where needed, including the targets of certificate symlinks. Enable the OpenSSH SFTP subsystem. Use a separate public-only copy if the server combines keys and certificates.
2. On the host console, run `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256` and verify the SHA256 fingerprint there. The ECDSA or RSA host key of the server works too. Never copy a key from an unverified connection. Save the fingerprint or the full OpenSSH public key line.
3. As an administrator, open **Discovery → SSH hosts → Add SSH host…**. Enter the name, address, SSH port, account and host key. Confirm the key on the host’s own console. An impostor could supply its own key over an unverified connection. Enter one absolute path per line. Set the interval in seconds or use 0 for manual checks only. Choose **Save paused host**.
4. Copy the entire restricted public key line into the account’s `.ssh/authorized_keys`. Keep both `restrict` and `command="internal-sftp -R"`. Choose **Activate and check now**. An operator can also choose **Check now** on an active host. Viewers can open each result.
5. Under **SSH hosts**, open a host to review files or change settings. **Observed** opens the current certificate. **Stale** links to the last known certificate. **Refused** means the network, path or private-key policy blocked the read. **Host key changed** means sign-in stopped. **Not read** covers other unsuccessful reads. If VERNIMP could not run a check, review the latest job. Scheduled checks stop until an administrator edits the host or a manual check succeeds. Earlier observations remain in **Found certificates** as **History**. For a changed host key, compare the saved and presented fingerprints with the host console before choosing **Edit…**. If another administrator changes the entry, review the latest settings alongside your draft before saving again.
6. **Pause…** stops manual and scheduled checks and keeps the key, interval and history. **Replace login key…** deletes the old local key and keeps the schedule settings. Replace the line on the host immediately. **Delete…** removes the local key and schedule and keeps Discovery history. Remove the line on the host yourself.

**Tenant API**

1. POST a host to `/api/v1/discovery/ssh-hosts`, for example

   ```json
   {"name":"Web server","host":"web.example.org","port":22,"username":"inventory","hostKey":"SHA256:<verified fingerprint>","paths":["/etc/letsencrypt/live/web.example.org/fullchain.pem"],"intervalSeconds":3600,"paused":true}
   ```

2. Install the returned `authorizedKey` as one line in the account's `.ssh/authorized_keys`. It starts with `restrict,command="internal-sftp -R" ssh-ed25519`. Keep both restrictions. The command forces read-only SFTP and the account permissions limit which files are readable. VERNIMP generates a different login key per entry and stores its private seed encrypted.
3. PUT the input fields to `/{id}` with the returned `revision` and `paused` set to false. Zero seconds means manual checks only. Otherwise choose 60 seconds to 30 days. An operator can POST `/{id}/run` for a check now. Use the same idempotency key when repeating a request. GET the collection for results. After a conflict (409), read the current revision before editing again.

If VERNIMP has a fixed source address, you can prepend `from="<VERNIMP address>",` to the restricted line. Use the address the host sees.

A full host key line tells VERNIMP which key to request. A bare fingerprint can take up to five connections to match (one per supported key kind). VERNIMP saves the kind on a match. A healthy check then uses one connection. If that kind disappears, a second connection checks which key the host presents. Connections that end before login can trigger OpenSSH `PerSourcePenalties` or fail2ban. Prefer full keys and stagger checks for the same host.

Each check has 30 seconds for all connections and reads combined. The same network rules as Watched services apply. Supply 1 to 32 unique, absolute, clean paths of at most 448 bytes each. No patterns, parent traversal, device or kernel files, private-key or keystore names. The same restrictions apply after following links. A path can change between SFTP REALPATH and OPEN. Limit the account to public files and protect the directories from untrusted changes. Each regular file may contain one DER certificate or up to 32 PEM certificates, leaf first, within 256 KiB. No directory listing or command is requested. Discovery keeps every certificate it finds. A host that shows new certificates at each check makes the database grow.

- `pending` awaits a check. `observed` records the leaf and its chain. A new leaf moves the previous sighting to history. After a failed read, use `lastSuccess` and the stale sighting to see the last known certificate.
- `check_failed` means the job could not run. Review the latest job and repair the cause. The last observation is stale. Scheduled checks stop until an administrator edits the entry or a manual check completes. A completed check clears the job alert.
- `host_key_changed` stops login and opens an alert. Check for an unexpected host or key change. Verify the new key on the server before updating the pin. The alert and presented fingerprint survive pauses and connection failures. A matching key or an edit to the host, port or pin clears both.
- `weak_host_key` means that an old server signs with its RSA host key only in SHA-1. VERNIMP does not sign in, reports no change and opens no alert, because nobody can tell whether the key changed. If checks of this host worked before, compare the key on the host's own console. Update the SSH server, or verify its Ed25519 or ECDSA key on the host and save that one.
- For `off`, `review` or `refused`, review the scan allowlist and tenant networks. For `unavailable`, `disconnected` or `login_failed`, check connectivity, the account and its authorized key. For `subsystem_failed`, check SFTP configuration.
- For `missing`, `permission_denied`, `refused_path`, `not_regular`, `too_large` or `changed`, check the target, size, permissions and whether renewal was in progress. For `invalid_response`, `eof` or `read_failed`, check the SFTP service. For `contains_private_key` or `not_a_certificate`, point to a public-only certificate file. No certificate from a rejected file is saved.

To replace a login key, POST `/{id}/replace-key` with the current revision in JSON. Install the new line and remove the old one. To stop permanently, DELETE `/{id}?revision=N` and remove the line on the host. A running check must finish first. Deletion removes the local encrypted key and schedule. Discovery history remains. Before downgrading, restore a backup from before migration 0175 and remove any unused authorized keys on the hosts.

### Review a discovery result

**Expired, still in use** under **Show** lists certificates that a network scan still found at a server or device after their end. While there are some, Overview has a quiet line that leads there. Certificates that were replaced since, entries of public logs and an installation without an active scan do not count. VERNIMP does not manage these certificates, so nothing is renewed: replace them, or choose **Let VERNIMP manage it…**.

An inventory match identifies a certificate. An IP check separately tests whether the certificate covers that address. For a service used by DNS name, check the intended name under **Watched services**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/discovery-dark.png">
  <img src="images/discovery.png" width="100%" alt="Discovery lists the same unmanaged certificate in two files and on a network listener, with a separate last seen time for each">
</picture>

On **Discovery → Public logs**, choose **New log source** for crt.sh or Cert Spotter. An administrator selects a saved **Primary log source** for each domain. **Fallback log source** defaults to **Off**, including on existing watches. To allow automatic fallback, save a second source, check its HTTPS endpoint and select it on that watch. Only choose providers authorized to receive the domain. This choice belongs to the individual watch after setup because every additional recipient needs authorization.

Each new poll starts with the primary. After a request timeout or HTTP 429, 500, 502, 503 or 504, the next retry uses the selected fallback for the rest of that job. The normal retry limit, backoff, per-host pacing and provider pauses still apply. If the primary returns HTTP 429 with a Retry-After delay, this job waits out that delay before asking the fallback. The fallback uses its own credentials, trust roots, cached results and cursor. Authentication failures, refused addresses or certificates, redirects, malformed responses, partial results and interrupted jobs do not trigger a switch. Pausing the watch or changing the watch or either source invalidates queued attempts. Review the current settings before starting a new poll.

**Last poll** distinguishes a fallback selected for retry from a completed poll and explains the primary failure. **View issuances** shows reporting sources. The watch counts a certificate found by both sources once and retains each source’s sightings. A full snapshot replaces only that source’s results. Check the job and poll alert if attempts run out. To stop sharing with the second provider, edit the watch and choose **Off**. This removes its findings from the active watch and resets its cursor. Historical sightings remain. An already sent request cannot be withdrawn.

If a CT job shows **HTTP 404 (not found)**, the provider could not find the requested resource. This does not mean the domain has no certificates. A 404 does not trigger fallback. Open **Review log sources** in the job and check the provider and HTTPS endpoint. After an administrator corrects any settings, use **Discovery → Public logs → Poll now** to start a new check. Older jobs also show the HTTP status when recorded. Check the watch for its current fallback setting.

#### Acknowledge several expected issuances

1. As an administrator, open **Discovery → Public logs → View issuances** for one domain. Check each **Unknown** certificate with its owner. Select only entries you recognize and expect for the same reason. Leave unfamiliar ones open. Investigate parse errors and fingerprint mismatches individually.
2. Choose **Review selected…**. Check the count, names, issuers and full SHA-256 fingerprints. **Cancel** returns to the selection. **Clear selection** resumes automatic refresh. Searching, filtering and sorting keep the selection, and the review lists every selected entry, including those the filter hides. Leaving the page clears it.
3. Enter one reason (1–500 UTF-8 bytes, no control characters or secrets) and choose **Acknowledge** with the selected count. Each change records the reason in **History**. Acknowledgement neither imports a certificate nor changes trust.

The console checks each selected sighting again just before saving it. It skips changed or missing entries and never adds new findings to the selection. When saving each selection, the server checks that the same sighting is still unknown and its fingerprint still matches. If someone else has already confirmed it, their reason stays in place.

**Stop after this request** leaves later entries untouched. Check the result for each sighting before choosing **Done** to refresh the list. A conflict can leave some entries acknowledged and others open. No write is retried automatically. If the outcome is unknown or the session ends, check **All classes** and search **History** for the sighting ID before taking further action. To reverse a confirmed acknowledgement, review its current reason under **Acknowledged** and choose **Undo** on that entry.

## Check what has been tested

The table under [Supported systems](consumers/README.md#supported-systems) says how far each kind of system was tested. For a host agent, choose a service with **Add a certificate…**. The CA and DNS setup forms show notes for individual providers.

- **Production delivery reported** means an operator reported a delivery to a real service. This does not establish a version, a successful renewal, live verification or rollback. The TrueNAS report did not specify an edition.
- **Simulated** means the test ran against a software model. A model can reproduce a lost reply or a failed restart. It cannot confirm how your device will respond.
- **Lab tested** describes the named operation in an isolated setup. A test of one service does not cover every service on that host.
- **Tested with** or **Tested on** describes a recorded operation with the named service or version. These notes describe earlier tests. They do not check your connection, promise support for other versions or prove an automatic renewal. A missing note means no result is shown.

Before relying on automatic delivery, run a complete renewal on an isolated test system. Compare the intended certificate with the configured selection and the one observed by the server on each listener. For a signing certificate, check the selection and test the signed operation separately. Record the version, time and result of each step, including recovery after a failed delivery.

## Review existing approvals

Open **Approvals** and combine search, state, kind and period to narrow the current list. Changing a filter keeps keyboard focus in that control and updates the result count locally. Refresh the page to request the latest state immediately.

Read the action, affected objects and any recorded reason together. Names reflect the current records and may have changed since approval. Filter by the state **Replaced** to find approvals that a later approval superseded. Expand **Details** with Enter or Space to compare identifiers with **History**, including when a name is unavailable. The reason, the certificate authority and all places are there too. Team access omits administrator identities, reasons, successor IDs and global profile details.

Follow a job link under **Used for** to check its outcome. **Used** means the approval was spent. The job can still fail or need attention.

## Replace many certificates

Use this when a CA loses trust, its chain changes, keys leaked or a key type has to go. Only a global administrator can do it, and in tenant mode only for the certificates of the open tenant. Viewers can follow it on the same page. To change one certificate first and go on only after you checked it, use the step-by-step checklist below instead.

1. Open the certificates in one of two ways:
   - **Certificates → More → Replace certificates…** for any certificates. If you searched or filtered the list first, exactly the certificates it showed are chosen. If it shows none, VERNIMP says so and the page does not open. Without a search or filter nothing is chosen yet.
   - **Settings → Certificate authorities → Replace certificates…** at a CA, or the same button on the page of a VERNIMP CA, for all certificates of that CA. If the row has a **More** button, it is there. CAs signed by hand do not have it.
2. Choose what issues the new certificates: the CA each certificate has now or another one, and the same key type or a new one. Every certificate gets a new key in either case. The other CA must be in the same environment or a higher one and able to issue now. If it is not, the reason stands below the two choices, and you can choose another CA. The list follows every change by itself, keeps the certificates you chose and orders nothing.
3. Check what will happen. The page shows:
   - which systems take the new certificate at once, which ones in their maintenance window and from when, and which ones are paused,
   - whether the limits of the CA make you wait. **No wait expected** stands only at a VERNIMP CA. **Probably no wait** stands at Let's Encrypt if each order can name the certificate it replaces, because such orders do not count against its limits. VERNIMP can name it only if the same account at the same CA ordered it, also through another CA profile, so not for an imported certificate, a new account or a move from another CA. That alone does not prove it: whether the CA accepts the name shows when the order is placed. If it does not, the order counts. **At least …** is calculated from the limits that Let's Encrypt publishes, for each registered domain or IP address, for exactly the same names and for each account. Several CA profiles for the same CA share the limits for domains and names, and those with the same account also the one for new orders. The page counts them together and names them. Orders from outside VERNIMP are not known to it, so it can take longer than the page says. In all other cases the page says that it can take longer and gives no number, because VERNIMP does not know what else counts there,
   - which certificates were to be revoked and what the CA answered: **Revoked**, **Revocation not confirmed** when no answer came, or **Not revoked by the CA**,
   - which certificates need your approval,
   - which certificates cannot be replaced, with the reason: the new CA may not issue for a name, the key is held by a device, a client or whoever sent the CSR, the certificate was imported, is paused, was never issued or waits in another replacement, no DNS provider covers its names at the new CA, or its name rules, team or key type do not fit.
4. Choose **Review and start…**. The dialog names every certificate you chose with its systems, first the ones that need an approval. If production certificates are included, it asks you to confirm who you are. This one decision approves one order and its delivery for each of them. No other order can use these approvals. If a certificate or the CA changed since you opened the list, the start is refused, and the list behind the dialog is read again.

VERNIMP orders three certificates at a time for each CA profile, over all replacements together. Two profiles of the same CA have three each. Every open order at the profile takes a place: also an ordinary renewal, a new certificate and an order that you retry yourself. Only the replacement waits for a place. An ordinary renewal, an automatic one as well as **Renew now**, never does, and if both are due it starts first. Choose **Retry** at an order of a replacement while three others are open, and VERNIMP says so: try again when one of them has ended. Certificates that were to be revoked come first, then the ones that end soonest. If the CA answers with a rate limit, the replacement places no new order at any profile of that CA until it ends. The page shows until when. Orders that are already open wait for the end too, and so does an ordinary renewal at that CA. All go on by themselves. Each new certificate is delivered like any renewal, within the maintenance windows. Each system keeps its current certificate until it takes the new one. VERNIMP then checks the new one live, except on systems that cannot be checked live. A certificate changes its CA and key type together with its order, not before. Later renewals use the new CA. The replacement revokes nothing: an old certificate that is not revoked stays valid until it ends. A standing approval names the old CA and ends when the CA changes, so approve unattended renewal again for those certificates.

**Old certificates.** The page of the replacement shows what is recorded about each certificate that was replaced: **Valid** with its end, **Revoked**, **Not published yet** (revoked, but the published revocation list of the VERNIMP CA does not have it yet; **Open the CA** shows why), **Outcome unknown** (a request may have reached the CA, so check there), **Not revoked** with the reason, **Ended** or **Deleted**. While a later certificate is still on its way to the systems, only revocations are shown. A certificate that you deleted completely is no longer in the list. VERNIMP cannot see every system that uses an old certificate, and the page does not say that none does. Check that yourself before you revoke one. For a valid one, **Revoke…** opens its certificate at that version under **Versions**, where administrators revoke it as any other version. VERNIMP can revoke only what its own CAs signed or what it ordered over ACME with the account that the CA profile still has. Revoke any other, such as one of an AD CS, at its CA.

**Progress.** You can close the page. The certificate list shows a line for every open replacement, and its page shows how many are replaced, how many need you, how many were not replaced and how many are still open. A failed certificate does not stop the others. **Earlier replacements** on the page **Replace certificates** shows the last 20 with the same numbers. **All replaced** stands only when every certificate is replaced and on its systems.

- **Order failed** or **Needs attention:** open the order, correct the cause and retry it there. A retry continues the same order and never places a second one. An order without a confirmed result is checked at the CA first. If a VERNIMP CA was renewed between your review and the signature, nothing is signed and a retry does not help. The certificate needs a new review: start another replacement for it. Orders outside a replacement follow the renewal of the CA.
- **Needs you:** the certificate needs a person, and the others go on. One alert for the replacement tells the administrators and closes when nothing needs them any more.
  - Approvals ended: choose **Approve the remaining …**. It gives them again without a stop and a new start.
  - Orders keep failing at one CA: after five failed orders in a row at one CA profile, counted over all replacements in the order in which they ended, no replacement orders there. The certificates of other profiles go on, also at the same CA. Correct the cause and choose **Try again** in one replacement: the others then go on too. Nothing else ends this: not a retry of one of the failed orders, even if it succeeds, and not **Pause** and **Resume**. The count starts again only with that button, or when you start a replacement while no other one is open. An order that fails, is retried and fails again counts twice, each time when it ends. Ordinary renewals are not counted and not held.
  - A delivery failed, was rolled back or does not start by itself, nothing proves the new certificate at a place, a system is paused, or the certificate was paused after the start: choose **Open the certificate** and correct it there. The replacement then continues by itself. If the correction also changed something you reviewed, such as the settings of an AD CS profile, the certificate is left out.
- **Waiting for its window:** the new certificate is there and goes to the system when its maintenance window opens. The page shows when.
- **Left out:** the settings or places of the certificate or the configuration of the CA changed after your review, for example its directory address or AD CS template. A certificate that was archived, or renewed before its move to another CA or key type, is left out too. Start another replacement for it.
- **Already renewed:** a normal renewal replaced it in the meantime, and that certificate is on its systems. This counts only when CA and key type stay the same.
- **Superseded:** the order was completed, a later certificate has replaced that one since, and the later one is on its systems.

  Until the later certificate is there, both show how its delivery stands: **Delivering**, **Waiting for its window** or **Needs you**. An earlier replacement follows the newest certificate in the same way.

**Pause** places no new orders. Orders already placed and their deliveries go on. **Resume** continues with the next certificate. VERNIMP pauses by itself when the CA cannot issue, and when the administrator who started or resumed it is no longer a global administrator. The page gives the reason. **Stop** ends the replacement: waiting certificates keep their CA and key type, and approvals that were not used are withdrawn, as for certificates that are left out or already renewed. A stopped replacement cannot be resumed, but you can start another one for the rest. From the page of a CA only one can be open at a time.

An approval for a production certificate holds until its order is placed or the replacement is stopped, also during a long pause or a rate limit of the CA. It ends earlier if somebody revokes it, or if the person who gave it is disabled or no longer a global administrator. The certificate then waits for another approval. A restart of the server continues where the replacement was. After a restore from a backup it is paused, because orders placed since the backup are unknown: compare the certificates with the CA before you resume it.

**History** records `ca_reissue.started`, `ca_reissue.paused`, `ca_reissue.resumed`, `ca_reissue.approved`, `ca_reissue.stopped`, `ca_reissue.finished` and, for each certificate, `certificate.reissue_ordered`.

## Trust a root certificate on computers

A server with a certificate of an internal CA is trusted only by computers that know the root of this CA. The agent of VERNIMP can add it to the trusted roots of Windows computers, and of Linux computers with Debian, Ubuntu, Red Hat Enterprise Linux or a system based on them. On other Linux systems, add the root with the tools of the distribution.

**Before you start.** A computer that trusts a root accepts every certificate of its CA, for every name. Compare the SHA-256 with a source outside VERNIMP. Only a global administrator can do this, and in tenant mode only with the CAs and computers of the open tenant. Each computer needs:

- an agent of this version or later, running as a service. The older agent that runs as a scheduled task cannot do it.
- **Allow delivery**. An agent in **Inspect only** changes nothing.
- on Windows, no local block of changes by VERNIMP, see [Service roles on Windows](agents/README.md#service-roles-on-windows).
- on Linux, the permission of an administrator of the computer. It is off after the installation. This command gives it: `sudo vernimp-agent allow --trust-roots on`. It stays through updates and a repeated setup. `--trust-roots off` takes it back, and roots that VERNIMP added stay trusted.

1. Open **Settings → Certificate authorities** and choose **Trust on computers…** in the menu **…** of the CA. For a VERNIMP CA it is also in the menu on its own page. It exists for VERNIMP CAs, Microsoft AD CS and private ACME directories. Computers know the roots of public CAs already, and for a CA signed by hand VERNIMP does not know the root. For AD CS and private directories, the dialog offers the self-signed roots from the settings of the CA. A root signed with SHA-1 is not offered.
2. Check the name, the SHA-256 and the end of the root. Select the computers and choose **Trust on … computers…**.
3. Approve it with your password. The approval names this root, every CA under it that VERNIMP knows, and these computers. It is used once and needed in every environment.

The list shows the state of each computer:

- **Trusted:** the agent read it back on the computer. The time says when. VERNIMP does not look again by itself. If VERNIMP did not add the root, the list says so, and VERNIMP never removes it. On Linux it also names the file that brings the root in, if the agent found one.
- **Not checked:** VERNIMP was never asked to change the root there, so it does not know whether the computer trusts it. **Not trusted** means that the agent looked and the root was not there.
- **Waiting** or **Removing:** the agent does it when it next contacts VERNIMP. A computer can be away. After seven days VERNIMP stops waiting and says so. You can take back a change that still waits.
- **Failed** or **Not removed:** the cause is below. Correct it, then select the computer and repeat the change. An alert for the computer stays open until then. The job itself cannot be retried: **Try again…** on its page opens this list with the computer selected, and the change needs a new approval.
- **Not allowed:** the administrator of this Linux computer has not given the permission yet. The command stands above the list.
- **Not possible:** the reason is below, for example an agent that is too old, or a Linux system that VERNIMP does not support.

**Remove a root.** Select the computers and choose **Remove from … computers…**. The agent removes only a root that VERNIMP added there. Before you confirm, the dialog names the other CAs in VERNIMP under the same root and says how many valid certificates of them VERNIMP delivered to these computers. It cannot know what else uses the root. If a production computer or CA is involved, this needs an approval too. Connections to servers with certificates of this CA can then fail on these computers.

**Several CAs under one root.** A root is changed from the CA that added it; the list of another CA says which one that is. If one of the CAs is for production, the change counts as production. The confirmation names all of them. If another CA with this root is added or one goes before an agent takes the change, VERNIMP stops it, and it needs a new confirmation or approval. If the CA that added the root was deleted, it can be removed from another CA under the same root.

**After the renewal of a VERNIMP root CA**, its new root is not trusted by itself. The page of the CA shows how many computers trust only the previous root. **Review computers…** opens the list with those selected that can be changed now, and nothing changes before you approve it. Keep the previous root until no certificate below it is in use.

**What it does not cover.** The root goes into the list of the system. Programs that keep their own list, such as Firefox and Java, may not use it. Running services often read the list only at their start. If you delete a CA or remove a computer from VERNIMP, or uninstall the agent, trusted roots stay on the computer. Remove them first if they should go.

**Where it is on Windows.** Under **Trusted Root Certification Authorities** of the local computer (`certlm.msc`), with the friendly name `Added by VERNIMP` and 16 characters. If somebody removes it there, VERNIMP does not add it again.

The agent keeps a receipt for each root before it adds it: `roots.json` in `C:\ProgramData\VERNIMP-Worker`. Only the receipt proves that the root is VERNIMP’s; a name alone does not. If a change was interrupted, for example by a power failure, the agent takes an addition back or completes a removal at its next start or before its next change. Until then the list says that it is not finished.

**After an uninstall on Windows**, the roots stay trusted. What happens to the receipts depends on how you go on:

- **Uninstall in Installed apps, then setup with the kept identity:** the receipts stay in the folder. The agent goes on with them: it removes its roots when you ask for it, and it ends a change that was interrupted.
- **Connect again** in the setup: the receipts are set aside with the other records of the former agent. The new agent does not know them, so these roots count as added by somebody else.
- **[Remove the agent completely](agents/README.md#windows-remove-the-agent-completely)** with its script: the receipts are deleted.

In the last two cases, remove a root by hand that should go: open `certlm.msc` and look under **Trusted Root Certification Authorities** for a friendly name that begins with `Added by VERNIMP`. If a change of a root is unfinished, the setup names it with its SHA-256 before it sets the records aside, and the script that removes the agent completely stops. Let the agent finish it first, or check the root by hand.

### Trusted roots on Linux

| System | File of a root | Command that the agent runs | List that it reads back |
| --- | --- | --- | --- |
| Debian, Ubuntu | `/usr/local/share/ca-certificates/vernimp-MARK.crt` | `update-ca-certificates --fresh` | `/etc/ssl/certs/ca-certificates.crt` |
| Red Hat Enterprise Linux, Fedora, CentOS | `/etc/pki/ca-trust/source/anchors/vernimp-MARK.crt` | `update-ca-trust extract` | `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` |

`MARK` is 16 random characters. The first line of the file is `# Added by VERNIMP MARK, SHA-256 …`. The agent writes the same mark into its record, `/var/lib/vernimp-agent-roots/receipts.json`, before it adds the root. Only a file that is exactly the one from the record is VERNIMP’s: the same content, owner root, mode 0644 and no hard link. The agent never touches another one, also if it has the same certificate or the same name. If you change or replace the file, or its rights, it is yours. This also holds after a power failure in the middle of a change. While the agent removes a file, it has a name that begins with `.vernimp-`. If it is not VERNIMP’s any more, it gets its name back. If that name is taken, the file stays, and the journal says where: look at it and remove it yourself.

The folder of the files and all folders above it must belong to root, and nobody else may write there. The one exception is `/usr/local` with the group `staff` (50) and mode 2775, as Debian can set it up. The setup of the agent is stricter: it refuses a computer where a group may write in `/usr/local`. Take that right away first.

The service of the agent cannot change these places, and it can only read the record. It asks the root step `vernimp-config-test@.service`, which checks the permission, the key of the agent, the system, the record and the certificate again. While this step runs, `allow`, the setup, `uninstall` and `release` wait for it, up to 45 seconds. What this step did is in the journal: `sudo journalctl -u 'vernimp-config-test@*'`.

After a removal the agent reads the list again. If the root is still in it and another file brings it in, the change is done and the console names that file. If nothing explains it, the change stays unfinished and the agent tries again at its next start or before its next change. This also holds later: the record keeps every removed root, in case another run of the command brings an older list back. If the root was never from VERNIMP and no file explains it, find out where the list has it from. A power failure is handled the same way: an addition is taken back, a removal is completed.

On Debian and Ubuntu, `--fresh` clears the links in `/etc/ssl/certs` that lead to `/usr/share/ca-certificates` and `/usr/local/share/ca-certificates`, and makes them again, with the numbered ones for OpenSSL, such as `1a2b3c4d.0`. For about a second, a program that uses this folder instead of the list can miss a root. Links that you made there by hand go too if they lead into one of the two folders or to nothing, and they do not come back under your name. Your other links and files stay.

Two limits of `update-ca-certificates` on Debian and Ubuntu:

- It does not tell its hooks about a root that was removed. If the package `ca-certificates-java` is installed, Java can go on trusting it. The agent reads only the list of the system, so check `/etc/ssl/certs/java/cacerts` with `keytool` and remove the root there by hand.
- It does not write the list again if no root is left at all. If the root of VERNIMP was the only one, the removal stays unfinished. Then run `sudo rm /etc/ssl/certs/ca-certificates.crt` and repeat the change in the console.

If somebody deletes the file, VERNIMP does not add it again. The console then still says **Trusted** until the next change.

**After an uninstall** VERNIMP removes none of its roots. The command names each root of the record with its SHA-256 and a command that looks for its file, also those that were removed earlier. It does not check whether the system trusts them. What happens to the record depends on how you go on:

- **`uninstall`, then a setup of the same server:** the record stays, and the agent goes on with it.
- **`release`, or a setup that starts again with a new key:** the record goes with the other data of the former agent. The command names the roots first. For a later agent, these roots count as added by somebody else.

**Remove a root by hand** if no agent has its record any more, on Debian and Ubuntu:

```sh
grep -r '^# Added by VERNIMP' /usr/local/share/ca-certificates
sudo rm /usr/local/share/ca-certificates/vernimp-MARK.crt
sudo update-ca-certificates --fresh
```

On Red Hat Enterprise Linux and its relatives, the directory is `/etc/pki/ca-trust/source/anchors` and the last command is `sudo update-ca-trust extract`.

**If the record is full**, usually after more than 200 roots with the removed ones, the agent adds no further one, and its journal says so: remove the roots in the console that should go, then set the record aside and go on as in the two steps below.

**Repair the record of trusted roots.** If the record is damaged, the agent cannot tell which roots are its own. It changes none, and the console shows **Not possible** with this reason. The same happens if the record belongs to another key than the agent has now. Either restore `receipts.json` from a backup of this computer, or go on without it:

1. Set the record aside: `sudo mv /var/lib/vernimp-agent-roots/receipts.json /var/lib/vernimp-agent-roots/receipts.damaged`.
2. List the files with the `grep` line above. They count as added by somebody else now. Remove by hand those that should go, and run the update command.

The console shows the computer as ready again after the next contact of the agent.

**History** records `worker.root_trust_requested`, `worker.root_removal_requested` and `worker.root_withdrawn` with the computer, the SHA-256 and the approval.

## Change several certificates during an incident

An administrator can open **Certificates → More → Replace certificates…** and there the **step-by-step checklist**, called **Incident rollout**, to replace several managed certificates, one at a time. This is a checklist for one tab and sign-in. It adds no standing permission, scheduled task or setup setting. It does not lock the inventory or suspend normal renewal, delivery or automatic rollback policies. Coordinate other operators and scheduled work before starting.

1. Identify affected names, issuers, keys and services. Check that the existing certificate definitions and key policies are appropriate for the incident. Resolve changes of issuer, names, credentials or other configuration separately. Inventory copies outside VERNIMP and plan how to replace and test them.
2. Select an action for each affected certificate. Everything starts excluded. **Reissue, then deliver** requests a new version only after a separate confirmation. **Deliver version** uses the latest stored version without a CA order. Choose this when the replacement already exists and all consumers still need it. Manual signing requires a stored replacement. External CSR and ACME client certificates use their own renewal procedures.
3. Select at least two certificates. Mark one low-impact certificate as the **Canary**. Choose **Review rollout** and inspect the stages, environments, consumers, bindings and endpoints. The canary goes first, then one certificate per stage in the displayed order. Each certificate includes every binding on every consumer. If you need a subset, use **Change version** on that certificate.
4. Check the baseline for all stages. Every binding needs a successful, verified delivery with matching live evidence from the last 24 hours. An absent endpoint, read-back alone, untrusted chain, name mismatch, pending work or incomplete scope stops the guide. Each agent connection must identify one active host in delivery mode, including in later stages. Check **Agents** if a host is unavailable or in **Inspect only** mode. The guide never changes its mode. Review the binding and use **Check live** where available. If a service cannot provide this evidence, handle it separately under the incident procedure.
5. For a new order choose **Review reissue** and confirm **Reissue only**. The order can count against CA rate limits. Delivery is deferred even if standing approval exists. Choose **Refresh results** to check the job. The guide requires the exact successful order and its resulting version. A retry or delivery never orders another version.
6. Choose **Review delivery** for one consumer. Review the preview and rollback limits. Confirm the named action using the usual approvals. One delivery covers all of that certificate’s bindings on the consumer. Refresh results after each job. The guide checks the job, delivery, version, endpoint and fresh server observation, including fingerprint, chain trust and service name. It checks earlier results again before a new approval and submission. A refresh only reads recorded evidence.
7. Test the canary with affected clients and check application health before confirming the next stage. These checks are manual. No further order or delivery starts from this checklist without confirmation. After all stages pass, check external copies and dependencies. Decide separately whether and when to revoke old certificates under your incident procedure. The rollout never revokes certificates.

**If a step stops**, use the order or delivery job link, **Check jobs** and **History**. Reconcile an unknown response before taking further action. Review the original job for recovery. Never reissue just to retry delivery. If scope changed, review all affected services again. For rollback, inspect **Delivery and rollback** for each affected consumer in reverse order. Confirm that restoring the previous certificate is safe and supported, especially if its key may be compromised. Check the restored endpoints live.

**Close list**, a browser reload or a new sign-in discards the checklist. Jobs, approvals and completed changes remain. To return in the same tab, reopen the **step-by-step checklist** from **Replace certificates**. If you lost the list, reconcile Jobs and delivery history first. Finish a partially delivered version with **Change version** on the certificate. Build a new list only for remaining certificates, or use the individual certificate controls for one remaining certificate.

## Automatic retries during renewal and delivery

Open **Jobs** and select the order or delivery. **Next attempt** shows when a queued job is due. **Automatic retries** shows the next attempt number and the limit for the affected step. A pause, a host rate limit or another job using the same device can delay it further.

For a rate limit or a retryable failure with a remote host or retry delay, VERNIMP keeps three short waits, then waits longer. With the default eight attempts, the first waits are about 5, 10 and 20 seconds. The next waits are about 2 minutes 40 seconds, 5 minutes 20 seconds and 10 minutes 40 seconds, then 12 to 15 minutes. Random variation spreads out retries. A longer `Retry-After` takes precedence. A rate limit of an ACME CA holds back its directory: every profile with that directory URL, however it is written (upper case, `:443`, a slash at the end), and not another directory on the same server. Jobs, messages and alerts name only the host of the directory, never its path or query. A limit recorded before this release still holds back every directory of its server until it ends. An uncertain write still follows its read-back rules. Credential rejection and approval refusals do not enter slow recovery.

At the step limit the job shows **Failed** and stands under **Needs you**. Read the cause and the recorded steps. For a delivery, correct the cause and use the existing job’s retry action if available. It keeps the same certificate version. For a renewal, check the latest order before acting. The longer waits add no attempts and require no setup change.

**Renewals that keep failing.** **Settings → Renewal policy** sets the attempts per renewal and the hours between them. After the last of these attempts the order shows **Failed** and the certificate alert opens with the last error. VERNIMP then keeps trying once a day, or at your spacing if that is longer, for as long as the certificate is valid. Near expiry it waits at most a quarter of the remaining time and never less than one hour. A `Retry-After` from the CA still applies inside each order. A renewal that succeeds closes the alert by itself. After these attempts nothing more is ordered once the certificate has expired: correct the cause and issue the certificate yourself. If a certificate expires before its attempts are used up, for example because the server was off, VERNIMP still makes the remaining attempts at your spacing. A refused request, a pending CA decision and an issued certificate that VERNIMP cannot use still wait for a person. The same applies to an AD CS request whose result is not confirmed. After the last attempt VERNIMP does not queue it again: check the request at the CA, then retry the job or approve a new submission. To stop the attempts, pause the certificate.

**Something stopped.** The overview, the alert, the certificate, the job and the delivery name the CA, DNS provider or connection that stopped it. Their button, for example **Replace credential…** or **Check DNS provider…**, opens one dialog. It lists everything that stopped for the same reason and you may see, with the destinations of each delivery. Enter what is missing and choose **Replace and check**.

- For a connection VERNIMP signs in once. For a DNS provider or an EAB credential, one order tries it first. The others go on only when that worked. If it is refused, the dialog asks again.
- Until a DNS provider has accepted its credential once, VERNIMP makes one record change at a time with it. The others wait. Each change ends after two minutes at the latest, also when the provider never answers, and then the next one may try. After the first accepted change there is no such limit. It applies again after a restart of the server, after a rejection and for a replaced credential.
- The server continues the work. You can close the dialog at any time and open it again to see where it stands.
- It starts only what you were shown. If an order or a delivery changed in the meantime, for example because it was tried again, another destination was entered or it would start at another time, the server refuses it and the dialog shows it again first. Repeating the request starts nothing twice.
- What was continued earlier and has stopped for another reason since is listed separately. This repair does not start it again.
- Outside the maintenance window of a consumer the delivery starts when the window opens. To start it at once, choose **Deliver now…** on the delivery instead.
- A production action asks for its approval in the same dialog. A delivery approved there still waits for its maintenance window. A delivery that needs an approval of its own stays stopped until it has one.
- **Seen live** means that every place this version was planned for was checked after the delivery and showed exactly this certificate. Otherwise the dialog names the places that are proven and those that are open, with the time of the next live check. If VERNIMP does not check a place again by itself, it says so: open the certificate and check it there. A delivery that was closed is named and never counts as delivered.
- **No answer about …** means that the outcome is not known. Choose **Check what happened** before you enter or approve anything again.

**Deliveries that were rolled back.** When an automatic delivery is rolled back and the check shows the previous certificate again, VERNIMP repeats the delivery by itself. The same applies when the system did not answer before anything was written. The waits are about 1, 6 and 24 hours, then one day. Close to the expiry of the served certificate it waits at most a quarter of the remaining time and never less than one hour. No new certificate is ordered.

- The certificate page and the alert say which version is served and until when, and when the next attempt starts. To deliver earlier, choose **Deliver again**.
- Attempts wait while the certificate or consumer is paused, an approval is missing, a credential is rejected, the host allows inspection only, its agent has no valid identity, the maintenance window is closed, too short or cannot be read, or the outcome of a write is unknown. They go on once that is settled. An automatic attempt never uses an approval that was already spent: give a new one or a standing approval.
- Each binding has its own attempts. A delivery that succeeds or is rolled back at another binding does not end them.
- Once the served certificate has expired, VERNIMP tries every hour up to the limit.
- After a rollback that an administrator started, after a change by someone else on the system or when another device answered, nothing is repeated. Check the cause and choose **Deliver again**.
- The alert is a warning while attempts are planned. It becomes an error when only a person can help or the served certificate expires soon.
- **Settings → Renewal policy → Deliver again after a rollback** turns this off. **Attempts to deliver again** sets the limit for each version at each binding (10 when installed). What you start or retry yourself does not count. When VERNIMP continues a delivery that you started, that counts.
- Deliveries that were rolled back before the update to this version are not repeated. Their page says so. Choose **Deliver again**.

**Renewals that do not extend the expiry date.** A new certificate that expires sooner than the previous one is accepted once, for example after a change of template or CA profile or when the CA shortens its lifetimes. Automatic renewal goes on hold at once when the CA returns the same or an older validity period, and otherwise when two renewals in a row bring no later expiry date. This protects the CA's rate limits.

The server log records `step will be retried` for each wait and `job finished` at the end, as one JSON object per line. Both carry `job`, `kind`, `step`, `subject_type` and `subject_id`. Where they apply they also carry `certificate_id`, `certificate_name`, `consumer_id` and `consumer_name`, so you can follow one certificate or consumer without looking up the job first. An order has no consumer. The names are the current ones when the line is written, so filter by ID across a rename.

```sh
journalctl -u vernimpd.service -o cat --no-pager | grep '"consumer_name":"Gateway 01"'
```

## A host holds one service

A Windows agent holds a service when it cannot say safely what the service uses now, for example because somebody changed the certificate during a delivery. This is about SQL Server, report servers, the IIS Management Service, AD FS, Web Application Proxy, Network Policy Server and the mail services of Exchange. From agent 1.1.43 on, only that service stops:

1. The delivery goes on for every other service of the consumer. It shows **Partly delivered** as long as the held service is not done, with a link to its delivery.
2. The held service gets a delivery of its own for the same certificate version. It needs attention, names the service, the host and the cause, and has its own next step. It is not called verified, and the binding keeps the last state that was observed.
3. Nothing is written a second time to the services that are done. If the outcome at the held service is unknown, it stays unknown until the host reads it back.

Repair the cause on the host as the delivery describes. VERNIMP asks the host again by itself, first after 15 minutes and later up to every 4 hours, and continues when the service is free. If the consumer has a maintenance window, it does so only inside the window, and the delivery says when that opens. If the approval has expired or was revoked in the meantime, the delivery stops with the cause that an approval is missing, and an administrator approves it there. **Check again** asks at once, also outside the window. To ask only by hand, turn off **Continue a held delivery by itself** under **Settings → Renewal policy**. A rollback that a host holds always waits for **Check again**, and so does every delivery to Network Policy Server: somebody can have selected the former certificate there to let people sign in. Three of its causes:

- `binding_nps_changed`: somebody changed the configuration directly before the import. Nothing was written. Finish that work, then choose **Check again**.
- `binding_nps_held`: the change of a network policy is not settled, and until then the agent changes none. `detail` has the name of that policy, and the delivery shows it. On the server, in an elevated console, run `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Status-Worker.ps1"`, compare the policy in `nps.msc`, and release the change with `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Clear-WorkerHold.ps1" -ServiceChange`.
- `binding_nps_replaced`: the agent selected a certificate, and somebody selected another one afterwards. In a delivery, **Check again** selects the new certificate once more, and **Roll back** keeps the former one. In a rollback it is the other way round: **Check again** selects the former certificate once more.
- `binding_replaced`: the same for every other service of a Windows or Linux agent. The agent reported its change done, and when VERNIMP read the service afterwards it had another certificate, perhaps the former one that somebody selected again on purpose, or none. The message says which. The same attempt does not write it again. **Check again** selects the new certificate once more, **Roll back** keeps the former one, and a new delivery goes ahead. A change that the agent never answered is read and, if it is not there, written again.

A delivery to the mail services of Exchange that was refused before any change is asked again by itself too. After `binding_exchange_not_taken` (Exchange did not take the certificate, and the previous one is in use again) it waits for **Check again**. The new certificate is then hidden again, unless IIS or the connection between Exchange servers uses it. If it stays visible, check the connectors between servers. The access to its key that the agent gave NETWORK SERVICE stays. `binding_exchange_unreadable` means that the agent could not read what the message names. Check the Exchange services and the Exchange Management Shell. An unfinished change stays on hold. The agent checks it again automatically. On a repeat of a completed delivery, there is nothing to release. `binding_exchange_named` means that a connector names its certificate by issuer and subject and the new one has others. VERNIMP does not write to connectors, so nothing was imported or changed: see [Connectors that name their certificate](agents/README.md#connectors-that-name-their-certificate). After `binding_exchange_not_back` the settings from before are back, but one mail port does not show its former certificate yet. The agent asks that port again by itself and changes no mail service until it does. A new version for Exchange is not sent to an agent before 1.1.48: the delivery waits with **Waiting for an update of the agent**, because an older agent would put the certificate where Exchange uses it at once. What each cause needs is under [Mail services of Exchange](agents/README.md#mail-services-of-exchange).

After an interruption the agent can restore the previous Exchange certificate immediately if the new certificate or its key is missing. Otherwise it waits for previously checked IMAP or POP ports while the service is stopped or starting. A running service that stays silent can trigger rollback even when both certificates are visible. The agent keeps the change open until it confirms which certificate the ports serve.

Repeating a completed delivery or rollback for the same certificate keeps the original port checks. The agent omits IMAP or POP only when the service is stopped and its Windows start type is **Disabled**. From Windows scripts 1.1.54, it keeps the original port checks even if NETWORK SERVICE also lost access to the private key. For a stopped service that is still enabled, start the service and choose **Check again** when the port answers.

If a connector is missing, wait for Exchange to finish starting and choose **Check again**. If the connector was permanently removed, a repeat of the same version cannot confirm the old list. The next delivery of a different certificate version uses the current connectors. There is no open change to release for a repeat of a completed delivery.

A newer certificate version replaces the held delivery like any other. An older agent refuses the whole consumer, so all its services wait. The consumer then shows **Update the agent on …**.

## A FLYTIMP console did not take its certificate

The same applies to a [STYRIMP console](adapters/styrimp.md). Its log is that of `styrimp-certificate.service` on the STYRIMP server, and its credentials are under *Settings → Certificate*.

Open the delivery and read its cause. FLYTIMP says how each delivery ended, so do not send a second one before you know the result.

- **FLYTIMP is busy or installs another certificate.** Nothing was changed. The delivery waits and tries again by itself.
- **FLYTIMP put the previous certificate back.** It is served again. Check the FLYTIMP log, then choose **Retry delivery**.
- **FLYTIMP could not confirm which certificate it uses.** Compare the certificate on the FLYTIMP server with the delivery. Then choose **Retry delivery**. VERNIMP reads the served certificate first.
- **The credential does not allow an action.** Create a new credential in FLYTIMP with `platform-certificate:read` and `platform-certificate:write`, then use **Replace credential…** on the connection.
- **The credential expired.** Do the same. **How VERNIMP reaches it → More → Read when certificate and token end…** on the system shows the date. VERNIMP sends no warning before it.

Setup and the first delivery are described in [FLYTIMP console](adapters/flytimp.md) and [STYRIMP console](adapters/styrimp.md).

## A Kubernetes secret did not take its certificate

Open the delivery and read its cause. Nothing in the secret changes unless the update was accepted.

- **A right is missing.** The cause names the right, the secret and the namespace. The binding form shows the complete role. Add the right, then choose **Retry delivery**.
- **The token expired or was refused.** All deliveries of this connection stop. Create a new token for the same service account and use **Replace credential…** on the connection.
- **The secret belongs to another tool.** Let that tool manage the certificate, or use another secret. Removing the label or annotation helps only if the tool really no longer manages it.
- **The certificate, chain or key was changed.** Nothing was overwritten. Find out who changed it, for example with `kubectl get secret NAME -n NAMESPACE -o yaml --show-managed-fields`. This prints the private key too, so do not share the output. Then preview and deliver again. A retry stops at the same place, because it keeps the old plan.
- **The secret was deleted, was created again, or did not exist at planning.** VERNIMP writes only to the secret the plan found. One with the same name and another UID is another secret. Find out who replaced or created it, then preview and deliver again. The same applies to a rollback that stops with this reason.
- **The certificate of the API server is not trusted.** The cluster has a new CA, or the certificate does not cover the address. No token was sent. After a change of the CA, see [the steps for a new CA](adapters/kubernetes.md#the-cluster-has-a-new-ca-or-service-account).
- **The account has a new identity.** The service account was deleted and created again. Remove the bindings, the consumers and the connection, then [add them again](adapters/kubernetes.md#the-cluster-has-a-new-ca-or-service-account) with the new token.

Setup, the role and the recognised tools are described in [Kubernetes TLS secret](adapters/kubernetes.md).

## Confirming an approval

Review the action and named objects each time. A confirmation proves who is at the console. It does not grant permission to act on a different certificate or host. The approval you create has its own scope, lifetime and usage rules.

You confirm once for a set time. Signing in counts, and so does every later confirmation with your password or at Microsoft. Until the time is over, a dialog shows one line, for example **Confirmed 11:20 when you signed in**, and asks for nothing. You still press the button that names the action, and every approval is recorded on its own. If the time ends while a dialog is open, your entries stay and VERNIMP asks only for the password or the sign-in at Microsoft.

Open **Settings → Sign-in → Confirming approvals** to choose when VERNIMP asks again: every time, after 15 minutes, after 1 hour, after 8 hours, or not again in this session. One hour is the default. Asking more often applies at once to everybody who is signed in. Asking less often always needs a new confirmation.

The confirmation belongs to one person, one role and one session. It ends when you sign out, when the session expires or stays unused for 30 minutes, when your role changes or your account is disabled in VERNIMP, and when VERNIMP notices that the server's clock was set back. For a local account, a new password ends it as well. Another session, an MCP token or an API token cannot use it.

VERNIMP always asks again, whatever you chose, for these actions:

| Action | Why |
| --- | --- |
| Export a private key | A copy works anywhere and cannot be called back. |
| Delete a certificate for good, erase the keys of expired certificates, delete a tenant | Nothing brings it back. |
| Change how long keys and certificates are kept | VERNIMP then deletes keys by itself. |
| Change, prepare, switch on or switch off sign-in with Microsoft or LDAP | It lets people in, or locks everybody of the directory out. |
| Sign out everybody else | Everybody who is signed in loses unsaved work. |
| Add or enable a user, change a role, reset or change a password | It gives access that lasts longer than the session. |
| Retire or delete a user | A retired account never comes back. |
| Change **Requests and computer enrollment** or the Windows request destinations under **Settings → Users** | It decides who can send requests and which hosts can ask to join. |
| Switch on an ACME profile, create an EAB credential, renew an ACME grant, approve enrollment for SCEP or EST | Devices get certificates with it long after your session. |
| Allow a certificate template for Windows logon | Whoever gets such a certificate can sign in to Windows with it. |
| In **Server settings**: allow public addresses, hosts without a code or hosts outside known networks, add rules for certificate requests, add something as staging or lab, change the source of updates | It lets somebody in for good, or VERNIMP then acts without a person who approves. Other server settings, and taking one of these back, need no new confirmation. |
| Create an MCP token, change what a token may do, change the MCP settings | Tokens can then act without a person who approves. |
| Ask less often | It decides how often VERNIMP asks. |

What counts depends on how you sign in:

- **Local accounts:** the sign-in with the password.
- **Microsoft:** the time at which you really signed in there, as Microsoft reports it. A single sign-on that Microsoft answers without asking you is not newer than your last real sign-in. If Microsoft reports no time, only a confirmation in VERNIMP counts. VERNIMP does not ask Microsoft again before the time is over: an account that was blocked there, or that lost its group or role, keeps approving until then.
- **LDAP:** the sign-in with the password. With a service account, VERNIMP reads your groups again before an earlier confirmation counts. If they cannot be read or give another role, it asks for your password, and that check decides. It does not learn whether the account is locked, disabled or expired there, or has another password, as long as the groups stay. Without a service account, it does not notice a removed group either. All of this is noticed at the next password check.

**To end the access of a person at once, disable the account in VERNIMP.** What was changed only at Microsoft or in the LDAP directory can count up to the time set here later. To shorten it, choose a shorter time here or a shorter session for the directory.

For API clients, `GET /api/v1/session` returns `recentConfirmation` while a confirmation counts, and `confirmationRules` with `fresh` for the actions that always ask. Omit the password and the `reauthId` while it counts. The answer **400** with the code `confirmation_needed` means that the server needs one of them: send the same request again with it. The server ignores the earlier fields `confirmWithSession`, `orderInstallConfirm`, `renewalConfirm` and `hostAdoptionConfirm`.

### Confirming approvals in tenant mode

The same rules apply in every tenant. A platform administrator sets the time for all tenants under **Settings → Sign-in → Confirming approvals in every tenant**. An administrator of a tenant can only choose a shorter time for that tenant. After the conversion to tenants, the first tenant keeps the time of the installation, and the installation starts with the same time.

Administrators who sign in with Microsoft confirm for the exact request when VERNIMP asks. Signing in through a tenant's own SAML connection does not allow approvals.

Every use of a confirmation is checked and recorded in the installation's database, also when an earlier one still counts. The approval is then written in the tenant's database. If the server stops between the two, no approval exists. The console reports an error. Check **Approvals** in that tenant. If the approval is not listed, approve again.

To trace an approval, use the `confirmationId` in the tenant's `approval.created` or `approval.reconfirmed` history entry. The entry `session.reauthenticate` in the installation's history has the same `confirmationId` and names the tenant, the purpose and a digest of the request. A `session.reauthenticate` entry without a matching tenant entry is a confirmation that was used but created nothing. It needs no repair.

### Daily work in tenant mode

A tenant administrator can do the daily work of a combined installation inside the active tenant: approvals, issuance, delivery through agents, renaming, permanent deletion, bundle download, client CSR signing, device addresses, access policy, MCP and accounts. Every confirmed action follows the rules above and is recorded in the tenant's history.

An added tenant needs [assigned networks](#networks-of-added-tenants) for hosts with an agent and for connections to private addresses.

**Accounts.** An account belongs to the installation, a role belongs to one tenant. **Settings → Users** lists the accounts with a role in the active tenant.

- A tenant administrator creates accounts for their tenant and manages the accounts that have a role only there.
- An account that also has a role in another tenant or on the platform is marked **Also has access outside this tenant**. Only a platform administrator who is also an administrator of the active tenant can change it.
- Nobody changes the role of their own account or disables it. Everyone with a local account can change their own password. That ends all sessions and tokens of the account in every tenant.
- The last enabled local platform administrator cannot be disabled, retired or reset.
- User names are unique in the installation. If a name is taken by an account of another tenant, the console says that it is in use. Choose a different name.
- An account that a platform administrator disabled can be enabled again only by a platform administrator. **Settings → Users** says so instead of offering **Enable**. This also applies to an account that was disabled before the conversion. An account that a tenant administrator disabled can be enabled by any administrator who manages it.
- Accounts from a tenant's own SAML connection are managed in that directory.
- The role of an LDAP account comes from its groups. An administrator who manages the account can disable it here.
- **Delete permanently** follows the same rules. A retired account has no role any more, so the tenants that still hold a copy of it decide: if another tenant has one, or a tenant is suspended or closed and cannot be asked, only a platform administrator can delete the account. A deleted tenant does not count. The deletion then applies to every tenant. A tenant that is not open deletes its copy before it serves again.

Every account change has an `intended` and a final entry in the tenant's history. They share a `correlationId` with the entry in the platform history. If the server stops after the platform change, or another tenant of the account is suspended, sessions have already ended. The remaining withdrawals are applied when that tenant next opens and recorded as `user.access_withdrawn`.

If a change stops with **the change was not completed, but access may already have ended in some tenants**, the account itself is unchanged, but one or more of its tenants had already revoked its MCP tokens and, for a withdrawal, its unused approvals. They do not come back. Check the account in each tenant, then make the change again.

**MCP tokens.** The owner of a token must be a local account with a role in the tenant. The token works only in the tenant where it was created.

**ACME, SCEP, CRL and CA certificate addresses.** Creating or removing a profile, an issuing CA or a token publishes or withdraws its address. Each start of a tenant repairs the addresses, so objects from before a conversion keep theirs.

**Devices.** A device that reports its own identity, such as a firewall or load balancer, stays with the first tenant that used it. Deleting its target connection does not release it, and there is no command to move it to another tenant yet. Devices that the first tenant knew before the conversion are recorded for it when it opens. If a device was already recorded for another tenant, that record stays and an installation alert reports the conflict. Hosts with an agent are not affected.

**Cleanup.** Each tenant sets its own periods under **Settings → Cleanup**. The standing approval for production, the daily pass, the history entries and the record of deleted keys belong to that tenant. The periods of another tenant do not change.

**Settings of the whole installation.** The console address, console updates, sign-in with Microsoft and the metrics token do not appear in a tenant. **Settings** says where each is managed:

- Console updates: [Upgrade the installed tenant service](#upgrade-the-installed-tenant-service).
- Backups: a platform administrator makes and checks them under **Settings → Backup**, see [Separate tenants](#backup-with-separate-tenants). An administrator of a tenant sees the backup and the restore review of that tenant there. The [age of the last copy](#alerts-about-the-whole-installation) raises an alert.
- Console address, names and listeners: [Server settings](#change-server-settings), by a platform administrator.
- Sign-in with Microsoft and metrics token: neither can be changed in tenant mode yet. Check the expiry of the sign-in credential before converting.
- LDAP sign-in: see [LDAP sign-in with tenants](#ldap-sign-in-with-tenants).

### LDAP sign-in with tenants

There are two kinds of directory. An installation can use both, one or none.

| | Directory of the installation | Directory of one tenant |
| --- | --- | --- |
| For | one organization with several tenants | a customer with its own directory |
| Set up by | a platform administrator | an administrator of that tenant |
| Its groups give | a role in one named tenant, or platform administrator | a role in that tenant only |
| Servers must be in | the addresses of the installation, outside the networks of other tenants | public addresses or the production networks assigned to that tenant for agents and connections |
| At sign-in | the directory code stays empty | the directory code of the tenant |

A tenant's directory cannot give a role anywhere else, whatever its groups are called. Its administrators can only give roles through it that they can give already. The same user name, distinguished name or object ID in two directories belongs to two accounts.

**Set up a directory.** Enter the tenant, open **Settings → Sign-in** and use **Directory of this tenant** or **Directory of the installation**. The second one appears for platform administrators only.

1. Under **LDAP servers, trust and group mappings** enter the servers, the CA certificates and the groups. For the directory of the installation, also choose where each group gives its role. **Whole installation** makes its people platform administrators. Team access through LDAP groups is not available with tenants.
2. Save, then use **Test with a directory account**. A test counts for 30 minutes.
3. Choose **Switch on LDAP sign-in…**. The directory of the installation also needs an enabled local platform administrator as the way in when the directory is down.
4. For a tenant's directory choose **Copy sign-in link** and give the link to the people of the tenant. It opens the sign-in page with the directory code filled in and names the tenant above the password field. The browser remembers the last code that worked. A link does not replace a directory that the browser remembers already.

A directory can map 32 groups. What a tenant enters for its own directory takes no room from the directory of the installation.

If a change is refused because the settings changed, somebody else saved, tested, switched or removed the directory after you opened the page. Reload the page and check the settings before you repeat the change.

**Sign-in.** A password goes to the directory of the code and to no other. The page says whose directory that is before you type the password. Do not continue if you do not belong to the tenant it names: its administrators chose the server that gets your password. Without a code the page looks the same whether or not a tenant has a directory. A wrong code, a directory that is off or cannot be reached, a wrong password and a missing group all give the same refusal. Failed attempts are counted for each directory and user name, so a directory that is slow or down does not hold up the others. The history of the installation records the reason of a refusal and, for a tenant's directory, the tenant.

**If a private server address is refused** with `ldap_address_refused`, assign its network to the tenant for production, with the use **Agents and connections**, under **Settings → Platform → Tenants**. If the tenant changed its list under **Settings → Device addresses**, the address must be in the list for production too. Certificate checks are the same as in a single installation.

**If a test fails** with `ldap_lookup_failed` although the account and the base DN are right, the server may have sent more than 1 MiB on one connection. VERNIMP reads a few short attributes and stops there. At most four people at a time are checked in the directory of one tenant. The others wait.

**What ends access:**

- Saving changed settings, switching the directory off and removing it end the sessions of all its accounts in every tenant, their open confirmations, their unused single-use approvals and their MCP tokens. After a change of the settings, test and switch the directory on again.
- A person who left a group, or whose group has a lower role now, loses the difference at the next sign-in or confirmation. A session lasts at most for the **LDAP session lifetime**. To end access at once, disable the account.
- A tenant that is suspended or closed accepts no sign-in from its directory, and VERNIMP does not connect to that directory. It withdraws what ended in the meantime before it opens again.
- After **Remove LDAP connection…** a tenant's directory gets a new code when it is set up again, and its people get new accounts. The directory of the installation keeps its accounts.

Lost access counts for the whole installation at once, also while a tenant is restored, suspended or closed. The history of the installation records it as `user.access_withdrawn` with the tenants concerned. Each of these tenants then ends the tokens and unused approvals: at once if it is open, otherwise before it serves its next request. Its own history gets an entry with the same `correlationId`. If a tenant cannot do this, it stays closed: the alert **Tenant is closed** opens and **Settings → Tenants** shows the reason, for example a full disk. Its renewals and other background work wait as well. Correct the cause. VERNIMP tries again every few seconds, and then the tenant opens and the alert closes by itself, without a restart.

A change of a tenant's own directory has an `intended` and a final entry in the history of the tenant. If the server stops in between, the final entry follows at the next start. An `intended` entry without a final one means that the change was not made. MCP tokens need a local account in a tenant.

The bind password is encrypted with the key of the installation, also for a tenant's directory, and is never shown again. It is part of the backup of the installation, not of the tenant. A change of a tenant's directory appears in the history of the installation and in that of the tenant, with the same `correlationId`.

### The console certificate in tenant mode

All tenants use the console, so its certificate belongs to the installation even though it is managed in the first tenant. These actions need a platform administrator who works in the first tenant:

- select the certificate for the console, deliver it, roll it back or remove it from the console
- change, renew, revoke or delete that certificate, and change what it depends on: its CA, its DNS providers and its bindings
- take out a key that serves the console, or served it and is still valid, by download, delivery to another target or any other way

The certificate page tells an administrator of the first tenant beforehand, and every attempt is refused with the same explanation. VERNIMP checks this at the request and again before each step of the job. If the account loses its platform role in between, the job stops.

To pair a certificate with the console, work in the first tenant as a platform administrator, open the console under **Systems** and choose **Choose a certificate…** or **Add a certificate…**.

**Unattended renewal continues without that account.** When a platform administrator pairs a certificate with the console, VERNIMP stores a permit for this binding. Every later renewal and delivery through it rests on that permit, not on the account. It ends when the binding is removed.

**Other places that receive the same certificate.** One certificate can serve the console and, for example, a firewall. Each of these places receives every new key of the console. If there are any, the dialog lists them under **Also delivered to**. If you confirm the pairing, you permit all of them. Remove a binding first if its place must not have the key. A place that is added later needs a platform administrator too.

At the update to this version, the console bindings and the other places of their certificates receive a permit once, so that no renewal stops. The other places are marked **Check** in the list of console certificates, and the alert **Console certificate is also used elsewhere** opens. Choose **Keep** or **Remove permit…** for each. The alert closes after the last one. After **Remove permit…**, the place keeps the certificate that it has and receives no new one. To deliver to it again, remove its binding and pair it again as a platform administrator. The same applies if you restore the first tenant and a binding comes back that was removed after the recovery point: its permit has ended.

After you select another certificate, the old one stays protected until the console serves the new one. Its last key stays protected after that until the certificate is renewed or expires. Renew it if the first tenant needs the key elsewhere.

**Use a CA that the first tenant does not control.** An administrator of the first tenant who also administers the CA itself, outside VERNIMP, can issue a certificate for the name of the console there. VERNIMP cannot prevent that.

**Settings → Platform → Installation alerts** shows which certificates serve the console and where else they go. Selection and rollback appear in the history of the installation as well as in that of the first tenant.

The first tenant still decides its renewal time, attempts, automatic rollback and retention for all of its certificates, including this one. If a renewal does not succeed in time, the console changes to a certificate of the internal CA and the alert **Console certificate needs attention** opens.

VERNIMP cannot call back a key that was downloaded before its certificate became the certificate of the console. For the console, issue a new certificate instead of selecting one whose key was handed out.

### What one tenant can use of the server

- **Work and checks have separate places.** Issuing, renewing, delivering and rolling back never wait for scans, certificate transparency or monitoring, of the same tenant or another. Each tenant has a fixed number of places, and slow work keeps the place of its own tenant until it ends. After two minutes it no longer keeps other tenants waiting. After 15 minutes it is stopped and tried again.
- **A long scan gives way.** It records its results after about a minute, lets others go first and continues where it stopped.
- **An internal error ends one task only.** The alert **Background task failed** names the task. It also opens for a task that was stopped after 15 minutes, and says so. It tries again after 5 seconds, then with growing waits up to 15 minutes. The log of the service has the position in the program, never the data. A request to the console (also without TLS), the EST listener, the agent listener or the HTTP validation listener that ends this way opens no alert, but the log has it as the error **a request ended with an internal error**. If the outcome of a device change or a message is unclear, it is treated as unknown and checked first, as after a power loss.

### Networks of added tenants

The first tenant uses the addresses of the installation. An added tenant reaches public addresses only, until a platform administrator assigns private networks to it: in **Create tenant**, or later in **Settings → Platform → Tenants** with **More → Private networks**. Each network has one environment and one use:

- **Agents and connections.** Hosts with an agent report from the network. This server also connects to devices, delivery checks, monitored endpoints, scans and private notification or heartbeat destinations there. Such a network belongs to one tenant, because this server has one route to each address.
- **Agents only.** Hosts with an agent report from the network, and this server never connects to it for the tenant. Several tenants can have the same network, for example customers that all use 10.0.0.0/24. A host is recognized by its enrollment and its certificate, not by its address.

For a single private address you can include `/32` for IPv4 or `/128` for IPv6. The saved list shows the address alone.

**DNS servers for ACME validation** are needed only if the tenant uses the ACME server. Without them, an order that needs a validation fails and names the reason. Each server must be inside a network for connections. An address that VERNIMP validates must be in such a network too.

**Review networks** shows the effect before anything is saved. It counts what stops working and does not name it: the names belong to the tenant. A platform administrator who needs them opens the tenant, which its history records. A saved DNS name that gives no answer is counted as unknown. It also names the networks and DNS servers that are saved now and would be removed or changed. If somebody else changed the networks after you opened them, the review is refused. If the effect changes between the review and **Save networks**, nothing is saved. In both cases the dialog opens again with your entries next to the networks assigned now. Adjust them and review again: nothing is sent twice by itself. The same applies to a refused **Create tenant**. If the outcome of a creation is unknown, the form does not open again, because the tenant may exist. The change applies at once and is recorded as `tenant.networks_changed` in the platform history and in the history of the tenant. A suspended or closed tenant gets its entry when it next opens. When a deleted tenant is erased, its networks are free for other tenants. They remain in the platform history.

If a DNS name of an added tenant cannot be resolved, the tenant reads only that the lookup failed. The log of the server names the DNS server that was asked (`a name lookup of the tenant failed`).

**When a network is removed or changed,** nothing is deleted. Hosts, connections and checks outside the networks are refused, and the alert **Network not assigned to this tenant** counts them in the tenant. It opens with the change, is checked every 15 minutes and closes by itself when nothing is outside. Assign the network again, or change the addresses.

**When a network is refused:**

- **Another tenant already connects to addresses in** the network. The first tenant is included: its saved connections, checks and scans count. The text does not say which tenant it is. Assign the network for agents only, or enter a different range.
- **The installation itself uses a server in** the network, for DNS, for installation alerts or as a private certificate authority. If it is not certain that a channel for installation alerts leads there, the review counts it.
- **One of the tenants is closed.** Networks for connections are compared with those of the first tenant, so it must be open.
- **The saved networks of another tenant are damaged.** Assign the networks of that tenant again first.

**When the list shows Damaged,** the saved networks of that tenant were changed outside VERNIMP and cannot be read. None of them is in force, and the tenant stays closed at the next start. The other tenants keep working, but every new host needs a code meanwhile. Choose **More → Private networks** and assign them again, before you stop or restart the service: while the networks are damaged, a clean stop is refused. If the service stopped anyway, the next start takes the way described in [Start after a crash or power loss](#start-after-a-crash-or-power-loss) and leaves only this tenant closed. Assign its networks then and restart the service.

While an added tenant has a network for connections, the first tenant cannot connect there, even if the server settings allow the range. Its agents can still report from it. Its administrators read only that the network is not available to their tenant.

**Enrollment without a code.** The server offers such a host to the tenant that has its network. If several tenants have it, or none, the host is refused with HTTP 403 and needs a code. This is checked again when an administrator confirms the host. A suspended tenant counts. The first tenant counts with all its allowed device addresses, so a broad range in the server settings makes codes necessary in every tenant. While the first tenant is closed, every host needs a code.

**Still set for the whole installation:** which public addresses production connections may use, and private production ACME directories. Tenant administrators see their networks as **Assigned** in **Settings → Device addresses** and cannot change them.

### Suspend, delete and watch tenants

**Settings → Platform → Tenants** lists every tenant with its state, administrators, certificates, next expiry, open problems, size and last backup. **8 need attention** filters the list to tenants that are closed, have expired certificates, open problems or damaged networks, or have no administrator. The list holds numbers and dates only. To see which certificates or hosts they are, open the tenant.

**Platform administrators are administrators in every active tenant.** Each time one of them enters a tenant, the history of that tenant records it. Its administrators see the last entries under **Settings → Users**.

**Suspend.** **More → Suspend tenant** also works while jobs run. If the tenant is just being opened or restored, the request waits for that, and after 10 seconds it asks you to try again. New sign-ins, requests, agents, ACME, SCEP and EST clients and new jobs of the tenant are refused at once. Work that is running gets two minutes to finish. Then VERNIMP cancels it. The tenant is suspended as soon as that work has stopped, usually within seconds; until then the list shows how much still runs. An agent on a host finishes a task that it has already received, and its result counts as unknown. Work that was cancelled is parked with its true state: a step whose outcome is unknown stays unknown, and VERNIMP reads the target back after the reactivation before it repeats anything. **Undo** takes the suspension back until it is done. If the service stops meanwhile, it finishes the suspension after the start. No certificate is renewed while the tenant is suspended, and none is revoked. The revocation lists of its own issuing authorities are not published from the first moment on. A system that insists on a current list refuses valid certificates as soon as its last copy has run out. **Undo** and a reactivation publish the lists again. The first tenant, and the tenant you work in, cannot be suspended.

**Reactivate.** The tenant opens within seconds and its schedules continue. The list says how many certificates have expired or are due, and **Show its certificates** opens them. People sign in again; old sessions do not return. A revocation list that ran out during the suspension is replaced within seconds.

**Delete.** Remove the agents from the hosts of the tenant first. After the deletion this server no longer answers them, and those that still run keep trusting the old root. Then suspend the tenant and choose **More → Delete tenant**. The dialog counts what will be erased, asks for the exact name and for your password or a Microsoft sign-in. Then a waiting time starts, 30 days unless you change it below the list. **Restore** ends it with one click; the tenant stays suspended until you reactivate it.

| When the time is over | |
| --- | --- |
| Erased | the encryption key of the tenant, then its database and folder, its members, sessions, tokens and roles, the access of its hosts, its networks and its name |
| Stays in the platform history | who deleted which tenant and when, and its networks |
| Stays reserved | firewalls, load balancers and other devices that reported their own identity to this tenant. No other tenant can use them. |
| Stays | the accounts of its people, also those that belonged to no other tenant. They have no role left. Delete those you no longer need under **Settings → Users**: disable or retire them, then **Delete permanently**. |
| Not changed | certificates in use. They work until they expire. VERNIMP revokes nothing and removes nothing from hosts and devices. To revoke certificates, do it in the tenant before you suspend it. |
| Stays off for good | revocation lists of the tenant's own issuing authorities. They stopped with the suspension, so systems that insist on a current list can refuse valid certificates during the whole waiting time as well. |

**What backups still contain.** Archives of the tenant on this server keep its database and its encrypted key until they reach the backup retention of the tenant. With a retention of 0 they stay until you set one; **Deleted tenants** below the list still offers **Backup retention**. The retention also covers a backup run that was interrupted and then abandoned. It looks in the current backup folder only and leaves a file whose content was changed. It does not cover archives made for an update: those go with later updates, and **Deleted tenants** does not count them. Archives of the platform and stop exports made before the end of the waiting time also contain the encrypted key, for as long as you keep them. VERNIMP cannot remove copies you keep elsewhere. If the data must be gone, delete those copies as well.

**After an upgrade in tenant mode,** the older database of the platform stays next to `platform.db` as the hidden file `.platform.db.schemaswap-…`, and the offline copy stays in the upgrade directory under `/srv/vernimp-backup`. If the upgrade was before the end of the waiting time, both still hold the encrypted key. Delete them once the upgrade is confirmed and you no longer need them.

**After a restore of a backup from before the deletion,** the tenant is back with its key and its data. Suspend and delete it again. The history of the installation in a newer copy names the tenants that were deleted since, as `tenant.deleted`.

VERNIMP has no export of a tenant for the customer yet. Before you delete a tenant, let its administrators download what they need: reports, certificates and the history.

If the service stops during a deletion, it continues after the start. The key goes first, so files that remain for a while cannot be read. If the folder cannot be removed, the installation alert **Files of a deleted tenant remain** names it. Do not put files into the folder of a tenant that is being erased: they are deleted with it. VERNIMP deletes nothing outside the folder of the tenant, and once the folder is gone it never touches that path again.

The waiting time follows the clock of the server. A deletion cannot be taken back, so a doubtful clock delays it: after a start of the service, or a jump of the clock by more than an hour, no tenant is erased for an hour. If the clock is wrong for longer, correct it and check the dates in the list; **Restore** works until the tenant is erased. A tenant that is being deleted without a date is never erased. Restore it, then delete it again. After a restore of the whole installation, no suspension or deletion continues until you have confirmed the restore.

**Size.** The list shows the database and the backup archives of each tenant together; **Details** shows both. When the server runs out of disk space, the installation alert **Server disk space is low** names the largest tenants.

API: `GET /api/v1/tenants`, `GET /api/v1/tenants/{id}/contents`, `POST /api/v1/tenants/state`, `/delete` and `/deletion-wait`. The history of the platform records `tenant.suspending`, `tenant.suspension_cancelled`, `tenant.suspended`, `tenant.reactivated`, `tenant.deletion_requested`, `tenant.deletion_cancelled` and `tenant.deleted`.

### Alerts about the whole installation

Some alerts concern the server and not a tenant. In a tenant installation, platform administrators see them in every tenant: in the bell, on the overview and under **Alerts**, marked **Installation**. Their role in that tenant does not matter. Tenant administrators see neither these alerts nor their number. A platform administrator who signs in through a tenant's own SAML connection has read access to certificates only and does not see them either.

| Alert | Closes when |
| --- | --- |
| Server disk space is low | enough space is free again |
| Console certificate needs attention, Console names without a certificate | the certificate is renewed or covers the names |
| Sign-in certificate needs renewal | the certificate is valid long enough again; it cannot be replaced in tenant mode yet |
| Backup needed | the service starts after a new export, or the limit is raised or turned off |
| Backup cleanup stopped | a later backup of the installation removes the older ones from the same folder |
| Tenant is closed | the tenant passes its checks at a start |
| Tenant audit log does not verify | the tenant is restored |
| Files of a deleted tenant remain | the folder named in the alert could be removed; VERNIMP tries again by itself |
| Device belongs to another tenant | no attempt was refused for seven days |
| Audit log does not verify | the history of the installation verifies again |
| Notification delivery failed | the channel delivers again |
| Names wait for permission | every name is allowed or refused |
| Background task failed | the task has run again without an error |

**Send them to someone.** Open **Settings → Platform → Installation alerts** and choose **Add a channel…**. The channels of a tenant never receive these alerts. A conversion does not carry channels over to the installation, because they belong to the first tenant: add one after converting. Every channel here receives each alert once when it opens and once when it closes. Alerts that were open before the first channel existed are not sent afterwards. A message names the alert and the next step, but no directory, certificate or device. Send a test message after every change.

**Age of the backup.** The same page shows the last complete backup and the number of days after which **Backup needed** opens. The limit of the combined installation is carried over at the first start. Before the first copy the age counts from the conversion. A copy made with `vernimpd tenant-export-stop` counts too. An incomplete backup does not. The service knows when a copy was made and checked, not whether it still exists: check the backup volume as well. It does not see snapshots of the machine. If you back up the server only that way, set the limit to 0 and watch the snapshots yourself.

API: `GET /api/v1/installation/alerts`, `/backup`, `/notification-channels` and `/notification-outbox`, `POST /api/v1/installation/backups` and `/restore/acknowledge`. They answer platform administrators only. Changes are recorded in the history of the platform, not in that of a tenant.

## Review expiry during a pause or hold

Open **Alerts** or request `GET /api/v1/alerts?state=open`. During restore quarantine and an update hold the running server still checks stored dates about once a minute. During an update hold the update gate closes **Alerts** and `GET /api/v1/alerts`. Only the stored expiry warnings stay readable, as described below. Restore quarantine closes nothing: Alerts stays available. The local check starts no orders, deliveries, live checks or outbound notifications. Existing scheduled summaries can include open warnings. These checks use existing settings and require no setup step.

During an update hold, keep your signed-in console open. With installation-wide read access, follow **View update status** in the banner or open the **Alerts** drawer for counts by category. The same counts appear in `hold.localWarnings` on `GET /api/v1/updates`. They count open conditions across the installation, including those you cleared from your inbox. One service can have several warnings. If the status check fails, the counts are unknown.

To see which certificates are affected, choose **Show expiry warnings** on the page that says the update is in progress or under **Settings → Platform updates**, or open the **Alerts** drawer. The list shows the certificate or consumer, the expiry date and when the endpoint was last checked, earliest expiry first. **From the stored certificate** means the date comes from the inventory, not from a service. **Never checked** means no reading of the endpoint exists. API clients read `GET /api/v1/updates/expiry-warnings`, which needs installation-wide read access. Access through a team is not enough. Outside a hold it returns `held: false` and an empty list.

The list is stored data shown during the update. VERNIMP does not contact any service for it and you cannot act on a row. **Last evaluated** tells you when the server last compared the stored dates. **These warnings may be out of date** appears if that was more than five minutes ago or has not happened since the server started. Check the updater on the server if the notice stays. An update hold marker that cannot be read has this effect, because the local check does not run then. The list does not cover issuing CAs, connection credentials or any other alert. If the list cannot be loaded, the drawer says so and shows the counts instead. After the hold ends, choose **Refresh alerts** in an open drawer to load individual alerts again.

Zero means no open warnings of these kinds were recorded. It does not confirm that an endpoint is healthy. If counts are unavailable, check again with **Refresh status**. During a restart even status may be unavailable. Sign-in and session loading must wait for the hold to end. Afterward, open **Alerts** to review each affected object and check live service before making changes.

- **Certificate expires soon** applies to the newest version of an unarchived certificate with less time left than **Settings → Renewal policy → Warn this many days before a certificate expires** (installed value: 14). Once the version has ended, the same alert says **Certificate has ended**, and that of a served one **Served certificate has ended**. For a monitored endpoint, **Served certificate has expired** then replaces **Served certificate expires soon**, and no channel gets a Resolved message about that. While an update or a restored backup holds work, monitored endpoints are not checked and keep the earlier title until work resumes. A certificate that VERNIMP renews never warns before the last sixth of its lifetime: one valid for 90 days follows the 14 days, one valid for 47 days warns about 8 days before its end and one valid for 6 days in its last day. Renewal is due before that point, so the alert means that a renewal is late. A certificate that a person or a client has to renew (manual signing, ACME clients and signing requests) warns at most in the last third. **Served certificate near expiry** applies the same rule to each of the last leaves observed at the binding’s current endpoints. A leaf that VERNIMP did not issue follows the days alone. Discovery uses the same number of days, so changing it under **Discovery → Networks and logs** or in the renewal policy changes both. After an upgrade a value you set for Discovery applies to managed certificates too. Found certificates and monitored endpoints warn at most in the last third of the lifetime, because their renewal time is not known. A newer version in inventory can leave the old certificate on the service.
- **Live check out of date** means a pause, hold or stopped delivery left a missing or outdated reading. After a stopped delivery the checks continue, so the alert closes by itself once every current address of the place has answered. It stays open if the last check of one of them failed. A failed check, a newer delivery without a reading, a later configuration read or six hours without fresh evidence can trigger it. Check it live after work can safely resume. Resuming alone does not confirm delivery. Review the observed fingerprint and chain separately.
- **Certificate ends before deliveries resume** means that a [blackout period](#hold-deliveries-during-a-blackout-period) holds deliveries until after the end of a certificate. Before the period starts, renew the certificate. During it, choose **Deliver now…** or end the period.
- **Invalid maintenance window** means automatic delivery is blocked, because the window cannot be read or lasts two minutes or less. A new window needs at least 15 minutes. **Maintenance window opens too late** means the next opening is at or after the expiry of the newest version or a last observed leaf. Review both times and the time zone under **Settings and removal** on the page of the system, or at the place if it has a window of its own. The button of the alert opens the right one for a global administrator. Normal approvals and pause controls still apply.

During a pause or hold, a configured TLS endpoint can have a missing check even before the first delivery. If VERNIMP learns an address from the target, the check requires a saved delivery plan.

To receive **Served certificate near expiry** notifications, include **Warnings** in the notification rule. A rule limited to specific certificates matches only the certificate paired with that binding, even on a shared consumer. If a local check opens the alert, the first live check confirming the same problem can send the warning. Further checks of the same open condition do not repeat it.

## Scheduler progress and expiry warnings

While the scheduler waits for a CA or a device, the engine continues checking queued jobs at the configured interval. In **Jobs**, work on other targets can progress while a check holds a device lock. Delivery windows, approvals, update holds and restore quarantine still apply. The scheduler heartbeat requires a completed pass, so a slow pass can still trigger a heartbeat warning even when jobs are finishing.

In **Alerts**, an unchanged certificate or connection credential expiry warning keeps its timestamp and occurrence count. Check the certificate’s expiry date to assess urgency. For manual certificates the warning stays the same while the newest version remains inside the 14-day window. When the condition clears, the warning closes. If it returns, the same alert reopens.

## Choose the first delivery of a new binding

Open the system and choose **Add a certificate…** or, for another place, **Certificates here → Add another place…**. From the certificate, choose **Add to a system…**. Both routes open the [same guided delivery](consumers/README.md#add-a-certificate-in-one-go) with what is known already filled in.

Under **Names in the certificate**, each name says at once whether it can be used. If the team, the chosen certificate authority or the domain proof does not allow it, the reason stands there. Clear the name, enter another one or choose another authority.

The review names every place, the certificate and what happens afterwards. If VERNIMP cannot bring back the certificate a place uses now, the review says so and names it by issuer, expiry and fingerprint. Confirming the review agrees to replace exactly that certificate. If the place uses another one when the delivery starts, nothing is written and the review asks once more.

One confirmation covers all of it:

- the order, if the certificate has no version yet
- the first delivery to each place. This is a named approval of its own, **Install a certificate on a system for the first time**. It has no end date and is used once, so it also holds while an order takes hours. It no longer applies when the certificate, the place or the certificate used there changes. It ends with the first delivery, also if another approval paid for that, and when the place is removed. It never pays for a renewal.
- later renewals, while **Renew and install by itself** is selected. An existing approval for unattended renewal gets the new place.

The page follows the order and the delivery until a live check has seen the new certificate. Leaving it stops nothing.

A first delivery that waits says what for, on the certificate, on the consumer and on the overview: a delivery window with its opening time, or a cause with its button. **Approve the first delivery…** opens the review with everything filled in. It also finishes deliveries that an earlier version left waiting. If the same delivery also reaches a place that no approval covers, or the chain of a certificate signed by hand was not accepted, that approval would not be enough. The place then says **Deliver now**, and you approve that one delivery there.

If a delivery stopped because nobody had agreed to replace the certificate used there, choose **Review and deliver…** on the stop, select the agreement and deliver. Nothing is ordered again.

The form for a single binding remains for what the review does not ask yet: options of a place, the password of a PKCS#12 file and **Save only**. **Save only** keeps this binding on hold across restarts, renewals and scheduled deliveries to other bindings. To proceed, choose **Deliver** and review every destination. A manual delivery or redeployment covers all bindings of this certificate on this consumer and releases their holds together. An approved first setup releases only its named binding.

Pairing approval and delivery approval are separate. A hold ends when the server admits a new delivery job. Preview, import only, failed admission, retry and replaying a previous request leave holds in place. If the admitted job stops, review it and retry that job after resolving the cause. The hold does not suspend other services on a shared device or prevent their own imports and restarts.

Each delivery keeps the binding IDs it had when admitted. On upgrade, unfinished deliveries without a saved plan keep the bindings present at upgrade. Removing one destination before planning leaves the others in the job. If no destination remains, review the current bindings and start a new delivery. When you retry a combined reissue before a delivery plan exists, a new standing approval can include newly named active bindings. Held bindings stay on hold.

A later delivery to a different binding of the same certificate does not replace the status of this one. **Roll back** uses the most recent delivery that included this binding and changed a selection. Review every service in that delivery before proceeding.

Automatic endpoint checks and stale-reading warnings follow the latest delivery for each binding. Delivering to a new service alone leaves the other services under observation. A failed or rolled-back delivery still stops automatic checks for the services it targeted.

## Route notifications and repeat open errors

Enter the server or URL of a channel and save it. A server in your own network needs no extra permission, and neither does the receiver of the external heartbeat under **Settings → Monitoring**. VERNIMP refuses only addresses that are never a receiver: loopback, link-local and other special-purpose addresses, and those of cloud metadata services. An added tenant also reaches only the networks assigned to it. Messages that an earlier version held back for a missing entry in **Allowed private addresses** are sent after the update. Mail, webhooks and the heartbeat always need TLS with a certificate that is valid for the server name.

Every alert message names the object, says what happened and what to do, and links to the console. An agent that stops reporting is named by its host name with its last contact, for example. A resolved message repeats the problem that ended. Messages never quote text from a device or a CA. Open the link for those details. A message already queued can retain its original wording. Check the console for the current result.

- For a stopped order, **Alerts** keeps the cause and **Details** beside any new attempt. Choose **Open order** to check its result. An overdue attempt has missed its scheduled time. If processing is paused, an administrator must check the server. A new failure replaces the earlier cause, details and link, also after a change of certificate authority. A scheduler update for a different order leaves them alone.
- The authority’s reason for refusing an order takes precedence. For a CAA refusal, check the CAA record for the affected name. If the authority gives no reason, VERNIMP checks whether it rejected the selected validation method. A rate limit on that check pauses the directory. The order stays failed and VERNIMP never repeats issuance to diagnose it. Without evidence of a cause the advice stays general.
- A DNS credential alert leads to its provider. An administrator can test an unavailable secret store in **Settings → Secret stores**. In the console readers without that access get the certificate link instead.
- A team rule on a channel changes Settings links for certificates owned by that team, even when the rule selects fewer certificates or environments. Messages, reminders and summaries from any rule on that channel lead to the certificate. For a DNS or CA profile affecting several certificates, the overview mail leads the team to **Alerts**. Each rule still applies its own delivery filters.
- An expiry warning for the newest version can appear before delivery. To see which certificate a service presents, use **Check live**.
- A live comparison links to the affected binding. A different fingerprint means the endpoint served another certificate. If the check returned no certificate, check the address and connectivity first. After rollback, use **Check live** to see what the service presents before deciding whether to deliver again.
- A channel alert opens **Settings → Notifications** with that channel first. Its last result, queued work and next retry are separate. If the result is unavailable, check **Recent messages**. For an unknown outcome, check the destination before resending to avoid a duplicate. After correcting the settings, choose **Send a test message**. An accepted test closes the channel alert. Check the destination to confirm receipt.

When four or more alerts of the same kind with the same title and next step wait for a channel, they are sent as one message, for example **Failure: 12 systems**. It lists up to 50 objects with their own links. The same applies to reminders and resolved alerts. **Recent messages** shows the shared message and each alert it covered. If one of the alerts no longer qualifies for the channel before a retry, the shared message is cancelled and the others are sent again. The attempts already made still count. A webhook receives the list in `group`, and `object` is absent.

### What a mail looks like

Every mail of VERNIMP has the look of the console, in light or dark as the mail program is set. An alert shows, from top to bottom: the severity as a word (**Error**, **Warning**, **Notice** or **Resolved**; a reminder adds **still open**), the title as in the console, the object, what happened, what to do, one button to the page in the console, and the evidence as a table. The last lines say why you get the mail and where to change it. Shared messages and summaries list their objects in rows with links.

- Nothing is loaded from the internet. The logo is part of the message, there are no remote fonts and no tracking. If a mail program hides pictures, the name **VERNIMP** remains as text.
- Each mail also has a plain text form with the same facts, for programs that show no HTML and for filters that read the text. Its wording did not change. Rules that expect a message of the type `text/plain` must now read the text part of a `multipart/related` message.
- A long summary shows fewer rows for each section in the HTML form, so that no mail program cuts it off. It says how many are left out. The text form has all of them.
- The button and the links need the server address under **Settings → Server settings → Console access**. Without one the mail says so instead.
- A message that an earlier version queued is sent in the new look. A stored copy of a customer report is sent as it was written.

### Webhook v1 live check and delivery codes

If a receiver used `served_other_certificate` for every failed live check, match all three live check codes after upgrading. The payload version stays 1.

| Observation or alert | `cause.code` | Optional `cause.evidence` |
| --- | --- | --- |
| The endpoint served a different leaf | `served_other_certificate` | `expectedFingerprint` and `servedFingerprint` |
| The check timed out or returned no usable leaf | `endpoint_not_observable` | Endpoint without fingerprints |
| No failed comparison is available for this alert | `not_serving` | No fingerprints |
| Delivery failed | The specific failure code or `deploy_failed` | `certificateName` identifies the certificate on a shared system |

The console URL can include `?binding=` to select the affected service. Use the complete URL, including any tenant hint. A delivery for which VERNIMP requested rollback needs a check on the system to confirm the result.

### Silent computers

An agent counts as silent five minutes after its last contact, or five minutes after the server started if that is later. A restart or an outage of the server therefore does not report every agent. Only agents that stay away afterwards are reported.

**When many computers go silent at once**, there is one message and one row, not one for each. This starts at four computers, however many the installation has. The row joins alerts that opened no more than ten minutes one after another. Up to three are reported one by one.

- The message and the row on **Overview** and **Alerts** say how many are silent, since when, what they have in common and where to look first. If no other computer has contact either, the cause is probably at this server or in front of it, and the link leads to the address and port for agents. If a whole network is silent, the network is named. If VERNIMP refuses the addresses of the computers, the link leads to the device networks.
- A message about a silent computer waits two minutes, also for a single one. When it goes out, it takes along every other computer whose message still waits for the channel. Computers that go silent later are reported in the same way, two minutes after their own alert. A computer that is back before its message was sent is not reported.
- A message about a return waits five minutes. From two computers on they share one message. It says how many are back and links to the list of silent computers; it does not name those that are still away. A computer that returns later gets its own message.
- A channel gets the end of a silence once, and only if it was told of the silence or may have been, or if its rule sends only resolved alerts. If a computer goes silent again before its return was reported, the return is reported once it has contact again. If a channel refuses the message about a return, it gets that of the next return. A computer that you revoke or remove is reported as resolved, not as back.
- A channel gets at most one message per hour that a computer is silent. If it was told of a computer that goes silent again within the hour, the next message about it waits until the hour is over, and is dropped if the computer is back by then. This is counted for each channel on its own, so a channel that was told nothing is told in time. A rule for resolved alerts alone gets the latest return, also if the channel was not told of the silence, but then at most one per hour for a computer. Summaries list the same alert at most once per hour.
- A computer whose certificate ends within a week keeps a row of its own with that date. From four on they share one red row.
- Reminders and summaries also join computers from four on. In a summary that includes returns: up to three are listed one by one, while messages about returns join from two on. A rule for a team, an environment or single certificates counts and names only the computers it covers. Its messages and summaries do not compare them with others, so they do not say whether the cause is at this server.

Each computer still has its own alert. A webhook receives the list in `group`. There is no setting for this: one alert for each of many computers says less, and later.

**Agent identity expires soon** and **Agent identity expired** are explained under [Agent identity](#agent-identity).

In **Settings → Notifications → Rules** or the **Notifications** step of setup, add or edit a rule. Choose **At once** for up to seven events. **In a summary** also offers Summary, daily, weekly or monthly. Without a filter it is the [weekly mail](#get-one-mail-a-week-that-says-whether-anything-needs-you). **Expiry digest** has a separate daily or weekly schedule. Another name, day or time keeps what a summary has collected. Changing the delivery mode or channel kind keeps **Cancel** available.

**Owner team**, **Environment** and **Only these certificates** narrow the same rule. A message must match all three filters that you set. Every certificate named in a shared alert must match. A delivery must also match the consumer. Requests use the requesting team and environment even before a new certificate exists.

Connections, agents, CAs, DNS providers and ACME profiles match **Environment** by their own environment. A stopped agent release counts as production. Connections and agents match **Owner team** when that team owns every consumer on them. These alerts are excluded unless the rule asks for them:

| Filter | Never sent without the option |
| --- | --- |
| Any filter | Backups, restores, the audit log, updates, sign-in, the server address, notification channels, the record of deleted keys, discovery scans, SSH inventory checks, CT watches and monitored endpoints without a certificate |
| **Owner team** | Also CAs, DNS providers, ACME profiles, stopped agent releases, and agents or connections that several teams or no team use |
| **Only these certificates** | Also every alert that names no certificate, including agents and CAs. Without an owner team or environment, the option does not add alerts about agents, connections, CAs, DNS providers and ACME profiles |

Turn on **Also send alerts about VERNIMP and shared systems** to add them to the rule. It never adds alerts about certificates or consumers that belong elsewhere or have no team. An alert about a connection that also serves other certificates names the connection only, and `certificate_ids` is absent in a webhook. Settings shows a warning while no rule sends the failures of VERNIMP itself.

**After the upgrade**, existing rules keep their filters and the option is off. A rule limited to an environment starts to receive alerts about agents, CAs, DNS providers and ACME profiles of that environment. A rule limited to a team starts to receive alerts about the agents and connections that only this team uses. If every rule has a filter, nobody received backup, update or sign-in failures before the upgrade, and nobody does until you turn on the option or add a rule without filters. Check **Settings → Notifications** for the warning after the upgrade. The rule that sends these failures needs **Failures** among its events. A summary that is still waiting to be sent during the upgrade can be cancelled. The next one follows as scheduled.

Review **every rule** listed for a channel before sending it to a team. Rules are additive. The first channel starts with two unrestricted rules. Restrict or remove both if that destination should receive only team messages. For a new audience, create a separate channel. Previously queued alerts can still arrive after a rule is deleted. A summary that still waits is cancelled. The server rechecks the scope recorded on new messages before each attempt, including a scheduled replay after an uncertain result. If the message no longer qualifies, **Outcome unknown** remains visible with no further attempt scheduled. A change in the matching inventory, including agents, connections, CAs, DNS providers and ACME profiles, can cancel a queued digest. The next scheduled digest uses the new inventory.

For **At once → Failures**, set **Repeat open errors (hours)** to 1–168 or leave it blank to turn reminders off. Each channel needs an accepted failure for that open condition. Repeated rules use the shortest matching interval, measured from the last acceptance. A restart or missed interval produces at most one reminder per condition and channel. Reminders use the latest safe alert details. Closing or reclassifying the alert ends the series. Warnings, expiry errors, unconfirmed messages and failures from before this upgrade do not start a series.

**Recent messages** labels each new reminder **Open error reminder**. The API reports it as a failure with a new event ID starting with `reminder:`. Retrying the same message keeps its ID. Confirmed transient failures allow up to 12 attempts with increasing waits from 30 seconds to 32 minutes plus up to 25% jitter. A receiver can request a longer wait of up to one hour. After exhaustion, inspect the stopped message, correct the channel and send a test. Tests run once. For **Outcome unknown**, check the receiver before acting. Existing channel-specific replay behavior still applies.

## Check engine load and queue delay

Use the existing authenticated Prometheus scrape at `/metrics`. No additional setup is required. The engine gauges contain aggregate counts and time values without object names or identifiers.

| Gauge | How to read it |
| --- | --- |
| `vernimp_engine_jobs{state="due"}` | Queued jobs whose next run is due, including work held by a shared lock. |
| `vernimp_engine_jobs{state="scheduled"}` | Queued jobs with a future next run, including retry delays and scheduled polls. |
| `vernimp_engine_jobs{state="running"}` | Jobs recorded as running. After a restart this can include unfinished work awaiting recovery. |
| `vernimp_engine_oldest_queue_wait_seconds{priority="high"}` | Seconds since the earliest due next run among queued jobs with positive priority, including priority rollbacks. |
| `vernimp_engine_oldest_queue_wait_seconds{priority="normal"}` | The same delay for queued jobs with priority zero or below. |

Each wait gauge reads zero when its class has no overdue jobs. Intentional backoff contributes only after the next run falls due. These are point-in-time samples. Short waits between scrapes may go unseen.

If the delay grows across scrapes, check **Jobs** for the oldest due work, a running job on the same destination, and any hold on outbound work. Check worker health when a delivery is waiting for an agent. Resolve the cause before retrying. A queue delay alone does not justify force renewal.

For a quick status check, use the open alert or certificate list. Certificate detail includes the visible delivery history for that certificate. Delivery detail includes all recorded checks for that attempt. Request the full deployment list only when you need fleet history.

## Resolve an issuance failure

Open the failure in **Overview**, **Alerts**, **Latest order** on the certificate, or the job. A profile link shows the affected profile first. Check the name before changing anything. If the profile is gone, review the certificate and the current profiles.

- **DNS credential rejected**. Open **Settings → DNS providers**. An administrator can use **Replace credential…** on the named provider after checking zone access. If the credential has already changed, check its current status before replacing it again.
- **The DNS provider does not answer.** The alert, the certificate and the order name the provider. Choose **Test…** on its row under **Settings → DNS providers**. When it answers, retry the order on the certificate.
- **VERNIMP blocked the request**. The blocked request did not reach its destination. Earlier requests may have succeeded. Check the profile host and all its DNS answers. For a lab service, compare against the **Lab** networks under [Server settings](#change-server-settings). Entries added in the console do not apply to issuance. Loopback also requires the lab profile’s loopback option.
- **Private ACME directory**. Check **Settings → Certificate authorities → More → DNS and issuance settings… → Server limits and trust**. The exact HTTPS directory and IP must match an entry of **Private ACME directories** under [Server settings](#change-server-settings). Ordinary public profiles require public addresses. Address grants cannot override blocked ranges.

Return to the original job. Follow its recovery instructions and retry only if offered. A profile link does not reopen a closed order or grant approval.

## An AD CS request waits or has no result

Open the certificate. **AD CS request** names the Windows agent that holds the request, its state and the request ID. **Request started** is when VERNIMP recorded its intent, before sending anything. The next step says what VERNIMP is waiting for and when it checks again. After polling stops, follow the instructions there to resume it.

If AD CS issued a certificate that failed verification, the order gives the reason. A complete chain to another root shows its name and SHA-256 fingerprint alongside the selected roots. An incomplete chain cannot establish which root signed it. As an administrator, choose **Review the CA profile** on the certificate page and compare fingerprints with the CA administrator. VERNIMP withholds the certificate and never revokes it automatically. In **Certification Authority**, open the issuing CA and find the confirmed request ID under **Issued Certificates**. Verify the entry and revoke that certificate there. Correct the profile or template before starting another order.

Before ordering, **Issuance plan** shows the allowed DNS names. **Review the CA profile** opens the selected Windows CA. If the latest directory reports from eligible agents show a different root, administrators see the reporting agent, the date and both SHA-256 fingerprints. Reports older than 24 hours, incomplete paths and conflicting evidence give no warning. Choose **Read again** and compare the roots with the CA administrator. A warning never stops saving, ordering or renewal. VERNIMP checks each issued certificate against the roots you saved before handing it out.

- **Waiting for the Windows agent**. The request was not sent yet. If another agent of the CA is available, it takes over within minutes. Otherwise start the agent service or correct the reason shown under **Settings → Certificate authorities**. **History** records each change as `adcs.request_moved`.
- **Outcome unknown**. The agent may have sent the request. VERNIMP asks only this agent, because only it holds the receipt. Bring that computer back first. If it is gone for good, remove its agent under **Systems** and look up the request in the CA's history. Choose **Enter CA request ID…** if the CA has the request. Another agent of the CA then reads it back. Choose **Resubmit saved request…** only if the CA never received it. That needs a single-use approval, which names the agent that sends it. No other agent sends the request by itself. If the only agent was revoked, add another agent to the CA first. If the agent is revoked after your approval and before it took the request, the state returns to **Outcome unknown** and you decide again. If it stays at **Waiting for the Windows agent**, retry the job once.
- **Waiting for approval at the CA**. The request ID is known. If its agent is revoked, another agent of the CA reads the result. The certificate is amber, not red, because nothing failed. After 24 hours VERNIMP stops asking. Approve the request at the CA, then choose **Retry issuing** to get the certificate.
- **Refused by the Windows agent**. No agent named in the approval may use the CA and template. Check **AD CS certificate requests** on the page of each computer and the file `adcs-operations.json` there. Once corrected, choose **Retry issuing** for this order. The same CSR goes to the CA for the first time. A newer order, a later submission, a restore or a change of CA can close the refused order. The CA and template must match the request the agent refused. If you changed either when moving a certificate to another CA, review the profile and start a new order. The certificate page takes you to any outstanding request first, even if its order is older. For a known request ID, retry reads back that request.
- **Denied or failed at the CA**. Review the disposition before placing a new order. A SCEP or EST device must start its own new request.
- **An agent was added but is not used**. The standing approval was given before. Approve the renewal again to name the new agent. A renewal that is still waiting for its agent then moves to the new one within minutes.
- **A template was changed in Active Directory**. VERNIMP knows a template by its name only. If it is deleted, created again or changed, VERNIMP notices only when an issued certificate does not match.
- **Active Directory could not be read**. Check that the computer is joined to the domain and reaches a domain controller, then choose **Read again**. You can enter the names meanwhile.

The request of a SCEP or EST device is never resubmitted. After a refusal or denial, correct the cause and have the device send a new request. For an unknown outcome, enter its request ID or choose **Close request…**, see [Certificates from Microsoft AD CS](#certificates-from-microsoft-ad-cs).

Before you retire a computer that requests certificates, add its replacement to the CA, renew the standing approvals and wait until no request is open on the old one. After a restore, a request that is open in the backup is only looked up and never sent again. A request placed after the backup is unknown to VERNIMP: if a SCEP or EST device repeats it, the CA gets it a second time. Compare the CA's history since the backup before you acknowledge the restore. If a request moved to another agent after the backup was taken, the lookup finds nothing there. Then check the CA's history.

## Claim a discovered certificate

VERNIMP can take over the renewal of a certificate that a server already uses. It orders a new certificate with a new key. The old key is never read. Nothing changes on the server until you deliver the new certificate.

1. Open the certificate in **Discovery**, or the server under **Discovery → Watched services**, and choose **Let VERNIMP manage it…**. If a certificate authority or DNS provider is still missing, the dialog leads there. After saving you come back to this certificate.
2. Check the names. The names of the old certificate are listed and those that the chosen DNS providers cover are ticked. Untick a name you no longer need, or choose **Add another name**. An ACME CA needs a DNS provider for every ticked name. A VERNIMP CA and Microsoft AD CS need none. IP addresses and short names cannot be renewed here.
3. Choose **Set up certificate**. The dialog then leads to the system that receives the new certificate. The address and port where the old one was found are filled in on the new connection and as the address to check after delivery.
4. Issue the certificate and deliver it. **Verified** appears only after VERNIMP has seen the new certificate on that address.

The environment follows the CA, the DNS providers and the system, and can be raised but not lowered. For a CA that VERNIMP cannot reach, choose **Create a manual CSR** on the monitored endpoint.

**Drop a plan.** If a system was chosen in the dialog, the certificate has a draft of the delivery. The draft keeps that system from being removed. Choose **Remove draft…** on the certificate in **Discovery**. The certificate itself stays. To start over, remove it from inventory. The one found on the server can then be taken over again.

**Watched services.** Every successful probe also records the certificate in **Discovery**. For an endpoint that was last read by an older version, choose **Probe now** once. Records of a removed endpoint stay in **Discovery**.

## Follow a request

Open **Approvals → Requests → Approved computer requests** after approving a request or reopening the console. Match the request ID, computer, destination and submission time. Use **Choose certificate** to start, or **Choose the place** to continue with the saved certificate. Saving a new definition records the chosen consumer. For an existing certificate, saving the binding records the selection and pins its current version. An unissued definition follows its first admitted issuance. Unsaved form choices are discarded. Older requests without a saved choice stay unlinked. Check the existing work before starting anything new.

For a managed portal request, open the request after issuance and use **Choose the place**. Only the original certificate, issued version, team, consumer and connection qualify. The portal API keeps the issuance outcome in `state` and reports the separate destination result in `progress`. A retry of the same job can clear a failure. A new job on the same certificate cannot take over that request.

Pairing, issuance and delivery retain their usual approval checks. **Paired** can come before issuance. Open **Certificate** to review issuance and **Review delivery** to inspect the binding or the exact delivery. A new delivery of that same version to that binding updates the link. Import-only jobs and later versions do not. For **Needs attention**, review the stopped job or rollback before retrying. For **Destination changed**, review the certificate and current bindings. Never assume a replacement belongs to this request.

In the Windows tray, open **Requests** and select the submission. A running tray keeps its own history. After reopening the tray in the same Windows sign-in, a compatible service can restore the submissions it remembers. Check the console if tracking is unavailable. The host-wide decision stays separate.

**Delivered** records a binding change. **Read back only** records a matching configuration without live endpoints. **Verified live** means the last recorded server checks matched the selected fingerprint at every endpoint of this binding. Review the delivery for check times, name and trust results. Run a fresh live check for the current state.

No setup option is required. Before upgrading, keep a backup compatible with the previous server. To revert the server schema, follow the restore procedure with that backup. Do not remove the migration or rewrite audit history.

## Review setup and the first delivery

Overview shows the next step for the first delivery from the current inventory. A recorded successful deployment for a listed certificate or an issued certificate with a verified binding retires the checklist. A successful configuration-only deployment also ends onboarding. Check **Reports → All certificates → Place verification** and the system for current live evidence, chain trust and the TLS name. Later problems appear in operational status and alerts.

**Settings → Setup guide** remains available to administrators. It has seven steps: backup, certificate source, domain proof, first delivery, alerts, sign-in and automation. **Open** and **Done** under a heading describe the current settings. **Reviewed** and **Skipped** beside the steps only record your choices in the guide. **Not needed** beside Domain proof means that none of your certificate sources is a public CA. The guide passes that step by itself, and it comes back when you add one. **First delivery** is the start of [Add a certificate](consumers/README.md#add-a-certificate-in-one-go). It can finish on a live match or on installation at a place with no network check. Only a live match is verified. The last step names what you skipped. **Finish & open Overview** saves progress only. Use **Settings → Users → Requests and computer enrollment → Certificate requests** to allow or block requests within server policy. For a provider marked as accepting one zone, including Azure DNS and Windows DNS Server, create one profile per zone.

## Choose or replace a DNS provider

In **Settings → DNS providers → Add a DNS provider**, the **Provider** field is a searchable list. [DNS providers for DNS-01](DNS-PROVIDERS.md) states the access, limits and test status of each one. To answer the CA without DNS changes, see [Validate names without DNS](#validate-names-without-dns-http-01-and-tls-alpn-01).

If a test or an order stops at the DNS step, check these in order:

1. **The provider rejected the credential.** Compare its permissions with the list. TransIP and ClouDNS can also require VERNIMP's public address on an allowlist.
2. **The account has no zone for the challenge name, or the credential may not read it.** Check the account, project or zone the credential belongs to. A CNAME at `_acme-challenge` moves the record to another zone, and the profile must cover that zone.
3. **The provider limits requests.** VERNIMP continues by itself. Do not retry repeatedly.
4. **The outcome of the change is unknown.** VERNIMP reads the name before it writes again. Do not add or delete the record by hand while the order is open.

A server you run yourself needs a public address in staging and production. The address of a PowerDNS, Technitium, Infoblox or webhook profile cannot change when you replace its credential. Create another profile for another server.

## Validate names without DNS (HTTP-01 and TLS-ALPN-01)

VERNIMP can answer an ACME CA itself instead of writing a DNS record. Two listeners do this. Both are off by default and serve nothing else: no console, no API, no redirect, and the same empty answer for every unknown request.

| Field under **Server settings → Listeners** | Method | Port the CA uses |
| --- | --- | --- |
| **HTTP-01 checks** | HTTP-01 | 80 |
| **TLS-ALPN-01 checks** | TLS-ALPN-01 | 443 |

A wildcard such as `*.example.com` always needs a DNS provider. One certificate can mix the methods.

### Open the listener

1. Choose how port 80 reaches VERNIMP:
   - **Port forwarding or a proxy (recommended).** Use a high port, for example `0.0.0.0:8080`, and forward public port 80 of the name to it.
   - **A web server that already owns the name.** Forward only the validation path to VERNIMP and keep the original `Host` header. For nginx:

     ```nginx
     location /.well-known/acme-challenge/ {
         proxy_pass http://10.0.0.10:8080;
         proxy_set_header Host $host;
     }
     ```
   - **Port 80 on the VERNIMP server itself.** Enter an address with port 80, for example `10.0.0.10:80`. The service of a managed installation may open ports below 1024. No other program may use the port.
2. For TLS-ALPN-01, VERNIMP must receive the TLS connection unopened. Forward port 443, or use TLS passthrough by server name. A proxy that ends TLS itself cannot be used.
3. Open the port in the host firewall and any firewall in front, from every address: a public CA does not publish the addresses it checks from. For firewalld, `firewall-cmd --permanent --add-port=8080/tcp`, then `firewall-cmd --reload`. For ufw, `ufw allow 8080/tcp`.
4. Enter the address under [Server settings](#change-server-settings) → **Listeners** and save. An address that cannot be opened is refused. If it cannot be opened at a later start, the console keeps running, the alert **Validation listener is closed** opens and VERNIMP tries again every 30 seconds.

Behind a proxy or port forwarding that hides the source address, all requests share one limit for wrong paths. Requests for an open order are always answered.

### Use it for a certificate

1. In **Settings → DNS providers → Add a DNS provider**, choose **HTTP-01 through this server** or **TLS-ALPN-01 through this server** and enter the names. An entry also covers the names below it. No credential is needed.
2. Choose **Test…** on the new row and enter the host name. VERNIMP publishes a random answer and asks for it under the public name.
3. Select the profile under **DNS providers** in the certificate form. If a DNS provider covers the same name, the most exact zone or name decides. The certificate page shows the method of each name.

Before each order, VERNIMP runs the same check for every name. If it fails, no order is placed and no attempt at the CA is used. Between renewals it checks the names of issued certificates every 6 hours. A name that fails twice within a minute opens the alert **A CA cannot check a name through this server** on the certificate. The alert closes by itself. A failed DNS lookup neither opens nor closes it.

If you switch a listener off while certificates need it, the alert opens on each of them when the service starts. After you switch it on again, VERNIMP checks the names a minute after the start and closes the alerts.

With TLS-ALPN-01 a name has one answer at a time. If several certificates share names, their orders run one after the other, in the order in which they began to wait: an order takes all of its names or waits without any. An order that stopped without ending loses its names or its place after 5 minutes. A normal wait takes seconds and is no alert.

After an hour of waiting the job stops with **Failed**, and the alert on the certificate says **gave up waiting after 1h0m0s** with the name. A renewal tries again by itself after the hours set in **Settings → Renewal policy**, and the alert closes when it succeeds. Retry a first issue yourself. Look in **Jobs** for an order that is stuck with the same name, or for many certificates that share it. A restart of the service, or a time in which jobs are held, does not count towards the hour.

### Names in tenant mode

The listeners belong to the server and answer for the first tenant only. A name that leads to this server can also be the name of the console or of another tenant. A platform administrator therefore permits the names, in **Settings → Platform → Installation alerts** under **Names checked on this server**:

- **A domain**, for example `example.com` and all names below it. New names below it pass at once. VERNIMP proposes the registered domain and refuses one that many owners share, such as `com` or `co.uk`.
- **One name**, and nothing below it.

A name without a permission waits. The first tenant reads that a platform administrator must allow it, and the alert **Names wait for permission** opens. No order is placed at the CA meanwhile. After **Allow…** the waiting job continues by itself within a minute. After **Refuse…** it ends with that reason. A DNS provider needs no permission.

VERNIMP checks the permission at every use, not only at the first. Two kinds of names need a decision of their own, even below a permitted domain:

- a name of this console. If you allow it, the first tenant can get a public certificate for the console.
- a name that is permitted to another tenant, or lies in its domain. The dialog names that tenant, and you must confirm the overlap.

**Remove…** withdraws a permission. Names then wait again at the next renewal. Installed certificates stay valid until they expire.

Names that already had a certificate through the listeners when this version was installed are permitted as single names. They are listed under **In use before the update**. To shorten the list, allow their domain.

**Limit.** VERNIMP does not know which names belong to another tenant unless they are permitted to it here. Permit a whole domain only if all of it belongs to the tenant. For names of high value, set a CAA record with `validationmethods=dns-01` in public DNS. Check first that your CA supports it.

### If the check fails

- **The listener is off.** Enter its address under [Server settings](#change-server-settings) → **Listeners**.
- **The address could not be looked up.** The DNS servers of the VERNIMP host did not answer. Check them. This says nothing about the name.
- **No address in DNS.** Create the A or AAAA record. Every address of the name must lead to VERNIMP, IPv6 included.
- **Nothing answered.** Check the firewall and the forwarding. If the name works from the internet but not from the server, add NAT loopback or an internal DNS record: VERNIMP asks through the public name.
- **Another server answers.** The name leads to another system, or the proxy drops the `Host` header.
- **Redirected.** VERNIMP follows a redirect to HTTPS under the same name only. Exclude the validation path from any other redirect.

The check uses the DNS of the VERNIMP server. If internal DNS gives another address than public DNS, a passed check does not prove that a public CA reaches the server.

With several tenants, only the default tenant can use the listeners. The other tenants share the same addresses, and VERNIMP cannot tell who owns a name that leads there. They use a DNS provider.

## Amazon Route 53

In **Settings → Setup guide → Domain proof** or **Settings → DNS providers**, choose **Add a DNS provider**, then select **Amazon Route 53** under **Provider**. Use one public hosted zone per profile. Enter its DNS name and hosted zone ID without the `/hostedzone/` prefix. Enter the AWS access key ID and secret access key. Temporary credentials also need a session token. VERNIMP does not refresh the session. Replace the credential before it expires and keep access available until cleanup finishes.

**Replace credential** requires the original hosted zone ID, even while the profile is idle. Keys and session tokens can rotate during publication or cleanup. For a different ID, including a second zone of the same name, create another profile. Keep the original accessible for outstanding work. Repeat a profile test if the credential changed while it ran.

Use the standard AWS endpoint `route53.amazonaws.com`. Grant `route53:GetHostedZone`, `route53:ListResourceRecordSets` and `route53:ChangeResourceRecordSets` on that zone. Limit changes to CREATE and DELETE for TXT records at the exact normalized `_acme-challenge` names. Include `_acme-challenge.example.test.` for a profile test of `example.test`. See [Route 53 access conditions](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/specifying-conditions-route53.html). Simple TXT sets are supported. Choose a separate validation zone if the owner uses a routing policy or health check.

For delegation, use a target such as `_acme-challenge.app.example.test. CNAME _acme-challenge.app.validation.example.test.` with a profile for `validation.example.test`. Check the DNS plan with a resolver configured. A resolved target must start with the exact label `_acme-challenge` and lie inside the profile zone.

Start with **Test…** on a dedicated staging zone. A production zone requires a named approval even for a test. Check the lookup step separately. Route 53 can accept a change before all name servers publish it.

VERNIMP checks the public zone name and ID, then reads the TXT set. It adds the challenge and a temporary `vernimp-dns01=` marker together. The marker contains a digest of the public record name and value. The [transactional change](https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html) preserves other values and the original TTL. New sets use 60 seconds. A concurrent change can reject the transaction. After a lost reply or conflict, VERNIMP reads the current set before attempting another write.

Leave both values in place during validation. The marker is public and can be copied. An identical pre-existing value without its marker or a marker alone causes an ownership conflict. VERNIMP leaves the disputed value or marker untouched. Cleanup can still remove a different complete pair in the same TXT set. Check the original zone and change history with its administrator. Never reconstruct a marker to force deletion or delete all values with a common prefix. If the set is unchanged after a rejected batch, review record constraints and permissions. If the set changed, VERNIMP reads it again before retrying.

For an unresolved profile test, use **Review cleanup…** as described above. History records the exact marker in `dns_profile.test.started`. A profile test can still be pending at the provider after an accepted write. For profile tests, unconfirmed publications and abandoned or failed orders, an empty read alone leaves cleanup pending. The order cleanup task checks again and can remove a late publication once both values appear. If neither value appears, or the provider applied a deletion before its reply was lost, the order cleanup record can stay open. Check the original hosted zone and provider change history before any manual action. Before retiring a profile, resolve outstanding work and check for both challenges and markers. Profiles with DNS challenge history must be retained even after successful cleanup.

## Check host dependencies before removal

Open the computer under **Systems**, expand **The agent on this computer** and choose **More → Remove the agent…**. Review the consumers and bindings using that host’s connection. Open a consumer or binding to inspect it. If the read fails, close the dialog, refresh the page and try again. Confirm with the host name only after reviewing the impact. Revocation leaves bindings, history and installed certificates in place. The result repeats the links from the preview so you can review each affected service. Changes made concurrently can appear after a refresh.

### Delete a removed host

Removed and rejected hosts stay listed under **Systems → Agents → Removed computers**. Choose **Delete permanently…** there. The connection of a removed host disappears together with it. An administrator can do it, also with `POST /api/v1/hosts/{id}/delete`.

The host, its inspection results and the target connection that was created for it are deleted. This cannot be undone. The audit log records the deletion with the host name, and past deliveries stay readable. The agent on the machine is not uninstalled. The machine can enroll again as a new host.

The deletion is refused in these cases:

- The computer is still enrolled. Open it under **Systems → Agents** and choose **The agent on this computer → More → Remove the agent…**. For a pending request, choose **Reject…** on the request or under **Compare and confirm…**.
- A consumer still uses the connection of the host. Remove the consumer or move it to another host. If the machine is coming back, enroll it again with the same key instead: its consumers then continue.
- A CA profile still issues through the host. Delete that profile first.
- An agent update of a production host still holds an update slot. Release the slot under **Updates** once the update has stopped.

Restoring a backup from before the deletion brings the host back in the state of that backup.

## Decide what an MCP token may do

Each token has its own permissions under **Settings → MCP → Tokens**. **New token…** offers three areas to read (certificates; systems and computers; jobs and alerts) and, behind **Allow actions**, four actions: renew certificates, deliver certificates, retry jobs and add computers. A token never does more than its user may do today, nor more than that user could do on the day the token was made. In a tenant a token can only read, and it does not see the computers.

- **The list of tools follows the permissions.** A program that still calls a tool outside them gets the answer `scope_required` with the permission it needs, and the history shows the refused call. `role_forbidden` means that the user of the token is not allowed to do it.
- **What a token can do exactly** is under **Permissions…** beside it, for everybody who sees the token, also after it has ended. An action that the role of its user does not allow, or allows only for the teams this person manages, is marked with the reason.
- **Change it later** in the same place. Only administrators can do this, and the confirmation counts for exactly this token and this change. The next call follows the new list. If somebody else changed the token in the meantime, nothing is saved: open it again and look at the current list.
- **Tokens from before this release** are marked **Made before permissions**. They keep the twelve tools they had, in a tenant the seven that read there, and never get another one. Their permissions cannot be changed. Replace such a token in this order: make a new token with the permissions the program needs, switch the program to it, then revoke the old one. The API refuses a change with 409 and the same advice.
- **Deliver** installs the latest or a selected older version, everywhere the certificate is used on the chosen system. **Renew** orders at once, also when the certificate is not due, and the new version is delivered like every renewal. **Retry** runs a failed or stopped job again that the user may start: an order, a delivery, a rollback, an import, or the removal of an old certificate from a system. Somebody who manages a team can let a token renew, deliver and retry what belongs to this team, whatever their role; a person still approves each action. **Add a computer** hands out a one-time code; an administrator still confirms the computer.
- **New tokens end after 90 days** unless you choose another end. **No end date** is possible, and the list shows it.
- **Without approval**, if the settings allow it, tokens of administrators renew, deliver and retry the kinds of work that VERNIMP knows for this. Everything else waits for a person, in the lab too.
- **Scripts that create tokens through the API** have to send `scopes`. A request without them gets 400.

If you go back to the release before this one, use the rollback of the update or a backup: both switch MCP off and revoke all its tokens. The older release does not start with the newer database.

## Delete ended MCP tokens

Revoked and expired tokens stay listed under **Settings → MCP → Tokens** until someone deletes them. Choose **Delete…** beside the token. Administrators can delete any ended token, other users their own. A token that is still valid has to be revoked first. The audit log keeps who created, revoked and deleted it.

## Read the release notes before downloading

**Settings → Platform updates** shows the offered version, when it was published and, to administrators, **Release notes for** that version. Read them before choosing **Download & verify**. Long notes scroll in their own frame: with the keyboard, press **Tab** until the frame has the focus, then use the arrow keys, **Page Down** or **End**. A link shows the server it leads to in parentheses, unless its text is that address. If the text names another address or runs over several lines, there is no link and the address stands beside the text. Choose the title to fold the notes. In **Ready to install** they are folded. Choose the title to open them.

When you skip versions, the same frame shows the offered release first, then each eligible earlier release newer than your installation, with its publication date when known. A failed check leaves the last saved notes in place. A successful check replaces them, so removed releases disappear. An older saved offer may lack dates or earlier notes. Choose **Check again** when available.

Notes come from the release source and carry no publisher verification. The console formats headings, lists, emphasis, code and links to `https` addresses, and shows everything else as the text it is. It loads no images. Links open in a new tab. Each entry ends after 16 KiB with a mark if shortened. The console keeps up to 32 versions and 64 KiB of text in total. With publisher pins the console also flags missing notes if an earlier release lacks a usable signature file. Choose **Read all notes on GitHub** to open a single shortened release, or **View all releases on GitHub** for several versions or missing entries. Installation still requires separate confirmation.

**Cancelling** means the server has recorded a request to discard the prepared release and is waiting for the updater. Refresh status to see its outcome. This status is shared across sessions.

## Servers and services, clients and devices

Once a device got a certificate through a SCEP or EST profile, **Certificates** has two lists. VERNIMP decides which one a certificate is in, and the Overview, the search and the API use the same answer.

A certificate is under **Clients and devices** only if all three hold:

1. A SCEP or EST profile issued it.
2. Its newest version can only be used by a client. A certificate that a server, a CA or anything at all can use does not count, nor does one without a list of purposes.
3. Nothing in VERNIMP uses it: no system, no service that an agent or a check sees, no SCEP or EST profile and not the console.

Everything else is under **Servers and services**, also what VERNIMP cannot decide. A certificate from a profile that is listed there says why below its name. Certificates of ACME clients and from CSRs are always there.

- The newest version that was accepted decides, so a renewal can move a certificate. One that is ordered or withheld changes nothing until it is accepted. A certificate without a first version is with the servers. An ended one stays where it was. If a version is deleted, the newest one left decides.
- **In order** means issued and valid. VERNIMP does not see whether the device has installed its certificate. The column **Intune** says only whether Intune accepted the report.
- **Ends soon** and **Ended** are without a renewal. **Waits for somebody** needs a person before the next renewal. **Revoked** needs nobody.
- The number under the title opens the complete inventory. There each row names its list. A search in one list offers to search all.

After an update the purposes of older certificates are read in the background. Until then they are read when they are needed, and the lists are already right.

In the API, `GET /api/v1/certificates` takes `category=services` or `category=devices`. Its `counts` are of the complete inventory in every case.

**Reports, exports and mails** use the same two parts:

| Where | What it says about clients and devices |
| --- | --- |
| **Reports → All certificates** | A table by profile: in order, end soon, ended, waiting, revoked, and renewed in the last 7 days. Every other number, chart and date on the page is about servers and services. |
| Weekly mail | A section with the numbers, how many got a certificate since the last mail, how many of these were renewals, and a line for each profile. No device is named except the one that ends first in a group that needs you. A webhook has the numbers in `overview.devices`. |
| Reports for customers | A section with the numbers: in order, ending soon, ended, waiting for you, revoked, how many got a certificate in the period, and what Intune answered to the reports. It says that nobody sees whether a device installed its certificate. All that did not renew are one request to the customer. The headline, the list of all certificates and every other number are about servers and services. No profile is named. The CSV file has a row of the kind **Client or device** for each, with its state, the day of issue and the answer of Intune. |
| **Certificate compliance**, Print / PDF | A table by profile after the rows of the servers and services |
| Certificate inventory and compliance as CSV | A row for each certificate as before. The last two columns are new: `category` (`services` or `devices`) and `origin` (`vernimp`, `acme_server`, `csr`, `scep` or `est`). The JSON has `category` beside `source`. |
| Expiry calendar | One entry for each profile and day. If you imported the calendar before, delete the old entries of single devices there. |
| Summaries with a filter, expiry digest | The list ends after 100 entries. Servers and services come first, so that devices cannot push them out. |

Thresholds, alerts and recipients are as before.

## Search and inventory lists

Choose **Search** or press **Ctrl+K** (**Command+K** on Mac) outside an input field. With the box empty, choose a page or task. From two characters on, the server searches everything you can open, and the results come in groups with a count: tasks and pages, certificates, consumers, services, monitored endpoints, hosts, connections, requests, jobs, open alerts and approvals. Global administrators also find CA profiles, DNS providers, teams and notification channels. Each group follows the rights of its own list: a team member finds only what belongs to their teams, a team host opens its limited summary, and nobody learns whether something exists that they cannot open. Requesters use Requests.

What you can type:

- A name, a DNS name or several words such as `production gateway`. Every word has to occur, and at least one in what identifies the object. An environment or a kind alone finds nothing.
- A SHA-256 fingerprint or a serial number, as a whole or its first 8 or more hex digits, with or without colons or spaces, in any case. `sha256 Fingerprint=` and `serial=` as `openssl x509` prints them are accepted. Leading zeros of a serial number do not count toward the 8 digits, so `00000001` finds only serial number 1. A complete serial number is found at any length. The search looks at every version, not only the current one. The result names the version, and opening it marks that version under **Versions**.
- A host name, IP address or `host:port`. **Services** finds the binding whose checked endpoint it is, with its consumer and certificate; **Watched services** finds one that VERNIMP watches. Only addresses stored in VERNIMP are compared. A host name is not resolved.

Archived certificates are found by administrators and marked **Archived**. A certificate that was deleted permanently is not found; its jobs and approvals still are, under its name with "(deleted)". Requests, jobs and approvals are searched among the latest 500 of each, alerts only while open. A group shows its first five results. **Show 50 more** and **Show all** load the rest of that group.

From the Search field, press **Down** for the first result or **Up** for the last; **Show** buttons are part of the sequence. Use **Enter** to open the first result and **Escape** to close Search. **Enter** before the answer has arrived opens the first result once it is there. Results of an earlier text are dimmed and cannot be opened until the new answer replaces them. If the search fails, tasks and pages still work: choose **Try again**. Removed hosts stay in their history section.

Press **Tab** to reach **Skip to content** and **Enter** to move to the page. In the new certificate editor, **Escape** with unsaved changes opens a confirmation with **Keep editing** selected. Press **Escape** again to return to the field, or choose **Discard changes** to leave the editor.

Type in the search field to narrow a list. Every word has to occur. You can combine the search with filters. **Reset** clears the search and filters and restores the standard order.

In **Certificates**, **Systems**, **Agents** and the inventory lists in **Discovery**, choose a category where available. Category counts take the search and other filters into account. **Found certificates** shows totals below the list because the server searches and sorts all findings, including the ones you have not loaded yet.

Where available, choose **Add filter**, pick a field and a value, then choose **Apply**. Remove a filter with **×** or choose **Clear all** to remove all filter labels. Use the copy button beside a name to copy it. Click the row or press **Enter** on the name to see details and available actions. Use the up and down arrow keys or **Previous entry** and **Next entry** to move through the results in their current order. **Close** or **Esc** returns to the list. Where available, choose **Open full page** for the complete record. Removed computers show their last known details in the drawer. For a saved scan, use the actions in the drawer or follow the link to its last run. Short lists such as removed computers may show only the headings and rows.

In **Certificates**, choose **Export** and then **All certificates, CSV** or **All certificates, JSON**. The file includes all certificates you can see in the current customer, across both lists. Search and filters do not limit it. These are the same downloads as in **Reports**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/certificates-dark.png">
  <img src="images/certificates.png" width="100%" alt="The certificate list with the details of vpn.example.test open beside it: the failed delivery, the next step and the actions for it">
</picture>

The address includes the open entry, search, filters and sort order. A link can open an entry even when the filters hide its row. The same access rules apply as on the full page.

These lists show 50 rows at first and show another 50 as you scroll down. The count at the end tells you how many you can see. If the browser cannot load more automatically, choose **Show more**. If loading fails in **Found certificates**, choose **Try again** to keep the rows already on screen and request the next page. If the results change while you scroll, the count may show only the rows on screen. Choose **Refresh** to read the list again. The headings stay in view. Fields that do not fit appear under the name with their labels. **Columns** counts these fields too.

Other lists, including archived certificates, use **Show more** for the next rows. **Jobs**, **History**, **Approvals** and **Messages** also filter by period.

Choose a column heading to sort by it, and choose it again to reverse the order. The arrow marks the sorted column. With the keyboard, press **Tab** to the heading and **Enter** or **Space**. When a heading is out of view, use the **Sort by** list. Rows without a value come last in both directions. IP addresses sort by number, and names such as `web2` come before `web10`.

In these inventories, open **Columns** to add or remove fields. Drag a field or use the arrow buttons to move it. The name stays first. Enter a width in pixels or choose **Fit** to measure the rows on screen. The table shares the available space between the columns. Choose a row height of 48, 56 or 64 pixels. Rows grow when text wraps.

Choose **Apply** to keep the changes. **Cancel**, **Esc** and the close button discard them. **Reset** followed by **Apply** restores the original columns, order, widths and 56-pixel rows.

On other lists, **Columns** shows or hides columns immediately and **Reset columns** restores the standard set and widths. This browser remembers the layout and last sort for each list, person and tenant. If it keeps no storage, the choice lasts until the page is reloaded.

To change the width of a column, drag the line at the right edge of its heading, or press **Tab** to the line and use **Left** and **Right**. Double-click the line, or press **Enter** on it, to fit the column to its content. The last visible data column takes the remaining space and has no line. On other lists, a narrow window shows labelled cards without widths.

The address holds search, filters and order. Copy it to send someone the same view, or use Back to return to it. An address without any of them opens the list in the order that the other person used last. The link gives no access: the other person sees only what their own rights allow. Search text therefore also appears in the browser history.

Short lists on detail and settings pages show search and filters only when they have more than ten rows. Their headings still sort. A narrow window shows no headings, so such a short list keeps its standard order there.

Jobs, History, Messages, Discovery inventory and the ACME accounts and orders are searched and sorted on the server, over all kept rows and not only the loaded ones. In the API, `q`, `sort` (a leading `-` reverses), `since`, `limit` and `after` ask for such a page. The answer holds `total`, `all` and, when more rows follow, `next` for the following `after`. An unknown sort column or a cursor of another order is refused with HTTP 400. Keep the search and the filters the same from page to page. Without these parameters the endpoints answer as before. The search reads neither message texts nor, for viewers, the contacts of ACME accounts.

Open an object by name. Use **More** for secondary actions. Where available, removal or deletion comes last. For a certificate with bindings, review the bindings first. For an unused connection, **Review deletion…** opens the current connection details. Check the name and environment before choosing **Delete connection…**. Opening a search result or a removal review makes no change.

## Rename a certificate

Open **Certificates**, choose the certificate and select **Rename…**. Enter an unused display name and choose **Rename**. A global administrator or a manager of the certificate's owner team can rename it in any environment. ACME client enrollments and certificates signed from an external CSR use names generated by VERNIMP and keep those names.

The certificate keeps its ID, issued names, versions, bindings, renewal schedule and single-use approvals. Renaming starts no order or delivery and changes nothing at the CA or on a target. **History** records the previous and new display names in `certificate.renamed`. New reports, calendars, notifications and metrics with certificate-name labels use the new name. Saved exports and historical snapshots keep the names they recorded. Update dashboards or alert rules that select a metric by the old `name` label.

A standing approval names the certificate, so it has to be given again with a new name. **Rename…** shows the approval with its actions, destinations and end date. A global administrator confirms it there, as when giving a standing approval, and chooses **Rename and approve**. The name and the approval change in one step, so unattended renewal and delivery stay covered. A job already running under the old approval continues under the new one.

- The new approval has the same actions, destinations, end date and reason. The administrator who renames becomes responsible for it. To change its scope, use **Unattended renewal → Edit unattended renewal…** instead.
- The old approval is revoked. **History** links both in `certificate.renamed` (`previous_approval` and `approval`). Single-use approvals and enrollment grants stay as they are.
- A manager of the owner team cannot give this approval. The dialog says so, and the certificate keeps its name until a global administrator renames it.
- If the approval or its scope changed while the dialog was open, nothing changes. Close the dialog, choose **Rename…** again and review it.
- A name can be refused because an earlier standing approval still names it and would cover the certificate again. Revoke that approval under **Approvals** first, or choose another name.

## Make the private key on the computer

Normally VERNIMP makes the private key, keeps it encrypted and sends it to every system that uses the certificate. For a new certificate on a Windows or Linux computer with an agent, the computer can make the key instead. VERNIMP then gets only the certificate request and never has the key.

**Choose it.** In **Add a certificate**, choose the computer and its places, then **New certificate**. Open **Private key: made by VERNIMP** and choose **On ⟨computer⟩**. The review names it, and so do the approvals: an approval for a key that VERNIMP makes does not cover it. This works with ACME authorities, VERNIMP CAs and Microsoft AD CS. The answer cannot be changed later. To change it, add a new certificate and remove the old one.

If the answer cannot be chosen, the reason is below it:

| Reason | What to do |
| --- | --- |
| The agent is too old or has not checked in | Update the agent and wait for it to check in. On Windows check **Windows scripts** for version 1.1.53 or later. The order waits until the agent can make the key. |
| The Windows agent needs another check-in | Wait for the next check-in. After a restart the agent first checks that the server supports keys made on this computer. |
| The local administrator has stopped delivery | Allow delivery on the computer and let the agent check in again. |
| SQL Server or Exchange needs a classic key | Let VERNIMP make the key, or clear that place and give it a separate certificate. |
| Keys made on the computer are not yet confirmed for LDAPS | Choose **By VERNIMP**. This changes where the key is made. Windows still stores it in the Microsoft Software Key Storage Provider. |
| AD FS or Web Application Proxy needs the same key across the farm | Choose **By VERNIMP** for the shared certificate. |
| This system is not run by an agent | Let VERNIMP make the key. Firewalls, appliances and cloud services need it sent. |

**What is different:**

- The certificate can only be used on this computer. For another system, add a certificate there.
- The key cannot be downloaded, and no backup of VERNIMP has it. If the computer is lost, order a new certificate on its replacement.
- Every renewal makes a new key, so the computer must be running for an order, not only for the delivery. Until then the order says **Waiting for ⟨computer⟩ to make the key** and uses up no attempt.
- Names, CA and template cannot be changed. Add a new certificate instead.
- The computer cannot be deleted in VERNIMP while such certificates exist, also archived ones. Delete the certificates permanently first.
- Every order also acts on the computer, not only the delivery. If the computer is production, each order needs an approval, also with a test CA and before the certificate is used anywhere. A team that may no longer use the computer cannot order, renew or retry.
- An earlier order cannot be retried after a later one got a new key. Choose **Renew now**.
- On Linux, root and the service that uses the key can read it. A backup of the computer contains the key.

**On Windows** the choice is available for IIS, HTTP.sys applications, Remote Desktop, RD Gateway, NPS, WinRM and other services that accept a CNG key on one computer. Check every selected place. One incompatible service rules out this choice for the whole certificate. If a matching certificate has a key on this computer that cannot be used, the list explains why the certificate is hidden. If the choice becomes unavailable before **Review**, fix the issue or explicitly choose **By VERNIMP**.

The agent makes a non-exportable machine key in the Microsoft Software Key Storage Provider. This uses software and makes no guarantee about a TPM. SYSTEM and local administrators have access. The agent gives service accounts the same read access as for a delivered key. Protect the computer and its system backups accordingly.

**Recovery and removal on Windows.** Retry an interrupted order or delivery. The same order returns the saved request. The agent checks that the public certificate matches the waiting key before installing it. A failed import can be undone without losing that key. To go back to an earlier certificate, use the usual rollback for the service and keep its earlier certificate and key on the computer.

Open **Systems** and select the computer. For each current request accepted in the past 90 days without a confirmed installation, the page shows the certificate and when VERNIMP received its request. Open the certificate to check the order. The server cannot see every abandoned or unreported key. On the computer run `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\VERNIMP-Worker\agent-code\Status-Worker.ps1"` in an elevated console for waiting keys, incomplete imports or unreadable records. The uninstall command shows the same warnings before removing records.

Automatic agent updates continue while a key waits. The current installer refuses Windows scripts older than 1.1.53, even with `-AllowDowngrade`. Finish delivery or repair the record first. Avoid replacing the agent by hand.

After a server rollback, wait for a fresh check-in before choosing a certificate. Until then the console can still show the previous check-in. The Windows agent refuses local key work when the server does not announce the service rules. Restore the newer server and wait for the next check-ins to enable the choice again.

The agent checks for abandoned waiting keys on the first successful idle poll and then daily on idle polls. Both the server and computer clocks must confirm at least 90 days and agree within five minutes. Removal also requires the original request in a current journal, an intact record that no link was attempted, the original container and no reference in any machine or service certificate store. If anything is uncertain the agent keeps the key. Check the records and store access before retrying. An expired order cannot recreate the key.

If cleanup is interrupted, the next check confirms whether the key is still there before continuing. For `local_key_link_unreadable` in `worker.log`, use the store and SHA-256 certificate fingerprint to identify the certificate whose key link Windows could not read. A space appears as `%20`. Long or unusual store names appear as a SHA-256 digest. Check with the service owner before changing anything.

**Connect again** in Windows setup sets the former agent's records aside. If a key record changes while you read the warning, setup asks you to review it again. A waiting key stays on the computer. The new agent cannot use it or remove it.

Installed certificates and their keys remain on Windows after expiry, removal from VERNIMP or agent uninstall. Uninstalling the agent removes its records and can leave an outstanding key without its cleanup record. Finish pending deliveries first. Before retiring a certificate or key locally, check every service and any planned rollback. Removing a certificate from the Windows store alone can leave its CNG key behind.

**The key is no longer on the computer** (condition of the stopped delivery: `local_key_missing`). The computer was installed again or went back to a snapshot between the order and the delivery. VERNIMP does not order again by itself. Open the certificate and choose **More → Edit automatic renewal… → Renew now**. The computer makes a new key.

**The agent cannot read a private key that it keeps** (`local_key_unreadable`). The key may still be there. On Windows check that SYSTEM can read the agent's protected state and open the machine key in the Microsoft Software Key Storage Provider. On Linux check that the files in `/var/lib/vernimp-agent` belong to root and have mode `0600`. Restore access and retry the order or delivery that stopped. The agent makes no second key in the meantime. If the key cannot be restored, choose **Renew now**.

**The request does not fit.** If the job says that the computer sent a certificate request that does not fit, nothing was ordered. Names, key type, signature and a key used before are checked. Look at the computer: an agent that VERNIMP installed does not send such a request.

**After a restore of the server,** an order that was open continues, and the computer answers it with the same request. A certificate that was renewed after the backup is found on the computer as an unknown one; renew it once.

The history records which computer made a key and the SHA-256 of its public key (`certificate.key_request_received`).

## Change a certificate

A global administrator, or in a tenant its administrator, can change the names, the CA, the template, the DNS providers and the key type of a certificate. The certificate stays the same one: its systems, versions, history and renewal timing stay with it, and its next version is issued with the change. To change only the display name, [rename it](#rename-a-certificate).

1. Open the certificate and choose **More → Change certificate…**. Edit the names, or choose another CA, template, DNS provider or key. The subject stays as it is.
2. Choose **Review change**. VERNIMP shows what changes and every system that gets the new certificate. It says where a system is still checked under a name that you remove, and stops you if a system cannot use the new names or key. Nothing has changed yet.
3. Choose **Issue and deliver to the same systems**. If a production object is involved, confirm with your password or your directory sign-in. This one confirmation approves this order and its delivery. It is used at once and has no end date: a pause or a rate limit of the CA does not make it expire. If the order is closed, a new change needs a new confirmation.

**What happens then.** VERNIMP orders the certificate and delivers it like any renewal, within maintenance windows. Every system keeps the present certificate until the new one is delivered there. If delivery fails at one system, the others go on, and that system shows its own next step. A paused system gets the certificate when you resume it.

**Renewal.** With the new version, the certificate takes on the change, and every later renewal uses it. If the certificate had a standing approval for renewal, VERNIMP gives the same approval, with the same end and the same systems, for the changed certificate in the name of the person who confirmed the change. It does not do so if that person is no longer an administrator, if the approval has ended, was withdrawn or was given another end date, or if the systems have changed since. The review shows what the approval allows and until when. The certificate then asks for an approval before its next renewal. **History** records `certificate.change_ordered` and `approval.kept_after_change`.

**The CA refuses, or the order stops.** Nothing has changed: the certificate keeps its names, serves its systems and renews as before. The next scheduled renewal closes the stopped order. If the CA may already have issued for it, the renewal waits until you retry or close the order. Its page shows the names that were asked for and why the order stopped. Choose **Change certificate…** to correct the change, or **Close this order…** to give it up.

**After you remove a name.** A system checked under the removed name is reported as not covered. Open the system. Beside the affected place, choose **… → Change the address to check…**. Enter the name clients use now and [save the endpoints](#correct-verification-endpoints).

Resume a paused certificate first, and restore an archived one. For manual signing or an external CSR, submit a new CSR with the names it needs. For a client enrollment, change the request in the client. A certificate that relies on authorizations its CA already has needs a new certificate for other names.

**Revisions from earlier versions.** Before this version, a change created a second, paused certificate. Such certificates remain and still name each other. To use one, choose **Resume renewal** on it and issue it. On each system, choose **… → Use another certificate…** beside each affected place. [Review the switch](#switch-the-certificate-for-an-existing-service) and deliver separately. If you do not need it, remove it from the inventory and use **Change certificate…** on the original.

## Correct or test an ACME certificate authority

As a global administrator, open **Settings → Certificate authorities**. Choose **Test… → Test directory** on the ACME row, or select **Test the directory after saving** when adding or editing a profile. The setup guide also offers this test under **Certificate source**. A failed test leaves the saved profile in place. Choose **Done** and edit that profile before trying again.

The test makes one HTTPS GET using the saved directory, server roots and outbound address rules. It follows no redirects. A read needs no production approval. It uses no account key or EAB credential, registers no account and places no order. Account status comes from local records. A successful response confirms HTTPS trust and a readable directory. Check signing, the issued chain and renewal separately in a test environment.

- For a blocked address, check the exact directory URL, configured staging directories and the lab address list. Only a lab profile can allow loopback. Private production directories require the exact URL and IP under [Server settings](#change-server-settings) → **Certificate authorities**.
- For a certificate error, check the host name, server clock and TLS server roots. For an unusable directory, check the full URL including the path. For a rate limit, wait before retesting.
- If the CA rejected a credential, resolve the rejection first. A test never resets that state. **History** records each test start and outcome. A start without a matching result means the outcome is unknown.

Choose **Edit…** to correct contact details or replace the public PEM certificates used for HTTPS and issuer trust. Keep a copy of the previous public roots for rollback. Clearing a list selects system trust. Private directories require both lists. Contact changes apply to future registration. For an existing account, update the registered address separately with the CA.

A custom directory can change only within its environment and private directory policy. A fixed catalogue entry, EAB credential, saved account key, order history, team assignment or server request rule can lock the directory. Even an unconfirmed registration can have a live account. Keep that profile and use a separate one for another directory.

Before changing trust or addresses, resolve pending issuance, outstanding orders and certificate requests. Review approvals for this CA, its certificates and failed jobs. Revoke affected live approvals or wait for expiry. A spent single-use approval can still allow a retry for 24 hours. Review and recreate any necessary approvals after the change. To undo an edit, reopen the current profile, restore the previous settings under the same checks and test again. Editing preserves account keys, credentials, orders, issued versions and history. It starts no jobs.

### Recover an ACME account

**Reset…** clears the profile error so the scheduler can use the existing account again. It keeps the account key and authorizations. Use it only after resolving the original problem with the CA. If the CA rejected an external account binding credential, replace that credential before retrying registration.

VERNIMP cannot roll over an external ACME account key in place. If you need a different key, follow the CA’s account recovery procedure, review outstanding orders and create a separate profile for a new account. Check the directory and account requirements, then use [Change certificate…](#change-a-certificate) on each certificate of the old profile. A successful directory test alone cannot confirm account access. Keep the original profile and history available for reconciliation. Never use **Reset…** to address a suspected key compromise.

## Close an order that stopped

An order that failed for good, waits for attention or waits for its next attempt can be closed by an administrator. Open its job, or the certificate and **Latest order**, and choose **Close this order…**. Closing sends nothing to the CA and revokes nothing. The certificate can then be ordered again, changed or removed.

VERNIMP reads the order back at the CA first and shows the result:

| Result | What to do |
| --- | --- |
| No certificate was issued, or the CA ended the order | Close it. |
| The CA is still working on it | Wait a few minutes and check again. It cannot be closed yet. |
| The CA issued a certificate that was not collected | Choose **Retry original order** to collect it. Close the order only if nobody needs that certificate. |
| The certificate is in the inventory, only its DNS records are left | Remove the records. The job then ends as succeeded. |
| The CA did not confirm the outcome | Retry when the CA can be reached. If you close the order, the job and the audit log keep “unknown”. A certificate the CA may have issued stays valid until it expires or is revoked there. |

If the result changes between the review and the confirmation, nothing is closed and the dialog asks for another review. For AD CS only the agent can ask the CA, so an open request counts as unknown. Check the request history of the CA first. The request of a SCEP or EST device has its own **Close request…** on the page of its certificate.

DNS records that the order left are listed and removed in the same step. In production that needs an approval for the job. A record that cannot be removed yet stays listed, VERNIMP tries again on its own, and **Remove DNS records…** on the job repeats it at once, for example after you renewed an expired approval.

With automatic renewal on, VERNIMP places a new order when renewal is due. Select **Also pause automatic renewal** if it should not.

## Remove a certificate from inventory

A certificate without bindings and open work leaves the inventory with **Remove from inventory…** on its page. It moves to **Archived certificates** at the end of the list and can be restored from there.

VERNIMP does not hold the key of a certificate that came from a CSR, ACME, SCEP or EST. Its entry is the only place here that shows and revokes it. It can therefore be removed only after it expired or was revoked, and the page shows the date. A SCEP or EST certificate that was revoked as **Superseded** still counts as valid, because its device may renew with it. A signing request that nobody signed disappears one day after it was prepared.

Nothing that others rely on is lost. The revocation of a VERNIMP CA certificate stays on the revocation list for at least as long as the certificate would have been valid, also after its entry was deleted. Versions keep their retention period. A client or device that asks again gets a new entry.

Such certificates are named after their first host name, such as `printer.example.test`, or `printer.example.test (2)` when the name is taken. The certificate ID is under **Names, issuer and renewal settings**. The update to this release renames existing entries the same way. An entry with an active approval keeps its old name.

## Delete an archived certificate permanently

Use this to delete the private keys of a certificate nobody needs any more from VERNIMP and to free its name. It cannot be undone in the console. Only a global administrator can do it, in the console or through `POST /api/v1/certificates/{id}/deletion`. Team managers and MCP tokens are refused.

1. Remove the certificate from inventory first. Then open it from **Certificates → Archived certificates** and choose **Delete permanently…**.
2. If something still needs the certificate, the dialog names it and where to resolve it. Nothing is removed on your behalf. These hold a certificate: a binding, a switched binding whose new certificate is not delivered yet, a job that is queued, running or waiting for attention, an unsettled CA order or DNS record (see [Close an order that stopped](#close-an-order-that-stopped)), an open certificate request or signing request, an unfinished request of a SCEP or EST device, an active approval that names it, a console host name it is served for, and a notification rule that selects it.
3. Check the versions. A version marked as still valid stays valid at the CA until it expires, and installed copies stay on their devices. **Revoke such a version before you delete the certificate.** For an ACME certificate this is the last chance to do it in VERNIMP. A version from a VERNIMP issuing CA can still be revoked on the certificate’s page afterwards. For any other issuer, revoke it at that CA.
4. Type the certificate name and confirm with your password or a Microsoft sign-in. If the certificate or its CA profile is production, or a manual version was signed by a root of another environment than the certificate, first give a single-use **certificate_delete** approval for this certificate. A standing approval cannot cover it. A platform update or a restored server on hold refuses the deletion.

**What is deleted.** Every private key the running VERNIMP server holds for the certificate, including those of failed orders. Rollback to one of its versions is impossible from then on wherever VERNIMP would have to send the key again. Its DNS providers, template, renewal timing, revision links and discovery claim go with the definition. A monitored endpoint that named it stays monitored without a certificate to compare with.

**What stays.** Issued versions with their fingerprints, serials and public certificates, so Discovery still recognizes a copy it finds. Deliveries, orders, jobs, approvals and revocations stay as well, under the name followed by **(deleted)**. A few places that read the stored name directly, such as a Discovery match, show it as `<name> (deleted <certificate ID>)`. Manual signing requests and the manual certificate profile are removed. The audit log is never changed. It gains one `certificate.deleted` event with the name, owner team, fingerprints, serials and the administrator, and one `key.erased` event for each key. Because the history names the CA, its profile cannot be removed. A certificate for which nothing was ever ordered, delivered, requested or approved leaves only the audit events.

**What this does not reach.** Backups made before the deletion, including the backup taken before an update, still contain the certificate and its private keys, encrypted with the installation key, until you remove them. VERNIMP records each key's ID in its [erasure ledger](#certificate-key-erasure) before deletion. A restore with the newest intact ledger deletes those keys again before publishing the database. Without a newer ledger, keys deleted since the backup may be back, and the restored server warns that later deletions are unknown. If the keys must not survive at all, remove the older backups and their off-host copies as well. Copies installed on devices are not touched.

A refusal leaves the certificate unchanged. If the transaction fails after the key IDs are recorded, the certificate stays archived. VERNIMP tries to finish the recorded deletions immediately and checks again at startup. If the ledger cannot be trusted, repair it first. Open the certificate and delete it once more to finish. If the answer was lost, open the certificate again. A deleted certificate says so.

## Clean up expired certificates and old job records

**Settings → Cleanup** sets how long expired certificates, their private keys and old job records stay. Each value is a number of days or **Keep without limit**. Only a global administrator can see or change it, in the console or through `/api/v1/cleanup`. MCP tokens are refused. Changes are recorded in **History** as `retention.policy.changed`.

**Nothing is deleted for the first 14 days** after an installation or after the update that added this page. The page shows the date. After you set or shorten a period, nothing is deleted for at least a day. If the server was stopped for more than two days, or its clock was changed, the overdue pass is postponed by a day, so that current checks can come in first. During a platform update and on a restored server on hold nothing is deleted.

### Certificate retention

Each environment has two values, counted from the expiry of a version:

| | Private keys of expired certificates | Expired certificates |
|---|---|---|
| Lab, Staging | 90 days | Without limit |
| Production | Without limit | Without limit |

The table shows the defaults. A period is 1 to 36500 days. A certificate cannot go before its private key, so its period is never the shorter one. Where a value has no limit, the page says how many keys and certificates have piled up because of it.

Once a day VERNIMP

- erases the private key of an expired version that a newer version replaced. The version stays with its public certificate, serial, fingerprint and deliveries.
- deletes the record of such a version after its key: the public certificate, its deliveries with their results and jobs, and its order. The issuance job stays in the job history. The other versions keep their numbers.
- treats an archived certificate in the same way and includes its latest version. Once every version is past the period for certificates, the definition goes as with [**Delete permanently**](#delete-an-archived-certificate-permanently).

The latest version of a certificate that is not archived always stays with its key, even long after expiry. Anything archived or stored less than 14 days ago waits.

A certificate belongs to its own environment and to those of its CA, of the CAs that issued older versions, and of every consumer and connection it is or was delivered to. If these are different, the longest period applies, and **Keep without limit** is the longest. If one of them is production, the rules for production apply as well. If VERNIMP cannot tell to which environment the root of a manual certificate belongs, everything of that certificate stays.

**Production.** A period for production is the standing approval to delete without asking again. Before you save it, VERNIMP shows how many keys and certificates it affects now, the names of the certificates and the first run. You confirm with your password or a Microsoft sign-in. The approval appears under **Approvals** as *Delete expired production certificates on schedule*. It has no end date and covers exactly these periods. Each deletion under it is recorded as `approval.used` with the certificate and version. While it is in force, a shorter period for Lab or Staging needs the same review and confirmation, because a certificate can belong to several environments.

To stop it, choose **Keep without limit** for both production values, or revoke the approval. Either works at once, also while a cleanup is running: VERNIMP checks the approval again before each key and each certificate. If the approval or the stored policy is missing or not readable, everything stays. A restore ends the approval with all others. Set the period again after you have acknowledged the restore.

While production keys are kept without limit, you can still erase them by hand. Choose **Erase…** on the page. That needs a single-use **expired_key_erase** approval, which names the certificate and each version. For an archived production certificate, open the certificate and choose **Delete permanently…**.

**Kept.** The page shows what is due but still needed, with the reason. A private key and its certificate are kept while the certificate has an open job, order or request, or while the version is

- used by a binding, or its rollback copy
- still served where a binding, a monitored endpoint, a discovery scan or a host agent last saw it. The last sighting counts until something else is seen there, however old it is. Certificate Transparency entries and SSH file observations do not count.
- used for the console
- named by an active approval, or waiting for its revocation to be confirmed
- part of a delivery, rollback, removal or agent operation that is not finished or was never confirmed. A step or agent operation with an unknown result counts until a later delivery to the same places succeeds or the consumer is removed.

An archived certificate also stays while any of its versions is in use.

The record of a certificate is also kept, without its key, while

- it was revoked by a VERNIMP CA, and no revocation list issued after its expiry carries it yet. A CA generation that no longer publishes lists keeps its revoked certificates for good.
- an ACME client or an external CSR enrollment is recognized by it and has no newer certificate
- it was revoked and a device enrolled it through SCEP. VERNIMP recognizes the key by it and never certifies that key again.
- a later delivery refers to it
- a copy that VERNIMP imported is still on a target and can be removed under **Systems → More → Old certificates**
- an open alert is about one of its deliveries
- the newest version does not last longer. The renewal needs both to notice that the CA gives no longer certificates.

**What a deleted certificate leaves.** The audit log is never shortened. It gains `key.erased` for each key, `certificate.version_deleted` for each record with fingerprint, serial, expiry, the number of deliveries and the names of copies that remain on targets, and `certificate.deleted` for a whole certificate. On a schedule the actor is `system:retention`. Reports, searches and the delivery history no longer show the version. A SCEP profile lists the enrollment as **Expired and deleted** without its names. This entry stays, so that a repeated message of the device is not taken for a new one. If the certificate is still in use somewhere VERNIMP does not know of, discovery lists it there as **Unmanaged**. It can no longer be revoked in VERNIMP, which is only possible before expiry anyway.

**Backups.** Keys go through the [erasure ledger](#certificate-key-erasure), so restoring an older backup with the current ledger erases them again. Deleted records are not in the ledger: an older backup brings them back without their private keys. The next cleanup deletes them again if the policy in the backup still covers them. To remove them everywhere, remove the older backups as well.

If something could not be deleted, the page says so and the server log has the reason under `cleanup failed`. It stays complete, and the next cleanup tries again.

### Old job records

90 days after they finished by default, VERNIMP deletes discovery scans, SSH inventory checks, Certificate Transparency polls and monitoring checks together with their steps. Choose 7 to 36500 days or **Keep without limit**. The latest run of each schedule, runs that need attention and runs whose result a monitored endpoint still shows stay. Jobs that change something, such as issuance, delivery, rollback and removal, are not deleted here. Repeated check results of a delivery are deleted after the same period but never before 400 days, because the endpoint history report covers a year. The first result, the first that proved the delivery, the last certificate seen and the last result stay. The audit log is never shortened.

Large backlogs are deleted in parts, an hour apart. SQLite reuses the space inside the database file, so the file does not shrink.

## Revoke one ACME certificate version

As an administrator, open the certificate under **Certificates**. Under **Versions**, choose **Revoke…** on the intended version. This is a lifecycle operation after setup. It requires an unexpired managed leaf, the original successful ACME order, its saved directory and the same active account. Imported certificates, externally held keys, older orders without that evidence and other issuers are outside this action. Contact the issuer if the action is unavailable. For a VERNIMP issuing CA use its separate revocation and CRL procedure.

1. Check the version number, serial, SHA-256 fingerprint and CA. Check every system that may still serve this leaf, including copies outside VERNIMP. Revocation is permanent. Clients may reject the certificate immediately. Existing installations remain in place and writes already in progress may finish.
2. Select the reason and choose **Review revocation…**. Reasons are unspecified (0), key compromise (1), affiliation changed (3), superseded (4) and cessation of operation (5). For production, give a single-use **acme_revoke_version** approval for this certificate, version, CA profile and reason. A standing renewal approval cannot authorize revocation. Enter the certificate name, acknowledge the effect and choose **Revoke version**. Restore quarantine and platform update holds prevent submission.
3. Check **Versions** and **History**. The server records the intent and spends any required approval before contacting the CA. Delivery, private bundle downloads and rollback to the same fingerprint are blocked from that point, including after a failure or restart. The request creates no order and changes no renewal, pause, binding or standing approval settings. Arrange replacement separately, then check what each endpoint actually serves.

Only **Revoked by the CA** confirms revocation, including an already-revoked response. **Revocation unconfirmed** includes an in-flight request, a lost reply or an interrupted journal update. Refresh the certificate and verify the serial and fingerprint with the CA. For a rejected or unsent request, contact the CA to complete revocation. Do not repeat the request. VERNIMP does not retry, lift the local hold or infer revocation from a failed delivery. If restoring a backup taken before an intent, keep quarantine in place and reconcile external CA records before resuming delivery. Never remove journal rows to restore service.

### Replace a leaked private key

Open the certificate and choose **More → Replace a leaked key…** as an administrator. If the versions have different keys, choose the version whose key leaked.

- **Replace first** keeps the services working. It orders a new version with a new private key, delivers it and checks it. Then use **Revoke version** with the displayed number for each version that used the leaked key.
- **Revoke now…** withdraws the version at once. Services that use it can fail until they have a new version.

Both choices mark the key and record who reported it and when. No version with this key is delivered again, and the key cannot be downloaded. This also applies to a version that is issued later and to the same key at another certificate. The certificate page shows the steps to everybody who opens it, and the alert **Leaked key still valid** stays open until each version of this certificate with the key is revoked or has expired. If a delivery of the new version fails, or somebody rolls it back, the old version is served again: the service keeps running, and the alert stays open. The dialog of **Roll back…** says so where a leaked key would come back.

If the certificate was issued for a requester's own CSR, the requester holds the key and VERNIMP orders no new version, because it would have the same key. Automatic renewal is on hold, also at another certificate that was made from the same CSR. The requester creates a new key, sends a new request and installs the new certificate. Then revoke the old version. Removing the mark also ends the hold, so pause the renewal first if the key did leak.

A leaked key gets no new certificate, whoever asks for one. A request or a CSR to sign is refused at once with **This private key was reported as leaked. A new certificate needs a new key and a new request.** An ACME client receives the error `badCSR` with this text, and an EST device status 400 with the reason. A SCEP device receives only `badRequest`; the reason is in the enrollment history of the profile. The device then needs a new key. An order that is still waiting, for example for DNS, stops before the CSR goes to the CA, and its job shows the same text. A CSR that a CA already has can still become a certificate, so check **Versions** and revoke what was issued.

**Remove leaked mark…** takes the report back, for example when the key did not leak. Also use it when you revoked the version at a CA where VERNIMP cannot: the step names the version and its serial number for that CA, and VERNIMP does not see the revocation.

Copies of the key outside VERNIMP are not removed. Certificates that a device or client renews, and manually signed ones, are replaced where their key is kept.

### A revoked certificate is still in use

**Revoked certificate still in use** opens when a service still uses a version that was revoked through VERNIMP. The newest evidence for each endpoint decides: a live check, or a later read-back of the selection. The certificate page names the version at each binding, when it was seen and how, and **Renew now** orders a replacement and delivers it. The alert closes when a check or a completed delivery shows another version, or when the binding is removed.

## Switch the certificate for an existing service

A global administrator can open the system under **Systems** and choose at the place **… → Use another certificate…**. This maintenance action requires an existing binding and an issued replacement, so it is outside the setup guide. Console HTTPS and import-only certificate stores use their own workflows.

1. Keep the previous certificate valid and available. Choose an active replacement in the consumer’s environment. **Review switch** checks the latest issued leaf, validity, revocation, key availability, adapter constraints and configured TLS names. Any ACME revocation request blocks the replacement leaf, including an unknown, rejected or unsent request. Resolve outstanding deliveries or setup work first. For a service without a named endpoint, confirm the service identity and application-specific requirements independently.
2. Review the old and new names, fingerprint, shared destinations and renewal permissions. A production object or a destination receiving private keys requires a single-use pairing approval for this exact switch. The approval records the old binding, both certificates, replacement version, consumer, connection, place digest and any worker. A previous approval to add a binding does not authorize a switch.
3. **Switch certificate** saves the same service parameters and endpoints under a fresh binding ID. The audit event `binding.switched` links both IDs. History stays with the original pairing. This starts no order or delivery and makes no change on the device. Checks on the former pairing end, so watch the installed certificate’s expiry until delivery. An earlier delivery that included this binding may no longer be eligible for rollback.
4. Review the remaining standing approval for the original certificate. Removing or switching even an excluded binding changes the approved scope and can stop unattended renewal for the entire certificate. **Remove place** also previews this impact. Choose **Review renewal approval** to check and explicitly confirm the remaining destinations. No permission transfers. Any standing approval for the replacement keeps its existing selection and excludes the new binding.
5. On the consumer, review **Preview** where available, then **Deliver**. A delivery covers every binding for this certificate on this consumer. Automatic delivery for the group stays on hold across restarts until that explicit delivery is admitted. Production delivery needs separate coverage. Check the actual job and its readback. Only a fresh server probe can verify a live endpoint. Review trust and name checks separately.

Before delivery, switch back to the original valid certificate to undo the pairing change. After delivery, use **Roll back** on the replacement delivery where supported and review all previous selections. Resolve any uncertain outcome first. Check the restored service, then switch the pairing back and review the original certificate’s renewal permissions. A rollback restores selections without changing the saved pairing. If rollback is unavailable, switch back and explicitly deliver the original valid certificate after reviewing the target. Neither route orders another certificate.

### Exercise ACME account key rollover in isolation

Run `go test -count=1 ./internal/acme -run '^TestRollover'` in a development checkout. The tests use a local test issuer and synthetic lab accounts. They verify the account URL and exercise recovery after an interrupted request. The rollover implementation is compiled only into tests. The console and server expose no operation to change a live account key. Certificate revocation and creation of a new issuer profile are separate operations.
