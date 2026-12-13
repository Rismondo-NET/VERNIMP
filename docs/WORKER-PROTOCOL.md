# Worker protocol v1

## Supported hosts and transport

The agent requires **Windows Server 2019 (build 17763) or later**. Both the installer and the agent at startup must check the build and refuse older ones in plain language. The PFX uses the modern PKCS#12 profile: AES-256-CBC, PBKDF2 with SHA-256, and an HMAC-SHA-256 MAC. There is no legacy profile or OS-build negotiation.

Connect directly to the private HTTPS address configured by `worker_listen`, not the console. The URL host must be in `allowed_hosts` and within the installation CA's name constraints. Use TLS 1.2 or 1.3. Verify the URL's actual DNS name or IP in the server leaf's subject alternative names, leaf validity, server-authentication EKU, and chain to the installation's internal root only. The server leaf has no common name; the URL may use an allowed IP literal. Obtain the root and its SHA-256 DER fingerprint out of band and compare them before trusting it. The worker listener requests a client certificate; bootstrap does not require one. The console listener does not request a client certificate, and its handler refuses requests carrying one.

Requests use `Vernimp-Worker-Version: 1`; responses advertise `Vernimp-Worker-Versions: 1`. That header is a comma-separated list of decimal versions; whitespace around items is allowed and several header lines are combined. An agent proceeds when its own version is in the list and fails the response otherwise, including for an empty or non-decimal item. A server supports the current and immediately previous released versions; v1 has no predecessor. Use the exact paths below. No query string, not even an empty `?`. Use `Content-Type: application/json` and a single UTF-8 JSON object with the exact lower-case field names. Unknown or duplicate keys, trailing data, and nesting beyond 12 (root depth 0) are refused. Responses are not cacheable. Times in JSON are UTC RFC 3339; accept fractional seconds. IDs are opaque 1–80 character strings using lower-case ASCII letters, digits and underscores.

## Routes

The six routes in this table use `POST`. Limits are request body bytes, before JSON decoding. JSON successes below use `application/json`. The software download described below uses `GET` without a body.

| Route | Limit (bytes) | Client leaf | Request | Success |
| --- | ---: | --- | --- | --- |
| `/worker/v1/enrol` | 16384 | No | `{"hostname":"win.lab.example","code":"…","receipt":"…","csr":"…"}` or `{"hostname":"win.lab.example","adoption":true,"receipt":"…","csr":"…"}` | `202`, pending identity |
| `/worker/v1/claim` | 1024 | No | `{"receipt":"…"}` | `202`, pending identity; `200`, active identity |
| `/worker/v1/poll` | 4096 | Yes | `{"agent_version":"1.1.0+3fa9c1d2"}` | `204`, idle; `200`, lease |
| `/worker/v1/artifact` | 1024 | Yes | `{"id":"…","lease":"…","token":"…"}` | `200`, raw PKCS#12 (`application/octet-stream`), at most 2097152 bytes |
| `/worker/v1/report` | 131072 | Yes | `{"id":"…","lease":"…","status":"ok","result":{…}}` | `204`, accepted or equivalent repeat of a previously accepted report |
| `/worker/v1/renew` | 1024 | Yes | `{}` | `200`, active identity |

`agent_version` is 1–32 ASCII letters, digits, `.`, `+` or `-`. The Windows scheduled task sends `<release>+<8 hex of a digest over its code files>`. The Windows service sends its binary version. Windows payload 1.1.23 and later report the running PowerShell release separately in the `Vernimp-Worker-Payload` poll header. The server requires this release to support explicit IIS binding modes before pairing and delivery. Inventory and inspection for older payloads use the IIS selector without the mode option.

The executable reports its build version. Successful authenticated polls (`200` and `204`) carry `Vernimp-Worker-Mode: inspect` or `deliver`, read in the transaction that assigns the work. The executable permits writes only with the explicit `deliver` value from that lease's poll. The response optionally includes `Vernimp-Console-URL` when an HTTPS `public_url` is configured.

After observing the mode header, an upgrading agent may include `legacy_mode` (`inspect` or `deliver`) on a poll. The server stores the first reported value as historical host metadata. An initial `inspect` report narrows the server's certificate mode and invalidates outstanding certificate writes. An administrator can later enable delivery using the usual approvals. Retries leave the recorded mode and any subsequent administrative decision in place. The agent marks it reported only after an authenticated successful poll.

### Agent software update

An update-capable executable sends `Vernimp-Agent-Update: 1` on polls. Successful polls advertise `Vernimp-Agent-Update-Policy` (`off`, `manual` or `automatic`) separately from the certificate mode. Only a client that advertises support can receive the lease. A software lease uses the same envelope as a certificate lease, with operation `{"kind":"agent_update","agent_update":{"version":"1.2.3","sha256":"…"}}`. The lease has no certificate or credential fields.

With the same authenticated identity use `GET /worker/v1/agent/{version}` and `Vernimp-Agent-Lease` set to the lease ID. The server checks the host, release, lease and update policy. It serves the exact installed release artifact as `application/octet-stream` (maximum 32 MiB), with the lowercase manifest digest in `Vernimp-Agent-SHA256`. The client checks this header against the lease and hashes the entire file before activation. Successful downloads count against the authenticated request bucket.

An agent that holds publisher pins first requests `GET /worker/v1/agent-proof/{version}` with the same identity and `Vernimp-Agent-Lease` header. The server checks the host, release and lease exactly as for the download and does not mark the download as requested. It answers `200` with `application/json` `{"manifest":"<base64>","signature":"<base64>"}`: the exact bytes of the installed release's `release-manifest.json` and of the detached release signature that root verified when it installed that release (`/opt/vernimp/releases/<version>.sig.json`), at most 2097152 bytes. The server only relays them. The agent verifies the signature with its own pins and requires the signed manifest to name the leased version as `agent_version` and the leased SHA-256 for its own platform before it requests the executable. If the installed release has no recorded signature, the server cancels the lease with `agent_update_publisher_proof_missing` and answers `409`; it does not offer that update again by itself. Agents without pins never call this route, and older servers answer `404`, which a pinned agent treats as a refusal. See [Agent update signing](operations/README.md#agent-update-signing).

Software leases last 300 seconds, including staging time. A lease that expires before a download request is cancelled with a reason in the host view and audit log. Certificate leases still last 120 seconds.

The trial executable polls with its new `agent_version` and `Vernimp-Agent-Update-ID` equal to the operation ID. The previous binary after rollback reports its own version and adds `Vernimp-Agent-Update-Result: rolled_back`. An accepted readback receives `204` with `Vernimp-Agent-Update-Ack` equal to that ID. Repeat polls can obtain the same acknowledgement. Unconfirmed downloads expire to an unknown outcome. The watchdog can still report rollback after that. Ordinary certificate leases wait while the software handoff is active.

## Refusals and precedence

HTTP checks happen in this order once a TLS connection has reached the handler. A TLS handshake failure is not an HTTP answer.

| Check | Status | Meaning |
| --- | ---: | --- |
| Route | 404 | The path is not an exact worker route. |
| Method | 405 | This is not POST; `Allow: POST`. |
| Listener host | 421 | This listener does not serve the HTTP host name. |
| Protocol version | 426 | The version header is missing or unsupported. |
| Source rate limit | 429 | Retry no sooner than `Retry-After` whole seconds. |
| Body size | 413 | The request body exceeds the route limit. |
| Media type | 415 | The body isn't `application/json`. |
| Client identity | 401 | A required leaf is absent, untrusted, expired, revoked or does not match the recorded key/serial. A valid but suspended leaf is the exception below. |
| Restore quarantine | 409 | An administrator has not acknowledged the restore. |
| Body form | 400 | Invalid JSON or fields, or a query string. |
| Request | 403 / 409 | Source is not approved, or the request doesn't match current state (e.g. stale lease, used artifact, conflicting report or duplicate enrollment). |

A leaf from the wrong enrolled address or a source no longer allowed receives `403` after quarantine and body-form checks. An invalid bootstrap code or claim receipt receives `401` after body checks. A suspended host with an otherwise valid leaf and source receives `409` on `/poll`, and fixed `401` (`worker authentication required`) on `/artifact`, `/report` and `/renew`; suspension cannot authorize any operation. `/poll` `409` means idle: keep the normal idle rhythm and log only once per state change. A revoked delivery approval returns idle `204`, records the host as seen, and parks the operation with its approval cause; it is not a host authentication failure.

Error bodies are `{"error":"<fixed message>"}`; do not depend on the text for branching. A transient server failure may be `503`. A network error is not an HTTP refusal. After a previously working identity receives `401`, keep the key, leaf and journal, retry only every five minutes and log one line directing the operator to review and reinstate the host in the console (if it expired, re-enrollment and confirmation are necessary).

| Cadence | Value |
| --- | --- |
| Idle poll | 30 seconds plus up to 5 seconds random extra wait; the server does not hold polls open |
| After reporting an operation | Poll again immediately |
| Network error or `5xx` | Jittered increasing wait from 2 to 30 seconds; never repeat an artifact fetch |
| Pending claim | 15 seconds |
| Renewal attempt | At most once per hour until successful |
| Bootstrap source bucket | 6 requests initially, one token every 10 seconds per direct source IP, shared by `/enrol` and `/claim` |
| Authenticated-route source bucket | 120 requests initially, one token every 500 milliseconds (IPv6 grouped by /64); successful requests and suspended `409` polls refund the token |
| Silent alert | 5 minutes after last poll (or host creation before the first poll) |

Worker buckets do not share any state with the console's rate limits. When the leaf expires, a silent alert tells the operator to enroll and confirm again; affected deliveries park with `host_identity_expired`, not a terminal failure. After confirmation, review and retry parked work, with a fresh matching production approval when required.

## Bootstrap, identity and renewal

The installer needs the assigned lower-case DNS hostname, trusted root and either a code or an explicit adoption request. A one-use code fixes the name and source IP. A reusable code fixes the environment. With `adoption: true`, omit `code` and the server derives the environment from the direct address. All three paths require a separate administrator decision before issuing an identity. DNS names use 1–253 ASCII characters with labels of 1–63 letters, digits or hyphens; no leading/trailing label hyphen, wildcard or trailing dot. Generate a new machine-local, non-exportable key for initial enrollment. Use RSA 2048–4096 bits with exponent 65537, or ECDSA P-256/P-384, with SHA-256 or stronger for the CSR signature. `csr` and `certificate` are standard RFC 4648 §4 base64 with canonical padding when needed, no line breaks, of DER PKCS#10 and DER leaf respectively. CSR DER is at most 8192 bytes. The code, worker-generated receipt, PFX password and artifact token each encode 32 random bytes as 43 canonical unpadded base64url characters.

| Identity response | Fields |
| --- | --- |
| Pending | `{"id":"…","state":"pending"}` |
| Active | `{"id":"…","state":"active","certificate":"…","not_after":"…"}` |

| Identity timer | Value |
| --- | --- |
| One-use code lifetime | 600 seconds |
| Bulk code lifetime | Until the optional `expiresAt` instant or explicit revocation. A restore revokes every code. |
| Claim/confirmation window | 86400 seconds from enrollment; authenticated poll, actual renewal, rejection, revocation or restore can invalidate the receipt earlier |
| Leaf validity | 2592000 seconds from issuance, capped at CA expiry |
| Issuance backdating | 300 seconds; keep system clocks within five minutes |
| Renewal window | Strictly less than 1728000 seconds remaining |

Save the receipt in protected bootstrap state before sending `/enrol`. If the response is lost, try `/claim` with the same receipt rather than spend another code. The signing request proves possession; only its public key enters the leaf. An administrator independently compares hostname, source address and lower-case hex SHA-256 of the DER SubjectPublicKeyInfo. Use a platform/library SPKI export or a validated read of the SPKI from the CSR. The leaf's CN is the assigned host ID, it has no SAN, and it is `clientAuth` only with digital-signature key usage. Attach it to the existing machine key. Verify key match, issuer, client-only use, validity and assigned host ID before saving a claimed or renewed leaf.

Renew using the same key. Early renewal or a retry on the previous leaf returns the current leaf rather than creating another. Persist the verified new leaf before discarding the old one; the previous serial works until its own expiry or until it is no longer one of the two recorded serials. The renewal window gives up to 20 days without operator action, bounded by the actual remaining validity at the start of an outage. After expiry, enroll and confirm again. Re-enrolling the same name and key in the same environment reattaches the profile after confirmation; changing the key creates a different device and requires reviewed pairings. A stolen key and matching valid leaf can keep renewing indefinitely until revocation, but only from the recorded source address while it remains allowed. The console reports the last actual renewal, not an early or replayed renewal response.

## Leases, operations and results

Lease JSON: `{"id":"…","lease":"…","lease_seconds":120,"operation":{…}}`. The lease response is at most 32768 bytes. At most one lease is live per host. An offer becomes a lease once; `/poll` never resends it. Compute a conservative deadline using elapsed time from the start of the poll, subtracting transit and leaving a safety margin. If a platform call cannot be interrupted and overruns, let it finish before polling again. On timeout without an accepted report the outcome is unknown; the server reads back before repeating a mutation.

Journal by operation ID on the machine with restricted ACLs. Keep only operation ID, kind, lease, write progress and sanitized report data; record intent before acting and the sanitized response before reporting. Within the lease retry the identical `/report` body, not the write. When unable to complete use `"status":"failed","result":{}`, or, if the poll response advertised the `failure-reason` feature, the failed result below. An accepted failed write report is potentially partial. An accepted report is deduplicated by lease, status and normalized result; a stale/unaccepted lease or conflicting duplicate is refused. No worker result can mark a deployment verified: a server-side TLS probe of the serving endpoint is required.

A server that advertises `Vernimp-Worker-Features: failure-reason` accepts a failed `result` of `{"reason":"<code>","also":["<code>"],"held":true}`. The codes are the agent's event names (listed below). A code the server does not know is stored as `unknown` and what was sent is not kept. `reason` may be absent, and then so are the other fields; `also` has at most three further codes; `held` is allowed only on a `bind` of an `iis` binding and says that the host refuses further IIS writes to that address and port until its administrator releases them there. No operation or request from the server releases a hold. An agent sends `{}` to a server that does not advertise the feature. The report's `status` stays `failed`; no free text is carried.

A server that also advertises `failure-detail` accepts `detail` beside `reason`: what the agent's log line carries for that code. It is kept only if it matches the code's pattern, and dropped otherwise:

| Code | `detail` |
| --- | --- |
| `binding_http_sys_foreign_owner`, `binding_http_sys_absent_sni`, `binding_http_sys_sni_shadows` | `host:port`, lower case |
| `binding_http_sys_other_changed`, `binding_http_sys_other_unverified` | `0.0.0.0:port` and/or `[::]:port`, joined with `+` |
| `binding_iis_write_held` | `*:port`, `v4:port` or `[v6]:port` |
| `binding_iis_tls_flags_unsupported` | `disable_*` names joined with `+` |
| `binding_failed`, `pfx_failed`, `operation_failed` | A platform exception type in a `System.` or `Microsoft.` namespace. The name ends in `Exception` and the part between the namespace prefix and `Exception` allows up to 170 ASCII letters, digits, underscores, dots or plus signs. |

The other [operation reason codes](agents/README.md) carry no detail. A report never contains an exception message.

The server reads back failed writes before settling them. A named reason can become the delivery cause directly or appear with its guidance under `worker_refused_by_host`. The catch-alls and other failures retain `worker_import_not_completed` or `worker_bind_not_completed` and carry any validated host reason and detail.

When a `bind` was reported `failed` and the read-back shows the requested certificate selected, the write happened and the host did not accept it: the server records the binding as written but not delivered, parks the delivery as `needs_attention` (`worker_bind_written_with_side_effect`) and opens an alert. The same holds for restoring the previous certificate. If the selection is right but no report of the bind ever arrived, or the failed report belongs to an earlier attempt, the server sends the `bind` again instead of accepting the read-back: it writes nothing when the certificate is already selected, and a host with a hold refuses it.

All certificate fingerprints below are 64 lower-case hex characters: SHA-256 of DER leaf bytes, not Windows' SHA-1 thumbprint. Resolve a platform-required SHA-1 thumbprint locally from the matching certificate object. `previous` and the fingerprints in binding results allow `""` for an unbound selection.

| `operation.kind` | Other operation fields | `result` when `ok` |
| --- | --- | --- |
| `inventory` | Optional `fingerprint`, optional `bindings` array of at most 32 distinct selectors | `{"certificates":[{"fingerprint":"…","not_after":"…"}],"bindings":[{"binding":{…},"fingerprint":"…"}]}` |
| `import_pfx` | `fingerprint`, `password`, `artifact_token` | `{}` |
| `bind` | `binding`, `fingerprint`, `previous` | `{}` |
| `read_binding` | `binding` | `{"fingerprint":"…"}` (optional `shared: true`, below) |
| `dns_challenge` | `dns` with `zone`, relative `name`, `value`, and `action` (`present` or `remove`) | `{}` |
| `remove_old` | Reserved names: `binding`, `fingerprint` (candidate), `current`, `previous` | Disabled: server never offers it; agent refuses it |

For `inventory`, use arrays even when empty, return each requested binding exactly once, and include at most 256 distinct certificates. If `fingerprint` is present, limit the certificate list to an installed matching leaf with its machine key and any certificates selected by the requested bindings. If absent, report installed certificates with matching machine keys and certificates selected by those bindings. Give nonzero expiry dates in years 1900–9999. The server uses its own version's expiry where known; a host-supplied fallback is identified as such if it bars a rollback. `inventory` and `read_binding` are read-only.

**Unpaired certificate usage.** Windows payload 1.1.24 and later checks for `binding-discovery` in the poll's `Vernimp-Worker-Features` response header. For inventory without a fingerprint or requested bindings, it then returns a separate `discovery` object alongside `certificates` and `bindings`. Other requests keep their existing shape and selection checks. A missing discovery object means no coverage report was supplied.

- `coverage` reports a status for each of `personal_store`, `iis`, `http_sys`, `rdgw`, `rdp_listener`, `winrm_https`, `sstp`, `ldaps` and `rds_role`. The accepted states are `read`, `absent`, `partial`, `truncated`, `unavailable` and `unsupported`. A bounded personal inventory keeps at most 256 entries and marks overflow as truncated. An unavailable service cannot turn into a successful empty result.
- `uses` is an array of at most 160 observations, capped by the agent at 72 per provider. Each carries a `provider`, a display-only `place` of at most 320 ASCII characters, the leaf's SHA-256 `fingerprint` or an empty string when unresolved or default, and optionally `shared: true` when two service selectors share a listener. Labels outside the accepted alphabet cause partial coverage. Provider error text and native configuration objects stay local.
- A discovered use never adds a managed binding. No discovered label is an operation selector, hostname for a server probe or basis for removing a certificate. Only the server's own verified TLS observation establishes what a client receives. See [Windows discovery coverage](agents/README.md).

**Extended discovery.** With both `binding-discovery` and `extended-discovery` in the poll response, Windows payload 1.1.25 adds `exchange`, `adfs` and `tomcat` to the coverage map. Older responses retain the original nine provider keys. An agent collecting only Tomcat may send `coverage` with the single key `tomcat`. The server accepts at most 64 Tomcat rows with labels beginning with `Tomcat ` and no sharing assertion. Tomcat is a locally produced snapshot. The agent accepts neither a path nor a command from a lease.

Windows payload 1.1.26 also reports AD FS identity fingerprints separately from TLS bindings and reads optional Exchange and RDS role snapshots under the existing `exchange` and `rds_role` keys. These use the existing observation limits and require no new worker operations. The two fixed local files include `computer`, `captured` (UTC), `coverage` and `uses`. Only the latter two enter the host observations. Each file is a regular single-link file in protected state, limited to 64 KiB and 64 rows. Both file age and capture age must be under 24 hours and nonnegative. Collector labels start with `Exchange ` or `RDS `. A mismatch, invalid row or expired report invalidates that entire snapshot. Independent IIS evidence remains available during an Exchange snapshot failure. See [Collect assignments](agents/README.md).

The worker advertises `Vernimp-Worker-DNS: 1` on each poll that supports `dns_challenge`. A DNS lease names a single TXT value at an owner beginning with the exact label `_acme-challenge`. It includes no server address, artifact token, or credentials. The server checks the issuance journal, approval, and current profile assignment before offering and leasing the operation. The host checks its local allowlist before reading and writing, then reads back the intended change before reporting success. Both console and local worker mode must allow writes.

For `import_pfx`, look for the specified fingerprint with its private key in `LocalMachine\My` and in the agent's own protected import list. Only if both match, report `ok` without fetching or writing. A leaf that is present with a private key the agent did not deliver is not fetched and not imported: report `failed` with `{}` and do not change the key. A leaf that is present without a private key, or not installed, is fetched and imported. The import step itself checks again, after the download and immediately before it links a key, that any existing key for that leaf is the agent's own delivered one; otherwise it reports `failed` with `{}` and changes nothing. The agent may also refuse to fetch again for its own delivered leaf when its key no longer signs, if RDP-Tcp or RD Gateway selects that leaf or the selection cannot be read. Otherwise send the lease's `artifact_token` as `/artifact` `token` and read the response as binary. The server checks host, mode, lease, attempt, current delivery and approval and spends the token before sending any byte. If the response is lost or the fetch fails, do not fetch again: report `failed` with `{}`. The server uses `inventory` to determine whether the leaf and key are present before another attempt; a new attempt has a new token and password.

Import directly from bytes using `X509Certificate2` or `X509Certificate2Collection` with `MachineKeySet | PersistKeySet`, without `Exportable`. Verify the leaf fingerprint and private-key association, install the leaf in `LocalMachine\My` and preserve issuing intermediates in `LocalMachine\CA`. The password and artifact use the same mutually authenticated TLS channel to the installation root: the password is for the file format, not a second factor. On the server the token is stored only as a digest and the password is sealed in the vault until fetch, report, invalidation or lease expiry cleanup, whichever comes first. Raw PFX is built in memory when served; response buffers are cleared where possible.

Every new enrollment starts in server mode `inspect`. The server in that mode offers only `inventory` and `read_binding`, never issues an artifact token, and refuses artifact fetches and write reports with `409` even for earlier leases. Switching to `inspect` invalidates open write offers and leases and erases their credentials. A write already received may still complete; the server waits out the original lease before leasing more work and reads back before repeating the write. A standalone host inspection works in either mode and uses the same `inventory` (no fingerprint or selectors) followed by one `read_binding` per distinct configured selector. No new worker request or lease kind is required.

Independently, an agent can run in local read-only mode. It performs only `inventory` and `read_binding`; report `failed` with `{}` for a leased `import_pfx` or `bind`. Only an administrator on the host can change this mode. After a failed bind report, the server reads back and parks if the requested selection is not in place. After a failed import report, the server reads back and permits at most one fresh import in the same operator attempt if the certificate is absent. The server does not infer a specific reason from an empty report.

## Bindings

The Linux agent uses the same worker protocol and operations. Its poll adds a `linux` object with `arch` (`amd64` or `arm64`), sorted `paths` and `units` arrays, and the optional `direct_paths` subset that excludes subdirectories. The server records the scope on an authenticated poll and selects the corresponding installed agent binary. The host enforces the scope when reading and writing files or activating services.

Successful polls can return `Vernimp-Linux-Removed-Receipts` to enable pruning. On subsequent polls, a Linux agent can submit up to 16 local `linux_receipt_keys`, each a SHA-256 of a canonical binding selector. The response lists only submitted keys whose bindings are absent from this host's connection, or a dash if there are no removals. The server audits each instruction and the agent keeps a receipt if the certificate is still selected or its local selection is uncertain. A poll can also report `linux_receipt_quarantined` to open a host alert when an unrelated receipt is unreadable.

The Linux selectors are `pem_files`, `pkcs12_file`, `pkcs12_unit`, `nginx`, `apache`, `haproxy`, `generic_unit` and `openclaw_gateway`. PEM outputs use the `certificate`, `chain`, `fullchain`, `key` and `combined` field prefixes. PKCS#12 uses the `pkcs12` prefix and `password_secret_id`. Each file can specify `_path`, `_uid`, `_gid` and `_mode`. Service profiles also name a `unit`. The host supplies the test and activation policy. The optional `pkcs12_units` and `openclaw_units` lists are disjoint subsets of `units`. An absent list grants no units for that profile. OpenClaw requires `fullchain_path` and `key_path`. The agent checks the pair internally and either lets the gateway watch its files or runs a locally approved restart. The server cannot supply a command. See [Linux agent bindings](agents/README.md) for accepted values. The `import_pfx` artifact is decoded into the Linux agent's protected import cache. Linux `bind` checks the current file set, journals replacements and tests configuration before activation. `inventory` may include up to four paths per reported leaf. The poll response may include `binding_passwords`, a map from host-scoped password reference to cleartext only in the authenticated lease response. These values never appear in the stored operation or ordinary API response.

A binding is `{"kind":"…","params":{…}}`. `bind` only changes the certificate selection of an existing object. Before touching Windows, allow only a leaf the agent imported itself, currently valid, not a CA and with server-authentication usage (a leaf without an Extended Key Usage extension counts as allowed for server authentication; one with the extension must list serverAuth), or the leaf recorded as the prior selection of this same binding immediately before its last successful bind. The wanted leaf must have its machine private key. Check the current selection against `previous` before writing. If an allowed leaf is already selected, succeed without changing it. A leaf the agent itself last wrote to this binding and that is still selected there counts as allowed, so a repeated rollback whose target is already in place succeeds without a write. If neither the wanted nor the expected previous selection is present, report `failed` without writing. An empty desired `fingerprint` is reserved for rollback to a previously unbound selection; it clears only the selection, never removes the binding or certificate. For the Windows IIS agent, clearing requires its protected record of creating the matching IPv4 wildcard registration for this binding. If the platform cannot make that change safely, report `failed`.

| Kind | Exact `params` | Authorized change |
| --- | --- | --- |
| `iis` | `{"site":"Default Web Site","ip":"*","port":"443","hostname":"www.example.test"}` | Change the HTTP.sys certificate registration for the existing HTTPS binding identified by all four keys. Confirm the selection at both the exact IIS binding and its target HTTP.sys registration before reporting success. If no exact binding exists, fail. Preserve SNI flags and all other attributes and bindings; a hostname does not authorize changing SNI. A binding with any IIS TLS flag (Disable HTTP/2, OCSP stapling, QUIC, TLS 1.3 over TCP or legacy TLS) is not supported yet and is refused, for reads too. Refuse a bind when the selector resolves to an HTTP.sys `ip:port` certificate (no SNI) shared by another HTTPS binding. Every binding resolving to that same `ip:port` selection shares it, whether or not it names a hostname. Before a non-SNI write, read the HTTP.sys SSL entry for that `ip:port` (for `*`: `0.0.0.0`, and `::` if present) and fail unless every entry that exists is owned by IIS (its application ID is the one IIS registers, `{4dc3e181-e14b-4a21-b022-59fc669b0914}`), or when the entry cannot be read. A first write may create only the IPv4 wildcard registration for `*` or `0.0.0.0`. Update a present IPv6 wildcard only as part of a pair with the same prior selection. An absent specific-IP registration is refused because the new entry would take precedence over other users' wildcard and hostname entries. IIS exposes the HTTP.sys selection through its own binding properties. Both read-backs must agree with the requested selection. Before an SNI write, read the `hostname:port` entry and the `0.0.0.0` and `::` entries of that port; fail when the `hostname:port` entry is not owned by IIS, is absent, or cannot be read, and when a wildcard entry is owned by another application (clients sending the name would get the `hostname:port` entry instead; a specific `ip:port` entry has precedence over it and need not be read). When RD Gateway is installed but does not report itself configured, fail writes on 443 and on any port its configuration names, and every write if those ports cannot be read. When RD Gateway is configured on the host, fail every write, SNI or not and whatever the IP, on any of the gateway's configured HTTPS ports; read those ports from the gateway configuration and fail if they cannot be read. The gateway's certificate is changed only through the `rdgw` binding. Refuse an SNI write when another SNI binding has the same hostname and port (HTTP.sys keeps one `hostname:port` entry). After an SNI write, read the `0.0.0.0` and `::` entries again; when one changed or cannot be read back, report `failed` without undoing the write. |
| `rdgw` | `{}` | Select the certificate on the local Remote Desktop Gateway through its documented management interface. Its certificate serves everything on that listener, including RD Web Access. Whether new connections see it without a restart is unverified. If read-back shows the new selection but the server's probe still sees the old certificate, the delivery stays bound, not verified; a gateway service restart in a maintenance window may be needed. |
| `rdp_listener` | `{}` | Set `Win32_TSGeneralSetting.SSLCertificateSHA1Hash` for `RDP-Tcp` through its documented interface. If the listener's service account cannot read the chosen key, give that account read access to that key only. |
| `ldaps` | `{"dc_fqdn":"dc01.lab.example"}` | Rotate the selection in local `NTDS\My` and refresh `renewServerCertificate` over Kerberos LDAP. A recorded transition can report the configured context while port 636 is unavailable or still serving the previous leaf. The server probes the DC FQDN on 636 independently. |
| `winrm_https` | `{"address":"*"}` or `{"address":"IP:192.0.2.4"}` | Address and `HTTPS` identify an existing WinRM listener. The worker checks for shared HTTP.sys registrations at the listener’s port before changing `CertificateThumbprint`. IP selectors use canonical IPv4 or IPv6 with the exact `IP:` prefix. |
| `sstp` | `{}` or `{"option.sstp_owner":"SSTP only"}` or `{"option.sstp_owner":"IIS wildcard"}` | Rotate the active local RRAS SSTP certificate for existing wildcard registrations on 443. The optional IIS choice permits a single, matching IIS wildcard. The worker requires matching RRAS SHA-256 and HTTP.sys SHA-1 selections and checks registration owners and policy. |
| `rds_role` | `{"role":"RDRedirector"}`, `{"role":"RDWebAccess"}` or `{"role":"RDPublishing"}` | Rotate one certificate role in a deployment confined to the enrolled local broker, using `Get-RDCertificate` and `Set-RDCertificate -Thumbprint`. |

For these four kinds the worker checks locally recorded consent and journals the binding selector and both SHA-256 leaf fingerprints before the write. SSTP and RD Web Access also record a digest of the expected HTTP.sys registrations. The worker records the intent, reconciliation, and any LDAPS recovery in `role-bindings.jsonl`. A lost or failed response leaves the intent available. The next read checks the relevant selections and registration scope. A matching read-back closes the intent and records the original previous fingerprint for rollback. Trust and server verification come from the server’s own TLS probe.

For LDAPS, a bind for a different pair can close an older intent after a strict read confirms a single NTDS Personal entry and the same leaf served on port 636. The role journal records `bind_observed`, the observed SHA-256 fingerprint, and the reason `store_and_ldaps_agree`. A rollback of the last recorded forward delivery can proceed if the observed leaf matches that delivery. Other writes must meet the forward-delivery checks.

IIS `site` matches `^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$` and preserves case. `ip` is `*` or a canonical unscoped IPv4/IPv6 address (no brackets or mapped IPv4). `port` is a canonical decimal string from `1` to `65535`. `hostname` is empty for an unnamed binding or a canonical lower-case DNS name. No CCS flags or other options are sent.

A server supporting sharing evidence advertises `Vernimp-Worker-Features: shared-binding`. When the poll response advertises `shared-binding` as a comma-separated feature token, include the optional JSON boolean `shared: true` in an `inventory` result entry in `bindings`, or at the top level of a `read_binding` result, if that IIS selector shares its non-SNI HTTP.sys certificate. Omit the field otherwise. A v1 server without that advertisement may reject the field; an older agent's report without it remains valid and does not prove that the selection is unshared. The server refuses to plan or offer a bind when the host reports sharing. The agent must still check immediately before writing and refuse shared writes, whether or not the server advertises the extension.

## Restore and administration

A restore suspends every active host in the backup, expires pending registrations and outstanding bootstrap codes, invalidates outstanding offers and leases, revokes approvals, and pauses consumers. The backup cannot know which workers were revoked or renewed after it was taken. Do not reinstate a revoked or suspect host from an old snapshot. Reinstatement only helps if the worker still presents a serial the backup recognizes and its leaf is unexpired. The agent discards the old leaf after renewal. If it renewed after the backup and the serial is not recognized, review the identity, revoke the stale host and enroll and confirm again; do not try to recover an old leaf. Quarantine must be acknowledged separately before reinstatement and delivery work. Reinstatement alone never resumes consumers or reuses old leases.

| Console route | Purpose |
| --- | --- |
| `POST /api/v1/hosts/enrolments` | Administrator supplies `hostname`, `address` (direct source IP), and `environment`. The address must be in that environment's device network. |
| `GET, POST /api/v1/hosts/enrollment-codes` | Administrators list metadata or create a reusable code with `name`, `environment` and an optional future `expiresAt`. Only the creation response includes `code`. |
| `DELETE /api/v1/hosts/enrollment-codes/{id}` | Administrators revoke the code and reject requests still pending under it. Confirmed hosts retain their identities. |
| `GET /api/v1/hosts` | Lists identity and connection details, `state` (`pending`, `active`, `suspended`, `revoked`), optional `state_reason`, `last_seen`, and `last_renewed` when known. |
| `POST /api/v1/hosts/{id}/confirm` | Administrator supplies the exact reviewed `fingerprint` to activate a pending host. For adoption, also send the reviewed `environment` from this host. |
| `POST /api/v1/hosts/{id}/reinstate` | Administrator supplies the exact reviewed `fingerprint` for a suspended host with an unexpired recorded leaf. Returns it active with the same key, leaf and profile; the first authenticated poll clears the profile's restore contact marker. |
| `POST /api/v1/hosts/{id}/reject` | Reject a pending host; no body required. |
| `POST /api/v1/hosts/{id}/revoke` | Revoke an active or suspended host; no body required. Current and previous serials and active leases stop working on the next request. |
| `GET /api/v1/hosts/{id}` and `GET /api/v1/hosts/{id}/inventory` | Read the server mode and stored observations; they are not wire verification. |
| `POST /api/v1/hosts/{id}/inspect` | Operator queues a standalone `inspect_host` job. |
| `POST /api/v1/hosts/{id}/mode` | Operator may set `inspect`; only an administrator may set `deliver`. To enable delivery for a production host or a host serving any production consumer, a single-use `enable_worker_delivery` approval must name that `worker_host` ID. |

Console writes require a session with the stated role and CSRF; enrollment, confirmation, reinstatement, rejection and revocation require an administrator. For a production host, confirmation and reinstatement each consume a single-use `confirm_worker` approval naming that `worker_host` ID. Pairing must name the certificate, consumer, worker host, and exact binding place. Use the connection profile from confirmation rather than creating a generic one. Pull targets do not support import-only or synchronous live preview. Revocation closes open worker alerts and parks affected work; read back before attempting any previously leased write again.

## What the agent must never do

- Never write PFX bytes, PFX password or artifact token to a file (even temporarily), journal, log, event log, error, command line or environment variable. Never persist a raw poll answer. Clear those buffers as far as the runtime allows; do not use an import cmdlet or utility that needs a PFX file path.
- Never expose bootstrap codes or receipts in URLs, commands or logs, or persist them outside protected bootstrap state. Never send console cookies, API tokens, forwarded client certificates or forwarded source addresses.
- Never fall back to HTTP, redirects, machine trust, a managed server certificate, a bare leaf pin, or an unlisted protocol version. Intermediaries must not record sensitive requests or responses.
- Never interpolate wire fields into shell commands. Never send exception text, native command output or local paths in a report.
- Never run concurrent operations, repeat a mutation just because a reply was lost, execute an expired or replayed lease, or fetch the same artifact twice.
- Never create, delete or reshape a binding, remove an old certificate, restart a service or listener, or run `iisreset`. The gateway maintenance decision is the operator's, not the agent's.
- Never delete or silently change its identity key, leaf, journal, or installed certificates on an authentication refusal or restore signal.
