# DNS providers for DNS-01

VERNIMP proves domain names to a CA with a temporary TXT record. This page lists the DNS services it can write that record to, the access each one needs and how far each one has been tested. To set one up, open **Settings → DNS providers → Add a DNS provider** or **Settings → Setup guide → Domain proof**. The provider field is a searchable list with the most used services first.

If your service is not listed, use one of these:

- **DNS dynamic update (RFC 2136, TSIG)**, if the DNS server accepts signed updates. BIND, Knot DNS, PowerDNS and many DNS management appliances do.
- **acme-dns**, if you can create one permanent CNAME but have no API. See [acme-dns, for DNS without an API](issuers/README.md#acme-dns-for-dns-without-an-api).
- **HTTPS webhook (your own endpoint)**, if you can run a small HTTPS endpoint. See [DNS-01 webhook](DNS-WEBHOOK.md).

If you cannot change DNS at all, VERNIMP can answer the CA itself. See [Validate names without DNS](RUNBOOK.md#validate-names-without-dns-http-01-and-tls-alpn-01). Wildcards need a DNS provider.

If the credential should stay in OpenBao or HashiCorp Vault, see [Keep credentials in a secret store](RUNBOOK.md#keep-credentials-in-a-secret-store).

## What VERNIMP does with your zone

- It writes only TXT records at `_acme-challenge` names inside the zones of the DNS provider profile.
- It reads the name before and after each change. Other TXT values at the same name stay. After a lost answer it reads the name again. A later attempt can add a duplicate if the listing is still out of date.
- After validation it removes TXT records with exactly the challenge name and value, including any identical copies. acme-dns cannot delete values.
- It uses the closest zone the credential can see, so a sub-domain that is a zone of its own works. Give the credential access to such a zone as well. A service that lists only the zones of the credential does not show VERNIMP that it is missing, and the record then goes to the zone above. If `_acme-challenge` itself is delegated with NS records, use a CNAME instead.
- It follows a CNAME at `_acme-challenge` when the server has a DNS resolver. Create the profile for the zone the CNAME points to.
- When a service limits requests, VERNIMP waits and continues later.
- The zone needs at least two labels, such as `example.com`.

Use a dedicated validation zone where you can, and limit the credential to it. Many services cannot limit a credential to one zone or to TXT records. For those, delegate `_acme-challenge` with a CNAME to a zone in a separate account.

## Test status

| Status | Meaning |
|---|---|
| Real service | Certificates were issued through the real service. |
| Lab | Certificates were issued and renewed through a real server in a lab. |
| Simulated | Automated tests ran against a local stand-in built from the provider's documentation. No use with a real account is recorded. |

Run **Test…** with your own account before you depend on a provider marked **Simulated**. A production profile needs an approval for the test.

## Most used

| Provider | Credential and least access | Limits | Status |
|---|---|---|---|
| Cloudflare | API token with Zone:Read and DNS:Edit on the validation zones. | | Real service |
| Amazon Route 53 | Access key for one public hosted zone, limited to the challenge names. See the [runbook](RUNBOOK.md#amazon-route-53). | One zone per profile. Simple TXT records only. | Simulated |
| Azure DNS | Certificate, client secret or workload identity, with a role on the zone that can read the zone and read, write and delete TXT record sets. | One zone per profile. | Simulated |
| Google Cloud DNS | JSON key of a service account. Custom role with `dns.managedZones.list`, `dns.resourceRecordSets.list`, `.create`, `.update`, `.delete` and `dns.changes.create`. | Public zones only. | Simulated |
| Windows DNS Server | An enrolled VERNIMP Windows agent on the DNS server, with the zone in the agent's local list of allowed zones. | Test it by issuing a certificate. **Test…** is not available. | Simulated |
| DNS dynamic update (RFC 2136, TSIG) | TSIG key with updates limited to TXT at the exact `_acme-challenge` names. | See [servers you run yourself](#servers-you-run-yourself). | Lab (BIND, Knot DNS, PowerDNS) |
| Hetzner DNS | Read & Write token of the Cloud project that holds the zones. | The token covers the whole project. Tokens of the former DNS Console do not work. | Simulated |
| IONOS | API key as `prefix.secret`. | The key covers every zone of the contract. | Simulated |
| OVHcloud DNS | Application key, application secret and consumer key with GET, POST and DELETE on the records and POST on the refresh of the validation zones. | | Simulated |
| GoDaddy | Personal access token with the scopes `domains.domain:read` and `domains.dns:update`. | The older key and secret pair does not work. GoDaddy grants API access to some accounts only. Lowest TTL 600 seconds. | Simulated |

## All other providers

| Provider | Credential and least access | Limits | Status |
|---|---|---|---|
| acme-dns | The registration of each certificate name. | Values cannot be deleted. See [servers you run yourself](#servers-you-run-yourself). | Lab (acme-dns 2.0.2) |
| Akamai Edge DNS | API client with access to DNS zone record management only, limited to the group of the zone. | The whole value list is replaced. A value that another tool writes in the same moment can be lost. | Simulated |
| Alibaba Cloud DNS | Access key of a RAM user with `alidns:DescribeDomains` on all domains, and `alidns:DescribeSubDomainRecords`, `alidns:AddDomainRecord` and `alidns:DeleteDomainRecord` on the validation domain. | Lowest TTL 600 seconds. | Simulated |
| bunny.net DNS | Scoped key with `DnsZone.Update`. | | Simulated |
| ClouDNS | API sub-user with the validation zone delegated to it. Allow VERNIMP's public address. | | Simulated |
| deSEC | Token without management permissions, with token policies for TXT at the `_acme-challenge` names. | The whole value list is replaced. A value that another tool writes in the same moment can be lost. The zone's lowest TTL applies, often 3600 seconds. | Simulated |
| DigitalOcean DNS | Custom token with `domain:read` and `domain:update`. | | Simulated |
| DNSimple | Account ID and a token with zone access limited to the validation zones. | | Simulated |
| DNS Made Easy | [API key and secret key](https://api-docs.dnsmadeeasy.com/) of a separate account with only the validation domains. | 150 requests per key in five minutes. Keep the clock less than 30 seconds from UTC. Only domain records in the default location are changed. | Simulated |
| DNSPod (Tencent Cloud) | SecretId and SecretKey of a [CAM user](https://www.tencentcloud.com/document/product/598/57108) with `DescribeDomainList` and, on the validation domains, `DescribeRecordList`, `CreateRecord` and `DeleteRecord`. | International endpoint, default line only. Keep the clock within five minutes of UTC. The domain plan sets the record limit. | Simulated |
| Domeneshop | API token and secret. | The credential covers every domain of the account. | Simulated |
| easyDNS | User name, [user token and API key](https://kb.easydns.com/knowledge/lets-encrypt-dns-01-easydns/) of a separate user with only the validation domains. Request live API access. | Minimum TTL 300 seconds. The API must return a complete record array with start, count and total. Otherwise VERNIMP stops before writing. | Simulated |
| Gandi LiveDNS | Personal access token, limited to the validation domains, with the right to manage their technical configuration. | Older API keys do not work. Lowest TTL 300 seconds. With its last value the record set is deleted. A value that another tool adds in the same moment can be lost. | Simulated |
| Hostinger | API token of a separate user that manages the validation domains only. | The token has all rights of its user. | Simulated |
| HTTPS webhook (your own endpoint) | A signing secret of at least 32 characters. | See [servers you run yourself](#servers-you-run-yourself). | Simulated |
| IBM NS1 Connect | API key that may view and manage zones, limited to the validation zones. | The whole answer list is replaced. An answer that another tool writes in the same moment can be lost. | Simulated |
| Infoblox NIOS | Separate administrator with API access, read on the validation zones and write on their TXT records. | See [servers you run yourself](#servers-you-run-yourself). | Simulated |
| Infomaniak | API token with the scopes `dns:read` and `dns:write`. | The token covers every zone of the account. | Simulated |
| INWX | Separate user with the fewest roles that can manage nameserver records. | Accounts with two-factor sign-in do not work. | Simulated |
| Linode (Akamai Cloud) | Token with Domains set to Read/Write, from a restricted user with the validation domains only. | Lowest TTL 300 seconds. | Simulated |
| name.com | User name and API token. | The token covers every domain of the account. Lowest TTL 300 seconds. | Simulated |
| netcup | Customer number, API key and API password. | Needs the API key and API password of the customer control panel (CCP). Keys for the newer REST API do not work. The key covers every domain of the account. With DNSSEC a change takes a few minutes. | Simulated |
| Oracle Cloud DNS | API signing key of a user whose group may read `dns-zones` and use `dns-records` in the compartment of the zone. | Commercial regions only. Keys with a passphrase do not work. | Simulated |
| Porkbun | API key and secret with `read` and `dns`, limited to the validation domains. Turn on API access for each domain. | Lowest TTL 600 seconds. | Simulated |
| PowerDNS Authoritative Server | API key. Put a reverse proxy in front that allows GET and PATCH on the validation zones only and answers 404 for every other zone. With a 403, VERNIMP stops, because the name could belong to a zone it must not see. | PowerDNS 4.9.12, 5.0.2 or later. The key covers the whole server. See [servers you run yourself](#servers-you-run-yourself). | Simulated |
| Scaleway | API key of an IAM application with `DomainsDNSFullAccess` for the project of the zone. | | Simulated |
| Simply.com | API key. | The key covers every domain of the account. | Simulated |
| Technitium DNS Server | Token of a separate user with View, Modify and Delete on the validation zones. | Technitium 15 or later. See [servers you run yourself](#servers-you-run-yourself). | Simulated |
| TransIP | Login name and private key. Add VERNIMP's public address to the allowlist. | The key covers the whole account. | Simulated |
| Vultr DNS | API key of a service user that can list, read, create and delete DNS records. | | Simulated |

## Servers you run yourself

RFC 2136, acme-dns, Infoblox NIOS, PowerDNS, Technitium and the webhook connect to an address you enter. In staging and production, that address must be public. VERNIMP refuses private addresses there and accepts them in lab profiles only. For Windows DNS on an internal network, use the provider **Windows DNS Server**, which works through the agent on that server.

## Not covered

| Service | Reason | Use instead |
|---|---|---|
| Namecheap | The API can only replace all records of a domain at once, so a lost answer could damage the zone. | CNAME to a supported zone |
| Strato, world4you, easyname | No public DNS API was found. | CNAME to a supported zone |
| BlueCat, EfficientIP | The API documentation is not public. | RFC 2136 or webhook |
| ANEXIA | The API documentation needs a sign-in. | CNAME or webhook |
| AutoDNS (InterNetX) | The documentation does not state the form of record names in listings. | CNAME or webhook |
| all-inkl | The [KAS listing reference](https://kasapi.kasserver.com/documentation/reference/get_dns_settings) does not show the returned record fields or how it spells the owner name. | CNAME or webhook |
| Njalla | Not implemented. | CNAME or webhook |
