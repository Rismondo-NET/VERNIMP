package e2e_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"maps"
	"math/big"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/challtestsrv"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/cloudflare"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type walkIDs = func(column string) string

func walkAdapters(c *app.Config, o *app.Options) {
	c.WorkerListen = "127.0.0.1:0"
	o.Adapters, o.WorkerAdapter = adapters.NewRegistry(fortios.New(), hostagent.New()), hostagent.Type
	o.DNS = dnsprovider.NewRegistry(challtestsrv.Definition(), cloudflare.Definition("https://127.0.0.1:1"))
}

func walkObject(kv ...any) map[string]any {
	out := map[string]any{}
	for i := 0; i < len(kv); i += 2 {
		out[kv[i].(string)] = kv[i+1]
	}
	return out
}

var (
	walkKey = sync.OnceValue(func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		return key
	})
	walkCSR = sync.OnceValue(func() string {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "crossed.example.test"}, DNSNames: []string{"crossed.example.test"}}, walkKey())
		if err != nil {
			panic(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	})
	walkRoot = sync.OnceValue(func() string { return walkCertificate(true) })
	walkLeaf = sync.OnceValue(func() string { return walkCertificate(false) })
)

func walkCertificate(ca bool) string {
	now := clock.Real().Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Crossed root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(5, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	made := root
	if !ca {
		made = &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"crossed.example.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 1, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	}
	der, err := x509.CreateCertificate(rand.Reader, made, root, walkKey().Public(), walkKey())
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func walkChange(id walkIDs) any {
	return walkObject("caProfileId", id("ca_profiles.id"), "dnsProfileIds", []string{id("dns_profiles.id")}, "names", []string{"crossed.example.test"}, "keyPolicy", "ecdsa-p256")
}

// walkStored is a credential in a secret store.
func walkStored(id walkIDs) any {
	return walkObject("fromStore", walkObject("storeId", id("secret_stores.id"), "mount", "secret", "path", "crossed", "fields", walkObject("credential", "token")))
}

// Requests that a generated body cannot get past the form checks.
var walkBodies = map[string][]func(walkIDs) any{
	"PUT /api/v1/ca-profiles/{id}/adcs/revocation-list":       {func(walkIDs) any { return walkObject("enabled", false) }},
	"POST /api/v1/ca-profiles/{id}/adcs/revocation-list/file": {func(walkIDs) any { return walkObject("full", "AAAA") }},
	"POST /api/v1/certificates/{id}/manual/requests/{requestId}": {func(id walkIDs) any {
		return walkObject("certificatePem", walkLeaf()+walkRoot(), "acknowledgeUntrusted", true)
	}},
	"POST /api/v1/blackouts": {func(id walkIDs) any {
		return walkBlackout("crossed", id("consumers.id"))
	}},
	"POST /api/v1/blackouts/preview": {func(id walkIDs) any {
		return walkBlackout("crossed", id("consumers.id"))
	}, func(id walkIDs) any {
		body := walkBlackout("crossed", id("consumers.id"))
		body["id"] = id("delivery_blackouts.blackout_id")
		return body
	}},
	"PUT /api/v1/blackouts/{id}": {func(id walkIDs) any {
		body := walkBlackout("crossed", id("consumers.id"))
		body["revision"] = 1
		return body
	}},
	"PUT /api/v1/secret-stores/{id}": {func(walkIDs) any {
		return walkObject("revision", 1, "name", "crossed", "address", "https://127.0.0.1:1", "roleId", "role", "ownPassword", adminPassword)
	}},
	"POST /api/v1/dns-profiles": {func(id walkIDs) any {
		stored := walkObject("storeId", id("secret_stores.id"), "mount", "secret", "path", "crossed", "fields", walkObject("api_token", "token"))
		return walkObject("name", "crossed", "provider", "cloudflare", "zones", []string{"crossed.example.test"}, "fromStore", stored)
	}},
	"PUT /api/v1/dns-profiles/{id}/credential":        {walkStored},
	"PUT /api/v1/connection-profiles/{id}/credential": {walkStored},
	"POST /api/v1/repairs": {func(id walkIDs) any {
		return walkObject("type", "connection_profile", "id", id("connection_profiles.id"), "kind", "credential", "items", []any{})
	}},
	"POST /api/v1/approvals/reauth": {func(id walkIDs) any {
		return walkObject("kind", "standing", "certificateId", id("certificates.id"), "bindingIds", []string{id("bindings.id")}, "actions", []string{"renew", "deploy"}, "reason", "crossed", "expiresInMinutes", 1000)
	}},
	"POST /api/v1/acme-profiles/{id}/cert-manager": {func(id walkIDs) any {
		return walkObject("namespace", "apps", "name", "crossed", "dnsName", "crossed.example.test", "keyType", "ecdsa-p256", "accountSecret", "account", "eabId", id("acmes_eab.id"), "eabSecret", "eab", "tlsSecret", "tls", "systemTrust", true, "ingress", walkObject("class", "nginx", "addresses", []string{"127.0.0.1"}))
	}},
	"POST /api/v1/hosts/{id}/windows-roles": {func(id walkIDs) any {
		return walkObject("roles", "ldaps", "previous", "", "report", "local:-")
	}},
	"PUT /api/v1/certificates-elsewhere": {func(id walkIDs) any {
		return walkObject("hostId", id("worker_hosts.id"), "covers", "computer", "value", "", "elsewhere", true)
	}},
	"PUT /api/v1/system-setups/{id}": {func(id walkIDs) any {
		return walkSetup(id("connection_profiles.id"), id("ca_profiles.id"), id("dns_profiles.id"), "crossed.example.test")
	}},
	"POST /api/v1/dns-profiles/{id}/replacement": {func(walkIDs) any {
		return walkObject("dnsProfileId", walkAbsent("dns_"), "reviewed", "crossed")
	}},
	"POST /api/v1/dns-plan": {func(id walkIDs) any {
		return walkObject("names", []string{"crossed.example.test"}, "dnsProfileIds", []string{id("dns_profiles.id")})
	}, func(id walkIDs) any {
		return walkObject("names", []string{"crossed.example.test"}, "acmePreauthorizedOnly", true, "caProfileId", id("ca_profiles.id"))
	}},
	"POST /api/v1/acme-profiles": {func(id walkIDs) any {
		return walkObject("name", "crossed", "caId", id("issuing_ca_profiles.ca_profile_id"), "identifiers", []string{"*.crossed.example.test"}, "validityDays", 30, "keyTypes", []string{"ecdsa-p256"}, "challenges", []string{"dns-01"}, "accountOrdersPerHour", 5, "profileOrdersPerHour", 5, "accountFailuresPerHour", 5, "profileFailuresPerHour", 5)
	}},
	"POST /api/v1/approvals": {func(id walkIDs) any {
		return walkObject("kind", "single_use", "action", "issue", "reason", "crossed", "password", adminPassword, "objects", []any{walkObject("type", "certificate", "id", id("certificates.id"))})
	}, func(id walkIDs) any {
		return walkObject("kind", "standing", "certificateId", id("certificates.id"), "bindingIds", []string{id("bindings.id")}, "actions", []string{"renew", "deploy"}, "reason", "crossed", "password", adminPassword, "expiresInMinutes", 1000)
	}, func(id walkIDs) any {
		return walkObject("kind", "single_use", "action", "delete_worker", "reason", "crossed", "password", adminPassword, "objects", []any{walkObject("type", "worker_host", "id", id("worker_hosts.id"))})
	}, func(id walkIDs) any {
		return walkObject("renewalJobId", id("jobs.id"), "kind", "single_use", "password", adminPassword)
	}},
	"POST /api/v1/approvals/preview": {func(id walkIDs) any { return walkObject("action", "issue", "certificateId", id("certificates.id")) },
		func(id walkIDs) any {
			return walkObject("action", "deploy", "consumerId", id("consumers.id"), "certificateId", id("certificates.id"), "versionId", id("versions.id"))
		},
		func(id walkIDs) any {
			return walkObject("action", "pair", "consumerId", id("consumers.id"), "certificateId", id("certificates.id"), "bindingKind", fortios.KindAdminServerCert)
		},
		func(id walkIDs) any {
			return walkObject("action", "confirm_worker", "workerHostId", id("worker_hosts.id"))
		},
		func(id walkIDs) any { return walkObject("action", "rollback", "deploymentId", id("deployments.id")) }},
	"POST /api/v1/ca-profiles/adcs": {func(id walkIDs) any {
		return walkObject("name", "crossed", "hostIds", []string{id("worker_hosts.id")}, "environment", "lab", "caConfig", `ca.example.test\Crossed`, "template", "WebServer", "allowedNames", []string{}, "allowedSuffixes", []string{"example.test"}, "issuerRootsPem", walkRoot(), "renewalDays", 10)
	}},

	"PUT /api/v1/ca-profiles/{id}/adcs": {func(id walkIDs) any {
		return walkObject("name", "crossed", "hostIds", []string{id("worker_hosts.id")}, "environment", "lab", "caConfig", `ca.example.test\Crossed`, "template", "WebServer", "allowedNames", []string{}, "allowedSuffixes", []string{"example.test"}, "issuerRootsPem", walkRoot(), "renewalDays", 10)
	}},

	"POST /api/v1/certificates": {func(id walkIDs) any {
		return walkObject("name", "crossed", "names", []string{"crossed.example.test"}, "caProfileId", id("ca_profiles.id"), "dnsProfileId", id("dns_profiles.id"), "environment", "lab", "keyPolicy", "ecdsa-p256")
	}},
	"POST /api/v1/certificates/manual": {func(id walkIDs) any {
		return walkObject("name", "crossed", "names", []string{"crossed.example.test"}, "keyPolicy", "ecdsa-p256", "environment", "lab", "endpointId", id("monitored_endpoints.id"))
	}},
	"POST /api/v1/certificates/{id}/change/review": {func(id walkIDs) any { return walkChange(id) }},
	"POST /api/v1/certificates/{id}/change": {func(id walkIDs) any {
		return walkObject("review", strings.Repeat("ab", 32), "change", walkChange(id), "ownPassword", adminPassword)
	}},
	"POST /api/v1/certificates/{id}/change/reauth": {func(id walkIDs) any {
		return walkObject("review", strings.Repeat("ab", 32), "change", walkChange(id))
	}},

	"POST /api/v1/connection-profiles": {func(id walkIDs) any {
		return walkObject("name", "crossed", "adapter", hostagent.Type, "host", id("worker_hosts.id"), "environment", "lab", "config", walkObject("host_id", id("worker_hosts.id")))
	}},
	"POST /api/v1/customer-reports": {func(id walkIDs) any {
		return walkObject("customer", "crossed", "scope", "team", "teamId", id("teams.id"), "language", "en", "timeZone", "UTC", "delivery", walkObject("frequency", "monthly", "day", 1, "channelId", id("notification_channels.id"), "recipients", []string{"someone@example.test"}))
	}, func(id walkIDs) any {
		return walkObject("customer", "crossed", "scope", "all", "language", "en", "timeZone", "UTC", "delivery", walkObject("frequency", "monthly", "day", 1, "channelId", id("notification_channels.id"), "recipients", []string{"someone@example.test"}))
	}},
	"PUT /api/v1/customer-reports/{id}": {func(id walkIDs) any {
		return walkObject("revision", 1, "customer", "crossed", "scope", "team", "teamId", id("teams.id"), "language", "en", "timeZone", "UTC")
	}, func(id walkIDs) any {
		return walkObject("revision", 1, "customer", "crossed", "scope", "all", "language", "en", "timeZone", "UTC", "delivery", walkObject("frequency", "monthly", "day", 1, "channelId", id("notification_channels.id"), "recipients", []string{"someone@example.test"}))
	}},
	"DELETE /api/v1/customer-reports/{id}": {func(walkIDs) any { return walkObject("revision", 1) }},
	"POST /api/v1/customer-reports/{id}/note": {func(id walkIDs) any {
		return walkObject("revision", 1, "period", "2026-01", "cause", "crossed", "message", "crossed", "covers", []string{}, "labels", walkObject(id("certificates.id"), "crossed"))
	}},
	"POST /api/v1/customer-reports/{id}/send": {func(id walkIDs) any {
		return walkObject("revision", 1, "period", "2026-01", "channelId", id("notification_channels.id"), "recipients", []string{"someone@example.test"}, "test", true)
	}, func(id walkIDs) any {
		return walkObject("revision", 1, "period", "2026-01", "channelId", id("notification_channels.id"), "recipients", []string{"someone@example.test"}, "keep", true, "lastSend", walkObject("id", id("customer_report_sends.id"), "state", "sent"))
	}},
	"POST /api/v1/overview-mail/send": {func(id walkIDs) any {
		return walkObject("channel_id", id("notification_channels.id"), "to", "someone@example.test")
	}, func(id walkIDs) any {
		return walkObject("rule_id", id("notification_rules.id"), "channel_id", id("notification_channels.id"), "to", "someone@example.test")
	}},
	"POST /api/v1/discovery/ct-watches": {func(id walkIDs) any {
		return walkObject("sourceId", id("discovery_sources.id"), "domain", "crossed.example.test", "paused", true)
	}},
	"PUT /api/v1/discovery/monitored-endpoints/{id}": {func(id walkIDs) any {
		return walkObject("name", "crossed", "address", "127.0.0.1:9", "protocol", "tls", "paused", true)
	}},
	"PUT /api/v1/discovery/scan-jobs/{id}": {func(id walkIDs) any {
		return walkObject("name", "crossed", "targets", []string{"127.0.0.1"}, "ports", []any{walkObject("port", 9, "protocol", "tls")}, "intervalSeconds", 0, "concurrency", 1, "ratePerSecond", 1, "paused", true)
	}},
	"PUT /api/v1/dns-profiles/{id}/zones": {func(id walkIDs) any {
		return walkObject("expectedZones", []string{"example.test"}, "zones", []string{"crossed.example.test"})
	}},

	"PUT /api/v1/notification-rules/{id}": {func(id walkIDs) any {
		return walkObject("name", "crossed", "events", []string{"failure"}, "certificate_ids", []string{id("certificates.id")}, "channel_ids", []string{id("notification_channels.id")}, "delivery", "immediately")
	}},
	"POST /api/v1/requests": {func(id walkIDs) any {
		return walkObject("type", "new_certificate", "teamId", id("teams.id"), "name", "crossed", "names", []string{"crossed.example.test"}, "caProfileId", id("ca_profiles.id"), "environment", "lab")
	}, func(id walkIDs) any {
		return walkObject("type", "renew", "certificateId", id("certificates.id"), "teamId", id("teams.id"))
	},
		func(id walkIDs) any {
			return walkObject("type", "revoke", "certificateId", id("certificates.id"), "teamId", id("teams.id"))
		}},
	"POST /api/v1/scep-profiles": {func(id walkIDs) any {
		return walkObject("name", "crossed", "caId", id("issuing_ca_profiles.ca_profile_id"), "authorization", "one_time", "names", walkObject("dns", []string{"*.crossed.example.test"}), "keyTypes", []string{"rsa-2048"}, "validityDays", 30)
	}},
	"POST /api/v1/csr-requests": {func(id walkIDs) any {
		return walkObject("caId", id("issuing_ca_profiles.ca_profile_id"), "pem", walkCSR(), "validityDays", 30)
	}},
	"POST /api/v1/mcp/tokens": {func(id walkIDs) any {
		return walkObject("name", "crossed", "userId", id("users.id"), "scopes", []string{"certificates:read"}, "ownPassword", adminPassword)
	}},
	"PUT /api/v1/mcp/tokens/{id}/scopes": {func(id walkIDs) any {
		return walkObject("previous", []string{"certificates:read", "systems:read", "work:read"}, "scopes", []string{"work:read"}, "ownPassword", adminPassword)
	}},
	"POST /api/v1/hosts/enrollment-codes": {func(id walkIDs) any { return walkObject("name", "crossed", "environment", "lab") }},
	"PUT /api/v1/settings/access-policy": {func(id walkIDs) any {
		return walkObject("feature", "moveWindowsHost", "move", walkObject("hostId", id("worker_hosts.id"), "fromGroupId", "", "toGroupId", ""), "revision", 3, "ownPassword", adminPassword)
	}, func(id walkIDs) any {
		return walkObject("feature", "windowsGroup", "group", walkObject("name", "crossed", "choice", "admin", "hostIds", []string{id("worker_hosts.id")}), "revision", 3, "ownPassword", adminPassword)
	}, func(id walkIDs) any {
		return walkObject("feature", "hostDestination", "hostId", id("worker_hosts.id"), "revision", 3, "ownPassword", adminPassword)
	}},
	"POST /api/v1/consumers": {func(id walkIDs) any {
		return walkObject("name", "crossed", "adapter", fortios.Type, "connectionProfileId", id("connection_profiles.id"), "environment", "lab")
	}},
	"POST /api/v1/consumers/{id}/bindings": {func(id walkIDs) any {
		return walkObject("certificateId", id("certificates.id"), "kind", fortios.KindAdminServerCert, "endpoints", []any{walkObject("host", "127.0.0.1", "port", 9)})
	}},
	"PUT /api/v1/settings/device-addresses": {func(id walkIDs) any {
		return walkObject("revision", "none", "environment", "lab", "action", "allow", "addresses", []string{"10.99.0.1"}, "ownPassword", adminPassword)
	}},
	"PUT /api/v1/settings/heartbeat": {func(id walkIDs) any {
		return walkObject("enabled", false, "intervalMinutes", 5, "failureSuffix", "")
	}},
}

// walkValue makes a value that fits a schema. field gives the identifier for a
// field that refers to an object.
func walkValue(ref *openapi3.SchemaRef, name string, field func(name string, required bool) string, depth int, optional bool) any {
	if ref == nil || ref.Value == nil || depth > 8 {
		return nil
	}
	v := ref.Value
	if parts := slices.Concat(v.OneOf, v.AnyOf); len(parts) > 0 && !(len(v.Properties) > 0 && len(parts[0].Value.Properties) == 0) {
		return walkValue(parts[0], name, field, depth+1, optional)
	}
	if len(v.AllOf) > 0 || len(v.Properties) > 0 || v.Type.Is("object") {
		out := map[string]any{}
		for _, part := range v.AllOf {
			if m, ok := walkValue(part, name, field, depth+1, optional).(map[string]any); ok {
				maps.Copy(out, m)
			}
		}
		for k, p := range v.Properties {
			required := slices.Contains(v.Required, k) || len(v.AnyOf) > 0 && slices.Contains(v.AnyOf[0].Value.Required, k)
			if p.Value != nil && p.Value.ReadOnly || !optional && !required && field(k, false) == "" {
				continue
			}
			if x := walkValue(p, k, func(name string, _ bool) string { return field(name, required) }, depth+1, optional); x != nil {
				out[k] = x
			}
		}
		return out
	}
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "password"):
		return adminPassword
	case len(v.Enum) > 0:
		return v.Enum[0]
	case v.Type.Is("array"):
		if x := walkValue(v.Items, name, field, depth+1, optional); x != nil {
			return []any{x}
		}
		return []any{}
	case v.Type.Is("integer") || v.Type.Is("number"):
		n := 1.0
		if v.Min != nil {
			n = max(n, *v.Min)
		}
		if v.Max != nil {
			n = min(n, *v.Max)
		}
		return n
	case v.Type.Is("boolean"):
		return lower == "acknowledged" || lower == "confirmed"
	}
	if id := field(name, true); id != "" {
		return id
	}
	switch {
	case v.Example != nil:
		return v.Example
	case v.Format == "date-time":
		return "2027-01-05T10:00:00Z"
	case v.Format == "date":
		return "2027-01-05"
	case strings.Contains(lower, "url"):
		return "https://127.0.0.1:9/directory"
	case strings.Contains(lower, "mail") || strings.HasPrefix(lower, "recipient"):
		return "someone@example.test"
	case lower == "host" || lower == "address" || strings.Contains(lower, "server"):
		return "127.0.0.1"
	case strings.Contains(lower, "utc") || strings.HasSuffix(lower, "time"):
		return "18:00"
	case strings.Contains(lower, "hostname") || strings.Contains(lower, "domain") || lower == "names" || lower == "sni":
		return "crossed.example.test"
	}
	out := "invented text"
	if v.Pattern != "" {
		for _, c := range []string{out, "crossed", strings.Repeat("ab", 12), strings.Repeat("ab", 20), strings.Repeat("ab", 32), strings.Repeat("AB", 32), "1", "18:00", "1.2.3", "2027-01-05", "00000000-0000-4000-8000-000000000000"} {
			if ok, err := regexp.MatchString(v.Pattern, c); err == nil && ok {
				out = c
				break
			}
		}
	}
	for uint64(len(out)) < v.MinLength {
		out += "x"
	}
	if v.MaxLength != nil && uint64(len(out)) > *v.MaxLength {
		out = out[:*v.MaxLength]
	}
	return out
}

// walkBlackout is a period far ahead, so that it holds nothing in the walk.
func walkBlackout(name, system string) map[string]any {
	starts := clock.Real().Now().AddDate(1, 0, 0).UTC()
	const minute = "2006-01-02T15:04"
	return walkObject("name", name, "reason", name, "starts", starts.Format(minute), "ends", starts.AddDate(0, 0, 7).Format(minute), "consumerIds", []string{system})
}

// walkSetup is the draft of a setup with one place.
func walkSetup(connection, ca, dns, name string) map[string]any {
	place := walkObject("kind", fortios.KindAdminServerCert, "endpoints", []any{walkObject("host", "192.0.2.10", "port", 443, "sni", name)})
	return walkObject("connectionProfileId", connection, "plan", walkObject("places", []any{place}, "names", []string{name}, "caProfileId", ca, "dnsProfileIds", []string{dns}))
}

// walkColumns finds the object of a path by its own segment or the one before it.
var walkColumns = map[string]string{
	"acme-profiles": "acmes_profiles.id", "acme": "acmes_profiles.id", "ca-profiles": "ca_profiles.id", "ca-reissues": "ca_reissues.id", "certificates": "certificates.id",
	"connection-profiles": "connection_profiles.id", "consumers": "consumers.id", "customer-reports": "customer_reports.id", "ct-watches": "discovery_ct_watches.id",
	"ct-sources": "discovery_sources.id", "ssh-hosts": "discovery_ssh_hosts.id", "scan-jobs": "discovery_scan_jobs.id", "scan-runs": "discovery_scan_attempts.job_id", "sightings": "discovery_sightings.id",
	"monitored-endpoints": "monitored_endpoints.id", "dns-profiles": "dns_profiles.id", "enrollment-codes": "worker_bulk_codes.id", "hosts": "worker_hosts.id", "tokens": "mcp_tokens.id",
	"notification-channels": "notification_channels.id", "notification-rules": "notification_rules.id", "scep-profiles": "scep_profiles.id", "scep": "scep_profiles.id", "est": "scep_profiles.id",
	"alerts": "alerts.id", "approvals": "approvals.id", "csr-requests": "csr_enrollments.certificate_id", "deployments": "deployments.id", "device-requests": "device_requests.id",
	"issuing-cas": "issuing_ca_profiles.ca_profile_id", "jobs": "jobs.id", "requests": "certificate_requests.id", "teams": "teams.id", "users": "users.id", "flows": "sign_in_flows.id",
	"orders": "acmes_accounts.id", "account": "acmes_accounts.id", "authz": "acmes_authorizations.id", "certificate": "acmes_orders.id", "challenge": "acmes_challenges.id", "finalize": "acmes_orders.id", "order": "acmes_orders.id",
	"{bindingId}": "bindings.id", "{jobId}": "jobs.id", "{versionId}": "versions.id", "{templateId}": "certificate_templates.id", "{requestId}": "manual_certificate_requests.id",
	"{sightingId}": "discovery_sightings.id", "{key}": "acmes_eab.id", "{account}": "acmes_accounts.id", "{challenge}": "scep_challenges.id", "{request}": "scep_requests.id",
	"blackouts": "delivery_blackouts.blackout_id", "secret-stores": "secret_stores.id", "systems": "connection_profiles.id", "system-setups": "system_setups.id", "tenants": "tenants.id",
}

// walkSegments are the path parameters that name no object.
var walkSegments = map[string]string{"{file}": "1.crl", "{format}": "pem", "{platform}": "linux-amd64", "{version}": "1.1.35", "{name}": "certificates"}

// walkFields are the fields and query parameters that name an object.
var walkFields = map[string]string{
	"caProfileId": "ca_profiles.id", "caId": "ca_profiles.id", "targetCaProfileId": "ca_profiles.id", "previousProfileId": "ca_profiles.id", "caProfileIds": "ca_profiles.id",
	"issuerId": "issuing_ca_profiles.ca_profile_id", "issuingCaId": "issuing_ca_profiles.ca_profile_id", "parentId": "issuing_ca_profiles.ca_profile_id",
	"dnsProfileId": "dns_profiles.id", "dnsProfileIds": "dns_profiles.id", "connectionProfileId": "connection_profiles.id", "connectionProfileIds": "connection_profiles.id",
	"certificateId": "certificates.id", "certificateIds": "certificates.id", "replacesCertificateId": "certificates.id", "certificate_ids": "certificates.id",
	"consumerId": "consumers.id", "bindingId": "bindings.id", "bindingIds": "bindings.id", "versionId": "versions.id", "deploymentId": "deployments.id",
	"teamId": "teams.id", "ownerTeamId": "teams.id", "teamIds": "teams.id", "team_id": "teams.id",
	"hostId": "worker_hosts.id", "agentHostId": "worker_hosts.id", "hostIds": "worker_hosts.id", "adapterHostId": "worker_hosts.id", "workerHostId": "worker_hosts.id", "workerHostIds": "worker_hosts.id", "computers": "worker_hosts.id",
	"templateId": "certificate_templates.id", "channelIds": "notification_channels.id", "channelId": "notification_channels.id", "channel_ids": "notification_channels.id",
	"jobId": "jobs.id", "approvalId": "approvals.id", "sightingId": "discovery_sightings.id", "sourceId": "discovery_sources.id", "alertIds": "alerts.id", "alertId": "alerts.id",
	"requestId": "certificate_requests.id", "profileId": "scep_profiles.id", "endpointId": "monitored_endpoints.id", "userId": "users.id", "versionIds": "versions.id", "currentConnectionProfileId": "connection_profiles.id", "eabId": "acmes_eab.id", "setupId": "system_setups.id",
	"send": "customer_report_sends.id", "storeId": "secret_stores.id", "templateVersionId": "certificate_template_versions.id",
}

// walkNoReference are fields that end like a reference and are none.
var walkNoReference = map[string]bool{"clientId": true, "roleId": true, "secretId": true} // of an application in the directory and of an AppRole

// walkEntraTenant are the routes whose tenantId is a tenant of Entra ID, not one
// of this server.
var walkEntraTenant = map[string]bool{"/api/v1/scep-profiles/{id}/intune-connection": true}

// walkParents says which objects are asked for below another one: the table and
// column with the child, and the column of the same row with its parent.
var walkParents = map[string]struct{ marker, parent, child, column string }{
	"bindings.id":                              {"{bindingId}", "consumers.id", "bindings.id", "consumer_id"},
	"versions.id":                              {"{versionId}", "certificates.id", "versions.id", "certificate_id"},
	"certificate_templates.id":                 {"{templateId}", "ca_profiles.id", "certificate_templates.id", "ca_profile_id"},
	"manual_certificate_requests.id":           {"{requestId}", "certificates.id", "manual_certificate_requests.id", "certificate_id"},
	"acmes_eab.id":                             {"{key}", "acmes_profiles.id", "acmes_eab.id", "profile_id"},
	"acmes_accounts.id":                        {"{account}", "acmes_profiles.id", "acmes_accounts.id", "profile_id"},
	"scep_requests.id":                         {"{request}", "scep_profiles.id", "scep_requests.id", "profile_id"},
	"scep_challenges.id":                       {"{challenge}", "scep_profiles.id", "scep_challenges.id", "profile_id"},
	"discovery_ct_watch_issuances.sighting_id": {"{sightingId}", "discovery_ct_watches.id", "discovery_sightings.id", "watch_id"},
}

// walkOnly are the routes that only some objects of a kind have.
var walkOnly = map[string]string{
	"/api/v1/certificates/{id}/manual":                                 "manual_certificate_profiles.certificate_id",
	"/api/v1/certificates/{id}/manual/requests":                        "manual_certificate_profiles.certificate_id",
	"/api/v1/connection-profiles/{id}/credential-certificate/prepared": "pending_connection_certificates.connection_id",
	"/api/v1/ca-profiles/{id}/adcs":                                    "adcs_profiles.ca_profile_id",
	"/api/v1/ca-profiles/{id}/adcs/revocation-list":                    "adcs_profiles.ca_profile_id",
	"/api/v1/ca-profiles/{id}/adcs/revocation-list/file":               "adcs_profiles.ca_profile_id",
	"/api/v1/certificates/{id}/leaked-key":                             "leaked_keys.certificate_id",
}

// walkUnreached are the routes that take an identifier and that the control does
// not get past, with the reason.
var walkUnreached = func() map[string]string {
	const (
		platform  = "the identifier belongs to the platform, not to a tenant"
		microsoft = "starts signing in with Microsoft again, which needs a directory"
		listener  = "only the EST listener answers it"
	)
	return map[string]string{
		"GET /.well-known/est/{profile}/cacerts": listener, "GET /.well-known/est/{profile}/csrattrs": listener,
		"POST /.well-known/est/{profile}/simpleenroll": listener, "POST /.well-known/est/{profile}/simplereenroll": listener,
		"PUT /api/v1/installation/notification-channels/{id}": platform, "DELETE /api/v1/installation/notification-channels/{id}": platform,
		"POST /api/v1/installation/notification-channels/{id}/test": platform, "GET /api/v1/tenants/{id}/contents": platform,
		"PUT /api/v1/installation/console-places/{bindingId}": "only a place of the console certificate, see TestTenantConsoleCertificatePlaces",
		"POST /api/v1/approvals/reauth":                       microsoft, "POST /api/v1/approvals/{id}/confirm/reauth": microsoft, "POST /api/v1/auth/reauth": microsoft,
		"POST /api/v1/ca-profiles/{id}/reissue/reauth": microsoft, "POST /api/v1/ca-reissues/reauth": microsoft, "POST /api/v1/certificates/{id}/change/reauth": microsoft, "POST /api/v1/certificates/{id}/name/reauth": microsoft,
		"POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization/reauth": microsoft,
		"GET /api/v1/auth/flows/{id}":                                            "the identifier is known only to the browser that began to sign in",
		"POST /api/v1/connection-profiles":                                       "no connection of the walk names another object",
		"POST /api/v1/secret-stores/{id}/reauth":                                 microsoft,
		"POST /api/v1/alerts/{id}/resume-enrollment":                             "answers alike without the token that the alert list gives this person, see TestPublicCAWithholdsDeviceCertificate",
	}
}()

// walkSeed adds what no world leaves behind.
func walkSeed(t *testing.T, s *tenantSite, name string, c cellClient, mark string) {
	t.Helper()
	db := s.cell(c.tab)
	first := func(query string) string {
		if ids := walkStrings(t, db, query); len(ids) > 0 {
			return ids[0]
		}
		t.Fatal("nothing for: " + query)
		return ""
	}
	for _, code := range []string{"one", "two"} {
		c.must(t, 201, "POST", "/api/v1/hosts/enrollment-codes", walkObject("name", code+mark, "environment", "lab"))
	}
	c.must(t, 201, "POST", "/api/v1/discovery/ct-watches", walkObject("domain", "watch"+mark+".example.test", "sourceId", first(`SELECT id FROM discovery_sources ORDER BY id`), "paused", true))
	c.must(t, 201, "POST", "/api/v1/blackouts", walkBlackout("period"+mark, first(`SELECT id FROM consumers WHERE removed_name IS NULL ORDER BY id`)))
	// Nothing answers there: the walk is about whose store it is.
	service := s.a.API.SessionCell(s.ctx, c.tab).Service
	storeID := store.NewID("sst")
	cellOK(t, service.DB.Tx(s.ctx, func(tx *sql.Tx) error {
		sealed, err := service.Keys.Put(s.ctx, tx, storeID, keystore.PurposeSecretStore, vault.SecretString("invented"))
		if err != nil {
			return err
		}
		return store.SaveSecretStore(s.ctx, tx, store.SecretStore{ID: storeID, Kind: store.SecretStoreOpenBao, Name: "store" + mark, Address: "https://127.0.0.1:1", RoleID: "role", CredentialSecretID: sealed, Revision: 1, Created: s.clk.Now()})
	}))
	for _, add := range []string{
		`INSERT INTO discovery_ct_watch_issuances(watch_id,sighting_id,present) SELECT (SELECT id FROM discovery_ct_watches ORDER BY id LIMIT 1),id,1 FROM discovery_sightings`,
		`INSERT INTO pending_connection_certificates(connection_id,secret_id,certificate_pem) SELECT c.id,s.id,'none' FROM connection_profiles c JOIN secrets s ON s.rowid=(SELECT max(rowid) FROM secrets)-c.rowid ORDER BY c.id LIMIT 3`,
		`UPDATE OR IGNORE discovery_sightings SET source_id=(SELECT source_id FROM discovery_ct_watches ORDER BY id LIMIT 1),facts=json_set(facts,'$.ctProblem','not read') WHERE id=(SELECT max(id) FROM discovery_sightings)`,
		`UPDATE certificate_requests SET requester_id='` + s.userID(name) + `' WHERE state='done'`,
		`UPDATE manual_certificate_requests SET version_id=NULL`,
		`INSERT INTO leaked_keys(certificate_id,key_sha256,reported_ms,reported_by) SELECT min(id),'none',0,'` + s.userID(name) + `' FROM certificates`,
		`UPDATE device_requests SET decision=NULL,decided_ms=NULL,decided_by=NULL`,
	} {
		_, err := db.Exec(add)
		cellOK(t, err)
	}
	for _, connection := range walkStrings(t, db, `SELECT id FROM connection_profiles WHERE adapter='fortios' ORDER BY id LIMIT 2`) {
		c.must(t, 201, "POST", setups, walkSetup(connection, first(`SELECT id FROM ca_profiles WHERE source='acme' AND environment='lab' AND status='ok' ORDER BY id`), first(`SELECT id FROM dns_profiles ORDER BY id`), "setup"+mark+".example.test"))
	}
	c.must(t, 200, "PUT", "/api/v1/settings/mcp", walkObject("enabled", true, "labApprovalRequired", true, "productionApprovalRequired", true, "ownPassword", adminPassword))
	token := c.must(t, 201, "POST", "/api/v1/mcp/tokens", walkObject("name", "token"+mark, "scopes", []string{"certificates:read", "systems:read", "work:read"}, "ownPassword", adminPassword))
	walkTokens[c.tab], _ = token["token"].(string)
}

// walkTokens are the MCP tokens of the last seeded installation, by tenant.
var walkTokens = map[string]string{}
