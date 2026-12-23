package httpapi

import (
	"context"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// orderGuidance names the CA or DNS provider that stopped an order, as the
// administrator knows it, and says whether its credential was replaced since.
// The recorded failure stays as it is. Only profiles of the certificate itself
// are named; who can read the job can read them on the certificate.
func (s *Server) orderGuidance(ctx context.Context, j engine.Job, c *causeView) {
	if c == nil || j.Kind != acme.Kind || j.SubjectType != "certificate" {
		return
	}
	cert, err := store.GetCertificate(ctx, s.db(), j.SubjectID)
	if err != nil {
		return
	}
	ca, err := store.GetCAProfile(ctx, s.db(), cert.CAProfileID)
	if err != nil || ca.Source != store.CASourceACME {
		return
	}
	dnsID, _ := c.Evidence["dnsProfileId"].(string)
	caID, _ := c.Evidence["caProfileId"].(string)
	if dnsID == "" && caID == "" {
		dnsID, caID = orderParty(cert, ca, c)
	}
	switch {
	case dnsID != "" && slices.Contains(cert.DNSProfileIDs, dnsID):
		p, err := store.GetDNSProfile(ctx, s.db(), dnsID)
		if err != nil {
			return
		}
		since, err := store.DNSCredentialSince(ctx, s.db(), dnsID)
		replaced := err == nil && p.Status == store.StatusOK && since.After(j.Updated)
		nameParty(c, "dnsProfile", dnsID, "DNS provider ", p.Name, replaced)
	case caID == ca.ID:
		nameParty(c, "caProfile", caID, "Certificate authority ", ca.Name, caAccountRepaired(ca, c.Code))
	}
}

// orderParty finds who a failure without a profile is about. An order calls its
// CA and its DNS providers, so another endpoint than the one of the CA is the
// provider when there is only one.
func orderParty(cert store.Certificate, ca store.CAProfile, c *causeView) (dnsID, caID string) {
	single := ""
	if len(cert.DNSProfileIDs) == 1 {
		single = cert.DNSProfileIDs[0]
	}
	if strings.HasPrefix(c.Code, "dns_") {
		return single, ""
	}
	switch c.Code {
	case cause.DeviceUnreachable, cause.DeviceRateLimited, cause.DeviceRefused:
	default:
		return "", ""
	}
	endpoint, _ := c.Evidence["endpoint"].(string)
	directory, err := url.Parse(ca.DirectoryURL)
	if endpoint == "" || err != nil {
		return "", ""
	}
	if endpoint == directory.Host {
		return "", ca.ID
	}
	return single, ""
}

func caAccountRepaired(ca store.CAProfile, code string) bool {
	switch code {
	case cause.CredentialRejected, cause.CAEABRejected:
		return ca.Status == store.StatusOK
	case cause.CAEABRequired:
		return ca.Status == store.StatusOK && ca.EABSecretID != ""
	}
	return false
}

func nameParty(c *causeView, key, id, kind, name string, replaced bool) {
	who := kind + name
	c.Evidence = maps.Clone(c.Evidence)
	if c.Evidence == nil {
		c.Evidence = map[string]any{}
	}
	c.Evidence[key+"Id"], c.Evidence[key] = id, name
	at := ""
	if endpoint, _ := c.Evidence["endpoint"].(string); endpoint != "" {
		at = " (" + endpoint + ")"
	}
	credential := true
	switch c.Code {
	case cause.CredentialRejected, cause.DNSProviderAuth:
		c.Summary = who + " rejected the stored credential."
	case cause.DNSKeyRejected:
		c.Summary = who + at + " did not accept the TSIG key. Check the key name, the algorithm and the secret."
	case cause.CAEABRejected:
		c.Summary = who + " refused the EAB credential."
	case cause.CAEABRequired:
		c.Summary = who + " needs an EAB credential, and its profile has none."
	default:
		credential = false
	}
	if credential {
		if replaced {
			c.Evidence["credentialReplaced"] = true
			c.Summary = who + " rejected the previous credential. It was replaced after this order stopped."
		}
		return
	}
	// The address of a DNS provider can be part of its credential.
	if replaced {
		c.Evidence["credentialReplaced"] = true
	}
	switch c.Code {
	case cause.DeviceUnreachable:
		c.Summary = who + at + " could not be reached or did not answer as expected."
	case cause.DeviceRateLimited:
		c.Summary = who + at + " asked VERNIMP to wait before the next request."
	case cause.DeviceRefused:
		c.Summary = who + at + " refused the request. Repeating it would not help."
	}
}
