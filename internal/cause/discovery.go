package cause

import (
	"fmt"
	"strings"
)

// Discovery findings and scan outcomes are shared by API and console.
const (
	DiscoveryExpiring        = "discovery_expiring"
	DiscoveryExpired         = "discovery_expired"
	DiscoveryWeakKey         = "discovery_weak_key"
	DiscoveryWeakSignature   = "discovery_weak_signature"
	DiscoveryNameMismatch    = "discovery_name_mismatch"
	DiscoveryChainIncomplete = "discovery_chain_incomplete"
	DiscoveryChainUntrusted  = "discovery_chain_untrusted"
	DiscoverySelfSigned      = "discovery_self_signed"
	DiscoveryKeyReused       = "discovery_key_reused"
	DiscoveryScanRefused     = "discovery_scan_refused"
	DiscoveryScanUnreachable = "discovery_scan_unreachable"
	DiscoveryScanDNSFailed   = "discovery_scan_name_unresolved"
	DiscoveryScanNoAnswer    = "discovery_scan_no_answer"
	DiscoveryScanProtocol    = "discovery_scan_protocol"
	DiscoveryScanUnknown     = "discovery_scan_unknown"
	DiscoveryScanInternal    = "discovery_scan_internal_error"
	DiscoveryScanStopped     = "discovery_scan_stopped"
	DiscoveryScanFailed      = "discovery_scan_failed"
	DiscoveryLDAPEncoding    = "discovery_ldap_encoding"
	DiscoveryCTExternal      = "discovery_ct_external_certificate"
	DiscoveryUnexpectedCA    = "discovery_unexpected_issuer"
	DiscoveryCTPollFailed    = "discovery_ct_poll_failed"
	DiscoveryCTHTTP          = "discovery_ct_http_error"
	DiscoveryCTReply         = "discovery_ct_invalid_response"
	DiscoveryCTRedirect      = "discovery_ct_redirect"
	DiscoveryCTRefused       = "discovery_ct_source_refused"
	DiscoveryCTTokenRejected = "discovery_ct_token_rejected"
	DiscoveryCTRootsMissing  = "discovery_ct_roots_missing"
	DiscoveryCTStopped       = "discovery_ct_poll_stopped"

	DiscoveryDeliveredMismatch = "discovery_delivered_mismatch"
	DiscoveryPFXPassword       = "discovery_pfx_password"
	DiscoveryKeyMismatch       = "discovery_key_mismatch"
	DiscoveryUploadTooLarge    = "discovery_upload_too_large"
	DiscoveryImportInvalid     = "discovery_import_invalid"
	DiscoveryImportLeaf        = "discovery_import_leaf"
	DiscoveryImportRestricted  = "discovery_import_restricted"
	DiscoveryClaimNames        = "discovery_claim_names"
	DiscoveryClaimDNS          = "discovery_claim_dns"
)

var discoverySentences = map[string]string{
	DiscoveryExpiring:        "The certificate expires within the discovery policy's warning window.",
	DiscoveryExpired:         "The certificate has expired.",
	DiscoveryWeakKey:         "The certificate uses a weak or unsupported public key.",
	DiscoveryWeakSignature:   "The leaf certificate uses a weak signature algorithm.",
	DiscoveryNameMismatch:    "The certificate does not cover the endpoint's host name or address.",
	DiscoveryChainIncomplete: "The chain verifies when a missing intermediate is supplied.",
	DiscoveryChainUntrusted:  "The presented chain could not be verified against the trusted roots.",
	DiscoverySelfSigned:      "The leaf is self-signed and outside the trusted roots.",
	DiscoveryKeyReused:       "The same public key appears in more than one distinct certificate.",
	DiscoveryScanRefused:     "The scan policy refused the endpoint before a connection was made.",
	DiscoveryScanUnreachable: "No connection could be made to the endpoint.",
	DiscoveryScanDNSFailed:   "The scan could not resolve the endpoint's name to an address.",
	DiscoveryScanNoAnswer:    "The endpoint did not answer before the scan deadline.",
	DiscoveryScanProtocol:    "The endpoint did not complete the configured TLS negotiation.",
	DiscoveryScanUnknown:     "The scan ended without a confirmed result for the endpoint.",
	DiscoveryScanInternal:    "Not checked. VERNIMP had an internal error.",
	DiscoveryScanStopped:     "The scan job was paused or its settings changed after this run was queued.",
	DiscoveryScanFailed:      "The discovery scan did not finish and needs attention.",
	DiscoveryLDAPEncoding:    "The server's LDAP reply uses an encoding VERNIMP does not read.",
	DiscoveryCTExternal:      "Certificate Transparency reported unknown issuances for a watched domain.",
	DiscoveryUnexpectedCA:    "The certificate's issuer is outside the expected issuers for a watched domain.",
	DiscoveryCTPollFailed:    "The Certificate Transparency poll did not finish and needs attention.",
	DiscoveryCTReply:         "The CT source returned a response VERNIMP could not read or that exceeded its limits.",
	DiscoveryCTRedirect:      "The CT source redirected the request. Configure the destination as the source URL.",
	DiscoveryCTRefused:       "The CT source could not be reached under its address and TLS policy.",
	DiscoveryCTTokenRejected: "The CT source rejected the token. Check the Cert Spotter token in Discovery sources.",
	DiscoveryCTRootsMissing:  "Configure public TLS roots for this CT source before polling.",
	DiscoveryCTStopped:       "The CT watch was paused or its source or watch settings changed after this poll was queued.",

	DiscoveryDeliveredMismatch: "The endpoint served a different leaf from the version delivered to this binding.",
	DiscoveryPFXPassword:       "The PFX password did not unlock the file.",
	DiscoveryKeyMismatch:       "The private key does not match the leaf certificate.",
	DiscoveryUploadTooLarge:    "The certificate and key upload is too large.",
	DiscoveryImportInvalid:     "The upload could not be read as a certificate and private key.",
	DiscoveryImportLeaf:        "The uploaded leaf does not match the sighting and certificate definition.",
	DiscoveryImportRestricted:  "This imported version can only be delivered to the original observed binding.",
}

func init() {
	registerFixedSentences(discoverySentences)
	registerSentence(DiscoveryClaimNames, func(c Cause, _ bool) string {
		if names := nameList(c.Evidence); names != "" {
			return "VERNIMP cannot renew " + names + ", because only DNS names can be used here. Untick " + itOrThem(c.Evidence) + " or add a DNS name instead."
		}
		return "Choose at least one DNS name for this certificate, at most 100."
	})
	registerSentence(DiscoveryClaimDNS, func(c Cause, _ bool) string {
		return "No DNS provider covers " + nameList(c.Evidence) + ". Untick " + itOrThem(c.Evidence) + " or choose another provider."
	})
	registerSentence(DiscoveryCTHTTP, func(c Cause, _ bool) string {
		// A stored job decodes JSON numbers as float64.
		var status int
		switch v := c.Evidence["status"].(type) {
		case int:
			status = v
		case float64:
			if v == float64(int(v)) {
				status = int(v)
			}
		}
		if status >= 100 && status <= 599 && status != 200 {
			return fmt.Sprintf("The CT source returned HTTP %d. Check the provider and its HTTPS address.", status)
		}
		return "The CT source returned an unexpected HTTP status. Check the provider and its HTTPS address."
	})
}

// evidenceNames reads the names of a refusal, fresh or from a stored job.
func evidenceNames(evidence map[string]any) []string {
	names, _ := evidence["names"].([]string)
	if stored, ok := evidence["names"].([]any); ok {
		for _, v := range stored {
			names = append(names, fmt.Sprint(v))
		}
	}
	return names
}

func itOrThem(evidence map[string]any) string {
	if len(evidenceNames(evidence)) > 1 {
		return "them"
	}
	return "it"
}

// nameList joins the names of a refusal: up to five, then how many more.
func nameList(evidence map[string]any) string {
	names := evidenceNames(evidence)
	if len(names) > 5 {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:5], ", "), len(names)-5)
	}
	return strings.Join(names, ", ")
}
