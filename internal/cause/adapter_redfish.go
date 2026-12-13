package cause

const (
	RedfishHTTPSMissing       = "redfish_https_missing"
	RedfishProfileUnavailable = "redfish_profile_unavailable"
)

func init() {
	registerFixedSentences(map[string]string{
		RedfishHTTPSMissing:       "The selected BMC HTTPS certificate could not be found. Check the manager and its HTTPS certificate collection.",
		RedfishProfileUnavailable: "This Redfish profile cannot import a VERNIMP-managed private key. Check the certificate requirements for this firmware.",
	})
}
