package cause

// ManualCSRReady tells the operator a renewal is waiting for its signer.
const ManualCSRReady = "manual_csr_ready"

// MonitorFingerprintAlternating identifies a recurring change between two certificates.
const MonitorFingerprintAlternating = "monitor_fingerprint_alternating"

// MonitorAddressRefused says that VERNIMP itself did not contact an endpoint.
// The system behind the address was not asked.
const MonitorAddressRefused = "monitor_address_refused"

func init() {
	registerFixedSentences(map[string]string{
		ManualCSRReady:                "A fresh CSR is ready to download and send to the signing CA.",
		MonitorFingerprintAlternating: "The endpoint keeps alternating between two certificates.",
	})
	registerSentence(MonitorAddressRefused, func(c Cause, _ bool) string {
		switch text(c.Evidence, "reason") {
		case "blocked":
			return "VERNIMP never connects to this address. It is a loopback, link-local or otherwise reserved address."
		case "tenant":
			return "This address is outside the networks assigned to this tenant."
		case "off":
			return "The scan allowlist was saved empty, so VERNIMP checks no endpoint."
		case "review":
			return "The allowed networks wait for a review, so VERNIMP checks no endpoint until then."
		case "networks":
			return "This private address is outside the networks that VERNIMP may check."
		}
		return "VERNIMP did not contact the endpoint because its address is outside the networks it may check."
	})
}
