package cause

// ManualCSRReady tells the operator a renewal is waiting for its signer.
const ManualCSRReady = "manual_csr_ready"

// MonitorFingerprintAlternating identifies a recurring change between two certificates.
const MonitorFingerprintAlternating = "monitor_fingerprint_alternating"

func init() {
	registerFixedSentences(map[string]string{
		ManualCSRReady:                "A fresh CSR is ready to download and send to the signing CA.",
		MonitorFingerprintAlternating: "The endpoint keeps alternating between two certificates.",
	})
}
