package approval

import (
	"encoding/hex"
	"encoding/json"
)

const CACertificateType = "ca_certificate"

// CAActivation identifies the certificate and the reviewed inputs of one
// activation. A subordinate's supplied chain is part of that review.
type CAActivation struct {
	Fingerprint string `json:"fingerprint"`
	Generation  int    `json:"generation"`
	ChainHash   string `json:"chainHash,omitempty"`
	KeyChoice   string `json:"keyChoice,omitempty"`
	IssuerURL   string `json:"issuerUrl,omitempty"`
	CRLURL      string `json:"crlUrl,omitempty"`
}

func (a CAActivation) ref() Ref {
	raw, _ := json.Marshal(a)
	return Ref{Type: CACertificateType, ID: string(raw)}
}

func (a CAActivation) valid() bool {
	digest := func(s string) bool {
		b, err := hex.DecodeString(s)
		return err == nil && len(b) == 32
	}
	if a.Generation < 1 || !digest(a.Fingerprint) {
		return false
	}
	if a.KeyChoice == "" {
		return digest(a.ChainHash) && a.IssuerURL == "" && a.CRLURL == ""
	}
	return (a.KeyChoice == "new" || a.KeyChoice == "reuse") && a.ChainHash == "" && a.IssuerURL != "" && a.CRLURL != ""
}
