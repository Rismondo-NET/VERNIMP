// Package certspotterdouble serves local Cert Spotter pages and HTTP failures.
package certspotterdouble

import (
	"crypto/x509"
	"encoding/json"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

type Issuance struct {
	ID          string `json:"id"`
	DER         []byte `json:"cert_der"`
	Fingerprint string `json:"cert_sha256"`
}

func Leaf(id string, cert *x509.Certificate) Issuance {
	return Issuance{ID: id, DER: cert.Raw, Fingerprint: pki.Fingerprint(cert)}
}

func Respond(w http.ResponseWriter, status int, items ...Issuance) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if items == nil {
		items = []Issuance{}
	}
	_ = json.NewEncoder(w).Encode(items)
}
