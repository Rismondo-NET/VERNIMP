package pki

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"slices"
)

// LocalRequest is what a computer that makes its own key puts into the request.
// Subject and extension values are finished DER, so that every platform signs
// the same content and the answer can be compared byte for byte.
type LocalRequest struct {
	Subject    []byte             `json:"subject"`
	Extensions []RequestExtension `json:"extensions"`
	Key        KeyPolicy          `json:"key"`
}

type RequestExtension struct {
	ID       string `json:"id"`
	Critical bool   `json:"critical,omitempty"`
	Value    []byte `json:"value"`
}

// NewLocalRequest describes the request that NewIdentityCSR, or without an
// identity NewCSR, would make for a key of VERNIMP.
func NewLocalRequest(identity *Identity, names []string, policy KeyPolicy) (LocalRequest, error) {
	out := LocalRequest{Key: policy}
	key, err := GenerateKey(ECDSAP256) // only to let the library encode the names
	if err != nil {
		return out, err
	}
	var der []byte
	if identity != nil {
		der, err = NewIdentityCSR(key, *identity)
	} else {
		der, err = NewCSR(key, names)
	}
	if err != nil {
		return out, err
	}
	req, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return out, err
	}
	out.Subject = req.RawSubject
	for _, e := range req.Extensions {
		out.Extensions = append(out.Extensions, RequestExtension{ID: e.Id.String(), Critical: e.Critical, Value: e.Value})
	}
	if !out.Valid() {
		return out, errors.New("pki: the names do not make a usable request")
	}
	return out, nil
}

// Valid reports whether a computer can be asked for this request.
func (r LocalRequest) Valid() bool {
	var subject pkix.RDNSequence
	rest, err := asn1.Unmarshal(r.Subject, &subject)
	return err == nil && len(rest) == 0 && slices.Contains([]KeyPolicy{RSA2048, RSA3072, RSA4096, ECDSAP256, ECDSAP384}, r.Key) && len(r.Subject) <= maxCSRBytes &&
		len(r.Extensions) == 1 && r.Extensions[0].ID == requestSAN.String() && len(r.Extensions[0].Value) != 0 && len(r.Extensions[0].Value) <= maxCSRBytes
}

// Sign makes the request with the key.
func (r LocalRequest) Sign(key crypto.Signer) ([]byte, error) {
	if !r.Valid() || KeyPolicyOf(key.Public()) != r.Key {
		return nil, errors.New("pki: the key does not fit the request")
	}
	return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{RawSubject: r.Subject,
		ExtraExtensions: []pkix.Extension{{Id: requestSAN, Critical: r.Extensions[0].Critical, Value: r.Extensions[0].Value}}}, key)
}

// Check returns the public key of a request that a computer made. It refuses
// one with another subject, extension or kind of key, or whose sender does not
// have the private key.
func (r LocalRequest) Check(der []byte) (crypto.PublicKey, error) {
	req, err := signedCSR(der)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(req.RawSubject, r.Subject) || !slices.EqualFunc(req.Extensions, r.Extensions, func(got pkix.Extension, want RequestExtension) bool {
		return got.Id.String() == want.ID && got.Critical == want.Critical && bytes.Equal(got.Value, want.Value)
	}) {
		return nil, errors.New("the request does not have the names of this certificate")
	}
	if got := KeyPolicyOf(req.PublicKey); got != r.Key {
		return nil, errors.New("the request has a " + got.Words() + " key and not " + r.Key.Words())
	}
	return req.PublicKey, nil
}
