package scep

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/smallstep/pkcs7"
	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

// Lab is one throwaway CA. Approve is a trusted, out-of-band operation.
// Its second argument is the SHA-256 of the independently approved CSR DER.
type Lab interface {
	http.Handler
	Fingerprint() string
	Approve(Pin, [sha256.Size]byte) error
}

// Pin binds one locally constructed AES request to one lab CA and CSR.
// Never construct a pin from incoming HTTP data. The CMS library does not
// expose an incoming cipher allowlist.
type Pin struct {
	ca, request, csr [sha256.Size]byte
}

type lab struct {
	clock clock.Clock
	ca    *x509.Certificate
	key   crypto.Signer

	mu         sync.Mutex
	pin        Pin
	approvedAt time.Time
	expired    bool
	attempted  bool
	status     int
	reply      []byte
}

// Smallstep has process-wide defaults. Only use in a dedicated lab process,
// with no other users of these settings. Never toggle them per request.
var configure = sync.OnceValue(func() error {
	pkcs7.ContentEncryptionAlgorithm = pkcs7.EncryptionAlgorithmAES128CBC
	return pkcs7.SetDefaultDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
})

const messageUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment

// NewLab creates a fresh, memory-only RSA root. It accepts no existing
// authority, key, storage, credential, or target.
func NewLab(clk clock.Clock) (Lab, error) {
	if clk == nil || configure() != nil {
		return nil, errors.New("SCEP lab unavailable")
	}
	key, err := pki.GenerateCAKey(pki.RSA3072)
	if err != nil {
		return nil, err
	}
	serial, err := pki.RandomSerial()
	if err != nil {
		return nil, err
	}
	now := clk.Now()
	root := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "VERNIMP disposable SCEP lab"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(15 * time.Minute),
		BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
		KeyUsage:                    x509.KeyUsageCertSign | messageUsage,
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{".test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, root, root, key.Public(), key)
	if err != nil {
		return nil, err
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &lab{clock: clk, ca: ca, key: key}, nil
}

func (l *lab) Fingerprint() string { return pki.Fingerprint(l.ca) }

// Prepare runs on the client side after checking the discovered CA against
// the out-of-band fingerprint. The client's private key stays with the client.
func Prepare(ca, signer *x509.Certificate, key crypto.Signer, csrDER []byte) ([]byte, Pin, error) {
	csr, typ, err := pki.ValidateEnrollmentCSR(csrDER)
	if err != nil || typ != string(pki.RSA3072) || ca == nil || signer == nil || key == nil ||
		pki.KeyMatchesCertificate(key, signer) != nil || pki.PublicKeyMatchesCertificate(csr.PublicKey, signer) != nil ||
		configure() != nil || pkcs7.ContentEncryptionAlgorithm != pkcs7.EncryptionAlgorithmAES128CBC {
		return nil, Pin{}, errors.New("invalid lab request")
	}
	msg, err := wire.NewCSRRequest(csr, &wire.PKIMessage{
		MessageType: wire.PKCSReq, SignerKey: key, SignerCert: signer,
		Recipients: []*x509.Certificate{ca},
	})
	if err != nil || len(msg.Raw) > maxMessage {
		return nil, Pin{}, errors.New("cannot prepare lab request")
	}
	return msg.Raw, Pin{ca: sha256.Sum256(ca.Raw), request: sha256.Sum256(msg.Raw), csr: sha256.Sum256(csr.Raw)}, nil
}

func current(cert *x509.Certificate, now time.Time) bool {
	return !now.Before(cert.NotBefore) && now.Before(cert.NotAfter)
}

func (l *lab) Approve(pin Pin, approvedCSR [sha256.Size]byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock.Now()
	if !current(l.ca, now) || l.pin != (Pin{}) || pin.ca != sha256.Sum256(l.ca.Raw) || pin.csr != approvedCSR {
		return errors.New("lab approval refused")
	}
	l.pin, l.approvedAt = pin, now
	return nil
}

func (l *lab) enroll(raw []byte) (int, []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock.Now()
	// Observing expiry closes this approval even if the wall clock is corrected.
	if l.pin != (Pin{}) && !now.Before(l.approvedAt.Add(5*time.Minute)) {
		l.expired, l.key, l.reply = true, nil, nil
	}
	if l.expired || l.pin == (Pin{}) || sha256.Sum256(raw) != l.pin.request ||
		now.Before(l.approvedAt) || !current(l.ca, now) {
		return http.StatusForbidden, nil
	}
	// Record intent before signing, cache the result before HTTP delivery.
	// Unknown outcomes stay sealed even if reply construction fails.
	if !l.attempted {
		l.attempted, l.status = true, http.StatusServiceUnavailable
		// Retries need only the response, even if delivery is interrupted.
		defer func() { l.key = nil }()
		l.status, l.reply = l.process(raw, now)
	}
	return l.status, l.reply
}

func (l *lab) process(raw []byte, now time.Time) (int, []byte) {
	// Success encrypts to every included certificate. Require exactly one
	// and bind that self-signed signer to the separately approved CSR.
	cms, err := pkcs7.Parse(raw)
	if err != nil || len(cms.Certificates) != 1 || len(cms.Signers) != 1 ||
		!cms.Signers[0].DigestAlgorithm.Algorithm.Equal(pkcs7.OIDDigestAlgorithmSHA256) ||
		pkcs7.ContentEncryptionAlgorithm != pkcs7.EncryptionAlgorithmAES128CBC {
		return http.StatusForbidden, nil
	}
	signer := cms.GetOnlySigner()
	if signer == nil || signer.IsCA || signer.SignatureAlgorithm != x509.SHA256WithRSA ||
		signer.KeyUsage&messageUsage != messageUsage || !current(signer, now) ||
		!bytes.Equal(signer.RawIssuer, signer.RawSubject) ||
		signer.CheckSignature(signer.SignatureAlgorithm, signer.RawTBSCertificate, signer.Signature) != nil {
		return http.StatusForbidden, nil
	}
	// ParsePKIMessage verifies the CMS signature and signed attributes.
	msg, err := wire.ParsePKIMessage(raw)
	if err != nil || msg.MessageType != wire.PKCSReq || msg.TransactionID == "" || len(msg.SenderNonce) != 16 ||
		msg.DecryptPKIEnvelope(l.ca, l.key) != nil || sha256.Sum256(msg.RawDecrypted) != l.pin.csr {
		return http.StatusForbidden, nil
	}
	csr, typ, err := pki.ValidateEnrollmentCSR(msg.RawDecrypted)
	if err != nil || typ != string(pki.RSA3072) || pki.PublicKeyMatchesCertificate(csr.PublicKey, signer) != nil ||
		!bytes.Equal(csr.RawSubject, signer.RawSubject) {
		return http.StatusForbidden, nil
	}

	var reply *wire.PKIMessage
	if len(csr.DNSNames) != 1 || len(csr.IPAddresses) != 0 || !strings.HasSuffix(csr.DNSNames[0], ".test") ||
		strings.Contains(csr.DNSNames[0], "*") || csr.Subject.CommonName != csr.DNSNames[0] {
		reply, err = msg.Fail(l.ca, l.key, wire.BadRequest)
	} else {
		leaf, issueErr := l.issue(csr, now)
		if issueErr != nil {
			return http.StatusServiceUnavailable, nil
		}
		reply, err = msg.Success(l.ca, l.key, leaf)
	}
	if err != nil {
		return http.StatusServiceUnavailable, nil
	}
	return http.StatusOK, reply.Raw
}

func (l *lab) issue(csr *x509.CertificateRequest, now time.Time) (*x509.Certificate, error) {
	serial, err := pki.RandomSerial()
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: csr.DNSNames[0]}, DNSNames: csr.DNSNames,
		NotBefore: now, NotAfter: l.ca.NotAfter, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, l.ca, csr.PublicKey, l.key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}
