package scep

import (
	"bytes"
	"crypto"
	"crypto/des"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/smallstep/pkcs7"
	wire "github.com/smallstep/scep"
)

// The CMS library keeps its reply algorithms in process-wide variables. This
// package is their only user. They are set once, to AES-128-CBC and SHA-256,
// which every RFC 8894 client supports, and never per request.
var configure = sync.OnceValue(func() error {
	pkcs7.ContentEncryptionAlgorithm = pkcs7.EncryptionAlgorithmAES128CBC
	return pkcs7.SetDefaultDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
})

var (
	oidMessageType    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 2}
	oidPKIStatus      = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 3}
	oidFailInfo       = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 4}
	oidSenderNonce    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 5}
	oidRecipientNonce = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 6}
	oidTransactionID  = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 7}
)

const maxTransactionID = 255

// message is a request whose signature has been checked. Nothing in it is
// authorized yet: the signer proves only that it holds its own key.
type message struct {
	kind        wire.MessageType
	transaction string
	nonce       []byte
	signer      *x509.Certificate
	envelope    []byte
	ra          *raCredential // what opened the envelope, and so what the client knows
	turn        *turn
	arrived     time.Time // before its body was read
}

// refusal is a definite answer for the client. info goes on the wire, cause is
// shown to the operator and never contains request content.
type refusal struct {
	info  wire.FailInfo
	cause string
	// retry answers with an HTTP error instead, so that the device repeats the
	// request. report tells Intune about the refusal.
	retry, report bool
	// wait is how long VERNIMP orders nothing after a refusal of the CA.
	wait time.Duration
	// recorded says that the history already holds the refused order. kept says
	// that the transaction that refused stored the refusal and has to commit.
	recorded, kept bool
}

func (r *refusal) Error() string { return "SCEP request refused: " + r.cause }

func refuse(info wire.FailInfo, cause string) error { return &refusal{info: info, cause: cause} }

var errUnreadable = errors.New("unreadable SCEP message")

// parseMessage returns errUnreadable when there is no transaction to answer. A
// refusal comes with a message that carries what a signed failure needs.
func parseMessage(raw []byte) (m *message, err error) {
	// The library indexes attacker-controlled lengths in several places.
	defer func() {
		if recover() != nil {
			m, err = nil, errUnreadable
		}
	}()
	cms, err := pkcs7.Parse(raw)
	if err != nil || len(cms.Signers) != 1 {
		return nil, errUnreadable
	}
	m = &message{envelope: cms.Content, signer: cms.GetOnlySigner()}
	var kind string
	if cms.UnmarshalSignedAttribute(oidTransactionID, &m.transaction) != nil || !printable(m.transaction, maxTransactionID) ||
		cms.UnmarshalSignedAttribute(oidMessageType, &kind) != nil ||
		cms.UnmarshalSignedAttribute(oidSenderNonce, &m.nonce) != nil || len(m.nonce) == 0 || len(m.nonce) > 64 {
		return nil, errUnreadable
	}
	m.kind = wire.MessageType(kind)
	digest := cms.Signers[0].DigestAlgorithm.Algorithm
	if !slices.ContainsFunc([]asn1.ObjectIdentifier{pkcs7.OIDDigestAlgorithmSHA256, pkcs7.OIDDigestAlgorithmSHA384, pkcs7.OIDDigestAlgorithmSHA512}, digest.Equal) {
		return m, refuse(wire.BadAlg, causeAlgorithm)
	}
	if m.signer == nil {
		return m, refuse(wire.BadMessageCheck, causeSignature)
	}
	// Replies are encrypted to the signer, which the library can do for RSA only.
	key, ok := m.signer.PublicKey.(*rsa.PublicKey)
	if !ok || key.N.BitLen() < 2048 || key.N.BitLen() > 4096 || key.E != 65537 {
		return m, refuse(wire.BadAlg, causeSignerKey)
	}
	if err := cms.Verify(); err != nil {
		// The library compares the clock of the device before it checks the signature.
		var clock *pkcs7.SigningTimeNotValidError
		if errors.As(err, &clock) {
			return m, refuse(wire.BadTime, causeClock)
		}
		return m, refuse(wire.BadMessageCheck, causeSignature)
	}
	return m, nil
}

func printable(s string, limit int) bool {
	if s == "" || len(s) > limit {
		return false
	}
	for i := range len(s) {
		if s[i] < ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// raKey hides whether the RSA step failed. A wrong ciphertext yields a content
// key nobody can predict, so that every bad envelope fails in the same later
// step and the endpoint is no padding oracle. The same ciphertext always yields
// the same key, because a changing outcome would show that the step failed.
// Content keys of another length are replaced too, which also refuses single DES,
// and triple DES where only AES is expected.
type raKey struct {
	*rsa.PrivateKey
	lengths []int // the replacement has the first one
}

func aesLengths() []int       { return []int{16, 32} }
func tripleDESLengths() []int { return []int{24} }

func (k raKey) Decrypt(_ io.Reader, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	seed := sha256.Sum256(k.D.Bytes())
	mac := hmac.New(sha256.New, seed[:])
	mac.Write(ciphertext)
	replacement := mac.Sum(nil)[:k.lengths[0]]
	plain, err := k.PrivateKey.Decrypt(rand.Reader, ciphertext, opts)
	if err != nil || !slices.Contains(k.lengths, len(plain)) {
		return replacement, nil
	}
	return plain, nil
}

// open decrypts the envelope with the RA credential it names. Triple DES is for
// a profile that accepts it.
func (m *message) open(credentials []raCredential, allow3DES bool) (plain []byte, err error) {
	bad := refuse(wire.BadMessageCheck, causeEnvelope)
	defer func() {
		if recover() != nil {
			plain, err = nil, bad
		}
	}()
	envelope, err := pkcs7.Parse(m.envelope)
	if err != nil {
		return nil, bad
	}
	for _, c := range credentials {
		var weak des.KeySizeError
		plain, err := envelope.Decrypt(c.cert, raKey{c.key, aesLengths()})
		if errors.As(err, &weak) {
			// An AES key never fits DES, whether or not the RSA step failed. If a
			// key for triple DES fits, the device used that.
			plain, err = envelope.Decrypt(c.cert, raKey{c.key, tripleDESLengths()})
			if !allow3DES && !errors.As(err, &weak) {
				return nil, refuse(wire.BadAlg, causeTripleDES)
			}
		}
		if err == nil {
			m.ra = &c
			return plain, nil
		}
		if errors.As(err, &weak) || errors.Is(err, pkcs7.ErrUnsupportedAlgorithm) || errors.Is(err, pkcs7.ErrUnsupportedAsymmetricEncryptionAlgorithm) {
			return nil, refuse(wire.BadAlg, causeAlgorithm)
		}
	}
	return nil, bad
}

type reply struct {
	status  wire.PKIStatus
	info    wire.FailInfo
	certs   []*x509.Certificate // the issued certificate first, then its intermediates
	renewal bool                // determined by enrollment policy, not the message type
}

// answer builds the signed CertRep. A certificate is encrypted to the signer of
// the request only, never to other certificates the message happened to carry.
func (m *message) answer(ra raCredential, r reply) ([]byte, error) {
	if err := configure(); err != nil {
		return nil, err
	}
	var content []byte
	if r.status == wire.SUCCESS {
		var ders bytes.Buffer
		for _, c := range r.certs {
			ders.Write(c.Raw)
		}
		degenerate, err := pkcs7.DegenerateCertificate(ders.Bytes())
		if err != nil {
			return nil, err
		}
		if content, err = pkcs7.Encrypt(degenerate, []*x509.Certificate{m.signer}); err != nil {
			return nil, err
		}
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	attributes := []pkcs7.Attribute{
		{Type: oidTransactionID, Value: m.transaction},
		{Type: oidMessageType, Value: string(wire.CertRep)},
		{Type: oidPKIStatus, Value: string(r.status)},
		{Type: oidSenderNonce, Value: nonce},
		{Type: oidRecipientNonce, Value: m.nonce},
	}
	if r.status == wire.FAILURE {
		attributes = append(attributes, pkcs7.Attribute{Type: oidFailInfo, Value: string(r.info)})
	}
	signed, err := pkcs7.NewSignedData(content)
	if err != nil {
		return nil, err
	}
	signed.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err := signed.AddSigner(ra.cert, ra.key, pkcs7.SignerInfoConfig{ExtraSignedAttributes: attributes}); err != nil {
		return nil, err
	}
	return signed.Finish()
}
