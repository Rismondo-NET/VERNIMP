package scep

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/smallstep/pkcs7"
	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// EST (RFC 7030 with RFC 8951) is a second way into the profiles of this
// package. It carries plain requests over TLS, so there is no registration
// authority. Everything after the request is read is shared with SCEP.
const (
	estPrefix = "/.well-known/est/"
	estCerts  = "application/pkcs7-mime"
	// A request in base64 with line breaks.
	maxESTBody = 2 * maxCSR
)

var (
	oidRSA    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidEC     = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	curveOIDs = map[string]asn1.ObjectIdentifier{string(pki.ECDSAP256): {1, 2, 840, 10045, 3, 1, 7}, string(pki.ECDSAP384): {1, 3, 132, 0, 34}}
	rsaSizes  = map[string]int{"rsa-2048": 2048, "rsa-3072": 3072, "rsa-4096": 4096}
)

// SplitESTPath returns the profile ID, which is the label of the address, and
// the operation. The ID is empty at the address without a label, which the one
// profile answers that an administrator chose for it (RFC 7030 3.2.2).
func SplitESTPath(u *url.URL) (id, operation string, ok bool) {
	rest, ok := strings.CutPrefix(u.Path, estPrefix)
	if !ok || u.RawPath != "" {
		return "", "", false
	}
	if !strings.Contains(rest, "/") {
		return "", rest, estOperation(rest)
	}
	id, operation, ok = strings.Cut(rest, "/")
	return id, operation, ok && id != "" && len(id) <= 64
}

func estOperation(operation string) bool {
	return slices.Contains([]string{"cacerts", "csrattrs", "simpleenroll", "simplereenroll"}, operation)
}

// ESTWithoutLabel is the address without a label, empty without a listener.
func (s *Server) ESTWithoutLabel() string {
	if s.opts.ESTOrigin == "" {
		return ""
	}
	return s.opts.ESTOrigin + strings.TrimSuffix(estPrefix, "/")
}

// withoutLabel is the profile that answers at the address without a label,
// empty when none does.
func (s *Server) withoutLabel(ctx context.Context) (string, error) {
	var id string
	err := s.db().QueryRowContext(ctx, `SELECT id FROM scep_profiles WHERE without_label=1`).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// WithoutLabelProfile is the profile that has the address without a label. While
// it is off, the address answers nobody.
type WithoutLabelProfile struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// WithoutLabelNow is the profile that had the address when p was read, nil for
// none. It comes from the same read.
func (p Profile) WithoutLabelNow() (*WithoutLabelProfile, error) {
	if p.withoutLabelNow == "" {
		return nil, nil
	}
	var out WithoutLabelProfile
	return &out, json.Unmarshal([]byte(p.withoutLabelNow), &out)
}

// SetWithoutLabel lets one EST profile answer at the address without a label as
// well, or no longer. current is the profile that answers there as the person
// saw it, empty for none. Only the way to the profile changes: its checks,
// names, approvals and refusals are those of its own address.
func (s *Server) SetWithoutLabel(ctx context.Context, actor, id string, on bool, current string) error {
	return s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		p, err := s.profile(ctx, tx, id)
		if err != nil {
			return err
		}
		if p.Protocol != ProtocolEST {
			return input("only an EST profile can answer at the address without a label")
		}
		var now string
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT id FROM scep_profiles WHERE without_label=1),'')`).Scan(&now); err != nil {
			return err
		}
		if now != current {
			return conflict("another profile answers at the address without a label now. Reload the page and look again")
		}
		if on == (now == id) {
			return nil
		}
		if on && !p.Enabled {
			return conflict("this profile is switched off, so no device would get an answer there. Choose Turn on for the profile first")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE scep_profiles SET without_label=0 WHERE without_label=1`); err != nil {
			return err
		}
		if on {
			if _, err := tx.ExecContext(ctx, `UPDATE scep_profiles SET without_label=1,updated_ms=? WHERE id=?`, store.Ms(s.now()), id); err != nil {
				return err
			}
		}
		return s.event(ctx, tx, actor, "scep_profile.without_label_changed", id, map[string]any{"on": on, "previous": now})
	})
}

// HasAddress says whether the server address is set. Every new profile needs it.
func (s *Server) HasAddress() bool { return s.opts.Origin != "" }

// OffersIntuneNames says whether a new profile can leave names to Intune.
func (s *Server) OffersIntuneNames() bool { return s.opts.IntuneNames }

// ESTAddress is the address of a profile. It is empty without a listener or
// without the server address, and it does not say that devices reach it.
func (s *Server) ESTAddress(id string) string {
	if s.opts.ESTOrigin == "" {
		return ""
	}
	return s.opts.ESTOrigin + estPrefix + id
}

// ServeEST answers a device. It must be reached over a TLS connection that ends
// in this process, because the client certificate is taken from there and from
// nowhere else.
func (s *Server) ServeEST(w http.ResponseWriter, r *http.Request) {
	s.ServeESTAt(w, r, nil)
}

// ServeESTAt keeps unmatched addresses on the listener, outside the tenant.
func (s *Server) ServeESTAt(w http.ResponseWriter, r *http.Request, unmatched *Attempts) {
	id, operation, ok := SplitESTPath(r.URL)
	if ok && id == "" {
		// Only the way to the profile is different. Without one it is as before.
		var err error
		if id, err = s.withoutLabel(r.Context()); err != nil {
			s.internal(w, err)
			return
		}
		ok = id != ""
	}
	if !ok || r.TLS == nil {
		unmatched.Missing(s.now(), r.RemoteAddr, ProtocolEST)
		Missing(w)
		return
	}
	method := http.MethodGet
	var read func(http.ResponseWriter, *http.Request, Profile)
	switch operation {
	case "cacerts":
		read = s.estCACerts
	case "csrattrs":
		read = s.estAttributes
	case "simpleenroll", "simplereenroll":
		method = http.MethodPost
	default: // fullcmc and serverkeygen are optional and not offered
		unmatched.Missing(s.now(), r.RemoteAddr, ProtocolEST)
		Missing(w)
		return
	}
	p, source, ok := s.inService(w, r, ProtocolEST, id, unmatched)
	if !ok {
		return
	}
	if r.Method != method {
		s.stoppedAt(r, p, "method")
		w.Header().Set("Allow", method)
		fail(w, http.StatusMethodNotAllowed, "use "+method+" for "+operation)
		return
	}
	if read != nil {
		read(w, r, p)
		return
	}
	s.estEnroll(w, r, p, source, unmatched)
}

// estCACerts returns the issuing CA and its parents. Another CA is only known
// from the certificates it has issued, and AD CS from its root certificates too.
func (s *Server) estCACerts(w http.ResponseWriter, r *http.Request, p Profile) {
	chain, err := s.issuerChain(r.Context(), p)
	if errors.Is(err, store.ErrNotFound) || (err == nil && len(chain) == 0) {
		s.stoppedAt(r, p, "ca")
		fail(w, http.StatusNotFound, "no CA certificate is available yet")
		return
	}
	if err != nil {
		s.stoppedAt(r, p, "internal")
		s.internal(w, err)
		return
	}
	s.writeCertificates(w, estCerts, chain)
}

// issuerChain is the issuing CA and its parents, or ErrNotFound as long as a
// public CA has issued nothing.
func (s *Server) issuerChain(ctx context.Context, p Profile) ([]*x509.Certificate, error) {
	if p.Issuer == issuerVernimp {
		return s.ca.Chain(ctx, s.db(), p.CAID)
	}
	var chain string
	err := s.db().QueryRowContext(ctx, latestIssuerChain, p.CAID).Scan(&chain)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	roots := ""
	if p.Issuer == issuerADCS { // the profile of the CA holds its root certificates
		ca, err := store.GetCAProfile(ctx, s.db(), p.CAID)
		if err != nil {
			return nil, err
		}
		roots = ca.IssuerRootsPEM
	}
	if chain+roots == "" {
		return nil, store.ErrNotFound
	}
	all, err := pki.ParseCertificatesPEM([]byte(chain + "\n" + roots))
	return unique(all), err
}

func unique(certs []*x509.Certificate) []*x509.Certificate {
	var out []*x509.Certificate
	for _, c := range certs {
		if !slices.ContainsFunc(out, c.Equal) {
			out = append(out, c)
		}
	}
	return out
}

// writeCertificates sends a certs-only PKCS #7 message in base64.
func (s *Server) writeCertificates(w http.ResponseWriter, kind string, certs []*x509.Certificate) bool {
	var ders bytes.Buffer
	for _, c := range certs {
		ders.Write(c.Raw)
	}
	data, err := pkcs7.DegenerateCertificate(ders.Bytes())
	if err != nil {
		s.internal(w, err)
		return false
	}
	s.writeBase64(w, kind, data)
	return true
}

// writeBase64 names the encoding as RFC 7030 did, because older clients look at
// it. RFC 8951 lets every other client ignore it.
func (s *Server) writeBase64(w http.ResponseWriter, kind string, data []byte) {
	w.Header().Set("Content-Transfer-Encoding", "base64")
	s.write(w, kind, []byte(base64.StdEncoding.EncodeToString(data)))
}

// estAttributes tells the device which keys the profile accepts, unless it
// accepts all of them.
func (s *Server) estAttributes(w http.ResponseWriter, r *http.Request, p Profile) {
	data, err := csrAttributes(p.KeyTypes)
	if err != nil {
		s.stoppedAt(r, p, "internal")
		s.internal(w, err)
		return
	}
	if data == nil {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.writeBase64(w, "application/csrattrs", data)
}

// csrAttributes encodes the CsrAttrs of RFC 8951 for a choice of key types: an
// attribute with the curves, and one with the RSA size. The type has no way to
// offer several sizes, so then it names only the algorithm.
func csrAttributes(allowed []string) ([]byte, error) {
	if !slices.ContainsFunc(slices.Concat(keyTypes, curveTypes), func(k string) bool { return !slices.Contains(allowed, k) }) {
		return nil, nil
	}
	type attribute struct {
		Type   asn1.ObjectIdentifier
		Values any `asn1:"set"`
	}
	var out []any
	var curves []asn1.ObjectIdentifier
	var sizes []int
	for _, k := range allowed {
		if oid, ok := curveOIDs[k]; ok {
			curves = append(curves, oid)
		} else {
			sizes = append(sizes, rsaSizes[k])
		}
	}
	if len(curves) > 0 {
		out = append(out, attribute{oidEC, curves})
	}
	switch len(sizes) {
	case 0:
	case 1:
		out = append(out, attribute{oidRSA, sizes})
	default:
		out = append(out, oidRSA)
	}
	return asn1.Marshal(out)
}

// estEnroll answers simpleenroll, which needs an enrollment secret, and
// simplereenroll, which needs the certificate being renewed.
func (s *Server) estEnroll(w http.ResponseWriter, r *http.Request, p Profile, source string, unmatched *Attempts) {
	m := &message{kind: wire.PKCSReq}
	secret := ""
	if strings.HasSuffix(r.URL.Path, "/simplereenroll") {
		m.kind = wire.RenewalReq
		if len(r.TLS.PeerCertificates) > 0 {
			m.signer = r.TLS.PeerCertificates[0]
		}
	} else if _, secret, _ = r.BasicAuth(); secret == "" {
		s.stoppedAt(r, p, "password")
		askSecret(w)
		return
	}
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/pkcs10" {
		s.stoppedAt(r, p, "content_type")
		fail(w, http.StatusUnsupportedMediaType, "send the certificate request as application/pkcs10")
		return
	}
	if ok, wait := s.profiles.Allow(p.ID); !ok {
		s.stoppedAt(r, p, "limit")
		tooMany(w, wait)
		return
	}
	body, answered, err := s.readBody(w, r, p, maxESTBody)
	if answered {
		return
	}
	if err != nil {
		s.stoppedAt(r, p, "body")
		fail(w, http.StatusBadRequest, "the request could not be read")
		return
	}
	t := s.enter()
	if t == nil {
		s.stoppedAt(r, p, "limit")
		busy(w)
		return
	}
	defer t.leave()
	answer, err := s.estDecide(r, p, m, body, secret, source)
	// Any client can complete TLS with a self-signed certificate. Only
	// an accepted renewal or a certificate reply clears earlier failures.
	clearAttempts := func() {
		s.Attempts.clear(source, p.Protocol, p.ID)
		unmatched.clear(source, ProtocolEST, "")
	}
	var no *refusal
	switch {
	case errors.As(err, &no):
		s.estRefuse(w, no)
	case err != nil:
		s.failed(w, r, p, err)
	case answer.status == wire.PENDING:
		if answer.renewal {
			clearAttempts()
		}
		w.Header().Set("Retry-After", "30")
		fail(w, http.StatusAccepted, "the certificate is being issued, repeat the request")
	default:
		if s.writeCertificates(w, estCerts+"; smime-type=certs-only", answer.certs[:1]) {
			clearAttempts()
		}
	}
}

func (s *Server) estDecide(r *http.Request, p Profile, m *message, body []byte, secret, source string) (reply, error) {
	req, err := parseEST(body, r.TLS)
	var answer reply
	if err == nil {
		// EST has no transactions. A device repeats a request with the same key.
		m.transaction, req.secret = req.key, secret
		if p.ordered() {
			err = s.settle(r.Context(), p.ID)
		}
		if err == nil {
			answer, err = s.decide(r.Context(), p, m, req)
		}
	}
	var no *refusal
	if errors.As(err, &no) {
		s.recordRefusal(r.Context(), p, m, req, no, source)
	}
	return answer, err
}

// parseEST reads the body of an enrollment. A challenge password in it is a
// proof that the request was made for this connection (RFC 7030, section 3.5).
func parseEST(body []byte, connection *tls.ConnectionState) (*request, error) {
	clean := strings.NewReplacer("\r", "", "\n", "", " ", "", "\t", "").Replace(string(body))
	der, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return nil, badCSR(causeCSR)
	}
	req, err := parseCSR(der, true)
	if err != nil || req.challenge == "" {
		return req, err
	}
	// Empty with TLS 1.3, which the EST listener does not offer.
	binding := connection.TLSUnique
	if len(binding) == 0 || subtle.ConstantTimeCompare([]byte(req.challenge), []byte(base64.StdEncoding.EncodeToString(binding))) != 1 {
		return req, badCSR(causeBinding)
	}
	return req, nil
}

func askSecret(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="est", charset="UTF-8"`)
	fail(w, http.StatusUnauthorized, "the enrollment secret is missing, wrong, used up or expired")
}

// estRefuse tells the device what it can correct in its request. Every other
// reason is only in the enrollment history.
func (s *Server) estRefuse(w http.ResponseWriter, no *refusal) {
	switch causeKind(no.cause) {
	case causeChallenge, causeChallengeUsed:
		askSecret(w)
	case causeAlgorithm, causeSignature, causeCSR, causeKeyType, causeCA, causeSubject, causeSubjectField, causeSAN, causeNoName, causeBinding, causeRenewalName, causeOpenName, causeAccount, causeContent, causeKeyLeaked, OrderRepeated:
		fail(w, http.StatusBadRequest, causeText(no.cause))
	case causeOrder, OrderDenied, OrderUnusable, OrderProfileChanged, OrderFailed, OrderClosed, OrderNotSent:
		if no.wait > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(no.wait.Seconds()))))
		}
		fail(w, http.StatusForbidden, "the CA did not issue the certificate, the reason is in the enrollment history of the profile")
	case causeLimit:
		w.Header().Set("Retry-After", "600")
		fail(w, http.StatusTooManyRequests, "too many requests")
	default:
		fail(w, http.StatusForbidden, "the enrollment was refused, the reason is in the enrollment history of the profile")
	}
}
