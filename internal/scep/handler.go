package scep

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/smallstep/pkcs7"

	"github.com/Rismondo-NET/VERNIMP/internal/ratelimit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	prefix = "/scep/"
	// maxQuery holds a message of maxMessage bytes in base64 with every
	// character escaped as in practice.
	maxQuery = 2 * maxMessage
)

// SplitPath returns the profile ID of an enrollment URL. Clients append the
// name of the original CGI program to the address they were given.
func SplitPath(u *url.URL) (string, bool) {
	rest, ok := strings.CutPrefix(u.Path, prefix)
	if !ok || u.RawPath != "" {
		return "", false
	}
	id, tail, _ := strings.Cut(rest, "/")
	switch tail {
	case "", "pkiclient.exe", "cgi-bin/pkiclient.exe":
	default:
		return "", false
	}
	return id, id != "" && len(id) <= 64
}

// Missing is the answer for every address that is not in service. An unknown,
// a disabled and another tenant's profile look the same.
func Missing(w http.ResponseWriter) {
	fail(w, http.StatusNotFound, "no enrollment service at this address")
}

func fail(w http.ResponseWriter, status int, text string) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, text+"\n")
}

// ServeHTTP answers over TLS.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.ServeSCEP(w, r, nil) }

// AllowsPlain says whether the profile answers without TLS. SCEP protects its
// messages itself, but plain HTTP shows names and lets an attacker on the path
// substitute the CA certificate for a device that does not compare fingerprints.
func (s *Server) AllowsPlain(ctx context.Context, u *url.URL) bool {
	id, ok := SplitPath(u)
	if !ok {
		return false
	}
	p, err := s.profile(ctx, s.db(), id)
	return err == nil && p.Enabled && p.AllowHTTP
}

// inService finds the profile behind an address and applies the limit for the
// source, which it returns. Without ok the request has been answered.
func (s *Server) inService(w http.ResponseWriter, r *http.Request, protocol, id string, unmatched *Attempts) (p Profile, source string, ok bool) {
	source, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		source = r.RemoteAddr
	}
	p, err = s.profile(r.Context(), s.db(), id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internal(w, err)
		return p, source, false
	}
	if err != nil || !p.Enabled || p.Protocol != protocol || (protocol == ProtocolSCEP && p.RAExpiresAt == nil) {
		if err != nil {
			unmatched.Missing(s.now(), r.RemoteAddr, protocol)
		} else {
			// Keep the protocol the device used, even if the profile expects the other one.
			s.Attempts.record(s.now(), r.RemoteAddr, protocol, p.ID, "unavailable")
		}
		Missing(w)
		return p, source, false
	}
	// The limit comes after the lookup. Otherwise repeated requests would tell a
	// disabled profile from an unknown one, which has no server to count them.
	allowed, wait := s.sources.Allow(ratelimit.SourceKey(source))
	if !allowed {
		s.stoppedAt(r, p, "limit")
		tooMany(w, wait)
	}
	return p, source, allowed
}

func tooMany(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
	fail(w, http.StatusTooManyRequests, "too many requests")
}

// ServeSCEP keeps unmatched addresses on the listener, outside the tenant.
func (s *Server) ServeSCEP(w http.ResponseWriter, r *http.Request, unmatched *Attempts) {
	arrived := s.now()
	id, ok := SplitPath(r.URL)
	if !ok {
		unmatched.Missing(s.now(), r.RemoteAddr, ProtocolSCEP)
		Missing(w)
		return
	}
	p, host, ok := s.inService(w, r, ProtocolSCEP, id, unmatched)
	if !ok {
		return
	}
	if len(r.URL.RawQuery) > maxQuery {
		s.stoppedAt(r, p, "size")
		fail(w, http.StatusRequestURITooLong, "the request is too large")
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query["operation"]) != 1 || len(query["message"]) > 1 {
		s.stoppedAt(r, p, "operation")
		fail(w, http.StatusBadRequest, "one SCEP operation is required")
		return
	}
	operation := query.Get("operation")
	if r.Method != http.MethodGet && (r.Method != http.MethodPost || operation != "PKIOperation") {
		s.stoppedAt(r, p, "method")
		w.Header().Set("Allow", "GET, POST")
		fail(w, http.StatusMethodNotAllowed, "use GET, or POST for PKIOperation")
		return
	}
	switch operation {
	case "GetCACaps":
		caps := []string{"AES", "POSTPKIOperation", "SCEPStandard", "SHA-256", "SHA-512"}
		if p.AllowRenewal {
			caps = append(caps, "Renewal")
		}
		// Without this name, a device that has nothing better stops before it sends a request.
		if p.Allow3DES {
			caps = append(caps, "DES3")
		}
		s.write(w, "text/plain", []byte(strings.Join(caps, "\n")+"\n"))
	case "GetCACert":
		data, kind, err := s.caCertificates(r.Context(), p)
		if errors.Is(err, errMissing) || errors.Is(err, store.ErrNotFound) {
			s.stoppedAt(r, p, "ca")
			Missing(w)
			return
		}
		if err != nil {
			s.stoppedAt(r, p, "internal")
			s.internal(w, err)
			return
		}
		s.write(w, kind, data)
	case "PKIOperation":
		s.pkiOperation(w, r, p, query.Get("message"), host, arrived)
	default:
		s.stoppedAt(r, p, "operation")
		fail(w, http.StatusBadRequest, "this SCEP operation is not supported")
	}
}

func (s *Server) pkiOperation(w http.ResponseWriter, r *http.Request, p Profile, message, host string, arrived time.Time) {
	if ok, wait := s.profiles.Allow(p.ID); !ok {
		s.stoppedAt(r, p, "limit")
		tooMany(w, wait)
		return
	}
	var raw []byte
	var err error
	if r.Method == http.MethodPost {
		var answered bool
		if raw, answered, err = s.readBody(w, r, p, maxMessage); answered {
			return
		}
	} else {
		// Some clients send base64 without escaping the plus sign, and some
		// break it into lines.
		clean := strings.NewReplacer(" ", "+", "\r", "", "\n", "").Replace(message)
		if raw, err = base64.StdEncoding.DecodeString(clean); err != nil {
			raw, err = base64.RawStdEncoding.DecodeString(clean)
		}
		if len(raw) > maxMessage {
			s.stoppedAt(r, p, "size")
			fail(w, http.StatusRequestEntityTooLarge, "the message is too large")
			return
		}
	}
	if err != nil || len(raw) == 0 {
		s.stoppedAt(r, p, "body")
		fail(w, http.StatusBadRequest, "the message could not be read")
		return
	}
	// Decryption and signing are the expensive part of an anonymous request.
	t := s.enter()
	if t == nil {
		s.stoppedAt(r, p, "limit")
		busy(w)
		return
	}
	defer t.leave()
	data, err := s.operate(r.Context(), p, raw, host, t, arrived)
	if err != nil {
		s.failed(w, r, p, err)
		return
	}
	s.write(w, pkiType, data)
}

// readBody reads a request body of at most limit bytes. answered says that it
// was refused already.
func (s *Server) readBody(w http.ResponseWriter, r *http.Request, p Profile, limit int64) (raw []byte, answered bool, err error) {
	if r.Header.Get("Content-Encoding") != "" {
		s.stoppedAt(r, p, "encoding")
		fail(w, http.StatusUnsupportedMediaType, "send the message without content encoding")
		return nil, true, nil
	}
	raw, err = io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		s.stoppedAt(r, p, "size")
		fail(w, http.StatusRequestEntityTooLarge, "the message is too large")
		return nil, true, nil
	}
	return raw, false, err
}

// failed answers a request that has no outcome.
func (s *Server) failed(w http.ResponseWriter, r *http.Request, p Profile, err error) {
	switch {
	case errors.Is(err, errGone): // nobody reads an answer
	case errors.Is(err, errBusy):
		s.stoppedAt(r, p, "limit")
		busy(w)
	case errors.Is(err, errUnreadable):
		s.stoppedAt(r, p, "scep_message")
		fail(w, http.StatusBadRequest, "the message is not a readable SCEP message")
	case errors.Is(err, errMissing):
		s.stoppedAt(r, p, "unavailable")
		Missing(w)
	case errors.Is(err, errHeld):
		s.stoppedAt(r, p, "paused")
		w.Header().Set("Retry-After", "60")
		fail(w, http.StatusServiceUnavailable, "enrollment is paused")
	case errors.Is(err, errLater):
		w.Header().Set("Retry-After", "60")
		fail(w, http.StatusServiceUnavailable, "the challenge could not be checked, try again later")
	default:
		s.stoppedAt(r, p, "internal")
		s.internal(w, err)
	}
}

func busy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "2")
	fail(w, http.StatusServiceUnavailable, "busy")
}

// turn is one of the few places for decrypting, signing and storing. Whoever
// waits for Microsoft gives it back meanwhile. Otherwise a few requests to one
// Intune profile would stop every other profile.
type turn struct {
	places chan struct{}
	held   bool
}

// enter returns nil when every place is taken.
func (s *Server) enter() *turn {
	select {
	case s.busy <- struct{}{}:
		return &turn{s.busy, true}
	default:
		return nil
	}
}

func (t *turn) leave() {
	if t.held {
		t.held = false
		<-t.places
	}
}

// outside runs work without the place and takes one again afterwards.
func (t *turn) outside(ctx context.Context, work func() error) error {
	t.leave()
	err := work()
	select {
	case t.places <- struct{}{}:
		t.held = true
		return err
	case <-ctx.Done():
		return errors.Join(ctx.Err(), err)
	}
}

func (s *Server) write(w http.ResponseWriter, kind string, data []byte) {
	h := w.Header()
	h.Set("Content-Type", kind)
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) internal(w http.ResponseWriter, err error) {
	s.opts.Log.Error("an enrollment request failed", "error", err.Error())
	w.Header().Set("Retry-After", "30")
	fail(w, http.StatusInternalServerError, "the request could not be completed")
}

// caCertificates returns the registration authority followed by the issuing CA
// and its parents. A public CA is only known from the certificates it has issued,
// so before the first one there is only the registration authority.
func (s *Server) caCertificates(ctx context.Context, p Profile) ([]byte, string, error) {
	credentials, err := s.credentials(ctx, s.db(), p)
	if err != nil {
		return nil, "", err
	}
	ra := credentials[0].cert
	read := s.issuerChain
	if p.RegistrationCertificateID != "" {
		read = s.registrationChain
	}
	chain, err := read(ctx, p)
	if err != nil && !(p.Issuer == issuerACME && errors.Is(err, store.ErrNotFound)) {
		return nil, "", err
	}
	if len(chain) == 0 {
		return ra.Raw, "application/x-x509-ca-cert", nil
	}
	var ders bytes.Buffer
	ders.Write(ra.Raw)
	for _, c := range chain {
		ders.Write(c.Raw)
	}
	data, err := pkcs7.DegenerateCertificate(ders.Bytes())
	return data, "application/x-x509-ca-ra-cert", err
}
