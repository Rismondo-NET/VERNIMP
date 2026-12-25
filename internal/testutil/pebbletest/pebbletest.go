// Package pebbletest runs Pebble (Let's Encrypt's test CA) and challtestsrv
// (its DNS server) inside the test process, built from the pinned modules, so
// issuance tests run the real DNS-01 flow without any network access.
//
// challtestsrv registers its DNS handler on the process-wide default mux, so
// tests using this harness must not run in parallel within one package.
package pebbletest

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/letsencrypt/challtestsrv"
	"github.com/letsencrypt/pebble/v2/acme"
	"github.com/letsencrypt/pebble/v2/ca"
	"github.com/letsencrypt/pebble/v2/db"
	"github.com/letsencrypt/pebble/v2/va"
	"github.com/letsencrypt/pebble/v2/wfe"
	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// ACME path prefixes of Pebble's front end.
const (
	PathDirectory      = "/dir"
	PathNewOrder       = "/order-plz"
	PathOrder          = "/my-order/"
	PathFinalize       = "/finalize-order/"
	PathAccount        = "/sign-me-up"
	PathCertificate    = "/certZ/"
	PathRenewalInfo    = "/draft-ietf-acme-ari-03/renewalInfo/"
	PathSetRenewalInfo = "/set-renewal-info/"
)

// FaultMode says what an injected fault does.
type FaultMode int

// Fault modes.
const (
	DropBeforeServing     FaultMode = iota // close the connection, Pebble never sees the request
	DropAfterServing                       // Pebble processes the request, the response is lost
	RespondRateLimited                     // 429 with Retry-After
	RespondUnavailable                     // 503
	RespondRejected                        // 400 rejectedIdentifier: the CA refuses for good
	RespondTooManyUntyped                  // 429 with Retry-After and a problem type that says nothing about rate limits
	RespondWith                            // Status and Body as given, as a gateway in front of the CA answers
	ServeLate                              // Pebble gets the request after Delay of real time
)

// Fault is applied to the next Times requests whose path starts with Path.
type Fault struct {
	Path       string
	Mode       FaultMode
	Times      int
	RetryAfter string
	Status     int
	Body       string
	Delay      time.Duration
}

// Server is a running lab CA with its DNS server.
type Server struct {
	DirectoryURL  string
	TLSRootsPEM   string       // trust anchor of the ACME HTTPS endpoint
	IssuerRootPEM string       // root that issued certificates chain to
	ManagementURL string       // challtestsrv management API
	ARIManagement http.Handler // Pebble admin handler, called in-process by tests
	DNSAddress    string

	dnsSrv *challtestsrv.ChallSrv
	orders *db.MemoryStore

	mu             sync.Mutex
	requests       []string
	registrations  int // newAccount requests that carried an External Account Binding
	lookups        int // newAccount requests that only asked for an existing account
	faults         []*Fault
	txtLog         []string
	orderReplaces  []string
	orderProfiles  []string
	ariDisabled    bool
	profilesHidden bool
	date           func() time.Time
	noDate         bool
}

// ExpireAuthorizations ages the authorizations of an issued certificate
// between orders. Even at 0% reuse, Pebble v2.10.3 reuses on a draw of zero.
func (s *Server) ExpireAuthorizations(t testing.TB, serial string) {
	t.Helper()
	// Pebble indexes whole bytes. Stored hex serials omit leading zeroes.
	if len(serial)%2 != 0 {
		serial = "0" + serial
	}
	order, err := s.orders.GetOrderByIssuedSerial(serial)
	if err != nil {
		t.Fatal(err)
	}
	order.RLock()
	defer order.RUnlock()
	if len(order.AuthorizationObjects) == 0 {
		t.Fatal("pebbletest: issued order has no authorizations")
	}
	expired := time.Unix(1, 0).UTC()
	for _, authz := range order.AuthorizationObjects {
		authz.Lock()
		authz.ExpiresDate = expired
		authz.Expires = expired.Format(time.RFC3339)
		authz.Unlock()
	}
}

// AuthorizationName is the name that the authorization at url is for. Pebble
// lists the authorizations of an order in random order.
func (s *Server) AuthorizationName(url string) string {
	a := s.orders.GetAuthorizationByID(url[strings.LastIndexByte(url, '/')+1:])
	if a == nil {
		return ""
	}
	a.RLock()
	defer a.RUnlock()
	return a.Identifier.Value
}

// Validating counts the challenges the CA was asked to look at and still does.
func (s *Server) Validating() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	open := map[string]bool{} // a challenge that was polled is there more than once
	for _, path := range s.requests {
		id, ok := strings.CutPrefix(path, "/chalZ/")
		c := s.orders.GetChallengeByID(id)
		if !ok || c == nil {
			continue
		}
		c.RLock()
		if c.Status == acme.StatusProcessing {
			open[id] = true
		}
		c.RUnlock()
	}
	return len(open)
}

// SetDate makes the Date header of every response the CA's clock as now reports
// it; without it the header carries the real time. Certificates are dated with
// the real time either way.
func (s *Server) SetDate(now func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.date = now
}

// OmitDate makes the CA answer without a Date header, or with one again.
func (s *Server) OmitDate(omit bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.noDate = omit
}

func (s *Server) setDate(w http.ResponseWriter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.noDate:
		w.Header()["Date"] = nil // keeps net/http from adding one
	case s.date != nil:
		w.Header().Set("Date", s.date().UTC().Format(http.TimeFormat))
	}
}

// Start launches both servers and stops them when the test ends.
func Start(t testing.TB) *Server { return StartWithValidity(t, 0) }

// StartWithValidity sets the default profile's leaf validity. Zero uses Pebble's default.
func StartWithValidity(t testing.TB, validity time.Duration) *Server {
	t.Helper()
	return start(t, validity, nil, "ecdsa")
}

// StartRSA supplies an RSA root and issuer for devices that require an RSA chain.
func StartRSA(t testing.TB, validity time.Duration) *Server {
	t.Helper()
	return start(t, validity, nil, "rsa")
}

// StartEAB launches a CA that registers an account only with External Account
// Binding. keys maps a key ID to its HMAC key in base64url without padding.
func StartEAB(t testing.TB, validity time.Duration, keys map[string]string) *Server {
	t.Helper()
	return startWith(t, validity, keys, "ecdsa", "0")
}

// StartWithAuthorizationReuse launches a CA that always reuses a valid
// authorization for the same account and identifier (PEBBLE_AUTHZREUSE=100).
// The first order for a name is still validated for real.
func StartWithAuthorizationReuse(t testing.TB, validity time.Duration) *Server {
	t.Helper()
	return startWith(t, validity, nil, "ecdsa", "100")
}

func start(t testing.TB, validity time.Duration, eabKeys map[string]string, keyAlgorithm string) *Server {
	t.Helper()
	return startWith(t, validity, eabKeys, keyAlgorithm, "0")
}

// StartWithPorts launches a CA that asks for HTTP-01 and TLS-ALPN-01 answers on
// these ports instead of 80 and 443. A name has no address until SetAddresses gives it one.
func StartWithPorts(t testing.TB, httpPort, tlsPort int) *Server {
	t.Helper()
	s := startOn(t, 0, nil, "ecdsa", "0", httpPort, tlsPort)
	s.dnsSrv.SetDefaultDNSIPv4("")
	s.dnsSrv.SetDefaultDNSIPv6("")
	return s
}

// SetAddresses gives a name exactly these A and AAAA records.
func (s *Server) SetAddresses(name string, addresses ...string) {
	var v4, v6 []string
	for _, a := range addresses {
		if strings.Contains(a, ":") {
			v6 = append(v6, a)
		} else {
			v4 = append(v4, a)
		}
	}
	s.dnsSrv.DeleteDNSARecord(name)
	s.dnsSrv.DeleteDNSAAAARecord(name)
	s.dnsSrv.AddDNSARecord(name, v4)
	s.dnsSrv.AddDNSAAAARecord(name, v6)
}

func startWith(t testing.TB, validity time.Duration, eabKeys map[string]string, keyAlgorithm, authzReuse string) *Server {
	t.Helper()
	return startOn(t, validity, eabKeys, keyAlgorithm, authzReuse, 80, 443)
}

func startOn(t testing.TB, validity time.Duration, eabKeys map[string]string, keyAlgorithm, authzReuse string, httpPort, tlsPort int) *Server {
	t.Helper()
	// Pebble reads these at construction. They only remove random delays and
	// random behaviour; validation itself stays real.
	t.Setenv("PEBBLE_VA_NOSLEEP", "1")
	t.Setenv("PEBBLE_WFE_NONCEREJECT", "0")
	t.Setenv("PEBBLE_AUTHZREUSE", authzReuse)

	s := &Server{}
	s.startDNS(t)

	quiet := log.New(io.Discard, "", 0)
	store := db.NewMemoryStore()
	s.orders = store
	profile := ca.Profile{Description: "test"}
	if validity > 0 {
		// Pebble uses an inclusive end (NotAfter = NotBefore + period - 1s).
		profile.ValidityPeriod = uint64(validity/time.Second) + 1
	}
	authority := ca.New(quiet, store, "", keyAlgorithm, 0, 1, map[string]ca.Profile{"default": profile})
	validator := va.New(quiet, httpPort, tlsPort, false, s.DNSAddress, store)
	for kid, key := range eabKeys {
		if err := store.AddExternalAccountKeyByID(kid, key); err != nil {
			t.Fatalf("pebbletest: EAB key: %v", err)
		}
	}
	front := wfe.New(quiet, store, validator, authority, []string{"pebble.test"}, false, eabKeys != nil, 0, 0)
	s.ARIManagement = front.ManagementHandler()
	srv := httptest.NewUnstartedServer(s.intercept(front.Handler()))
	srv.Config.ErrorLog = quiet
	srv.StartTLS()
	t.Cleanup(srv.Close)

	s.DirectoryURL = srv.URL + wfe.DirectoryPath
	s.TLSRootsPEM = pemCert(srv.Certificate())
	root := authority.GetRootCert(0)
	s.IssuerRootPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.DER}))
	return s
}

func pemCert(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// listenDNS binds both transports and keeps them bound through activation.
// Windows reserves some port ranges for just one transport; keep rejected UDP
// ports until the search ends so the allocator cannot return them again.
func listenDNS(t testing.TB) (net.PacketConn, net.Listener) {
	t.Helper()
	var rejected []net.PacketConn
	defer func() {
		for _, u := range rejected {
			_ = u.Close()
		}
	}()
	var lastErr error
	for range 2000 {
		u, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("pebbletest: listen UDP: %v", err)
		}
		l, err := net.Listen("tcp", u.LocalAddr().String())
		if err == nil {
			// Also cover construction or activation failures before Shutdown.
			t.Cleanup(func() { _ = l.Close(); _ = u.Close() })
			return u, l
		}
		lastErr = err
		rejected = append(rejected, u)
	}
	t.Fatalf("pebbletest: no free TCP+UDP port: %v", lastErr)
	return nil, nil
}

func (s *Server) startDNS(t testing.TB) {
	t.Helper()
	udp, tcp := listenDNS(t)
	s.DNSAddress = tcp.Addr().String()
	// Run would reopen both addresses asynchronously and only log bind failures;
	// serve the same handler on the sockets we already own instead. New installs
	// it on the default mux of the process, where the handler of the server
	// started last would answer for every other one. Each gets a mux of its own.
	defaultMux.Lock()
	shared, own := dns.DefaultServeMux, dns.NewServeMux()
	dns.DefaultServeMux = own
	srv, err := challtestsrv.New(challtestsrv.Config{Log: log.New(io.Discard, "", 0), DNSAddrs: []string{s.DNSAddress}})
	dns.DefaultServeMux = shared
	defaultMux.Unlock()
	if err != nil {
		t.Fatalf("pebbletest: challtestsrv: %v", err)
	}
	s.dnsSrv = srv
	activateDNS(t, &dns.Server{Net: "udp", PacketConn: udp, Handler: own})
	activateDNS(t, &dns.Server{Net: "tcp", Listener: tcp, Handler: own})

	// The same routes and bodies as the management API of pebble-challtestsrv,
	// whose handlers live in a main package and cannot be imported.
	mux := http.NewServeMux()
	handle := func(path string, fn func(host, value string)) {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			var body struct{ Host, Value string }
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Host == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fn(body.Host, body.Value)
		})
	}
	handle("/set-txt", func(host, value string) {
		s.mu.Lock()
		s.txtLog = append(s.txtLog, "set "+dns.Fqdn(host))
		s.mu.Unlock()
		srv.AddDNSTXTRecord(host, value)
	})
	handle("/clear-txt", func(host, _ string) {
		s.mu.Lock()
		s.txtLog = append(s.txtLog, "clear "+dns.Fqdn(host))
		s.mu.Unlock()
		srv.DeleteDNSTXTRecord(host)
	})
	mgmt := httptest.NewServer(mux)
	t.Cleanup(mgmt.Close)
	s.ManagementURL = mgmt.URL
}

var defaultMux sync.Mutex // held while a server installs its DNS handler

func activateDNS(t testing.TB, srv *dns.Server) {
	t.Helper()
	started := make(chan struct{})
	done := make(chan error, 1)
	srv.ReadTimeout, srv.WriteTimeout = time.Second, time.Second // match challtestsrv
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { done <- srv.ActivateAndServe() }()
	select {
	case err := <-done:
		t.Fatalf("pebbletest: activate DNS over %s: %v", srv.Net, err)
	case <-started:
		t.Cleanup(func() {
			if err := srv.Shutdown(); err != nil {
				t.Errorf("pebbletest: stop DNS over %s: %v", srv.Net, err)
			}
			if err := <-done; err != nil {
				t.Errorf("pebbletest: serve DNS over %s: %v", srv.Net, err)
			}
		})
	}
}

// TXT returns the records currently served for fqdn.
func (s *Server) TXT(fqdn string) []string { return s.dnsSrv.GetDNSTXTRecords(fqdn) }

// SetTXT serves a TXT record from the lab DNS server, as another DNS provider
// would publish it; ClearTXT removes every record at the name.
func (s *Server) SetTXT(fqdn, value string) { s.dnsSrv.AddDNSTXTRecord(fqdn, value) }

// ClearTXT removes every TXT record at fqdn.
func (s *Server) ClearTXT(fqdn string) { s.dnsSrv.DeleteDNSTXTRecord(fqdn) }

// AddCNAME makes the lab DNS server answer host with an alias to target.
func (s *Server) AddCNAME(host, target string) { s.dnsSrv.AddDNSCNAMERecord(host, target) }

// RemoveCNAME takes back AddCNAME.
func (s *Server) RemoveCNAME(host string) { s.dnsSrv.DeleteDNSCNAMERecord(host) }

// TXTLog returns the management operations in order.
func (s *Server) TXTLog() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.txtLog...)
}

// Inject adds a fault.
func (s *Server) Inject(f Fault) {
	if f.Times == 0 {
		f.Times = 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.faults = append(s.faults, &f)
}

// ClearFaults removes every fault that has not been used up.
func (s *Server) ClearFaults() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.faults = nil
}

// Requests counts ACME requests whose path starts with prefix ("" = all).
func (s *Server) Requests(prefix string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, p := range s.requests {
		if strings.HasPrefix(p, prefix) {
			n++
		}
	}
	return n
}

// Registrations counts newAccount requests that carried an External Account
// Binding, whether or not Pebble got to see them.
func (s *Server) Registrations() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.registrations
}

// Lookups counts newAccount requests that only asked for an existing account.
func (s *Server) Lookups() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lookups
}

func (s *Server) captureAccount(r *http.Request) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	var jws struct {
		Payload string `json:"payload"`
	}
	var account struct {
		OnlyReturnExisting     bool            `json:"onlyReturnExisting"`
		ExternalAccountBinding json.RawMessage `json:"externalAccountBinding"`
	}
	if json.Unmarshal(raw, &jws) != nil {
		return
	}
	payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil || json.Unmarshal(payload, &account) != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(account.ExternalAccountBinding) > 0 {
		s.registrations++
	}
	if account.OnlyReturnExisting {
		s.lookups++
	}
}

func (s *Server) take(path string) *Fault {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, path)
	for _, f := range s.faults {
		if f.Times > 0 && strings.HasPrefix(path, f.Path) {
			f.Times--
			return f
		}
	}
	return nil
}

// DisableARI removes the optional renewalInfo directory member.
func (s *Server) DisableARI() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ariDisabled = true
}

// OrderReplacements returns only the public certificate identifiers from orders.
func (s *Server) OrderReplacements() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.orderReplaces...)
}

// HideProfiles removes ACME profile metadata without changing Pebble's default.
func (s *Server) HideProfiles() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profilesHidden = true
}

func (s *Server) OrderProfiles() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.orderProfiles...)
}

func (s *Server) captureOrder(r *http.Request) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	var jws struct {
		Payload string `json:"payload"`
	}
	var order struct {
		Replaces string `json:"replaces"`
		Profile  string `json:"profile"`
	}
	if json.Unmarshal(raw, &jws) == nil {
		if payload, err := base64.RawURLEncoding.DecodeString(jws.Payload); err == nil && json.Unmarshal(payload, &order) == nil {
			s.mu.Lock()
			s.orderReplaces = append(s.orderReplaces, order.Replaces)
			s.orderProfiles = append(s.orderProfiles, order.Profile)
			s.mu.Unlock()
		}
	}
}

func (s *Server) intercept(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f := s.take(r.URL.Path)
		s.setDate(w)
		if r.URL.Path == PathNewOrder && r.Method == http.MethodPost {
			s.captureOrder(r)
		}
		if r.URL.Path == PathAccount && r.Method == http.MethodPost {
			s.captureAccount(r)
		}
		if f == nil {
			s.mu.Lock()
			disabled := s.ariDisabled
			hideProfiles := s.profilesHidden
			s.mu.Unlock()
			if (disabled || hideProfiles) && r.URL.Path == PathDirectory {
				recorder := httptest.NewRecorder()
				next.ServeHTTP(recorder, r)
				var directory map[string]json.RawMessage
				if recorder.Code == http.StatusOK && json.Unmarshal(recorder.Body.Bytes(), &directory) == nil {
					if disabled {
						delete(directory, "renewalInfo")
					}
					if hideProfiles {
						var meta map[string]json.RawMessage
						if json.Unmarshal(directory["meta"], &meta) == nil {
							delete(meta, "profiles")
							if encoded, err := json.Marshal(meta); err == nil {
								directory["meta"] = encoded
							}
						}
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(directory)
					return
				}
			}
			next.ServeHTTP(w, r)
			return
		}
		if f.RetryAfter != "" {
			w.Header().Set("Retry-After", f.RetryAfter)
		}
		switch f.Mode {
		case RespondWith:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(f.Status)
			_, _ = io.WriteString(w, f.Body)
		case ServeLate:
			_ = clock.Real().Sleep(r.Context(), f.Delay)
			next.ServeHTTP(w, r)
		case DropBeforeServing:
			panic(http.ErrAbortHandler)
		case DropAfterServing:
			next.ServeHTTP(httptest.NewRecorder(), r)
			panic(http.ErrAbortHandler)
		case RespondRateLimited:
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"type":"urn:ietf:params:acme:error:rateLimited","detail":"slow down","status":429}`)
		case RespondUnavailable:
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"type":"urn:ietf:params:acme:error:serverInternal","detail":"maintenance","status":503}`)
		case RespondTooManyUntyped:
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"type":"urn:ietf:params:acme:error:serverInternal","detail":"too many requests","status":429}`)
		case RespondRejected:
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"type":"urn:ietf:params:acme:error:rejectedIdentifier","detail":"refused for this test","status":400}`)
		}
	})
}
