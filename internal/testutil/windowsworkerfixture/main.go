// windowsworkerfixture hosts the real worker handler on loopback for Pester.
// The enrolment code goes only to the parent test process over a private pipe.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// fixtureHostname is the name the loopback host enrols with.
const fixtureHostname = "windows-worker.lab.test"

func check(err error) {
	if err != nil {
		panic("worker fixture could not complete setup: " + err.Error())
	}
}

// The real adapter derives the LDAPS endpoint from the binding. Keep its
// checks and redirect only the fixture's live probe to a listener we own.
type fixtureAdapter struct {
	*hostagent.Adapter
	port int
}

func (a *fixtureAdapter) InitializationEndpoint(b adapters.Binding) (adapters.Endpoint, bool) {
	ep, ok := a.Adapter.InitializationEndpoint(b)
	if !ok || ep.Host != fixtureHostname || ep.Port != 636 {
		return adapters.Endpoint{}, false
	}
	ep.Port = a.port
	return ep, true
}

func newApp(ctx context.Context, dir, database string, clk clock.Clock, probePort int) *app.App {
	check(os.Mkdir(dir, 0o700))
	kek := make([]byte, 32)
	_, err := rand.Read(kek)
	check(err)
	kekFile := filepath.Join(dir, "kek")
	check(os.WriteFile(kekFile, kek, 0o600))
	clear(kek)
	// A server does not make its own database.
	empty, err := store.Open(ctx, filepath.Join(dir, database))
	check(err)
	check(empty.Close())
	a, err := app.New(ctx, app.Config{
		Database: filepath.Join(dir, database), KEKFile: kekFile,
		BootstrapTokenFile: filepath.Join(dir, "bootstrap"), WorkerListen: "127.0.0.1:0",
		// The enrolled host's name lets the internal CA sign the lab version
		// of its LDAPS place, which must name the controller exactly.
		AllowedHosts: []string{"127.0.0.1", "localhost", "different.lab.test", fixtureHostname}, LabNetworks: []string{"127.0.0.0/8"},
	}, app.Options{
		Clock: clk, Adapters: adapters.NewRegistry(&fixtureAdapter{Adapter: hostagent.New(), port: probePort}), WorkerAdapter: hostagent.Type,
		Log: logging.New(io.Discard, slog.LevelError), Version: "windows-worker-test",
	})
	check(err)
	// Commands drive the fake clock. Complete each pass before reporting
	// success so the next command never races the previous database write.
	a.Engine.Concurrency = 1
	check(a.EnsureInternalCA(ctx))
	return a
}

func listen(a *app.App, host string, clk clock.Clock, handler http.Handler) *httptest.Server {
	issued, err := a.CA.IssueServer([]string{host}, clk.Now(), 30*24*time.Hour)
	check(err)
	defer issued.Key.Zero()
	pair, err := tls.X509KeyPair(issued.CertPEM, issued.Key.Reveal())
	check(err)
	return listenPair(a, pair, handler)
}

func listenPair(a *app.App, pair tls.Certificate, handler http.Handler) *httptest.Server {
	roots := x509.NewCertPool()
	roots.AddCert(a.CA.Certificate())
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequestClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	return server
}

func faultPair(now time.Time, kind string) (tls.Certificate, *x509.Certificate) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Disposable VERNIMP TLS test root"},
		NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	check(err)
	root, err = x509.ParseCertificate(der)
	check(err)
	parent, signer := root, rootKey
	var intermediate []byte
	if kind == "intermediate" {
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		check(err)
		ca := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Disposable VERNIMP TLS intermediate"},
			NotBefore: root.NotBefore, NotAfter: root.NotAfter, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		intermediate, err = x509.CreateCertificate(rand.Reader, ca, root, &signer.PublicKey, rootKey)
		check(err)
		parent, err = x509.ParseCertificate(intermediate)
		check(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(3), DNSNames: []string{"localhost"}, NotBefore: root.NotBefore,
		NotAfter: root.NotAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	switch kind {
	case "expired":
		leaf.NotAfter = now.Add(-time.Hour)
	case "usage":
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err = x509.CreateCertificate(rand.Reader, leaf, parent, &key.PublicKey, signer)
	check(err)
	pair := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	if intermediate != nil {
		pair.Certificate = append(pair.Certificate, intermediate)
	}
	return pair, root
}

// Seed an already-issued lab version (no ACME/DNS transaction). The real
// lifecycle service still creates the consumer, approval, pairing and job.
func queueDelivery(ctx context.Context, a *app.App, admin lifecycle.Acting, h workerchan.Host, now time.Time) {
	crt, version := seedVersion(ctx, a, "loopback delivery", "localhost", now)
	cn, err := admin.CreateConsumer(ctx, lifecycle.ConsumerInput{Name: "test worker", Adapter: hostagent.Type, ConnectionProfileID: h.ConnectionID, Environment: "lab"})
	check(err)
	_, err = admin.CreateApproval(ctx, approval.CreateInput{Kind: approval.SingleUse, Action: approval.ActionPair, Reason: "loopback worker fixture",
		Objects: []approval.Ref{{Type: "certificate", ID: crt.ID}, {Type: "consumer", ID: cn.ID}, approval.PairRef("rdgw", nil), {Type: "worker_host", ID: h.ID}}})
	check(err)
	_, err = admin.CreateBinding(ctx, lifecycle.BindingInput{ConsumerID: cn.ID, CertificateID: crt.ID, Kind: "rdgw", Endpoints: []store.Endpoint{{Host: "127.0.0.1", Port: 443, SNI: "localhost"}}})
	check(err)
	_, _, _, err = admin.Redeploy(ctx, version.ID, cn.ID, "fixture-delivery")
	check(err)
}

// pairLDAPS pairs a lab certificate with the LDAPS place of the confirmed
// host through the real lifecycle service, so a preflight can be queued. It
// queues no delivery: nothing is offered for the host to write. The place
// names the host itself as its domain controller, as the service requires;
// no test resolves that name or connects to it, the agent's readers are
// test doubles.
func pairLDAPS(ctx context.Context, a *app.App, admin lifecycle.Acting, h workerchan.Host, now time.Time) (string, string) {
	crt, _ := seedVersion(ctx, a, "loopback directory", h.Hostname, now)
	cn, err := admin.CreateConsumer(ctx, lifecycle.ConsumerInput{Name: "test directory", Adapter: hostagent.Type, ConnectionProfileID: h.ConnectionID, Environment: "lab"})
	check(err)
	params := map[string]string{"dc_fqdn": h.Hostname}
	_, err = admin.CreateApproval(ctx, approval.CreateInput{Kind: approval.SingleUse, Action: approval.ActionPair, Reason: "loopback worker fixture",
		Objects: []approval.Ref{{Type: "certificate", ID: crt.ID}, {Type: "consumer", ID: cn.ID}, approval.PairRef(workerchan.LDAPSBinding, params), {Type: "worker_host", ID: h.ID}}})
	check(err)
	b, err := admin.CreateBinding(ctx, lifecycle.BindingInput{ConsumerID: cn.ID, CertificateID: crt.ID, Kind: workerchan.LDAPSBinding, Params: params})
	check(err)
	return cn.ID, b.ID
}

func seedVersion(ctx context.Context, a *app.App, name, dns string, now time.Time) (store.Certificate, store.Version) {
	issued, err := a.CA.IssueServer([]string{dns}, now, 24*time.Hour)
	check(err)
	defer issued.Key.Zero()
	bundle, err := pki.ParseBundle(issued.CertPEM)
	check(err)
	ca := store.CAProfile{ID: store.NewID("ca"), Name: name + " issuer", DirectoryURL: "https://127.0.0.1/directory", Environment: "lab", Created: now}
	crt := store.Certificate{ID: store.NewID("crt"), Name: name, Names: []string{dns}, CAProfileID: ca.ID, Environment: "lab", KeyPolicy: string(pki.ECDSAP256), RenewBeforeDays: 1, Created: now}
	version := store.Version{ID: store.NewID("ver"), CertificateID: crt.ID, OrderID: store.NewID("ord"), LeafPEM: string(issued.CertPEM),
		ChainPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.CA.Certificate().Raw})), Fingerprint: issued.Fingerprint,
		NotBefore: bundle.Leaf.NotBefore, NotAfter: issued.NotAfter, Serial: issued.Serial, Created: now}
	check(a.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.CreateCAProfile(ctx, tx, ca); err != nil {
			return err
		}
		if err := store.CreateCertificate(ctx, tx, crt); err != nil {
			return err
		}
		id, err := a.Keys.Put(ctx, tx, version.OrderID, keystore.PurposeCertificateKey, issued.Key)
		if err != nil {
			return err
		}
		version.KeySecretID = id
		return store.CreateVersion(ctx, tx, version)
	}))
	return crt, version
}

// adoptVersion records a leaf the test generated (public part only) as a
// version of the LDAPS place's certificate, so that the agent's own preflight
// can show it served and adoptable. No key is stored: an adoption imports
// nothing.
func adoptVersion(ctx context.Context, a *app.App, bindingID, der64 string, now time.Time) store.Version {
	raw, err := base64.StdEncoding.DecodeString(der64)
	check(err)
	leaf, err := x509.ParseCertificate(raw)
	check(err)
	b, err := store.GetBinding(ctx, a.DB.SQL(), bindingID)
	check(err)
	v := store.Version{ID: store.NewID("ver"), CertificateID: b.CertificateID, OrderID: store.NewID("ord"),
		LeafPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})), Fingerprint: pki.Fingerprint(leaf),
		NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, Serial: leaf.SerialNumber.Text(16), Created: now}
	check(store.CreateVersion(ctx, a.DB.SQL(), v))
	return v
}

// loopbackDC resolves the enrolled host's name, which the LDAPS place names
// as its domain controller, to 127.0.0.1 only: the server's own probe of a
// first setup stays on the fixture's own loopback listener, and no
// other name is resolved at all.
type loopbackDC struct{}

func (loopbackDC) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if strings.EqualFold(strings.TrimSuffix(host, "."), fixtureHostname) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	return nil, &net.DNSError{Err: "the fixture resolves no other name", Name: host, IsNotFound: true}
}

// versionsWriter replaces the Vernimp-Worker-Versions header just before the
// status line is written.
type versionsWriter struct {
	http.ResponseWriter
	list  string
	wrote bool
}

func (v *versionsWriter) WriteHeader(code int) {
	if !v.wrote {
		v.wrote = true
		v.Header().Set("Vernimp-Worker-Versions", v.list)
	}
	v.ResponseWriter.WriteHeader(code)
}

func (v *versionsWriter) Write(b []byte) (int, error) {
	if !v.wrote {
		v.WriteHeader(http.StatusOK)
	}
	return v.ResponseWriter.Write(b)
}

func (v *versionsWriter) Flush() {
	if f, ok := v.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (v *versionsWriter) Unwrap() http.ResponseWriter { return v.ResponseWriter }

func loopbackName(url string) string { return strings.Replace(url, "127.0.0.1", "localhost", 1) }

const (
	requestCodeHeader = "Vernimp-Request-Code"
	// fixedRequestCode is a well-formed synthetic code for header-fault modes.
	fixedRequestCode = "ABCDEFGHJK"
)

// headerModes switch the loopback server's header faults by test command.
var headerModes = map[string]int32{
	"code_bad": 7, "code_twice": 8, "code_none": 9, "code_all": 10, "details_feature": 11, "current": 12, "unavailable": 13,
	"without_initialization": 14,
}

// withoutFeature removes one name from a Vernimp-Worker-Features value.
func withoutFeature(list, name string) string {
	var kept []string
	for _, f := range strings.Split(list, ",") {
		if f = strings.TrimSpace(f); f != "" && f != name {
			kept = append(kept, f)
		}
	}
	return strings.Join(kept, ", ")
}

func main() {
	if len(os.Args) == 3 && os.Args[2] == "tenants" {
		serveTenants(os.Args[1])
		return
	}
	if len(os.Args) != 2 {
		panic("pass a disposable test directory")
	}
	ctx := context.Background()
	now := clock.Real().Now()
	clk := clock.NewFake(now.Add(-11 * 24 * time.Hour))
	// Close every connection without a TLS handshake. A local LDAPS service
	// on the standard port must neither receive the probe nor affect its result.
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	defer probe.Close()
	go func() {
		for {
			conn, err := probe.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	probePort := probe.Addr().(*net.TCPAddr).Port
	a := newApp(ctx, filepath.Join(os.Args[1], "real"), "state.db", clk, probePort)
	defer a.Close()
	other := newApp(ctx, filepath.Join(os.Args[1], "alternate"), "state.db", clk, probePort)
	defer other.Close()
	var fault, unanswered atomic.Int32
	enc := json.NewEncoder(os.Stdout)
	handler := a.API.WorkerHandler()
	guarded := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mode := fault.Load()
		if mode == 15 {
			// The whole request arrives, but no answer leaves.
			_, err := io.Copy(io.Discard, r.Body)
			if err == nil {
				unanswered.Add(1)
			}
			<-r.Context().Done()
			return
		}
		if mode == 5 || mode == 6 {
			// The real server answers, but advertises two versions, or one the agent does not speak.
			list := "2, 1"
			if mode == 6 {
				list = "2"
			}
			handler.ServeHTTP(&versionsWriter{ResponseWriter: w, list: list}, r)
			return
		}
		if mode == 0 || mode == 4 || (mode >= 7 && mode <= 12) || mode == 14 {
			// Translate the feature header before committing the response, so
			// mode 0 still models an older v1 server with the real handler.
			// Modes 7 to 12 keep the real handler's answer and change only the
			// one header under test; mode 12 passes it through unchanged.
			// Mode 14 keeps every feature the real handler names except
			// binding-initialization.
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, r)
			defer clear(out.Body.Bytes())
			for name, values := range out.Header() {
				w.Header()[name] = values
			}
			switch mode {
			case 0:
				w.Header().Del("Vernimp-Worker-Features")
			case 4:
				w.Header().Set("Vernimp-Worker-Features", "future, shared-binding, failure-reason, failure-detail, "+workerchan.ExchangeFeature+", "+workerchan.ExchangePlanFeature)
			case 7:
				w.Header().Set(requestCodeHeader, "abcdefghjk")
			case 8:
				w.Header().Del(requestCodeHeader)
				w.Header().Add(requestCodeHeader, fixedRequestCode)
				w.Header().Add(requestCodeHeader, "LMNPQRSTUV")
			case 9:
				w.Header().Del(requestCodeHeader)
			case 10:
				// On every route and status, not only on a successful poll.
				w.Header().Set("Vernimp-Request-Destinations", "auto,iis,rdgw")
				w.Header().Set("Vernimp-Request-Status", "pending")
				w.Header().Set(requestCodeHeader, fixedRequestCode)
			case 11:
				w.Header().Set("Vernimp-Worker-Features", w.Header().Get("Vernimp-Worker-Features")+", certificate-details")
			case 14:
				w.Header().Set("Vernimp-Worker-Features", withoutFeature(w.Header().Get("Vernimp-Worker-Features"), workerchan.BindingInitializationFeature))
			}
			w.WriteHeader(out.Code)
			_, _ = w.Write(out.Body.Bytes())
			return
		}
		w.Header().Set("Vernimp-Worker-Versions", "1")
		w.Header().Set("Content-Type", "application/json")
		switch mode {
		case 1:
			http.Redirect(w, r, "/worker/v1/poll", http.StatusTemporaryRedirect)
		case 2:
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, `{}`)
		case 3:
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush() // deliberately no Content-Length
			fmt.Fprint(w, strings.Repeat(" ", (32<<10)+1))
		case 13:
			// A refused poll that still names a code and the feature: neither may be used.
			w.Header().Set(requestCodeHeader, fixedRequestCode)
			w.Header().Set("Vernimp-Worker-Features", "shared-binding, certificate-details")
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, `{"error":"worker channel is unavailable"}`)
		}
	})
	good := listen(a, "127.0.0.1", clk, guarded)
	defer good.Close()
	wrongName := listen(a, "127.0.0.2", clk, guarded)
	defer wrongName.Close()
	wrongRoot := listen(other, "localhost", clk, guarded)
	defer wrongRoot.Close()
	faults := map[string]string{}
	for _, kind := range []string{"expired", "usage", "intermediate"} {
		pair, pin := faultPair(now, kind)
		s := listenPair(a, pair, guarded)
		defer s.Close()
		faults[kind] = loopbackName(s.URL)
		faults[kind+"root"] = base64.StdEncoding.EncodeToString(pin.Raw)
	}
	a.Service.Guard.Resolver = loopbackDC{}
	if a.Deployer.Guard != a.Service.Guard {
		panic("the console and the delivery use different network guards")
	}
	// First setup rechecks the actor's current role in the transaction.
	// The fixture has no console sign-in or usable password.
	check(store.CreateUser(ctx, a.DB.SQL(), store.User{ID: "worker-fixture", Username: "worker-fixture", Role: string(authz.Admin), Created: clk.Now()}))
	admin := a.Service.As(lifecycle.Actor{ID: "worker-fixture", Role: authz.Admin})
	const hostname = fixtureHostname
	code, _, err := admin.CreateWorkerEnrolment(ctx, lifecycle.WorkerEnrolmentInput{Hostname: hostname, Address: "127.0.0.1", Environment: "lab"})
	check(err)
	faults["url"], faults["wrongname"], faults["wrongroot"], faults["hostname"] = good.URL, wrongName.URL, loopbackName(wrongRoot.URL), hostname
	faults["root"], faults["otherroot"], faults["code"] = base64.StdEncoding.EncodeToString(a.CA.Certificate().Raw), base64.StdEncoding.EncodeToString(other.CA.Certificate().Raw), string(code.Reveal())
	faults["otherleaf"] = base64.StdEncoding.EncodeToString(wrongRoot.TLS.Certificates[0].Certificate[0])
	check(enc.Encode(faults))
	delete(faults, "code")
	var host workerchan.Host
	var ldapsConsumer, ldapsBinding string
	code.Zero()
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		v := strings.Fields(strings.TrimPrefix(in.Text(), string(rune(0xfeff))))
		if len(v) == 0 {
			continue
		}
		if m, ok := headerModes[v[0]]; ok && len(v) == 1 {
			fault.Store(m)
			fmt.Fprintln(os.Stdout, "ok")
			continue
		}
		switch v[0] {
		case "inspect":
			// An explicit host inspection through the real lifecycle service.
			// Prints the job id in place of "ok".
			check(a.Engine.RunDue(ctx))
			j, _, err := admin.InspectWorkerHost(ctx, host.ID, "")
			check(err)
			check(a.Engine.RunDue(ctx))
			fmt.Fprintln(os.Stdout, j.ID)
			continue
		case "adcs-read":
			// A read of the certificate templates through the real lifecycle
			// service. Prints the job id in place of "ok".
			check(a.Engine.RunDue(ctx))
			j, _, err := admin.ReadADCSDirectory(ctx, host.ID, "")
			check(err)
			check(a.Engine.RunDue(ctx))
			fmt.Fprintln(os.Stdout, j.ID)
			continue
		case "adcs-view":
			view, err := admin.ADCSDirectory(ctx, host.ID)
			check(err)
			check(enc.Encode(view))
			continue
		case "observed":
			// The stored inventory observation of the confirmed host, as the
			// console reads it: one JSON line with the job id and certificates.
			view, err := admin.WorkerInventory(ctx, host.ID)
			check(err)
			out := map[string]any{"job": "", "certificates": []any{}}
			if view.Inventory != nil {
				var stored struct {
					Certificates json.RawMessage `json:"certificates"`
				}
				check(json.Unmarshal(view.Inventory.Result, &stored))
				out["job"], out["certificates"] = view.Inventory.JobID, stored.Certificates
			}
			check(enc.Encode(out))
			continue
		case "ldaps-pair":
			// Pair a lab certificate with the LDAPS place of the confirmed host,
			// once. Nothing is delivered; it only makes the place preflightable.
			if ldapsConsumer == "" {
				ldapsConsumer, ldapsBinding = pairLDAPS(ctx, a, admin, host, clk.Now())
			}
		case "preflight":
			// An explicit preflight through the real lifecycle service. Prints
			// the job id, or "refused <cause>" when the service refuses it.
			view, err := admin.PreflightBinding(ctx, ldapsConsumer, ldapsBinding, lifecycle.BindingPreflightInput{})
			if err != nil {
				fmt.Fprintln(os.Stdout, "refused "+cause.Of(err).Code)
				continue
			}
			check(a.Engine.RunDue(ctx))
			fmt.Fprintln(os.Stdout, view.JobID)
			continue
		case "ldaps-adopt-version":
			// Record the test's leaf (base64 DER, public part only) as a
			// version of the LDAPS place's certificate. Prints its id.
			if len(v) != 2 || ldapsBinding == "" {
				panic("bad ldaps-adopt-version command")
			}
			fmt.Fprintln(os.Stdout, adoptVersion(ctx, a, ldapsBinding, v[1], clk.Now()).ID)
			continue
		case "preflight-version":
			// An explicit preflight that evaluates one version. Prints the job
			// id, or "refused <cause>".
			if len(v) != 2 {
				panic("bad preflight-version command")
			}
			view, err := admin.PreflightBinding(ctx, ldapsConsumer, ldapsBinding, lifecycle.BindingPreflightInput{VersionID: v[1]})
			if err != nil {
				fmt.Fprintln(os.Stdout, "refused "+cause.Of(err).Code)
				continue
			}
			check(a.Engine.RunDue(ctx))
			fmt.Fprintln(os.Stdout, view.JobID)
			continue
		case "initialize":
			// Start the first setup the preflight job offers, through the real
			// lifecycle service, with a confirmation made just now. Prints the
			// job id, or "refused <cause>", or "no offer".
			if len(v) != 2 {
				panic("bad initialize command")
			}
			view, err := admin.BindingPreflight(ctx, ldapsConsumer, ldapsBinding, v[1])
			check(err)
			if view.Offer == nil {
				fmt.Fprintln(os.Stdout, "no offer")
				continue
			}
			confirmed := approval.WithConfirmation(ctx, authn.Confirmation{Method: "password", At: clk.Now()}, func(context.Context, store.Querier) error { return nil })
			reviewed := lifecycle.BindingInitializationInput{Preflight: view.Offer.Preflight, VersionID: view.Offer.VersionID, Mode: view.Offer.Mode, Baseline: view.Offer.Baseline}
			start := lifecycle.BindingInitializationStart{BindingInitializationInput: reviewed, Reason: "loopback first setup", RequestKey: "fixture-" + v[1]}
			started, err := admin.StartBindingInitialization(confirmed, ldapsConsumer, ldapsBinding, start)
			if err != nil {
				fmt.Fprintln(os.Stdout, "refused "+cause.Of(err).Code+" "+strings.ReplaceAll(err.Error(), "\n", " "))
				continue
			}
			check(a.Engine.RunDue(ctx))
			fmt.Fprintln(os.Stdout, started.Job.ID)
			continue
		case "job":
			// One job and its deployment as one JSON line: state, cause, and
			// the recorded place of a first setup.
			if len(v) != 2 {
				panic("bad job command")
			}
			j, err := a.Engine.Job(ctx, v[1])
			check(err)
			out := map[string]any{"state": j.State, "cause": j.CauseCode, "places": []any{}, "stage": "", "deployment": ""}
			if dep := j.Params["deployment_id"]; dep != "" {
				d, err := store.GetDeployment(ctx, a.DB.SQL(), dep)
				check(err)
				out["deployment"], out["stage"] = d.State, d.Stage
				places, err := store.ListDeploymentBindings(ctx, a.DB.SQL(), dep)
				check(err)
				ps := []any{}
				for _, p := range places {
					ps = append(ps, map[string]any{"state": p.State, "configured": p.ConfiguredFP})
				}
				out["places"] = ps
			}
			check(enc.Encode(out))
			continue
		case "deliver-only":
			// Let the host deliver, and queue nothing.
			_, err := admin.SetWorkerHostMode(ctx, host.ID, workerchan.ModeDeliver)
			check(err)
		case "preflight-view":
			// What the console shows for one preflight job, as one JSON line.
			// It does not run the engine: "tick" does.
			if len(v) != 2 {
				panic("bad preflight-view command")
			}
			view, err := admin.BindingPreflight(ctx, ldapsConsumer, ldapsBinding, v[1])
			check(err)
			check(enc.Encode(view))
			continue
		case "operations":
			// The channel's rows of one job: state, reported status and whether
			// a lease was handed out, oldest first, as one JSON line.
			if len(v) != 2 {
				panic("bad operations command")
			}
			rows, err := a.DB.SQL().QueryContext(ctx, `SELECT json_extract(operation,'$.kind'),state,reported_status,lease<>'' FROM worker_operations WHERE job_id=? ORDER BY rowid`, v[1])
			check(err)
			out := []map[string]any{}
			for rows.Next() {
				var kind, state, status string
				var leased bool
				check(rows.Scan(&kind, &state, &status, &leased))
				out = append(out, map[string]any{"kind": kind, "state": state, "status": status, "leased": leased})
			}
			check(rows.Err())
			check(rows.Close())
			check(enc.Encode(out))
			continue
		case "cancel":
			// Settle a job a test left waiting, so later tests see no offer of
			// it. The engine cancels only a job that is not running. Prints the
			// job's state afterwards in place of "ok".
			if len(v) != 2 {
				panic("bad cancel command")
			}
			check(a.Engine.Cancel(ctx, v[1], "worker-fixture", "loopback test settled"))
			j, err := a.Engine.Job(ctx, v[1])
			check(err)
			fmt.Fprintln(os.Stdout, j.State)
			continue
		case "new-enrollment":
			// Give each method its own bootstrap window on the shared loopback address.
			clk.Advance(time.Minute)
		case "bulk-code":
			_, secret, err := admin.CreateWorkerBulkCode(ctx, lifecycle.WorkerBulkCodeInput{Name: "Loopback fleet", Environment: "lab"})
			check(err)
			_, err = fmt.Fprintln(os.Stdout, string(secret.Reveal()))
			secret.Zero()
			check(err)
			continue
		case "approve-enrollment":
			if len(v) != 4 {
				panic("bad enrollment command")
			}
			var h workerchan.Host
			switch v[1] {
			case "adoption":
				h, err = admin.AdoptWorkerHost(ctx, v[2], v[3], "lab")
			case "bulk":
				h, err = admin.ConfirmWorkerHost(ctx, v[2], v[3])
			default:
				panic("bad enrollment method")
			}
			check(err)
			if h.EnrollmentMethod != v[1] || h.Environment != "lab" || h.Mode != workerchan.ModeInspect {
				panic("unexpected enrollment result")
			}
		case "confirm":
			if len(v) != 3 {
				panic("bad confirm command")
			}
			hosts, err := admin.ListWorkerHosts(ctx)
			check(err)
			if len(hosts) != 1 || hosts[0].ID != v[1] || hosts[0].Fingerprint != v[2] {
				fmt.Fprintln(os.Stdout, "fingerprint mismatch")
				continue
			}
			host, err = admin.ConfirmWorkerHost(ctx, v[1], v[2])
			if err != nil {
				fmt.Fprintln(os.Stdout, "confirmation rejected")
				continue
			}
		case "advance":
			clk.Set(now)
		case "normal":
			fault.Store(0)
		case "redirect":
			fault.Store(1)
		case "content":
			fault.Store(2)
		case "large":
			fault.Store(3)
		case "shared":
			fault.Store(4)
		case "unanswered":
			unanswered.Store(0)
			fault.Store(15)
		case "unanswered-once":
			if n := unanswered.Load(); n != 1 {
				fmt.Fprintf(os.Stdout, "%d requests arrived\n", n)
				continue
			}
		case "versions":
			fault.Store(5)
		case "versions_bad":
			fault.Store(6)
		case "deliver":
			_, err := admin.SetWorkerHostMode(ctx, host.ID, workerchan.ModeDeliver)
			check(err)
			queueDelivery(ctx, a, admin, host, clk.Now())
			check(a.Engine.RunDue(ctx))
		case "tick":
			clk.Advance(3 * time.Second)
			check(a.Engine.RunDue(ctx))
		case "finish-import-test":
			var state, report, job string
			check(a.DB.SQL().QueryRowContext(ctx, `SELECT state,reported_status,job_id FROM worker_operations WHERE json_extract(operation,'$.kind')='import_pfx'`).Scan(&state, &report, &job))
			if state != "reported" || report != "ok" {
				check(errors.New("real import report did not complete"))
			}
			// This test ends after the import. Its follow-up inventory must
			// not be leased to a later test using the same enrolled fixture.
			check(a.Engine.Cancel(ctx, job, "worker-fixture", "loopback import test finished"))
		case "quit":
			return
		default:
			panic("unknown fixture command")
		}
		fmt.Fprintln(os.Stdout, "ok")
	}
}
