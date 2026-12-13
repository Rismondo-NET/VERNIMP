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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func check(err error) {
	if err != nil {
		panic("worker fixture could not complete setup: " + err.Error())
	}
}

func newApp(ctx context.Context, dir string, clk clock.Clock) *app.App {
	check(os.Mkdir(dir, 0o700))
	kek := make([]byte, 32)
	_, err := rand.Read(kek)
	check(err)
	kekFile := filepath.Join(dir, "kek")
	check(os.WriteFile(kekFile, kek, 0o600))
	clear(kek)
	a, err := app.New(ctx, app.Config{
		Database: filepath.Join(dir, "state.db"), KEKFile: kekFile,
		BootstrapTokenFile: filepath.Join(dir, "bootstrap"), WorkerListen: "127.0.0.1:0",
		AllowedHosts: []string{"127.0.0.1", "localhost", "different.lab.test"}, LabNetworks: []string{"127.0.0.0/8"},
	}, app.Options{
		Clock: clk, Adapters: adapters.NewRegistry(hostagent.New()), WorkerAdapter: hostagent.Type,
		Log: logging.New(io.Discard, slog.LevelError), Version: "windows-worker-test",
	})
	check(err)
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
	issued, err := a.CA.IssueServer([]string{"localhost"}, now, 24*time.Hour)
	check(err)
	defer issued.Key.Zero()
	bundle, err := pki.ParseBundle(issued.CertPEM)
	check(err)
	ca := store.CAProfile{ID: store.NewID("ca"), Name: "offline lab issuer", DirectoryURL: "https://127.0.0.1/directory", Environment: "lab", Created: now}
	crt := store.Certificate{ID: store.NewID("crt"), Name: "loopback delivery", Names: []string{"localhost"}, CAProfileID: ca.ID, Environment: "lab", KeyPolicy: string(pki.ECDSAP256), RenewBeforeDays: 1, Created: now}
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

func main() {
	if len(os.Args) != 2 {
		panic("pass a disposable test directory")
	}
	ctx := context.Background()
	now := clock.Real().Now()
	clk := clock.NewFake(now.Add(-11 * 24 * time.Hour))
	a := newApp(ctx, filepath.Join(os.Args[1], "real"), clk)
	defer a.Close()
	other := newApp(ctx, filepath.Join(os.Args[1], "alternate"), clk)
	defer other.Close()
	var fault atomic.Int32
	enc := json.NewEncoder(os.Stdout)
	handler := a.API.WorkerHandler()
	guarded := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mode := fault.Load()
		if mode == 5 || mode == 6 {
			// The real server answers, but advertises two versions, or one the agent does not speak.
			list := "2, 1"
			if mode == 6 {
				list = "2"
			}
			handler.ServeHTTP(&versionsWriter{ResponseWriter: w, list: list}, r)
			return
		}
		if mode == 0 || mode == 4 {
			// Translate the feature header before committing the response, so
			// mode 0 still models an older v1 server with the real handler.
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, r)
			defer clear(out.Body.Bytes())
			for name, values := range out.Header() {
				w.Header()[name] = values
			}
			if mode == 4 {
				w.Header().Set("Vernimp-Worker-Features", "future, shared-binding, failure-reason, failure-detail")
			} else {
				w.Header().Del("Vernimp-Worker-Features")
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
	admin := a.Service.As(lifecycle.Actor{ID: "worker-fixture", Role: authz.Admin})
	const hostname = "windows-worker.lab.test"
	code, _, err := admin.CreateWorkerEnrolment(ctx, lifecycle.WorkerEnrolmentInput{Hostname: hostname, Address: "127.0.0.1", Environment: "lab"})
	check(err)
	faults["url"], faults["wrongname"], faults["wrongroot"], faults["hostname"] = good.URL, wrongName.URL, loopbackName(wrongRoot.URL), hostname
	faults["root"], faults["otherroot"], faults["code"] = base64.StdEncoding.EncodeToString(a.CA.Certificate().Raw), base64.StdEncoding.EncodeToString(other.CA.Certificate().Raw), string(code.Reveal())
	faults["otherleaf"] = base64.StdEncoding.EncodeToString(wrongRoot.TLS.Certificates[0].Certificate[0])
	check(enc.Encode(faults))
	delete(faults, "code")
	var host workerchan.Host
	code.Zero()
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		v := strings.Fields(strings.TrimPrefix(in.Text(), string(rune(0xfeff))))
		if len(v) == 0 {
			continue
		}
		switch v[0] {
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
		case "check":
			var state, report string
			check(a.DB.SQL().QueryRowContext(ctx, `SELECT state,reported_status FROM worker_operations WHERE json_extract(operation,'$.kind')='import_pfx'`).Scan(&state, &report))
			if state != "reported" || report != "ok" {
				check(errors.New("real import report did not complete"))
			}
		case "quit":
			return
		default:
			panic("unknown fixture command")
		}
		fmt.Fprintln(os.Stdout, "ok")
	}
}
