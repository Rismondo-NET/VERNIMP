package devserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/acmednsdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/rfc2136double"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

type dnsFixtures struct {
	update    *rfc2136double.Double
	delegated *acmednsdouble.Double
	mu        sync.Mutex
	seeded    bool
}

var fixtureAdmin = lifecycle.Actor{ID: "dev-fixture", Role: authz.Admin}

// Old releases accepted a consumer environment independent of its connection.
// Model that stored state only for the second loopback double, so the browser
// can exercise production approvals against it under the real network policy.
func (s *Server) seedLegacyProductionConsumer(ctx context.Context, id string) error {
	result, err := s.app.DB.SQL().ExecContext(ctx, `UPDATE consumers SET environment='production' WHERE id=? AND connection_profile_id IN (
		SELECT id FROM connection_profiles WHERE environment='lab' AND allow_loopback=1 AND host=? AND port=?)`, id, s.prod.Host, s.prod.Port)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return errors.New("the consumer does not use the second loopback device fixture")
	}
	return nil
}

func (s *Server) seedDNS(ctx context.Context) error {
	d := s.dnsFixtures
	if d == nil {
		return errors.New("DNS fixtures are not configured")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.seeded {
		return nil
	}
	actor := s.app.Service.As(fixtureAdmin)
	makeProfile := func(name, provider string, credential any) error {
		body, err := json.Marshal(credential)
		if err != nil {
			return err
		}
		secret := vault.NewSecret(body)
		clear(body)
		defer secret.Zero()
		_, err = actor.CreateDNSProfile(ctx, lifecycle.DNSProfileInput{Name: name, Provider: provider, Zones: []string{"example.test"}, AllowLoopback: true, Credential: lifecycle.Typed(secret)})
		return err
	}
	if err := makeProfile("Lab RFC 2136", "rfc2136", map[string]string{"server": d.update.Addr, "key_name": d.update.KeyName, "algorithm": d.update.Algorithm, "secret": d.update.Secret}); err != nil {
		return fmt.Errorf("RFC 2136 profile: %w", err)
	}
	account := d.delegated.Register()
	// Leave the CNAME absent: the certificate form should report the record the operator needs to create.
	if err := makeProfile("Lab acme-dns", "acme-dns", map[string]any{"server": d.delegated.URL, "dns_address": d.delegated.DNSAddr, "accounts": map[string]any{"delegation.example.test": account}}); err != nil {
		return fmt.Errorf("acme-dns profile: %w", err)
	}
	d.seeded = true
	return nil
}

// startWorkerListener uses the real worker handler on a separately bound loopback
// listener. Owning the listener lets the harness report the kernel-assigned port.
func (s *Server) startWorkerListener() error {
	ca := s.app.CA
	issued, err := ca.IssueServer([]string{"127.0.0.1"}, s.clk.Now(), 24*time.Hour)
	if err != nil {
		return err
	}
	defer issued.Key.Zero()
	cert, err := tls.X509KeyPair(issued.CertPEM, issued.Key.Reveal())
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Certificate())
	srv := &http.Server{Handler: s.app.API.WorkerHandler(), ReadHeaderTimeout: headerTimeout, TLSConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, Time: s.clk.Now, Certificates: []tls.Certificate{cert},
		ClientAuth: tls.RequestClientCert, ClientCAs: roots, SessionTicketsDisabled: true,
	}}
	s.worker, s.Info.WorkerURL = srv, "https://"+l.Addr().String()
	go func() { _ = srv.ServeTLS(l, "", "") }()
	return nil
}

// seedHost never returns an enrolment code. It drives the real application with
// a loopback worker. A silent fixture is enrolled but deliberately never polls.
func (s *Server) seedHost(ctx context.Context, mode string) error {
	if s.worker == nil {
		return errors.New("worker fixture is not configured")
	}
	name := mode + ".example.test"
	source := map[string]string{"pending": "127.0.0.2", "active": "127.0.0.3", "silent": "127.0.0.4", "production": "127.0.0.5"}[mode]
	if source == "" {
		return errors.New("unknown worker fixture")
	}
	a := s.app.Service.As(fixtureAdmin)
	code, _, err := a.CreateWorkerEnrolment(ctx, lifecycle.WorkerEnrolmentInput{Hostname: name, Address: source, Environment: "lab"})
	if err != nil {
		return err
	}
	defer code.Zero()
	d, err := workerdouble.New(s.Info.WorkerURL, name, s.app.CA.Certificate(), s.clk.Now)
	if err != nil {
		return err
	}
	d.Source = source
	if status, err := d.Enrol(ctx, string(code.Reveal())); err != nil || status != http.StatusAccepted {
		return fmt.Errorf("worker enrolment answered %d: %v", status, err)
	}
	if mode == "production" {
		// A loopback address is never a production device address, so the host is enrolled as a lab host,
		// then labelled production, at the documentation address the server lists as its production device,
		// before it is reviewed. Everything after that is the real
		// application: what a production host needs is decided by the environment it reads from the row.
		_, err := s.app.DB.SQL().ExecContext(ctx, `UPDATE worker_hosts SET environment='production', address=? WHERE id=?`, productionHostAddress, d.ID)
		return err
	}
	if mode == "pending" {
		return nil
	}
	host, err := a.ConfirmWorkerHost(ctx, d.ID, d.Fingerprint())
	if err != nil {
		return err
	}
	if mode == "silent" {
		// Backdate the lab fixture without moving the application clock or expiring sessions.
		// The real sweep decides when the silence condition opens.
		return s.markSilent(ctx, host.ID)
	}
	if status, err := d.Claim(ctx); err != nil || status != http.StatusOK {
		return fmt.Errorf("worker claim answered %d: %v", status, err)
	}
	if _, status, err := d.Poll(ctx); err != nil || status != http.StatusNoContent {
		return fmt.Errorf("worker poll answered %d: %v", status, err)
	}
	return nil
}

// askToJoin is a computer that runs the setup of the agent without a code.
func (s *Server) askToJoin(ctx context.Context, name string) error {
	if s.worker == nil {
		return errors.New("worker fixture is not configured")
	}
	d, err := workerdouble.New(s.Info.WorkerURL, name, s.app.CA.Certificate(), s.clk.Now)
	if err != nil {
		return err
	}
	// The server limits how often one address may ask.
	s.asked++
	d.Source = fmt.Sprintf("127.0.1.%d", s.asked%250+1)
	if status, err := d.Adopt(ctx); err != nil || status != http.StatusAccepted {
		return fmt.Errorf("worker adoption answered %d: %v", status, err)
	}
	s.asking = d
	return nil
}

// reportHost is the first contact of that computer after somebody confirmed it.
func (s *Server) reportHost(ctx context.Context) error {
	if s.asking == nil {
		return errors.New("no computer asked to join")
	}
	if status, err := s.asking.Claim(ctx); err != nil || status != http.StatusOK {
		return fmt.Errorf("worker claim answered %d: %v", status, err)
	}
	if _, status, err := s.asking.Poll(ctx); err != nil || status != http.StatusNoContent {
		return fmt.Errorf("worker poll answered %d: %v", status, err)
	}
	return nil
}

// workAsLinux is one contact of that computer after somebody confirmed it, as a Linux agent with one nginx. allowed says whether an administrator
// ran the commands there that open the certificate and the service to VERNIMP. harbor also reports Harbor reading files under the recursive grant.
// A waiting operation is done as well.
func (s *Server) workAsLinux(ctx context.Context, allowed, harbor bool) error {
	d := s.asking
	if d == nil {
		return errors.New("no computer asked to join")
	}
	if d.Linux == nil {
		if status, err := d.Claim(ctx); err != nil || status != http.StatusOK {
			return fmt.Errorf("worker claim answered %d: %v", status, err)
		}
		// What it serves today signed itself, as after a new installation.
		now := s.clk.Now()
		leaf := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: d.Name}, DNSNames: []string{d.Name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(20 * 24 * time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, d.Key.Public(), d.Key)
		if err != nil {
			return err
		}
		if leaf, err = x509.ParseCertificate(der); err != nil {
			return err
		}
		cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: d.Key, Leaf: leaf}
		d.CertificateDetails = true
		d.Seed(adapters.Binding{}, cert)
		d.LinuxServices = &workerchan.LinuxServices{Status: "read", Services: []workerchan.LinuxService{{
			ID: "nginx", Label: "nginx", Unit: "nginx.service", State: "running", Action: "reload", ConfigTest: true, Check: "tls", Port: 443,
			Uses: []workerchan.LinuxServiceUse{{Config: "/etc/nginx/nginx.conf", Line: 12, Layout: "separate", State: "read", Kind: "nginx",
				Certificate: "/etc/nginx/tls/fullchain.pem", Key: "/etc/nginx/tls/key.pem", Fingerprint: pki.Fingerprint(cert.Leaf), Names: []string{d.Name}, Port: 443,
				CertFile: &workerchan.LinuxFileOwner{Mode: "0644"}, KeyFile: &workerchan.LinuxFileOwner{Mode: "0600"}}},
		}}}
	}
	use := &d.LinuxServices.Services[0].Uses[0]
	d.Linux, use.Blockers = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{}, Units: []string{}}, []string{"path_not_allowed", "unit_not_allowed"}
	if allowed {
		d.Linux.Paths, d.Linux.Units, use.Blockers = []string{"/etc/nginx/tls"}, []string{"nginx.service"}, nil
	}
	d.LinuxServices.Services = d.LinuxServices.Services[:1]
	if harbor {
		blockers := []string{"container"}
		if !allowed {
			blockers = append(blockers, "path_not_allowed")
		}
		d.LinuxServices.Services = append(d.LinuxServices.Services, workerchan.LinuxService{
			ID: "harbor", Label: "Harbor", State: "absent",
			Uses: []workerchan.LinuxServiceUse{{Config: "/opt/harbor/harbor.yml", Line: 20, Layout: "separate", State: "read",
				Certificate: "/etc/nginx/tls/harbor/hub.crt", Key: "/etc/nginx/tls/harbor/hub.key", Fingerprint: use.Fingerprint, Names: []string{d.Name}, Port: 443,
				CertFile: &workerchan.LinuxFileOwner{Mode: "0644"}, KeyFile: &workerchan.LinuxFileOwner{GID: 10000, Mode: "0640"}, Blockers: blockers}},
		})
	}
	return d.Once(ctx)
}

func (s *Server) markSilent(ctx context.Context, id string) error {
	_, err := s.app.DB.SQL().ExecContext(ctx, `UPDATE worker_hosts SET last_seen_ms=? WHERE id=?`, s.clk.Now().Add(-6*time.Minute).UnixMilli(), id)
	if err != nil {
		return err
	}
	s.app.Service.Workers.Started = time.Time{} // the fixture was silent before this server started
	return s.app.Service.Workers.Sweep(ctx)
}

// offsetClock is only used to stamp the creation of an intentionally stale backup.
// The running scheduler, audit and credentials continue to use the real clock.
type offsetClock struct {
	clock.Clock
	offset time.Duration
}

func (c offsetClock) Now() time.Time { return c.Clock.Now().Add(c.offset) }

func (s *Server) makeBackup(ctx context.Context, stale bool) (backup.Record, error) {
	clk := s.clk
	if stale {
		clk = offsetClock{Clock: clk, offset: -8 * 24 * time.Hour}
	}
	return s.app.Service.As(fixtureAdmin).BackUp(ctx, backup.CreateOptions{
		Database: s.app.Config.Database, Out: filepath.Join(s.tmp, "backups"), ServerVersion: "development", Clock: clk,
		KEKFile: s.app.Config.KEKFile, KEKVersion: s.app.Config.KEKVersion,
	})
}

// renewalFixture sets Pebble's public renewal window for a held version. The
// production gate and scheduler remain real; they decide notice versus parking.
func (s *Server) renewalFixture(ctx context.Context, certificate string, due bool) error {
	version, err := store.LatestVersion(ctx, s.app.DB.SQL(), certificate)
	if err != nil {
		return err
	}
	now := s.clk.Now()
	start, end := now.Add(time.Hour), now.Add(2*time.Hour)
	if due {
		start, end = now.Add(-2*time.Hour), now.Add(-time.Hour)
	}
	if start.Before(version.NotBefore) || !end.Before(version.NotAfter) {
		if !due || !now.After(version.NotBefore.Add(time.Second)) {
			return errors.New("the version is not old enough for the requested renewal fixture")
		}
		start, end = version.NotBefore, now.Add(-time.Second)
	}
	response, err := json.Marshal(map[string]any{"suggestedWindow": map[string]time.Time{"start": start, "end": end}})
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]string{"Certificate": version.LeafPEM, "ARIResponse": string(response)})
	if err != nil {
		return err
	}
	r := httptest.NewRequest("POST", pebbletest.PathSetRenewalInfo, bytes.NewReader(body))
	r.Header.Set("User-Agent", "vernimp-devserver")
	result := httptest.NewRecorder()
	s.ca.ARIManagement.ServeHTTP(result, r)
	if result.Code != http.StatusOK {
		return fmt.Errorf("Pebble renewal metadata answered %d", result.Code)
	}
	// Invalidate the disposable fixture's matching cache so the scheduler reads
	// the changed window without moving the clock used by sessions or TLS.
	_, err = s.app.DB.SQL().ExecContext(ctx, `DELETE FROM renewal_info WHERE version_id=?`, version.ID)
	return err
}

// The walks order one certificate several times within minutes, which the bound
// on orders for the same names rightly holds up. A renewal that is due months
// later would not meet those orders: ageOrders takes all but the newest
// version's out of the count, and recentOrders puts them back, to show the hold.
func (s *Server) ageOrders(ctx context.Context, certificate string) error {
	version, err := store.LatestVersion(ctx, s.app.DB.SQL(), certificate)
	if err != nil {
		return err
	}
	_, err = s.app.DB.SQL().ExecContext(ctx, `UPDATE acme_orders SET finalize_sent_ms=NULL WHERE certificate_id=? AND id<>?`, certificate, version.OrderID)
	return err
}

func (s *Server) recentOrders(ctx context.Context, certificate string) error {
	_, err := s.app.DB.SQL().ExecContext(ctx, `UPDATE acme_orders SET finalize_sent_ms=? WHERE certificate_id=? AND finalize_sent_ms IS NULL`, s.clk.Now().UnixMilli(), certificate)
	return err
}

// Start the restored archive on a different local origin. Its sessions and
// automatic work are governed by the same quarantine as a real restore.
func (s *Server) startRestored(ctx context.Context) (string, error) {
	s.fixtureMu.Lock()
	defer s.fixtureMu.Unlock()
	if s.restoreURL != "" {
		return s.restoreURL, nil
	}
	record, err := s.makeBackup(ctx, false)
	if err != nil {
		return "", err
	}
	cfg := s.app.Config
	cfg.Database = filepath.Join(s.tmp, "restored", "vernimp.db")
	// The worker channel is built from the setting (and Run would bind it, so the setting is cleared again
	// below): the restored instance holds the hosts of the backup, which the restore suspends. Nothing
	// listens for them here.
	cfg.BootstrapTokenFile, cfg.WorkerListen, cfg.ESTListen = "", "127.0.0.1:0", ""
	_, err = s.app.Service.As(fixtureAdmin).Restore(ctx, backup.RestoreOptions{
		Database: cfg.Database, From: filepath.Join(s.tmp, "backups", record.Name), KEKFile: cfg.KEKFile, Clock: s.clk,
	})
	if err != nil {
		return "", err
	}
	restored, err := app.New(ctx, cfg, s.appOptions)
	if err != nil {
		return "", err
	}
	restored.Config.WorkerListen = ""
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = restored.Close()
		return "", err
	}
	if err := s.useDirectory(restored, listener.Addr().String()); err != nil {
		_, _ = listener.Close(), restored.Close()
		return "", err
	}
	run, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = restored.Run(run, listener)
	}()
	s.stopRestore = func() {
		cancel()
		<-done
		_ = listener.Close()
		_ = restored.Close()
	}
	s.restoreURL = "https://" + listener.Addr().String()
	return s.restoreURL, nil
}
