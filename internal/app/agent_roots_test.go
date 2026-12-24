package app

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The real listener of an installation with two tenants.
func TestAgentRootListener(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 2)
	s.cfg.WorkerListen = "127.0.0.1:0"
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	_, err = a.refreshConsoleCertificate(ctx)
	splitCheck(t, err)
	server := a.workerServer()
	if server.TLSConfig.ClientCAs != nil {
		t.Error("the certificate request names CAs to strangers")
	}
	if server.WriteTimeout <= 0 || server.WriteTimeout > time.Minute {
		t.Errorf("a stalled download is held for %v", server.WriteTimeout)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	splitCheck(t, err)
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(listener, "", "") }()
	defer func() {
		_ = server.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	}()

	// What a connection with this server name is shown, trusting nothing yet.
	look := func(name string) (string, *x509.Certificate) {
		t.Helper()
		var asked int
		var leaf *x509.Certificate
		c, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{ServerName: name, RootCAs: x509.NewCertPool(), Time: s.clk.Now, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
			GetClientCertificate: func(i *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				asked = len(i.AcceptableCAs)
				return &tls.Certificate{}, nil
			}})
		if err == nil {
			_ = c.Close()
			t.Fatal("trusted without a root")
		}
		var refused *tls.CertificateVerificationError
		if !errors.As(err, &refused) {
			t.Fatal(err)
		}
		leaf = refused.UnverifiedCertificates[0]
		return fmt.Sprint(pki.Fingerprint(leaf), len(refused.UnverifiedCertificates), asked), leaf
	}
	rows, err := store.ListTenants(ctx, a.Platform.DB.SQL())
	splitCheck(t, err)
	first, err := a.CA.AgentRoot(rows[0])
	splitCheck(t, err)
	second, err := a.CA.AgentRoot(rows[1])
	splitCheck(t, err)
	ordinary, leaf := look("localhost")
	if pki.Fingerprint(leaf) != pki.Fingerprint(a.console.Load().Leaf) {
		t.Error("the ordinary name does not get the installation's certificate")
	}
	for _, name := range []string{"", "a00000000000000000000000000000000.agents.vernimp.invalid", "x" + second.Name, strings.ToUpper(second.Name), "agents.vernimp.invalid"} {
		if got, _ := look(name); got != ordinary {
			t.Errorf("%q is told apart from an ordinary name", name)
		}
	}
	for _, root := range []*struct{ name, other string }{{first.Name, second.Name}, {second.Name, first.Name}} {
		if _, leaf := look(root.name); leaf.VerifyHostname(root.name) != nil || leaf.VerifyHostname(root.other) == nil || len(leaf.IPAddresses) != 0 || len(leaf.DNSNames) != 1 {
			t.Errorf("certificate for %v", leaf.DNSNames)
		}
	}

	// The agent pins its root and names the same host in the request.
	ask := func(pin *x509.Certificate, sni, host string) int {
		t.Helper()
		pool := x509.NewCertPool()
		pool.AddCert(pin)
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: sni, Time: s.clk.Now, MinVersion: tls.VersionTLS12}}
		defer tr.CloseIdleConnections()
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+listener.Addr().String()+"/worker/v1/poll", strings.NewReader("{}"))
		splitCheck(t, err)
		r.Host = host
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Vernimp-Worker-Version", "1")
		resp, err := (&http.Client{Transport: tr}).Do(r)
		splitCheck(t, err)
		_, _ = io.Copy(io.Discard, resp.Body)
		splitCheck(t, resp.Body.Close())
		return resp.StatusCode
	}
	shared, allowed := a.CA.Certificate(), s.cfg.AllowedHosts[0]
	for _, x := range []struct {
		label     string
		pin       *x509.Certificate
		sni, host string
		want      int
	}{
		{"old agent", shared, allowed, allowed, 401},
		{"tenant", second.Certificate(), second.Name, second.Name, 401},
		{"first tenant", first.Certificate(), first.Name, first.Name, 401},
		{"tenant with the ordinary host", second.Certificate(), second.Name, allowed, 421},
		{"tenant with another tenant's host", second.Certificate(), second.Name, first.Name, 421},
		{"tenant with a port", second.Certificate(), second.Name, second.Name + ":443", 421},
		{"tenant's host on an ordinary connection", shared, allowed, second.Name, 421},
	} {
		if got := ask(x.pin, x.sni, x.host); got != x.want {
			t.Errorf("%s: %d, want %d", x.label, got, x.want)
		}
	}
	// The name opens nothing on the console.
	if a.API.AllowedHosts == nil {
		t.Fatal("no allowed hosts")
	}
	if _, ok := a.API.MatchHost(second.Name); ok {
		t.Error("the console answers to an agent root's name")
	}
}

// A tenant that does not open is still answered for at every start.
func TestAgentRootsAcrossRestart(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 2)
	s.cfg.WorkerListen = "127.0.0.1:0"
	var before []string
	for start := range 2 {
		a, err := New(ctx, s.cfg, opt)
		splitCheck(t, err)
		rows, err := store.ListTenants(ctx, a.Platform.DB.SQL())
		splitCheck(t, err)
		for i, row := range rows {
			root, err := a.CA.AgentRoot(row)
			splitCheck(t, err)
			if got := a.API.AgentRoots.Tenant(root.Name); got != row.ID {
				t.Errorf("start %d, %s: answered for %q", start, row.ID, got)
			}
			if start == 0 {
				before = append(before, root.Fingerprint())
			} else if before[i] != root.Fingerprint() {
				t.Errorf("%s has another root after a restart", row.ID)
			}
		}
		_, err = a.Platform.DB.SQL().ExecContext(ctx, `UPDATE tenants SET state='suspended' WHERE id='cell-001'`)
		splitCheck(t, err)
		splitCheck(t, a.Close())
	}
}

// An installation without tenants has no agent roots.
func TestNoAgentRootsWithoutTenants(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	s.cfg.WorkerListen = "127.0.0.1:0"
	a, err := New(t.Context(), s.cfg, constructionOptions(s))
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	if a.API.AgentRoots != nil {
		t.Fatal("agent roots without tenants")
	}
}
