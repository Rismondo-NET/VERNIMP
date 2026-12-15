package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strings"
	"testing"
	"time"
)

func TestConsoleStartupServesStoredPairWhenRenewalFails(t *testing.T) {
	t.Parallel()
	for _, expired := range []bool{false, true} {
		label := "host outside constraints"
		if expired {
			label = "expired issuing CA and console pair"
		}
		t.Run(label, func(t *testing.T) {
			t.Parallel()
			s := newInitializedSite(t)
			original := s.open()
			ensure(t, original)
			cert := current(t, original)
			verifiedAt := s.clk.Now()
			if expired {
				s.clk.Set(original.CA.Certificate().NotAfter.Add(time.Hour))
			} else {
				s.cfg.AllowedHosts = append(s.cfg.AllowedHosts, "sibling.lab.test")
			}
			if err := original.Close(); err != nil {
				t.Fatal(err)
			}
			a := s.open()
			defer a.Close()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { err := a.Run(ctx, ln); _ = ln.Close(); done <- err }()
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Errorf("Run: %v", err)
				}
			}()
			roots := x509.NewCertPool()
			roots.AddCert(a.CA.Certificate())
			// Use a historical verification time to observe the served leaf, not to
			// claim a normal HTTPS client would accept an expired pair.
			d := tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: "console.lab.test", Time: func() time.Time { return verifiedAt }, MinVersion: tls.VersionTLS12}}
			conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if got := conn.(*tls.Conn).ConnectionState().PeerCertificates[0]; got.SerialNumber.Cmp(cert.SerialNumber) != 0 {
				t.Fatal("server did not fall back to its stored certificate")
			}
			alerts := openAlerts(t, a)
			for _, al := range alerts {
				if expired {
					if al.Condition == ConditionConsoleCertificate && strings.Contains(al.Message, "tls_cert") {
						return
					}
					continue
				}
				// A name the internal CA cannot sign is not a failed renewal: the stored
				// pair keeps serving and the name is reported on its own, by name.
				if al.Condition == ConditionConsoleCertificate {
					t.Fatalf("a name the CA cannot sign failed the renewal: %q", al.Message)
				}
				if al.Condition == ConditionConsoleNames && strings.Contains(al.Message, "sibling.lab.test") && !strings.Contains(al.Message, "console.lab.test") {
					return
				}
			}
			t.Fatalf("no actionable console alert: %v", alerts)
		})
	}
}
