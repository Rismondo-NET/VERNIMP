package acmdouble

import (
	"crypto/tls"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/sigv4"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestDoubleRejectsTamperedSigV4Payload(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))
	d := Start(t, clk, Options{})
	g := &netguard.Guard{LoopbackForTests: true}
	client := g.Client(netguard.Policy{}, netguard.Options{TLS: &tls.Config{RootCAs: d.Roots, MinVersion: tls.VersionTLS12}})
	payload := "Action=GetCallerIdentity&Version=2011-06-15"
	changed := payload + "&Extra=value"
	creds := sigv4.Credentials{AccessKeyID: vault.SecretString(base.id), SecretAccessKey: vault.SecretString(base.key), SessionToken: vault.SecretString(base.session)}
	for _, tt := range []struct {
		sent   string
		status int
	}{{payload, http.StatusOK}, {changed, http.StatusForbidden}} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, d.Origins[STSHost]+"/", strings.NewReader(tt.sent))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = STSHost
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
		if err := sigv4.Sign(req, []byte(payload), Region, "sts", clk.Now(), creds); err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tt.status {
			t.Fatalf("STS returned %d for the signed payload check, want %d", resp.StatusCode, tt.status)
		}
	}
}
