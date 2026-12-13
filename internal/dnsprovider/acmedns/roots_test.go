package acmedns_test

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/acmedns"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/acmednsdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestProfileRootsPreservePEMLineBreaks(t *testing.T) {
	for _, f := range acmedns.Definition().Fields {
		if f.Name == "roots_pem" {
			if !f.Multiline || f.Required || f.Secret {
				t.Fatal("the public HTTPS roots need an optional multiline field")
			}
			return
		}
	}
	t.Fatal("missing HTTPS roots field")
}

func TestProfileRootsTrustOnlyTheConfiguredAcmeDNSAPI(t *testing.T) {
	d := acmednsdouble.Start(t, "auth.example.net")
	account := d.Register()
	value := val(1)
	serve := func(w http.ResponseWriter, _ *http.Request, _ int) { fmt.Fprintf(w, `{"txt":%q}`, value) }
	a, b := notifydouble.StartWebhook(t, clock.Real().Now(), serve), notifydouble.StartWebhook(t, clock.Real().Now(), serve)
	for _, tc := range []struct {
		name, url, roots string
		success          bool
	}{
		{"system roots", a.URL, "", false}, {"profile root", a.URL, a.Roots, true}, {"different server", b.URL, a.Roots, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secret := vault.SecretString(credential(d, map[string]acmednsdouble.Account{"example.test": account}, func(m map[string]any) { m["server"] = tc.url; m["roots_pem"] = tc.roots }))
			def := acmedns.Definition()
			if err := def.CheckFields(secret); err != nil {
				t.Fatal(err)
			}
			p, err := def.New(secret, env("example.test"))
			if err != nil {
				t.Fatal(err)
			}
			err = p.Present(t.Context(), account.FullDomain+".", value)
			if (err == nil) != tc.success {
				t.Fatalf("TLS result: %v, want success=%v", err, tc.success)
			}
		})
	}
	if len(a.Requests()) != 1 || len(b.Requests()) != 0 {
		t.Fatal("credentials reached an untrusted API")
	}
}
