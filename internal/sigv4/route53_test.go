package sigv4

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestRoute53ScopeAndPaths(t *testing.T) {
	at := time.Date(2025, 12, 2, 5, 12, 3, 0, time.UTC)
	c := Credentials{AccessKeyID: vault.SecretString("SYNTHETICKEY0001"), SecretAccessKey: vault.SecretString("synthetic"), SessionToken: vault.SecretString("session")}
	const zone = "https://route53.amazonaws.com/2013-04-01/hostedzone/Z123"
	// Independently computed from the canonical request using Node crypto.
	for _, tc := range []struct{ method, url, payload, signature string }{
		{"GET", zone + "/rrset?type=TXT&name=_acme-challenge.example.test.&maxitems=1", "", "525037b9285eb4726493fefbe68f93680773f0c28a80a449d47ebb1acaed2b03"},
		{"POST", zone + "/rrset/", "<test/>", "284f7f82945cea2a07154224f492d348e71b481af22b7fbbffa056f2572ca4c4"},
		{"GET", zone + "/../Z456", "", ""},
		{"GET", zone + "%2frrset", "", ""},
		{"GET", strings.Replace(zone, "https:", "http:", 1), "", ""},
		{"GET", strings.Replace(zone, "route53.", "other.", 1), "", ""},
		{"POST", zone, "<test/>", ""},
		{"DELETE", zone + "/rrset/", "", ""},
	} {
		r, err := http.NewRequest(tc.method, tc.url, strings.NewReader(tc.payload))
		if err != nil {
			t.Fatal(err)
		}
		if tc.payload != "" {
			r.Header.Set("Content-Type", "application/xml")
		}
		if Sign(r, nil, "us-east-1", "acm", at, c) == nil {
			t.Fatal("root signer accepted a path")
		}
		err = SignRoute53(r, []byte(tc.payload), at, c)
		if tc.signature == "" {
			if err == nil || r.Header.Get("Authorization") != "" {
				t.Error("unexpected signature for invalid operation")
			}
		} else if err != nil || !strings.HasSuffix(r.Header.Get("Authorization"), "Signature="+tc.signature) {
			t.Errorf("signature mismatch for %s", tc.method)
		}
	}
}
