package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/cacatalogue"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnscheck"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/caadouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func init() {
	registerEndpointChecks(beforeSignOut, "caa evidence", func(w *world, c *client) {
		c.must(200, "POST", "/api/v1/certificates/"+w.certID+"/dns-plan/caa", nil)
	})
}

func TestCAACacheDoesNotAuthorizeAnOrder(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	r := w.app.Issuer.Resolver
	r.Recursive = []string{caadouble.Start(t, nil, false)}
	w.app.Issuer.Catalogue = cacatalogue.Catalogue{{DirectoryURL: w.ca.DirectoryURL, CAAIssuers: []string{"test-ca.example"}}}
	c := w.admin()
	path := "/api/v1/certificates/" + w.certID + "/dns-plan"
	if got := c.must(200, "GET", path, nil); len(objects(got["caa"])) != 0 || got["caaCheckedAt"] != nil {
		t.Fatal("reading a saved DNS plan ran a CAA check")
	}
	first := c.must(200, "POST", path+"/caa", nil)
	if first["caaCheckedAt"] == nil || objects(first["caa"])[0]["status"] != "allowed" {
		t.Fatalf("recheck did not cache the allowed result: %v", first)
	}
	r.Recursive = []string{caadouble.Start(t, map[string][]string{
		"example.test.": {"example.test. 1 IN CAA 0 issue \"another-ca.example\""},
	}, false)}
	if got := c.must(200, "GET", path, nil); objects(got["caa"])[0]["status"] != "allowed" || got["caaCheckedAt"] != first["caaCheckedAt"] {
		t.Fatal("reading the plan changed cached CAA evidence")
	}
	w.issue()
	w.drive()
	if n := w.ca.Requests(pebbletest.PathNewOrder); n != 0 {
		t.Fatalf("cached permission was used to open %d orders", n)
	}
	if got := c.must(200, "GET", path, nil); objects(got["caa"])[0]["status"] != "forbidden" {
		t.Fatal("issuance failed to update the cached evidence")
	}
}

func TestCAACacheRejectsOlderObservation(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	issuer := w.app.Issuer
	issuer.Resolver.Recursive = []string{caadouble.Start(t, nil, false)}
	issuer.Catalogue = cacatalogue.Catalogue{{DirectoryURL: w.ca.DirectoryURL, CAAIssuers: []string{"test-ca.example"}}}
	cert, err := store.GetCertificate(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	ca, err := store.GetCAProfile(w.ctx, w.app.DB.SQL(), w.caID)
	backupOK(t, err)
	newer, err := issuer.RefreshCAA(w.ctx, cert, ca)
	backupOK(t, err)
	older := &acme.Issuer{DB: w.app.DB, Clock: clock.NewFake(w.clk.Now().Add(-time.Minute)), Catalogue: issuer.Catalogue,
		Resolver: &dnscheck.Resolver{Guard: issuer.Resolver.Guard, Recursive: []string{caadouble.Start(t, nil, true)}}}
	if _, err := older.RefreshCAA(w.ctx, cert, ca); err != nil {
		t.Fatal(err)
	}
	last, err := issuer.CachedCAA(w.ctx, cert.ID)
	backupOK(t, err)
	if !newer.CAACheckedAt.Equal(*last.CAACheckedAt) || last.CAA[0].Status != dnscheck.CAAAllowed {
		t.Fatal("older CAA evidence replaced the newer check")
	}
}
