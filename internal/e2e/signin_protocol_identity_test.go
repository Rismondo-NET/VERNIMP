package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

// OpenID Connect and SAML identify the same directory user by tenant and
// object ID. Each sign-in applies the current assignment to all sessions.
func TestSignInProtocolChangeKeepsTheDirectoryUser(t *testing.T) {
	w := newWorld(t)
	d := activateDirectory(w)
	local := w.admin()

	w.clk.Advance(time.Minute)
	oidc, before := w.directorySignIn(d, entradouble.Admin)
	if before["role"] != "admin" || before["source"] != "entra" {
		t.Fatalf("OpenID Connect sign-in: %v", before)
	}

	// Switch to SAML, test and activate from the local session.
	s := &samlDirectory{idp: samldouble.New(t, entradouble.Tenant, w.clk.Now()), acs: w.srv.URL + signInCallback}
	local.must(200, "PUT", signInConfig, s.settings(nil))
	oidc.must(401, "GET", "/api/v1/session", nil)
	if flow := s.test(w, local, entradouble.Admin); flow["status"] != "confirmed" {
		t.Fatalf("SAML test sign-in: %v", flow)
	}
	if out := local.must(200, "POST", signInCert+"/activate", confirmed(nil)); out["active"] != true || out["protocol"] != "saml" {
		t.Fatalf("SAML activation: %v", out)
	}

	w.clk.Advance(time.Minute)
	earlier, admin := s.signIn(w, entradouble.Admin)
	earlier.must(200, "GET", "/api/v1/users", nil)
	if admin["id"] != before["id"] || admin["role"] != "admin" || admin["source"] != "entra" {
		t.Errorf("SAML sign-in: %v, before %v", admin, before)
	}

	// A later regular sign-in takes the role assigned now.
	w.clk.Advance(time.Minute)
	viewer := entradouble.Admin
	viewer.Roles = []string{"VERNIMP.Viewer"}
	c, after := s.signIn(w, viewer)
	if after["id"] != before["id"] || after["role"] != "viewer" {
		t.Errorf("SAML sign-in with a viewer assignment: %v", after)
	}
	c.must(403, "GET", "/api/v1/users", nil)
	earlier.must(403, "GET", "/api/v1/users", nil)

	if n := w.count(`SELECT COUNT(*) FROM users WHERE idp_subject=?`, entradouble.Admin.ObjectID); n != 1 {
		t.Errorf("directory users for one object ID: %d", n)
	}
	if n := w.count(`SELECT COUNT(*) FROM users WHERE idp_subject IS NOT NULL AND idp_subject<>''`); n != 1 {
		t.Errorf("directory users: %d", n)
	}
	local.must(200, "GET", "/api/v1/users", nil)
}

// A certificate prepared for OpenID Connect stays behind when the protocol
// changes. SAML has no use for it, so it can be discarded there too.
func TestPreparedCertificateIsDiscardedUnderSAML(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	local := w.admin()
	prepareDirectory(w, local, pointAtDirectory(w))
	if out := local.must(200, "GET", signInConfig, nil); out["unusedCertificate"] != nil {
		t.Fatal("a certificate that can still be used is called unused")
	}
	s := pointAtSAML(w)
	out := local.must(200, "PUT", signInConfig, s.settings(nil))
	if out["unusedCertificate"] == nil {
		t.Fatal("the prepared certificate is not shown")
	}
	w.user("operator").must(403, "DELETE", signInCert+"/prepared", nil)
	local.must(200, "DELETE", signInCert+"/prepared", nil)
	out = local.must(200, "GET", signInConfig, nil)
	if out["unusedCertificate"] != nil || out["protocol"] != "saml" || w.count(`SELECT COUNT(*) FROM secrets WHERE purpose='sign_in_certificate'`) != 0 {
		t.Fatalf("not discarded: %v", out)
	}
	local.must(404, "DELETE", signInCert+"/prepared", nil)
}
