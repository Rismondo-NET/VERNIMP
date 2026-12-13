package e2e_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/entra"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/graphdouble"
)

func TestEntraCredentialExpiryAndApprovedReplacement(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := w.admin()
	d, conn := configureEntra(w, c, graphdouble.Options{})
	original, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), conn)
	if err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(340 * 24 * time.Hour)
	if err := w.app.Service.CheckConnectionCertificateExpiry(w.ctx); err != nil {
		t.Fatal(err)
	}
	c = w.admin()
	found := false
	for _, a := range objects(c.must(200, "GET", "/api/v1/alerts", nil)["alerts"]) {
		if a["condition"] == "connection_certificate_expiry" && a["objectId"] == conn {
			found = true
		}
	}
	if !found {
		t.Fatal("no warning ahead of credential expiry")
	}
	base := "/api/v1/connection-profiles/" + conn
	path := base + "/credential-certificate"
	c.must(400, "PUT", base+"/credential", map[string]any{})
	c.must(204, "POST", path+"/prepare", nil)
	c.must(409, "POST", path+"/prepare", nil)
	if _, _, tokens, _ := d.Counts(); tokens != 0 {
		t.Fatal("prepare contacted the service")
	}
	prepared := downloadConnectionCertificate(w, c, path+"/prepared")
	c.must(204, "POST", base+"/test-connection", nil)
	w.refusedFor(c, "POST", path+"/activate", nil, "credential_replace")
	if _, _, tokens, _ := d.Counts(); tokens != 1 {
		t.Fatal("activation without approval contacted the service")
	}
	w.singleUse(c, "credential_replace", [2]string{"connection_profile", conn})
	out := c.must(502, "POST", path+"/activate", nil)
	w.expectCause(out["cause"], "connection_certificate_registration_pending", "warning")
	stillActive, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), conn)
	if err != nil || stillActive.AuthSecretID != original.AuthSecretID || stillActive.CredentialCertificatePEM != original.CredentialCertificatePEM || stillActive.Status != store.StatusOK {
		t.Fatal("failed activation changed the active credential")
	}
	c.must(204, "POST", base+"/test-connection", nil)
	if !downloadConnectionCertificate(w, c, path+"/prepared").Equal(prepared) {
		t.Fatal("failed activation changed the prepared certificate")
	}
	d.Register(prepared)
	c.must(204, "POST", path+"/activate", nil) // The same approval must still cover activation.
	c.must(404, "GET", path+"/prepared", nil)
	if !downloadConnectionCertificate(w, c, path).Equal(prepared) {
		t.Fatal("successful activation did not switch the public certificate")
	}
	if _, err := store.GetSecret(w.ctx, w.app.DB.SQL(), original.AuthSecretID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("retired signing key is still in the live vault")
	}
	c.must(204, "POST", base+"/test-connection", nil)
	c.must(204, "POST", path+"/prepare", nil)
	var discarded string
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT secret_id FROM pending_connection_certificates WHERE connection_id=?`, conn).Scan(&discarded); err != nil {
		t.Fatal(err)
	}
	c.must(204, "DELETE", path+"/prepared", nil)
	if _, err := store.GetSecret(w.ctx, w.app.DB.SQL(), discarded); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("discarded signing key is still in the live vault")
	}
}

func TestEntraRegistrationWaitAndSameKeyRecovery(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := w.admin()
	d, conn := configureEntra(w, c, graphdouble.Options{})
	base := "/api/v1/connection-profiles/" + conn
	cert := downloadConnectionCertificate(w, c, base+"/credential-certificate")
	d.Register(nil)
	before, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), conn)
	if err != nil {
		t.Fatal(err)
	}
	out := c.must(502, "POST", base+"/inventory", nil)
	w.expectCause(out["cause"], "connection_certificate_registration_pending", "warning")
	if !strings.Contains(out["error"].(string), "HTTP 400") {
		t.Fatal("the reported sign-in status did not match the service response")
	}
	w.clk.Advance(16 * time.Minute)
	out = c.must(502, "POST", base+"/inventory", nil)
	w.expectCause(out["cause"], "connection_certificate_registration_unconfirmed", "warning")
	_, _, tokens, _ := d.Counts()
	d.Register(cert)
	c.must(502, "POST", base+"/inventory", nil)
	if _, _, after, _ := d.Counts(); tokens != after {
		t.Fatal("parked credential contacted the service on ordinary inventory")
	}
	c.must(204, "POST", base+"/test-connection", nil)
	c.must(200, "POST", base+"/inventory", nil)
	after, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), conn)
	if err != nil || after.Status != store.StatusOK || before.AuthSecretID != after.AuthSecretID {
		t.Fatal("the same signing key was not usable after recovering the connection")
	}
}

func TestEntraConfirmedClientRejectionRecoversWithSameKey(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := w.admin()
	d, conn := configureEntra(w, c, graphdouble.Options{})
	base := "/api/v1/connection-profiles/" + conn
	d.RefuseSignIn(700016)
	out := c.must(502, "POST", base+"/inventory", nil)
	w.expectCause(out["cause"], "application_token_client_unavailable", "warning")
	p, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), conn)
	if err != nil || p.Status != store.StatusCredentialRejected {
		t.Fatal("confirmed rejection did not stop automatic contact")
	}
	d.RefuseSignIn(0)
	c.must(204, "POST", base+"/test-connection", nil)
	after, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), conn)
	if err != nil || after.Status != store.StatusOK || after.AuthSecretID != p.AuthSecretID {
		t.Fatal("successful test did not clear rejection with the same key")
	}
}

func TestEntraRollbackWithRetainedVersionAndRefusesForeign(t *testing.T) {
	for _, foreign := range []bool{false, true} {
		name := "retained version"
		if foreign {
			name = "foreign previous selection"
		}
		t.Run(name, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{loopback: true})
			w.configure(options{noBinding: true})
			w.issue()
			w.drive()
			c := w.admin()
			d, conn := configureEntra(w, c, graphdouble.Options{Delay: 30 * time.Second})
			consumer := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "Application Proxy rollback", "adapter": entra.New().Manifest().Type, "connectionProfileId": conn}))
			params := map[string]string{entra.ParamApplication: d.Apps[0].ID}
			w.approvePair(c, w.certID, consumer, entra.Kind, params)
			base := "/api/v1/consumers/" + consumer
			w.bindingID = id(w, c.must(201, "POST", base+"/bindings", map[string]any{"certificateId": w.certID, "kind": entra.Kind, "params": params}))
			w.standing(c, 120, "deliver", "retry")
			c.must(202, "POST", base+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
			driveEntraJobs(w)
			first := w.deploymentFor(consumer)
			if first.Stage != "verified" {
				t.Fatalf("first delivery did not verify: %s", w.jobs())
			}
			if !foreign {
				c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
				driveEntraJobs(w)
				c.must(202, "POST", base+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 2})
				driveEntraJobs(w)
				if dep := w.deploymentFor(consumer); dep.Stage != "verified" || dep.ID == first.ID {
					t.Fatalf("second delivery did not verify: %s", w.jobs())
				}
			}
			out := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "rollback", "consumerId": consumer, "bindingId": w.bindingID})
			w.singleUse(c, "rollback", refsOf(out["named"])...)
			c.must(202, "POST", base+"/rollback", map[string]any{"bindingId": w.bindingID})
			driveEntraJobs(w)
			attempts, _, _, _ := d.Counts()
			dep := w.deploymentFor(consumer)
			if foreign {
				if attempts != 1 || dep.State != "needs_attention" {
					t.Fatalf("foreign certificate was not refused: %s", w.jobs())
				}
			} else if attempts != 3 || dep.State != "rolled_back" || d.Thumbprint(d.Apps[0].ID) != first.ObjectName {
				t.Fatalf("previous certificate was not restored and probed: %s", w.jobs())
			}
		})
	}
}

func TestEntraInventoryKeepsReadableAppsAfterBetaShapeChange(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := w.admin()
	_, conn := configureEntra(w, c, graphdouble.Options{Shape: "renamed"})
	out := c.must(200, "POST", "/api/v1/connection-profiles/"+conn+"/inventory", nil)
	places := objects(out["inventory"].(map[string]any)["places"])
	if len(places) != 3 || places[0]["cause"].(map[string]any)["code"] != "application_api_shape_changed" || places[2]["managed"] != true {
		t.Fatal("failed application concealed readable applications or its cause")
	}
}

func TestEntraRefreshesAccessTokenBeforeExpiry(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := w.admin()
	d, conn := configureEntra(w, c, graphdouble.Options{})
	path := "/api/v1/connection-profiles/" + conn + "/inventory"
	c.must(200, "POST", path, nil)
	w.clk.Advance(58 * time.Minute)
	w.admin().must(200, "POST", path, nil)
	if _, _, tokens, _ := d.Counts(); tokens != 1 {
		t.Fatalf("token was not reused: %d exchanges", tokens)
	}
	w.clk.Advance(90 * time.Second)
	w.admin().must(200, "POST", path, nil)
	if _, _, tokens, _ := d.Counts(); tokens != 2 {
		t.Fatalf("token was not refreshed before expiry: %d exchanges", tokens)
	}
}
