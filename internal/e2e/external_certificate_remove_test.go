package e2e_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
)

func removeCertificate(c *client, certificate string, status int) map[string]any {
	c.w.t.Helper()
	path := "/api/v1/certificates/" + certificate
	name := c.must(200, "GET", path, nil)["name"]
	return c.must(status, "PUT", path+"/archived", map[string]any{"archived": true, "confirmName": name})
}

// A certificate signed from a CSR or enrolled by an ACME client leaves the
// inventory once it has ended, and can then be deleted. Its revocation stays
// on the CRL, and the client that comes back gets a new entry.
func TestCertificatesForOutsideKeysAreRemoved(t *testing.T) {
	w := newWorld(t)
	protocol := acmeserver.New(w.app.Service.IssuingCA, w.app.Engine, acmeserver.Options{
		Origin: w.srv.URL, Validate: func(context.Context, acmeserver.Profile, acmeserver.Proof) error { return nil },
		WorkHeld: func() (bool, error) { return false, nil },
	})
	w.app.API.Enrollment, w.app.Service.Enrollment = protocol, protocol
	admin := w.admin()
	caID := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Removal test CA", "environment": "lab"}))

	host := "route-enrollment.example.test"
	sign := func() string {
		draft := admin.must(201, "POST", "/api/v1/csr-requests", map[string]any{"caId": caID, "pem": acmesCSRPem(t, host), "validityDays": 7})["certificateId"].(string)
		if got := removeCertificate(admin, draft, 409)["error"].(string); !strings.Contains(got, "one day after") {
			t.Fatalf("an unsigned request: %s", got)
		}
		return admin.must(200, "POST", "/api/v1/csr-requests/"+draft+"/sign", nil)["certificateId"].(string)
	}
	cfg := admin.must(201, "POST", "/api/v1/acme-profiles", enrollmentProfileInput("Removal profile", caID))
	credential := admin.must(201, "POST", "/api/v1/acme-profiles/"+cfg["id"].(string)+"/eab", map[string]any{"label": "client"})
	core := newACMERouteClient(t, w, cfg["directory"].(string), credential)
	enroll := func() string {
		acmesFinalizeRouteOrder(t, w, core, host)
		return w.ids(`SELECT certificate_id FROM versions ORDER BY rowid DESC LIMIT 1`)[0]
	}
	for name, issue := range map[string]func() string{"csr": sign, "acme": enroll} {
		revoked := issue()
		admin.must(200, "GET", "/api/v1/ca-profiles", nil)
		admin.must(200, "GET", "/api/v1/dns-profiles", nil)
		path := "/api/v1/certificates/" + revoked
		if admin.must(200, "GET", path, nil)["removableAfter"] == nil {
			t.Fatalf("%s: the console cannot say when it can be removed", name)
		}
		if got := removeCertificate(admin, revoked, 409)["error"].(string); !strings.Contains(got, "after it expires on 20") || !strings.Contains(got, "revoke it") {
			t.Fatalf("%s: %s", name, got)
		}
		version := w.ids(`SELECT id FROM versions WHERE certificate_id=?`, revoked)[0]
		serial := w.ids(`SELECT serial FROM versions WHERE id=?`, version)[0]
		shown := admin.must(200, "GET", path, nil)["name"]
		revocations := issuingCAsPath + "/" + caID + "/revocations"
		admin.must(202, "POST", revocations, map[string]any{"versionId": version, "reasonCode": 1, "typedName": shown})
		if admin.must(200, "GET", path, nil)["removableAfter"] != nil {
			t.Fatalf("%s: still held after the revocation", name)
		}
		w.user("operator").must(403, "PUT", path+"/archived", map[string]any{"archived": true, "confirmName": shown})
		removeCertificate(admin, revoked, 204)
		if again := issue(); again == revoked {
			t.Fatalf("%s: a new certificate went into the removed entry", name)
		}
		admin.must(204, "POST", path+"/deletion", deletionBody(admin, path))
		w.drive()
		_, _, list := issuingGeneration(w, caID+"-g1")
		found := false
		for _, entry := range list.RevokedCertificateEntries {
			found = found || strings.EqualFold(entry.SerialNumber.Text(16), strings.TrimLeft(strings.ReplaceAll(serial, ":", ""), "0"))
		}
		if !found {
			t.Fatalf("%s: the CRL lost serial %s of the deleted certificate", name, serial)
		}
	}
	expired := sign()
	w.clk.Advance(8 * 24 * time.Hour)
	admin = w.admin()
	removeCertificate(admin, expired, 204)
	path := "/api/v1/certificates/" + expired
	admin.must(204, "PUT", path+"/archived", map[string]any{"archived": false, "confirmName": admin.must(200, "GET", path, nil)["name"]})
	removeCertificate(admin, expired, 204)
	admin.must(204, "POST", path+"/deletion", deletionBody(admin, path))
	w.requireSound()
}
