package e2e_test

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cacatalogue"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The staging directories of the catalogue are staging without any
// configuration, and a configured one is recognised however its address is
// written.
func TestCatalogueStagingDirectoriesAreStaging(t *testing.T) {
	w := newWorld(t)
	create := func(name string, row cacatalogue.Entry) map[string]any {
		t.Helper()
		body := map[string]any{"name": name, "catalogueId": row.ID, "contactEmail": "pki@example.test"}
		if row.EAB == cacatalogue.EABRequired {
			body["eabKid"], body["eabHmacKey"] = eabKid, newEABKey(t)
		}
		return w.caProfile(id(w, w.admin().must(201, "POST", "/api/v1/ca-profiles", body)))
	}
	var staging []cacatalogue.Entry
	for _, row := range cacatalogue.Default() {
		if row.Environment == store.EnvStaging {
			staging = append(staging, row)
		}
	}
	if len(staging) < 2 {
		t.Fatalf("staging rows: %v", staging)
	}
	for _, row := range staging {
		if p := create(row.ID, row); p["environment"] != store.EnvStaging {
			t.Errorf("%s is %v with the default configuration", row.ID, p["environment"])
		}
	}
	w.close()
	w.cfg.StagingDirectories = nil
	for _, row := range staging {
		u, err := url.Parse(row.DirectoryURL)
		if err != nil {
			t.Fatal(err)
		}
		w.cfg.StagingDirectories = append(w.cfg.StagingDirectories, "https://"+strings.ToUpper(u.Host)+":443"+u.Path+"/")
	}
	w.open()
	for _, row := range staging {
		if p := create("again "+row.ID, row); p["environment"] != store.EnvStaging {
			t.Errorf("%s is %v when listed with another spelling", row.ID, p["environment"])
		}
	}
}

// A changed list of staging directories can take the CA away from certificates
// that are in service. They are not renewed any more, so somebody has to hear
// of it, and of their end.
func TestACAThatIsNoLongerAllowedIsNotSilent(t *testing.T) {
	w := newWorldWith(t, worldOptions{noDev: true})
	w.configureCA(options{noBinding: true})
	w.issue()
	if err := w.driveUntil(func() bool { return w.versionCount() == 1 }); err != nil {
		t.Fatal(err)
	}
	c, err := store.GetCertificate(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	profile, err := store.GetCAProfile(w.ctx, w.app.DB.SQL(), c.CAProfileID)
	backupOK(t, err)
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), c.ID)
	backupOK(t, err)
	open := func(object, condition string) int {
		t.Helper()
		return w.count(`SELECT COUNT(*) FROM alerts WHERE object_id=? AND condition=? AND state='open'`, object, condition)
	}
	w.exec(`UPDATE ca_profiles SET environment='staging' WHERE id=?`, profile.ID)
	w.clk.Advance(v.NotAfter.Sub(w.clk.Now()) - time.Hour)
	w.drive()
	if n := open(profile.ID, "issuing_ca_trust_changed"); n != 1 {
		t.Errorf("%d alerts about the CA", n)
	}
	if n := open(w.certID, "expiring"); n != 1 {
		t.Errorf("%d alerts about the end of the certificate", n)
	}
	w.exec(`UPDATE ca_profiles SET environment=? WHERE id=?`, profile.Environment, profile.ID)
	w.drive()
	if n := open(profile.ID, "issuing_ca_trust_changed"); n != 0 {
		t.Errorf("%d alerts about a CA that is allowed again", n)
	}
}
