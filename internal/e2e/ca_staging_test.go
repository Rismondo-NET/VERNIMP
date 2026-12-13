package e2e_test

import (
	"net/url"
	"strings"
	"testing"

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
