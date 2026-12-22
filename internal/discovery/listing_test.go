package discovery

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/listing"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

// The search and the order cover every sighting, beyond the 250 the plain list returns.
func TestSightingPageCoversEverySighting(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "discovery.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	s := Service{DB: db, Clock: clock.NewFake(now)}
	const count = 400
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		for i := range count {
			name := fmt.Sprintf("web%d.example.test", i)
			x := Sighting{ID: fmt.Sprintf("sight_%06d", i), SourceID: NetworkSource, Place: "tls://" + name + ":443", Host: name, Port: 443, Protocol: "tls",
				Fingerprint: fmt.Sprintf("%064x", i), SPKIFingerprint: fmt.Sprintf("%064x", i), FirstSeen: now, LastSeen: now.Add(time.Duration(i) * time.Second),
				Facts: Facts{Names: []string{name}, Issuer: "CN=Test CA " + []string{"Amber", "Blue"}[i%2], Serial: fmt.Sprintf("%012x", i), NotBefore: now, NotAfter: now.Add(time.Duration(count-i) * 24 * time.Hour)}}
			if i == 7 {
				x.NotAfter = now.Add(-time.Hour)
			}
			if err := recordSighting(ctx, tx, &x); err != nil {
				return err
			}
		}
		hidden := Sighting{ID: "hidden", SourceID: "ct_crtsh", Place: "ct", Fingerprint: "x", FirstSeen: now, LastSeen: now, Facts: Facts{CTProblem: "unreadable", Names: []string{"web1.example.test"}}}
		return recordSighting(ctx, tx, &hidden)
	})
	if err != nil {
		t.Fatal(err)
	}
	read := func(query string, f SightingFilter) SightingPage {
		t.Helper()
		values, err := url.ParseQuery(query)
		if err != nil {
			t.Fatal(err)
		}
		ask, err := ParseSightings(values)
		if err != nil {
			t.Fatal(err)
		}
		page, err := s.SightingPage(ctx, f, ask)
		if err != nil {
			t.Fatal(err)
		}
		if page.All != count {
			t.Fatalf("%s: all is %d", query, page.All)
		}
		return page
	}
	for query, want := range map[string]struct {
		total int
		first string
	}{
		"sort=-seen":               {count, "sight_000399"},
		"sort=seen":                {count, "sight_000000"},
		"sort=name":                {count, "sight_000000"},
		"sort=-name":               {count, "sight_000399"}, // web399 after web40: numbers by value
		"sort=expires":             {count, "sight_000007"},
		"q=web5.example":           {1, "sight_000005"},
		"q=TEST+ca+blue&sort=seen": {count / 2, "sight_000001"},
		"q=network+scan+web39":     {11, "sight_000399"},
		"q=sight_000123":           {1, "sight_000123"},
		"q=00000000007b":           {1, "sight_000123"},
		"q=%27+OR+1%3D1":           {0, ""},
	} {
		page := read(query, SightingFilter{})
		if page.Total != want.total || want.total > 0 && page.Items[0].ID != want.first {
			t.Errorf("%s: %d sightings, first %v", query, page.Total, page.Items[:min(1, len(page.Items))])
		}
	}
	if page := read("q=web&sort=-findings", SightingFilter{Finding: "discovery_expired"}); page.Total != 1 || page.Items[0].ID != "sight_000007" {
		t.Errorf("a filter with a search: %d", page.Total)
	}
	seen, after := map[string]bool{}, ""
	for {
		page := read("sort=issuer&limit=150&after="+after, SightingFilter{})
		for _, x := range page.Items {
			if len(seen) >= count/2 != strings.HasSuffix(x.Issuer, "Blue") {
				t.Fatalf("%s is out of order", x.ID)
			}
			seen[x.ID] = true
		}
		if after = page.Next; after == "" {
			break
		}
	}
	if len(seen) != count {
		t.Errorf("the pages hold %d of %d sightings", len(seen), count)
	}
	for _, bad := range []string{"sort=facts", "limit=201", "after=x"} {
		values, _ := url.ParseQuery(bad)
		if _, err := ParseSightings(values); !errors.Is(err, listing.ErrQuery) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
