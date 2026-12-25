package discovery

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/listing"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

// The names are those of the console (tables.test.mjs), and the list sorts by them, not by "C=" or "CN=".
func TestSightingsSortByTheIssuerShown(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"CN=YR1,O=Let's Encrypt,C=US": "Let's Encrypt YR1", "CN=Example Issuing CA 2,O=Example GmbH,C=AT": "Example Issuing CA 2",
		`O=Example\, Inc.,C=US`: "Example, Inc.", "C=US, O=Other, CN=R3": "Other R3", "OU=x,C=US": "OU=x,C=US", "Test CA": "Test CA", "": "",
		`OU=Ops\,CN=Example Root,O=Vendor`: "Vendor", `CN=Issuing 1, O="Example, ""Inc"" GmbH"`: `Example, "Inc" GmbH Issuing 1`,
		"CN=A,CN=B,O=C": "CN=A,CN=B,O=C", `CN=a\2Cb,O=C`: `CN=a\2Cb,O=C`, "CN=A,O=Example, Inc.": "CN=A,O=Example, Inc.", "CN=,O=C": "CN=,O=C", "CN=Root+OU=East,O=Example": "Example Root",
		"CN=Example CA,O=Example\u00a0GmbH": "Example CA",
	} {
		if got := issuerName(text); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
	ask, err := ParseSightings(url.Values{"sort": {"issuer"}})
	if err != nil {
		t.Fatal(err)
	}
	pick := listing.NewPicker[string](sightingList(), ask)
	for i, issuer := range []string{"CN=Example CA,O=Example West", "CN=Zeta CA", "", "C=AT,O=Example East,CN=Example CA", "CN=R3,O=Beta", "CN=Alpha CA"} {
		pick.Add(int64(i), sightingOrder(Sighting{Facts: Facts{Issuer: issuer}}, ask.Sort(), nil), issuer)
	}
	got, _, _, err := pick.Page()
	want := []string{"CN=Alpha CA", "CN=R3,O=Beta", "C=AT,O=Example East,CN=Example CA", "CN=Example CA,O=Example West", "CN=Zeta CA", ""}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("sorted: %q, %v", got, err)
	}
}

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

// Two certificates can have the same first DNS name, so the list says which one it means by its name in VERNIMP.
func TestManagedCertificateHasItsName(t *testing.T) {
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
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "*.example.test"}, DNSNames: []string{"*.example.test"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(60 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca','ca','https://ca.example.test','lab',?1);
		INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms) VALUES
			('crt_1','wildcard for the branch','["*.example.test"]','ca','{}','lab',?1),('crt_2','wildcard','["*.example.test"]','ca','{}','lab',?1);
		INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms) VALUES
			('ver_1','crt_1','o1',?2,'','','f1',?1,?1,'1',?1),('ver_2','crt_2','o2',?2,'','','f2',?1,?1,'1',?1)`, store.Ms(now), leaf); err != nil {
		t.Fatal(err)
	}
	s := Service{DB: db, Clock: clock.NewFake(now)}
	got, err := s.Managed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "wildcard" || got[0].CertificateID != "crt_2" || got[1].Name != "wildcard for the branch" || got[1].Names[0] != "*.example.test" {
		t.Fatalf("managed: %+v", got)
	}
}
