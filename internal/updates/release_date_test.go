package updates

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

var published = time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC)

// The publication date is for display. It goes from the release source to the view beside the notes, and
// enters neither the updater protocol nor the public candidate.
func TestPublicationDateStaysBesideTheNotes(t *testing.T) {
	s, _, dir := holdService(t)
	s.CanCheck = func(context.Context) error { return nil }
	date := `"2026-12-01T10:30:00+01:00"`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/commits/") {
			_, _ = w.Write([]byte(`{"sha":"` + strings.Repeat("b", 40) + `"}`))
			return
		}
		_, _ = w.Write([]byte(`[{"id":8,"tag_name":"v2.0.0","body":"Notes","published_at":` + date + `,"assets":[{"id":9,"name":"` + AssetName("2.0.0") +
			`","size":64,"state":"uploaded","digest":"sha256:` + strings.Repeat("a", 64) + `"}]}]`))
	}))
	defer srv.Close()
	address, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: routeLocal{address, srv.Client().Transport}}
	g := newGitHub(s.Repository, s.Clock, client, client)
	g.trust = func() (Trust, error) { return Trust{}, nil }
	s.Source = g
	if err := s.Check(t.Context(), "admin", false); err != nil {
		t.Fatal(err)
	}
	v, err := s.View(t.Context())
	if err != nil || v.ReleaseNotes != "Notes" || !v.ReleasePublished.Equal(published) {
		t.Fatalf("the offer lost its date: %v %v", v.ReleasePublished, err)
	}
	c, err := g.Latest(t.Context(), "1.0.0", vault.Secret{})
	if err != nil || !c.Published.Equal(published) {
		t.Fatalf("the source lost its date: %v", err)
	}
	for _, value := range []any{c, Status{Candidate: c}, c.Identity()} {
		if raw, err := json.Marshal(value); err != nil || strings.Contains(string(raw), "2026") {
			t.Fatalf("the date left the catalogue: %s %v", raw, err)
		}
	}
	prepared := *v.Candidate
	writeOutcome(t, dir, Status{State: Prepared, Candidate: &prepared})
	if v, err := s.View(t.Context()); err != nil || !v.ReleasePublished.Equal(published) {
		t.Fatalf("the prepared release lost its date: %v", err)
	}
	prepared.AssetID++
	writeOutcome(t, dir, Status{State: Prepared, Candidate: &prepared})
	if v, err := s.View(t.Context()); err != nil || !v.ReleasePublished.IsZero() {
		t.Fatalf("a different asset inherited the date: %v", err)
	}
	// A source without a usable date still offers the release.
	for _, date = range []string{`null`, `""`, `"soon"`} {
		if c, err := g.Latest(t.Context(), "1.0.0", vault.Secret{}); err != nil || c == nil || !c.Published.IsZero() {
			t.Fatalf("published_at %s: %+v %v", date, c, err)
		}
	}
}

// An offer that an older version stored has no date, and before that no notes.
func TestOlderStoredOffersStillDecode(t *testing.T) {
	s, _, _ := holdService(t)
	base := `{"version":"2.0.0","releaseId":8,"assetId":9,"size":64,"digest":"` + strings.Repeat("a", 64) + `","commit":"` + strings.Repeat("b", 40) + `"`
	for stored, notes := range map[string]string{base + `}`: "", base + `,"notes":"Kept"}`: "Kept"} {
		if _, err := s.DB.SQL().ExecContext(t.Context(), `UPDATE platform_updates SET candidate=?, check_repository=? WHERE one=1`, stored, s.Repository); err != nil {
			t.Fatal(err)
		}
		v, err := s.View(t.Context())
		if err != nil || v.Candidate == nil || v.State != Available || v.ReleaseNotes != notes || !v.NotesIncomplete || len(v.EarlierReleases) != 0 {
			t.Fatalf("%s: %+v %v", stored, v, err)
		}
		if raw, err := json.Marshal(v); err != nil || strings.Contains(string(raw), "releasePublishedAt") {
			t.Fatalf("%s: a date was invented: %v", stored, err)
		}
	}
}

func TestReleaseDate(t *testing.T) {
	for _, text := range []string{"", "yesterday", "0001-01-01T00:00:00Z", "1999-12-31T23:59:59Z", "9999-12-31T23:59:59-01:00", "2026-13-01T00:00:00Z"} {
		if got := releaseDate(text); !got.IsZero() {
			t.Errorf("%q became %v", text, got)
		}
	}
	for _, text := range []string{"2000-01-01T00:00:00Z", "9999-12-31T23:59:59Z"} { // the page shows the same range
		if got := releaseDate(text); got.Format(time.RFC3339) != text {
			t.Errorf("%q became %v", text, got)
		}
	}
	if got := releaseDate("2026-12-01T10:30:00+01:00"); !got.Equal(published) {
		t.Errorf("date read as %v", got)
	}
}

// The date is for display. Whatever the release source sends in its place, on the offered release or on an
// older one beside it, must not stop the check, the preparation or the reading of the stored offer.
func TestAnUnusableDateStopsNothing(t *testing.T) {
	s, _, _ := holdService(t)
	s.CanCheck = func(context.Context) error { return nil }
	var offered, older string
	entry := func(id int, version, date string) string {
		return fmt.Sprintf(`{"id":%d,"tag_name":"v%s","body":"Notes"%s,"assets":[{"id":%d,"name":"%s","size":64,"state":"uploaded","digest":"sha256:%s"}]}`,
			id, version, date, id+1, AssetName(version), strings.Repeat("a", 64))
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/commits/"):
			_, _ = w.Write([]byte(`{"sha":"` + strings.Repeat("b", 40) + `"}`))
		case strings.HasSuffix(r.URL.Path, "/releases/8"):
			_, _ = w.Write([]byte(entry(8, "2.0.0", offered)))
		default:
			_, _ = w.Write([]byte("[" + entry(6, "1.1.0", older) + "," + entry(8, "2.0.0", offered) + "]"))
		}
	}))
	defer srv.Close()
	address, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: routeLocal{address, srv.Client().Transport}}
	g := newGitHub(s.Repository, s.Clock, client, client)
	g.trust = func() (Trust, error) { return Trust{}, nil }
	s.Source = g
	const good = `,"published_at":"2026-12-01T09:30:00Z"`
	check := func(name string, want time.Time) {
		t.Helper()
		if _, err := s.DB.SQL().ExecContext(t.Context(), `UPDATE platform_updates SET candidate='', checked_ms=0, next_ms=0 WHERE one=1`); err != nil {
			t.Fatal(err)
		}
		if err := s.Check(t.Context(), "admin", false); err != nil {
			t.Fatalf("%s stopped the check: %v", name, err)
		}
		v, err := s.View(t.Context())
		if err != nil || v.State != Available || v.Candidate == nil || v.Candidate.Version != "2.0.0" || v.CheckCause != "" || !v.ReleasePublished.Equal(want) {
			t.Fatalf("%s: %+v %v", name, v, err)
		}
		if raw, err := json.Marshal(v); err != nil || strings.Contains(string(raw), "releasePublishedAt") == want.IsZero() {
			t.Fatalf("%s: the answer is %s %v", name, raw, err)
		}
		if c, err := g.Release(t.Context(), "2.0.0", 8, vault.Secret{}); err != nil || c.AssetID != 9 {
			t.Fatalf("%s stopped the preparation: %v", name, err)
		}
	}
	for _, value := range []string{"", `null`, `5`, `1e400`, `true`, `{}`, `{"at":"2026-12-01T09:30:00Z"}`, `[]`, `["2026-12-01T09:30:00Z"]`, `""`, `"soon"`,
		`"0000-01-01T00:00:00Z"`, `"9999-12-31T23:59:59-01:00"`, `"99999-01-01T00:00:00Z"`, `"2026-02-30T00:00:00Z"`} {
		date := value
		if value != "" {
			date = `,"published_at":` + value
		}
		offered, older = date, good
		check("offered "+value, time.Time{})
		offered, older = good, date
		check("older "+value, published)
		// The same value in an offer that is already stored.
		stored := strings.Replace(date, "published_at", "published", 1)
		if _, err := s.DB.SQL().ExecContext(t.Context(), `UPDATE platform_updates SET candidate=? WHERE one=1`,
			`{"version":"2.0.0","releaseId":8,"assetId":9,"size":64,"digest":"`+strings.Repeat("a", 64)+`","commit":"`+strings.Repeat("b", 40)+`","notes":"Kept"`+stored+`}`); err != nil {
			t.Fatal(err)
		}
		if v, err := s.View(t.Context()); err != nil || v.State != Available || v.ReleaseNotes != "Kept" || !v.ReleasePublished.IsZero() {
			t.Fatalf("stored %s: %+v %v", value, v, err)
		}
	}
	// Only the date is read this way. What identifies the release still has to be right.
	offered = `,"published_at":5,"draft":5`
	if _, err := g.Latest(t.Context(), "1.0.0", vault.Secret{}); err != ErrSource {
		t.Fatalf("a malformed release was accepted: %v", err)
	}
}
