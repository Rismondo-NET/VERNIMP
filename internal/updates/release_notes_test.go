package updates

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestReleaseNotesFollowOnlyTheCheckedAsset(t *testing.T) {
	s, _, dir := holdService(t)
	s.CanCheck = func(context.Context) error { return nil }
	const notes = "Line one\n<em>Line two</em>\n[Release notes truncated]"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/commits/") {
			if err := json.NewEncoder(w).Encode(map[string]string{"sha": strings.Repeat("b", 40)}); err != nil {
				t.Error(err)
			}
			return
		}
		candidate := release{ID: 8, Tag: "v2.0.0", Body: notes, Assets: []releaseAsset{{ID: 9, Name: AssetName("2.0.0"), Size: 64, State: "uploaded", Digest: "sha256:" + strings.Repeat("a", 64)}}}
		older := release{ID: 10, Tag: "v1.1.0", Body: "Older release", Assets: []releaseAsset{{ID: 11, Name: AssetName("1.1.0"), Size: 64, State: "uploaded", Digest: "sha256:" + strings.Repeat("a", 64)}}}
		if err := json.NewEncoder(w).Encode([]release{candidate, older}); err != nil {
			t.Error(err)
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
	if err := s.Check(t.Context(), "admin", false); err != nil {
		t.Fatal(err)
	}
	v, err := s.View(t.Context())
	if err != nil || v.Candidate == nil || v.ReleaseNotes != notes || v.NotesTruncated {
		t.Fatalf("checked release text is missing: %v", err)
	}
	c := *v.Candidate
	c.Notes = "uncached text"
	raw, err := json.Marshal(Status{Candidate: &c})
	if err != nil || strings.Contains(string(raw), "uncached text") {
		t.Fatal("catalog text entered the updater status")
	}
	writeOutcome(t, dir, Status{State: Prepared, Candidate: &c})
	if v, err := s.View(t.Context()); err != nil || v.ReleaseNotes != notes {
		t.Fatalf("matching preparation lost its notes: %v", err)
	}
	c.AssetID++
	writeOutcome(t, dir, Status{State: Prepared, Candidate: &c})
	if v, err := s.View(t.Context()); err != nil || v.ReleaseNotes != "" {
		t.Fatal("different asset inherited cached notes")
	}
}

func TestBoundedReleaseNotes(t *testing.T) {
	prefix := strings.Repeat("a", (16<<10)-1)
	got := releaseNotes(prefix + "€")
	if !utf8.ValidString(got) || got != prefix+"\n[Release notes truncated]" || releaseNotes(" \n\t") != "" {
		t.Fatal("incorrect text boundary or empty release notes")
	}
}

func TestCancellationPendingAcrossStatusReads(t *testing.T) {
	s, _, _ := holdService(t)
	p := policy{action: "cancel", request: "pending"}
	for _, action := range []string{"cancel", "cancel", "prepare", "install"} {
		p.action = action
		v, err := s.view(p, Status{State: Prepared, RequestID: "prior"})
		if err != nil || v.CancellationPending != (action == "cancel") || v.CancellationPending && v.State != Preparing {
			t.Fatalf("pending %s misreported: %+v %v", action, v, err)
		}
	}
	p.action = "cancel"
	for _, answer := range []Status{{State: Available, RequestID: p.request}, {State: Recovery, RequestID: "prior"}} {
		if v, err := s.view(p, answer); err != nil || v.CancellationPending {
			t.Fatal("cancel indicator outlived pending request")
		}
	}
	p.resolution = Unconfirmed
	if v, err := s.view(p, Status{}); err != nil || v.CancellationPending || v.State != Unconfirmed {
		t.Fatal("lost request must stay unconfirmed")
	}
}
