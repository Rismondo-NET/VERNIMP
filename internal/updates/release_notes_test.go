package updates

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func TestNotesBetweenInstalledAndOffered(t *testing.T) {
	s, clk, dir := holdService(t)
	s.CanCheck = func(context.Context) error { return nil }
	s.Version = "1.0.8"
	entry := func(n int, text string) release {
		v := fmt.Sprintf("1.0.%d", n)
		return release{ID: int64(n), Tag: "v" + v, Body: text, Published: displayDate{published},
			Assets: []releaseAsset{{ID: int64(n + 100), Name: AssetName(v), Size: 64, State: "uploaded", Digest: "sha256:" + strings.Repeat("a", 64)}}}
	}
	draft, preview, rejected := entry(13, "draft"), entry(12, "preview"), entry(11, "rejected")
	draft.Draft, preview.Prerelease, rejected.Assets[0].State = true, true, "pending"
	var requests, mode atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch {
		case mode.Load() == 1:
			w.WriteHeader(http.StatusBadGateway)
		case strings.HasSuffix(r.URL.Path, "/commits/refs/tags/v1.0.14"):
			_, _ = fmt.Fprintf(w, `{"sha":"%s"}`, strings.Repeat("b", 40))
		case r.URL.Query().Get("page") == "1":
			list := []release{draft, preview, rejected, entry(9, "first"), entry(8, "installed"), entry(7, "old")}
			if mode.Load() == 2 {
				list = []release{entry(14, "updated"), entry(9, "first")}
			} else {
				list = append(list, make([]release, 100-len(list))...)
			}
			_ = json.NewEncoder(w).Encode(list)
		case r.URL.Query().Get("page") == "2":
			_ = json.NewEncoder(w).Encode([]release{entry(14, "latest"), entry(10, "second"), entry(9, "duplicate")})
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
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
	check := func() View {
		t.Helper()
		if err := s.Check(t.Context(), "admin", false); err != nil {
			t.Fatal(err)
		}
		v, err := s.View(t.Context())
		if err != nil || v.Candidate == nil || v.Candidate.Version != "1.0.14" {
			t.Fatalf("offer: %+v %v", v, err)
		}
		return v
	}
	v := check()
	if requests.Load() != 3 || v.ReleaseNotes != "latest" {
		t.Fatalf("got %d requests, notes %q", requests.Load(), v.ReleaseNotes)
	}
	history := func(v View) string {
		t.Helper()
		var wire struct {
			Earlier []struct{ Version, Notes, PublishedAt string } `json:"earlierReleases"`
		}
		raw, err := json.Marshal(v)
		if err != nil || json.Unmarshal(raw, &wire) != nil {
			t.Fatal("cannot read update status")
		}
		var got []string
		for _, note := range wire.Earlier {
			if note.PublishedAt != "2026-12-01T09:30:00Z" {
				t.Fatalf("wrong date for %s", note.Version)
			}
			got = append(got, note.Version+" "+note.Notes)
		}
		return strings.Join(got, ", ")
	}
	const want = "1.0.10 second, 1.0.9 first"
	if got := history(v); got != want {
		t.Fatalf("earlier releases = %q, want %q", got, want)
	}
	mode.Store(1)
	if v = check(); v.CheckCause != CheckFailed || history(v) != want {
		t.Fatal("offline check lost the saved notes or hid the failure")
	}
	s.Version = "1.0.9"
	if v, err = s.View(t.Context()); err != nil || history(v) != "1.0.10 second" {
		t.Fatal("saved offer included an already installed release")
	}
	s.Version = "1.0.8"
	mode.Store(2)
	clk.Advance(16 * time.Minute)
	if v = check(); v.CheckCause != "" || v.ReleaseNotes != "updated" || history(v) != "1.0.9 first" {
		t.Fatal("a fresh check kept a removed release")
	}
	c := *v.Candidate
	writeOutcome(t, dir, Status{State: Prepared, Candidate: &c})
	if v, err = s.View(t.Context()); err != nil || history(v) != "1.0.9 first" {
		t.Fatal("preparation lost the saved history")
	}
	c.AssetID++
	writeOutcome(t, dir, Status{State: Prepared, Candidate: &c})
	if v, err = s.View(t.Context()); err != nil || history(v) != "" {
		t.Fatal("a different asset inherited the history")
	}
}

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

func TestHistoryLimitsAndSignatureAssets(t *testing.T) {
	for _, tc := range []struct {
		body  string
		count int
	}{
		{"", 31},
		{strings.Repeat("x", 16<<10), 3},
		{strings.Repeat("x", (16<<10)+1), 2},
	} {
		c := Candidate{Version: "2.0.0", Notes: tc.body}
		var list []listedNote
		for i := 1; i <= 40; i++ {
			body := releaseNotes(tc.body)
			list = append(list, listedNote{ReleaseNote{Version: fmt.Sprintf("1.0.%d", i), Notes: body, Truncated: len(body) > releaseNotesLimit}, true})
		}
		c.collectNotes("1.0.0", list)
		if len(c.history.Earlier) != tc.count || c.history.Earlier[0].Version != "1.0.40" ||
			c.history.Omitted != fmt.Sprintf("1.0.%d", 40-tc.count) {
			t.Fatalf("body of %d bytes: got %d earlier, omitted from %s", len(tc.body), len(c.history.Earlier), c.history.Omitted)
		}
		if raw, err := json.Marshal(Status{Candidate: &c}); err != nil || strings.Contains(string(raw), "1.0.40") {
			t.Fatal("catalog history entered updater status")
		}
	}
	c := Candidate{Version: "2.0.0", Proof: &Signature{}}
	c.collectNotes("1.0.0", []listedNote{{ReleaseNote{Version: "1.2.0"}, false}, {ReleaseNote{Version: "1.1.0"}, true}})
	if c.history == nil || len(c.history.Earlier) != 1 || c.history.Earlier[0].Version != "1.1.0" || c.history.Omitted != "1.2.0" {
		t.Fatal("the missing signature must leave a gap without hiding the older eligible entry")
	}
	// Even an otherwise empty interval needs the notice. It clears when
	// the installed version reaches the newest missing release.
	only := Candidate{Version: "2.0.0", Proof: &Signature{}}
	only.collectNotes("1.0.0", []listedNote{{ReleaseNote{Version: "1.3.0"}, false}, {ReleaseNote{Version: "1.2.0"}, false}})
	if only.history == nil || only.history.Omitted != "1.3.0" || len(only.history.Earlier) != 0 {
		t.Fatal("lost the newest gap when all intermediate signature assets were unusable")
	}
	s, _, _ := holdService(t)
	raw, err := json.Marshal(catalogCandidate{Candidate: Candidate{Version: "2.0.0", ReleaseID: 8, AssetID: 9, Size: 64,
		Digest: strings.Repeat("a", 64), Commit: strings.Repeat("b", 40)}, History: only.history})
	if err != nil {
		t.Fatal(err)
	}
	for version, missing := range map[string]bool{"1.0.0": true, "1.2.0": true, "1.3.0": false} {
		s.Version = version
		v, err := s.view(policy{candidate: string(raw)}, Status{})
		if err != nil || v.Candidate == nil || v.NotesIncomplete != missing {
			t.Errorf("%s: incomplete = %t, want %t (%v)", version, v.NotesIncomplete, missing, err)
		}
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
