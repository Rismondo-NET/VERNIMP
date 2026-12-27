package lifecycle

import (
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// F79: a rate limit holds the directory that sent it. Another spelling of that
// directory waits with it; another directory on the same host goes on.
func TestReplaceRateLimitHoldsOneDirectory(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 1)
	ctx := t.Context()
	f.exec(`UPDATE ca_profiles SET directory_url='https://acme.example.test/a' WHERE id='ca'`)
	f.exec(`UPDATE ca_profiles SET directory_url='https://acme.example.test/b' WHERE id='next'`)
	f.must(store.CreateCAProfile(ctx, f.db.SQL(), store.CAProfile{ID: "second", Name: "Second profile", DirectoryURL: "HTTPS://ACME.example.test.:443/a/", Environment: store.EnvLab, Created: f.clk.Now()}))
	f.certificate(store.Certificate{ID: "s0", CAProfileID: "second"})
	f.certificate(store.Certificate{ID: "n0", CAProfileID: "next"})
	run := f.startSelected(CAReissueInput{})
	until := f.clk.Now().Add(time.Hour)
	// The key under which the engine stores the rate limit of directory a.
	f.must(f.s.Engine.PauseHost(ctx, acme.DirectoryPauseKey("https://acme.example.test/a"), until, "rate limited"))
	f.schedule()
	if got := f.ordering(run.ID); !slices.Equal(got, []string{"n0"}) {
		t.Fatalf("ordering %v while directory a takes no orders", got)
	}
	_, items := f.items(run.ID)
	for _, id := range []string{"c0", "s0"} {
		if i := items[id]; i.State != "waiting" || i.OpensAt == nil || !i.OpensAt.Equal(until) {
			t.Fatalf("%s: %+v", id, i)
		}
	}
}

// A pause stored before the upgrade, under the host of the directory, still
// holds that directory until it ends.
func TestReplaceRateLimitStoredBeforeTheUpgrade(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 1)
	f.exec(`UPDATE ca_profiles SET directory_url='https://acme.example.test/a' WHERE id='ca'`)
	run := f.startSelected(CAReissueInput{})
	until := f.clk.Now().Add(time.Hour)
	f.must(f.s.Engine.PauseHost(t.Context(), "acme.example.test", until, "rate limited"))
	f.schedule()
	if got := f.ordering(run.ID); len(got) != 0 {
		t.Fatalf("ordering %v during the pause", got)
	}
	f.clk.Advance(time.Hour)
	f.schedule()
	if got := f.ordering(run.ID); !slices.Equal(got, []string{"c0"}) {
		t.Fatalf("ordering %v after the pause", got)
	}
}
