package e2e_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	legocert "github.com/go-acme/lego/v4/certificate"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

const renewalDay = 24 * time.Hour

func renewalVersion(w *world) store.Version {
	w.t.Helper()
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		w.t.Fatal(err)
	}
	return v
}

func scheduleRenewal(w *world) {
	w.t.Helper()
	if err := w.app.Service.Schedule(w.ctx); err != nil {
		w.t.Fatal(err)
	}
}

func setARIWindow(w *world, v store.Version, start, end time.Time) {
	w.t.Helper()
	response, err := json.Marshal(map[string]any{"suggestedWindow": map[string]time.Time{"start": start, "end": end}})
	if err != nil {
		w.t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"Certificate": v.LeafPEM, "ARIResponse": string(response)})
	if err != nil {
		w.t.Fatal(err)
	}
	r := httptest.NewRequest("POST", pebbletest.PathSetRenewalInfo, bytes.NewReader(body))
	r.Header.Set("User-Agent", "vernimp-test")
	res := httptest.NewRecorder()
	w.ca.ARIManagement.ServeHTTP(res, r)
	if res.Code != 200 {
		w.t.Fatalf("set Pebble window: %d %s", res.Code, res.Body.String())
	}
}

func renewalAt(w *world) (time.Time, map[string]any) {
	w.t.Helper()
	view := w.get("/api/v1/certificates/" + w.certID)
	raw, _ := view["renewalStartsAt"].(string)
	at, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		w.t.Fatalf("renewalStartsAt: %v (%v)", view, err)
	}
	return at, view
}

func TestRenewalARIWindowStableAcrossRestartAndOrderReplaces(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	v := renewalVersion(w)
	initial, view := renewalAt(w)
	w.expect(view, "renewalSource", "ari")
	reads := w.ca.Requests(pebbletest.PathRenewalInfo)
	w.restart()
	scheduleRenewal(w)
	after, _ := renewalAt(w)
	if !initial.Equal(after) || w.ca.Requests(pebbletest.PathRenewalInfo) != reads {
		t.Fatal("restart changed the chosen time or ignored the poll interval")
	}
	w.clk.Advance(6 * time.Hour)
	scheduleRenewal(w)
	after, _ = renewalAt(w)
	if !initial.Equal(after) || w.ca.Requests(pebbletest.PathRenewalInfo) != reads+1 {
		t.Fatal("unchanged refreshed window changed the chosen time")
	}
	start, end := w.clk.Now().Add(12*time.Hour).Truncate(time.Millisecond), w.clk.Now().Add(13*time.Hour).Truncate(time.Millisecond)
	setARIWindow(w, v, start, end)
	w.clk.Advance(6 * time.Hour)
	scheduleRenewal(w)
	pick, view := renewalAt(w)
	window, _ := view["renewalWindow"].(map[string]any)
	if pick.Before(start) || !pick.Before(end) || window["startAt"] != start.UTC().Format(time.RFC3339Nano) || window["readAt"] == nil {
		t.Fatalf("pick %s outside moved window [%s,%s), view %v", pick, start, end, view)
	}
	w.clk.Set(pick.Add(-time.Millisecond))
	scheduleRenewal(w)
	if jobs := w.jobsOfKind("issue"); len(jobs) != 1 {
		t.Fatalf("renewal queued too early: %v", jobs)
	}
	w.clk.Set(pick)
	scheduleRenewal(w)
	if jobs := w.jobsOfKind("issue"); len(jobs) != 2 || jobs[0]["state"] != "queued" {
		t.Fatalf("renewal not queued at the pick: %v", jobs)
	}
	if err := w.driveUntil(func() bool { return w.versionCount() == 2 }); err != nil {
		t.Fatal(err)
	}
	leaf, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
	if err != nil {
		t.Fatal(err)
	}
	id, err := legocert.MakeARICertID(leaf[0])
	if err != nil {
		t.Fatal(err)
	}
	if got := w.ca.OrderReplacements(); len(got) != 2 || got[0] != "" || got[1] != id || w.versionCount() != 2 {
		t.Fatalf("expected one replacement order of %s and two issued versions; got %v, jobs:\n%s", id, got, w.jobs())
	}
}

func TestRenewalARIPastWindowAndEndpointFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint("failed=", fail), func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			w.issue()
			w.drive()
			v := renewalVersion(w)
			w.clk.Advance(6 * time.Hour)
			if !fail {
				setARIWindow(w, v, w.clk.Now().Add(-2*time.Hour), w.clk.Now().Add(-time.Hour))
			} else {
				w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathRenewalInfo, Mode: pebbletest.RespondRateLimited, RetryAfter: "172800"})
			}
			scheduleRenewal(w)
			at, view := renewalAt(w)
			if fail {
				w.expect(view, "renewalSource", "fraction")
				w.expect(view, "renewalProblem", "ari_unavailable")
				w.clk.Advance(renewalDay - time.Second)
				reads := w.ca.Requests(pebbletest.PathRenewalInfo)
				scheduleRenewal(w)
				if len(w.jobsOfKind("issue")) != 1 || w.ca.Requests(pebbletest.PathRenewalInfo) != reads {
					t.Fatal("endpoint error triggered early renewal or ignored Retry-After")
				}
				w.clk.Set(at)
				w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathRenewalInfo, Mode: pebbletest.RespondUnavailable})
				scheduleRenewal(w)
			} else {
				w.expect(view, "renewalSource", "ari")
				if at.After(w.clk.Now()) {
					t.Fatalf("moved-past window picked future time %s", at)
				}
			}
			if jobs := w.jobsOfKind("issue"); len(jobs) != 2 || jobs[0]["state"] != "queued" {
				t.Fatalf("renewal was not queued: %v", jobs)
			}
		})
	}
}

func TestRenewalUsesValidityFractionWithoutARI(t *testing.T) {
	for _, tc := range []struct {
		days int
		want time.Duration
	}{{6, 3 * renewalDay}, {90, 60 * renewalDay}, {200, 133*renewalDay + 8*time.Hour}} {
		t.Run(fmt.Sprint(tc.days), func(t *testing.T) {
			validity := time.Duration(tc.days) * renewalDay
			w := newWorldWith(t, worldOptions{caValidity: validity})
			w.ca.DisableARI()
			w.configure(options{noBinding: true})
			w.issue()
			w.drive()
			v := renewalVersion(w)
			if got := v.NotAfter.Sub(v.NotBefore); got != validity {
				t.Fatalf("Pebble issued for %s, want %s", got, validity)
			}
			at, view := renewalAt(w)
			want := v.NotBefore.Add(tc.want)
			if !at.Equal(want) || view["renewalSource"] != "fraction" || w.ca.Requests(pebbletest.PathRenewalInfo) != 0 {
				t.Fatalf("got %s (%v), want %s with no ARI reads", at, view, want)
			}
			w.clk.Set(want.Add(-time.Millisecond))
			scheduleRenewal(w)
			if len(w.jobsOfKind("issue")) != 1 {
				t.Fatal("renewal queued too early")
			}
			w.clk.Set(want)
			scheduleRenewal(w)
			if len(w.jobsOfKind("issue")) != 2 {
				t.Fatal("renewal did not queue at the exact deadline")
			}
		})
	}
}
