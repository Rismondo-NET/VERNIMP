package customer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func currentDetails(t *testing.T, r *Report, wantRows int) documents {
	t.Helper()
	state, ask := r.Headline()
	want := r.T("domains.history")
	if n := len(r.Open); n > 0 {
		want = r.say().stillOpen(n) + " " + want
	}
	if state != want || ask != "" || len(r.inventory()) != wantRows {
		t.Fatalf("inventory %d, headline %q, request %q", len(r.inventory()), state, ask)
	}
	if r.Total+r.Later+r.New+r.Checkable+r.Seen+r.Archived+r.PausedServices+r.Superseded+r.Trimmed+
		len(r.Issues)+len(r.Deliveries)+len(r.Services)+len(r.Incidents)+len(r.Rows)+len(r.Down)+
		len(r.Marks)+len(r.Lapsed)+len(r.Unknown)+len(r.Asks) != 0 {
		t.Error("current details contributed to the period")
	}
	out := outputs(t, r)
	for _, k := range []string{"HTML", "plain mail", "HTML mail"} {
		if !strings.Contains(out[k], state) {
			t.Errorf("%s lacks the reason for omitting history", k)
		}
	}
	if strings.Count(out["CSV"], r.T("domains.current"))+strings.Count(out["CSV"], r.T("domains.expired")) != wantRows || strings.Contains(out["CSV"], otherName) {
		t.Error("unexpected inventory in CSV")
	}
	return out
}

// Two histories with the same current details must give the same documents.
func TestDomainCurrentDetails(t *testing.T) {
	for _, lang := range []string{"en", "de"} {
		t.Run(lang, func(t *testing.T) {
			expiry := day(12, 31, 1)
			simple := handover(t, "team_a", otherName)
			simple.n = 100
			simple.rename(at(10, 1, 0), expiry, shopName)
			r := simple.november(ScopeNames, lang)
			want := currentDetails(t, r, 1)
			c := r.inventory()[0]
			if c.Name != shopName || c.Serial == "" || !strings.Contains(want["CSV"], c.Serial) || c.NotAfter == nil || !c.NotAfter.Equal(expiry) {
				t.Fatal("missing current version")
			}

			f := handover(t, "team_a", shopName)
			f.recordedIssue("app", day(10, 1, 0), at(3, 0, 0))
			old := f.rename(at(2, 1, 0), day(12, 30, 0), otherName)
			f.consumer("dev", "team_a")
			d := f.put("place", "app", old, at(3, 1, 0), shopName)
			f.saw(d, old, at(14, 1, 0))
			f.exec("UPDATE observations SET served_not_after_ms=?", store.Ms(at(8, 1, 0)))
			f.monitor("watch", "app", old, shopName, day(10, 11, 0), "observed", day(10, 10, 1))
			f.alert("consumer", "dev", "deploy_failed:app", at(3, 2, 0), time.Time{}, "")
			f.alert("certificate", "app", "approval_missing", at(4, 2, 0), time.Time{}, "")
			f.alert("certificate", "app", "issuance_failed", at(3, 2, 0), at(4, 3, 0), "")
			f.did("certificate.change_ordered", "app", at(8, 1, 0), map[string]any{"names_before": []string{otherName}})
			f.recordedIssue("app", at(9, 1, 0), day(12, 5, 0))
			f.did("certificate.created", "unrelated", at(18, 1, 0), nil)
			// A correction between the two audit entries.
			f.clk = clock.NewFake(at(10, 1, 0))
			f.audit = audit.New(f.db, f.clk)
			var err error
			if f.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
				t.Fatal(err)
			}
			f.n = 100
			v := f.rename(at(10, 1, 0), expiry, shopName)
			f.leak("app", old, at(11, 1, 0))
			f.alert("certificate", "app", cause.LeakedKey, at(11, 1, 0), time.Time{}, "")
			f.saw(f.put("place", "app", v, at(16, 1, 0), shopName), v, at(16, 2, 0))
			want.compare(t, currentDetails(t, f.november(ScopeNames, lang), 1))
			currentDetails(t, f.month(ScopeNames, lang, "2026-10", day(12, 8, 1)), 1)
			f.archive("app", at(13, 1, 0))
			currentDetails(t, f.november(ScopeNames, lang), 0)
			// Archived before the period, it no longer concerns the reader.
			r = f.month(ScopeNames, lang, "2026-12", day(12, 8, 1))
			if head, _ := r.Headline(); head != r.say().empty(false) || len(r.inventory()) != 0 {
				t.Errorf("a month after archiving: %q", head)
			}
		})
	}
}

func TestDomainMissingVersions(t *testing.T) {
	f := handover(t, "", otherName)
	old := f.recordedIssue("app", at(1, 1, 0), at(6, 1, 0))
	first := f.rename(at(5, 0, 0), at(30, 1, 0), shopName)
	short := f.recordedIssue("app", at(10, 1, 0), at(12, 1, 0))
	f.recordedIssue("app", day(12, 1, 0), day(12, 31, 0))
	want := currentDetails(t, f.november(ScopeNames, "en"), 1)
	f.exec("UPDATE versions SET leaf_pem='unreadable' WHERE id=?", short)
	want.compare(t, currentDetails(t, f.november(ScopeNames, "en"), 1))
	for _, id := range []string{short, old, first} {
		f.forget(id)
		want.compare(t, currentDetails(t, f.november(ScopeNames, "en"), 1))
	}
	last := f.version("app", "ord_", day(12, 2, 0), day(12, 30, 0), shopName, otherName)
	r := f.november(ScopeNames, "en")
	if c := r.inventory()[0]; c.Name != shopName || c.Serial != "" || c.NotAfter != nil {
		t.Error("used a leaf with names outside the domains")
	}
	f.exec("UPDATE versions SET leaf_pem='unreadable' WHERE id=?", last)
	r = f.november(ScopeNames, "en")
	currentDetails(t, r, 1)
	if c := r.inventory()[0]; c.Name != shopName || c.Serial != "" || c.NotAfter != nil {
		t.Error("guessed details of an unreadable version")
	}
}

// The other certificates keep their own result next to one with a history elsewhere.
func TestDomainOtherCertificates(t *testing.T) {
	for _, tc := range []struct{ lang, calm, others, done, none, expired string }{
		{"en", "Your certificates were in order in November.", "The other certificates were in order in November.", "You don’t need to do anything.", "None was due for replacement.", "Expired, current details only"},
		{"de", "Ihre Zertifikate waren im November in Ordnung.", "Die übrigen Zertifikate waren im November in Ordnung.", "Sie müssen nichts tun.", "Keines musste ersetzt werden.", "Abgelaufen, nur aktueller Stand"},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			f := handover(t, "team_a", otherName)
			f.rename(day(10, 5, 0), day(12, 31, 0), shopName)
			for i, id := range []string{"one", "two"} {
				host := id + ".harbor.example.test"
				f.cert(id, "team_a")
				f.exec("UPDATE certificates SET names=? WHERE id=?", `["`+host+`"]`, id)
				f.certs[id] = host
				expiry := day(12, 20+i, 0).AddDate(0, 3, 0)
				v := f.version(id, "ord_", day(9, 10, 0), expiry, host)
				f.watch("watch-"+id, id, host)
				f.look("watch-"+id, v, expiry, at(1, 1, 0), at(29, 1, 0))
			}
			limit := (&Report{Definition: Definition{Language: tc.lang}}).T("domains.history")

			r := f.november(ScopeNames, tc.lang)
			head, ask := r.Headline()
			if !strings.HasPrefix(head, tc.others) || !strings.HasSuffix(head, limit) || ask != "" {
				t.Errorf("headline %q, request %q", head, ask)
			}
			if n := r.ForProvider(); len(n) != 0 {
				t.Errorf("work without a cause: %v", n)
			}
			f.recordedIssue("app", day(10, 6, 0), at(20, 0, 0))
			r = f.november(ScopeNames, tc.lang)
			if !strings.Contains(outputs(t, r)["CSV"], tc.expired) {
				t.Error("an expired certificate looks current")
			}
			if n := r.ForProvider(); len(n) != 1 || n[0].Subject != shopName {
				t.Errorf("the provider is not told about the expired certificate: %v", n)
			}

			f.archive("app", day(10, 20, 0))
			r = f.november(ScopeNames, tc.lang)
			head, ask = r.Headline()
			if head != tc.calm+" "+tc.none || ask != tc.done {
				t.Errorf("after archiving: %q, %q", head, ask)
			}
			for k, data := range outputs(t, r) {
				if strings.Contains(data, limit) || strings.Contains(data, r.T("domains.due")) {
					t.Errorf("%s still speaks of an archived certificate", k)
				}
			}

			f.exec("UPDATE certificates SET archived=0 WHERE id='app'")
			f.exec("UPDATE certificates SET names=? WHERE id='one'", `["`+shopName+`"]`)
			f.alert("certificate", "one", "issuance_failed", at(3, 0, 0), time.Time{}, "")
			if r := f.november(ScopeNames, tc.lang); len(r.Open) != 2 {
				t.Errorf("two certificates with one name share a point: %v", r.Open)
			}
			if r := f.month(ScopeNames, tc.lang, "2026-12", day(12, 8, 1)); !strings.Contains(outputs(t, r)["HTML"], r.T("domains.due")) {
				t.Error("the month so far does not say whom it leaves out")
			}
		})
	}
}

func TestDomainSavedText(t *testing.T) {
	ctx := t.Context()
	f := handover(t, "", shopName)
	d := f.definition(ScopeNames)
	d.ID = ""
	f.tx(func(tx *sql.Tx) error {
		var err error
		if d, err = Save(ctx, tx, d, f.clk.Now()); err != nil {
			return err
		}
		i := &Interruption{Certificate: &Certificate{id: "app"}, Name: shopName}
		if err = SaveLabel(ctx, tx, d, i, "Old gateway"); err != nil {
			return err
		}
		return SaveNote(ctx, tx, d, "2026-11", Note{Cause: "Old explanation", Covers: []string{"app/" + shopName + "@1"}, Message: "Period greeting"})
	})
	f.rename(at(2, 0, 0), at(3, 0, 0), otherName)
	v := f.rename(at(4, 0, 0), at(8, 0, 0), shopName)
	f.monitor("watch", "app", v, shopName, at(10, 0, 0), "observed", at(8, 0, 0))
	f.clk.Set(day(12, 8, 1))
	r := f.build(d, "2026-11")
	if r.Note.Cause != "" || r.Note.Message != "Period greeting" {
		t.Error("the explanation belongs to the old interruption, the greeting to the report")
	}
	for k, data := range currentDetails(t, r, 1) {
		if strings.Contains(data, "Old gateway") || strings.Contains(data, "Old explanation") {
			t.Errorf("old service text in %s", k)
		}
	}
}

func TestDomainMembership(t *testing.T) {
	f := handover(t, "team_a", shopName)
	f.recordedIssue("app", at(1, 0, 0), at(16, 0, 0))
	next := "next.harbor.example.test"
	f.rename(at(2, 0, 0), day(12, 31, 0), next)
	before := f.november(ScopeNames, "en")
	if len(before.Issues) != 2 || len(before.currentOnly) != 0 {
		t.Fatal("lost history after a change within the domains")
	}
	f.did("certificate.change_ordered", "app", at(4, 0, 0), map[string]any{"names_before": []string{next}, "change": map[string]any{"names": []string{otherName}}})
	outputs(t, before).compare(t, outputs(t, f.november(ScopeNames, "en")))

	// A second certificate used to include one name outside these domains.
	// Its final receipt and audit entry fall in different months.
	f.certificate("second", "team_a", shopName)
	f.did("certificate.change_ordered", "second", at(7, 0, 0), map[string]any{"names_before": []string{shopName, otherName}})
	f.alert("certificate", "app", "issuance_failed", at(11, 0, 0), time.Time{}, "")
	when := at(30, 23, 0)
	v := f.version("second", "ord_", when.Add(-time.Millisecond), day(12, 21, 0), shopName)
	f.did("version.issued", "second", when, map[string]any{"version": v})
	r := f.november(ScopeNames, "en")
	if len(r.inventory()) != 2 || len(r.Issues) != 2 || len(r.current) != 1 || r.current[0].Name != shopName || r.New != before.New {
		t.Error("mixed report changed the other certificate's history")
	}
	for _, scope := range []string{ScopeTeam, ScopeAll} {
		all := f.november(scope, "en")
		if len(all.Issues) != 3 || len(all.currentOnly) != 0 {
			t.Errorf("%s lost a receipt", scope)
		}
	}
	for _, lang := range []string{"en", "de"} {
		r = f.november(ScopeNames, lang)
		head, _ := r.Headline()
		if !strings.Contains(head, r.T("domains.history")) || !strings.Contains(head, pick(lang == "de", "noch offen", "still open")) {
			t.Errorf("missing limit or open problem in %q, incidents %v, open %v", head, r.Incidents, r.Open)
		}
		if r.Due == 0 || !strings.Contains(outputs(t, r)["HTML"], r.T("domains.due")) {
			t.Errorf("the outlook does not say whom it leaves out, due %d", r.Due)
		}
	}
}

func TestDomainSnapshot(t *testing.T) {
	f := handover(t, "team_a", shopName)
	f.recordedIssue("app", at(1, 0, 0), day(12, 20, 1))
	before := f.november(ScopeNames, "en")
	src := f.source()
	src.Now = before.At
	renew := src.Renewal
	changed := false
	src.Renewal = func(ctx context.Context, q store.Querier, c store.Certificate, v store.Version, now time.Time) (time.Time, string, error) {
		f.rename(at(7, 0, 0), day(12, 30, 1), otherName)
		changed = true
		got, err := store.GetCertificate(ctx, q, c.ID)
		if err != nil || len(got.Names) != 1 || got.Names[0] != shopName {
			t.Fatalf("renewal read different names, %v", err)
		}
		return renew(ctx, q, c, v, now)
	}
	during, err := Build(t.Context(), src, before.Definition, before.Period)
	if err != nil || !changed {
		t.Fatalf("building across a name change, %v", err)
	}
	outputs(t, before).compare(t, outputs(t, during))
	if len(f.november(ScopeNames, "en").inventory()) != 0 {
		t.Error("next build did not see the change")
	}
}
