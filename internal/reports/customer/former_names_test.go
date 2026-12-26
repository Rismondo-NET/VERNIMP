package customer

import (
	"bytes"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/retention"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const shopName = "shop.harbor.example.test"
const otherName = "earlier.rival.example.test"

// Compare what the reader receives, including ordering, wording, counts and
// the PDF reading order. Both histories use the same cut-off and settings.
type documents map[string]string

func outputs(t *testing.T, r *Report) documents {
	t.Helper()
	style, fonts := consoleFiles(t)
	var html, csv bytes.Buffer
	if err := r.WriteHTML(&html, Layout{Style: style}); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteCSV(&csv); err != nil {
		t.Fatal(err)
	}
	m, err := r.Mail(false)
	if err != nil {
		t.Fatal(err)
	}
	pdf, err := r.WritePDF(t.Context(), style, fonts)
	if err != nil {
		t.Fatal(err)
	}
	return documents{
		"HTML": html.String(), "CSV": csv.String(), "subject": m.Subject, "plain mail": m.Text, "HTML mail": m.HTML,
		"PDF": string(pdf), "tagged pages": string(taggedPages(t, pdf)),
	}
}

func (want documents) compare(t *testing.T, got documents) {
	t.Helper()
	for name, before := range want {
		if after := got[name]; before == "" || after != before {
			t.Errorf("%s differs (%d and %d bytes)", name, len(before), len(after))
		}
	}
}

func handover(t *testing.T, team, name string) facts {
	f := facts{newFixture(t), map[string]string{"app": name}}
	f.exec("UPDATE ca_profiles SET source=? WHERE id='ca'", store.CASourceACME)
	f.certificate("app", team, name)
	f.did("certificate.created", "app", day(9, 1, 8), map[string]any{"names": []string{name}})
	return f
}

// A change order by itself never changes the names. The new version does.
func (f facts) rename(at, expiry time.Time, name string) string {
	f.did("certificate.change_ordered", "app", at, map[string]any{"names_before": []string{f.certs["app"]}, "change": map[string]any{"names": []string{name}}})
	f.tx(func(tx *sql.Tx) error {
		old, err := store.GetCertificate(f.t.Context(), tx, "app")
		if err != nil {
			return err
		}
		next := old
		next.Names = []string{name}
		return store.SetCertificateDefinition(f.t.Context(), tx, old, next)
	})
	f.certs["app"] = name
	return f.recordedIssue("app", at.Add(time.Hour), expiry)
}

func (f facts) recordedIssue(id string, issued, expiry time.Time) string {
	v := f.issue(id, issued, expiry)
	f.did("version.issued", id, issued, map[string]any{"version": v})
	return v
}

func (f facts) forget(id string) {
	t := f.t
	t.Helper()
	list, err := retention.ExpiredVersions(t.Context(), f.db.SQL(), "app", day(12, 6, 0))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range list {
		if v.ID == id && !v.Newest {
			f.tx(func(tx *sql.Tx) error { _, err := retention.DeleteRecord(t.Context(), tx, v, ""); return err })
			return
		}
	}
	t.Fatal("missing expired predecessor")
}

func (f facts) month(scope, lang, period string, now time.Time) *Report {
	d := f.definition(scope)
	d.ShowTargets, d.Language, d.Annex = true, lang, true
	p, err := d.ParsePeriod(period, "", "", now)
	if err != nil {
		f.t.Fatal(err)
	}
	src := f.source()
	src.Now = now
	r, err := Build(f.t.Context(), src, d, p)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

func (f facts) november(scope, lang string) *Report {
	return f.month(scope, lang, "2026-11", day(12, 8, 1))
}

// An unreadable leaf still leaves the team's own replacement and checks.
func unnamedReplacement(t *testing.T, lang string, checked time.Time) *Report {
	t.Helper()
	f := handover(t, "team_a", shopName)
	expiry := day(12, 31, 1)
	old := f.recordedIssue("app", day(9, 2, 1), at(2, 2, 0))
	next := f.recordedIssue("app", at(1, 1, 0), expiry)
	f.exec("UPDATE versions SET leaf_pem='' WHERE id=?", next)
	if !checked.IsZero() {
		f.watch("watch", "app", shopName)
		f.look("watch", old, at(2, 2, 0), at(2, 1, 0))
		f.checkedJob(at(2, 1, 0))
		f.look("watch", next, expiry, checked)
		f.checkedJob(checked)
	}
	f.move("app", "team_a", "team_b", at(8, 1, 0))
	return f.november(ScopeTeam, lang)
}

func TestFormerCertificateIsNotAPlace(t *testing.T) {
	for _, lang := range []string{"en", "de"} {
		r := unnamedReplacement(t, lang, time.Time{})
		out := outputs(t, r)
		want := pick(lang == "de", "Bei einem Dienst konnten wir", "live at a service")
		if !strings.Contains(out["HTML"], want) || !strings.Contains(out["CSV"], r.T("former")) {
			t.Errorf("%s: keep the label in the row and refer to a service in the sentence", lang)
		}
	}
}

func TestFormerCertificateSubject(t *testing.T) {
	for _, lang := range []string{"en", "de"} {
		for _, checked := range []time.Time{at(2, 3, 0), at(4, 3, 0)} {
			r := unnamedReplacement(t, lang, checked)
			out := outputs(t, r)
			want := pick(lang == "de", "Ein gültiges sehen wir seit ", "We have seen a valid one since ")
			for _, name := range []string{"subject", "plain mail", "HTML mail", "HTML"} {
				if !strings.Contains(out[name], want) {
					t.Errorf("%s %s: missing %q in %q", lang, name, want, out["subject"])
				}
			}
		}
	}
}

func TestFormerNames(t *testing.T) {
	for _, lang := range []string{"en", "de"} {
		label := pick(lang == "de", "Früheres Zertifikat", "Former certificate")
		for _, left := range []time.Time{at(8, 1, 0), day(12, 2, 1)} {
			t.Run(lang+"/left "+left.Format("Jan 2"), func(t *testing.T) {
				f := handover(t, "team_a", shopName)
				f.recordedIssue("app", day(9, 2, 0), at(2, 2, 0))
				const alt = "www.harbor.example.test"
				f.exec("UPDATE certificates SET names=? WHERE id='app'", store.JSONString([]string{shopName, alt}))
				v := f.version("app", "ord_", at(4, 2, 0), day(12, 30, 0), shopName, alt)
				f.did("version.issued", "app", at(4, 2, 0), map[string]any{"version": v})
				f.alert("certificate", "app", cause.RevokedInUse, at(6, 1, 0), at(7, 1, 0), "")
				f.move("app", "team_a", "team_b", left)
				before := outputs(t, f.november(ScopeTeam, lang))
				f.rename(left.AddDate(0, 0, 1), day(12, 31, 0), otherName)
				r := f.november(ScopeTeam, lang)
				after := outputs(t, r)
				before.compare(t, after)
				if len(r.Issues) != 1 || len(r.Marks) != 1 || !strings.Contains(after["CSV"], shopName+" "+alt) || strings.Contains(after["CSV"], otherName) {
					t.Error("wrong name, DNS names or history after departure")
				}
			})
		}
		t.Run(lang+"/earlier owner after retention", func(t *testing.T) {
			// Neither the earlier name nor its expiry belongs to this team.
			history := func(earlier string) [2]documents {
				f := handover(t, "team_b", earlier)
				first := f.recordedIssue("app", day(9, 1, 10), day(10, 15, 1))
				middle := f.rename(day(9, 15, 10), day(11, 25, 0), shopName)
				f.move("app", "team_b", "team_a", day(10, 20, 2))
				f.alert("certificate", "app", cause.RevokedInUse, at(6, 1, 0), at(7, 1, 0), "")
				f.move("app", "team_a", "team_b", at(8, 1, 0))
				f.rename(at(10, 1, 0), day(12, 31, 1), otherName)
				f.forget(middle)
				check := func() documents {
					r := f.november(ScopeTeam, lang)
					out := outputs(t, r)
					if !r.Incomplete || len(r.Marks) != 1 || !strings.Contains(out["CSV"], label) || strings.Contains(out["CSV"], otherName) || strings.Contains(out["CSV"], shopName) || strings.Contains(out["CSV"], earlier) {
						t.Error("missing the label or exposing a different version")
					}
					return out
				}
				before := check()
				f.forget(first)
				return [2]documents{before, check()}
			}
			a, b := history(otherName), history("prior.rival.example.test")
			a[0].compare(t, a[1])
			for i := range a {
				a[i].compare(t, b[i])
			}
		})
		t.Run(lang+"/two former certificates", func(t *testing.T) {
			f := handover(t, "team_a", shopName)
			f.certificate("second", "team_a", "second.harbor.example.test")
			for j, id := range []string{"app", "second"} {
				f.watch(id, id, "monitor-"+id+".example.test")
				f.look(id, "", at(1, 0, 0), at(1+j, 1, 0))
				f.checkedJob(at(1+j, 1, 0))
				f.alert("certificate", id, cause.RevokedInUse, at(1+j, 1, 0), at(1+j, 2, 0), "")
				f.move(id, "team_a", "team_b", at(1+j, 3, 0))
			}
			check := func() documents {
				r := f.november(ScopeTeam, lang)
				out := outputs(t, r)
				if len(r.Incidents) != 2 || len(r.Marks) != 2 || strings.Count(out["CSV"], label) != 4 || len(r.Down) != 2 || len(services(r.Down)) != 2 {
					t.Error("each former certificate needs its own row")
				}
				if strings.Contains(out["subject"], label) || strings.Contains(out["plain mail"], label) {
					t.Error("a row label is not a service name")
				}
				return out
			}
			before := check()
			f.rename(at(5, 1, 0), day(12, 31, 0), otherName)
			before.compare(t, check())
		})
		t.Run(lang+"/last departure", func(t *testing.T) {
			f := handover(t, "team_a", shopName)
			f.recordedIssue("app", at(1, 1, 0), day(12, 29, 1))
			f.move("app", "team_a", "team_b", at(2, 1, 0))
			f.move("app", "team_b", "team_a", at(3, 1, 0))
			const last = "new.harbor.example.test"
			f.rename(at(4, 1, 0), day(12, 30, 1), last)
			f.move("app", "team_a", "team_b", at(5, 1, 0))
			before := outputs(t, f.november(ScopeTeam, lang))
			f.rename(at(6, 1, 0), day(12, 31, 1), otherName)
			after := outputs(t, f.november(ScopeTeam, lang))
			before.compare(t, after)
			if !strings.Contains(after["CSV"], last) || strings.Contains(after["CSV"], shopName) {
				t.Error("expected name from the last departure")
			}
		})
		t.Run(lang+"/audit gap", func(t *testing.T) {
			f := handover(t, "team_a", shopName)
			f.recordedIssue("app", at(1, 1, 0), day(12, 29, 1))
			f.move("app", "team_a", "team_b", at(5, 1, 0))
			// Without a surviving successor the deletion is visible only in the log.
			f.did("certificate.version_deleted", "app", at(10, 1, 0), map[string]any{"number": 2, "version": "gone"})
			out := outputs(t, f.november(ScopeTeam, lang))
			if !strings.Contains(out["CSV"], label) || strings.Contains(out["CSV"], shopName) {
				t.Error("fell back to a predecessor")
			}
		})
		t.Run(lang+"/handover millisecond", func(t *testing.T) {
			f := handover(t, "team_a", shopName)
			f.recordedIssue("app", at(1, 1, 0), day(12, 29, 1))
			left := at(5, 1, 0)
			f.move("app", "team_a", "team_b", left)
			before := outputs(t, f.november(ScopeTeam, lang))
			f.certs["app"] = otherName
			f.recordedIssue("app", left, day(12, 30, 1))
			f.clk.StepBack(time.Minute)
			f.recordedIssue("app", left.Add(-time.Minute), day(12, 31, 1))
			f.exec("UPDATE certificates SET names=? WHERE id='app'", store.JSONString([]string{otherName}))
			out := outputs(t, f.november(ScopeTeam, lang))
			before.compare(t, out)
			if !strings.Contains(out["CSV"], shopName) || strings.Contains(out["CSV"], otherName) {
				t.Error("took names from a version stored after the handover")
			}
		})
	}
}

// The tenant fixture is its own SQLite file, with the same object IDs as
// the combined installation. Only that file supplies the audit sequence.
func teamHistory(t *testing.T, role, team string) facts {
	f := handover(t, team, shopName)
	if role == "tenant" {
		cell := store.DatabaseRole{Role: "tenant", TenantID: "cell-001", PlatformInstanceID: store.NewID("inst")}
		if err := store.SetDatabaseRole(t.Context(), f.db.SQL(), store.DatabaseRole{Role: "combined"}, cell); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func clockHistory(t *testing.T, role string) facts {
	f := teamHistory(t, role, "team_a")
	f.recordedIssue("app", day(9, 2, 1), at(2, 1, 0))
	f.recordedIssue("app", at(4, 1, 0), day(12, 27, 1))
	f.alert("certificate", "app", cause.RevokedInUse, at(6, 1, 0), at(7, 1, 0), "")
	return f
}

func TestFormerHistory(t *testing.T) {
	for _, role := range []string{"combined", "tenant"} {
		for _, lang := range []string{"en", "de"} {
			for _, back := range []time.Duration{2 * time.Minute, 24 * time.Hour} {
				t.Run(role+"/"+lang+"/"+back.String()+"/checks and alerts", func(t *testing.T) {
					f := teamHistory(t, role, "team_a")
					f.consumer("dev", "team_a")
					f.watchAt("watch", "app", "192.0.2.1", shopName)
					old := f.recordedIssue("app", day(9, 2, 1), at(2, 1, 0))
					d := f.put("original", "app", old, at(1, 1, 0), shopName)
					f.receipt(at(1, 1, 0), "deployment.state", "deployment", d.id, map[string]any{"to": "succeeded", "stage": "bound"})
					f.look("watch", old, at(2, 1, 0), at(3, 1, 0))
					f.checkedJob(at(3, 1, 0))
					next := f.recordedIssue("app", at(4, 1, 0), day(12, 27, 1))
					f.alert("certificate", "app", cause.RevokedInUse, at(6, 1, 0), at(7, 1, 0), "")
					f.alert("certificate", "app", "chain_problem", at(9, 1, 0), time.Time{}, "")
					left := at(12, 10, 0)
					f.move("app", "team_a", "team_b", left)
					check := func() documents {
						r := f.november(ScopeTeam, lang)
						if len(r.Down) != 1 || r.Down[0].End != nil || !r.Down[0].Left || len(r.Deliveries) != 1 ||
							len(r.Incidents) != 2 || r.Incidents[1].Resolution != "moved" {
							t.Errorf("interruptions %d, deliveries %d, incidents %d, expected an unknown end at handover", len(r.Down), len(r.Deliveries), len(r.Incidents))
						}
						return outputs(t, r)
					}
					before := check()
					f.clk.StepBack(back)
					when := f.clk.Now()
					// Neither this redelivery nor this check has a receipt.
					again := f.put("again", "app", next, when, shopName)
					f.saw(d, next, when)
					f.look("watch", next, day(12, 27, 1), when)
					before.compare(t, check())
					f.checkedJob(when)
					f.receipt(when, "binding.probed", "binding", d.binding, f.probeDetail(d, next))
					f.receipt(when, "deployment.state", "deployment", again.id, map[string]any{"to": "succeeded", "stage": "bound"})
					f.alert("certificate", "app", "issuance_failed", when, when.Add(time.Second), "")
					f.alert("monitored_endpoint", "watch", cause.RevokedInUse, when, when.Add(time.Second), "")
					if err := f.audit.CloseAlert(t.Context(), f.db.SQL(), "certificate", "app", "chain_problem"); err != nil {
						t.Fatal(err)
					}
					before.compare(t, check())
				})
				t.Run(role+"/"+lang+"/"+back.String()+"/between visits", func(t *testing.T) {
					// The November renewal must be byte-identical in both databases.
					var own store.Version
					build := func(extra bool) documents {
						f := teamHistory(t, role, "team_a")
						f.recordedIssue("app", day(10, 1, 1), day(12, 27, 1))
						f.alert("certificate", "app", cause.RevokedInUse, at(5, 1, 0), at(6, 1, 0), "")
						left := at(12, 10, 0)
						f.move("app", "team_a", "team_b", left)
						if extra {
							f.clk.StepBack(back)
							f.certs["app"] = otherName
							f.recordedIssue("app", f.clk.Now(), at(20, 1, 0))
							f.alert("certificate", "app", "issuance_failed", f.clk.Now(), time.Time{}, "")
						}
						f.move("app", "team_b", "team_a", at(14, 1, 0))
						f.certs["app"] = shopName
						if extra {
							id := f.recordedIssue("app", at(17, 1, 0), day(12, 31, 1))
							v, err := store.GetVersion(t.Context(), f.db.SQL(), id)
							if err != nil {
								t.Fatal(err)
							}
							own = v
						} else {
							f.tx(func(tx *sql.Tx) error { return store.CreateVersion(t.Context(), tx, own) })
							f.did("version.issued", "app", own.Created, map[string]any{"version": own.ID})
						}
						f.move("app", "team_a", "team_b", day(12, 2, 1))
						r := f.november(ScopeTeam, lang)
						if len(r.Issues) != 1 || r.Issues[0].Kind != "renewed" || r.Issues[0].Previous != nil || len(r.Incidents) != 1 || len(r.Lapsed) != 0 {
							t.Error("expected only the team's own renewal, no previous expiry across the handover, and its own incident")
						}
						return outputs(t, r)
					}
					with := build(true)
					build(false).compare(t, with)
				})
			}
			t.Run(role+"/"+lang+"/clock overlap", func(t *testing.T) {
				f := clockHistory(t, role)
				f.alert("certificate", "app", "issuance_failed", at(12, 9, 59), time.Time{}, "")
				f.move("app", "team_a", "team_b", at(12, 10, 0))
				f.did("test", "later", at(12, 10, 1), nil)
				f.clk.StepBack(3 * time.Minute)
				f.did("test", "earliest", at(12, 9, 58), nil)
				f.did("test", "latest", at(12, 10, 3), nil)
				f.version("app", "import:", at(12, 9, 1), day(12, 31, 1), otherName)
				r := f.november(ScopeTeam, lang)
				out := outputs(t, r)
				if len(r.Incidents) != 1 || len(r.Issues) != 1 || !strings.Contains(out["CSV"], r.T("former")) {
					t.Errorf("expected one proven incident, one issue and a neutral label, got %d incidents, %d issues and label %t", len(r.Incidents), len(r.Issues), strings.Contains(out["CSV"], r.T("former")))
				}
			})
			t.Run(role+"/"+lang+"/proven at first assignment", func(t *testing.T) {
				f := teamHistory(t, role, "team_b")
				f.recordedIssue("app", day(9, 10, 1), at(10, 1, 0))
				f.move("app", "team_b", "team_a", day(10, 20, 1))
				f.move("app", "team_a", "team_b", at(28, 1, 0))
				r := f.november(ScopeTeam, lang)
				if len(r.Lapsed) != 1 || !r.Lapsed[0].At.Equal(at(10, 1, 0)) || len(r.Issues) != 0 {
					t.Error("missing the expiry of a certificate in force throughout this stay")
				}
			})
			t.Run(role+"/"+lang+"/earlier expiry", func(t *testing.T) {
				f := teamHistory(t, role, "team_b")
				f.certs["app"] = otherName
				first := f.recordedIssue("app", day(9, 13, 1), day(10, 15, 1))
				middle := f.recordedIssue("app", day(9, 15, 1), at(25, 1, 0))
				f.move("app", "team_b", "team_a", day(10, 20, 1))
				f.certs["app"] = shopName
				f.recordedIssue("app", at(21, 1, 0), day(12, 31, 1))
				f.move("app", "team_a", "team_b", at(28, 1, 0))
				f.forget(middle)
				r := f.november(ScopeTeam, lang)
				for _, l := range r.Lapsed {
					if l.At.Equal(day(10, 15, 1)) {
						t.Error("included the previous owner's expiry")
					}
				}
				before := outputs(t, r)
				f.forget(first)
				before.compare(t, outputs(t, f.november(ScopeTeam, lang)))
			})
			t.Run(role+"/"+lang+"/missing return", func(t *testing.T) {
				f := teamHistory(t, role, "team_a")
				f.recordedIssue("app", day(10, 12, 1), day(12, 27, 1))
				f.move("app", "team_a", "team_b", day(10, 20, 1))
				f.exec("UPDATE certificates SET owner_team_id='team_a' WHERE id='app'")
				r := f.november(ScopeTeam, lang)
				if len(r.Certificates) != 1 || r.Unproven != 1 || !strings.Contains(outputs(t, r)["CSV"], shopName) {
					t.Error("current certificate or gap missing")
				}
			})
		}
	}
}

func TestDepartureOrder(t *testing.T) {
	for _, role := range []string{"combined", "tenant"} {
		for _, lang := range []string{"en", "de"} {
			for _, change := range []string{"back", "forward", "move ahead of cutoff", "old import", "inherited import"} {
				t.Run(role+"/"+lang+"/"+change, func(t *testing.T) {
					f := clockHistory(t, role)
					left := at(8, 1, 0)
					want := shopName
					switch change {
					case "forward":
						// The team's own upload carries a later date than
						// both the transfer and the report's data cut-off.
						want = "uploaded.harbor.example.test"
						v := f.version("app", "manual_", day(12, 10, 1), day(12, 29, 1), want)
						f.did("version.manual_uploaded", "app", day(12, 10, 1), map[string]any{"version": v})
						f.clk.StepBack(f.clk.Now().Sub(left))
					case "move ahead of cutoff":
						left = day(12, 9, 1)
					case "old import":
						// A later surviving import with no audit record also
						// rules out falling back to the earlier, audited leaf.
						f.version("app", "import:", at(7, 2, 0), day(12, 29, 1), otherName)
						want = pick(lang == "de", "Früheres Zertifikat", "Former certificate")
					case "inherited import":
						// Another team imported it, but it remained in force
						// throughout this team's last visit.
						f.move("app", "team_a", "team_b", at(7, 2, 0))
						want = "inherited.harbor.example.test"
						v := f.version("app", "import:", at(7, 3, 0), day(12, 29, 1), want)
						f.did("version.imported", "app", at(7, 3, 0), map[string]any{"version": v})
						f.move("app", "team_b", "team_a", at(7, 4, 0))
					}
					f.move("app", "team_a", "team_b", left)
					before := outputs(t, f.november(ScopeTeam, lang))
					if !strings.Contains(before["CSV"], want) || strings.Contains(before["CSV"], otherName) || (change == "old import" && strings.Contains(before["CSV"], shopName)) {
						t.Error("did not use the last proven name or the neutral label")
					}
					// The next owner issues two minutes before the transfer
					// according to the clock, then renews again after it.
					f.clk.StepBack(time.Hour + 2*time.Minute)
					next := f.rename(f.clk.Now(), day(12, 30, 1), otherName)
					if change == "back" {
						f.consumer("dev", "team_b")
						f.put("foreign", "app", next, left.Add(-time.Minute), otherName)
					}
					before.compare(t, outputs(t, f.november(ScopeTeam, lang)))
					f.recordedIssue("app", left.Add(time.Hour), day(12, 31, 1))
					before.compare(t, outputs(t, f.november(ScopeTeam, lang)))
				})
			}
		}
	}
}

func TestReturnOrder(t *testing.T) {
	for _, role := range []string{"combined", "tenant"} {
		for _, lang := range []string{"en", "de"} {
			for _, returned := range []time.Time{at(8, 0, 0), day(12, 10, 0)} {
				t.Run(role+"/"+lang+"/"+returned.Format("Jan 2"), func(t *testing.T) {
					f := clockHistory(t, role)
					f.move("app", "team_a", "team_b", at(8, 1, 0))
					f.rename(at(9, 1, 0), day(12, 31, 1), otherName)
					if returned.Before(f.clk.Now()) {
						f.clk.StepBack(f.clk.Now().Sub(returned))
					}
					f.move("app", "team_b", "team_a", returned)
					r := f.november(ScopeTeam, lang)
					out := outputs(t, r)
					if len(r.Certificates) != 1 || r.Certificates[0].Name != otherName || !strings.Contains(out["CSV"], otherName) {
						t.Error("the last assignment must keep the certificate in this team")
					}
				})
			}
		}
	}
}

func TestFormerConfirmedLive(t *testing.T) {
	for _, role := range []string{"combined", "tenant"} {
		for _, lang := range []string{"en", "de"} {
			t.Run(role+"/"+lang, func(t *testing.T) {
				f := teamHistory(t, role, "team_a")
				f.consumer("dev", "team_a")
				v1 := f.recordedIssue("app", at(1, 1, 0), at(25, 1, 0))
				// Delivery 1: verified by its own check (no binding.probed), then probed again 25 hours later.
				d1 := f.put("place", "app", v1, at(1, 1, 10), shopName)
				f.saw(d1, v1, at(1, 1, 9))
				f.receipt(at(1, 1, 10), "deployment.state", "deployment", d1.id, map[string]any{"to": "succeeded", "stage": "verified"})
				f.saw(d1, v1, at(2, 2, 10))
				f.receipt(at(2, 2, 10), "binding.probed", "binding", d1.binding, f.probeDetail(d1, v1))

				// Delivery 2: renewed and verified only by its own check (no binding.probed).
				v2 := f.recordedIssue("app", at(2, 1, 0), day(12, 30, 1))
				d2 := f.put("place", "app", v2, at(2, 1, 10), shopName)
				f.saw(d2, v2, at(2, 1, 9))
				f.receipt(at(2, 1, 10), "deployment.state", "deployment", d2.id, map[string]any{"to": "succeeded", "stage": "verified"})

				// Delivery 3: observation on a wrong endpoint must not confirm it live.
				v3 := f.recordedIssue("app", at(3, 1, 0), day(12, 31, 1))
				d3 := f.put("place", "app", v3, at(3, 1, 10), shopName)
				wrong := d3
				wrong.endpoints = endpoint("192.0.2.99", shopName)
				f.saw(wrong, v3, at(3, 1, 9))
				f.receipt(at(3, 1, 10), "deployment.state", "deployment", d3.id, map[string]any{"to": "succeeded", "stage": "bound"})

				before := f.november(ScopeTeam, lang)
				if len(before.Deliveries) != 3 ||
					before.Deliveries[0].Result != "live" || !before.Deliveries[0].Checked.Equal(at(1, 1, 9)) ||
					before.Deliveries[1].Result != "live" || !before.Deliveries[1].Checked.Equal(at(2, 1, 9)) ||
					before.Deliveries[2].Result != "unconfirmed" {
					t.Fatalf("before handover: %+v", before.Deliveries)
				}

				f.move("app", "team_a", "team_b", at(4, 1, 0))
				after := f.november(ScopeTeam, lang)
				if len(after.Deliveries) != 3 {
					t.Fatalf("after handover: got %d deliveries, want 3", len(after.Deliveries))
				}
				for i := range before.Deliveries {
					if after.Deliveries[i].Result != before.Deliveries[i].Result {
						t.Errorf("delivery %d: result %q, want %q", i, after.Deliveries[i].Result, before.Deliveries[i].Result)
					}
					if (after.Deliveries[i].Checked == nil) != (before.Deliveries[i].Checked == nil) ||
						after.Deliveries[i].Checked != nil && !after.Deliveries[i].Checked.Equal(*before.Deliveries[i].Checked) {
						t.Errorf("delivery %d: checked %v, want %v", i, after.Deliveries[i].Checked, before.Deliveries[i].Checked)
					}
				}
				if len(after.Rows) < 1 || !after.Rows[0].Seen {
					t.Errorf("after handover: first renewal should stay seen live: %+v", after.Rows)
				}
				out := outputs(t, after)
				wantSeen := pick(lang == "de", "das neue Zertifikat gesehen", "saw the new certificate")
				if !strings.Contains(out["HTML"], wantSeen) {
					t.Errorf("after handover: HTML misses %q", wantSeen)
				}

				// An unaudited observation after deployment.state with clock set back must not confirm d3.
				f.clk.StepBack(24 * time.Hour)
				f.saw(d3, v3, at(3, 2, 0))
				out.compare(t, outputs(t, f.november(ScopeTeam, lang)))
			})
		}
	}
}

// The next owner's check has no audit entry and, after the clock went back, a
// time inside the former customer's delivery.
func TestFormerChecksIgnoreTheNextOwner(t *testing.T) {
	for _, role := range []string{"combined", "tenant"} {
		for _, test := range []struct {
			name, stage, result string
			own                 bool // the delivery's own check saw the certificate
		}{
			{"nothing seen", "bound", "unconfirmed", false},
			{"seen", "verified", "live", true},
		} {
			for _, when := range []time.Duration{-30 * time.Minute, -20 * time.Millisecond} {
				t.Run(role+"/"+test.name+"/"+when.String(), func(t *testing.T) {
					f := teamHistory(t, role, "team_a")
					f.consumer("dev", "team_a")
					v := f.recordedIssue("app", at(1, 1, 0), day(12, 29, 1))
					state := at(1, 10, 0)
					d := f.put("place", "app", v, at(1, 9, 0), shopName)
					if test.own {
						f.saw(d, v, state.Add(-10*time.Millisecond))
					}
					f.receipt(state, "deployment.state", "deployment", d.id, map[string]any{"to": "succeeded", "stage": test.stage})
					f.move("app", "team_a", "team_b", at(1, 10, 10))
					before := f.november(ScopeTeam, "en")
					if len(before.Deliveries) != 1 || before.Deliveries[0].Result != test.result {
						t.Fatalf("before the check: %+v", before.Deliveries)
					}
					f.saw(d, v, state.Add(when))
					outputs(t, before).compare(t, outputs(t, f.november(ScopeTeam, "en")))
				})
			}
		}
		// The own check ran while the clock was far ahead, even past the report.
		t.Run(role+"/clock ahead", func(t *testing.T) {
			f := teamHistory(t, role, "team_a")
			f.consumer("dev", "team_a")
			v := f.recordedIssue("app", at(1, 1, 0), day(12, 29, 1))
			d := f.put("place", "app", v, at(1, 9, 0), shopName)
			f.saw(d, v, at(1, 9, 0).AddDate(1, 0, 0))
			f.receipt(at(1, 10, 0), "deployment.state", "deployment", d.id, map[string]any{"to": "succeeded", "stage": "verified"})
			f.move("app", "team_a", "team_b", at(1, 10, 10))
			f.saw(d, v, at(1, 9, 30))
			if r := f.november(ScopeTeam, "en"); len(r.Deliveries) != 1 || r.Deliveries[0].Result != "unconfirmed" {
				t.Fatalf("the next owner's check counts: %+v", r.Deliveries)
			}
		})
	}
}

func TestFormerDeliverySupersededAndRetired(t *testing.T) {
	for _, role := range []string{"combined", "tenant"} {
		for _, lang := range []string{"en", "de"} {
			t.Run(role+"/"+lang, func(t *testing.T) {
				f := teamHistory(t, role, "team_a")
				f.consumer("dev", "team_a")
				v1 := f.recordedIssue("app", at(1, 1, 0), day(12, 29, 1))
				ep1 := endpoint("192.0.2.1", shopName)
				ep2 := endpoint("192.0.2.2", shopName)
				f.binding("b1", "dev", "app", ep1...)
				f.binding("b2", "dev", "app", ep2...)

				// 1. Failed delivery superseded as a whole inside the stay.
				failed := delivery{id: "dep_fail_sup", version: v1, consumer: "dev", certificate: "app", binding: "b1", at: at(2, 1, 0), state: "superseded", place: store.BindPlanned, endpoints: ep1}
				f.deliver(failed)
				f.receipt(at(2, 1, 5), "deployment.state", "deployment", failed.id, map[string]any{"to": "failed", "stage": "imported"})
				good := delivery{id: "dep_good", version: v1, consumer: "dev", certificate: "app", binding: "b1", at: at(2, 2, 0), state: "succeeded", place: store.BindVerified, endpoints: ep1}
				f.deliver(good)
				f.saw(good, v1, at(2, 2, 4))
				f.receipt(at(2, 2, 5), "deployment.state", "deployment", good.id, map[string]any{"to": "succeeded", "stage": "verified"})
				f.exec(`UPDATE deployments SET superseded_by=? WHERE id=?`, good.id, failed.id)
				f.receipt(at(2, 2, 5), "deployment.superseded", "deployment", failed.id, map[string]any{"supersededBy": good.id})

				retire := func(d delivery, prev string, when time.Time) {
					job := "job_" + d.id
					f.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES(?1,'deploy',?1,'deployment',?2,'cancelled',0,0,0)`, job, d.id)
					f.exec(`UPDATE deployments SET job_id=?,state='failed',stage='issued',object_name='',rollback_job_id='' WHERE id=?`, job, d.id)
					f.receipt(when, "deployment.retired", "deployment", d.id, map[string]any{"previousState": prev, "reason": "not needed"})
				}

				// 2. Failed delivery retired (closed as not needed) inside the stay.
				retired := delivery{id: "dep_retired", version: v1, consumer: "dev", certificate: "app", binding: "b2", at: at(3, 1, 0), state: "failed", place: store.BindPlanned, endpoints: ep2}
				f.deliver(retired)
				f.receipt(at(3, 1, 5), "deployment.state", "deployment", retired.id, map[string]any{"to": "failed", "stage": "issued"})
				retire(retired, "failed", at(3, 2, 0))

				// 3. Running delivery retired before any deployment.state inside the stay.
				retiredRunning := delivery{id: "dep_retired_run", version: v1, consumer: "dev", certificate: "app", binding: "b2", at: at(3, 3, 0), state: "running", place: store.BindPlanned, endpoints: ep2}
				f.deliver(retiredRunning)
				retire(retiredRunning, "running", at(3, 4, 0))

				// 4. Multi-binding failed delivery with only b1 superseded inside the stay.
				partial := delivery{id: "dep_partial", version: v1, consumer: "dev", certificate: "app", binding: "b1", at: at(3, 5, 0), state: "failed", place: store.BindPlanned, endpoints: ep1}
				f.deliver(partial)
				f.tx(func(tx *sql.Tx) error {
					return store.CreateDeploymentBinding(t.Context(), tx, store.DeploymentBinding{DeploymentID: partial.id, Key: "b2", BindingID: "b2", Kind: "sample", State: store.BindPlanned, Endpoints: ep2})
				})
				f.receipt(at(3, 5, 5), "deployment.state", "deployment", partial.id, map[string]any{"to": "failed", "stage": "imported"})
				f.exec(`UPDATE deployment_bindings SET superseded_by=? WHERE deployment_id=? AND binding_id='b1'`, good.id, partial.id)
				f.receipt(at(3, 5, 6), "deployment.place_superseded", "deployment", partial.id, map[string]any{"binding": "b1", "supersededBy": good.id})

				// 5. Failed delivery that is NOT superseded or retired until after the handover.
				keptFailed := delivery{id: "dep_fail_after", version: v1, consumer: "dev", certificate: "app", binding: "b2", at: at(4, 1, 0), state: "failed", place: store.BindPlanned, endpoints: ep2}
				f.deliver(keptFailed)
				f.receipt(at(4, 1, 5), "deployment.state", "deployment", keptFailed.id, map[string]any{"to": "failed", "stage": "imported"})

				before := f.november(ScopeTeam, lang)
				results := func(r *Report) []string {
					out := make([]string, len(r.Deliveries))
					for i, d := range r.Deliveries {
						out[i] = d.Result
					}
					return out
				}
				want := []string{"live", "stopped", "stopped", "failed", "failed"}
				if got := results(before); len(got) != len(want) || before.Superseded != 2 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] || got[3] != want[3] || got[4] != want[4] {
					t.Fatalf("before handover: results=%v superseded=%d, want %v and 2", got, before.Superseded, want)
				}

				f.move("app", "team_a", "team_b", at(5, 1, 0))
				after := f.november(ScopeTeam, lang)
				if got := results(after); len(got) != len(want) || after.Superseded != 2 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] || got[3] != want[3] || got[4] != want[4] {
					t.Fatalf("after handover: results=%v superseded=%d, want %v and 2", got, after.Superseded, want)
				}
				afterOut := outputs(t, after)

				// Superseding or retiring keptFailed after the handover (even with clock set back) must not change the former team's report.
				f.clk.StepBack(2 * time.Minute)
				f.exec(`UPDATE deployments SET state='superseded', superseded_by='later' WHERE id=?`, keptFailed.id)
				f.receipt(f.clk.Now(), "deployment.superseded", "deployment", keptFailed.id, map[string]any{"supersededBy": "later"})
				retire(keptFailed, "failed", f.clk.Now())
				afterOut.compare(t, outputs(t, f.november(ScopeTeam, lang)))
			})
		}
	}
}

// Current team membership, domains and the facts of each visit keep the
// existing report, even when the certificate has changed hands before.
func TestCurrentNames(t *testing.T) {
	for _, lang := range []string{"en", "de"} {
		for _, what := range []string{"live", "expired", "observed"} {
			t.Run(lang+"/first assignment "+what, func(t *testing.T) {
				f := handover(t, "", shopName)
				expires := day(12, 31, 0)
				if what != "live" {
					expires = at(10, 1, 0)
				}
				v := f.issue("app", day(9, 2, 1), expires)
				f.move("app", "", "team_a", day(9, 10, 1))
				if what == "live" {
					f.consumer("dev", "team_a")
					d := f.put("shop", "app", v, at(5, 2, 0), shopName)
					f.saw(d, v, at(5, 3, 0))
				} else if what == "observed" {
					f.monitor("watch", "app", v, shopName, at(11, 2, 0), "observed", expires)
				}
				r := f.november(ScopeTeam, lang)
				out := outputs(t, r)
				if r.Incomplete || len(r.Certificates) != 1 || r.Certificates[0].Name != shopName {
					t.Error("first assignment lost the current certificate")
				}
				switch what {
				case "live":
					if r.Seen != 1 || !strings.Contains(out["CSV"], r.T("live.of", 1, 1)) {
						t.Error("missing live use")
					}
				case "expired":
					if len(r.Lapsed) != 1 || !strings.Contains(out["HTML"], shopName) {
						t.Error("lost expiry")
					}
				case "observed":
					if len(r.Down) != 1 || !strings.Contains(out["subject"], shopName) {
						t.Error("lost service name in the subject")
					}
				}
			})
		}
		for _, scope := range []string{ScopeTeam, ScopeNames} {
			t.Run(lang+"/old records "+scope, func(t *testing.T) {
				f := handover(t, "", pick(scope == ScopeNames, otherName, shopName))
				old := f.issue("app", day(9, 2, 1), day(9, 30, 1))
				expiry := day(12, 31, 1).AddDate(0, 6, 0)
				var live string
				if scope == ScopeTeam {
					f.move("app", "", "team_a", day(9, 3, 1))
					live = f.issue("app", day(9, 15, 1), expiry)
					f.forget(old)
				} else {
					live = f.rename(day(9, 15, 1), expiry, shopName)
				}
				f.watch("watch", "app", shopName)
				f.look("watch", live, expiry, at(7, 1, 0), at(7, 1, 0).AddDate(0, 5, 0))
				for _, r := range []*Report{f.november(scope, lang), f.month(scope, lang, "2027-04", day(12, 8, 1).AddDate(0, 5, 0))} {
					out := outputs(t, r)
					if r.Incomplete || len(r.inventory()) != 1 || !strings.Contains(out["CSV"], shopName) || strings.Contains(out["CSV"], otherName) {
						t.Error("lost today's names in a later month")
					}
					if scope == ScopeNames {
						if r.Seen != 0 || len(r.Services) != 0 || !strings.Contains(out["subject"], strings.TrimSuffix(r.T("domains.history"), ".")) {
							t.Error("claimed a service check after entry from another domain")
						}
					} else if r.Seen != 1 || !strings.Contains(out["subject"], pick(lang == "de", "in Ordnung", "in order")) {
						t.Error("old cleanup changed a later month")
					}
				}
			})
		}
		for _, condition := range []string{"chain_problem", "deploy_failed", "not_serving"} {
			t.Run(lang+"/carried "+condition, func(t *testing.T) {
				f := handover(t, "team_b", shopName)
				f.issue("app", day(9, 2, 1), day(12, 20, 1))
				f.alert("certificate", "app", condition, day(9, 5, 1), time.Time{}, "")
				f.move("app", "team_b", "team_a", day(9, 10, 1))
				f.issue("app", day(9, 15, 1), day(12, 31, 1))
				r := f.november(ScopeTeam, lang)
				out := outputs(t, r)
				if len(r.Open) != 1 || len(r.Incidents) != 1 || !r.Incidents[0].Before || !strings.Contains(out["CSV"], r.T("incident."+r.Incidents[0].Kind)) {
					t.Error("missing open problem")
				}
			})
		}
		t.Run(lang+"/return after repair", func(t *testing.T) {
			f := handover(t, "team_a", shopName)
			v := f.issue("app", day(9, 2, 1), at(3, 1, 0))
			f.watch("watch", "app", shopName)
			f.look("watch", v, at(3, 1, 0), at(2, 2, 0), at(3, 2, 0))
			next := f.issue("app", at(4, 1, 0), day(12, 31, 0))
			f.look("watch", next, day(12, 31, 0), at(4, 2, 0))
			f.move("app", "team_a", "team_b", at(6, 1, 0))
			f.move("app", "team_b", "team_a", at(6, 2, 0))
			r := f.november(ScopeTeam, lang)
			out := outputs(t, r)
			if len(r.Down) != 1 || r.Down[0].Minutes != 25*60 || len(r.Certificates) != 1 || !strings.Contains(out["CSV"], shopName) {
				t.Error("lost the repaired interruption")
			}
		})
		t.Run(lang+"/returned with a new name", func(t *testing.T) {
			f := handover(t, "team_a", shopName)
			f.issue("app", at(2, 1, 0), day(12, 30, 1))
			f.move("app", "team_a", "team_b", at(5, 1, 0))
			f.rename(at(7, 1, 0), day(12, 31, 1), otherName)
			f.move("app", "team_b", "team_a", day(12, 2, 1))
			r := f.november(ScopeTeam, lang)
			out := outputs(t, r)
			if len(r.Certificates) != 1 || r.Certificates[0].Name != otherName || !strings.Contains(out["CSV"], otherName) {
				t.Error("a certificate back in the team must use its current name")
			}
		})
	}
}
