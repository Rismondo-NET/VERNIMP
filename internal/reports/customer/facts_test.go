package customer

import (
	"database/sql"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// facts is one installation in which every case writes what happened: versions,
// places, what was seen, and what somebody did.
type facts struct {
	*fixture
	certs map[string]string // The name of each certificate.
}

// at is a time in November 2026. Vienna is one hour ahead.
func at(d, h, m int) time.Time { return time.Date(2026, 11, d, h, m, 0, 0, time.UTC) }

func (f facts) cert(id, team string) {
	f.certs[id] = id + ".example.test"
	f.clk.Set(day(9, 1, 8))
	f.certificate(id, team, f.certs[id])
}

func (f facts) issue(id string, issued, expires time.Time) string {
	return f.version(id, "ord_", issued, expires, f.certs[id])
}

// put delivers a version to a place that a check can open under these names.
func (f facts) put(place, id, version string, when time.Time, names ...string) delivery {
	f.t.Helper()
	d := delivery{id: fmt.Sprintf("dep_%s_%s", place, version), version: version, consumer: "dev", certificate: id, binding: place, at: when.Add(-5 * time.Minute), state: "succeeded", place: store.BindBound}
	for _, name := range names {
		d.endpoints = append(d.endpoints, endpoint("192.0.2.1", name)...)
	}
	var known bool
	if err := f.db.SQL().QueryRowContext(f.t.Context(), `SELECT EXISTS(SELECT 1 FROM bindings WHERE id=?)`, place).Scan(&known); err != nil {
		f.t.Fatal(err)
	}
	if !known {
		f.binding(place, "dev", id, d.endpoints...)
	}
	f.deliver(d)
	return d
}

// saw records what a check of the places of d found.
func (f facts) saw(d delivery, version string, when ...time.Time) {
	if version == d.version {
		f.exec(`UPDATE deployment_bindings SET state='verified' WHERE deployment_id=?`, d.id)
	}
	for _, t := range when {
		for _, e := range d.endpoints {
			f.n++
			f.tx(func(tx *sql.Tx) error {
				return store.CreateObservation(f.t.Context(), tx, store.Observation{ID: fmt.Sprintf("obs_%d", f.n), DeploymentID: d.id, BindingID: d.binding, Host: e.Host, Port: e.Port, SNI: e.SNI,
					Checked: t, ServedLeafFP: f.fingerprint(version), FingerprintMatch: version == d.version, NameMatch: true, ChainResult: "ok"})
			})
		}
	}
}

// watch adds a monitored address. look records what a check of it found: a
// version, another certificate that is valid until expires, or no answer.
func (f facts) watch(id, certificate, host string) {
	f.monitor(id, certificate, "", host, time.Time{}, "", time.Time{})
}

// watchAt adds one that opens name at a host.
func (f facts) watchAt(id, certificate, host, name string) {
	f.watch(id, certificate, host)
	f.exec(`UPDATE monitored_endpoints SET sni=? WHERE id=?`, name, id)
}

func (f facts) look(id, version string, expires time.Time, when ...time.Time) {
	f.t.Helper()
	for _, t := range when {
		f.n++
		status, fingerprint := "observed", "another leaf"
		if version == "unreachable" {
			status, fingerprint = version, ""
		} else if version != "" {
			fingerprint = f.fingerprint(version)
		}
		job := fmt.Sprintf("job_%d", f.n)
		f.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES(?1,'monitor_probe',?1,'monitored_endpoint',?2,'succeeded',0,0,0)`, job, id)
		f.exec(`INSERT INTO monitor_observations(endpoint_id,job_id,revision,checked_ms,status,fingerprint,facts) VALUES(?,?,1,?,?,?,?)`,
			id, job, store.Ms(t), status, fingerprint, store.JSONString(map[string]any{"notAfter": expires, "nameMatches": true, "chainResult": "ok"}))
	}
}

func (f facts) did(action, object string, when time.Time, detail map[string]any) {
	f.receipt(when, action, "certificate", object, detail)
}

func (f facts) receipt(when time.Time, action, kind, object string, detail map[string]any) {
	f.clk.Set(when)
	f.tx(func(tx *sql.Tx) error {
		return f.audit.AppendTx(f.t.Context(), tx, audit.Event{Actor: "test", Action: action, ObjectType: kind, ObjectID: object, Detail: detail})
	})
}

func (f facts) checkedJob(at time.Time) {
	f.receipt(at, "job.succeeded", "job", fmt.Sprintf("job_%d", f.n), map[string]any{"kind": "monitor_probe"})
}

func (f facts) probeDetail(d delivery, version string) map[string]any {
	var seen []map[string]any
	for _, ep := range d.endpoints {
		seen = append(seen, map[string]any{"endpoint": net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port)), "sni": ep.SNI, "served": f.fingerprint(version), "fingerprint_match": version == d.version})
	}
	return map[string]any{"deployment": d.id, "endpoints": seen}
}

func (f facts) archive(id string, when time.Time) {
	f.exec(`UPDATE certificates SET archived=1,paused=1 WHERE id=?`, id)
	f.did("certificate.archived", id, when, nil)
}

func (f facts) move(id, from, to string, when time.Time) {
	f.exec(`UPDATE certificates SET owner_team_id=? WHERE id=?`, to, id)
	f.did("certificate.owner_team_changed", id, when, map[string]any{"from": from, "to": to})
}

func (f facts) client(id string) {
	f.exec(`INSERT INTO csr_enrollments(certificate_id,source,csr_der) VALUES(?,'csr',x'00')`, id)
}

func (f facts) revoke(version string) {
	f.exec(`INSERT INTO acme_revocations(version_id,fingerprint,reason,state,requested_ms) VALUES(?,?,0,'revoked',0)`, version, f.fingerprint(version))
}

func (f facts) leak(id, version string, when time.Time) {
	var leaf string
	if err := f.db.SQL().QueryRowContext(f.t.Context(), `SELECT leaf_pem FROM versions WHERE id=?`, version).Scan(&leaf); err != nil {
		f.t.Fatal(err)
	}
	key, err := store.LeafKey(leaf)
	if err != nil {
		f.t.Fatal(err)
	}
	f.tx(func(tx *sql.Tx) error { return store.MarkLeaked(f.t.Context(), tx, id, key, "", when) })
}

// plain is what a reader sees: the page without its markup, and the table.
func plain(t *testing.T, r *Report) (head, page, table string) {
	t.Helper()
	r.Annex = true
	html, table := render(t, r)
	page = regexp.MustCompile(`<br>|</?strong>`).ReplaceAllString(html, "")
	page = regexp.MustCompile(`<[^>]*>`).ReplaceAllString(page, " ")
	state, asked := r.Headline()
	return state + " " + asked, regexp.MustCompile(`\s+`).ReplaceAllString(page, " "), table
}

const (
	nothing   = " You don’t need to do anything."
	nichts    = " Sie müssen nichts tun."
	unseen    = " We cannot see whether it was still in use."
	ungesehen = " Ob es noch verwendet wurde, können wir nicht sehen."
)

// Versions, places, what was seen and what was done go in. The sentences that
// a customer reads come out. A wrong one is the worst error this package can
// have, so every counterexample of a review has its line here.
func TestFactsBecomeSentences(t *testing.T) {
	t.Parallel()
	old, next := at(10, 2, 0), at(10, 2, 0).AddDate(0, 3, 0)
	for name, tc := range map[string]struct {
		do     func(facts)
		change func(*Definition)
		now    time.Time // Without one: 1 December, 08:00.
		period string    // Without one: November.
		// The whole headline, then sentences of the page.
		en, de     string
		says, sagt []string
		never      []string // On the page and in the table, in both languages.
		check      func(*testing.T, *Report, string)
	}{
		// ---- replacements
		"replaced by hand an hour after the expiry, which rounds to 0 days": {
			do: func(f facts) {
				f.cert("app", "")
				f.issue("app", day(9, 1, 9), old)
				v := f.issue("app", at(10, 3, 0), next)
				f.watch("m", "app", "app.example.test")
				f.look("m", v, next, at(10, 3, 0))
			},
			en:    "The certificate for app.example.test expired on 10 November, at 03:00. We have seen a valid one there since 04:00." + unseen + nothing,
			de:    "Das Zertifikat für app.example.test ist am 10. November um 03:00 Uhr abgelaufen. Ein gültiges sehen wir dort seit 04:00 Uhr." + ungesehen + nichts,
			never: []string{"in time,", "in time.", "rechtzeitig", "0 days", "0 Tage", "in order", "in Ordnung", "showed an expired"},
			check: func(t *testing.T, r *Report, _ string) {
				if len(r.Down) != 0 || len(r.Rows) != 1 || r.Rows[0].Late || !r.Rows[0].Seen || r.Rows[0].At != nil {
					t.Errorf("down %v, rows %+v", r.Down, r.Rows)
				}
			},
		},
		"only the first of two replacements was late": {
			do: func(f facts) {
				f.cert("app", "")
				a, b, c := f.issue("app", day(9, 1, 9), at(5, 2, 0)), f.issue("app", at(6, 2, 0), at(20, 2, 0)), f.issue("app", at(15, 2, 0), next)
				f.put("b", "app", a, day(9, 1, 10))
				f.put("b", "app", b, at(6, 3, 0))
				f.put("b", "app", c, at(15, 3, 0))
			},
			en:    "The certificate for app.example.test expired on 5 November and was replaced on 6 November." + unseen + nothing,
			de:    "Das Zertifikat für app.example.test ist am 5. November abgelaufen und wurde am 6. November ersetzt." + ungesehen + nichts,
			never: []string{"in time,", "in time.", "rechtzeitig"},
		},
		"replaced with some hours left": {
			do: func(f facts) {
				f.cert("app", "")
				a, b := f.issue("app", day(9, 1, 9), old), f.issue("app", at(9, 20, 0), next)
				f.put("b", "app", a, day(9, 1, 10), "app.example.test")
				d := f.put("b", "app", b, at(9, 21, 0), "app.example.test")
				f.saw(d, b, at(9, 21, 1), at(30, 9, 0))
			},
			en:    "Your certificates were in order in November." + nothing,
			de:    "Ihre Zertifikate waren im November in Ordnung." + nichts,
			says:  []string{"was replaced in time, with less than a day left on the old certificate. We then opened the service and saw the new certificate.", "under 1 day"},
			sagt:  []string{"rechtzeitig ersetzt, weniger als einen Tag vor Ablauf des alten. Danach haben wir den Dienst geöffnet", "unter 1 Tag"},
			never: []string{"0 days", "0 Tage"},
		},

		// ---- several places of one certificate
		"a delivery to one name repairs no other one": {
			do: func(f facts) {
				f.cert("app", "")
				f.exec(`UPDATE certificates SET names='["app.example.test","api.example.test","vpn.example.test"]'`)
				a, b := f.issue("app", day(9, 1, 9), old), f.issue("app", at(8, 2, 0), next)
				f.put("b", "app", a, day(9, 1, 10), "app.example.test")
				f.put("b", "app", b, at(10, 5, 0), "app.example.test")
				f.watch("m", "app", "api.example.test")
				f.look("m", a, old, at(9, 3, 0), at(10, 3, 0))
			},
			en:    "api.example.test showed an expired certificate in November. We last saw it on 10 November." + nothing,
			de:    "api.example.test zeigte im November ein abgelaufenes Zertifikat. Zuletzt gesehen haben wir das am 10. November." + nichts,
			never: []string{"repaired.", "behoben.", "for three hours", "drei Stunden", "in order", "in Ordnung"},
		},
		"a delivery to one server repairs no other one with the same name": {
			do: func(f facts) {
				f.cert("app", "")
				a, b := f.issue("app", day(9, 1, 9), old), f.issue("app", at(8, 2, 0), next)
				f.put("b", "app", a, day(9, 1, 10), "app.example.test")
				d := f.put("b", "app", b, at(10, 5, 0), "app.example.test")
				f.saw(d, b, at(10, 5, 1))
				f.watchAt("m", "app", "192.0.2.2", "app.example.test")
				f.look("m", a, old, at(9, 3, 0), at(10, 3, 0))
			},
			en:    "app.example.test showed an expired certificate in November. We last saw it on 10 November." + nothing,
			de:    "app.example.test zeigte im November ein abgelaufenes Zertifikat. Zuletzt gesehen haben wir das am 10. November." + nichts,
			never: []string{"repaired.", "behoben.", "hours", "Stunden"},
			check: func(t *testing.T, r *Report, _ string) {
				if len(r.Down) != 1 || r.Down[0].End != nil || len(r.Unexplained()) != 1 {
					t.Errorf("down %+v", r.Down)
				}
			},
		},
		"a delivery repairs the same server and name": {
			do: func(f facts) {
				f.cert("app", "")
				a, b := f.issue("app", day(9, 1, 9), old), f.issue("app", at(8, 2, 0), next)
				f.put("b", "app", a, day(9, 1, 10), "app.example.test")
				f.put("b", "app", b, at(10, 5, 0), "app.example.test")
				f.watchAt("m", "app", "192.0.2.1", "app.example.test")
				f.look("m", a, old, at(9, 3, 0), at(10, 3, 0))
			},
			en: "app.example.test showed an expired certificate for three hours in November. It is repaired." + nothing,
			de: "app.example.test zeigte im November drei Stunden lang ein abgelaufenes Zertifikat. Das ist behoben." + nichts,
		},
		"expired and installed nowhere": {
			do: func(f facts) {
				f.cert("app", "")
				f.issue("app", day(9, 1, 9), old)
			},
			en: "The certificate for app.example.test expired on 10 November. We have no record that it was replaced." + unseen + nothing,
			de: "Das Zertifikat für app.example.test ist am 10. November abgelaufen. Dass es ersetzt wurde, ist nicht aufgezeichnet." + ungesehen + nichts,
		},
		"last seen expired in the first moment of the month": {
			do: func(f facts) {
				f.cert("app", "")
				a := f.issue("app", day(9, 1, 9), day(10, 31, 20))
				f.watch("m", "app", "app.example.test")
				f.look("m", a, day(10, 31, 20), day(10, 31, 18), day(10, 31, 23))
			},
			en:    "app.example.test showed an expired certificate in November. We last saw it on 1 November." + nothing,
			de:    "app.example.test zeigte im November ein abgelaufenes Zertifikat. Zuletzt gesehen haben wir das am 1. November." + nichts,
			never: []string{"minute", "Minute", "repaired.", "behoben."},
			check: func(t *testing.T, r *Report, _ string) {
				if len(r.Down) != 1 || r.Down[0].Minutes != 0 || len(r.Unexplained()) != 1 {
					t.Errorf("down %+v", r.Down)
				}
			},
		},
		"repaired in the first moment of the month": {
			do: func(f facts) {
				f.cert("app", "")
				a, b := f.issue("app", day(9, 1, 9), day(10, 31, 20)), f.issue("app", day(10, 31, 21), next)
				f.watch("m", "app", "app.example.test")
				f.look("m", a, day(10, 31, 20), day(10, 31, 18), day(10, 31, 21))
				f.look("m", b, next, day(10, 31, 23), at(30, 9, 0))
				f.alert("monitored_endpoint", "m", "live_expired", day(10, 31, 21), day(10, 31, 23), "")
			},
			en: "Your certificates were in order in November. None was due for replacement." + nothing,
			de: "Ihre Zertifikate waren im November in Ordnung. Keines musste ersetzt werden." + nichts,
			check: func(t *testing.T, r *Report, _ string) {
				if len(r.Down)+len(r.Incidents) != 0 {
					t.Errorf("down %+v, incidents %+v", r.Down, r.Incidents)
				}
			},
		},
		"seen twice for a moment": {
			do: func(f facts) {
				f.cert("app", "")
				a := f.issue("app", day(9, 1, 9), at(3, 2, 0))
				f.watch("m", "app", "app.example.test")
				f.look("m", "", next, at(4, 3, 0))
				f.look("m", a, at(3, 2, 0), at(5, 3, 0))
				f.look("m", "", next, at(5, 3, 0).Add(10*time.Second))
				f.look("m", a, at(3, 2, 0), at(7, 3, 0))
			},
			en: "app.example.test showed an expired certificate twice in November, for at least one minute in total. We last saw it on 7 November." + nothing,
			de: "app.example.test zeigte im November zweimal ein abgelaufenes Zertifikat, zusammen mindestens eine Minute lang. Zuletzt gesehen haben wir das am 7. November." + nichts,
		},
		"an interruption at one address does not hide another one that got it later": {
			do: func(f facts) {
				f.cert("app", "")
				f.exec(`UPDATE certificates SET names='["app.example.test","api.example.test","vpn.example.test"]'`)
				a, b := f.issue("app", day(9, 1, 9), old), f.issue("app", at(8, 2, 0), next)
				f.put("b1", "app", a, day(9, 1, 10), "app.example.test")
				f.put("b2", "app", a, day(9, 1, 11), "api.example.test")
				f.put("b1", "app", b, at(10, 5, 0), "app.example.test")
				f.put("b2", "app", b, at(14, 5, 0), "api.example.test")
				f.watchAt("m", "app", "192.0.2.1", "app.example.test")
				f.look("m", a, old, at(9, 3, 0), at(10, 3, 0))
			},
			en:   "app.example.test showed an expired certificate for three hours in November. It is repaired." + nothing,
			de:   "app.example.test zeigte im November drei Stunden lang ein abgelaufenes Zertifikat. Das ist behoben." + nichts,
			says: []string{"The certificate for api.example.test expired on 10 November and was replaced on 14 November." + unseen},
			sagt: []string{"Das Zertifikat für api.example.test ist am 10. November abgelaufen und wurde am 14. November ersetzt." + ungesehen},
			check: func(t *testing.T, r *Report, _ string) {
				for _, x := range r.Rows {
					if x.Down != nil && (x.At == nil || !x.At.Equal(at(10, 5, 0))) {
						t.Errorf("app.example.test was replaced at %v", x.At)
					}
				}
				if !slices.ContainsFunc(r.Rows, func(x *Replacement) bool { return x.Down == nil && x.At != nil && x.At.Equal(at(14, 5, 0)) }) {
					t.Error("the later replacement has no line")
				}
			},
		},
		"a failed delivery is not over because another system got it": {
			do: func(f facts) {
				f.cert("app", "")
				a := f.issue("app", day(9, 1, 9), next)
				f.put("b1", "app", a, day(9, 1, 10), "app.example.test")
				f.consumer("dev2", "")
				f.binding("b2", "dev2", "app", endpoint("192.0.2.2", "app.example.test")...)
				b := f.issue("app", at(12, 2, 0), next.AddDate(0, 1, 0))
				d := f.put("b1", "app", b, at(12, 5, 0), "app.example.test")
				f.saw(d, b, at(12, 5, 0), at(30, 9, 0))
				f.alert("consumer", "dev2", "deploy_failed:app", at(12, 3, 0), at(12, 6, 0), "")
			},
			en: "No certificate in use expired in November. One point is still open." + nothing,
			de: "Im November ist kein verwendetes Zertifikat abgelaufen. Ein Punkt ist noch offen." + nichts,
			check: func(t *testing.T, r *Report, _ string) {
				if len(r.Incidents) != 1 || r.Incidents[0].Resolution != "cleared" {
					t.Errorf("%+v", r.Incidents)
				}
			},
		},
		"one of two addresses was not checked in the month": {
			do: func(f facts) {
				f.cert("app", "")
				f.exec(`UPDATE certificates SET names='["app.example.test","api.example.test","vpn.example.test"]'`)
				v := f.issue("app", day(9, 1, 9), next)
				f.watch("m1", "app", "app.example.test")
				f.look("m1", v, next, at(15, 3, 0))
				f.watch("m2", "app", "api.example.test")
				f.look("m2", v, next, day(10, 28, 3), day(12, 1, 5))
			},
			en:    "We know of no certificate in use that expired in November. We could check 0 of 1 live." + nothing,
			de:    "Uns ist kein verwendetes Zertifikat bekannt, das im November abgelaufen ist. Live prüfen konnten wir 0 von 1." + nichts,
			says:  []string{"We could check 0 of 1 live."},
			never: []string{"in order", "in Ordnung"},
		},
		"one of two addresses never answered": {
			do: func(f facts) {
				f.cert("app", "")
				f.exec(`UPDATE certificates SET names='["app.example.test","api.example.test","vpn.example.test"]'`)
				v := f.issue("app", day(9, 1, 9), next)
				f.watch("m1", "app", "app.example.test")
				f.look("m1", v, next, at(15, 3, 0))
				f.watch("m2", "app", "api.example.test")
			},
			en:    "We know of no certificate in use that expired in November. We could check 0 of 1 live." + nothing,
			de:    "Uns ist kein verwendetes Zertifikat bekannt, das im November abgelaufen ist. Live prüfen konnten wir 0 von 1." + nichts,
			never: []string{"in order", "in Ordnung"},
		},

		// ---- seen live
		"one of two places was never checked": {
			do: func(f facts) {
				f.cert("app", "")
				a, b := f.issue("app", day(9, 1, 9), next), f.issue("app", at(9, 20, 0), next)
				for _, place := range []string{"one", "two"} {
					f.put(place, "app", a, day(9, 1, 10), place+".example.test")
					d := f.put(place, "app", b, at(9, 21, 0), place+".example.test")
					if place == "one" {
						f.saw(d, b, at(9, 21, 1))
					}
				}
			},
			en:    "We know of no certificate in use that expired in November. One point is still open." + nothing,
			de:    "Uns ist kein verwendetes Zertifikat bekannt, das im November abgelaufen ist. Ein Punkt ist noch offen." + nichts,
			says:  []string{"We could check 0 of 1 live.", "We then opened each service and saw the new certificate, except at app.example.test in some cases. Its use is not confirmed there.", "new, not seen live everywhere", "at 1 of 2 places"},
			sagt:  []string{"Danach haben wir jeden Dienst geöffnet und das neue Zertifikat gesehen, außer bei app.example.test in einzelnen Fällen. Dort ist seine Verwendung nicht bestätigt.", "neu, nicht überall live gesehen", "an 1 von 2 Stellen"},
			never: []string{"We could not see", "konnten wir das neue", "in order", "in Ordnung"},
		},
		"only a monitor saw it": {
			do: func(f facts) {
				f.cert("app", "")
				f.issue("app", day(9, 1, 9), at(30, 2, 0))
				v := f.issue("app", at(9, 20, 0), next)
				f.watch("m", "app", "app.example.test")
				f.look("m", v, next, at(9, 21, 0), at(30, 9, 0))
			},
			en:   "Your certificates were in order in November." + nothing,
			de:   "Ihre Zertifikate waren im November in Ordnung." + nichts,
			says: []string{"We then opened the service and saw the new certificate.", "30 Nov 2026"},
			sagt: []string{"das neue Zertifikat gesehen", "30.11.2026"},
			check: func(t *testing.T, _ *Report, table string) {
				if !strings.Contains(table, "2026-11-30 10:00:00") {
					t.Error("the table does not have the check of the monitor")
				}
			},
		},
		"the first of two replacements was never seen": {
			do: func(f facts) {
				f.cert("app", "")
				a, b, c := f.issue("app", day(9, 1, 9), next), f.issue("app", at(6, 2, 0), next), f.issue("app", at(15, 2, 0), next)
				f.put("b", "app", a, day(9, 1, 10), "app.example.test")
				f.put("b", "app", b, at(6, 3, 0), "app.example.test")
				d := f.put("b", "app", c, at(15, 3, 0), "app.example.test")
				f.saw(d, c, at(15, 3, 1))
			},
			en:    "Your certificates were in order in November." + nothing,
			de:    "Ihre Zertifikate waren im November in Ordnung." + nichts,
			says:  []string{"saw the new certificate, except at app.example.test in some cases."},
			never: []string{"We could not see", "konnten wir das neue"},
		},

		// ---- expired is not the same as shown
		"the last check was weeks before the expiry": {
			do: func(f facts) {
				f.cert("app", "")
				a, b := f.issue("app", day(9, 1, 9), old), f.issue("app", at(12, 2, 0), next)
				d := f.put("b", "app", a, day(9, 1, 10), "app.example.test")
				f.saw(d, a, day(9, 1, 10), day(10, 20, 10))
				d = f.put("b", "app", b, at(12, 3, 0), "app.example.test")
				f.saw(d, b, at(12, 3, 1))
			},
			en:    "The certificate for app.example.test expired on 10 November and was replaced on 12 November." + unseen + nothing,
			de:    "Das Zertifikat für app.example.test ist am 10. November abgelaufen und wurde am 12. November ersetzt." + ungesehen + nichts,
			never: []string{"showed an expired", "zeigte", "looking into the cause", "Ursache"},
			check: func(t *testing.T, r *Report, _ string) {
				if len(r.Unexplained()) != 0 {
					t.Error("the report waits for the cause of something that nobody saw")
				}
			},
		},
		"somebody replaced it by hand before the expiry, which a monitor saw": {
			do: func(f facts) {
				f.cert("app", "")
				a, b := f.issue("app", day(9, 1, 9), old), f.issue("app", at(12, 2, 0), next)
				d := f.put("b", "app", a, day(9, 1, 10), "app.example.test")
				f.saw(d, a, day(10, 20, 10))
				f.watchAt("m", "app", "192.0.2.1", "app.example.test")
				f.look("m", a, old, day(10, 21, 10))
				f.look("m", "", next, at(8, 9, 0), at(11, 9, 0))
				d = f.put("b", "app", b, at(12, 3, 0), "app.example.test")
				f.saw(d, b, at(12, 3, 1))
				f.look("m", b, next, at(12, 9, 0))
			},
			en:    "Your certificates were in order in November." + nothing,
			de:    "Ihre Zertifikate waren im November in Ordnung." + nichts,
			never: []string{"expired on 10", "am 10. November"},
		},
		"checks saw it expired, a delivery ended it": {
			do: func(f facts) {
				f.cert("app", "")
				a, b := f.issue("app", day(9, 1, 9), old), f.issue("app", at(10, 4, 0), next)
				d := f.put("b", "app", a, day(9, 1, 10), "app.example.test")
				f.saw(d, a, at(9, 22, 0), at(10, 4, 0))
				d = f.put("b", "app", b, at(10, 5, 0), "app.example.test")
				f.saw(d, b, at(10, 5, 0), at(30, 9, 0))
			},
			en:   "app.example.test showed an expired certificate for three hours in November. It is repaired." + nothing,
			de:   "app.example.test zeigte im November drei Stunden lang ein abgelaufenes Zertifikat. Das ist behoben." + nichts,
			says: []string{"It happened at app.example.test on Tuesday, 10 November, from 03:00 to 06:00.", "We are still looking into the cause", "expired for 3 h"},
			sagt: []string{"Betroffen war app.example.test am Dienstag, 10. November, von 03:00 bis 06:00 Uhr.", "3 Std. abgelaufen"},
			check: func(t *testing.T, r *Report, table string) {
				if len(r.Unexplained()) != 1 || len(r.Rows) != 1 || !strings.Contains(table, "2026-11-10 03:00:00,2026-11-10 06:00:00") {
					t.Errorf("%d unexplained, %d rows, table:\n%s", len(r.Unexplained()), len(r.Rows), table)
				}
			},
		},
		"a monitor first looked when it had already expired": {
			do: func(f facts) {
				f.cert("app", "")
				a, b := f.issue("app", day(9, 1, 9), old), f.issue("app", at(12, 8, 0), next)
				f.watch("m", "app", "app.example.test")
				f.look("m", a, old, at(12, 7, 0), at(12, 8, 0))
				f.look("m", b, next, at(12, 9, 0), at(30, 9, 0))
			},
			en:    "app.example.test showed an expired certificate for at least two hours in November. It is repaired." + nothing,
			de:    "app.example.test zeigte im November mindestens zwei Stunden lang ein abgelaufenes Zertifikat. Das ist behoben." + nichts,
			says:  []string{"We first saw it on Thursday, 12 November, at 08:00. It ended on Thursday, 12 November, at 10:00. The certificate had already expired on 10 November, so this may have started earlier."},
			sagt:  []string{"Zuerst gesehen haben wir es am Donnerstag, 12. November um 08:00 Uhr.", "Abgelaufen war das Zertifikat schon am 10. November, es kann also früher begonnen haben."},
			never: []string{"expired on Thursday", "ist am Donnerstag"},
		},
		"nobody has looked since": {
			do: func(f facts) {
				f.cert("app", "")
				a := f.issue("app", day(9, 1, 9), old)
				f.watch("m", "app", "app.example.test")
				f.look("m", a, old, at(9, 7, 0), at(10, 8, 0))
			},
			en:    "app.example.test showed an expired certificate in November. We last saw it on 10 November." + nothing,
			de:    "app.example.test zeigte im November ein abgelaufenes Zertifikat. Zuletzt gesehen haben wir das am 10. November." + nichts,
			says:  []string{"We last saw it there on Tuesday, 10 November, at 09:00."},
			sagt:  []string{"Zuletzt haben wir es dort am Dienstag, 10. November um 09:00 Uhr gesehen."},
			never: []string{"not repaired yet", "It is repaired", "behoben", "not yet", "noch nicht"},
		},
		"it is still shown": {
			do: func(f facts) {
				f.cert("app", "")
				a := f.issue("app", day(9, 1, 9), old)
				f.watch("m", "app", "app.example.test")
				f.look("m", a, old, at(9, 7, 0), at(10, 8, 0), day(12, 1, 6))
			},
			en:   "app.example.test has shown an expired certificate since 10 November. This is not repaired yet." + nothing,
			de:   "app.example.test zeigt seit 10. November ein abgelaufenes Zertifikat. Das ist noch nicht behoben." + nichts,
			says: []string{"This is app.example.test. Its certificate expired on Tuesday, 10 November, at 03:00.", "not yet"},
		},

		// ---- several interruptions
		"twice, a week apart": {
			do: func(f facts) {
				f.cert("app", "")
				a, b, c := f.issue("app", day(9, 1, 9), old), f.issue("app", at(10, 2, 30), at(17, 2, 0)), f.issue("app", at(17, 2, 30), next)
				f.watch("m", "app", "app.example.test")
				f.look("m", a, old, at(9, 7, 0), at(10, 2, 30))
				f.look("m", b, at(17, 2, 0), at(10, 3, 0), at(17, 2, 30))
				f.look("m", c, next, at(17, 3, 0), at(30, 9, 0))
			},
			en:   "app.example.test showed an expired certificate twice in November, for two hours in total. It is repaired." + nothing,
			de:   "app.example.test zeigte im November zweimal ein abgelaufenes Zertifikat, zusammen zwei Stunden lang. Das ist behoben." + nichts,
			says: []string{"on Tuesday, 10 November, from 03:00 to 04:00. It also happened at app.example.test on Tuesday, 17 November, from 03:00 to 04:00."},
			check: func(t *testing.T, r *Report, _ string) {
				if len(r.Rows) != 2 || r.Down[0].Minutes != 60 || r.Down[1].Minutes != 60 || r.Down[0].Key == r.Down[1].Key {
					t.Errorf("rows %d, %+v", len(r.Rows), r.Down)
				}
			},
		},
		"the second one goes on": {
			do: func(f facts) {
				f.cert("app", "")
				a, b := f.issue("app", day(9, 1, 9), old), f.issue("app", at(10, 2, 30), at(17, 2, 0))
				f.watch("m", "app", "app.example.test")
				f.look("m", a, old, at(9, 7, 0), at(10, 2, 30))
				f.look("m", b, at(17, 2, 0), at(10, 3, 0), at(17, 2, 30), day(12, 1, 6))
			},
			en:   "app.example.test showed an expired certificate twice in November. This is not repaired yet." + nothing,
			de:   "app.example.test zeigte im November zweimal ein abgelaufenes Zertifikat. Das ist noch nicht behoben." + nichts,
			says: []string{"on Tuesday, 10 November, from 03:00 to 04:00. At app.example.test, the certificate expired on Tuesday, 17 November, at 03:00, and is still shown."},
		},
		"two services with one certificate": {
			do: func(f facts) {
				f.cert("app", "")
				f.certs["app"] = "app.example.test"
				f.exec(`UPDATE certificates SET names='["one.example.test","two.example.test"]' WHERE id='app'`)
				a, b := f.issue("app", day(9, 1, 9), old), f.issue("app", at(10, 2, 30), next)
				for i, place := range []string{"one", "two"} {
					d := f.put(place, "app", a, day(9, 1, 10), place+".example.test")
					f.saw(d, a, at(9, 22, 0), at(10, 2, 30))
					d = f.put(place, "app", b, at(10, 3+i, 0), place+".example.test")
					f.saw(d, b, at(10, 3+i, 0), at(30, 9, 0))
				}
			},
			en: "one.example.test and two.example.test showed expired certificates in November, the first for one hour, the second for two hours. Both are repaired." + nothing,
			de: "one.example.test und two.example.test zeigten im November abgelaufene Zertifikate, der erste Dienst eine Stunde lang, der zweite zwei Stunden. Beides ist behoben." + nichts,
		},
		"while the clock went back": {
			period: "2026-10", now: at(1, 7, 0),
			do: func(f facts) {
				f.cert("app", "")
				end := time.Date(2026, 10, 25, 0, 50, 0, 0, time.UTC)
				a, b := f.issue("app", day(9, 1, 9), end), f.issue("app", end, next)
				f.watch("m", "app", "app.example.test")
				f.look("m", a, end, day(10, 24, 9), end.Add(10*time.Minute))
				f.look("m", b, next, end.Add(20*time.Minute), day(10, 31, 9))
			},
			en:   "app.example.test showed an expired certificate for 20 minutes in October. It is repaired." + nothing,
			de:   "app.example.test zeigte im Oktober 20 Minuten lang ein abgelaufenes Zertifikat. Das ist behoben." + nichts,
			says: []string{"from 02:50 CEST to 02:10 CET."},
			sagt: []string{"von 02:50 MESZ bis 02:10 MEZ."},
		},

		// ---- who belongs to the month
		"archived after an interruption": {
			do: func(f facts) {
				f.cert("app", "")
				f.cert("other", "")
				v := f.issue("other", day(9, 1, 9), next)
				f.watch("n", "other", "other.example.test")
				f.look("n", v, next, at(30, 9, 0))
				a := f.issue("app", day(9, 1, 9), old)
				f.watch("m", "app", "app.example.test")
				f.look("m", a, old, at(9, 7, 0), at(10, 8, 0))
				f.archive("app", at(11, 9, 0))
			},
			en:    "app.example.test showed an expired certificate in November. It has not been part of this report since 11 November." + nothing,
			de:    "app.example.test zeigte im November ein abgelaufenes Zertifikat. Der Dienst gehört seit 11. November nicht mehr zu diesem Bericht." + nichts,
			never: []string{"not repaired", "noch nicht behoben", "in order", "in Ordnung"},
		},
		"never issued": {
			do:    func(f facts) { f.cert("app", "") },
			en:    "We know of no certificate in use that expired in November. One point is still open." + nothing,
			de:    "Uns ist kein verwendetes Zertifikat bekannt, das im November abgelaufen ist. Ein Punkt ist noch offen." + nichts,
			says:  []string{"We look after one certificate for Harbor Example Ltd. We could check 0 of 1 live.", "The certificate has not been issued yet."},
			sagt:  []string{"Live prüfen konnten wir 0 von 1.", "Das Zertifikat wurde noch nicht ausgestellt."},
			never: []string{"No certificate is assigned", "zugeordnet", "in order", "in Ordnung"},
		},
		"one of two was never checked": {
			do: func(f facts) {
				for _, id := range []string{"app", "blind"} {
					f.cert(id, "")
					v := f.issue(id, day(9, 1, 9), next)
					if id == "app" {
						f.watch("m", id, "app.example.test")
						f.look("m", v, next, at(30, 9, 0))
					}
				}
			},
			en:    "We know of no certificate in use that expired in November. We could check 1 of 2 live." + nothing,
			de:    "Uns ist kein verwendetes Zertifikat bekannt, das im November abgelaufen ist. Live prüfen konnten wir 1 von 2." + nichts,
			never: []string{"in order", "in Ordnung"},
		},
		"revoked, and the customer renews it": {
			do: func(f facts) {
				f.cert("app", "")
				v := f.issue("app", day(9, 1, 9), next)
				f.client("app")
				f.revoke(v)
			},
			en:    "We know of no certificate in use that expired in November. We could check 0 of 1 live. We need one thing from you.",
			de:    "Uns ist kein verwendetes Zertifikat bekannt, das im November abgelaufen ist. Live prüfen konnten wir 0 von 1. Wir brauchen eine Sache von Ihnen.",
			says:  []string{"One is yours to renew: app.example.test now."},
			never: []string{"stayed valid", "gültig.", "war den ganzen Monat"},
		},
		"it came after the month": {
			change: func(d *Definition) { d.Scope, d.TeamID, d.Domains = ScopeTeam, "team_a", nil },
			now:    day(12, 3, 7),
			do: func(f facts) {
				f.cert("app", "team_b")
				f.issue("app", day(9, 1, 9), next)
				f.move("app", "team_b", "team_a", day(12, 2, 9))
			},
			en:    "This report had no certificates in November." + nothing,
			de:    "Im November gehörten zu diesem Bericht keine Zertifikate." + nichts,
			never: []string{"We look after", "stayed valid", "Wir betreuen"},
		},
		"it moved away while it showed an expired certificate": {
			change: func(d *Definition) { d.Scope, d.TeamID, d.Domains = ScopeTeam, "team_a", nil },
			do: func(f facts) {
				f.cert("app", "team_a")
				a := f.recordedIssue("app", day(9, 1, 9), old)
				d := f.put("b", "app", a, day(9, 1, 10), "app.example.test")
				f.receipt(day(9, 1, 10), "deployment.state", "deployment", d.id, map[string]any{"to": "succeeded", "stage": "bound"})
				for _, checked := range []time.Time{at(9, 22, 0), at(10, 4, 0)} {
					f.saw(d, a, checked)
					f.receipt(checked, "binding.probed", "binding", d.binding, f.probeDetail(d, a))
				}
				f.move("app", "team_a", "team_b", at(12, 9, 0))
				b := f.recordedIssue("app", at(12, 12, 0), next)
				d = f.put("b", "app", b, at(12, 13, 0), "app.example.test")
				f.saw(d, b, at(12, 13, 1))
			},
			en:    "app.example.test showed an expired certificate in November. It has not been part of this report since 12 November." + nothing,
			de:    "app.example.test zeigte im November ein abgelaufenes Zertifikat. Der Dienst gehört seit 12. November nicht mehr zu diesem Bericht." + nichts,
			says:  []string{"It has not been part of this report since Thursday, 12 November, at 10:00.", "not known"},
			never: []string{"not repaired", "It is repaired", "behoben", "not yet", "14:00", "13:00"},
		},
		"the new team does not answer for the time before": {
			change: func(d *Definition) { d.Scope, d.TeamID, d.Domains = ScopeTeam, "team_b", nil },
			do: func(f facts) {
				f.cert("app", "team_a")
				a, b := f.issue("app", day(9, 1, 9), old), f.issue("app", at(12, 12, 0), next)
				d := f.put("b", "app", a, day(9, 1, 10), "app.example.test")
				f.saw(d, a, at(9, 22, 0), at(10, 4, 0))
				f.move("app", "team_a", "team_b", at(11, 9, 0))
				d = f.put("b", "app", b, at(12, 13, 0), "app.example.test")
				f.saw(d, b, at(12, 13, 1), at(30, 9, 0))
			},
			en:    "The certificate for app.example.test expired on 10 November and was replaced on 12 November." + unseen + nothing,
			de:    "Das Zertifikat für app.example.test ist am 10. November abgelaufen und wurde am 12. November ersetzt." + ungesehen + nichts,
			never: []string{"stayed valid", "in time."},
		},

		"the first check came after it had moved": {
			change: func(d *Definition) { d.Scope, d.TeamID, d.Domains = ScopeTeam, "team_a", nil },
			do: func(f facts) {
				f.cert("app", "team_a")
				a, b := f.recordedIssue("app", day(9, 1, 9), next), f.recordedIssue("app", at(9, 2, 0), next)
				f.put("b", "app", a, day(9, 1, 10), "app.example.test")
				d := f.put("b", "app", b, at(9, 3, 0), "app.example.test")
				f.move("app", "team_a", "team_b", at(9, 9, 0))
				f.saw(d, b, at(9, 10, 0))
			},
			en:    "No certificate in use expired in November." + nothing,
			de:    "Im November ist kein verwendetes Zertifikat abgelaufen." + nichts,
			never: []string{"second attempt", "zweiter Versuch", "Live check failed", "fehlgeschlagen", "saw the new"},
		},
		"only a check after it had moved saw it expired": {
			change: func(d *Definition) { d.Scope, d.TeamID, d.Domains = ScopeTeam, "team_a", nil },
			do: func(f facts) {
				f.cert("app", "team_a")
				a := f.recordedIssue("app", day(9, 1, 9), old)
				d := f.put("b", "app", a, day(9, 1, 10), "app.example.test")
				f.saw(d, a, at(9, 9, 0))
				f.move("app", "team_a", "team_b", at(11, 9, 0))
				f.saw(d, a, at(11, 10, 0))
			},
			en:    "The certificate for app.example.test expired on 10 November and has not been part of this report since 11 November." + unseen + nothing,
			de:    "Das Zertifikat für app.example.test ist am 10. November abgelaufen und gehört seit 11. November nicht mehr zu diesem Bericht." + ungesehen + nichts,
			never: []string{"showed", "zeigte", "A live check saw"},
		},

		// ---- where, when, and what was seen in between
		"one monitor saw the new one, another one something else": {
			do: func(f facts) {
				f.cert("app", "")
				f.exec(`UPDATE certificates SET names='["app.example.test","api.example.test"]' WHERE id='app'`)
				f.issue("app", day(9, 1, 9), next)
				v := f.issue("app", at(8, 2, 0), next)
				f.watch("m", "app", "app.example.test")
				f.watch("n", "app", "api.example.test")
				f.look("m", v, next, at(12, 9, 0))
				f.look("n", "", next, at(15, 9, 0))
			},
			en:    "We know of no certificate in use that expired in November. One point is still open." + nothing,
			de:    "Uns ist kein verwendetes Zertifikat bekannt, das im November abgelaufen ist. Ein Punkt ist noch offen." + nichts,
			says:  []string{"We could check 0 of 1 live.", "We then opened each service and saw the new certificate, except at api.example.test. Its use is not confirmed there.", "at 1 of 2 places"},
			sagt:  []string{"Danach haben wir jeden Dienst geöffnet und das neue Zertifikat gesehen, außer bei api.example.test. Dort ist seine Verwendung nicht bestätigt.", "an 1 von 2 Stellen"},
			never: []string{"We could not see", "konnten wir das neue", "except at app", "in order", "in Ordnung"},
		},
		"it was seen only after an even newer one had been issued": {
			do: func(f facts) {
				f.cert("app", "")
				f.issue("app", day(9, 1, 9), next)
				v := f.issue("app", at(8, 2, 0), next)
				f.watch("m", "app", "app.example.test")
				f.issue("app", at(20, 2, 0), next)
				f.look("m", v, next, at(30, 6, 0))
			},
			en:    "No certificate in use expired in November. One point is still open." + nothing,
			de:    "Im November ist kein verwendetes Zertifikat abgelaufen. Ein Punkt ist noch offen." + nichts,
			says:  []string{"except at app.example.test in some cases. Its use is not confirmed there."},
			sagt:  []string{"außer bei app.example.test in einzelnen Fällen. Dort ist seine Verwendung nicht bestätigt."},
			never: []string{"We could not see", "konnten wir das neue"},
		},
		"two monitors of one name disagree": {
			do: func(f facts) {
				f.cert("app", "")
				f.issue("app", day(9, 1, 9), next)
				v := f.issue("app", at(8, 2, 0), next)
				f.watch("m", "app", "app.example.test")
				f.watch("n", "app", "app.example.test.")
				f.look("m", v, next, at(12, 9, 0))
				f.look("n", "", next, at(15, 9, 0))
			},
			en:    "We know of no certificate in use that expired in November. One point is still open." + nothing,
			de:    "Uns ist kein verwendetes Zertifikat bekannt, das im November abgelaufen ist. Ein Punkt ist noch offen." + nichts,
			says:  []string{"We could check 0 of 1 live.", "except at app.example.test in some cases. Its use is not confirmed there."},
			sagt:  []string{"außer bei app.example.test in einzelnen Fällen. Dort ist seine Verwendung nicht bestätigt."},
			never: []string{"We could not see", "konnten wir das neue"},
		},
		"the only check came after the month": {
			do: func(f facts) {
				f.cert("app", "")
				v := f.issue("app", day(9, 1, 9), next)
				f.watch("m", "app", "app.example.test")
				f.look("m", v, next, day(12, 1, 5))
			},
			en:    "We know of no certificate in use that expired in November. We could check 0 of 1 live." + nothing,
			de:    "Uns ist kein verwendetes Zertifikat bekannt, das im November abgelaufen ist. Live prüfen konnten wir 0 von 1." + nichts,
			says:  []string{"1 Dec 2026"},
			never: []string{"in order", "in Ordnung"},
		},
		"a check in the month counts, whatever came later": {
			do: func(f facts) {
				f.cert("app", "")
				v := f.issue("app", day(9, 1, 9), next)
				f.watch("m", "app", "app.example.test")
				f.look("m", v, next, at(3, 9, 0), day(12, 1, 5))
			},
			en: "Your certificates were in order in November. None was due for replacement." + nothing,
			de: "Ihre Zertifikate waren im November in Ordnung. Keines musste ersetzt werden." + nichts,
		},
		"first seen after the old one had expired": {
			do: func(f facts) {
				f.cert("app", "")
				f.issue("app", day(9, 1, 9), old)
				v := f.issue("app", at(8, 2, 0), next)
				f.watch("m", "app", "app.example.test")
				f.look("m", v, next, at(12, 9, 0))
			},
			en:    "We know of no certificate in use that expired in November." + nothing,
			de:    "Uns ist kein verwendetes Zertifikat bekannt, das im November abgelaufen ist." + nichts,
			says:  []string{"One was due in November. Its new certificate was issued with 2 days left on the old one.", "The certificate for app.example.test expired on 10 November. The new one was issued on 8 November. We do not know when it was replaced. We have seen a valid one there since 12 November.", "by 12 Nov"},
			sagt:  []string{"Im November war eines fällig. Das neue Zertifikat wurde 2 Tage vor Ablauf des alten ausgestellt.", "Das Zertifikat für app.example.test ist am 10. November abgelaufen. Das neue wurde am 8. November ausgestellt. Wann es ersetzt wurde, wissen wir nicht. Ein gültiges sehen wir dort seit 12. November.", "bis 12.11."},
			never: []string{"was replaced on", "ersetzt am", "in time", "rechtzeitig", "in order", "in Ordnung"},
		},
		"one monitor saw the new one in time, another one looked later": {
			do: func(f facts) {
				f.cert("app", "")
				f.exec(`UPDATE certificates SET names='["app.example.test","api.example.test"]' WHERE id='app'`)
				f.issue("app", day(9, 1, 9), old)
				v := f.issue("app", at(8, 2, 0), next)
				f.watch("m", "app", "app.example.test")
				f.watch("n", "app", "api.example.test")
				f.look("m", v, next, at(9, 9, 0))
				f.look("n", v, next, at(12, 9, 0))
			},
			en:    "We know of no certificate in use that expired in November." + nothing,
			de:    "Uns ist kein verwendetes Zertifikat bekannt, das im November abgelaufen ist." + nichts,
			says:  []string{"We do not know when it was replaced. We have seen a valid one there since 12 November."},
			never: []string{"was replaced on", "in time", "rechtzeitig"},
		},
		"the old one was still there at the last check before it expired": {
			do: func(f facts) {
				f.cert("app", "")
				a := f.issue("app", day(9, 1, 9), old)
				v := f.issue("app", at(8, 2, 0), next)
				f.watch("m", "app", "app.example.test")
				f.look("m", a, old, at(9, 9, 0))
				f.look("m", v, next, at(12, 9, 0))
			},
			en:    "The certificate for app.example.test expired on 10 November. We have seen a valid one there since 12 November." + unseen + nothing,
			de:    "Das Zertifikat für app.example.test ist am 10. November abgelaufen. Ein gültiges sehen wir dort seit 12. November." + ungesehen + nichts,
			never: []string{"was replaced on", "in time", "rechtzeitig"},
		},
		"another one was there in between, but not at the end": {
			do: func(f facts) {
				f.cert("app", "")
				a := f.issue("app", day(9, 1, 9), old)
				f.watch("m", "app", "app.example.test")
				f.look("m", "", next, at(2, 9, 0))
				f.look("m", a, old, at(9, 9, 0))
			},
			en:    "The certificate for app.example.test expired on 10 November. We have no record that it was replaced." + unseen + nothing,
			de:    "Das Zertifikat für app.example.test ist am 10. November abgelaufen. Dass es ersetzt wurde, ist nicht aufgezeichnet." + ungesehen + nichts,
			never: []string{"No certificate in use", "kein verwendetes"},
		},
		"one certificate expired twice": {
			do: func(f facts) {
				f.cert("app", "")
				a, b, c := f.issue("app", day(9, 1, 9), old), f.issue("app", at(11, 2, 0), at(20, 2, 0)), f.issue("app", at(21, 2, 0), next)
				f.put("b", "app", a, day(9, 1, 10))
				f.put("b", "app", b, at(11, 3, 0))
				f.put("b", "app", c, at(21, 3, 0))
			},
			en: "The certificate for app.example.test expired twice, most recently on 20 November." + unseen + nothing,
			de: "Das Zertifikat für app.example.test ist zweimal abgelaufen, zuletzt am 20. November." + ungesehen + nichts,
			says: []string{"We look after one certificate", "expired on 10 November and was replaced on 11 November. The certificate for app.example.test expired on 20 November and was replaced on 21 November.",
				"We cannot see whether it was still in use."},
			never: []string{"Two certificates", "Zwei Zertifikate"},
		},
		"nobody recorded where two of them went": {
			do: func(f facts) {
				for _, id := range []string{"app", "api"} {
					f.cert(id, "")
					f.issue(id, day(9, 1, 9), old)
					f.issue(id, at(8, 2, 0), next)
				}
			},
			en:    "We know of no certificate in use that expired in November. We could check 0 of 2 live." + nothing,
			de:    "Uns ist kein verwendetes Zertifikat bekannt, das im November abgelaufen ist. Live prüfen konnten wir 0 von 2." + nichts,
			says:  []string{"Two certificates expired in November after a new one had been issued. We do not know when the new ones were put in place.", "not known"},
			sagt:  []string{"Zwei Zertifikate sind im November abgelaufen, nachdem ein neues ausgestellt war. Wann die neuen eingesetzt wurden, wissen wir nicht."},
			never: []string{"in time", "rechtzeitig", "stayed valid"},
		},
		"a watched service expired after its last check": {
			do: func(f facts) {
				f.watch("m", "", "app.example.test")
				f.look("m", "", old, at(9, 9, 0))
				f.exec(`UPDATE monitor_observations SET facts=json_set(facts,'$.names',json('["app.example.test"]'))`)
			},
			en:    "The certificate for app.example.test expired on 10 November. We have no record that it was replaced." + unseen + nothing,
			de:    "Das Zertifikat für app.example.test ist am 10. November abgelaufen. Dass es ersetzt wurde, ist nicht aufgezeichnet." + ungesehen + nichts,
			never: []string{"in order", "in Ordnung", "No certificate in use"},
		},
		"it does not answer any more": {
			do: func(f facts) {
				f.cert("app", "")
				a := f.issue("app", day(9, 1, 9), old)
				f.watch("m", "app", "app.example.test")
				f.look("m", a, old, at(9, 7, 0), at(30, 22, 0))
				f.look("m", "unreachable", time.Time{}, day(12, 1, 6))
			},
			en:    "app.example.test showed an expired certificate in November. We last saw it on 30 November." + nothing,
			de:    "app.example.test zeigte im November ein abgelaufenes Zertifikat. Zuletzt gesehen haben wir das am 30. November." + nichts,
			never: []string{"not repaired yet", "noch nicht behoben"},
		},

		// ---- what comes next
		"the customer has already renewed it": {
			period: "2026-12", now: time.Date(2027, 1, 5, 7, 0, 0, 0, time.UTC),
			do: func(f facts) {
				f.cert("app", "")
				f.issue("app", day(9, 1, 9), time.Date(2027, 1, 20, 9, 0, 0, 0, time.UTC))
				f.issue("app", time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC), time.Date(2028, 1, 2, 9, 0, 0, 0, time.UTC))
				f.client("app")
			},
			en:    "We know of no certificate in use that expired in December. We could check 0 of 1 live." + nothing,
			de:    "Uns ist kein verwendetes Zertifikat bekannt, das im Dezember abgelaufen ist. Live prüfen konnten wir 0 von 1." + nichts,
			says:  []string{"What comes in January None is due."},
			sagt:  []string{"Was im Januar kommt Keines ist fällig."},
			never: []string{"We replace", "ersetzen wir"},
		},
		"a short one that the provider replaces": {
			do: func(f facts) {
				f.cert("app", "")
				v := f.issue("app", at(28, 9, 0), at(28, 9, 0).AddDate(0, 0, 30))
				f.watch("m", "app", "app.example.test")
				f.look("m", v, at(28, 9, 0).AddDate(0, 0, 30), at(30, 9, 0))
			},
			en:   "Your certificates were in order in November. None was due for replacement." + nothing,
			de:   "Ihre Zertifikate waren im November in Ordnung. Keines musste ersetzt werden." + nichts,
			says: []string{"One certificate is due. We replace it."},
			sagt: []string{"Ein Zertifikat ist fällig. Wir ersetzen es."},
		},
		"the next month is over as well": {
			now: time.Date(2027, 1, 5, 7, 0, 0, 0, time.UTC),
			do: func(f facts) {
				f.cert("app", "")
				v := f.issue("app", day(9, 1, 9), time.Date(2028, 1, 20, 9, 0, 0, 0, time.UTC))
				f.watch("m", "app", "app.example.test")
				f.look("m", v, time.Date(2028, 1, 20, 9, 0, 0, 0, time.UTC), at(30, 9, 0))
			},
			en:    "Your certificates were in order in November. None was due for replacement." + nothing,
			de:    "Ihre Zertifikate waren im November in Ordnung. Keines musste ersetzt werden." + nichts,
			never: []string{"What comes", "Was im Dezember kommt"},
		},

		// ---- leaked keys and revoked certificates
		"a leaked key that is still valid": {
			do: func(f facts) {
				f.cert("app", "")
				v := f.issue("app", day(9, 1, 9), next)
				f.watch("m", "app", "app.example.test")
				f.look("m", v, next, at(30, 9, 0))
				f.leak("app", v, at(20, 9, 0))
				f.alert("certificate", "app", cause.LeakedKey, at(20, 9, 0), time.Time{}, "")
			},
			en:    "No certificate in use expired in November. One point is still open." + nothing,
			de:    "Im November ist kein verwendetes Zertifikat abgelaufen. Ein Punkt ist noch offen." + nichts,
			says:  []string{"The private key was reported as leaked, and a certificate with this key is still valid (since 20 Nov 2026)"},
			sagt:  []string{"Der private Schlüssel wurde als bekannt geworden gemeldet, und ein Zertifikat mit diesem Schlüssel ist noch gültig (seit 20.11.2026)"},
			never: []string{"in order", "in Ordnung"},
		},
		"a leaked key of a certificate that was archived": {
			do: func(f facts) {
				f.cert("app", "")
				v := f.issue("app", day(9, 1, 9), next)
				f.leak("app", v, at(20, 9, 0))
				f.alert("certificate", "app", cause.LeakedKey, at(20, 9, 0), time.Time{}, "")
				f.archive("app", at(21, 9, 0))
			},
			en:   "No certificate in use expired in November. One point is still open." + nothing,
			de:   "Im November ist kein verwendetes Zertifikat abgelaufen. Ein Punkt ist noch offen." + nichts,
			says: []string{"a certificate with this key is still valid"},
		},
		"a leaked key that is over": {
			do: func(f facts) {
				f.cert("app", "")
				v := f.issue("app", day(9, 1, 9), next)
				f.watch("m", "app", "app.example.test")
				f.look("m", v, next, at(30, 9, 0))
				f.leak("app", v, at(20, 9, 0))
				f.alert("certificate", "app", cause.LeakedKey, at(20, 9, 0), at(21, 9, 0), "")
			},
			en:    "No certificate in use expired in November." + nothing,
			de:    "Im November ist kein verwendetes Zertifikat abgelaufen." + nichts,
			says:  []string{"The private key of the certificate for app.example.test was reported as leaked on 20 November. No certificate with this key is valid any more."},
			sagt:  []string{"Der private Schlüssel des Zertifikats für app.example.test wurde am 20. November als bekannt geworden gemeldet. Kein Zertifikat mit diesem Schlüssel ist mehr gültig."},
			never: []string{"in order", "in Ordnung"},
		},
		"the report of a leak was withdrawn": {
			do: func(f facts) {
				f.cert("app", "")
				v := f.issue("app", day(9, 1, 9), next)
				f.watch("m", "app", "app.example.test")
				f.look("m", v, next, at(30, 9, 0))
				f.alert("certificate", "app", cause.LeakedKey, at(20, 9, 0), at(21, 9, 0), "")
			},
			en:    "Your certificates were in order in November. None was due for replacement." + nothing,
			de:    "Ihre Zertifikate waren im November in Ordnung. Keines musste ersetzt werden." + nichts,
			never: []string{"leaked", "bekannt geworden"},
		},
		"a revoked certificate was in use": {
			do: func(f facts) {
				f.cert("app", "")
				v := f.issue("app", day(9, 1, 9), next)
				f.watch("m", "app", "app.example.test")
				f.look("m", v, next, at(30, 9, 0))
				f.alert("certificate", "app", cause.RevokedInUse, at(20, 9, 0), at(21, 9, 0), "")
			},
			en:   "No certificate in use expired in November." + nothing,
			de:   "Im November ist kein verwendetes Zertifikat abgelaufen." + nichts,
			says: []string{"For app.example.test, we noticed a revoked certificate still in use on 20 November. This is over."},
			sagt: []string{"Bei app.example.test war am 20. November noch ein widerrufenes Zertifikat in Verwendung. Das ist vorbei."},
		},

		// ---- what readers call a service
		"another report named the service": {
			do: func(f facts) {
				f.cert("app", "")
				a, b := f.issue("app", day(9, 1, 9), old), f.issue("app", at(10, 4, 0), next)
				f.watch("m", "app", "app.example.test")
				f.look("m", a, old, at(9, 7, 0), at(10, 4, 0))
				f.look("m", b, next, at(10, 5, 0), at(30, 9, 0))
				f.exec(`INSERT INTO customer_reports(id,revision,customer,spec,created_ms) VALUES('crp_2',1,'Rival Ltd','{}',0)`)
				f.exec(`INSERT INTO customer_report_labels(report_id,certificate_id,service,language,label) VALUES('crp_2','app','app.example.test','en','the merger portal'),('crp_2','app','app.example.test','de','das Fusionsportal')`)
			},
			en:    "app.example.test showed an expired certificate for three hours in November. It is repaired." + nothing,
			de:    "app.example.test zeigte im November drei Stunden lang ein abgelaufenes Zertifikat. Das ist behoben." + nichts,
			never: []string{"merger", "Fusionsportal"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := facts{newFixture(t), map[string]string{}}
			f.consumer("dev", "")
			f.did("test", "x", day(9, 1, 8), nil) // The records begin here.
			tc.do(f)
			if f.clk.Set(day(12, 1, 7)); !tc.now.IsZero() {
				f.clk.Set(tc.now)
			}
			if tc.period == "" {
				tc.period = "2026-11"
			}
			for language, want := range map[string]struct {
				head string
				says []string
			}{"en": {tc.en, tc.says}, "de": {tc.de, tc.sagt}} {
				d := f.definition(ScopeAll)
				d.Language = language
				if tc.change != nil {
					tc.change(&d)
				}
				r := f.build(d, tc.period)
				head, page, table := plain(t, r)
				if head != want.head {
					t.Errorf("%s\n got: %s\nwant: %s", language, head, want.head)
				}
				for _, s := range want.says {
					if !strings.Contains(page, s) {
						t.Errorf("%s misses %q in\n%s", language, s, page)
					}
				}
				for _, s := range tc.never {
					if strings.Contains(page+table, s) {
						t.Errorf("%s says %q:\n%s\n%s", language, s, page, table)
					}
				}
				if tc.check != nil && language == "en" {
					tc.check(t, r, table)
				}
			}
		})
	}
}

// The last of all places decides since when a valid one is seen, whatever the
// order in which they are found.
func TestTheLastPlaceDecidesSinceWhen(t *testing.T) {
	t.Parallel()
	seen := map[string]time.Time{"app": at(25, 3, 0), "api": at(12, 3, 0), "vpn": at(14, 3, 0)}
	for _, order := range [][]string{{"app", "api", "vpn"}, {"app", "vpn", "api"}, {"api", "app", "vpn"}, {"api", "vpn", "app"}, {"vpn", "app", "api"}, {"vpn", "api", "app"}} {
		t.Run(strings.Join(order, " "), func(t *testing.T) {
			f := facts{newFixture(t), map[string]string{}}
			f.did("test", "x", day(9, 1, 8), nil)
			f.cert("app", "")
			f.exec(`UPDATE certificates SET names='["app.example.test","api.example.test","vpn.example.test"]'`)
			a := f.issue("app", day(9, 1, 9), at(10, 2, 0))
			v := f.issue("app", at(8, 2, 0), at(10, 2, 0).AddDate(0, 3, 0))
			for i, name := range order {
				id := fmt.Sprint("m", i)
				f.watch(id, "app", name+".example.test")
				f.look(id, a, at(10, 2, 0), at(7, 3, 0))
				f.look(id, v, at(10, 2, 0).AddDate(0, 3, 0), seen[name])
			}
			f.clk.Set(day(12, 1, 7))
			for language, want := range map[string]string{"en": "We have seen a valid one there since 25 November.", "de": "Ein gültiges sehen wir dort seit 25. November."} {
				d := f.definition(ScopeAll)
				d.Language = language
				if head, _, _ := plain(t, f.build(d, "2026-11")); !strings.Contains(head, want) {
					t.Errorf("%s", head)
				}
			}
		})
	}
}
