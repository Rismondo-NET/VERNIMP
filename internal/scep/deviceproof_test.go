package scep

import (
	"bytes"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/intunedouble"
)

const pilotGroup = "00000000-0000-4000-8000-0000000000f1"

// markedProfile is the SCEP profile that the script makes in Intune.
func markedProfile(id, mark string) map[string]any {
	return map[string]any{"@odata.type": "#microsoft.graph.windows81SCEPCertificateProfile", "id": id, "displayName": "VERNIMP devices " + id, "version": 1,
		"lastModifiedDateTime": "2026-12-01T08:00:00Z", "certificateStore": "machine", "subjectNameFormat": "custom",
		"subjectNameFormatString": "CN=" + mark + "-{{AAD_Device_ID}}", "subjectAlternativeNameType": "none", "customSubjectAlternativeNames": []any{}}
}

func otherProfile(id, format string) map[string]any {
	p := markedProfile(id, "")
	p["displayName"], p["subjectNameFormatString"] = "Private name "+id, format
	return p
}

func changed(p map[string]any, key string, value any) map[string]any {
	out := map[string]any{}
	for k, v := range p {
		out[k] = v
	}
	out[key] = value
	return out
}

// unlisted is a world with a device identity profile without a list. nothing in
// Intune is there yet, but the app may read.
func unlisted(t *testing.T, daysAgo int, environment string) (*world, *intunedouble.Double, Profile) {
	t.Helper()
	w := newWorldAt(t, daysAgo, environment, nil)
	service := intunedouble.Start(t, w.clk)
	w.s.opts.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: w.clk, Test: service.Network()}
	p, _ := w.profile("Device sign-in", AuthIntune, func(in *ProfileInput) {
		in.Kind, in.Names = KindDeviceIdentity, Names{}
		in.Intune = &Intune{TenantID: intunedouble.Tenant, ClientID: intunedouble.Client}
	})
	if environment == store.EnvProduction {
		w.approveGrantFor(p.ID, 90)
		_, err := w.s.Grant(w.ctx, "admin", p.ID, 90)
		w.ok(err)
	}
	p = w.load(p)
	service.Register(p.IntuneCertificate.PEM)
	service.Configurations("")
	return w, service, p
}

func (w *world) load(p Profile) Profile {
	w.t.Helper()
	p, err := w.s.Profile(w.ctx, p.ID)
	w.ok(err)
	return p
}

// check reads the Intune profiles, as the button on the page does.
func (w *world) check(p Profile) DeviceEnrollment {
	w.t.Helper()
	_, err := w.s.CheckIntune(w.ctx, "admin", p.ID)
	w.ok(err)
	return *w.load(p).DeviceEnrollment
}

func (w *world) wantState(p Profile, state, lost string) {
	w.t.Helper()
	got := w.load(p).DeviceEnrollment
	if got == nil || got.State != state || got.Cause != lost || got.MarkLost != (lost != "") {
		w.t.Fatalf("enrollment = %+v, want %s, lost %q", got, state, lost)
	}
}

// proven takes a profile through the setup until devices can enroll.
func proven(t *testing.T, daysAgo int, environment string) (*world, *intunedouble.Double, Profile) {
	t.Helper()
	w, service, p := unlisted(t, daysAgo, environment)
	service.Configurations("", []any{markedProfile("own", w.mark(p))})
	w.check(p)
	w.wantState(p, proofAssign, "")
	service.Assign("own", pilotGroup)
	w.check(p)
	w.wantState(p, proofOn, "")
	return w, service, w.load(p)
}

// later sends a request that gets the answer to repeat it, and says why.
func (d *client) later() string {
	d.w.t.Helper()
	if status, body := d.w.post(d.profile.URL, d.message(wire.PKCSReq, d.csr(), wrapping{})); status != http.StatusServiceUnavailable {
		d.w.t.Fatalf("status = %d %s", status, body)
	}
	var cause string
	d.w.ok(d.w.s.db().QueryRowContext(d.w.ctx, "SELECT cause FROM scep_requests ORDER BY rowid DESC LIMIT 1").Scan(&cause))
	return cause
}

// The way through the setup: each step says the one thing that is missing.
func TestDevicesEnrollWithoutAList(t *testing.T) {
	t.Parallel()
	w, service, p := unlisted(t, 0, store.EnvLab)
	if !p.WithoutList || len(p.Names.CommonNames) != 0 || p.Status != "proof_needed" {
		t.Fatalf("a new profile: %+v, %s", p.Settings, p.Status)
	}
	w.wantState(p, proofUnread, "")
	mark := w.mark(p)
	if len(mark) != 26 || !markPattern.MatchString(mark) || len(mark+"-"+deviceOne) != 63 {
		t.Fatal("the mark has another form")
	}
	early := w.asking(p, service, 1, "early", identityRequest(deviceOne))
	if cause := early.later(); cause != causeDeviceID+":unproven" {
		t.Fatalf("before the setup: %s", cause)
	}
	w.wantState(p, proofMissing, "")
	other := changed(otherProfile("mail", "CN={{UserName}}@users.example.test"), "certificateStore", "user")
	service.Configurations("", []any{other}, []any{otherProfile("own-id", "CN={{AAD_Device_ID}}"), otherProfile("intune-id", "CN={{DeviceId}}")}, []any{markedProfile("own", mark)})
	w.check(p)
	w.wantState(p, proofAssign, "")
	service.Assign("own", pilotGroup)
	// Nobody has to press anything: the next device makes VERNIMP read again.
	w.clk.Advance(2 * time.Minute)
	d := w.asking(p, service, 2, "one", identityRequest(deviceThree))
	got := d.enroll()
	if got.status != wire.SUCCESS || got.cert.Subject.CommonName != deviceThree || strings.Contains(string(got.cert.Raw), mark) {
		t.Fatalf("answer = %+v", got)
	}
	w.wantState(p, proofOn, "")
	if w.load(p).Status != "active" {
		t.Fatal("the profile does not say that it works")
	}
	if w.count("SELECT count(*) FROM alerts WHERE condition=?", proofCondition) != 0 {
		t.Fatal("the setup raised an alert")
	}
	// The mark is in the profile's own row and nowhere else.
	w.ok(w.s.Sweep(w.ctx))
	rows, err := w.s.db().QueryContext(w.ctx, "SELECT name FROM sqlite_master WHERE type='table' AND name<>'scep_device_proofs'")
	w.ok(err)
	var tables []string
	for rows.Next() {
		var name string
		w.ok(rows.Scan(&name))
		tables = append(tables, name)
	}
	w.ok(errors.Join(rows.Err(), rows.Close()))
	for _, table := range tables {
		if n := w.holding(table, mark); n != 0 {
			t.Errorf("%s has the mark in %d rows", table, n)
		}
	}
	if text := store.JSONString(w.load(p)); strings.Contains(text, mark) {
		t.Error("the profile that everybody of the tenant may read has the mark")
	}
	history, err := w.s.Requests(w.ctx, p.ID)
	w.ok(err)
	if strings.Contains(store.JSONString(history), mark) || !slices.Contains(history[0].Names, deviceThree) {
		t.Errorf("history = %+v", history)
	}
}

// holding counts the rows of a table with a text in any column.
func (w *world) holding(table, text string) (n int) {
	w.t.Helper()
	rows, err := w.s.db().QueryContext(w.ctx, `SELECT * FROM "`+table+`"`)
	w.ok(err)
	defer rows.Close()
	columns, err := rows.Columns()
	w.ok(err)
	for rows.Next() {
		values := make([]sql.RawBytes, len(columns))
		to := make([]any, len(columns))
		for i := range values {
			to[i] = &values[i]
		}
		w.ok(rows.Scan(to...))
		if slices.ContainsFunc(values, func(v sql.RawBytes) bool { return bytes.Contains(v, []byte(text)) }) {
			n++
		}
	}
	w.ok(rows.Err())
	return n
}

// Every condition of the proof, each with a tenant that breaks only this one.
func TestWhatEndsTheProof(t *testing.T) {
	t.Parallel()
	const mark = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	const other = "BBBBBBBBBBBBBBBBBBBBBBBBBB"
	app := Intune{TenantID: intunedouble.Tenant, ClientID: intunedouble.Client}
	own := intune.CertificateProfile{ID: "own", Type: "#microsoft.graph.windows81SCEPCertificateProfile", Format: "custom", Custom: "CN=" + mark + "-{{AAD_Device_ID}}",
		Store: "machine", NoNames: true, Version: "1", Modified: "a"}
	with := func(p intune.CertificateProfile, change func(*intune.CertificateProfile)) intune.CertificateProfile {
		change(&p)
		return p
	}
	named := func(id, format string) intune.CertificateProfile {
		return with(own, func(p *intune.CertificateProfile) { p.ID, p.Custom = id, format })
	}
	bare := named("bare", "CN={{AAD_Device_ID}}")
	const start = int64(1_800_000_000_000)
	minute := time.Minute.Milliseconds()
	reading := func(at int64, assigned string, profiles ...intune.CertificateProfile) deviceReading {
		r := deviceReading{started: start + at*minute, app: app, complete: true}
		r.Profiles, r.Assignments = profiles, map[string]string{"own": assigned, "copy": assigned, "new": assigned}
		return r
	}
	partial := func(r deviceReading) deviceReading {
		r.complete, r.problem = false, proofFailed
		return r
	}
	setup := []deviceReading{reading(0, "", bare, own), reading(1, "group", bare, own)}
	after := func(more ...deviceReading) []deviceReading { return append(slices.Clone(setup), more...) }
	for _, c := range []struct {
		name         string
		readings     []deviceReading
		state, lost  string
		refusal      string
		minutesLater int64
	}{
		{"the ordinary way", setup, proofOn, "", "", 1},
		{"no reading", nil, proofUnread, "", "unproven", 0},
		{"six minutes later", setup, proofUnread, "", "stale", 7},
		{"an hour without a reading", setup, proofUnread, "", "stale", 60},
		{"not assigned", setup[:1], proofAssign, "", "unproven", 0},
		{"assigned before the first reading", setup[1:], proofNewMark, lostEarly, "lost", 1},
		{"none with the mark", []deviceReading{reading(0, "", bare)}, proofMissing, "", "unproven", 0},
		{"an open profile before anybody knows the mark", []deviceReading{reading(0, "", own, named("x", "CN={{DeviceName}}"))}, proofOpen, "", "unproven", 0},
		{"that profile corrected", []deviceReading{reading(0, "", own, named("x", "CN={{DeviceName}}")), reading(1, "", own), reading(2, "group", own)}, proofOn, "", "", 2},
		{"that profile corrected after the assignment", []deviceReading{reading(0, "", own, named("x", "CN={{DeviceName}}")), reading(1, "group", own)}, proofNewMark, lostEarly, "lost", 1},
		{"an open profile", after(reading(2, "group", bare, own, named("x", "CN={{DeviceName}}"))), proofOpen, proofOpen, "lost", 2},
		{"an open profile in half a list", after(partial(reading(2, "group", named("x", "CN={{SerialNumber}}")))), proofOpen, proofOpen, "lost", 2},
		{"an open profile that was corrected", after(reading(2, "group", bare, own, named("x", "CN={{DeviceName}}")), reading(3, "group", bare, own)), proofNewMark, proofOpen, "lost", 3},
		{"a profile of an unknown kind", after(reading(2, "group", bare, own, with(own, func(p *intune.CertificateProfile) {
			p.ID, p.Type, p.Custom = "x", "#microsoft.graph.newScepProfile", ""
		}))), proofOpen, proofOpen, "lost", 2},
		{"the mark of another VERNIMP profile", after(reading(2, "group", bare, own, named("x", "CN="+other+"-{{AAD_Device_ID}}"))), proofOn, "", "", 2},
		{"ordinary profiles whose names cannot have the mark", after(reading(2, "group", bare, own, named("x", "CN=PC-{{AAD_Device_ID}}"), named("y", "CN=wifi-client"))), proofOn, "", "", 2},
		{"that other profile takes the mark", after(reading(2, "group", bare, own, named("x", "CN="+other+"-{{AAD_Device_ID}}")), reading(3, "group", bare, own, named("x", own.Custom))), proofCopy, proofCopy, "lost", 3},
		{"another mark before the name of the device", after(reading(2, "group", bare, own, named("x", "CN="+other+"-{{DeviceName}}"))), proofOpen, proofOpen, "lost", 2},
		{"a copy", after(reading(2, "group", bare, own, named("copy", own.Custom))), proofCopy, proofCopy, "lost", 2},
		{"a replacement", after(reading(2, "group", bare, named("new", own.Custom))), proofNewMark, proofChanged, "lost", 2},
		{"a replacement in half a list", after(partial(reading(2, "group", named("new", own.Custom)))), proofNewMark, proofChanged, "lost", 2},
		{"deleted", after(reading(2, "group", bare)), proofNewMark, proofChanged, "lost", 2},
		{"not in half a list", after(partial(reading(2, "group", bare))), proofFailed, "", "unproven", 2},
		{"another version", after(reading(2, "group", bare, with(own, func(p *intune.CertificateProfile) { p.Version = "2" }))), proofNewMark, proofChanged, "lost", 2},
		{"another change time", after(reading(2, "group", bare, with(own, func(p *intune.CertificateProfile) { p.Modified = "b" }))), proofNewMark, proofChanged, "lost", 2},
		{"another app registration", after(func() deviceReading {
			r := reading(2, "group", bare, own)
			r.app.ClientID = "00000000-0000-4000-8000-0000000000dd"
			return r
		}()), proofNewMark, proofChanged, "lost", 2},
		{"other groups", after(reading(2, "group and others", bare, own)), proofConfirm, "", "unproven", 2},
		{"the same groups again", after(reading(2, "group and others", bare, own), reading(3, "group", bare, own)), proofConfirm, "", "unproven", 3},
		{"no group any more", after(reading(2, "", bare, own)), proofAssign, "", "unproven", 2},
		{"the mark with a suffix", after(reading(2, "group", bare, own, named("copy", own.Custom+"x"))), proofFormat, proofFormat, "lost", 2},
		{"the mark in lower case", after(reading(2, "group", bare, own, named("copy", strings.ToLower(own.Custom)))), proofFormat, proofFormat, "lost", 2},
		{"the mark before another variable", after(reading(2, "group", bare, own, named("copy", "CN="+mark+"-{{DeviceId}}"))), proofFormat, proofFormat, "lost", 2},
		{"the mark in a user certificate", []deviceReading{reading(0, "", with(own, func(p *intune.CertificateProfile) { p.Store = "user" }))}, proofFormat, "", "unproven", 0},
		{"the mark with alternative names", []deviceReading{reading(0, "", with(own, func(p *intune.CertificateProfile) { p.NoNames = false }))}, proofFormat, "", "unproven", 0},
		{"the mark on another platform", []deviceReading{reading(0, "", with(own, func(p *intune.CertificateProfile) { p.Type = "#microsoft.graph.macOSScepCertificateProfile" }))}, proofFormat, "", "unproven", 0},
		{"no version", []deviceReading{reading(0, "", own), reading(1, "group", with(own, func(p *intune.CertificateProfile) { p.Version = "" }))}, proofFailed, "", "unproven", 1},
		{"a failed reading", after(partial(reading(2, "group"))), proofFailed, "", "unproven", 2},
		{"a short outage without a change", after(partial(reading(2, "group")), reading(9, "group", bare, own)), proofOn, "", "", 9},
		{"an outage with a new profile", after(partial(reading(2, "group")), reading(9, "group", bare, own, named("y", "CN={{AzureADDeviceId}}"))), proofNewMark, lostGap, "lost", 9},
		{"an outage with a changed profile", after(partial(reading(2, "group")), reading(9, "group", with(bare, func(p *intune.CertificateProfile) { p.Version = "2" }), own)), proofNewMark, lostGap, "lost", 9},
		{"an outage with a deleted profile", after(partial(reading(2, "group")), reading(9, "group", own)), proofOn, "", "", 9},
		{"no reading for an hour, with a new profile", after(reading(61, "group", bare, own, named("y", "CN={{AzureADDeviceId}}"))), proofNewMark, lostGap, "lost", 61},
		{"a new profile without an outage", after(reading(4, "group", bare, own, named("y", "CN={{AzureADDeviceId}}"))), proofOn, "", "", 4},
		{"an older clean reading after a failed one", after(partial(reading(5, "group")), reading(3, "group", bare, own)), proofFailed, "", "unproven", 5},
		{"an older reading with an open profile", after(reading(5, "group", bare, own), reading(3, "group", named("x", "CN={{DeviceName}}"))), proofOpen, proofOpen, "lost", 5},
		{"the assignments of the marked one are not known", func() []deviceReading {
			r := partial(reading(0, "", own))
			r.Assignments = nil
			return []deviceReading{r, reading(1, "", own)}
		}(), proofNewMark, lostEarly, "lost", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := &deviceProof{mark: mark, problem: proofUnread}
			for _, r := range c.readings {
				d.take(r, true)
			}
			now := store.T(start + c.minutesLater*minute)
			if state, refusal := d.state(&app, now), d.refuses(&app, now); state != c.state || d.lost != c.lost || refusal != c.refusal {
				t.Errorf("state %s, lost %q, refusal %q, want %s, %q, %q", state, d.lost, refusal, c.state, c.lost, c.refusal)
			}
		})
	}
	d := &deviceProof{mark: mark}
	for _, r := range setup {
		d.take(r, true)
	}
	elsewhere := Intune{TenantID: "00000000-0000-4000-8000-0000000000cc", ClientID: app.ClientID}
	now := store.T(start + minute)
	if d.refuses(&elsewhere, now) != "unproven" || d.refuses(nil, now) != "unproven" || (*deviceProof)(nil).refuses(&app, now) != "unproven" || d.refuses(&app, store.T(start)) != "stale" {
		t.Error("the proof counts for another connection, for none, or before its reading")
	}
}

// Two profiles without a list in one Entra tenant, beside ordinary SCEP
// profiles. Each device's request counts only where its Intune profile belongs.
func TestTwoProfilesWithoutAListInOneTenant(t *testing.T) {
	t.Parallel()
	w, service, p := proven(t, 0, store.EnvLab)
	second, _ := w.profile("Printers sign-in", AuthIntune, func(in *ProfileInput) {
		in.Kind, in.Names = KindDeviceIdentity, Names{}
		in.Intune = &Intune{TenantID: intunedouble.Tenant, ClientID: intunedouble.Client}
	})
	second = w.load(second)
	service.Register(p.IntuneCertificate.PEM, second.IntuneCertificate.PEM)
	theirs := markedProfile("second", w.mark(second))
	service.Configurations("", []any{markedProfile("own", w.mark(p)), theirs, otherProfile("wifi", "CN=wifi-client"), otherProfile("names", "CN=PC-{{AAD_Device_ID}}")})
	w.check(second)
	w.wantState(second, proofAssign, "")
	service.Assign("second", pilotGroup)
	w.check(second)
	w.check(p)
	w.wantState(second, proofOn, "")
	w.wantState(p, proofOn, "")
	for i, own := range []Profile{p, second} {
		d := w.asking(own, service, 2*i+1, "own"+own.ID, identityRequest(deviceOne))
		if got := d.enroll(); got.status != wire.SUCCESS || got.cert.Subject.CommonName != deviceOne {
			t.Fatalf("%s: %+v", own.Name, got)
		}
		other := []Profile{second, p}[i]
		e := w.asking(own, service, 2*i+2, "other"+own.ID, only(w.mark(other)+"-"+deviceTwo))
		e.wantRefusal(e.enroll(), wire.BadRequest, causeDeviceID+":mark")
	}
	// An ordinary profile that takes the name from the device ends both.
	service.Configurations("", []any{markedProfile("own", w.mark(p)), theirs, otherProfile("wide", "CN={{DeviceName}}")})
	w.check(second)
	w.check(p)
	w.wantState(second, proofOpen, proofOpen)
	w.wantState(p, proofOpen, proofOpen)
}

// What was issued is handed out again to the same request. Nothing new is
// signed, whatever happened to the mark or the proof.
// Each condition of the decision counts alone, also where a reading never
// leaves only that one open.
func TestEachConditionOfTheProofCounts(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	app := Intune{TenantID: "tenant", ClientID: "client"}
	for name, tt := range map[string]struct {
		change func(*deviceProof)
		want   string
	}{
		"all proven":         {func(*deviceProof) {}, ""},
		"never clean before": {func(d *deviceProof) { d.covered = false }, "unproven"},
		"no Intune profile":  {func(d *deviceProof) { d.pinned = nil }, "unproven"},
		"another app":        {func(d *deviceProof) { d.pinned.Client = "other" }, "unproven"},
		"another tenant":     {func(d *deviceProof) { d.pinned.Tenant = "other" }, "unproven"},
		"a finding":          {func(d *deviceProof) { d.problem = proofAssign }, "unproven"},
		"a lost mark":        {func(d *deviceProof) { d.lost = lostGap }, "lost"},
		"just too old":       {func(d *deviceProof) { d.read -= proofLife.Milliseconds() + 1 }, "stale"},
		"from the future":    {func(d *deviceProof) { d.read++ }, "stale"},
	} {
		d := &deviceProof{covered: true, exposed: true, read: store.Ms(now), pinned: &pinnedProfile{Tenant: app.TenantID, Client: app.ClientID}}
		if tt.change(d); d.refuses(&app, now) != tt.want {
			t.Errorf("%s: %q, want %q", name, d.refuses(&app, now), tt.want)
		}
	}
	if (&deviceProof{covered: true}).refuses(nil, now) == "" || (*deviceProof)(nil).refuses(&app, now) == "" {
		t.Error("a profile without an app or a proof may issue")
	}
}

func TestAfterTheProofIsLost(t *testing.T) {
	t.Parallel()
	w, service, p := proven(t, 0, store.EnvLab)
	d := w.asking(p, service, 1, "issued", identityRequest(deviceOne))
	first := d.enroll()
	if first.status != wire.SUCCESS {
		t.Fatalf("answer = %+v", first)
	}
	service.Configurations("", []any{markedProfile("own", w.mark(p)), otherProfile("wide", "CN={{DeviceName}}")})
	w.clk.Advance(6 * time.Minute)
	e := w.asking(p, service, 2, "next", identityRequest(deviceTwo))
	e.wantLost(service)
	w.wantState(p, proofOpen, proofOpen)
	if got := w.load(p).DeviceEnrollment; got.IntuneProfile != "Private name wide" || got.Detail == "" {
		t.Fatalf("the page does not name the profile: %+v", got)
	}
	if w.count("SELECT count(*) FROM alerts WHERE condition=? AND state='open' AND message NOT LIKE '%Private name%'", proofCondition) != 1 {
		t.Fatal("not one alert without the name of the Intune profile")
	}
	again := func(when string) {
		t.Helper()
		if got := d.enroll(); got.status != wire.SUCCESS || !got.cert.Equal(first.cert) {
			t.Fatalf("repeated %s: %+v", when, got)
		}
		if got := d.send(d.message(wire.CertPoll, []byte{0x30, 0x00}, wrapping{})); got.status != wire.SUCCESS || !got.cert.Equal(first.cert) {
			t.Fatalf("poll %s: %+v", when, got)
		}
		if n := w.count("SELECT count(*) FROM versions"); n != 1 {
			t.Fatalf("%d certificates %s", n, when)
		}
	}
	again("after the loss")
	// The repaired tenant alone does not bring the old mark back.
	old := w.mark(p)
	service.Configurations("", []any{markedProfile("own", old)})
	w.check(p)
	w.wantState(p, proofNewMark, proofOpen)
	f := w.asking(p, service, 3, "repaired", identityRequest(deviceTwo))
	f.wantRefusal(f.enroll(), wire.BadRequest, causeDeviceID+":lost")
	_, err := w.s.NewDeviceMark(w.ctx, "admin", p.ID)
	w.ok(err)
	if w.mark(p) == old {
		t.Fatal("the mark is the old one")
	}
	w.wantState(p, proofMissing, "") // the Intune profile still has the old mark
	again("after the new mark")
	if w.count("SELECT count(*) FROM audit_log WHERE action='scep.device_mark_replaced' AND actor='admin'") != 1 {
		t.Fatal("the audit log does not name who made the mark")
	}
	// The old mark counts nowhere, and the Intune profile gets the new one.
	g := w.asking(p, service, 4, "old mark", only(old+"-"+deviceTwo))
	g.wantRefusal(g.enroll(), wire.BadRequest, causeDeviceID+":mark")
	next := changed(markedProfile("own", w.mark(p)), "version", 2)
	service.Configurations("", []any{next})
	w.check(p)
	w.wantState(p, proofOn, "")
	h := w.asking(p, service, 5, "new mark", identityRequest(deviceTwo))
	if got := h.enroll(); got.status != wire.SUCCESS {
		t.Fatalf("with the new mark: %+v", got)
	}
	if w.count("SELECT count(*) FROM alerts WHERE condition=? AND state='open'", proofCondition) != 0 {
		t.Fatal("the alert stays open")
	}
}

// wantLost sends a request that has to be refused because the mark is lost.
func (d *client) wantLost(service *intunedouble.Double) {
	d.w.t.Helper()
	d.wantRefusal(d.enroll(), wire.BadRequest, causeDeviceID+":lost")
}

// The transaction that signs decides anew: what Intune is asked in the
// meantime does not count.
func TestTheProofIsLostWhileIntuneIsAsked(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		change func(*world, Profile)
		cause  string
		status int
	}{
		"a finding": {func(w *world, p Profile) {
			_, err := w.s.db().ExecContext(w.ctx, "UPDATE scep_device_proofs SET lost='open',problem='open' WHERE profile_id=?", p.ID)
			w.ok(err)
		}, "lost", http.StatusOK},
		"a new mark": {func(w *world, p Profile) {
			w.ok(w.s.ca.DB.Tx(w.ctx, func(tx *sql.Tx) error { _, err := freshMark(w.ctx, tx, p.ID); return err }))
		}, "mark", http.StatusOK},
		"a failed reading": {func(w *world, p Profile) {
			_, err := w.s.db().ExecContext(w.ctx, "UPDATE scep_device_proofs SET problem='failed' WHERE profile_id=?", p.ID)
			w.ok(err)
		}, "unproven", http.StatusServiceUnavailable},
		"too much time": {func(w *world, p Profile) { w.clk.Advance(6 * time.Minute) }, "stale", http.StatusServiceUnavailable},
		"a list": {func(w *world, p Profile) {
			in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
			in.WithoutList, in.Names.CommonNames = false, []string{deviceTwo}
			_, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
			w.ok(err)
		}, "changed", http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, service, p := proven(t, 0, store.EnvLab)
			status := w.whileIntuneIsAsked(p, service, func() { c.change(w, p) })
			if status != c.status || w.count("SELECT count(*) FROM versions") != 0 || w.count("SELECT count(*) FROM scep_requests WHERE cause=?", causeDeviceID+":"+c.cause) != 1 {
				t.Fatalf("status %d, %d certificates, or the history does not say %s", status, w.count("SELECT count(*) FROM versions"), c.cause)
			}
		})
	}
}

// whileIntuneIsAsked changes something while Intune holds the request of
// deviceOne, and returns the HTTP status that the device gets.
func (w *world) whileIntuneIsAsked(p Profile, service *intunedouble.Double, change func()) int {
	w.t.Helper()
	d := w.asking(p, service, 1, "slow", identityRequest(deviceOne))
	release := service.Hold()
	defer release()
	raw := d.message(wire.PKCSReq, d.csr(), wrapping{})
	status := make(chan int, 1)
	go func() {
		resp, err := w.http.Client().Post(p.URL+"?operation=PKIOperation", pkiType, bytes.NewReader(raw))
		if err != nil {
			status <- 0
			return
		}
		resp.Body.Close()
		status <- resp.StatusCode
	}()
	service.Arrived()
	change()
	release()
	return <-status
}

func TestTheCAOrTheGrantChangesWhileIntuneIsAsked(t *testing.T) {
	t.Parallel()
	servers := func(w *world, p Profile) {
		policy, err := w.s.ca.LeafPolicy(w.ctx, w.s.db(), p.CAID)
		w.ok(err)
		policy.EKUTemplate = "tls_server"
		w.ok(store.SetIssuingCAPolicy(w.ctx, w.s.db(), p.CAID, store.JSONString(policy), "admin", w.clk.Now()))
	}
	for name, c := range map[string]struct {
		environment string
		change      func(*world, Profile)
		cause       string // empty: the certificate is issued
	}{
		"the CA policy":     {store.EnvLab, servers, causeDeviceID + ":ca"},
		"the grant revoked": {store.EnvProduction, func(w *world, p Profile) { w.ok(w.s.RevokeGrant(w.ctx, "admin", p.ID)) }, causeGrant},
		"the grant expired": {store.EnvProduction, func(w *world, p Profile) {
			_, err := w.s.db().ExecContext(w.ctx, "UPDATE approvals SET expires_ms=? WHERE id=?", store.Ms(w.clk.Now()), p.GrantID)
			w.ok(err)
		}, causeGrant},
		"the grant replaced": {store.EnvProduction, func(w *world, p Profile) {
			w.approveGrantFor(p.ID, 90)
			_, err := w.s.Grant(w.ctx, "admin", p.ID, 90)
			w.ok(err)
		}, ""},
	} {
		for kind, start := range map[string]func(*testing.T) (*world, *intunedouble.Double, Profile){
			"without a list": func(t *testing.T) (*world, *intunedouble.Double, Profile) { return proven(t, 0, c.environment) },
			"with a list":    func(t *testing.T) (*world, *intunedouble.Double, Profile) { return devices(t, 0, c.environment, nil) },
		} {
			t.Run(name+", "+kind, func(t *testing.T) {
				t.Parallel()
				w, service, p := start(t)
				before := w.count("SELECT count(*) FROM versions")
				if status := w.whileIntuneIsAsked(p, service, func() { c.change(w, p) }); status != http.StatusOK {
					t.Fatalf("status = %d", status)
				}
				signed := w.count("SELECT count(*) FROM versions") - before
				if c.cause == "" {
					// The certificate counts against the grant that is active when it is signed.
					if signed != 1 || w.count("SELECT count(*) FROM audit_log WHERE detail LIKE '%'||?||'%' AND object_id=?", w.load(p).GrantID, p.ID) == 0 {
						t.Fatalf("%d certificates under the new grant", signed)
					}
					return
				}
				if signed != 0 || w.count("SELECT count(*) FROM scep_requests WHERE cause=?", c.cause) != 1 {
					t.Fatalf("%d certificates, or the history does not say why", signed)
				}
			})
		}
	}
}

// A profile that is turned off meanwhile answers like one that does not exist.
func TestTheProfileIsTurnedOffWhileIntuneIsAsked(t *testing.T) {
	t.Parallel()
	w, service, p := proven(t, 0, store.EnvLab)
	off := false
	status := w.whileIntuneIsAsked(p, service, func() {
		_, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings, Enabled: &off})
		w.ok(err)
	})
	if status != http.StatusNotFound || w.count("SELECT count(*) FROM versions") != 0 {
		t.Fatalf("status = %d, %d certificates", status, w.count("SELECT count(*) FROM versions"))
	}
}

// A renewal needs the proof like a first enrollment.
func TestARenewalWithoutAListNeedsTheProof(t *testing.T) {
	t.Parallel()
	w, service, p := proven(t, 26, store.EnvLab)
	d := w.asking(p, service, 1, "first", identityRequest(deviceOne))
	first := d.enroll()
	if first.status != wire.SUCCESS {
		t.Fatalf("answer = %+v", first)
	}
	w.clk.Advance(25 * 24 * time.Hour)
	d.renewal(first.cert, 2)
	d.id, d.challenge = "renewal", "second"
	service.Issue("second", w.mark(p)+"-"+deviceOne)
	send := func() answer { return d.send(d.message(wire.RenewalReq, d.csr(), wrapping{})) }
	second := send()
	if second.status != wire.SUCCESS || second.cert.Equal(first.cert) || second.cert.Subject.CommonName != deviceOne {
		t.Fatalf("renewal = %+v", second)
	}
	service.Configurations("", []any{markedProfile("own", w.mark(p)), otherProfile("wide", "CN={{DeviceName}}")})
	w.clk.Advance(6 * time.Minute)
	d.renewal(second.cert, 3)
	d.id, d.challenge = "renewal-2", "third"
	service.Issue("third", w.mark(p)+"-"+deviceOne)
	d.wantRefusal(send(), wire.BadRequest, causeDeviceID+":lost")
}

// The assignments are part of the proof. Another person has to say yes to a change.
func TestChangedAssignmentsNeedAYes(t *testing.T) {
	t.Parallel()
	w, service, p := proven(t, 0, store.EnvLab)
	service.Assign("own", pilotGroup, "00000000-0000-4000-8000-0000000000f2")
	w.check(p)
	w.wantState(p, proofConfirm, "")
	w.clk.Advance(2 * time.Minute)
	d := w.asking(p, service, 1, "waits", identityRequest(deviceOne))
	if cause := d.later(); cause != causeDeviceID+":unproven" {
		t.Fatalf("cause = %s", cause)
	}
	got, err := w.s.ConfirmDeviceAssignments(w.ctx, "admin", p.ID, w.asked(p))
	w.ok(err)
	if got.DeviceEnrollment.State != proofOn || w.count("SELECT count(*) FROM audit_log WHERE action='scep.device_assignments_confirmed' AND actor='admin'") != 1 {
		t.Fatalf("enrollment = %+v", got.DeviceEnrollment)
	}
	if got := d.enroll(); got.status != wire.SUCCESS {
		t.Fatalf("the same request afterwards: %+v", got)
	}
	listed, _ := w.profile("Listed", AuthIntune, func(in *ProfileInput) {
		in.Kind, in.Names = KindDeviceIdentity, Names{CommonNames: []string{deviceOne}}
	})
	if _, err := w.s.ConfirmDeviceAssignments(w.ctx, "admin", listed.ID, "any"); !errors.Is(err, ErrConflict) {
		t.Fatalf("a profile with a list: %v", err)
	}
	printer, _ := w.profile("Printers", AuthOneTime, nil)
	if _, err := w.s.NewDeviceMark(w.ctx, "admin", printer.ID); !errors.Is(err, ErrInput) {
		t.Fatalf("a profile without a mark: %v", err)
	}
}

// A reading that fails stops the issuing and raises one alert once it lasts. It
// goes on by itself.
func TestAnOutageOfTheReading(t *testing.T) {
	t.Parallel()
	w, service, p := proven(t, 0, store.EnvLab)
	service.Fail("assignments", http.StatusServiceUnavailable)
	alerts := func() int {
		return w.count("SELECT count(*) FROM alerts WHERE condition=? AND state='open'", proofCondition)
	}
	w.clk.Advance(5 * time.Minute)
	w.ok(w.s.Sweep(w.ctx))
	w.wantState(p, proofFailed, "")
	if alerts() != 0 {
		t.Fatal("one failed reading raises an alert")
	}
	d := w.asking(p, service, 1, "waits", identityRequest(deviceOne))
	before := service.Calls("deviceConfigurations")
	if cause := d.later(); cause != causeDeviceID+":unproven" || service.Calls("deviceConfigurations") != before || service.Calls("validateRequest") != 0 {
		t.Fatalf("cause %s, %d readings within a minute", cause, service.Calls("deviceConfigurations")-before)
	}
	for range 2 {
		w.clk.Advance(5 * time.Minute)
		w.ok(w.s.Sweep(w.ctx))
	}
	if alerts() != 1 {
		t.Fatalf("%d alerts after ten minutes", alerts())
	}
	service.Fail("assignments", 0)
	w.clk.Advance(5 * time.Minute)
	w.ok(w.s.Sweep(w.ctx))
	w.wantState(p, proofOn, "")
	if alerts() != 0 {
		t.Fatal("the alert stays open")
	}
	if got := d.enroll(); got.status != wire.SUCCESS {
		t.Fatalf("the same request afterwards: %+v", got)
	}
}

// The switch from a list to none makes a new mark and ends the grant. An empty
// list alone switches nothing.
func TestTheSwitchBetweenAListAndNone(t *testing.T) {
	t.Parallel()
	w, service, p := devices(t, 0, store.EnvProduction, nil)
	old := w.mark(p)
	save := func(change func(*ProfileInput)) (Profile, error) {
		now := w.load(p)
		in := ProfileInput{Name: now.Name, CAID: now.CAID, Settings: now.Settings}
		change(&in)
		got, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
		return got, err
	}
	if _, err := save(func(in *ProfileInput) { in.Names.CommonNames = nil }); !errors.Is(err, ErrInput) || !strings.Contains(err.Error(), "withoutList") {
		t.Fatalf("an emptied list: %v", err)
	}
	got, err := save(func(in *ProfileInput) { in.WithoutList, in.Names.CommonNames = true, nil })
	w.ok(err)
	if !got.WithoutList || w.mark(p) == old || got.GrantState == "active" {
		t.Fatalf("after the switch: %+v, grant %s", got.Settings, got.GrantState)
	}
	d := w.asking(p, service, 1, "old mark", only(old+"-"+deviceOne))
	d.wantRefusal(d.enroll(), wire.BadRequest, causeGrant)
	mark := w.mark(p)
	// A client that does not know the setting leaves it out, and it stays.
	got, err = save(func(in *ProfileInput) { in.WithoutList = false })
	w.ok(err)
	if !got.WithoutList || w.mark(p) != mark {
		t.Fatal("a left out setting changed something")
	}
	got, err = save(func(in *ProfileInput) { in.WithoutList, in.Names.CommonNames = false, []string{deviceOne} })
	w.ok(err)
	if got.WithoutList || got.DeviceEnrollment != nil || w.mark(p) != mark {
		t.Fatalf("back to a list: %+v", got)
	}
	if _, _, err := w.s.CreateProfile(w.ctx, "admin", ProfileInput{Name: "Other", CAID: w.ca, Settings: Settings{Authorization: AuthOneTime, WithoutList: true, Names: Names{DNS: []string{"*.example.test"}}}}); !errors.Is(err, ErrInput) {
		t.Fatalf("an ordinary profile without a list: %v", err)
	}
}

// With a list the profile needs no reading, and a restore or a tenant with
// other profiles changes nothing for it.
func TestAListNeedsNoReading(t *testing.T) {
	t.Parallel()
	w, service, p := devices(t, 0, store.EnvLab, nil)
	w.ok(w.s.ca.DB.Tx(w.ctx, func(tx *sql.Tx) error { return store.LoseDeviceProofs(w.ctx, tx) }))
	d := w.asking(p, service, 1, "listed", identityRequest(deviceOne))
	if got := d.enroll(); got.status != wire.SUCCESS {
		t.Fatalf("answer = %+v", got)
	}
	w.ok(w.s.Sweep(w.ctx))
	if service.Calls("deviceConfigurations") != 0 || w.load(p).DeviceEnrollment != nil {
		t.Fatal("a profile with a list reads the Intune profiles")
	}
	if _, err := w.s.NewDeviceMark(w.ctx, "admin", p.ID); err != nil || service.Calls("deviceConfigurations") != 0 {
		t.Fatalf("a new mark for a list: %v", err)
	}
	e := w.asking(p, service, 2, "after", identityRequest(deviceTwo))
	if got := e.enroll(); got.status != wire.SUCCESS {
		t.Fatalf("with the new mark: %+v", got)
	}
}

// After a restore the proof is lost, also for a mark that no device knew yet.
func TestARestoreLosesTheProof(t *testing.T) {
	t.Parallel()
	w, service, p := proven(t, 0, store.EnvLab)
	w.ok(w.s.ca.DB.Tx(w.ctx, func(tx *sql.Tx) error { return store.LoseDeviceProofs(w.ctx, tx) }))
	w.check(p)
	w.wantState(p, proofNewMark, lostRestored)
	d := w.asking(p, service, 1, "restored", identityRequest(deviceOne))
	d.wantLost(service)
	_, err := w.s.NewDeviceMark(w.ctx, "admin", p.ID)
	w.ok(err)
	service.Configurations("", []any{changed(markedProfile("own", w.mark(p)), "version", 2)})
	w.check(p)
	w.wantState(p, proofOn, "")
}

// Many devices at once lead to one reading.
func TestOneReadingForManyDevices(t *testing.T) {
	t.Parallel()
	w, service, p := proven(t, 0, store.EnvLab)
	w.clk.Advance(6 * time.Minute)
	before := service.Calls("deviceConfigurations")
	done := make(chan error, 6)
	for range 6 {
		go func() { done <- w.s.proveDevices(w.ctx, p.ID, proofLife, proofRetry, proofWait) }()
	}
	for range 6 {
		w.ok(<-done)
	}
	if n := service.Calls("deviceConfigurations") - before; n != 1 {
		t.Fatalf("%d readings", n)
	}
}
