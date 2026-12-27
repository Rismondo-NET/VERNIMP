package scep

import (
	"encoding/asn1"
	"fmt"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/intunedouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// What was issued may be fetched again by the device that asked for it, with
// the same request, a poll or GetCert. Nothing new is signed after the list,
// the mark or the proof changed.
func TestAnIssuedDeviceCertificateMayBeFetchedAgain(t *testing.T) {
	t.Parallel()
	list := func(t *testing.T) (*world, *intunedouble.Double, Profile) { return devices(t, 0, store.EnvLab, nil) }
	none := func(t *testing.T) (*world, *intunedouble.Double, Profile) { return proven(t, 0, store.EnvLab) }
	mark := func(w *world, _ *intunedouble.Double, p Profile) {
		_, err := w.s.NewDeviceMark(w.ctx, "admin", p.ID)
		w.ok(err)
	}
	for name, c := range map[string]struct {
		start  func(*testing.T) (*world, *intunedouble.Double, Profile)
		change func(*world, *intunedouble.Double, Profile)
		cause  string
	}{
		"off the list": {list, func(w *world, _ *intunedouble.Double, p Profile) {
			in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
			in.Names.CommonNames = []string{deviceThree}
			_, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
			w.ok(err)
		}, "not_listed"},
		"new mark with a list":    {list, mark, "mark"},
		"new mark without a list": {none, mark, "mark"},
		"lost proof": {none, func(w *world, service *intunedouble.Double, p Profile) {
			service.Configurations("", []any{markedProfile("own", w.mark(p)), otherProfile("wide", "CN={{DeviceName}}")})
			w.check(p)
			w.wantState(p, proofOpen, proofOpen)
		}, "lost"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, service, p := c.start(t)
			d := w.asking(p, service, 1, "first", identityRequest(deviceOne))
			old := only(w.mark(p) + "-" + deviceOne)
			first := d.enroll()
			if first.status != wire.SUCCESS {
				t.Fatalf("answer = %+v", first)
			}
			c.change(w, service, p)
			lookup, err := asn1.Marshal(struct {
				Issuer asn1.RawValue
				Serial *big.Int
			}{asn1.RawValue{FullBytes: first.cert.RawIssuer}, first.cert.SerialNumber})
			w.ok(err)
			for how, got := range map[string]answer{"the same request": d.enroll(), "a poll": d.poll(), "GetCert": d.send(d.message(wire.GetCert, lookup, wrapping{}))} {
				if got.cert == nil || !got.cert.Equal(first.cert) {
					t.Errorf("%s = %+v", how, got)
				}
			}
			e := w.asking(p, service, 2, "second", old)
			e.wantRefusal(e.enroll(), wire.BadRequest, causeDeviceID+":"+c.cause)
			if n := w.count("SELECT count(*) FROM versions"); n != 1 {
				t.Fatalf("%d certificates", n)
			}
		})
	}
}

// restored brings a backup of this world to another place and starts there,
// after an administrator reviewed the restore.
func (w *world) restored(rollback bool) *world {
	w.t.Helper()
	dir := w.t.TempDir()
	key := filepath.Join(dir, "kek")
	w.ok(os.WriteFile(key, w.kek, 0o600))
	var from string
	w.ok(w.s.db().QueryRowContext(w.ctx, "SELECT file FROM pragma_database_list WHERE name='main'").Scan(&from))
	// What the server does at its first start.
	w.ok(w.s.ca.Keys.CheckKEK(w.ctx, w.s.ca.DB))
	w.ok(store.CreateInstance(w.ctx, w.s.db(), store.NewID("inst"), w.clk.Now()))
	head, err := w.s.ca.Audit.Head(w.ctx)
	w.ok(err)
	w.ok(os.WriteFile(from+".audit-anchor", fmt.Appendf(nil, "%d %s %d\n", head.Seq, head.Hash, w.clk.Now().Unix()), 0o600))
	made, err := backup.Create(w.ctx, backup.CreateOptions{Database: from, KEKFile: key, Clock: w.clk, Out: dir, ServerVersion: "test"})
	w.ok(err)
	opt := backup.RestoreOptions{Database: filepath.Join(dir, "restored.db"), KEKFile: key, From: filepath.Join(dir, made.Name), Clock: w.clk}
	if rollback {
		instance, _, err := store.GetInstance(w.ctx, w.s.db())
		w.ok(err)
		_, err = backup.RestoreUpdate(w.ctx, opt, instance, "test")
		w.ok(err)
	} else {
		_, err = backup.Restore(w.ctx, opt)
		w.ok(err)
	}
	db, err := store.Open(w.ctx, opt.Database)
	w.ok(err)
	w.t.Cleanup(func() { _ = db.Close() })
	v, err := vault.Load(key, 1)
	w.ok(err)
	aud := audit.New(db, w.clk)
	ca := &issuingca.Authority{DB: db, Keys: &keystore.Keystore{Vault: v, Clock: w.clk}, Clock: w.clk, Audit: aud,
		Approvals: &approval.Service{DB: db, Clock: w.clk, Audit: aud}, PublicationOrigin: w.s.ca.PublicationOrigin}
	s, err := New(ca, w.s.opts)
	w.ok(err)
	w.http.Config.Handler = s
	return &world{t: w.t, ctx: w.ctx, clk: w.clk, s: s, http: w.http, ca: w.ca, kek: w.kek}
}

// A real backup, restored, opened and asked by devices.
func TestADeviceIdentityProfileAfterARestore(t *testing.T) {
	t.Parallel()
	for name, rollback := range map[string]bool{"restore": false, "rollback of an update": true} {
		t.Run(name+" with a list", func(t *testing.T) {
			t.Parallel()
			w, service, p := devices(t, 0, store.EnvLab, nil)
			w = w.restored(rollback)
			if !rollback {
				held := w.asking(p, service, 3, "held", identityRequest(deviceOne))
				if status, _ := w.post(p.URL, held.message(wire.PKCSReq, held.csr(), wrapping{})); status/100 == 2 {
					t.Fatalf("before the review of the restore: %d", status)
				}
				w.reviewed()
			}
			d := w.asking(p, service, 1, "listed", identityRequest(deviceOne))
			if got := d.enroll(); got.status != wire.SUCCESS {
				t.Fatalf("a listed device: %+v", got)
			}
			e := w.asking(p, service, 2, "unlisted", identityRequest(deviceThree))
			e.wantRefusal(e.enroll(), wire.BadRequest, causeDeviceID+":not_listed")
		})
		t.Run(name+" without a list", func(t *testing.T) {
			t.Parallel()
			w, service, p := proven(t, 0, store.EnvLab)
			w = w.restored(rollback)
			if !rollback {
				w.reviewed()
			}
			before := w.count("SELECT count(*) FROM versions")
			d := w.asking(p, service, 1, "restored", identityRequest(deviceOne))
			d.wantLost(service)
			w.clk.Advance(6 * time.Minute)
			w.check(p)
			w.wantState(p, proofNewMark, lostRestored)
			e := w.asking(p, service, 2, "later", identityRequest(deviceOne))
			e.wantLost(service)
			if n := w.count("SELECT count(*) FROM versions"); n != before {
				t.Fatalf("%d certificates before the new mark", n-before)
			}
			_, err := w.s.NewDeviceMark(w.ctx, "admin", p.ID)
			w.ok(err)
			service.Configurations("", []any{changed(markedProfile("own", w.mark(p)), "version", 2)})
			w.check(p)
			w.wantState(p, proofOn, "")
			f := w.asking(p, service, 3, "new mark", identityRequest(deviceOne))
			if got := f.enroll(); got.status != wire.SUCCESS {
				t.Fatalf("with the new mark: %+v", got)
			}
		})
	}
}

// reviewed ends the hold of a restore, as the acknowledgement does.
func (w *world) reviewed() {
	w.t.Helper()
	held, err := backup.Quarantined(w.ctx, w.s.db())
	w.ok(err)
	if !held {
		w.t.Fatal("a restore holds nothing")
	}
	w.ok(backup.Acknowledge(w.ctx, w.s.ca.DB, w.s.ca.Audit, "admin", true))
}

// The script compares an existing Intune profile before it writes anything,
// also the settings that decide which of the values count.
func TestTheIntuneScriptComparesBeforeItWrites(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	ordinary, _ := w.profile("Laptops", AuthIntune, func(in *ProfileInput) { in.ExtendedUsage = []string{"client_auth", "server_auth"} })
	identity, _ := w.profile("Device sign-in", AuthIntune, func(in *ProfileInput) {
		in.Kind, in.Names = KindDeviceIdentity, Names{CommonNames: []string{deviceOne}}
	})
	existing := func(p Profile, change map[string]any) graphScenario {
		got, err := w.s.IntuneScript(w.ctx, p.ID)
		w.ok(err)
		client := map[string]any{"name": "Client Authentication", "objectIdentifier": "1.3.6.1.5.5.7.3.2"}
		there := map[string]any{"id": "e1", "displayName": "Made before", "description": "Created by the VERNIMP script. [VERNIMP " + p.ID + " SCEP]", "certificateStore": "machine",
			"subjectNameFormat": "custom", "subjectNameFormatString": "CN=" + "Printer {{AAD_Device_ID}}", "subjectAlternativeNameType": "none", "customSubjectAlternativeNames": []any{},
			"keyUsage": "keyEncipherment,digitalSignature", "extendedKeyUsages": []any{client, map[string]any{"name": "Server Authentication", "objectIdentifier": "1.3.6.1.5.5.7.3.1"}}}
		if p.ID == identity.ID {
			there["subjectNameFormatString"], there["keyUsage"], there["extendedKeyUsages"] = "CN="+w.mark(p)+"-{{AAD_Device_ID}}", "digitalSignature", []any{client}
		}
		for key, value := range change {
			if there[key] = value; value == "absent" {
				delete(there, key)
			}
		}
		return graphScenario{Script: got.Script, Apps: []map[string]any{}, Runs: []graphRun{{Answer: "yes"}}, Profiles: []map[string]any{there}}
	}
	server, client := map[string]any{"objectIdentifier": "1.3.6.1.5.5.7.3.1"}, map[string]any{"objectIdentifier": "1.3.6.1.5.5.7.3.2"}
	cases := []struct {
		name   string
		p      Profile
		change map[string]any
		says   string // empty if the profile is the same
	}{
		{"as made", ordinary, nil, ""},
		{"another order and spaces", ordinary, map[string]any{"keyUsage": "digitalSignature, keyEncipherment", "extendedKeyUsages": []any{server, client}}, ""},
		{"flags as a list", ordinary, map[string]any{"keyUsage": []any{"digitalSignature", "keyEncipherment"}}, ""},
		{"no names as null", ordinary, map[string]any{"customSubjectAlternativeNames": nil, "subjectAlternativeNameType": nil}, ""},
		{"values left out", ordinary, map[string]any{"customSubjectAlternativeNames": "absent", "subjectAlternativeNameType": "absent", "subjectNameFormat": "absent", "certificateStore": "absent"}, ""},
		{"device identity as made", identity, nil, ""},
		{"another name format", identity, map[string]any{"subjectNameFormat": "commonName"}, "other values: subject name format."},
		{"another kind of alternative name", identity, map[string]any{"subjectAlternativeNameType": "emailAddress"}, "other values: subject alternative names."},
		{"user certificates", identity, map[string]any{"certificateStore": "user"}, "other values: certificate type."},
		{"an ordinary profile for users", ordinary, map[string]any{"certificateStore": "user"}, "certificate type 'user'"},
	}
	jobs := []graphScenario{}
	for _, c := range cases {
		jobs = append(jobs, existing(c.p, c.change))
	}
	var got []graphResult
	pwsh(t, map[string]any{"scenarios": jobs}, &got)
	for i, c := range cases {
		run := got[i].Runs[0]
		switch {
		case c.says == "" && run.Problem != "":
			t.Errorf("%s: %s", c.name, run.Problem)
		case c.says != "" && (!strings.Contains(run.Problem, c.says) || run.Writes != 0 || got[i].Asked != 0):
			t.Errorf("%s: %d writes, asked %d times, %q", c.name, run.Writes, got[i].Asked, run.Problem)
		}
	}
}

// One script and one consent are enough without a list. A list needs no
// permission to read the profiles of Intune.
func TestTheIntuneScriptWithoutAList(t *testing.T) {
	t.Parallel()
	const reading = "dc377aa6-52d8-4e23-b271-2a7ae04cedf3"
	w := newWorld(t, store.EnvLab, nil)
	jobs, marks := []graphScenario{}, []string{}
	for i, names := range [][]string{nil, {deviceOne}} {
		p, _ := w.profile(fmt.Sprint("Device sign-in ", i), AuthIntune, func(in *ProfileInput) { in.Kind, in.Names = KindDeviceIdentity, Names{CommonNames: names} })
		script, err := w.s.IntuneScript(w.ctx, p.ID)
		w.ok(err)
		jobs = append(jobs, graphScenario{Script: script.Script, Apps: []map[string]any{}, Profiles: []map[string]any{}, Runs: []graphRun{{Answer: "yes"}}})
		marks = append(marks, w.mark(p))
	}
	var got []graphResult
	pwsh(t, map[string]any{"scenarios": jobs}, &got)
	for i, r := range got {
		output := strings.Join(r.Runs[0].Output, "\n")
		reads := slices.ContainsFunc(r.Grants, func(g map[string]any) bool { return g["appRoleId"] == reading })
		if r.Runs[0].Problem != "" || r.Asked != 1 || reads != (i == 0) || len(r.Grants) != map[int]int{0: 3, 1: 2}[i] || strings.Contains(output, "DeviceManagementConfiguration.Read.All") != (i == 0) {
			t.Fatalf("case %d: asked %d times, %d grants, reading %v\n%s\n%s", i, r.Asked, len(r.Grants), reads, r.Runs[0].Problem, output)
		}
		made := r.Profiles[len(r.Profiles)-1]
		if made["subjectNameFormat"] != "custom" || made["subjectNameFormatString"] != "CN="+marks[i]+"-{{AAD_Device_ID}}" || made["subjectAlternativeNameType"] != "none" || made["certificateStore"] != "machine" || made["assignments"] != nil {
			t.Errorf("case %d: %+v", i, made)
		}
		if strings.Contains(output, marks[i]) {
			t.Error("the output has the mark")
		}
	}
}

// Whoever sets up the profiles by hand needs the subject with the mark, also
// when the script cannot create them.
func TestTheSetupByHandHasTheMarkedSubject(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	for i, names := range [][]string{nil, {deviceOne}} {
		p, _ := w.profile(fmt.Sprint("Device sign-in ", i), AuthIntune, func(in *ProfileInput) {
			in.Kind, in.Names, in.KeyTypes = KindDeviceIdentity, Names{CommonNames: names}, []string{"rsa-4096"}
		})
		got, err := w.s.IntuneScript(w.ctx, p.ID)
		w.ok(err)
		if got.Missing == "" || got.SCEPProfile != "" || got.Subject != "CN="+w.mark(p)+"-{{AAD_Device_ID}}" {
			t.Errorf("%v: missing %q, subject %q", names, got.Missing, got.Subject)
		}
	}
}

// After a profile lost its list, the Intune profile still has the mark from
// before. The script grants the new permission first and then says what to
// correct. It does not change the Intune profile, and it does not show a mark.
func TestTheScriptAfterTheListIsRemoved(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, _ := w.profile("Device sign-in", AuthIntune, func(in *ProfileInput) {
		in.Kind, in.Names = KindDeviceIdentity, Names{CommonNames: []string{deviceOne}}
	})
	before := w.mark(p)
	in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
	in.WithoutList, in.Names = true, Names{}
	_, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
	w.ok(err)
	script, err := w.s.IntuneScript(w.ctx, p.ID)
	w.ok(err)
	there := map[string]any{"id": "e1", "displayName": "Made before", "description": "Created by the VERNIMP script. [VERNIMP " + p.ID + " SCEP]", "certificateStore": "machine",
		"subjectNameFormat": "custom", "subjectNameFormatString": "CN=" + before + "-{{AAD_Device_ID}}", "subjectAlternativeNameType": "none",
		"keyUsage": "digitalSignature", "extendedKeyUsages": []any{map[string]any{"objectIdentifier": "1.3.6.1.5.5.7.3.2"}}}
	wrongUsage := maps.Clone(there)
	wrongUsage["keyUsage"] = "keyEncipherment,digitalSignature"
	// The current mark with a field too many: there is nothing to wait for.
	tooMuch := maps.Clone(there)
	tooMuch["subjectNameFormatString"] = "CN=" + w.mark(p) + "-{{AAD_Device_ID}},O=Example"
	jobs := []graphScenario{}
	for _, profile := range []map[string]any{there, wrongUsage, tooMuch} {
		jobs = append(jobs, graphScenario{Script: script.Script, Apps: []map[string]any{}, Profiles: []map[string]any{profile}, Runs: []graphRun{{Answer: "yes"}, {Answer: "yes"}}})
	}
	var got []graphResult
	pwsh(t, map[string]any{"scenarios": jobs}, &got)
	for i, r := range got {
		output := strings.Join(r.Runs[0].Output, "\n")
		if r.Runs[0].Problem != "" || len(r.Grants) != 3 || r.Runs[1].Problem != "" || r.Runs[1].Writes != 0 {
			t.Fatalf("%d grants, second run writes %d\n%s%s\n%s", len(r.Grants), r.Runs[1].Writes, r.Runs[0].Problem, r.Runs[1].Problem, output)
		}
		if waits := strings.Contains(output, "Wait until the profile page in VERNIMP says that no Intune profile has the mark"); waits != (i != 2) {
			t.Errorf("profile %d waits = %v:\n%s", i, waits, output)
		}
		for _, says := range []string{"Granted DeviceManagementConfiguration.Read.All", "'Made before'", "Subject name format: the value that the profile page shows"} {
			if !strings.Contains(output, says) {
				t.Errorf("the output lacks %q:\n%s", says, output)
			}
		}
		if strings.Contains(output, "Key usage: Digital signature") != (i == 1) {
			t.Errorf("key usage:\n%s", output)
		}
		if strings.Contains(output, before) || strings.Contains(output, w.mark(p)) {
			t.Error("the output has a mark")
		}
		for _, profile := range r.Profiles {
			if profile["id"] == "e1" && profile["subjectNameFormatString"] != jobs[i].Profiles[0]["subjectNameFormatString"] {
				t.Error("the script changed the existing profile")
			}
		}
	}
}
