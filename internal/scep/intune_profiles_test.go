package scep

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/intunedouble"
)

func configuration(name, format string, urls ...string) map[string]any {
	return map[string]any{"@odata.type": "#microsoft.graph.windows81SCEPCertificateProfile", "displayName": name, "subjectNameFormat": "custom", "subjectNameFormatString": format,
		"certificateStore": "machine", "scepServerUrls": urls}
}

func TestReadIntuneProfiles(t *testing.T) {
	t.Parallel()
	w, d, p := managed(t, 0)
	read := func() IntuneProfiles {
		t.Helper()
		out, err := w.s.ReadIntuneProfiles(w.ctx, "admin", p.ID)
		w.ok(err)
		return out
	}
	// Without the permission the page learns what is missing. Devices enroll all
	// the same.
	out := read()
	if out.State != "refused" || !strings.Contains(out.Message, "DeviceManagementConfiguration.Read.All") || !strings.Contains(out.Message, "license") || !strings.Contains(out.Message, "policy") || out.Items == nil || len(out.Items) != 0 || !out.ReadAt.Equal(w.clk.Now()) {
		t.Fatalf("without the permission = %+v", out)
	}
	d.Issue("one", "one.example.test")
	if got := w.device(p, 1, "one", "one.example.test").enroll(); got.status != wire.SUCCESS {
		t.Fatalf("answer = %+v", got)
	}

	mine := configuration("mine", "CN={{UserName}}@example.test", "https://elsewhere.example.test/scep", p.URL+"/")
	mine["certificateStore"] = "user"
	d.Configurations("", []any{configuration("b settled", "CN={{AAD_Device_ID}}"), configuration("Z open", "CN={{DeviceName}}", "https://elsewhere.example.test/scep")},
		[]any{configuration("a\u202eopen", "CN={{SerialNumber}}"), mine,
			map[string]any{"@odata.type": "#microsoft.graph.newScepProfile", "displayName": strings.Repeat("n", 300)}})
	out = read()
	var order []string
	for _, i := range out.Items {
		order = append(order, fmt.Sprintf("%.6s %s %t", i.Name, i.Class, i.Here))
	}
	if want := []string{"mine not_device_id true", "a\uFFFDopen open false", "nnnnnn unknown false", "Z open open false", "b sett device_id false"}; out.State != "read" || out.Message != "" || !slices.Equal(order, want) {
		t.Fatalf("profiles = %q\n%+v", order, out)
	}
	if i := out.Items[0]; i.Platform != "Windows" || i.CertificateType != "user" || i.Format != "CN={{UserName}}@example.test" || i.Reason == "" || i.Remedy != "" {
		t.Errorf("profile = %+v", i)
	}
	if n := len([]rune(out.Items[2].Name)); n != 257 {
		t.Errorf("a name of %d characters is shown", n)
	}
	// Characters that nobody sees are judged as they are, not as they are shown.
	d.Configurations("", []any{configuration("hidden", "CN={{AAD_Device_ID}}\u200b")})
	if i := read().Items[0]; i.Class != intune.ClassUnknown || i.Format != "CN={{AAD_Device_ID}}\uFFFD" {
		t.Errorf("profile = %+v", i)
	}

	for status, words := range map[int]string{401: "license", 429: "Wait a few minutes", 503: "has a problem at the moment", 404: "no usable answer"} {
		before := d.Calls("deviceConfigurations")
		d.Fail("deviceConfigurations", status)
		if out := read(); out.State != "failed" || !strings.Contains(out.Message, words) || len(out.Items) != 0 || d.Calls("deviceConfigurations") != before+1 {
			t.Errorf("%d = %+v", status, out)
		}
	}
	d.Fail("deviceConfigurations", 0)
	d.Configurations("https://graph.example.test/beta/next", []any{configuration("half", "CN=x")})
	if out := read(); out.State != "failed" || !strings.Contains(out.Message, "another address") || len(out.Items) != 0 {
		t.Errorf("foreign link = %+v", out)
	}
	d.Configurations(intunedouble.ConfigurationsLink(0), []any{configuration("half", "CN=x")})
	if out := read(); out.State != "failed" || !strings.Contains(out.Message, "longer than VERNIMP reads") {
		t.Errorf("loop = %+v", out)
	}
	d.Fail("token", http.StatusServiceUnavailable)
	if out := read(); out.State != "failed" || !strings.Contains(out.Message, "login.microsoftonline.com") {
		t.Errorf("sign-in = %+v", out)
	}
	d.Fail("token", 0)

	// The history says that somebody read them and how it ended, not what Intune holds.
	if w.count("SELECT count(*) FROM audit_log WHERE action='scep.intune_profiles_read'") == 0 ||
		w.count("SELECT count(*) FROM audit_log WHERE action='scep.intune_profiles_read' AND (detail LIKE '%mine%' OR detail LIKE '%AAD_Device%' OR detail LIKE '%private%')") != 0 {
		t.Error("the audit log misses the reading or repeats names")
	}
}

func TestReadIntuneProfilesNeedsAConnection(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	open, _ := w.profile("Notebooks", AuthIntune, nil)
	manual, _ := w.profile("Printers", AuthManual, nil)
	for id, want := range map[string]error{open.ID: ErrConflict, manual.ID: ErrInput, "scp_missing": store.ErrNotFound} {
		if _, err := w.s.ReadIntuneProfiles(w.ctx, "admin", id); !errors.Is(err, want) {
			t.Errorf("read %s: %v", id, err)
		}
		if _, err := w.s.IntuneReadScript(w.ctx, id); !errors.Is(err, want) {
			t.Errorf("script %s: %v", id, err)
		}
	}
}

// The permission is a choice of its own. The script for it writes the one
// missing assignment or nothing, whatever it finds, and the ordinary script
// never asks for it.
func TestIntuneReadScriptAddsOnePermission(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, _ := w.profile("Laptops", AuthIntune, func(in *ProfileInput) { in.Intune = &Intune{TenantID: graphTenant, ClientID: intunedouble.Client} })
	reading, err := w.s.IntuneReadScript(w.ctx, p.ID)
	w.ok(err)
	ordinary, err := w.s.IntuneScript(w.ctx, p.ID)
	w.ok(err)
	if reading.SCEPProfile != "" || reading.Missing != "" || strings.Contains(ordinary.Script, "ReadProfiles = $true") {
		t.Fatalf("script = %+v", reading)
	}
	if !strings.Contains(reading.Script, "the assignments of the SCEP profiles in this tenant that belong to VERNIMP") {
		t.Error("the question does not say which assignments are read")
	}
	in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
	in.Intune = &Intune{TenantID: "00000000-0000-4000-8000-0000000000bb", ClientID: intunedouble.Client}
	_, _, err = w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
	w.ok(err)
	elsewhere, err := w.s.IntuneReadScript(w.ctx, p.ID)
	w.ok(err)

	const permission = "dc377aa6-52d8-4e23-b271-2a7ae04cedf3"
	app := map[string]any{"id": "mine", "appId": intunedouble.Client, "displayName": "VERNIMP Laptops", "keyCredentials": []any{}, "requiredResourceAccess": []any{}}
	principal := map[string]any{"id": "sp-mine", "appId": intunedouble.Client}
	// Somebody took the rights of the validation away. They stay away. The same
	// role of another service is not the permission.
	other := map[string]any{"principalId": "sp-mine", "resourceId": "sp-other", "appRoleId": "other-role"}
	grant := map[string]any{"principalId": "sp-mine", "resourceId": "sp-graph", "appRoleId": permission}
	yes := graphRun{Answer: "yes"}
	type list = []map[string]any
	job := func(script string, runs ...graphRun) graphScenario {
		return graphScenario{Script: script, Apps: list{app}, Principals: list{principal}, Grants: list{other}, Profiles: list{{"id": "y", "displayName": "Other"}}, Runs: runs}
	}
	noApp, noPrincipal, done := job(reading.Script, yes), job(reading.Script, yes), job(reading.Script, yes)
	noApp.Apps, noPrincipal.Principals, done.Grants = list{}, nil, list{other, grant}
	cases := []struct {
		name    string
		job     graphScenario
		writes  []int  // of each run
		granted bool   // in the end
		problem string // of the first run
	}{
		{"missing, then again", job(reading.Script, yes, yes), []int{1, 0}, true, ""},
		{"no", job(reading.Script, graphRun{Answer: "no"}), []int{0}, false, ""},
		{"there already", done, []int{0}, true, ""},
		{"another tenant", job(elsewhere.Script, yes), []int{0}, false, "Nothing was changed"},
		{"no app", noApp, []int{0}, false, "no app registration with the client ID"},
		{"no service principal", noPrincipal, []int{0}, false, "Nothing was changed"},
		{"refused", job(reading.Script, graphRun{Answer: "yes", Refuse: "appRoleAssignments"}), []int{0}, false, "refused"},
		{"stopped before", job(reading.Script, graphRun{Answer: "yes", StopBefore: 1}, yes), []int{1, 1}, true, "did not answer"},
		{"stopped after", job(reading.Script, graphRun{Answer: "yes", StopAfter: 1}, yes), []int{1, 0}, true, "did not answer"},
		{"gateway timeout", job(reading.Script, graphRun{Answer: "yes", GatewayAfter: 1}, yes), []int{1, 0}, true, "did not answer"},
	}
	jobs := []graphScenario{{Script: ordinary.Script, Apps: list{app}, Profiles: list{}, Runs: []graphRun{yes}}}
	for _, c := range cases {
		jobs = append(jobs, c.job)
	}
	var got []graphResult
	pwsh(t, map[string]any{"scenarios": jobs}, &got)
	if r := got[0]; len(r.Grants) != 2 || strings.Contains(fmt.Sprint(r.Grants), permission) || strings.Contains(strings.Join(r.Runs[0].Output, "\n"), "DeviceManagementConfiguration") {
		t.Errorf("the ordinary script = %+v", r)
	}
	for i, c := range cases {
		r := got[i+1]
		var writes []int
		for _, run := range r.Runs {
			writes = append(writes, run.Writes)
			if run.Connected || run.Early && run.Writes != 0 || slices.Contains(run.Scopes, "Application.ReadWrite.All") || slices.Contains(run.Scopes, "DeviceManagementConfiguration.ReadWrite.All") {
				t.Errorf("%s: run = %+v", c.name, run)
			}
		}
		want := slices.Clone(c.job.Grants)
		if c.granted && len(want) == 1 {
			want = append(want, grant)
		}
		if !slices.Equal(writes, c.writes) || r.Repeated != 0 || r.MaxRetry != 3 || !strings.Contains(r.Runs[0].Problem, c.problem) || (c.problem == "") != (r.Runs[0].Problem == "") {
			t.Errorf("%s: writes %v, want %v, problem %q", c.name, writes, c.writes, r.Runs[0].Problem)
		}
		if fmt.Sprint(r.Grants) != fmt.Sprint(want) || len(r.Principals) != len(c.job.Principals) || len(r.Apps) != len(c.job.Apps) || len(r.Profiles) != 1 ||
			len(r.Apps) == 1 && (r.Apps[0]["displayName"] != "VERNIMP Laptops" || len(r.Apps[0]["keyCredentials"].([]any))+len(r.Apps[0]["requiredResourceAccess"].([]any)) != 0) {
			t.Errorf("%s: left %+v", c.name, r)
		}
	}
	// Before the question the person sees which app gets what.
	first := strings.Join(got[1].Runs[0].Output, "\n")
	for _, words := range []string{"VERNIMP Laptops", intunedouble.Client, "DeviceManagementConfiguration.Read.All", "compliance policies", "assignments", "without a signed-in user", "no additional rights to read apps"} {
		if !strings.Contains(first, words) {
			t.Errorf("the script does not say %q:\n%s", words, first)
		}
	}
	for _, words := range []string{"scep_challenge_provider", "Application.Read.All", "Check connection"} {
		if strings.Contains(first, words) {
			t.Errorf("the script says %q:\n%s", words, first)
		}
	}
}

// Reading is information. Whatever comes of it, the credential that the
// validation can fall back to stays.
func TestReadIntuneProfilesKeepsTheReplacedCertificate(t *testing.T) {
	t.Parallel()
	w, d, p := managed(t, 0)
	next, err := w.s.ReplaceIntuneCertificate(w.ctx, "admin", p.ID)
	w.ok(err)
	d.Register(p.IntuneCertificate.PEM, next.IntuneCertificate.PEM)
	for _, c := range []struct {
		state string
		set   func()
	}{
		{"refused", func() {}},
		{"read", func() { d.Configurations("", []any{configuration("one", "CN={{AAD_Device_ID}}")}) }},
		{"failed", func() { d.Configurations("https://graph.example.test/beta/next", []any{}) }},
	} {
		c.set()
		out, err := w.s.ReadIntuneProfiles(w.ctx, "admin", p.ID)
		w.ok(err)
		now, err := w.s.Profile(w.ctx, p.ID)
		w.ok(err)
		if out.State != c.state || !now.IntuneCertificate.Replacing || w.count("SELECT count(*) FROM scep_credentials WHERE kind='intune'") != 2 || w.count("SELECT count(*) FROM secrets WHERE purpose='scep-intune-key'") != 2 {
			t.Errorf("%s: state %s, replacing %t, %d credentials, %d keys", c.state, out.State, now.IntuneCertificate.Replacing,
				w.count("SELECT count(*) FROM scep_credentials WHERE kind='intune'"), w.count("SELECT count(*) FROM secrets WHERE purpose='scep-intune-key'"))
		}
	}
}

// An answer names the connection it belongs to, and one that no longer belongs
// to the profile is not given.
func TestReadIntuneProfilesBelongsToAConnection(t *testing.T) {
	t.Parallel()
	w, d, p := managed(t, 0)
	d.Configurations("", []any{configuration("one", "CN={{AAD_Device_ID}}")})
	out, err := w.s.ReadIntuneProfiles(w.ctx, "admin", p.ID)
	w.ok(err)
	script, err := w.s.IntuneReadScript(w.ctx, p.ID)
	w.ok(err)
	for _, v := range []any{out, script} {
		raw, err := json.Marshal(v)
		w.ok(err)
		if want := fmt.Sprintf(`"connection":{"profileId":%q,"tenantId":%q,"clientId":%q,"certificateSha256":%q}`, p.ID, intunedouble.Tenant, intunedouble.Client, p.IntuneCertificate.Fingerprint); !strings.Contains(string(raw), want) {
			t.Errorf("no %s in %.300s", want, raw)
		}
	}
	// Whatever ends the connection meanwhile is a changed connection.
	change := func(app *Intune, authorization string) func(*world, Profile) error {
		return func(w *world, p Profile) error {
			in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
			in.Intune, in.Authorization = app, authorization
			_, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
			return err
		}
	}
	for name, change := range map[string]func(*world, Profile) error{
		"another app registration": change(&Intune{TenantID: intunedouble.Tenant, ClientID: "00000000-0000-4000-8000-000000000009"}, AuthIntune),
		"another tenant":           change(&Intune{TenantID: "00000000-0000-4000-8000-0000000000bb", ClientID: intunedouble.Client}, AuthIntune),
		"without Intune":           change(nil, AuthManual),
		"another certificate": func(w *world, p Profile) error {
			_, err := w.s.ReplaceIntuneCertificate(w.ctx, "admin", p.ID)
			return err
		},
		"deleted": func(w *world, p Profile) error { return w.s.DeleteProfile(w.ctx, "admin", p.ID) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, d, p := managed(t, 0)
			d.Configurations("", []any{configuration("one", "CN={{AAD_Device_ID}}")})
			release := d.Hold()
			defer release()
			type result struct {
				out IntuneProfiles
				err error
			}
			done := make(chan result, 1)
			go func() { out, err := w.s.ReadIntuneProfiles(w.ctx, "admin", p.ID); done <- result{out, err} }()
			d.Arrived()
			w.ok(change(w, p))
			release()
			got := <-done
			if !errors.Is(got.err, ErrConflict) || !strings.Contains(got.err.Error(), "changed while VERNIMP read") || len(got.out.Items) != 0 {
				t.Errorf("answer = %+v, %v", got.out, got.err)
			}
			if n := w.count(`SELECT count(*) FROM audit_log WHERE action='scep.intune_profiles_read' AND detail LIKE '%"failed"%'`); n != 1 {
				t.Errorf("%d ends in the audit log", n)
			}
		})
	}
}

// The attempt is in the audit log also when the person goes away meanwhile.
func TestReadIntuneProfilesIsAuditedWhenCancelled(t *testing.T) {
	t.Parallel()
	w, d, p := managed(t, 0)
	release := d.Hold()
	defer release()
	ctx, cancel := context.WithCancel(w.ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := w.s.ReadIntuneProfiles(ctx, "admin", p.ID); done <- err }()
	d.Arrived()
	started := w.count("SELECT count(*) FROM audit_log WHERE action='scep.intune_profiles_read_started'")
	cancel()
	err := <-done
	if ended := w.count(`SELECT count(*) FROM audit_log WHERE action='scep.intune_profiles_read' AND detail LIKE '%"failed"%'`); err == nil || started != 1 || ended != 1 {
		t.Errorf("%v: %d started, %d ended", err, started, ended)
	}
}

// Without support by Intune a format settles nothing, even with a fixed @.
func TestReadIntuneProfilesKnowsWhatIntuneSupports(t *testing.T) {
	t.Parallel()
	w, d, p := managed(t, 0)
	user := configuration("user", "CN={{UserName}}@users.example.test")
	user["certificateStore"] = "user"
	silent := configuration("silent", "CN={{UserName}}@users.example.test")
	delete(silent, "certificateStore")
	aosp := configuration("aosp", "CN={{OnPremisesSamAccountName}}@users.example.test")
	aosp["@odata.type"], aosp["certificateStore"] = "#microsoft.graph.aospDeviceOwnerScepCertificateProfile", "user"
	d.Configurations("", []any{user, silent, aosp, configuration("machine", "CN={{UserName}}@users.example.test")})
	out, err := w.s.ReadIntuneProfiles(w.ctx, "admin", p.ID)
	w.ok(err)
	for _, i := range out.Items {
		want := intune.ClassUnknown
		if i.Name == "user" {
			want = intune.ClassNotDeviceID
		}
		if i.Class != want {
			t.Errorf("%s = %+v, want %s", i.Name, i, want)
		}
	}
}

// A profile counts as one that uses this SCEP profile if its address reaches it.
func TestIntuneProfileUsesThisProfile(t *testing.T) {
	const id = "scp_0123456789abcdef01234567"
	p := Profile{ID: id, URL: "https://pki.example.test/scep/" + id, HTTPURL: "http://pki.example.test:8080/scep/" + id}
	for u, want := range map[string]bool{
		p.URL: true, p.URL + "/": true, p.URL + "/pkiclient.exe": true, p.URL + "/cgi-bin/pkiclient.exe": true, p.HTTPURL: true,
		"HTTPS://PKI.example.test:443/scep/" + id: true,
		"https://pki.example.test/SCEP/" + id:     false, "https://pki.example.test/scep/" + strings.ToUpper(id): false, p.URL + "0": false, p.URL + "/other": false,
		"http://pki.example.test/scep/" + id: false, "https://pki.example.test:8443/scep/" + id: false, "https://other.example.test/scep/" + id: false, "": false, "::": false,
	} {
		if got := intuneProfile(p, intune.CertificateProfile{URLs: []string{"https://elsewhere.example.test", u}}).Here; got != want {
			t.Errorf("%q = %t", u, got)
		}
	}
}
