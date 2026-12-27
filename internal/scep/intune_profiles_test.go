package scep

import (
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
	if out.State != "permission_missing" || !strings.Contains(out.Message, "DeviceManagementConfiguration.Read.All") || out.Items == nil || len(out.Items) != 0 || !out.ReadAt.Equal(w.clk.Now()) {
		t.Fatalf("without the permission = %+v", out)
	}
	d.Issue("one", "one.example.test")
	if got := w.device(p, 1, "one", "one.example.test").enroll(); got.status != wire.SUCCESS {
		t.Fatalf("answer = %+v", got)
	}

	d.Configurations("", []any{configuration("b settled", "CN={{AAD_Device_ID}}"), configuration("Z open", "CN={{DeviceName}}", "https://elsewhere.example.test/scep")},
		[]any{configuration("a\u202eopen", "CN={{SerialNumber}}"), configuration("mine", "CN={{UserName}}@example.test", "https://elsewhere.example.test/scep", p.URL+"/"),
			map[string]any{"@odata.type": "#microsoft.graph.newScepProfile", "displayName": strings.Repeat("n", 300)}})
	out = read()
	var order []string
	for _, i := range out.Items {
		order = append(order, fmt.Sprintf("%.6s %s %t", i.Name, i.Class, i.Here))
	}
	if want := []string{"mine not_device_id true", "a\uFFFDopen open false", "nnnnnn unknown false", "Z open open false", "b sett device_id false"}; out.State != "read" || out.Message != "" || !slices.Equal(order, want) {
		t.Fatalf("profiles = %q\n%+v", order, out)
	}
	if i := out.Items[0]; i.Platform != "Windows" || i.CertificateType != "machine" || i.Format != "CN={{UserName}}@example.test" || i.Reason == "" || i.Remedy != "" {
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
	if out := read(); out.State != "failed" || !strings.Contains(out.Message, "outside its own service") || len(out.Items) != 0 {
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

// The permission is a choice of its own. The script for it touches no profile
// of Intune, and the ordinary script never asks for it.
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
	const permission = "dc377aa6-52d8-4e23-b271-2a7ae04cedf3"
	job := func(script string, runs ...graphRun) graphScenario {
		return graphScenario{Script: script, Apps: []map[string]any{{"id": "mine", "appId": intunedouble.Client, "displayName": "VERNIMP Laptops", "keyCredentials": []any{}, "requiredResourceAccess": []any{}}},
			Profiles: []map[string]any{{"id": "y", "displayName": "Other"}}, Runs: runs}
	}
	yes := graphRun{Answer: "yes"}
	var got []graphResult
	pwsh(t, map[string]any{"scenarios": []graphScenario{job(reading.Script, yes, yes), job(ordinary.Script, yes), job(reading.Script, graphRun{Answer: "no"}), job(reading.Script, graphRun{Answer: "yes", StopAfter: 5}, yes)}}, &got)
	granted := func(r graphResult) int {
		return len(slices.DeleteFunc(slices.Clone(r.Grants), func(g map[string]any) bool { return g["appRoleId"] != permission }))
	}
	for _, i := range []int{0, 3} {
		r := got[i]
		last := r.Runs[1]
		if last.Problem != "" || len(r.Grants) != 3 || granted(r) != 1 || len(r.Profiles) != 1 || len(r.Apps) != 1 || slices.Contains(last.Scopes, "DeviceManagementConfiguration.ReadWrite.All") {
			t.Errorf("scenario %d = %+v", i, r)
		}
	}
	first := strings.Join(got[0].Runs[0].Output, "\n")
	if got[0].Runs[1].Writes != 0 || got[0].Runs[0].Early || !strings.Contains(first, "without changing any: DeviceManagementConfiguration.Read.All") || !strings.Contains(first, "under Names in the Intune profiles") || strings.Contains(first, "Check connection") {
		t.Errorf("first = %+v", got[0].Runs)
	}
	if len(got[1].Grants) != 2 || granted(got[1]) != 0 || strings.Contains(strings.Join(got[1].Runs[0].Output, "\n"), "DeviceManagementConfiguration") {
		t.Errorf("the ordinary script = %+v", got[1])
	}
	if got[2].Runs[0].Writes != 0 || len(got[2].Grants) != 0 {
		t.Errorf("after no = %+v", got[2])
	}
}
