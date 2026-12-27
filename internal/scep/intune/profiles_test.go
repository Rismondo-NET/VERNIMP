package intune_test

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/clientassert"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/intunedouble"
)

func connected(t *testing.T) (*intunedouble.Double, *intune.Client, intune.App) {
	t.Helper()
	clk := clock.Real()
	pem, key, err := clientassert.NewCertificate("VERNIMP test", clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	d := intunedouble.Start(t, clk)
	d.Register(pem)
	return d, &intune.Client{Guard: &netguard.Guard{}, Clock: clk, Test: d.Network()}, intune.App{Tenant: intunedouble.Tenant, ClientID: intunedouble.Client, CertificatePEM: pem, Key: key}
}

func scepProfile(name string) map[string]any {
	return map[string]any{"@odata.type": "#microsoft.graph.windows81SCEPCertificateProfile", "id": "id-" + name, "displayName": name,
		"subjectNameFormat": "custom", "subjectNameFormatString": "CN={{AAD_Device_ID}}", "certificateStore": "machine", "scepServerUrls": []string{"https://pki.example.test/scep/one"}}
}

func TestProfilesOfAllPages(t *testing.T) {
	d, c, app := connected(t)
	preset := map[string]any{"@odata.type": "#microsoft.graph.macOSScepCertificateProfile", "displayName": "Preset", "subjectNameFormat": "commonNameAsEmail", "subjectNameFormatString": "CN=stale", "certificateStore": "user"}
	d.Configurations("", []any{scepProfile("First"), map[string]any{"@odata.type": "#microsoft.graph.windows10GeneralConfiguration", "displayName": "Other"}}, nil, []any{
		preset,
		map[string]any{"@odata.type": "#microsoft.graph.linuxScepCertificateProfile", "displayName": "New kind"},
		map[string]any{"@odata.type": "#microsoft.graph.newCertificateProfile", "displayName": "Has a server", "scepServerUrls": []string{}},
		map[string]any{"displayName": "No type"}, "no object", nil,
	})
	got, err := c.CertificateProfiles(t.Context(), app)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range got {
		names = append(names, p.Name)
	}
	if strings.Join(names, "|") != "First|Preset|New kind|Has a server|No type||" {
		t.Fatalf("profiles = %q", names)
	}
	if p := got[0]; p.Platform != "Windows" || p.Custom != "CN={{AAD_Device_ID}}" || p.Store != "machine" || len(p.URLs) != 1 || p.ID != "id-First" {
		t.Errorf("profile = %+v", p)
	}
	if p := got[1]; p.Platform != "macOS" || p.Custom != "" || p.FormatName != "Common name as email" {
		t.Errorf("preset = %+v", p)
	}
	for _, p := range got[2:] {
		if v := intune.Classify(p.Type, p.Store, p.Format, p.Custom); v.Class != intune.ClassUnknown {
			t.Errorf("%q = %+v", p.Name, v)
		}
	}
	if d.Calls("deviceConfigurations") != 3 {
		t.Errorf("%d requests", d.Calls("deviceConfigurations"))
	}
}

func TestProfilesFollowNoForeignLink(t *testing.T) {
	d, c, app := connected(t)
	for _, link := range []string{
		"https://graph.example.test/beta/deviceManagement/deviceConfigurations?$skiptoken=1", "http://graph.microsoft.com/beta/x", "https://graph.microsoft.com/v1.0/x",
		"https://graph.microsoft.com.example.test/beta/x", "https://graph.microsoft.com:8443/beta/x", "https://x@graph.microsoft.com/beta/x", "//graph.microsoft.com/beta/x",
		"https://graph.microsoft.com/beta/deviceManagement/deviceCompliancePolicies", "https://graph.microsoft.com/beta/deviceManagement/deviceConfigurations/x", "https://graph.microsoft.com/beta/deviceManagement/deviceconfigurations",
		"https://graph.microsoft.com/beta/../v1.0/x", "https://graph.microsoft.com/beta/%2e%2e/v1.0/x", "/beta/x", "::",
	} {
		before := d.Calls("deviceConfigurations")
		d.Configurations(link, []any{scepProfile("First")})
		got, err := c.CertificateProfiles(t.Context(), app)
		if !errors.Is(err, intune.ErrForeignPage) || got != nil || d.Calls("deviceConfigurations") != before+1 {
			t.Errorf("%q: %v %v", link, got, err)
		}
	}
}

func TestProfilesNeverComeWithAGap(t *testing.T) {
	d, c, app := connected(t)
	read := func() *intune.Unavailable {
		t.Helper()
		got, err := c.CertificateProfiles(t.Context(), app)
		var down *intune.Unavailable
		if got != nil || !errors.As(err, &down) || down.Step != intune.StepProfiles {
			t.Fatalf("%v %v", got, err)
		}
		return down
	}
	if down := read(); !down.Setup || down.Status != http.StatusForbidden || strings.Contains(down.Error(), "private") {
		t.Errorf("without the permission: %+v", down)
	}
	pages := [][]any{{scepProfile("First")}, {scepProfile("Second")}}
	d.Configurations(intunedouble.ConfigurationsLink(1), pages...) // the last page names itself
	if down := read(); !errors.Is(down, intune.ErrTooMany) {
		t.Errorf("a loop: %v", down)
	}
	d.Configurations("", []any{map[string]any{"displayName": strings.Repeat("x", 9<<20)}})
	if down := read(); !errors.Is(down, intune.ErrTooLarge) {
		t.Errorf("a long page: %v", down)
	}
	d.Configurations("", pages...)
	for _, status := range []int{401, 429, 503, 302} {
		before := d.Calls("deviceConfigurations")
		d.Fail("deviceConfigurations", status)
		if down := read(); down.Status != status || down.Setup != (status == 401) || d.Calls("deviceConfigurations") != before+1 {
			t.Errorf("%d: %+v", status, down)
		}
	}
	d.Fail("deviceConfigurations", 0)
	if got, err := c.CertificateProfiles(t.Context(), app); err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
}

// A permission counts only in a new token, and reading leaves the tokens of the
// validation alone.
func TestProfilesSignInAnew(t *testing.T) {
	d, c, app := connected(t)
	d.Configurations("", []any{})
	if err := c.Check(t.Context(), app); err != nil {
		t.Fatal(err)
	}
	tokens := d.Calls("token")
	for i := 1; i < 3; i++ {
		if got, err := c.CertificateProfiles(t.Context(), app); err != nil || len(got) != 0 || d.Calls("token") != tokens+i {
			t.Fatalf("%v %v, %d tokens", got, err, d.Calls("token"))
		}
	}
	_ = c.Validate(t.Context(), app, "t", []byte("no request"))
	if d.Calls("token") != tokens+2 || d.Calls("validateRequest") != 1 {
		t.Error("the validation lost its tokens")
	}
}

// A reading for the proof of a device identity profile has the version of each
// profile and the groups of the chosen ones. What stops it does not hide what
// it found.
func TestReadProfilesWithTheirAssignments(t *testing.T) {
	d, c, app := connected(t)
	exact := scepProfile("exact")
	exact["version"], exact["lastModifiedDateTime"], exact["subjectAlternativeNameType"], exact["customSubjectAlternativeNames"] = 3, "2026-12-01T08:00:00Z", "none", []any{}
	odd := scepProfile("odd")
	odd["id"] = "../x?y"
	d.Configurations("", []any{exact, odd}, []any{scepProfile("other")})
	d.Assign("id-exact", "group-b", "group-a")
	chosen := func(p intune.CertificateProfile) bool { return p.Name != "other" }
	got, err := c.ReadProfiles(t.Context(), app, chosen)
	if err != nil || len(got.Profiles) != 3 || len(got.Assignments) != 1 || strings.Index(got.Assignments["id-exact"], "group-a") > strings.Index(got.Assignments["id-exact"], "group-b") || d.Calls("assignments") != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	if p := got.Profiles[0]; p.Version != "3" || p.Modified == "" || !p.CommonNameAlone("{{AAD_Device_ID}}") || p.CommonNameAlone("{{aad_device_id}}") {
		t.Errorf("exact = %+v", p)
	}
	for key, value := range map[string]any{"certificateStore": "user", "subjectNameFormat": "commonName", "subjectNameFormatString": "CN={{AAD_Device_ID}},O=x",
		"subjectAlternativeNameType": "userPrincipalName", "customSubjectAlternativeNames": []any{map[string]any{"sanType": "domainNameService", "name": "x"}}, "@odata.type": "#microsoft.graph.macOSScepCertificateProfile"} {
		other := map[string]any{}
		for k, v := range exact {
			other[k] = v
		}
		other[key] = value
		d.Configurations("", []any{other})
		if got, err := c.ReadProfiles(t.Context(), app, chosen); err != nil || got.Profiles[0].CommonNameAlone("{{AAD_Device_ID}}") {
			t.Errorf("%s = %v counts as the device ID alone (%v)", key, value, err)
		}
	}
	d.Configurations("", []any{exact})
	d.Fail("assignments", http.StatusServiceUnavailable)
	var down *intune.Unavailable
	if got, err := c.ReadProfiles(t.Context(), app, chosen); !errors.As(err, &down) || len(got.Profiles) != 1 || len(got.Assignments) != 0 {
		t.Errorf("without the assignments: %+v %v", got, err)
	}
	d.Fail("assignments", 0)
	d.Configurations("https://elsewhere.example.test/next", []any{exact})
	if got, err := c.ReadProfiles(t.Context(), app, chosen); !errors.Is(err, intune.ErrForeignPage) || len(got.Profiles) != 1 {
		t.Errorf("a list that ends early: %+v %v", got, err)
	}
}

// Only what gives the profile to somebody counts as assigned.
func TestTargetsOfAnAssignment(t *testing.T) {
	const kind, filter, mode = `{"@odata.type":"#microsoft.graph.`, `"deviceAndAppManagementAssignmentFilterId":`, `"deviceAndAppManagementAssignmentFilterType":`
	for text, want := range map[string]struct {
		targets  []intune.Assignment
		assigned bool
	}{
		"": {nil, false},
		kind + `exclusionGroupAssignmentTarget","groupId":"g1"}`: {[]intune.Assignment{{Kind: "excluded_group", GroupID: "g1"}}, false},
		kind + `exclusionGroupAssignmentTarget","groupId":"g1"}` + "\n" + kind + `groupAssignmentTarget","groupId":"g2",` + filter + `"f1",` + mode + `"include"}`: {[]intune.Assignment{{Kind: "excluded_group", GroupID: "g1"}, {Kind: "group", GroupID: "g2", FilterID: "f1", FilterMode: "include"}}, true},
		kind + `allDevicesAssignmentTarget",` + filter + `null,` + mode + `"none"}`:                                                                                {[]intune.Assignment{{Kind: "all_devices"}}, true},
		kind + `allDevicesAssignmentTarget",` + filter + `"00000000-0000-0000-0000-000000000000",` + mode + `"none"}`:                                              {[]intune.Assignment{{Kind: "all_devices"}}, true},
		kind + `allLicensedUsersAssignmentTarget",` + filter + `"f1",` + mode + `"exclude"}`:                                                                       {[]intune.Assignment{{Kind: "all_users", FilterID: "f1", FilterMode: "exclude"}}, true},
		kind + `somethingNew"}`: {[]intune.Assignment{{Kind: "other"}}, true},
		"not JSON":              {[]intune.Assignment{{Kind: "other"}}, true},
	} {
		if got := intune.Targets(text); !slices.Equal(got, want.targets) || intune.Assigned(text) != want.assigned {
			t.Errorf("%s: %+v, assigned %v", text, got, intune.Assigned(text))
		}
	}
}
