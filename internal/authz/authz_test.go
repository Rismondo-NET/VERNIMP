package authz

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestRoleMatrix(t *testing.T) {
	want := map[Role]map[Action]bool{
		Viewer:   {Read: true, Deploy: false, Manage: false, Issue: false, ForceRenew: false},
		Operator: {Read: true, Deploy: true, Manage: false, Issue: false, ForceRenew: false},
		Admin:    {Read: true, Deploy: true, Manage: true, Issue: true, ForceRenew: true},
		"":       {Read: false, Deploy: false, Manage: false, Issue: false, ForceRenew: false},
		"root":   {Read: false, Manage: false},
	}
	for role, actions := range want {
		for a, ok := range actions {
			if Allow(role, a) != ok {
				t.Errorf("Allow(%q,%q) = %v", role, a, !ok)
			}
		}
	}
}

// A CA directory is production because it is neither a configured staging
// directory nor a lab address, never because it is labelled so.
func TestCADirectoryEnvironmentFollowsFromTheDirectory(t *testing.T) {
	lab, err := netguard.ParseAddressList([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	p := Environments{StagingDirectories: []string{"https://staging.example/directory"}, LabDevices: lab}
	g := &netguard.Guard{Resolver: fakeResolver{"ca.public.example": "203.0.113.5", "ca.lab.example": "127.0.0.1"}}
	ctx := context.Background()
	for url, want := range map[string]string{
		"https://staging.example/directory": store.EnvStaging,
		"https://ca.lab.example/dir":        store.EnvLab,
		"https://ca.public.example/dir":     store.EnvProduction,
	} {
		got, err := p.ClassifyCA(ctx, g, url)
		if err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", url, got, err, want)
		}
	}
	// A label that says something else is refused.
	if err := p.CheckCA(ctx, g, store.EnvLab, "https://ca.public.example/dir"); !errors.Is(err, ErrEnvironment) {
		t.Errorf("a public CA labelled lab: %v", err)
	}
	if err := p.CheckCA(ctx, g, store.EnvStaging, "https://ca.public.example/dir"); !errors.Is(err, ErrEnvironment) {
		t.Errorf("an unlisted CA labelled staging: %v", err)
	}
	if err := p.CheckCA(ctx, g, store.EnvProduction, "https://ca.public.example/dir"); err != nil {
		t.Errorf("a public CA labelled production: %v", err)
	}
	if err := p.CheckStaging(store.EnvStaging, "https://other.example/directory"); !errors.Is(err, ErrEnvironment) {
		t.Errorf("a staging profile whose directory is no longer listed: %v", err)
	}
}

type fakeResolver map[string]string

func TestLabCADirectoryReclassifiedAfterAddressChanges(t *testing.T) {
	lab, err := netguard.ParseAddressList([]string{"10.99.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	r := fakeResolver{"ca.lab.example": "10.99.0.5"}
	g := &netguard.Guard{Resolver: r}
	env := Environments{LabDevices: lab}
	const directory = "https://ca.lab.example/directory"
	if got, err := env.ClassifyCA(t.Context(), g, directory); err != nil || got != store.EnvLab {
		t.Fatalf("initial classification: %q, %v", got, err)
	}
	r["ca.lab.example"] = "192.168.218.50"
	if got, err := env.ClassifyCA(t.Context(), g, directory); err != nil || got != store.EnvProduction {
		t.Fatalf("classification after resolution changed: %q, %v", got, err)
	}
}

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	a, ok := f[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return []netip.Addr{netip.MustParseAddr(a)}, nil
}

// Finding 5 of the second review: a name in one environment's list must not
// lead to a device of another environment, and the lists must not overlap.
func TestEnvironmentListsDoNotOverlapAndHostsStayInTheirNetworks(t *testing.T) {
	parse := func(e ...string) netguard.AddressList {
		l, err := netguard.ParseAddressList(e)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	for name, e := range map[string]Environments{
		"lab inside production": {LabDevices: parse("10.1.2.0/24"), ProductionDevices: parse("10.1.0.0/16")},
		"staging and lab equal": {LabDevices: parse("10.2.0.0/16"), StagingDevices: parse("10.2.0.0/16")},
		"one single address":    {StagingDevices: parse("10.3.0.9"), ProductionDevices: parse("10.3.0.0/24")},
	} {
		if _, err := e.Validated(); err == nil {
			t.Errorf("%s: overlapping lists were accepted", name)
		}
	}
	// A host name is judged by the address it resolves to: one that leads into
	// another environment's network is refused, whatever list it is used with.
	e, err := Environments{LabDevices: parse("10.1.0.0/16"), ProductionDevices: parse("10.9.0.0/16")}.Validated()
	if err != nil {
		t.Fatal(err)
	}
	lab := e.DevicePolicy(store.EnvLab, false)
	if err := lab.Check("lab-fw.example", netip.MustParseAddr("10.9.9.9")); err == nil {
		t.Error("a name resolving into the production list reached it from a lab profile")
	}
	if err := lab.Check("lab-fw.example", netip.MustParseAddr("10.77.0.1")); err == nil {
		t.Error("a name resolving outside the lab list was accepted")
	}
	if err := lab.Check("lab-fw.example", netip.MustParseAddr("10.1.0.7")); err != nil {
		t.Errorf("a name resolving into the lab list: %v", err)
	}
	if err := lab.Check("10.1.4.4", netip.MustParseAddr("10.1.4.4")); err != nil {
		t.Errorf("a listed address: %v", err)
	}
}

func TestRetryingAFirstSetupNeedsManageAndOtherRetriesAreUnchanged(t *testing.T) {
	for _, kind := range []string{"", "deploy", "issue", "rollback", "worker_inspection"} {
		if got := RetryAction(kind, InitializeBindingAction); got != Manage {
			t.Fatalf("retrying a %q first setup needs %s, want manage", kind, got)
		}
	}
	if Allow(Operator, RetryAction("deploy", InitializeBindingAction)) || !Allow(Admin, RetryAction("deploy", InitializeBindingAction)) {
		t.Fatal("only an administrator may retry a first setup")
	}
	unchanged := []struct {
		kind, action string
		want         Action
	}{
		{"issue", "force_renew", ForceRenew}, {"issue", "issue", Issue}, {"rollback", "rollback", Rollback},
		{"deploy", "import_only", Manage}, {"retire_import", "", Manage}, {"deploy", "deliver", Deploy}, {"deploy", "", Deploy},
	}
	for _, c := range unchanged {
		if got := RetryAction(c.kind, c.action); got != c.want {
			t.Fatalf("RetryAction(%q, %q) = %s, want %s", c.kind, c.action, got, c.want)
		}
	}
}
