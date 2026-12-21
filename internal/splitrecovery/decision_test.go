package splitrecovery

import (
	"reflect"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	installation = "inst_111111111111111111111111"
	cell         = "inst_222222222222222222222222"
	foreign      = "inst_333333333333333333333333"
	defaultID    = "tenant_aaaaaaaaaaaaaaaaaaaaaaaa"
	otherID      = "tenant_bbbbbbbbbbbbbbbbbbbbbbbb"
)

func snapshot(t *testing.T, phase Decision) Evidence {
	t.Helper()
	version, err := store.LatestSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	e := Evidence{
		InstallationID: installation,
		Original: Database{
			Role: store.DatabaseRole{Role: "combined"}, InstanceID: installation,
			SchemaVersion: version, Verified: true,
		},
	}
	if phase == Combined {
		e.PlatformAbsent = true
		return e
	}
	e.DefaultID, e.CellInstanceID = defaultID, cell
	e.PreparationVerified = true
	e.Platform = Database{
		Role: store.DatabaseRole{Role: "platform", Preparing: true}, InstanceID: installation,
		SchemaVersion: version, Verified: true,
	}
	e.Tenants = []store.Tenant{{ID: defaultID, Name: "Example", Default: true, State: "active", Generation: 1, SchemaVersion: version}}
	if phase == AbortPreparation {
		return e
	}
	e.Original.Role = store.DatabaseRole{Role: "tenant", TenantID: defaultID, PlatformInstanceID: installation}
	e.Original.InstanceID = cell
	if phase == Split {
		e.Platform.Role.Preparing = false
		e.CompletionVerified = true
	}
	return e
}

func TestDecisionPoint(t *testing.T) {
	var zero Decision
	if zero != Blocked || Decide(Evidence{}) != Blocked {
		t.Fatal("zero values must block")
	}
	for _, want := range []Decision{Combined, AbortPreparation, FinishActivation, Split} {
		e := snapshot(t, want)
		before := snapshot(t, want)
		for range 2 {
			if got := Decide(e); got != want {
				t.Fatalf("phase %d: got %d", want, got)
			}
			if !reflect.DeepEqual(e, before) {
				t.Fatal("decision changed the supplied snapshot")
			}
		}
	}
}

func TestCombinedNeedsPositiveAbsence(t *testing.T) {
	for name, change := range map[string]func(*Evidence){
		"unknown presence":  func(e *Evidence) { e.PlatformAbsent = false },
		"platform fragment": func(e *Evidence) { e.Platform.InstanceID = installation },
		"registry fragment": func(e *Evidence) { e.Tenants = []store.Tenant{{}} },
		"intent default":    func(e *Evidence) { e.DefaultID = defaultID },
		"intent instance":   func(e *Evidence) { e.CellInstanceID = cell },
		"preparation":       func(e *Evidence) { e.PreparationVerified = true },
		"completion":        func(e *Evidence) { e.CompletionVerified = true },
		"orphaned tenant": func(e *Evidence) {
			e.Original = snapshot(t, FinishActivation).Original
		},
	} {
		e := snapshot(t, Combined)
		change(&e)
		if got := Decide(e); got != Blocked {
			t.Errorf("%s: got %d", name, got)
		}
	}
}

func TestOriginalMustBeProven(t *testing.T) {
	for _, phase := range []Decision{Combined, AbortPreparation, FinishActivation, Split} {
		for name, change := range map[string]func(*Evidence){
			"unverified":       func(e *Evidence) { e.Original.Verified = false },
			"unknown role":     func(e *Evidence) { e.Original.Role.Role = "" },
			"wrong role":       func(e *Evidence) { e.Original.Role.Role = "platform" },
			"preparing":        func(e *Evidence) { e.Original.Role.Preparing = true },
			"tenant link":      func(e *Evidence) { e.Original.Role.TenantID = otherID },
			"platform link":    func(e *Evidence) { e.Original.Role.PlatformInstanceID = foreign },
			"missing instance": func(e *Evidence) { e.Original.InstanceID = "" },
			"foreign instance": func(e *Evidence) { e.Original.InstanceID = foreign },
			"missing binding":  func(e *Evidence) { e.InstallationID = "" },
			"foreign binding":  func(e *Evidence) { e.InstallationID = foreign },
			"unknown schema":   func(e *Evidence) { e.Original.SchemaVersion = 0 },
			"old schema":       func(e *Evidence) { e.Original.SchemaVersion-- },
			"future schema":    func(e *Evidence) { e.Original.SchemaVersion++ },
			"empty equal ids":  func(e *Evidence) { e.InstallationID, e.Original.InstanceID = "", "" },
		} {
			e := snapshot(t, phase)
			change(&e)
			if got := Decide(e); got != Blocked {
				t.Errorf("phase %d, %s: got %d", phase, name, got)
			}
		}
	}
}

func TestPlatformAndIntentMustMatch(t *testing.T) {
	for _, phase := range []Decision{AbortPreparation, FinishActivation, Split} {
		for name, change := range map[string]func(*Evidence){
			"absence conflicts":   func(e *Evidence) { e.PlatformAbsent = true },
			"no platform":         func(e *Evidence) { e.Platform = Database{} },
			"unverified platform": func(e *Evidence) { e.Platform.Verified = false },
			"unproven intent":     func(e *Evidence) { e.PreparationVerified = false },
			"completion conflict": func(e *Evidence) { e.CompletionVerified = !e.CompletionVerified },
			"wrong phase":         func(e *Evidence) { e.Platform.Role.Preparing = !e.Platform.Role.Preparing },
			"not platform":        func(e *Evidence) { e.Platform.Role.Role = "combined" },
			"stray tenant link":   func(e *Evidence) { e.Platform.Role.TenantID = defaultID },
			"stray platform link": func(e *Evidence) { e.Platform.Role.PlatformInstanceID = installation },
			"foreign platform":    func(e *Evidence) { e.Platform.InstanceID = foreign },
			"old platform":        func(e *Evidence) { e.Platform.SchemaVersion-- },
			"missing cell id":     func(e *Evidence) { e.CellInstanceID = "" },
			"missing default id":  func(e *Evidence) { e.DefaultID = "" },
			"foreign default id":  func(e *Evidence) { e.DefaultID = otherID },
			"missing registry":    func(e *Evidence) { e.Tenants = nil },
			"duplicate default":   func(e *Evidence) { e.Tenants = append(e.Tenants, e.Tenants[0]) },
			"additional tenant": func(e *Evidence) {
				other := e.Tenants[0]
				other.ID, other.Default = otherID, false
				e.Tenants = append(e.Tenants, other)
			},
			"wrong row":       func(e *Evidence) { e.Tenants[0].ID = otherID },
			"not default":     func(e *Evidence) { e.Tenants[0].Default = false },
			"unknown state":   func(e *Evidence) { e.Tenants[0].State = "" },
			"suspended":       func(e *Evidence) { e.Tenants[0].State = "suspended" },
			"deleted":         func(e *Evidence) { e.Tenants[0].State = "deleted" },
			"no generation":   func(e *Evidence) { e.Tenants[0].Generation = 0 },
			"restored":        func(e *Evidence) { e.Tenants[0].Generation = 2 },
			"registry schema": func(e *Evidence) { e.Tenants[0].SchemaVersion++ },
			"stale set": func(e *Evidence) {
				e.Original.SchemaVersion--
				e.Platform.SchemaVersion--
				e.Tenants[0].SchemaVersion--
			},
			"same database identity": func(e *Evidence) {
				e.Original.InstanceID, e.CellInstanceID = installation, installation
			},
			"reserved default": func(e *Evidence) {
				e.DefaultID, e.Tenants[0].ID = store.PlatformTarget, store.PlatformTarget
				if phase != AbortPreparation {
					e.Original.Role.TenantID = store.PlatformTarget
				}
			},
		} {
			e := snapshot(t, phase)
			change(&e)
			if got := Decide(e); got != Blocked {
				t.Errorf("phase %d, %s: got %d", phase, name, got)
			}
		}
	}
}

func TestActivePlatformCannotOverrideCombined(t *testing.T) {
	e := snapshot(t, Split)
	e.Original = snapshot(t, Combined).Original
	if got := Decide(e); got != Blocked {
		t.Fatalf("active platform alongside combined: got %d", got)
	}
}
