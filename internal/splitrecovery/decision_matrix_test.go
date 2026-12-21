package splitrecovery

import "testing"

// A preparing platform can accompany either committed original role. Keep all
// other evidence fixed when comparing the two sides of the interruption.
func TestDecideInterruptedRoleChange(t *testing.T) {
	cases := []struct {
		name          string
		change        func(*Evidence)
		before, after Decision
	}{
		{"different valid intended cell", func(e *Evidence) {
			// Before the flip the original must still identify the installation;
			// only after the flip must it identify this particular intended cell.
			e.CellInstanceID = foreign
		}, AbortPreparation, Blocked},
		{"role and physical identity from opposite sides", func(e *Evidence) {
			if e.Original.Role.Role == "combined" {
				e.Original.InstanceID = cell
			} else {
				e.Original.InstanceID = installation
			}
		}, Blocked, Blocked},
		{"consistent but malformed cell identity", func(e *Evidence) {
			e.CellInstanceID = "inst_short"
			if e.Original.Role.Role == "tenant" {
				e.Original.InstanceID = e.CellInstanceID
			}
		}, Blocked, Blocked},
		{"consistent but malformed installation identity", func(e *Evidence) {
			e.InstallationID, e.Platform.InstanceID = "inst_short", "inst_short"
			if e.Original.Role.Role == "combined" {
				e.Original.InstanceID = e.InstallationID
			} else {
				e.Original.Role.PlatformInstanceID = e.InstallationID
			}
		}, Blocked, Blocked},
		{"platform carries original role", func(e *Evidence) {
			e.Platform.Role = e.Original.Role
		}, Blocked, Blocked},
		{"active platform without either proof", func(e *Evidence) {
			e.Platform.Role.Preparing = false
			e.PreparationVerified = false
		}, Blocked, Blocked},
		{"completion alone while still preparing", func(e *Evidence) {
			e.PreparationVerified, e.CompletionVerified = false, true
		}, Blocked, Blocked},
		{"negative generation", func(e *Evidence) {
			e.Tenants[0].Generation = -1
		}, Blocked, Blocked},
		{"two generations for the same default", func(e *Evidence) {
			restored := e.Tenants[0]
			restored.Generation++
			e.Tenants = append(e.Tenants, restored)
		}, Blocked, Blocked},
		{"only registry schema stale", func(e *Evidence) {
			e.Tenants[0].SchemaVersion--
		}, Blocked, Blocked},
		{"platform and registry agree on stale schema", func(e *Evidence) {
			e.Platform.SchemaVersion--
			e.Tenants[0].SchemaVersion--
		}, Blocked, Blocked},
		{"platform schema ahead of binary", func(e *Evidence) {
			e.Platform.SchemaVersion++
		}, Blocked, Blocked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, side := range []struct {
				name        string
				phase, want Decision
			}{
				{"before", AbortPreparation, tc.before},
				{"after", FinishActivation, tc.after},
			} {
				t.Run(side.name, func(t *testing.T) {
					e := snapshot(t, side.phase)
					tc.change(&e)
					if got := Decide(e); got != side.want {
						t.Fatalf("got decision %d, want %d", got, side.want)
					}
				})
			}
		})
	}
}
