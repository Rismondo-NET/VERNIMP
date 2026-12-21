// Package splitrecovery classifies offline snapshots during initial tenant
// activation. It neither performs recovery nor authorizes serving requests.
package splitrecovery

import (
	"regexp"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Decision selects the next check or reconciliation path, not a side effect.
type Decision uint8

const (
	Blocked          Decision = iota // Unknown, incomplete or contradictory evidence.
	Combined                         // Check ordinary combined startup.
	AbortPreparation                 // Reconcile the uncommitted preparation, then inspect again.
	FinishActivation                 // Continue post-commit work only; never repeat the flip.
	Split                            // Check split startup after proven completion.
)

// Database describes one existing file. Verified requires a consistent read
// under the maintenance locks, including file identity, schema history, key
// and audit evidence appropriate to the phase. A failed read is not absence.
type Database struct {
	Role          store.DatabaseRole
	InstanceID    string
	SchemaVersion int
	Verified      bool
}

// Evidence must come from the same locked inspection. InstallationID comes
// from trusted inventory. DefaultID and CellInstanceID come from the verified
// activation intent, not from the rows being compared against it.
type Evidence struct {
	InstallationID, DefaultID, CellInstanceID string
	Original, Platform                        Database
	Tenants                                   []store.Tenant // Complete registry, not a filtered lookup.

	// PlatformAbsent proves absence of the platform, sidecars and outstanding
	// activation work. It is mutually exclusive with any preparation evidence.
	PlatformAbsent bool
	// PreparationVerified binds this preparation, backup and wrapped key
	// evidence to the same intent. CompletionVerified additionally attests
	// the durable finish steps; clearing Preparing alone is insufficient.
	PreparationVerified, CompletionVerified bool
}

// Match the identities accepted by the backup and updater member formats.
var (
	instanceID = regexp.MustCompile(`^inst_[0-9a-f]{24}$`)
	tenantID   = regexp.MustCompile(`^[a-z]{1,16}_[0-9a-f]{24}$`)
)

// Decide uses the committed role of the original file as the sole flip
// decision. This matrix is limited to the initial generation and its single
// default tenant. Later restores and expanded registries need their own
// inventory checks; the original file alone no longer proves the live set.
func Decide(e Evidence) Decision {
	// LatestSchemaVersion inspects the binary's embedded migration list only.
	latest, err := store.LatestSchemaVersion()
	if err != nil || !e.Original.Verified || e.Original.SchemaVersion != latest || !instanceID.MatchString(e.InstallationID) {
		return Blocked
	}
	combined := e.Original.Role == (store.DatabaseRole{Role: "combined"}) && e.Original.InstanceID == e.InstallationID
	if e.PlatformAbsent {
		if combined && e.Platform == (Database{}) && len(e.Tenants) == 0 &&
			e.DefaultID == "" && e.CellInstanceID == "" && !e.PreparationVerified && !e.CompletionVerified {
			return Combined
		}
		return Blocked
	}

	if !e.PreparationVerified || !e.Platform.Verified || e.Platform.SchemaVersion != latest ||
		e.Platform.InstanceID != e.InstallationID || !instanceID.MatchString(e.CellInstanceID) ||
		e.CellInstanceID == e.InstallationID || !tenantID.MatchString(e.DefaultID) || len(e.Tenants) != 1 {
		return Blocked
	}
	row := e.Tenants[0]
	if !row.Default || row.ID != e.DefaultID || row.State != "active" || row.Generation != 1 || row.SchemaVersion != latest {
		return Blocked
	}
	tenant := store.DatabaseRole{Role: "tenant", TenantID: e.DefaultID, PlatformInstanceID: e.InstallationID}
	flipped := e.Original.Role == tenant && e.Original.InstanceID == e.CellInstanceID
	switch e.Platform.Role {
	case store.DatabaseRole{Role: "platform", Preparing: true}:
		if e.CompletionVerified {
			return Blocked
		}
		if combined {
			return AbortPreparation
		}
		if flipped {
			return FinishActivation
		}
	case store.DatabaseRole{Role: "platform"}:
		if flipped && e.CompletionVerified {
			return Split
		}
	}
	return Blocked
}
