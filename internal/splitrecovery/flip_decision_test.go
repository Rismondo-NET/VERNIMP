package splitrecovery

import (
	"crypto/sha256"
	"reflect"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Separate synthetic observations. No actual database, witness file or clock.
func flipObservation(t *testing.T, branch Decision) FlipEvidence {
	t.Helper()
	sum := func(label string) [32]byte { return sha256.Sum256([]byte("synthetic flip " + label)) }
	p, _ := testPlan(t)
	d, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	e := FlipEvidence{
		Evidence: snapshot(t, branch),
		Ref: FlipRef{
			Plan: p, Digest: d, Prepared: testPrepared(), OrderSHA256: sum("order"),
			OriginalPathSHA256: sum("original path"), StagedPathSHA256: sum("staged path"),
			PlatformPathSHA256: sum("platform path"), ArchivePathSHA256: sum("archive path"),
			RedundantKeyPathSHA256: sum("redundant path"), ReceiptSHA256: sum("receipt"),
			ArchiveSHA256: sum("archive"), RedundantKeySHA256: sum("redundant envelope"),
		},
		WitnessVerified: true, HistoryVerified: true, Progress: FlipReserved,
		Phase: "staging_started", Revision: 3, AdmittedMS: 2000, ChangedMS: 3000,
		PlatformHead:       audit.Head{Seq: 2, Rows: 2, Hash: strings.Repeat("a", 64)},
		PlatformPathSHA256: sum("staged path"), PlatformInventoryMAC: sum("platform"),
	}
	e.Tenants[0].Name = testIntent().TenantName
	if branch == AbortPreparation {
		e.OriginalHead = audit.Head{Seq: 9, Rows: 9, Hash: strings.Repeat("b", 64)}
		e.CombinedProjectionMAC = sum("combined")
	} else {
		e.OriginalHead = audit.Head{Seq: 10, Rows: 10, Hash: strings.Repeat("c", 64)}
		e.Cell = FlipCellEvidence{
			Verified: true, FlipMS: 4000, RetainedCount: 2, RetainedSHA256: sum("boxes"), CellInventoryMAC: sum("cell inventory"),
			RetainedReferencesSHA256: sum("ownership"), CellUsersMAC: sum("users"), CellReferencesMAC: sum("references"),
		}
	}
	return e
}

func TestDecideFlipProgress(t *testing.T) {
	w := testFlip(t)
	if DecideFlip(w, FlipEvidence{}) != Blocked || DecideFlip(FlipWitness{}, flipObservation(t, FinishActivation)) != Blocked {
		t.Fatal("witness or observation alone was sufficient")
	}
	for _, tc := range []struct {
		name             string
		progress         FlipProgress
		canonical        bool
		combined, tenant Decision
	}{
		{"unknown", 0, false, Blocked, Blocked},
		{"uncertain staged", FlipReserved, false, AbortPreparation, FinishActivation},
		{"unproved publication", FlipReserved, true, Blocked, Blocked},
		{"confirmed F", FlipConfirmed, false, Blocked, FinishActivation},
		{"F without publication proof", FlipConfirmed, true, Blocked, Blocked},
		{"published but staged", FlipPublished, false, Blocked, Blocked},
		{"published canonical", FlipPublished, true, Blocked, FinishActivation},
		{"unsupported", 255, true, Blocked, Blocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for branch, want := range map[Decision]Decision{AbortPreparation: tc.combined, FinishActivation: tc.tenant} {
				e := flipObservation(t, branch)
				e.Progress = tc.progress
				if tc.canonical {
					e.PlatformPathSHA256 = e.Ref.PlatformPathSHA256
				}
				before := e
				before.Tenants = append([]store.Tenant(nil), e.Tenants...)
				for range 2 {
					if got := DecideFlip(w, e); got != want || !reflect.DeepEqual(e, before) {
						t.Fatalf("branch %d: got %d, want %d and unchanged evidence", branch, got, want)
					}
				}
			}
		})
	}
}

func TestDecideFlipCommonContradictions(t *testing.T) {
	w := testFlip(t)
	for name, change := range map[string]func(*FlipEvidence){
		"witness not authenticated": func(e *FlipEvidence) { e.WitnessVerified = false },
		"history unconfirmed":       func(e *FlipEvidence) { e.HistoryVerified = false },
		"preparation unconfirmed":   func(e *FlipEvidence) { e.PreparationVerified = false },
		"completion claimed":        func(e *FlipEvidence) { e.CompletionVerified = true },
		"active":                    func(e *FlipEvidence) { e.Platform.Role.Preparing = false },
		"ordinary split":            func(e *FlipEvidence) { e.Platform.Role.Preparing = false; e.CompletionVerified = true },
		"ordinary combined":         func(e *FlipEvidence) { e.Evidence = snapshot(t, Combined) },
		"absence claimed":           func(e *FlipEvidence) { e.PlatformAbsent = true },
		"original unverified":       func(e *FlipEvidence) { e.Original.Verified = false },
		"platform unverified":       func(e *FlipEvidence) { e.Platform.Verified = false },
		"original schema":           func(e *FlipEvidence) { e.Original.SchemaVersion-- },
		"platform identity":         func(e *FlipEvidence) { e.Platform.InstanceID = foreign },
		"original identity":         func(e *FlipEvidence) { e.Original.InstanceID = foreign },
		"original role":             func(e *FlipEvidence) { e.Original.Role = e.Platform.Role },
		"original link":             func(e *FlipEvidence) { e.Original.Role.TenantID = otherID },
		"platform link":             func(e *FlipEvidence) { e.Platform.Role.TenantID = defaultID },
		"no registry":               func(e *FlipEvidence) { e.Tenants = nil },
		"duplicate":                 func(e *FlipEvidence) { e.Tenants = append(e.Tenants, e.Tenants[0]) },
		"generation":                func(e *FlipEvidence) { e.Tenants[0].Generation++ },
		"name":                      func(e *FlipEvidence) { e.Tenants[0].Name += " II" },
		"retention":                 func(e *FlipEvidence) { e.Tenants[0].BackupRetentionDays = 1 },
		"phase":                     func(e *FlipEvidence) { e.Phase = "aborted" },
		"revision":                  func(e *FlipEvidence) { e.Revision++ },
		"admission time":            func(e *FlipEvidence) { e.AdmittedMS++ },
		"phase time":                func(e *FlipEvidence) { e.ChangedMS++ },
		"attempt":                   func(e *FlipEvidence) { e.Ref.Plan.AttemptID += "0" },
		"order":                     func(e *FlipEvidence) { e.Ref.OrderSHA256[0] ^= 1 },
		"receipt":                   func(e *FlipEvidence) { e.Ref.ReceiptSHA256[0] ^= 1 },
		"archive":                   func(e *FlipEvidence) { e.Ref.ArchiveSHA256[0] ^= 1 },
		"redundant key":             func(e *FlipEvidence) { e.Ref.RedundantKeySHA256[0] ^= 1 },
		"E":                         func(e *FlipEvidence) { e.Ref.Prepared.CellEnvelopeSHA256[0] ^= 1 },
		"B prefix":                  func(e *FlipEvidence) { e.Ref.Prepared.CombinedHead.Hash = audit.GenesisHash },
		"unknown location":          func(e *FlipEvidence) { e.PlatformPathSHA256 = [32]byte{} },
		"wrong location":            func(e *FlipEvidence) { e.PlatformPathSHA256 = e.Ref.OriginalPathSHA256 },
		"platform MAC absent":       func(e *FlipEvidence) { e.PlatformInventoryMAC = [32]byte{} },
		"platform drift":            func(e *FlipEvidence) { e.PlatformInventoryMAC[31] ^= 1 },
		"Q rows":                    func(e *FlipEvidence) { e.PlatformHead.Rows-- },
		"Q hash":                    func(e *FlipEvidence) { e.PlatformHead.Hash = strings.Repeat("1", 64) },
		"after Q":                   func(e *FlipEvidence) { e.PlatformHead.Seq++; e.PlatformHead.Rows++ },
		"original head absent":      func(e *FlipEvidence) { e.OriginalHead = audit.Head{} },
		"original rows":             func(e *FlipEvidence) { e.OriginalHead.Rows-- },
		"original hash":             func(e *FlipEvidence) { e.OriginalHead.Hash = strings.Repeat("2", 64) },
		"original suffix":           func(e *FlipEvidence) { e.OriginalHead.Seq++; e.OriginalHead.Rows++ },
	} {
		t.Run(name, func(t *testing.T) {
			for _, branch := range []Decision{AbortPreparation, FinishActivation} {
				e := flipObservation(t, branch)
				change(&e)
				if got := DecideFlip(w, e); got != Blocked {
					t.Fatalf("branch %d accepted as %d", branch, got)
				}
			}
		})
	}
}
