package splitrecovery

import (
	"strings"
	"testing"
)

func TestDecideFlipOriginalBindings(t *testing.T) {
	w := testFlip(t)
	combined, tenant := flipObservation(t, AbortPreparation), flipObservation(t, FinishActivation)
	for name, change := range map[string]func(*FlipEvidence){
		"Combined at F":                      func(e *FlipEvidence) { e.OriginalHead = tenant.OriginalHead },
		"Combined without projection":        func(e *FlipEvidence) { e.CombinedProjectionMAC = [32]byte{} },
		"Combined drift at B":                func(e *FlipEvidence) { e.CombinedProjectionMAC[0] ^= 1 },
		"Combined and cell proof":            func(e *FlipEvidence) { e.Cell = tenant.Cell },
		"Combined with F inventory":          func(e *FlipEvidence) { e.Cell.CellInventoryMAC = tenant.Cell.CellInventoryMAC },
		"Combined and partial cell data":     func(e *FlipEvidence) { e.Cell.RetainedCount = 1 },
		"Combined with foreign planned cell": func(e *FlipEvidence) { e.CellInstanceID = foreign },
	} {
		t.Run(name, func(t *testing.T) {
			e := flipObservation(t, AbortPreparation)
			change(&e)
			if got := DecideFlip(w, e); got != Blocked {
				t.Fatalf("inconsistent Combined accepted as %d", got)
			}
		})
	}
	for name, change := range map[string]func(*FlipEvidence){
		"Tenant at B":                     func(e *FlipEvidence) { e.OriginalHead = combined.OriginalHead },
		"X at same sequence as F":         func(e *FlipEvidence) { e.OriginalHead.Hash = strings.Repeat("9", 64) },
		"Combined projection on cell":     func(e *FlipEvidence) { e.CombinedProjectionMAC = combined.CombinedProjectionMAC },
		"cell missing":                    func(e *FlipEvidence) { e.Cell = FlipCellEvidence{} },
		"cell unverified":                 func(e *FlipEvidence) { e.Cell.Verified = false },
		"event time":                      func(e *FlipEvidence) { e.Cell.FlipMS++ },
		"retained absent":                 func(e *FlipEvidence) { e.Cell.RetainedSHA256 = [32]byte{} },
		"retained drift":                  func(e *FlipEvidence) { e.Cell.RetainedSHA256[0] ^= 1 },
		"omitted probe":                   func(e *FlipEvidence) { e.Cell.RetainedCount-- },
		"extra box":                       func(e *FlipEvidence) { e.Cell.RetainedCount++ },
		"ownership":                       func(e *FlipEvidence) { e.Cell.RetainedReferencesSHA256[0] ^= 1 },
		"users":                           func(e *FlipEvidence) { e.Cell.CellUsersMAC[31] ^= 1 },
		"references":                      func(e *FlipEvidence) { e.Cell.CellReferencesMAC[0] ^= 1 },
		"missing full cell inventory":     func(e *FlipEvidence) { e.Cell.CellInventoryMAC = [32]byte{} },
		"changed full cell inventory":     func(e *FlipEvidence) { e.Cell.CellInventoryMAC[31] ^= 1 },
		"partial projection as inventory": func(e *FlipEvidence) { e.Cell.CellInventoryMAC = e.Cell.CellReferencesMAC },
		"mixed MACs": func(e *FlipEvidence) {
			e.Cell.CellUsersMAC, e.Cell.CellReferencesMAC = e.Cell.CellReferencesMAC, e.Cell.CellUsersMAC
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := flipObservation(t, FinishActivation)
			change(&e)
			if got := DecideFlip(w, e); got != Blocked {
				t.Fatalf("inconsistent tenant accepted as %d", got)
			}
		})
	}
}

func TestDecideFlipRequiresV2Inventory(t *testing.T) {
	w := testFlip(t)
	w.CellInventoryMAC = [32]byte{}
	for _, branch := range []Decision{AbortPreparation, FinishActivation} {
		e := flipObservation(t, branch)
		e.Cell.CellInventoryMAC = [32]byte{}
		if DecideFlip(w, e) != Blocked {
			t.Fatal("missing precommit cell inventory accepted")
		}
	}
}

func TestDecideFlipIndependentIdentity(t *testing.T) {
	// Even internally consistent pairs that pass Decide cannot redefine the
	// pinned identities. Build each mismatched pair without touching the Ref.
	w := testFlip(t)
	for name, change := range map[string]func(*FlipEvidence){
		"installation": func(e *FlipEvidence) {
			e.InstallationID, e.Platform.InstanceID, e.Original.Role.PlatformInstanceID = foreign, foreign, foreign
		},
		"default": func(e *FlipEvidence) {
			e.DefaultID, e.Tenants[0].ID, e.Original.Role.TenantID = otherID, otherID, otherID
		},
		"cell": func(e *FlipEvidence) { e.CellInstanceID, e.Original.InstanceID = foreign, foreign },
	} {
		t.Run(name, func(t *testing.T) {
			e := flipObservation(t, FinishActivation)
			change(&e)
			if Decide(e.Evidence) != FinishActivation || DecideFlip(w, e) != Blocked {
				t.Fatal("expected a self-consistent pair outside the authenticated attempt")
			}
		})
	}
}

func TestDecideFlipInvalidMatchingInputs(t *testing.T) {
	// Even equal observations and purported expectations cannot establish
	// impossible boundaries. Simulate a caller supplying both incorrectly.
	for name, change := range map[string]func(*FlipWitness){
		"Q rows":     func(w *FlipWitness) { w.Ref.Prepared.PlatformHead.Rows-- },
		"Q sequence": func(w *FlipWitness) { w.Ref.Prepared.PlatformHead.Rows++; w.Ref.Prepared.PlatformHead.Seq++ },
		"B rows":     func(w *FlipWitness) { w.Ref.Prepared.CombinedHead.Rows-- },
		"B and F shifted": func(w *FlipWitness) {
			w.Ref.Prepared.CombinedHead.Seq++
			w.Ref.Prepared.CombinedHead.Rows++
			w.FlipHead.Seq++
			w.FlipHead.Rows++
		},
		"B as Q":                        func(w *FlipWitness) { w.Ref.Prepared.PlatformHead.Hash = w.Ref.Prepared.CombinedHead.Hash },
		"H as B":                        func(w *FlipWitness) { w.Ref.Prepared.CombinedHead.Hash = w.Ref.Prepared.Intent.ChainHead.Hash },
		"H as Q":                        func(w *FlipWitness) { w.Ref.Prepared.PlatformHead.Hash = w.Ref.Prepared.Intent.ChainHead.Hash },
		"prior to staging":              func(w *FlipWitness) { w.FlipMS = w.ChangedMS - 1 },
		"at historical deadline":        func(w *FlipWitness) { w.FlipMS = w.Ref.Plan.DeadlineMS },
		"missing historical projection": func(w *FlipWitness) { w.CombinedProjectionMAC = [32]byte{} },
		"terminal register":             func(w *FlipWitness) { w.Phase, w.Revision = "completed", 4 },
	} {
		t.Run(name, func(t *testing.T) {
			w, e := testFlip(t), flipObservation(t, FinishActivation)
			change(&w)
			e.Ref, e.PlatformHead, e.OriginalHead = w.Ref, w.Ref.Prepared.PlatformHead, w.FlipHead
			e.Phase, e.Revision, e.Cell.FlipMS = w.Phase, w.Revision, w.FlipMS
			if got := DecideFlip(w, e); got != Blocked {
				t.Fatalf("invalid matching inputs accepted as %d", got)
			}
		})
	}
}

func TestDecideFlipHistoricalWindow(t *testing.T) {
	// Synthetic times just after the Unix epoch. Diagnosis
	// has no present-time input and does not reopen the execution window.
	w := testFlip(t)
	w.FlipMS = w.Ref.Plan.DeadlineMS - 1
	w.RetainedCount = 1
	e := flipObservation(t, FinishActivation)
	e.Cell.FlipMS, e.Cell.RetainedCount = 60999, 1
	if DecideFlip(w, e) != FinishActivation || DecideFlip(w, flipObservation(t, AbortPreparation)) != AbortPreparation {
		t.Fatal("historically timely witness rejected at diagnosis")
	}
}
