package app

import (
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Pairing commits the permit before the binding. The clean-up in between must
// leave it, and still end one whose binding was removed.
func TestCleanUpLeavesAPermitWhoseBindingIsBeingStored(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 1)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	shared := a.splitCells[0].shared
	splitCheck(t, a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
		return shared.grant(ctx, tx, []store.ConsolePermit{{BindingID: "bnd_new", CertificateID: "crt_new", ConsoleName: "console.example.test", GrantedBy: "usr_a"}})
	}))
	left := func() int {
		shared.follow(ctx)
		rows, err := store.ConsolePermits(ctx, a.Platform.DB.SQL(), shared.tenant)
		splitCheck(t, err)
		return len(rows)
	}
	if left() != 1 {
		t.Fatal("the clean-up ended a permit that was just given")
	}
	s.clk.Advance(pairingTime)
	if left() != 0 {
		t.Fatal("the permit of a removed binding stays")
	}
}

func TestAPassThatTookTooLongIsNoInternalError(t *testing.T) {
	t.Parallel()
	a := newInitializedSite(t).open()
	defer func() { splitCheck(t, a.Close()) }()
	message := func() (text string) {
		splitCheck(t, a.DB.SQL().QueryRowContext(t.Context(), `SELECT message FROM alerts WHERE condition=? AND state='open'`, engine.ConditionPassPanicked).Scan(&text))
		return text
	}
	a.passFailed(t.Context(), "schedule", &processwork.Panic{What: "late", Late: true})
	if m := message(); strings.Contains(m, "nternal error") || !strings.HasPrefix(m, "VERNIMP stopped the schedule of renewals, deliveries and checks after 15 minutes") {
		t.Error(m)
	}
	a.passFailed(t.Context(), "schedule", processwork.Recovered(errors.New("x")))
	if m := message(); !strings.HasPrefix(m, "Internal error in the schedule") {
		t.Error(m)
	}
}
