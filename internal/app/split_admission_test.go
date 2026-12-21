package app

import (
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Test only the event boundary. No approval row exists: these events alone
// must never produce a usable intent. Roll back every synthetic sequence.
func testAdmissionEvents(t *testing.T, db *store.DB, journal *audit.Writer, p splitrecovery.Plan) {
	t.Helper()
	ctx := t.Context()
	digest, err := p.Digest()
	splitCheck(t, err)
	spent := approval.SpentSplit{Plan: p, Actor: p.AdminID, AttemptID: p.AttemptID, Digest: digest,
		CreatedMS: p.PreviewMS, UsedMS: p.PreviewMS, ExpiresMS: p.DeadlineMS}
	stop := errors.New("rollback test events")
	for _, scenario := range []string{"ordered", "swapped", "otherActor", "otherPlan", "authorizationBeforeUse", "missing"} {
		t.Run(scenario, func(t *testing.T) {
			events := []audit.Event{
				{Actor: p.AdminID, Action: "approval.created", ObjectType: "approval", ObjectID: p.ApprovalID},
				{Actor: p.AdminID, Action: "approval.used", ObjectType: "approval", ObjectID: p.ApprovalID},
				splitAuthorizationEvent(spent),
			}
			switch scenario {
			case "swapped":
				events[0], events[1] = events[1], events[0]
			case "otherActor":
				events[1].Actor = store.NewID("usr")
			case "otherPlan":
				events[2].Detail["plan_sha256"] = p.H0.Hash
			case "missing":
				events = events[:2]
			}
			err := db.Tx(ctx, func(tx *sql.Tx) error {
				for n, event := range events {
					w := journal
					if scenario == "authorizationBeforeUse" && n == 1 {
						w = audit.New(db, clock.NewFake(time.UnixMilli(p.PreviewMS+1000)))
					}
					if err := w.AppendTx(ctx, tx, event); err != nil {
						return err
					}
				}
				if splitAdmissionEvents(ctx, tx, spent) != (scenario == "ordered") {
					return errors.New("wrong event boundary")
				}
				if i, err := splitAdmissionIntent(ctx, tx, spent, p.PreviewMS); err == nil || i != (splitrecovery.Intent{}) {
					return errors.New("events substituted for approval")
				}
				return stop
			})
			if !errors.Is(err, stop) {
				t.Fatal(err)
			}
		})
	}
}
