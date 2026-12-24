package httpapi

import (
	"database/sql"
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/retention"
)

func (s *Server) retentionReport(c *call) (int, any, error) {
	out, err := retention.Read(c.r.Context(), s.db(), s.Service.Clock.Now(), s.Service.Adapters)
	if err != nil {
		return failed(err)
	}
	due := map[string]bool{}
	if out.Automatic {
		candidates, err := retention.Candidates(c.r.Context(), s.db(), out.GeneratedAt, s.Service.Adapters)
		if err != nil {
			return failed(err)
		}
		for _, item := range candidates.Items {
			if item.ReceiptID != "" && item.State == "review" && item.JobID == "" {
				due[item.ReceiptID] = true
			}
		}
	}
	for n := range out.Items {
		i := &out.Items[n]
		a, err := s.Service.Adapters.Get(i.Adapter)
		if err == nil {
			if _, i.Supported = a.(adapters.ImportRetirer); i.Supported {
				i.NotChecked = a.Manifest().Capabilities.RetirementNotChecked
			}
		}
		i.Due = i.Supported && due[i.ReceiptID]
		if i.Due {
			i.Reason = "Due for fresh checks. Removal requires confirmed ownership, no references, healthy live endpoints and a valid rollback copy."
		}
		if i.JobState == "succeeded" {
			i.Reason = "Removal confirmed by device inventory. Delivery history is preserved."
		}
	}
	return ok(out)
}

func (s *Server) setRetention(c *call) (int, any, error) {
	var input struct {
		GraceDays int   `json:"graceDays"`
		Automatic *bool `json:"automatic"`
	}
	if err := decode(c, &input); err != nil {
		return failed(err)
	}
	in := retention.Policy{GraceDays: input.GraceDays}
	if in.GraceDays < 1 || in.GraceDays > 365 {
		return failed(fmt.Errorf("%w: graceDays must be between 1 and 365", lifecycle.ErrInvalid))
	}
	ctx := c.r.Context()
	err := s.Service.DB.Tx(ctx, func(tx *sql.Tx) error {
		var before int
		var automatic bool
		if err := tx.QueryRowContext(ctx, "SELECT retention_grace_days,cleanup_enabled FROM policy WHERE id=1").Scan(&before, &automatic); err != nil {
			return err
		}
		in.Automatic = automatic
		if input.Automatic != nil {
			in.Automatic = *input.Automatic
		}
		if before == in.GraceDays && automatic == in.Automatic {
			return nil
		}
		if _, err := tx.ExecContext(ctx, "UPDATE policy SET retention_grace_days=?,cleanup_enabled=? WHERE id=1", in.GraceDays, in.Automatic); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: c.user.ID, Action: "retention.policy.changed", ObjectType: "policy", ObjectID: "retention", Detail: map[string]any{"fromDays": before, "toDays": in.GraceDays, "fromAutomatic": automatic, "toAutomatic": in.Automatic}})
	})
	if err != nil {
		return failed(err)
	}
	return ok(in)
}
