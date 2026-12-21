package splitrecovery

import "time"

// CheckWindow validates the plan and checks the caller's injected time against
// [PreviewMS, DeadlineMS). It does not authorize migration. Use only before
// the role flip; expiry must not block recovery after the commit.
func (p Plan) CheckWindow(now time.Time) error {
	if _, err := p.Canonical(); err != nil {
		return err
	}
	if now.Before(time.UnixMilli(p.PreviewMS)) || !now.Before(time.UnixMilli(p.DeadlineMS)) {
		return errPlan
	}
	return nil
}
