package approval

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Lapsed is the newest approval for an action, if it was revoked or expired
// before it was used. For a single-use one named are the objects of its Need;
// without an action it is the standing approval of the certificate. Approvals
// given before since say nothing about the work at hand.
func (s *Service) Lapsed(ctx context.Context, q store.Querier, action string, named []Ref, certificateID string, since time.Time) (Approval, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+cols+` FROM approvals WHERE created_ms>=? AND action=? AND superseded_by='' ORDER BY created_ms DESC,rowid DESC`, store.Ms(since), action)
	if err != nil {
		return Approval{}, err
	}
	all, err := collect(rows)
	if err != nil {
		return Approval{}, err
	}
	byName := func(a, b Ref) int { return strings.Compare(a.String(), b.String()) }
	named = slices.SortedFunc(slices.Values(named), byName)
	for _, a := range all {
		if action == "" && !(a.renewalStanding() && a.CertificateID == certificateID) || action != "" && !slices.Equal(slices.SortedFunc(slices.Values(a.Objects), byName), named) {
			continue
		}
		if state := a.Status(s.Clock.Now()); state == StateRevoked || state == StateExpired {
			return a, nil
		}
		break
	}
	return Approval{}, nil
}
