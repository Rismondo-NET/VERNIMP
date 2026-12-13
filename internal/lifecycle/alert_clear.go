package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var alertRevisionPattern = regexp.MustCompile("^[0-9a-f]{64}$")

// ClearAlerts changes only the reader's inbox. Monitoring and jobs depend
// on open alerts, so only reconciliation can close the underlying condition.
func (a Acting) ClearAlerts(ctx context.Context, tokens []string) error {
	scope := a.teamScope()
	if !authz.Allow(scope.Global, authz.Read) && !scope.MayUseTeamAction(authz.Read) {
		return authz.ErrRole
	}
	if len(tokens) == 0 || len(tokens) > 10000 {
		return fmt.Errorf("%w: select between 1 and 10000 alerts", ErrInvalid)
	}
	wanted := make(map[string]bool, len(tokens))
	for _, token := range tokens {
		if !alertRevisionPattern.MatchString(token) {
			return fmt.Errorf("%w: invalid alert revision", ErrInvalid)
		}
		wanted[token] = true
	}
	return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		alerts, err := store.ListAlertsByState(ctx, tx, "open")
		if err != nil {
			return err
		}
		for _, alert := range alerts {
			rev := store.AlertRevision(a.who.ID, alert)
			if !wanted[rev] {
				continue
			}
			_, err := scope.AuthorizeResources(ctx, tx, authz.Read, authz.OwnedResource{Type: alert.ObjectType, ID: alert.ObjectID})
			if errors.Is(err, store.ErrNotFound) || errors.Is(err, authz.ErrRole) {
				continue
			}
			if err != nil {
				return err
			}
			if err := store.MarkAlertCleared(ctx, tx, a.who.ID, alert.ID, rev); err != nil {
				return err
			}
		}
		return nil
	})
}
