package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/scep"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var alertRevisionPattern = regexp.MustCompile("^[0-9a-f]{64}$")

// ResumeDeviceEnrollment closes just the occurrence the administrator saw.
// It neither places an order nor authorizes the next request.
func (a Acting) ResumeDeviceEnrollment(ctx context.Context, id, revision string) error {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, true); err != nil {
		return err
	}
	if !alertRevisionPattern.MatchString(revision) {
		return invalid("invalid alert revision")
	}
	return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		if err := a.s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		alerts, err := store.ListAlertsByState(ctx, tx, "open")
		if err != nil {
			return err
		}
		for _, alert := range alerts {
			if alert.ID != id || alert.Condition != scep.WithheldCondition || alert.ObjectType != "certificate" ||
				store.AlertRevision(a.who.ID, alert) != revision {
				continue
			}
			if err := a.s.Audit.CloseAlertWithReason(ctx, tx, alert.ObjectType, alert.ObjectID, alert.Condition, "administrator resumed enrollment"); err != nil {
				return err
			}
			return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "device.enrollment_resumed",
				ObjectType: alert.ObjectType, ObjectID: alert.ObjectID, Detail: map[string]any{"alert": id}})
		}
		return conflictf("refresh Alerts and select the open Device certificate withheld alert")
	})
}

// AlertCertificateReadable reports whether the reader of ctx may read the
// certificate that the alert of a system names: one with an invalid window of
// its own there. The alert has its name and its ID, and the certificate can
// belong to another team than the system. One that is gone belongs to nobody.
func AlertCertificateReadable(ctx context.Context, q store.Querier, a store.Alert) (bool, error) {
	id, named := strings.CutPrefix(a.Condition, windowInvalid+":")
	if !named || a.ObjectType != "consumer" || authz.VisibleOwner(ctx, "") {
		return true, nil
	}
	cert, err := store.GetCertificate(ctx, q, id)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil && !cert.Deleted && authz.VisibleOwner(ctx, cert.OwnerTeamID), err
}

// ClearAlerts changes only the reader's inbox. It never resumes enrollment.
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
			if readable, err := AlertCertificateReadable(authz.WithReadScope(ctx, scope), tx, alert); err != nil {
				return err
			} else if !readable {
				continue
			}
			if err := store.MarkAlertCleared(ctx, tx, a.who.ID, alert.ID, rev); err != nil {
				return err
			}
		}
		return nil
	})
}
