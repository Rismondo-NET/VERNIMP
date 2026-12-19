package audit

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// TenantJournal is a write-only binding installed at construction, not a cell
// resolver. Ready checks the running generation's stop flags, without acquiring
// a second platform connection while the caller holds its write transaction.
type TenantJournal struct {
	Writer     *Writer
	Generation int
	Default    bool
	Ready      func() bool
}

func (w *Writer) BindTenantJournals(journals map[string]TenantJournal) {
	w.tenants = journals
}

func (w *Writer) journal(ctx context.Context, tx *sql.Tx, id string) (*Writer, error) {
	row, err := store.GetTenant(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	j, ok := w.tenants[id]
	if !ok || j.Generation != row.Generation || j.Default != row.Default || row.State != "active" || !j.Ready() {
		return nil, nil
	}
	return j.Writer, nil
}

// LoginTenant chooses another allowed destination only if the preferred cell
// is unavailable. An error writing an available journal never triggers fallback.
func (w *Writer) LoginTenant(ctx context.Context, tx *sql.Tx, preferred string, allowed []string) (string, error) {
	if j, err := w.journal(ctx, tx, preferred); err != nil || j != nil {
		return preferred, err
	}
	for _, id := range allowed {
		if j, err := w.journal(ctx, tx, id); err != nil || j != nil {
			return id, err
		}
	}
	return "", store.ErrConflict
}

// SessionEntry writes tenant intents first. Only the platform transaction
// commits the binding and its success. An orphan intent is never a receipt.
func (w *Writer) SessionEntry(ctx context.Context, tx *sql.Tx, actor, from, to string) error {
	ctx = WithoutActingTeam(ctx)
	dest, err := w.journal(ctx, tx, to)
	if err != nil {
		return err
	}
	if dest == nil {
		return store.ErrConflict
	}
	action := "session.tenant_entered"
	id := store.NewID("pair")
	detail := map[string]any{"correlationId": id}
	if from != "" {
		action = "session.tenant_switched"
		detail["from"] = from
		source, err := w.journal(ctx, tx, from)
		if err != nil {
			return err
		}
		if source == nil {
			// A session must be able to leave an unavailable generation. Never
			// append to a suspect file. The committed platform row is the outbox.
			detail["deferredExit"] = true
		} else if err := source.Append(ctx, sessionSide(actor, action, from, id, "exit")); err != nil {
			return err
		}
	}
	if err := dest.Append(ctx, sessionSide(actor, action, to, id, "enter")); err != nil {
		return err
	}
	return w.AppendTx(ctx, tx, Event{Actor: actor, Action: action, ObjectType: "tenant", ObjectID: to, Detail: detail})
}

func sessionSide(actor, action, tenant, id, direction string) Event {
	return Event{Actor: actor, Action: action, ObjectType: "tenant", ObjectID: tenant, Outcome: "intended",
		Detail: map[string]any{"correlationId": id, "direction": direction}}
}

// MatchesTenant checks an existing binding without handing out database access.
func (w *Writer) MatchesTenant(ctx context.Context, tx *sql.Tx, id string, db *store.DB, writer *Writer) bool {
	j, err := w.journal(ctx, tx, id)
	return err == nil && j != nil && j == writer && j.db == db
}

// ReplayExits runs after verifying both files, before serving the cell. Read
// back by correlation so a crash or another restart cannot duplicate the exit.
func (w *Writer) ReplayExits(ctx context.Context, platform store.Querier, tenant string) error {
	ctx = WithoutActingTeam(ctx)
	rows, err := platform.QueryContext(ctx, `SELECT actor,json_extract(detail,'$.correlationId') FROM audit_log
		WHERE action='session.tenant_switched' AND outcome='ok' AND object_type='tenant'
		AND json_extract(detail,'$.deferredExit')=1 AND json_extract(detail,'$.from')=? ORDER BY seq`, tenant)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var actor, id string
		if err := rows.Scan(&actor, &id); err != nil {
			return err
		}
		if err := w.db.Tx(ctx, func(tx *sql.Tx) error {
			var exists bool
			err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_log WHERE action='session.tenant_switched'
				AND object_id=? AND json_extract(detail,'$.correlationId')=?)`, tenant, id).Scan(&exists)
			if err != nil || exists {
				return err
			}
			e := sessionSide(actor, "session.tenant_switched", tenant, id, "exit")
			e.Outcome = OutcomeOK
			return w.AppendTx(ctx, tx, e)
		}); err != nil {
			return err
		}
	}
	return rows.Err()
}
