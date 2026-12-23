package audit

import (
	"context"
	"database/sql"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// How a session's entry, switch and exit reach the logs:
//
//   - The platform decides alone. Its row commits together with the session and
//     is the only proof. No tenant's file is touched inside that transaction,
//     so a locked, slow or damaged one delays nobody.
//   - The same row is the order for the tenants it names. Each of them copies
//     it right after the commit, or later: in its next background pass, or
//     before it opens again. The correlation keeps a copy from being repeated.

// TenantJournal is a write-only binding installed at construction, not a cell
// resolver. Ready checks the running generation's stop flags, without acquiring
// a second platform connection: the caller may hold its write transaction.
type TenantJournal struct {
	Writer     *Writer
	Generation int
	Default    bool
	Ready      func() bool
	// Enter keeps the tenant from being suspended or restored while its log is
	// written. Nil needs no hold.
	Enter func() (leave func(), ok bool)
}

// BindTenantJournals replaces the open tenants as a whole. The caller never
// writes to a map it has bound.
func (w *Writer) BindTenantJournals(journals map[string]TenantJournal) {
	if w.tenants.Swap(&journals) == nil {
		w.db.Follow(w.followSessions) // once: the first call is before serving
	}
}

func (w *Writer) journal(ctx context.Context, tx store.Querier, id string) (*Writer, error) {
	row, err := store.GetTenant(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	var j TenantJournal
	ok := false
	if open := w.tenants.Load(); open != nil {
		j, ok = (*open)[id]
	}
	if !ok || j.Generation != row.Generation || j.Default != row.Default || row.State != "active" || !j.Ready() {
		return nil, nil
	}
	return j.Writer, nil
}

// LoginTenant chooses another allowed destination only if the preferred cell
// is not running.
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

type platformAdministratorKey struct{}

// ByPlatformAdministrator marks the entries of ctx: the person may enter the
// tenant because they administer the platform. The tenant's administrators see
// these entries.
func ByPlatformAdministrator(ctx context.Context, yes bool) context.Context {
	return context.WithValue(ctx, platformAdministratorKey{}, yes)
}

// SessionEntry records an entry or a switch in the caller's platform
// transaction. The tenants copy it after the commit.
func (w *Writer) SessionEntry(ctx context.Context, tx *sql.Tx, actor, from, to string) error {
	ctx = WithoutActingTeam(ctx)
	dest, err := w.journal(ctx, tx, to)
	if err != nil {
		return err
	}
	if dest == nil {
		return store.ErrConflict
	}
	action := sessionEntered
	detail := map[string]any{"correlationId": store.NewID("pair")}
	if yes, _ := ctx.Value(platformAdministratorKey{}).(bool); yes {
		detail["platformAdministrator"] = true
	}
	if from != "" {
		action = sessionSwitched
		detail["from"] = from
		source, err := w.journal(ctx, tx, from)
		if err != nil {
			return err
		}
		if source == nil {
			// Says to a reader why the exit is missing in that tenant for now.
			detail["deferredExit"] = true
		}
	}
	if err := w.AppendTx(ctx, tx, Event{Actor: actor, Action: action, ObjectType: "tenant", ObjectID: to, Detail: detail}); err != nil {
		return err
	}
	w.sessions.note(from, to)
	return nil
}

const (
	sessionEntered  = "session.tenant_entered"
	sessionSwitched = "session.tenant_switched"
	sessionEvents   = `action IN ('session.tenant_entered','session.tenant_switched') AND object_type='tenant' AND json_extract(detail,'$.correlationId') IS NOT NULL`
)

// sessionCopies is the state of the copies. A platform uses named, a tenant
// the rest. It only saves work: ReplaySessions compares the logs themselves.
type sessionCopies struct {
	mu    sync.Mutex
	named map[string]bool // tenants of entries that may have committed

	replay         sync.Mutex // one replay of a tenant at a time
	platform, cell int64      // up to here both logs are known to agree
}

func (s *sessionCopies) note(ids ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.named == nil {
		s.named = map[string]bool{}
	}
	for _, id := range ids {
		if id != "" {
			s.named[id] = true
		}
	}
}

func (s *sessionCopies) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := slices.Sorted(maps.Keys(s.named))
	s.named = nil
	return ids
}

// copyWait is how long the person who enters or leaves waits for the copies,
// so that the history of a healthy tenant is complete when the page opens.
const copyWait = 250 * time.Millisecond

// followSessions runs after a commit on the platform.
func (w *Writer) followSessions(ctx context.Context) {
	ids := w.sessions.take()
	if len(ids) == 0 {
		return
	}
	ctx = context.WithoutCancel(ctx)
	done := make(chan struct{})
	var copies sync.WaitGroup
	open := *w.tenants.Load()
	for _, id := range ids {
		j, ok := open[id]
		if !ok || !j.Ready() {
			continue
		}
		leave := func() {}
		if j.Enter != nil {
			if leave, ok = j.Enter(); !ok {
				continue
			}
		}
		copies.Go(func() {
			defer leave()
			_ = j.Writer.ReplaySessionsSoon(ctx, w.db.SQL(), id) // a later pass tries again
		})
	}
	go func() { copies.Wait(); close(done) }()
	select {
	case <-done:
	case <-w.clk.After(copyWait):
	}
}

// MatchesTenant checks an existing binding without handing out database access.
func (w *Writer) MatchesTenant(ctx context.Context, platform store.Querier, id string, db *store.DB, writer *Writer) bool {
	j, err := w.journal(ctx, platform, id)
	return err == nil && j != nil && j == writer && j.db == db
}

// ReplaySessions copies the committed entries and exits of a tenant from the
// platform into its own log. It runs after verifying both files and before the
// tenant serves.
func (w *Writer) ReplaySessions(ctx context.Context, platform store.Querier, tenant string) error {
	w.sessions.replay.Lock()
	defer w.sessions.replay.Unlock()
	// A restored database may be older than what this process has seen.
	w.sessions.platform, w.sessions.cell = 0, 0
	return w.replaySessions(ctx, platform, tenant, w.db.Tx)
}

// ReplaySessionsSoon does the same in a running tenant and gives up at once if
// something else holds its database. The next call continues.
func (w *Writer) ReplaySessionsSoon(ctx context.Context, platform store.Querier, tenant string) (err error) {
	if !w.sessions.replay.TryLock() {
		return store.ErrBusy
	}
	defer w.sessions.replay.Unlock()
	defer processwork.Contain(ctx, &err)
	return w.replaySessions(ctx, platform, tenant, w.db.TxSoon)
}

type sessionCopy struct {
	seq, at                                int64
	actor, action, tenant, pair, direction string
}

func (w *Writer) replaySessions(ctx context.Context, platform store.Querier, tenant string, write func(context.Context, func(*sql.Tx) error) error) error {
	ctx = WithoutActingTeam(ctx)
	// Read everything first: no connection of the platform is held while the
	// tenant's file is waited for.
	last, err := store.LastAudit(ctx, platform)
	if err != nil {
		return err
	}
	due, err := sessionCopiesDue(ctx, platform, tenant, w.sessions.platform, last)
	if err != nil {
		return err
	}
	if len(due) == 0 {
		w.sessions.platform = last
		return nil
	}
	var end int64
	err = write(ctx, func(tx *sql.Tx) error {
		// Copies of these rows can only stand behind the last known agreement.
		// Older releases wrote them before the platform's row, as "intended".
		known, err := sessionCopiesKnown(ctx, tx, w.sessions.cell)
		if err != nil {
			return err
		}
		for _, c := range due {
			if known[c.pair+c.direction] {
				continue
			}
			known[c.pair+c.direction] = true
			// at is when the session changed; the row itself can be later.
			if err := w.AppendTx(ctx, tx, Event{Actor: c.actor, Action: c.action, ObjectType: "tenant", ObjectID: tenant,
				Detail: map[string]any{"correlationId": c.pair, "direction": c.direction, "at": store.T(c.at).Format(time.RFC3339)}}); err != nil {
				return err
			}
		}
		end, err = store.LastAudit(ctx, tx)
		return err
	})
	if err != nil {
		return err
	}
	w.sessions.platform, w.sessions.cell = last, end
	return nil
}

func sessionCopiesDue(ctx context.Context, platform store.Querier, tenant string, after, last int64) ([]sessionCopy, error) {
	rows, err := platform.QueryContext(ctx, `SELECT seq,ts_ms,actor,action,object_id,json_extract(detail,'$.correlationId'),coalesce(json_extract(detail,'$.from'),'')
		FROM audit_log WHERE seq>? AND seq<=? AND outcome='ok' AND `+sessionEvents+` ORDER BY seq`, after, last)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []sessionCopy
	for rows.Next() {
		var c sessionCopy
		var from string
		if err := rows.Scan(&c.seq, &c.at, &c.actor, &c.action, &c.tenant, &c.pair, &from); err != nil {
			return nil, err
		}
		if from == tenant {
			c.direction = "exit"
			out = append(out, c)
		}
		if c.tenant == tenant {
			c.direction = "enter"
			out = append(out, c)
		}
	}
	return out, rows.Err()
}

func sessionCopiesKnown(ctx context.Context, tx *sql.Tx, after int64) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT json_extract(detail,'$.correlationId')||coalesce(json_extract(detail,'$.direction'),'') FROM audit_log WHERE seq>? AND `+sessionEvents, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	known := map[string]bool{}
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		known[key] = true
	}
	return known, rows.Err()
}
