package authn

import (
	"context"
	"database/sql"
	"os"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SAMLGuestViewerSessionPlan is for the isolated App fixture only. Hold the
// exclusive outer fence from before Decide through final readback. No listener,
// background work, publication, restore or competing writer. Independently
// verify Receipt first. Open only the selected admission; OpenViewerReader
// transfers a fresh pinned query-only handle while it is open. Close must
// restore closed admission even on cancellation or partial Open. CheckJournal
// and Check verify closed bindings and approvals after the tenant intent.
// Never re-enter the platform pool from Open, Close or a journal check.
type SAMLGuestViewerSessionPlan struct {
	Receipt          audit.Head                               `json:"-"`
	Open             func(context.Context) error              `json:"-"`
	Close            func() error                             `json:"-"`
	OpenViewerReader func(context.Context) (*store.DB, error) `json:"-"`
	CheckJournal     SAMLGuestJournalCheck                    `json:"-"`
	Check            SAMLGuestPairCheck                       `json:"-"`
}

// SAMLGuestViewerSession is in-memory only. Never log it or send it over HTTP.
type SAMLGuestViewerSession struct {
	Session *Session `json:"-"`
}

type guestViewerLogin struct {
	*guestViewerFinish
	post                  SAMLGuestStagedPlan
	selected              int
	out                   Session
	start                 int64
	pair                  string
	entry, signIn, cell   audit.Head
	enteredAt, signedInAt int64
	cellSchema            int64
	row                   store.Session
}

// StartSession consumes one actual Finish, not a receipt reconstructed from
// disk. On any error keep the outer fence: the tenant intent can outlive a
// platform rollback and the platform commit can outlive failed observation.
// Never retry this exchange, compensate or publish an unconfirmed session.
func (d SAMLGuestViewerDecision) StartSession(ctx context.Context, p SAMLGuestViewerSessionPlan) (SAMLGuestViewerSession, error) {
	var none SAMLGuestViewerSession
	a := d.bound
	if a == nil || a.started.Swap(true) {
		return none, store.ErrConflict
	}
	f := a.finished.Swap(nil)
	if f == nil || d.Head != a.head || p.Receipt != f.confirmed || p.Open == nil || p.Close == nil ||
		p.OpenViewerReader == nil || p.CheckJournal == nil || p.Check == nil || !f.fenced(ctx) || !a.sameGuest() {
		return none, store.ErrConflict
	}
	l := guestViewerLogin{guestViewerFinish: f, post: f.cells, selected: -1, start: store.Ms(a.s.Clock.Now())}
	l.post.Plan.CheckJournal, l.post.Check = p.CheckJournal, p.Check
	for n, target := range f.cells.Expected.Targets {
		if target == f.cells.Expected.Handoff.Projection.Target {
			l.selected = n
		}
	}
	if l.selected < 0 || l.start < f.finishedAt || !l.bound(ctx) || f.read(ctx) != nil || !f.fenced(ctx) || !l.bound(ctx) {
		return none, store.ErrConflict
	}
	if err := a.s.DB.Tx(ctx, func(tx *sql.Tx) error { return l.recordLogin(ctx, tx, p) }); err != nil ||
		!l.closed(ctx) || l.post.withPlatform(ctx, a.s, func(db *store.DB, pt *sql.Tx) error {
		if l.readEnteredCells(ctx, db, pt) != nil || !l.confirmLogin(ctx, pt, true) {
			return store.ErrConflict
		}
		return nil
	}) != nil || !l.closed(ctx) {
		return none, store.ErrConflict
	}
	return SAMLGuestViewerSession{Session: &l.out}, nil
}

func viewerFileTx(ctx context.Context, tx *sql.Tx, pin os.FileInfo) bool {
	var path string
	return tx.QueryRowContext(ctx, `SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&path) == nil && viewerFile(path, pin)
}

func viewerFile(path string, pin os.FileInfo) bool {
	file, err := os.Lstat(path)
	return err == nil && file.Mode().IsRegular() && os.SameFile(file, pin)
}

func (l *guestViewerLogin) bound(ctx context.Context) bool {
	if !l.current(ctx) || store.Ms(l.s.Clock.Now()) < max(l.start, l.signedInAt) || !viewerFile(l.s.DB.Path(), l.file) {
		return false
	}
	for n, c := range l.cells.Plan.Cells {
		if !viewerFile(c.DB.Path(), l.cellFiles[n]) {
			return false
		}
	}
	return true
}

func (l *guestViewerLogin) closed(ctx context.Context) bool {
	return l.bound(ctx) && l.post.fenced(ctx, l.s) && l.bound(ctx)
}

func (l *guestViewerLogin) ready(ctx context.Context, tx *sql.Tx) bool {
	c := l.cells.Plan.Cells[l.selected]
	return l.bound(ctx) && l.s.Audit.MatchesTenant(ctx, tx, c.TenantID, c.DB, c.Audit) && l.bound(ctx)
}

func (l *guestViewerLogin) recordLogin(ctx context.Context, tx *sql.Tx, p SAMLGuestViewerSessionPlan) error {
	var before int64
	var clean bool
	const writer = `SELECT total_changes(), (SELECT query_only FROM pragma_query_only)=0 AND
		(SELECT read_uncommitted FROM pragma_read_uncommitted)=0 AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)`
	if tx.QueryRowContext(ctx, writer).Scan(&before, &clean) != nil || !clean || !l.bound(ctx) ||
		!samlTargetPlatform(ctx, tx, l.cells.Plan.PlatformInstanceID, false) || l.platform(ctx, tx, false) != nil ||
		l.readCells(ctx, nil, nil) != nil || !l.fenced(ctx) || !l.bound(ctx) || l.admit(ctx, tx, p) != nil || !l.closed(ctx) {
		return store.ErrConflict
	}
	// One new row, tenant binding, two platform audit rows and the original
	// exchange's terminal update. Do not refresh MCP directory authority.
	var exact bool
	if store.FinishSignInFlow(ctx, tx, l.x.flow.ID, store.FlowUsed, "", l.x.who.AuthTime) != nil ||
		!l.capture(ctx, tx) || l.readEnteredCells(ctx, nil, nil) != nil || !l.closed(ctx) ||
		tx.QueryRowContext(ctx, `SELECT total_changes()-?=5`, before).Scan(&exact) != nil || !exact ||
		!l.confirmLogin(ctx, tx, false) || !l.bound(ctx) {
		return store.ErrConflict
	}
	return nil
}

func (l *guestViewerLogin) admit(ctx context.Context, tx *sql.Tx, p SAMLGuestViewerSessionPlan) (err error) {
	defer func() {
		if p.Close() != nil {
			err = store.ErrConflict
		}
	}()
	if p.Open(ctx) != nil || !l.ready(ctx, tx) || !l.openProjection(ctx, p) || !l.ready(ctx, tx) ||
		l.platform(ctx, tx, false) != nil || !l.sameGuest() || !l.bound(ctx) {
		return store.ErrConflict
	}
	l.out, err = l.s.newSession()
	if err != nil {
		return store.ErrConflict
	}
	l.out.User, err = store.GetUser(ctx, tx, l.cells.Expected.Handoff.UserID)
	if err != nil || !l.ready(ctx, tx) {
		return store.ErrConflict
	}
	l.start = store.Ms(l.s.Clock.Now())
	l.out.Expires = store.T(l.start).Add(directorySession(l.x.cfg.SessionMinutes))
	if l.s.storeSession(audit.WithoutActingTeam(ctx), tx, &l.out, viewerSignInDetail()) != nil || !l.ready(ctx, tx) ||
		!l.viewerOnly(l.out.User, l.out.TenantSession) || l.out.Projected || l.out.choices.any() {
		return store.ErrConflict
	}
	return nil
}

func viewerSignInDetail() map[string]any {
	return map[string]any{"method": SourceDirectory}
}

// The original openers require closed gates. During the narrow open interval
// verify the same Viewer tip and projection via a separately pinned reader.
func (l *guestViewerLogin) openProjection(ctx context.Context, p SAMLGuestViewerSessionPlan) bool {
	c, live := l.cells.Plan.Cells[l.selected], l.s.DB
	r, err := p.OpenViewerReader(ctx)
	if !l.cells.Plan.ownsReader(r, live) || (l.s.DB != nil && r.SQL() == l.s.DB.SQL()) {
		return false
	}
	if err != nil || !l.bound(ctx) || r.Path() != c.DB.Path() {
		_ = r.Close()
		return false
	}
	err = r.Tx(ctx, func(ct *sql.Tx) error {
		b := c.binding(l.cells.Expected.Handoff.UserID, l.x.who)
		b.UserRole = string(authz.Viewer)
		version, err := store.SchemaVersion(ctx, ct)
		if err != nil || version != l.cells.Expected.Targets[l.selected].SchemaVersion || !samlReceiptReader(ctx, ct) ||
			!viewerFileTx(ctx, ct, l.cellFiles[l.selected]) {
			return store.ErrConflict
		}
		stamp, err := l.checkViewer(ctx, ct, b)
		if err != nil || stamp != l.activated {
			return store.ErrConflict
		}
		// The ordinary journal append changes data only. Keep the schema
		// checked by Store even once activation is no longer the audit tip.
		return ct.QueryRowContext(ctx, `PRAGMA main.schema_version`).Scan(&l.cellSchema)
	})
	return r.Close() == nil && err == nil && l.bound(ctx)
}
