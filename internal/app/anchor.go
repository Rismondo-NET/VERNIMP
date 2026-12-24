package app

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ConditionAuditChain is the alert condition of an audit chain that does not
// match the head that was stored outside the database.
const ConditionAuditChain = "audit_chain"

const ConditionTenantAuditChain = "tenant_audit_chain"

// anchorEvery is how often the head of the audit chain is stored outside the
// database.
const anchorEvery = 10 * time.Minute

func (a *App) anchorPath() string { return a.Config.Database + ".audit-anchor" }

// writeAnchor appends the head of the chain to the anchor file when it has
// moved. Anything that rewrites the database from some point on has to rewrite
// this file too, and the file only ever grows.
//
// While the audit-chain alert is open nothing is added: a chain that was
// rewritten consistently verifies, and its head stored here would make the
// rewrite the new truth at the next start. The anchor keeps the last head that
// was trusted until the alert is dealt with, see acceptHead.
func (a *App) writeAnchor(ctx context.Context) error {
	a.anchorMu.Lock()
	defer a.anchorMu.Unlock()
	if a.chainAlert.Load() {
		return a.persistTenantHold(ctx)
	}
	h, err := a.Audit.Head(ctx)
	if errors.Is(err, audit.ErrChainBroken) {
		// Found while running: the first time that is said, and from then on
		// the chain is not walked again for the anchor.
		if rerr := a.raiseChainLocked(ctx, err.Error()); rerr != nil {
			return errors.Join(err, rerr)
		}
		return err
	}
	if err != nil {
		return err
	}
	return a.appendAnchorLocked(h)
}

// The caller holds anchorMu and has verified the chain. During recovery
// the local hold stays set until the platform also confirms this head.
func (a *App) appendAnchorLocked(h audit.Head) error {
	if h.Seq == a.anchored.Load() {
		return nil
	}
	f, err := instancelock.OpenPlain(a.anchorPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := fmt.Fprintf(f, "%d %s %d\n", h.Seq, h.Hash, a.Keys.Clock.Now().Unix())
	// The line has to be on disk before it counts: a partial last line after a
	// crash would otherwise be read as evidence of tampering.
	var serr error
	if werr == nil {
		serr = f.Sync()
	}
	if err := errors.Join(werr, serr, f.Close()); err != nil {
		return err
	}
	a.anchored.Store(h.Seq)
	return nil
}

// ErrNoChainAlert is what AcceptHead says when there is nothing to accept.
var ErrNoChainAlert = errors.New("app: the audit chain has no open alert, so there is no head to accept")

// AcceptHead is the operator's decision, taken with the server stopped, that
// the chain as it is now is the one to keep: the old and the new head are
// written to the audit log, the current head is stored as the new anchor and
// the alert is closed. The chain itself has to verify; a chain that does not is
// restored, not accepted. The old anchor lines stay in the file.
func (a *App) AcceptHead(ctx context.Context, actor string) error {
	open, err := a.chainAlertOpen(ctx)
	if err != nil {
		return err
	}
	if !open {
		return ErrNoChainAlert
	}
	h, err := a.Audit.Head(ctx)
	if err != nil {
		return fmt.Errorf("the chain does not verify and cannot be accepted: %w", err)
	}
	lines, err := a.anchorLines()
	if err != nil {
		return err
	}
	detail := map[string]any{"head_seq": h.Seq, "head_hash": h.Hash, "rows": h.Rows}
	if seq, hash, ok := lastAnchor(lines); ok {
		detail["previous_anchor_seq"], detail["previous_anchor_hash"] = seq, hash
	}
	if err := a.Audit.Append(ctx, audit.Event{Actor: actor, Action: "audit.head_accepted", ObjectType: "system", ObjectID: "audit", Detail: detail}); err != nil {
		return err
	}
	if err := a.Audit.CloseAlert(ctx, a.DB.SQL(), "system", "audit", ConditionAuditChain); err != nil {
		return err
	}
	a.chainAlert.Store(false)
	return a.writeAnchor(ctx)
}

// anchorFirstRow runs after every committed transaction until the first head
// has been stored: as soon as the chain has a row, the head is written.
func (a *App) anchorFirstRow(ctx context.Context) {
	if a.anchored.Load() != 0 || a.chainAlert.Load() {
		return
	}
	if err := a.writeAnchor(context.WithoutCancel(ctx)); err != nil && !errors.Is(err, audit.ErrChainBroken) {
		a.logAnchorFailure("storing the first audit head failed", err)
	}
}

func (a *App) logAnchorFailure(message string, err error) {
	if a.cells() != nil || a.sharedBudget != nil {
		a.Log.Error(message)
	} else {
		a.Log.Error(message, "error", err.Error())
	}
}

// checkAnchor compares the chain with the last head in the anchor file. A
// mismatch opens an alert; the server still starts, because the evidence is
// what the operator needs.
//
// A missing, empty or unreadable anchor is not a pass: when the chain has rows
// the file should have a head to compare with, and its absence is itself what
// removing the evidence looks like. Only a last line that does not parse is
// skipped, because a crash can leave a partial one; the line before it is then
// the head that counts.
func (a *App) checkAnchor(ctx context.Context) error {
	open, err := a.chainAlertOpen(ctx)
	if err != nil {
		return err
	}
	a.chainAlert.Store(open)
	lines, err := a.anchorLines()
	if err != nil {
		return err
	}
	seq, hash, ok := lastAnchor(lines)
	if !ok {
		return a.anchorUnusable(ctx, len(lines))
	}
	err = a.Audit.CheckAnchor(ctx, seq, hash)
	if err == nil {
		a.anchored.Store(seq)
		// The chain is the one the anchor vouches for again (the matching
		// database or anchor file was put back): the alert is over.
		if open {
			a.chainAlert.Store(false)
			return a.Audit.CloseAlert(ctx, a.DB.SQL(), "system", "audit", ConditionAuditChain)
		}
		return nil
	}
	if !errors.Is(err, audit.ErrChainBroken) {
		return err
	}
	a.Log.Error("the audit chain does not match the head stored outside the database", "error", err.Error())
	return a.raiseChain(ctx, err.Error())
}

// raiseChain opens the audit-chain alert and stops the anchor from moving. The
// flag is set first: raising the alert is itself a commit.
func (a *App) raiseChain(ctx context.Context, message string) error {
	a.anchorMu.Lock()
	defer a.anchorMu.Unlock()
	return a.raiseChainLocked(ctx, message)
}

func (a *App) raiseChainLocked(ctx context.Context, message string) error {
	stopped := a.chainAlert.Swap(true)
	if a.sharedBudget != nil {
		if !stopped {
			a.pendingHold = &tenantHold{}
		}
		return a.persistTenantHold(ctx)
	}
	return a.Audit.RaiseAlert(ctx, a.DB.SQL(), "system", "audit", ConditionAuditChain, message)
}

// Closing an alert preserves its occurrence count. Remember the occurrence we
// intend to open before writing, so even a commit followed by a lost response
// and an operator release is distinguishable from a rollback.
type tenantHold struct{ occurrence int64 }

// Called under anchorMu. The immediate transaction serializes read-back and
// opening with ReleaseTenantChain. Never read or write the stopped cell here.
func (a *App) persistTenantHold(ctx context.Context) error {
	hold := a.pendingHold
	if hold == nil {
		return nil
	}
	ctx = context.WithoutCancel(ctx)
	id := string(a.ID)
	err := a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
		held, count, err := tenantChainStatus(ctx, tx, id)
		if err != nil {
			return err
		}
		if held || (hold.occurrence != 0 && count >= hold.occurrence) {
			hold.occurrence = count
			return nil
		}
		hold.occurrence = count + 1
		return a.Platform.Audit.RaiseAlert(ctx, tx, "tenant", id, ConditionTenantAuditChain, "The tenant audit chain failed verification. Restore a verified copy offline, release the quarantine and restart the service.")
	})
	if err == nil {
		a.pendingHold = nil
	}
	return err
}

func tenantChainStatus(ctx context.Context, q store.Querier, id string) (bool, int64, error) {
	var held bool
	var count int64
	err := q.QueryRowContext(ctx, `SELECT state='open',occurrences FROM alerts WHERE object_type='tenant' AND object_id=? AND condition=?`, id, ConditionTenantAuditChain).Scan(&held, &count)
	if errors.Is(err, sql.ErrNoRows) {
		return false, 0, nil
	}
	return held, count, err
}

func tenantChainHeld(ctx context.Context, q store.Querier, id string) (bool, error) {
	held, _, err := tenantChainStatus(ctx, q, id)
	return held, err
}

// ReleaseTenantChain is an operator action on the split root after offline
// recovery. It permits a fresh startup check; it neither trusts a new head nor
// changes the registry or clears the running child's in-memory stop flag.
func (a *App) ReleaseTenantChain(ctx context.Context, actor, id string) error {
	if a.cells() == nil || a.chainAlert.Load() || actor == "" || id == "" {
		return store.ErrConflict
	}
	return a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
		held, err := tenantChainHeld(ctx, tx, id)
		if err != nil {
			return err
		}
		if !held {
			return ErrNoChainAlert
		}
		if err := a.Platform.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "audit.tenant_quarantine_released", ObjectType: "tenant", ObjectID: id}); err != nil {
			return err
		}
		return a.Platform.Audit.CloseAlert(ctx, tx, "tenant", id, ConditionTenantAuditChain)
	})
}

// chainAlertOpen reads whether the alert is open in the database, which is how
// a restart learns that an earlier run found the chain wrong.
func (a *App) chainAlertOpen(ctx context.Context) (bool, error) {
	all, err := store.ListAlerts(ctx, a.DB.SQL())
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(all, func(x store.Alert) bool {
		return x.ObjectType == "system" && x.ObjectID == "audit" && x.Condition == ConditionAuditChain && x.State == "open"
	}), nil
}

// anchorLines returns the non-blank lines of the anchor file; none when the
// file does not exist.
func (a *App) anchorLines() ([]string, error) {
	f, err := instancelock.OpenPlain(a.anchorPath(), os.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(f)
	if err := errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	// A line that was never finished (no newline) is what a crash in the middle
	// of a write leaves; it is not a head.
	if i := bytes.LastIndexByte(raw, 10); i < 0 {
		raw = nil
	} else {
		raw = raw[:i+1]
	}
	var lines []string
	for _, l := range strings.Split(string(raw), string(rune(10))) {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	return lines, nil
}

func parseAnchor(line string) (int64, string, bool) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0, "", false
	}
	seq, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || seq < 0 {
		return 0, "", false
	}
	return seq, fields[1], true
}

// lastAnchor is the newest head that can be read. Only the last line may be
// unreadable: when it is, the line before it counts; when that one is not
// readable either there is no head.
func lastAnchor(lines []string) (int64, string, bool) {
	for i := len(lines) - 1; i >= 0 && i >= len(lines)-2; i-- {
		if seq, hash, ok := parseAnchor(lines[i]); ok {
			return seq, hash, true
		}
	}
	return 0, "", false
}

// anchorUnusable raises the alert for an anchor that gives no head to compare
// with, when there is a chain that it should have covered.
func (a *App) anchorUnusable(ctx context.Context, lines int) error {
	h, err := a.Audit.Head(ctx)
	if errors.Is(err, audit.ErrChainBroken) {
		a.Log.Error("the audit chain is broken and no head is stored outside the database", "error", err.Error())
		return a.raiseChain(ctx, err.Error())
	}
	if err != nil {
		return err
	}
	if h.Rows == 0 {
		return nil
	}
	why := "the file that stores the head of the audit chain outside the database is missing"
	if lines > 0 {
		why = "the file that stores the head of the audit chain outside the database has no readable head"
	}
	msg := fmt.Sprintf("%s although the chain has %d rows: removed or rewritten rows cannot be detected until the next head is stored", why, h.Rows)
	a.Log.Error(msg)
	return a.raiseChain(ctx, msg)
}

func (a *App) anchorPass(ctx context.Context) {
	if err := a.writeAnchor(ctx); err != nil && ctx.Err() == nil {
		a.logAnchorFailure("storing the audit head failed", err)
	}
}
