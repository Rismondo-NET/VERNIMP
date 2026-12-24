// Package audit is the append-only, hash-chained audit log. Every state
// change, sign-in and denied request appends one row. The audit writer rejects
// vault.Secret values.
package audit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// ErrSecretInAudit is returned when an event carries a vault.Secret.
var ErrSecretInAudit = errors.New("audit: event detail contains a Secret")

// GenesisHash is the prev_hash of the first row.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Outcomes.
const (
	OutcomeOK     = "ok"
	OutcomeDenied = "denied"
	OutcomeFailed = "failed"
)

// Event is one thing that happened.
type Event struct {
	Actor      string // user id, "system", or "anonymous"
	Action     string
	ObjectType string
	ObjectID   string
	Outcome    string
	Detail     map[string]any
}

// Row is a stored audit row.
type Row struct {
	Seq        int64          `json:"seq"`
	TimeMs     int64          `json:"time_ms"`
	Actor      string         `json:"actor"`
	Action     string         `json:"action"`
	ObjectType string         `json:"object_type"`
	ObjectID   string         `json:"object_id"`
	Outcome    string         `json:"outcome"`
	Detail     map[string]any `json:"detail"`
	PrevHash   string         `json:"prev_hash"`
	Hash       string         `json:"hash"`
}

// Writer appends to and verifies the log.
type Writer struct {
	db        *store.DB
	clk       clock.Clock
	agg       aggregator
	observers []Observer
	// tenants is set on a split platform only. The set is replaced as a whole
	// when a tenant opens or closes.
	tenants  atomic.Pointer[map[string]TenantJournal]
	sessions sessionCopies
	// walks counts the times the whole chain was verified, so that a test can
	// tell whether something walks it more often than it should.
	walks atomic.Int64
	whole atomic.Pointer[Head] // the end of the last complete walk
}

// Walks is how many times the whole chain has been verified by this writer.
func (w *Writer) Walks() int64 { return w.walks.Load() }

// New returns a Writer.
func New(db *store.DB, clk clock.Clock) *Writer { return &Writer{db: db, clk: clk} }

func rowHash(prev string, ts int64, e Event, detail string) string {
	h := sha256.New()
	for _, part := range []string{prev, strconv.FormatInt(ts, 10), e.Actor, e.Action, e.ObjectType, e.ObjectID, e.Outcome, detail} {
		h.Write([]byte(strconv.Itoa(len(part))))
		h.Write([]byte{':'})
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Append writes one event. It fails (and writes nothing) if the detail holds a Secret.
func (w *Writer) Append(ctx context.Context, e Event) error {
	return w.db.Tx(ctx, func(tx *sql.Tx) error { return w.AppendTx(ctx, tx, e) })
}

// AppendTx writes one event inside the caller's transaction, so a state change
// and its audit row commit together. The transaction must be one started by
// store.DB.Tx (immediate), which keeps the chain linear.
func (w *Writer) AppendTx(ctx context.Context, tx *sql.Tx, e Event) error {
	// An acting team belongs to the cell, never to the split platform.
	if w.tenants.Load() == nil {
		e = attributeTeam(ctx, e)
	}
	at := w.clk.Now()
	if err := w.appendTx(ctx, tx, e, at); err != nil {
		return err
	}
	return w.observe(ctx, tx, e, at)
}

func (w *Writer) appendTx(ctx context.Context, tx *sql.Tx, e Event, at time.Time) error {
	if e.Outcome == "" {
		e.Outcome = OutcomeOK
	}
	if e.Detail == nil {
		e.Detail = map[string]any{}
	}
	if vault.ContainsSecret(e.Detail) {
		return ErrSecretInAudit
	}
	detail, err := json.Marshal(e.Detail)
	if err != nil {
		if errors.Is(err, vault.ErrSecretSerialised) {
			return ErrSecretInAudit
		}
		return fmt.Errorf("audit: detail: %w", err)
	}
	ts := store.Ms(at)
	prev := GenesisHash
	err = tx.QueryRowContext(ctx, `SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	h := rowHash(prev, ts, e, string(detail))
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?,?)`,
		ts, e.Actor, e.Action, e.ObjectType, e.ObjectID, e.Outcome, string(detail), prev, h)
	return err
}

// Observer can project an audit fact inside the producer's transaction. A
// failure rolls back the fact and its projection together. Never perform I/O
// outside the transaction from an observer.
type Observer func(context.Context, *sql.Tx, Event, time.Time) error

// Observe registers a projection during application setup, before concurrent use.
func (w *Writer) Observe(f Observer) { w.observers = append(w.observers, f) }

func (w *Writer) observe(ctx context.Context, tx *sql.Tx, e Event, at time.Time) error {
	for _, f := range w.observers {
		if err := f(ctx, tx, e, at); err != nil {
			return err
		}
	}
	return nil
}

// Rows returns up to limit rows with seq greater than after, oldest first.
func (w *Writer) Rows(ctx context.Context, after int64, limit int) ([]Row, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	return w.rows(ctx, `SELECT seq,ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash FROM audit_log WHERE seq>? ORDER BY seq LIMIT ?`, after, limit)
}

// At returns the rows with these sequence numbers, in the order given.
func (w *Writer) At(ctx context.Context, seqs []int64) ([]Row, error) {
	return w.rows(ctx, `SELECT seq,ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash
		FROM json_each(?) AS wanted JOIN audit_log ON seq=wanted.value ORDER BY wanted.key`, store.JSONString(seqs))
}

func (w *Writer) rows(ctx context.Context, query string, args ...any) ([]Row, error) {
	rows, err := w.db.SQL().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Row
	for rows.Next() {
		var r Row
		var d string
		if err := rows.Scan(&r.Seq, &r.TimeMs, &r.Actor, &r.Action, &r.ObjectType, &r.ObjectID, &r.Outcome, &d, &r.PrevHash, &r.Hash); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(d), &r.Detail)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Recent returns the newest rows, newest first, and the current chain head.
func (w *Writer) Recent(ctx context.Context, limit int) ([]Row, string, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	var last int64
	if err := w.db.SQL().QueryRowContext(ctx, `SELECT COALESCE(MAX(seq),0) FROM audit_log`).Scan(&last); err != nil {
		return nil, "", err
	}
	rows, err := w.Rows(ctx, max(last-int64(limit), 0), limit)
	if err != nil {
		return nil, "", err
	}
	head := GenesisHash
	if len(rows) > 0 {
		head = rows[len(rows)-1].Hash
	}
	slices.Reverse(rows)
	return rows, head, nil
}

// Verification is the result of walking the chain.
type Verification struct {
	Rows     int    `json:"rows"`
	OK       bool   `json:"ok"`
	BrokenAt int64  `json:"broken_at,omitempty"`
	Head     string `json:"head"`
	HeadSeq  int64  `json:"head_seq"`
}

// ErrChainBroken is returned by Head and CheckAnchor when the chain does not
// verify.
var ErrChainBroken = errors.New("audit: the chain does not verify")

// Head is the end of the chain: the sequence number and hash of the newest row.
type Head struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
	Rows int    `json:"rows"`
}

// Head verifies the whole chain and returns its head. It is what an anchor
// stores: with a head kept elsewhere, removing the newest rows or rewriting the
// chain from some point is detected by CheckAnchor.
func (w *Writer) Head(ctx context.Context) (Head, error) {
	v, err := w.Verify(ctx)
	if err != nil {
		return Head{}, err
	}
	if !v.OK {
		return Head{}, fmt.Errorf("%w: first bad row %d", ErrChainBroken, v.BrokenAt)
	}
	return Head{Seq: v.HeadSeq, Hash: v.Head, Rows: v.Rows}, nil
}

// CheckAnchor verifies the whole chain and then that the row an earlier head
// named is still there, unchanged, in this chain.
func (w *Writer) CheckAnchor(ctx context.Context, seq int64, hash string) error {
	if _, err := w.Head(ctx); err != nil {
		return err
	}
	var got string
	err := w.db.SQL().QueryRowContext(ctx, `SELECT hash FROM audit_log WHERE seq=?`, seq).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: row %d of an earlier head is gone", ErrChainBroken, seq)
	}
	if err != nil {
		return err
	}
	if got != hash {
		return fmt.Errorf("%w: row %d differs from an earlier head", ErrChainBroken, seq)
	}
	return nil
}

// Verify walks the whole chain and recomputes every hash.
func (w *Writer) Verify(ctx context.Context) (Verification, error) {
	w.walks.Add(1)
	v, err := verifyChain(ctx, w.db.SQL())
	if err == nil && v.OK {
		w.whole.Store(&Head{Seq: v.HeadSeq, Hash: v.Head, Rows: v.Rows})
	}
	return v, err
}

// Tail returns the head of the chain like Head, but walks only the part behind
// the last complete walk of this writer, as q sees it. The time it takes does
// not grow with the history, so it may run while a lock is held. A log walks
// completely before it opens and with every anchor.
func (w *Writer) Tail(ctx context.Context, q store.Querier) (Head, error) {
	from := w.whole.Load()
	if from == nil {
		return Head{}, ErrChainBroken
	}
	if from.Seq != 0 && !Contains(ctx, q, *from) {
		return Head{}, fmt.Errorf("%w: row %d of an earlier head is gone or changed", ErrChainBroken, from.Seq)
	}
	v, err := walkChain(ctx, q, *from)
	if err != nil {
		return Head{}, err
	}
	if !v.OK {
		return Head{}, fmt.Errorf("%w: first bad row %d", ErrChainBroken, v.BrokenAt)
	}
	return Head{Seq: v.HeadSeq, Hash: v.Head, Rows: from.Rows + v.Rows}, nil
}

// Contains reports whether the row that an earlier head named is still there.
// The caller has verified the chain up to a later row.
func Contains(ctx context.Context, q store.Querier, h Head) bool {
	var hash string
	return h.Seq > 0 && q.QueryRowContext(ctx, `SELECT hash FROM audit_log WHERE seq=?`, h.Seq).Scan(&hash) == nil && hash == h.Hash
}

// CheckSnapshot verifies a complete audit chain and an external anchor in
// the caller's transaction. It never repairs the journal or changes alerts.
func CheckSnapshot(ctx context.Context, tx *sql.Tx, seq int64, hash string) error {
	v, err := verifyChain(ctx, tx)
	if err != nil {
		return err
	}
	if !v.OK || seq < 1 || seq > v.HeadSeq {
		return ErrChainBroken
	}
	var anchored string
	if err := tx.QueryRowContext(ctx, `SELECT hash FROM audit_log WHERE seq=?`, seq).Scan(&anchored); err != nil {
		return err
	}
	if anchored != hash {
		return ErrChainBroken
	}
	return nil
}

func verifyChain(ctx context.Context, q store.Querier) (Verification, error) {
	return walkChain(ctx, q, Head{Hash: GenesisHash})
}

func walkChain(ctx context.Context, q store.Querier, from Head) (Verification, error) {
	rows, err := q.QueryContext(ctx, `SELECT seq,ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash FROM audit_log WHERE seq>? ORDER BY seq`, from.Seq)
	if err != nil {
		return Verification{}, err
	}
	defer rows.Close()
	v := Verification{OK: true, Head: from.Hash, HeadSeq: from.Seq}
	prev, last := from.Hash, from.Seq
	for rows.Next() {
		var seq, ts int64
		var e Event
		var detail, ph, h string
		if err := rows.Scan(&seq, &ts, &e.Actor, &e.Action, &e.ObjectType, &e.ObjectID, &e.Outcome, &detail, &ph, &h); err != nil {
			return v, err
		}
		v.Rows++
		// A row that is gone from the middle shows as a gap in the sequence
		// and as a link that does not fit.
		if seq != last+1 || ph != prev || rowHash(prev, ts, e, detail) != h {
			v.OK, v.BrokenAt = false, seq
			return v, nil
		}
		prev, last = h, seq
		v.Head, v.HeadSeq = h, seq
	}
	return v, rows.Err()
}
