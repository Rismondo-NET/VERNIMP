package customer

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// States of a sending. Due waits for its copy, held for an explanation. Failed
// certainly did not leave.
const (
	Due       = "due"
	Held      = "held"
	Queued    = "queued"
	Sent      = "sent"
	Unknown   = "unknown"
	Failed    = "failed"
	Cancelled = "cancelled"
)

// Send is one sending of a report: the copy that left, and the receipt. The
// receipt stays when the copy is deleted, so that a period never leaves twice
// without somebody's decision.
type Send struct {
	ID         string    `json:"id"`
	ReportID   string    `json:"-"`
	Period     string    `json:"period"`
	State      string    `json:"state"`
	At         time.Time `json:"at"`
	Test       bool      `json:"-"`
	Actor      string    `json:"-"`
	Recipients []string  `json:"recipients"`
	Finding    Finding   `json:"finding"`
	// Customer is the one it was made for. MadeFor also has the selection, and
	// Basis stands for everything that somebody entered for this report.
	Customer string `json:"customer,omitempty"`
	MadeFor  string `json:"-"`
	Basis    string `json:"-"`
	// Reason says why it waits or failed.
	Reason  string     `json:"reason,omitempty"`
	Refused string     `json:"refused,omitempty"`
	NextAt  *time.Time `json:"nextAt,omitempty"`
	// Copied says that the files are still kept.
	Copied bool `json:"copied"`
	Copy   `json:"-"`
	tries  int
}

// Copy is exactly what leaves.
type Copy struct {
	Mail
	ReplyTo string
	Files   []File
}

// File kinds. A page is the document for the console and is not attached.
const (
	PDF  = "pdf"
	CSV  = "csv"
	Page = "page"
)

type File struct {
	Kind, Name string
	Data       []byte
}

// Left says that the report left, or may have left.
func (s *Send) Left() bool { return s != nil && (s.State == Sent || s.State == Unknown) }

// File returns one file of the copy.
func (c Copy) File(kind string) (File, bool) {
	for _, f := range c.Files {
		if f.Kind == kind {
			return f, true
		}
	}
	return File{}, false
}

// Finding is what the list says about a report. One that was sent before copies
// were kept has none.
type Finding struct {
	Known         bool `json:"known"`
	Interruptions int  `json:"interruptions"`
	Expired       int  `json:"expired"` // Not replaced in time, and nobody saw it in use.
	Open          int  `json:"open"`
	Retried       int  `json:"retried"`
	Asks          int  `json:"asks"`
}

func (r *Report) Finding() Finding {
	f := Finding{Known: true, Interruptions: len(r.Down), Expired: len(r.Lapsed), Open: len(r.Open), Asks: len(r.Asks)}
	for _, x := range r.Rows {
		if x.Tried != nil && x.Down == nil {
			f.Retried++
		}
	}
	return f
}

// The outbox knows when it tries again. A message that was cancelled there, or
// is gone with its channel, no longer waits.
const sendCols = `s.id,s.report_id,s.period,CASE WHEN s.state='queued' AND COALESCE(o.state,'cancelled')='cancelled' THEN 'cancelled' ELSE s.state END,
	s.updated_ms,s.test,s.actor,s.recipients,s.finding,s.reason,s.refused,COALESCE(o.next_ms,s.next_ms),s.tries,
	EXISTS(SELECT 1 FROM customer_report_files f WHERE f.send_id=s.id),s.subject,s.made_for
	FROM customer_report_sends s LEFT JOIN notification_outbox o ON o.event_id='` + EventPrefix + `'||s.id`

// EventPrefix and the ID of a sending are the event ID in the outbox.
const EventPrefix = "customer-report:"

func scanSend(row interface{ Scan(...any) error }) (Send, error) {
	var s Send
	var at int64
	var next sql.NullInt64
	var to, finding string
	if err := row.Scan(&s.ID, &s.ReportID, &s.Period, &s.State, &at, &s.Test, &s.Actor, &to, &finding, &s.Reason, &s.Refused, &next, &s.tries, &s.Copied, &s.Subject, &s.MadeFor); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			err = store.ErrNotFound
		}
		return s, err
	}
	s.At = store.T(at)
	var made madeFor
	if s.MadeFor != "" {
		if err := json.Unmarshal([]byte(s.MadeFor), &made); err != nil {
			return s, err
		}
	}
	s.Customer = made.Customer
	if next.Valid && (s.State == Due || s.State == Queued) {
		t := store.T(next.Int64)
		s.NextAt = &t
	}
	return s, errors.Join(json.Unmarshal([]byte(to), &s.Recipients), json.Unmarshal([]byte(finding), &s.Finding))
}

type madeFor struct {
	Customer string   `json:"customer"`
	Own      bool     `json:"own"`
	Scope    string   `json:"scope"`
	TeamID   string   `json:"teamId"`
	Domains  []string `json:"domains"`
}

// MadeFor names the customer and the certificates of a report. A copy with
// another one belongs to somebody else and never leaves again.
func (d Definition) MadeFor() string {
	return store.JSONString(madeFor{d.Customer, d.Own, d.Scope, d.TeamID, d.Domains})
}

// Basis stands for what somebody entered: the definition, the sender, and the
// explanation and names of one period. A document from another basis is out of
// date.
func Basis(ctx context.Context, q store.Querier, d Definition, period string) (string, error) {
	var texts string
	err := q.QueryRowContext(ctx, `SELECT json_array((SELECT revision FROM report_provider),
		(SELECT json_group_array(json_array(language,cause,message,covers)) FROM (SELECT * FROM customer_report_notes WHERE report_id=?1 AND period=?2 ORDER BY language)),
		(SELECT json_group_array(json_array(certificate_id,service,language,label)) FROM (SELECT * FROM customer_report_labels WHERE report_id=?1 ORDER BY certificate_id,service,language)))`, d.ID, period).Scan(&texts)
	return fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%d %s", d.Revision, texts))), err
}

func listSends(ctx context.Context, q store.Querier, where string, args ...any) ([]Send, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+sendCols+` `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Send{}
	for rows.Next() {
		s, err := scanSend(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func GetSend(ctx context.Context, q store.Querier, id string) (Send, error) {
	return scanSend(q.QueryRowContext(ctx, `SELECT `+sendCols+` WHERE s.id=?`, id))
}

// Sends returns the state of every period of every report, newest period
// first.
func Sends(ctx context.Context, q store.Querier, report string) (map[string][]Send, error) {
	list, err := listSends(ctx, q, `WHERE s.test=0 AND s.state<>'cancelled' AND (?1='' OR s.report_id=?1) ORDER BY s.report_id,s.period DESC,s.created_ms DESC,s.rowid DESC`, report)
	out := map[string][]Send{}
	for _, s := range list {
		have := out[s.ReportID]
		if s.State == Cancelled || len(have) > 0 && have[len(have)-1].Period == s.Period {
			continue
		}
		out[s.ReportID] = append(have, s)
	}
	return out, err
}

// LastSend is the state of one period, or nil.
func LastSend(ctx context.Context, q store.Querier, report, period string) (*Send, error) {
	list, err := listSends(ctx, q, `WHERE s.report_id=? AND s.period=? AND s.test=0 AND s.state<>'cancelled' AND (s.state<>'queued' OR COALESCE(o.state,'cancelled')<>'cancelled')
		ORDER BY s.created_ms DESC,s.rowid DESC LIMIT 1`, report, period)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// LeftSince returns what left, may have left or waits at the mail server for one
// period, if it is newer than the sending with the ID seen or that one itself.
// What certainly never left does not count.
func LeftSince(ctx context.Context, q store.Querier, report, period, seen string) (*Send, error) {
	list, err := listSends(ctx, q, `WHERE s.report_id=?1 AND s.period=?2 AND s.test=0 AND (s.state IN ('sent','unknown') OR s.state='queued' AND COALESCE(o.state,'cancelled')<>'cancelled')
		AND NOT EXISTS(SELECT 1 FROM customer_report_sends x WHERE x.id=?3 AND x.report_id=?1 AND (x.created_ms,x.rowid)>(s.created_ms,s.rowid))
		ORDER BY s.created_ms DESC,s.rowid DESC LIMIT 1`, report, period, seen)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// Queue returns what waits for the mail server, for one period or for all.
func Queue(ctx context.Context, q store.Querier, report, period string) ([]Send, error) {
	return listSends(ctx, q, `WHERE s.report_id=?1 AND (?2='' OR s.period=?2) AND s.test=0 AND s.state='queued' AND COALESCE(o.state,'cancelled')<>'cancelled' ORDER BY s.rowid`, report, period)
}

// TakeBack ends a sending that no mail server has, and deletes its copy.
func TakeBack(ctx context.Context, tx *sql.Tx, id, state, reason string, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM customer_report_files WHERE send_id=?`, id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE customer_report_sends SET state=?,reason=?,subject='',body='',html='',next_ms=NULL,updated_ms=? WHERE id=? AND state='queued'`,
		state, reason, store.Ms(now), id)
	return err
}

// Plan adds a due sending for one period, unless there is one that left, may
// have left, or still waits.
func Plan(ctx context.Context, tx *sql.Tx, report, period string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO customer_report_sends(id,report_id,period,state,actor,next_ms,created_ms,updated_ms)
		SELECT ?1,?2,?3,'due','system',?4,?4,?4 WHERE NOT EXISTS(SELECT 1 FROM customer_report_sends
		WHERE report_id=?2 AND period=?3 AND test=0 AND state NOT IN ('failed','cancelled'))`, store.NewID("crs"), report, period, store.Ms(now))
	return err
}

// NextDue returns the sendings whose copy has to be written now.
func NextDue(ctx context.Context, q store.Querier, now time.Time) ([]Send, error) {
	return listSends(ctx, q, `WHERE s.state='due' AND s.next_ms<=? ORDER BY s.next_ms,s.rowid LIMIT 4`, store.Ms(now))
}

// AddSend records a sending with its copy before anything leaves.
func AddSend(ctx context.Context, tx *sql.Tx, s Send, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO customer_report_sends(id,report_id,period,state,test,actor,created_ms,updated_ms) VALUES(?,?,?,'due',?,?,?,?)`,
		s.ID, s.ReportID, s.Period, s.Test, s.Actor, store.Ms(now), store.Ms(now)); err != nil {
		return err
	}
	_, err := WriteCopy(ctx, tx, s, now)
	return err
}

// WriteCopy stores what a due sending will carry. It reports false if somebody
// else has done that, or the sending no longer waits.
func WriteCopy(ctx context.Context, tx *sql.Tx, s Send, now time.Time) (bool, error) {
	ok, err := changed(tx.ExecContext(ctx, `UPDATE customer_report_sends SET state='queued',made_for=?,basis=?,recipients=?,subject=?,body=?,html=?,reply_to=?,finding=?,reason='',refused='',next_ms=NULL,updated_ms=? WHERE id=? AND state='due'`,
		s.MadeFor, s.Basis, store.JSONString(s.Recipients), s.Subject, s.Text, s.HTML, s.ReplyTo, store.JSONString(s.Finding), store.Ms(now), s.ID))
	if err != nil || !ok {
		return false, err
	}
	for _, f := range s.Files {
		if _, err := tx.ExecContext(ctx, `INSERT INTO customer_report_files(send_id,kind,name,data) VALUES(?,?,?,?)`, s.ID, f.Kind, f.Name, f.Data); err != nil {
			return false, err
		}
	}
	return true, nil
}

// Hold keeps a due sending until somebody explained the interruption.
func Hold(ctx context.Context, tx *sql.Tx, s Send, now time.Time) (bool, error) {
	return changed(tx.ExecContext(ctx, `UPDATE customer_report_sends SET state='held',finding=?,next_ms=NULL,updated_ms=? WHERE id=? AND state='due'`,
		store.JSONString(s.Finding), store.Ms(now), s.ID))
}

// The waits after a report could not be written. After the last one somebody
// has to look.
var retryWaits = []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 6 * time.Hour}

// Postpone plans the next try. It reports false after the last one.
func Postpone(ctx context.Context, tx *sql.Tx, s Send, now time.Time) (bool, error) {
	if s.tries >= len(retryWaits) {
		return false, nil
	}
	_, err := tx.ExecContext(ctx, `UPDATE customer_report_sends SET tries=tries+1,next_ms=? WHERE id=? AND state='due'`, store.Ms(now.Add(retryWaits[s.tries])), s.ID)
	return true, err
}

// Fail ends a sending that never left.
func Fail(ctx context.Context, tx *sql.Tx, id, reason string, now time.Time) (bool, error) {
	return changed(tx.ExecContext(ctx, `UPDATE customer_report_sends SET state='failed',reason=?,next_ms=NULL,updated_ms=? WHERE id=? AND state='due'`, reason, store.Ms(now), id))
}

// Release lets the held sendings of a report go on, those of one period or of
// all.
func Release(ctx context.Context, tx *sql.Tx, report, period string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE customer_report_sends SET state='due',next_ms=?1,updated_ms=?1 WHERE report_id=?2 AND (?3='' OR period=?3) AND state='held'`, store.Ms(now), report, period)
	return err
}

// Withdraw ends the sendings of a report that nobody asked for by hand and
// that did not leave yet.
func Withdraw(ctx context.Context, tx *sql.Tx, report, period string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE customer_report_sends SET state='cancelled',next_ms=NULL,updated_ms=? WHERE report_id=? AND (?3='' OR period=?3) AND state IN ('due','held')`, store.Ms(now), report, period)
	return err
}

// Waiting lists the periods of a report that are held.
func Waiting(ctx context.Context, q store.Querier, report string) ([]string, error) {
	list, err := listSends(ctx, q, `WHERE s.report_id=? AND s.state='held'`, report)
	var out []string
	for _, s := range list {
		out = append(out, s.Period)
	}
	return out, err
}

func changed(r sql.Result, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n > 0, err
}

// ReadCopy returns exactly what was stored.
func ReadCopy(ctx context.Context, q store.Querier, id string) (Send, error) {
	s, err := GetSend(ctx, q, id)
	if err != nil {
		return s, err
	}
	if err := q.QueryRowContext(ctx, `SELECT body,html,reply_to FROM customer_report_sends WHERE id=?`, id).Scan(&s.Text, &s.HTML, &s.ReplyTo); err != nil {
		return s, err
	}
	rows, err := q.QueryContext(ctx, `SELECT kind,name,data FROM customer_report_files WHERE send_id=? ORDER BY CASE kind WHEN 'pdf' THEN 0 WHEN 'csv' THEN 1 ELSE 2 END`, id)
	if err != nil {
		return s, err
	}
	defer rows.Close()
	for rows.Next() {
		var f File
		if err := rows.Scan(&f.Kind, &f.Name, &f.Data); err != nil {
			return s, err
		}
		s.Files = append(s.Files, f)
	}
	return s, rows.Err()
}

// StillSends says whether a queued email may leave: its report exists, and one
// that nobody asked for by hand still has its schedule.
func StillSends(ctx context.Context, q store.Querier, id string) (bool, error) {
	var ok bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM customer_report_sends s JOIN customer_reports r ON r.id=s.report_id
		WHERE s.id=? AND s.state='queued' AND (s.actor<>'system' OR r.next_ms IS NOT NULL))`, id).Scan(&ok)
	return ok, err
}

// Settle records what the mail server answered.
func Settle(ctx context.Context, tx *sql.Tx, id, state, reason, refused string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE customer_report_sends SET state=?,reason=?,refused=?,updated_ms=? WHERE id=? AND state IN ('queued','unknown')`, state, reason, refused, store.Ms(now), id)
	return err
}

// DefaultKeepDays is how long a copy stays until somebody decides otherwise.
const DefaultKeepDays = 1095

// KeepDays returns how long copies stay, nil without limit.
func KeepDays(ctx context.Context, q store.Querier) (*int, error) {
	var days sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT keep_days FROM customer_report_policy`).Scan(&days)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return new(DefaultKeepDays), nil
	case err != nil || !days.Valid:
		return nil, err
	}
	return new(int(days.Int64)), nil
}

func SetKeepDays(ctx context.Context, tx *sql.Tx, days *int) error {
	if days != nil && (*days < 1 || *days > 36500) {
		return invalid("copies stay between 1 and 36,500 days, or without limit")
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO customer_report_policy(singleton,keep_days) VALUES(1,?) ON CONFLICT(singleton) DO UPDATE SET keep_days=excluded.keep_days`, days)
	return err
}

// Prune deletes a batch of copies that are older than the period. The receipt of
// a report that left, or may have left, stays: report, period, state and date.
func Prune(ctx context.Context, tx *sql.Tx, now time.Time) error {
	days, err := KeepDays(ctx, tx)
	if err != nil {
		return err
	}
	before := int64(0)
	if days != nil {
		before = store.Ms(now.AddDate(0, 0, -*days))
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM customer_report_files WHERE send_id IN (SELECT id FROM customer_report_sends s
		WHERE state IN ('sent','unknown') AND test=0 AND updated_ms<? AND EXISTS(SELECT 1 FROM customer_report_files f WHERE f.send_id=s.id) LIMIT 100)`, before); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE customer_report_sends SET recipients='[]',subject='',body='',html='',reply_to='',refused=''
		WHERE state IN ('sent','unknown') AND test=0 AND updated_ms<? AND recipients<>'[]' AND NOT EXISTS(SELECT 1 FROM customer_report_files f WHERE f.send_id=customer_report_sends.id)`, before); err != nil {
		return err
	}
	// A test and what never left are only worth keeping for a while.
	_, err = tx.ExecContext(ctx, `DELETE FROM customer_report_sends WHERE rowid IN (SELECT rowid FROM customer_report_sends
		WHERE (state IN ('failed','cancelled') OR test=1 AND state IN ('sent','unknown')) AND (updated_ms<?1 OR updated_ms<?2 AND (test=1 OR state='cancelled')) LIMIT 100)`,
		before, store.Ms(now.AddDate(0, 0, -1)))
	return err
}

// ReadNote returns what is written for one period in the language of the
// report, an empty note if nothing is.
func ReadNote(ctx context.Context, q store.Querier, d Definition, period string) (Note, error) {
	var n Note
	var covers string
	err := q.QueryRowContext(ctx, `SELECT cause,message,covers FROM customer_report_notes WHERE report_id=? AND period=? AND language=?`,
		d.ID, period, d.Language).Scan(&n.Cause, &n.Message, &covers)
	if errors.Is(err, sql.ErrNoRows) {
		return n, nil
	}
	if err != nil {
		return n, err
	}
	return n, json.Unmarshal([]byte(covers), &n.Covers)
}

// SaveNote stores the cause and the message of one period in the language of
// the report. The cause explains exactly the interruptions in covers.
func SaveNote(ctx context.Context, tx *sql.Tx, d Definition, period string, n Note) error {
	if n.Covers == nil {
		n.Covers = []string{}
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO customer_report_notes(report_id,period,language,cause,message,covers) VALUES(?,?,?,?,?,?)
		ON CONFLICT(report_id,period,language) DO UPDATE SET cause=excluded.cause,message=excluded.message,covers=excluded.covers`,
		d.ID, period, d.Language, n.Cause, n.Message, store.JSONString(n.Covers))
	return err
}

// Forget deletes the explanations and names of a report, because they were
// written for another customer.
func Forget(ctx context.Context, tx *sql.Tx, report string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM customer_report_notes WHERE report_id=?`, report)
	if err == nil {
		_, err = tx.ExecContext(ctx, `DELETE FROM customer_report_labels WHERE report_id=?`, report)
	}
	return err
}

// SaveLabel stores what the readers of a report call the service of an
// interruption. An empty one removes it.
func SaveLabel(ctx context.Context, tx *sql.Tx, d Definition, i *Interruption, label string) error {
	label, err := line("name", label, 60)
	if err != nil {
		return err
	}
	if label == "" {
		_, err = tx.ExecContext(ctx, `DELETE FROM customer_report_labels WHERE report_id=? AND certificate_id=? AND service=? AND language=?`, d.ID, i.Certificate.id, i.Name, d.Language)
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO customer_report_labels(report_id,certificate_id,service,language,label) VALUES(?,?,?,?,?)
		ON CONFLICT(report_id,certificate_id,service,language) DO UPDATE SET label=excluded.label`, d.ID, i.Certificate.id, i.Name, d.Language, label)
	return err
}
