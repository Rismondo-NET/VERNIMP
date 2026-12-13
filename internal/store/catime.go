package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// CATimeObservation is one ACME response: the Date header the CA put on it, and
// what this server's clock read when the request left and the answer arrived.
type CATimeObservation struct {
	Sent, Received, Date time.Time
}

// AddCATimeObservation stores an observation and drops all but the newest keep
// of the CA profile.
func AddCATimeObservation(ctx context.Context, q Querier, caProfileID string, o CATimeObservation, keep int) error {
	if _, err := q.ExecContext(ctx, `INSERT INTO ca_time_observations(ca_profile_id,sent_ms,received_ms,date_ms) VALUES(?,?,?,?)`,
		caProfileID, Ms(o.Sent), Ms(o.Received), Ms(o.Date)); err != nil {
		return err
	}
	_, err := q.ExecContext(ctx, `DELETE FROM ca_time_observations WHERE ca_profile_id=? AND id NOT IN
		(SELECT id FROM ca_time_observations WHERE ca_profile_id=? ORDER BY id DESC LIMIT ?)`, caProfileID, caProfileID, keep)
	return err
}

// CATimeObservations lists the stored observations of a CA profile, newest
// first. The order is that of arrival, not of the clock readings, which may
// have been stepped in between.
func CATimeObservations(ctx context.Context, q Querier, caProfileID string) ([]CATimeObservation, error) {
	rows, err := q.QueryContext(ctx, `SELECT sent_ms,received_ms,date_ms FROM ca_time_observations WHERE ca_profile_id=? ORDER BY id DESC`, caProfileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CATimeObservation
	for rows.Next() {
		var sent, received, date int64
		if err := rows.Scan(&sent, &received, &date); err != nil {
			return nil, err
		}
		out = append(out, CATimeObservation{T(sent), T(received), T(date)})
	}
	return out, rows.Err()
}

// SetVersionCADate records what the CA's Date header read when a version was
// issued.
func SetVersionCADate(ctx context.Context, q Querier, versionID string, date time.Time) error {
	_, err := q.ExecContext(ctx, `UPDATE versions SET ca_date_ms=? WHERE id=?`, Ms(date), versionID)
	return err
}

// CADating is the newest version of a CA profile whose issuance has a Date
// header recorded: what the header read and the date the CA gave the
// certificate. ok is false when there is none.
func CADating(ctx context.Context, q Querier, caProfileID string) (date, notBefore time.Time, ok bool, err error) {
	var d, nb int64
	err = q.QueryRowContext(ctx, `SELECT v.ca_date_ms,v.not_before_ms FROM versions v JOIN acme_orders o ON o.id=v.order_id
		WHERE o.ca_profile_id=? AND v.ca_date_ms IS NOT NULL ORDER BY v.rowid DESC LIMIT 1`, caProfileID).Scan(&d, &nb)
	if errors.Is(err, sql.ErrNoRows) {
		return date, notBefore, false, nil
	}
	if err != nil {
		return date, notBefore, false, err
	}
	return T(d), T(nb), true, nil
}

// NewestNotBefore is the latest date a CA profile has given any certificate it
// issued here, or the zero time.
func NewestNotBefore(ctx context.Context, q Querier, caProfileID string) (time.Time, error) {
	var nb sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT MAX(v.not_before_ms) FROM versions v JOIN acme_orders o ON o.id=v.order_id
		WHERE o.ca_profile_id=?`, caProfileID).Scan(&nb)
	return FromNullMs(nb), err
}
