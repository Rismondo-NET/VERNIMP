package store

import (
	"context"
	"database/sql"
	"time"
)

// What a HostCertificateChoice covers.
const (
	CoversCertificate = "certificate"
	CoversComputer    = "computer"
	CoversService     = "service"
	CoversIssuer      = "issuer"
)

// HostCertificateChoice says that VERNIMP does not warn about certificates that
// somebody renews elsewhere. An empty HostID stands for every computer.
type HostCertificateChoice struct {
	HostID string
	Covers string
	Value  string
	// Watch says the opposite, for a service that renews its certificate by
	// itself: without a choice VERNIMP does not warn about it.
	Watch     bool
	Actor     string
	ActorName string
	Created   time.Time
	// Hostname is what people call the computer.
	Hostname string
}

// HostCertificateChoices lists the choices, without those of removed computers.
func HostCertificateChoices(ctx context.Context, q Querier) ([]HostCertificateChoice, error) {
	rows, err := q.QueryContext(ctx, `SELECT COALESCE(x.host_id,''),x.covers,x.value,x.watch,x.actor,COALESCE(NULLIF(u.display_name,''),u.username,x.actor),x.created_ms,COALESCE(NULLIF(h.display_name,''),h.hostname,'')
		FROM host_certificate_choices x LEFT JOIN users u ON u.id=x.actor LEFT JOIN worker_hosts h ON h.id=x.host_id
		WHERE x.host_id IS NULL OR h.deleted_ms IS NULL ORDER BY x.created_ms DESC,x.covers,x.value,x.host_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostCertificateChoice
	for rows.Next() {
		var c HostCertificateChoice
		var ms int64
		if err := rows.Scan(&c.HostID, &c.Covers, &c.Value, &c.Watch, &c.Actor, &c.ActorName, &ms, &c.Hostname); err != nil {
			return nil, err
		}
		c.Created = T(ms)
		out = append(out, c)
	}
	return out, rows.Err()
}

// SetHostCertificateChoice records or removes a choice and reports whether that
// changed anything. The first person who made a choice stays named.
func SetHostCertificateChoice(ctx context.Context, tx *sql.Tx, c HostCertificateChoice, chosen bool) (bool, error) {
	var res sql.Result
	var err error
	if chosen {
		res, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO host_certificate_choices(id,host_id,covers,value,watch,actor,created_ms) VALUES(?,NULLIF(?,''),?,?,?,?,?)`,
			NewID("choice"), c.HostID, c.Covers, c.Value, c.Watch, c.Actor, Ms(c.Created))
	} else {
		res, err = tx.ExecContext(ctx, `DELETE FROM host_certificate_choices WHERE COALESCE(host_id,'')=? AND covers=? AND value=?`, c.HostID, c.Covers, c.Value)
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// SetServiceWatch records whether a service that renews its certificate by itself
// is watched, and reports whether that changed anything. A row is kept only where
// it says something else than what counts without it: for one computer the choice
// for all, and for all not to watch. No choice ends another one.
func SetServiceWatch(ctx context.Context, tx *sql.Tx, c HostCertificateChoice) (bool, error) {
	var here, all sql.NullBool
	err := tx.QueryRowContext(ctx, `SELECT (SELECT watch FROM host_certificate_choices WHERE COALESCE(host_id,'')=?1 AND covers=?2 AND value=?3),
		(SELECT watch FROM host_certificate_choices WHERE host_id IS NULL AND covers=?2 AND value=?3)`, c.HostID, CoversService, c.Value).Scan(&here, &all)
	if err != nil {
		return false, err
	}
	var changed bool
	if here.Valid && here.Bool == c.Watch {
		return false, nil
	}
	if here.Valid {
		if changed, err = SetHostCertificateChoice(ctx, tx, c, false); err != nil {
			return false, err
		}
	}
	if c.Watch == (c.HostID != "" && all.Bool) {
		return changed, nil
	}
	return SetHostCertificateChoice(ctx, tx, c, true)
}
