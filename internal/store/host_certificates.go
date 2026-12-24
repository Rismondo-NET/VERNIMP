package store

import (
	"context"
	"database/sql"
	"time"
)

// HostCertificateChoice says that somebody renews a certificate of a host
// outside VERNIMP. An empty fingerprint stands for every certificate there.
type HostCertificateChoice struct {
	HostID      string
	Fingerprint string
	Actor       string
	ActorName   string
	Created     time.Time
}

// HostCertificateChoices lists the choices of one host, or of all with an empty id.
func HostCertificateChoices(ctx context.Context, q Querier, hostID string) ([]HostCertificateChoice, error) {
	rows, err := q.QueryContext(ctx, `SELECT x.host_id,x.fingerprint,x.actor,COALESCE(NULLIF(u.display_name,''),u.username,x.actor),x.created_ms
		FROM host_certificate_choices x LEFT JOIN users u ON u.id=x.actor
		WHERE ?='' OR x.host_id=? ORDER BY x.host_id,x.fingerprint`, hostID, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostCertificateChoice
	for rows.Next() {
		var c HostCertificateChoice
		var ms int64
		if err := rows.Scan(&c.HostID, &c.Fingerprint, &c.Actor, &c.ActorName, &ms); err != nil {
			return nil, err
		}
		c.Created = T(ms)
		out = append(out, c)
	}
	return out, rows.Err()
}

// SetHostCertificateChoice records or removes a choice and reports whether that
// changed anything. The first person who made a choice stays named.
func SetHostCertificateChoice(ctx context.Context, tx *sql.Tx, c HostCertificateChoice, elsewhere bool) (bool, error) {
	var res sql.Result
	var err error
	if elsewhere {
		res, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO host_certificate_choices(host_id,fingerprint,actor,created_ms) VALUES(?,?,?,?)`,
			c.HostID, c.Fingerprint, c.Actor, Ms(c.Created))
	} else {
		res, err = tx.ExecContext(ctx, `DELETE FROM host_certificate_choices WHERE host_id=? AND fingerprint=?`, c.HostID, c.Fingerprint)
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
