package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// KeyCustody says who has the private key of a certificate.
type KeyCustody struct {
	// ConnectionID is the computer that makes every key of the certificate and
	// never sends one, JobID the order its current request was made for.
	ConnectionID string
	JobID        string
	// Elsewhere: whoever sent the request keeps the key. With both empty,
	// VERNIMP has the key.
	Elsewhere bool
}

// DeliversTo reports whether a delivery through the connection can work: the
// key is here, or it is on just that computer.
func (k KeyCustody) DeliversTo(connectionID string) bool {
	return !k.Elsewhere && (k.ConnectionID == "" || k.ConnectionID == connectionID)
}

// Here reports whether VERNIMP has or will have the key.
func (k KeyCustody) Here() bool { return !k.Elsewhere && k.ConnectionID == "" }

// CertificateKeyCustody is known from the start, also before the first order.
func CertificateKeyCustody(ctx context.Context, q Querier, certificateID string) (KeyCustody, error) {
	var k KeyCustody
	err := q.QueryRowContext(ctx, `SELECT connection_profile_id,request_job_id FROM certificate_local_keys WHERE certificate_id=?`, certificateID).Scan(&k.ConnectionID, &k.JobID)
	if errors.Is(err, sql.ErrNoRows) {
		k.Elsewhere, err = HasCertificatePublicCSR(ctx, q, certificateID)
	}
	return k, err
}

// LocalKeyConnections is the computer of each of the certificates that has one.
func LocalKeyConnections(ctx context.Context, q Querier, certificateIDs []string) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT certificate_id,connection_profile_id FROM certificate_local_keys
		WHERE certificate_id IN (SELECT value FROM json_each(?))`, jsonString(certificateIDs))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var certificate, connection string
		if err := rows.Scan(&certificate, &connection); err != nil {
			return nil, err
		}
		out[certificate] = connection
	}
	return out, rows.Err()
}

// KeyComputer is the computer that makes the private keys of a certificate.
type KeyComputer struct {
	ID, Name string
	Granted  bool // the team of the certificate may use it
}

// KeyComputers reads them for several certificates at once.
func KeyComputers(ctx context.Context, q Querier, certificateIDs []string) (map[string]KeyComputer, error) {
	rows, err := q.QueryContext(ctx, `SELECT l.certificate_id,p.id,p.name,
			EXISTS(SELECT 1 FROM team_connection_profiles t WHERE t.connection_profile_id=p.id AND t.team_id=c.owner_team_id)
		FROM certificate_local_keys l JOIN certificates c ON c.id=l.certificate_id JOIN connection_profiles p ON p.id=l.connection_profile_id
		WHERE l.certificate_id IN (SELECT value FROM json_each(?))`, jsonString(certificateIDs))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]KeyComputer{}
	for rows.Next() {
		var certificate string
		var k KeyComputer
		if err := rows.Scan(&certificate, &k.ID, &k.Name, &k.Granted); err != nil {
			return nil, err
		}
		out[certificate] = k
	}
	return out, rows.Err()
}

func SetCertificateLocalKey(ctx context.Context, q Querier, certificateID, connectionID string, at time.Time) error {
	_, err := q.ExecContext(ctx, `INSERT INTO certificate_local_keys(certificate_id,connection_profile_id,created_ms) VALUES(?,?,?)`, certificateID, connectionID, Ms(at))
	return err
}

// SetLocalKeyRequest takes the request that the computer made for an order.
func SetLocalKeyRequest(ctx context.Context, q Querier, certificateID, connectionID, jobID string, der []byte) error {
	res, err := q.ExecContext(ctx, `UPDATE certificate_local_keys SET request_job_id=? WHERE certificate_id=? AND connection_profile_id=?`, jobID, certificateID, connectionID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrConflict
	}
	return ReplaceCertificatePublicCSR(ctx, q, certificateID, der)
}

// CertificateRequestForOrder is the only way for an issuer to the request of a
// certificate. One that a computer made is for one order: its key and the
// certificate of another order do not belong together.
func CertificateRequestForOrder(ctx context.Context, q Querier, certificateID, jobID string) ([]byte, error) {
	custody, err := CertificateKeyCustody(ctx, q, certificateID)
	if err != nil {
		return nil, err
	}
	if custody.ConnectionID != "" && custody.JobID != jobID {
		return nil, remote.Errorf(remote.Terminal, "the certificate request belongs to another order")
	}
	return CertificatePublicCSR(ctx, q, certificateID)
}

// LocalKeyCertificateNames are the certificates whose keys a computer makes.
func LocalKeyCertificateNames(ctx context.Context, q Querier, connectionID string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT c.name FROM certificate_local_keys l JOIN certificates c ON c.id=l.certificate_id WHERE l.connection_profile_id=? ORDER BY c.name`, connectionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}
