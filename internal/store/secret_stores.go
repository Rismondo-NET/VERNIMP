package store

import (
	"context"
	"database/sql"
	"time"
)

// SecretStore is a server that credentials are read from.
type SecretStore struct {
	ID, Name, Kind, Address, TrustedRootsPEM, Namespace, RoleID string
	CredentialSecretID                                          string // the sealed secret ID of the AppRole
	Revision                                                    int64
	Created                                                     time.Time
}

// SecretStoreOpenBao is OpenBao and HashiCorp Vault: both have the same
// interface for KV version 2 and AppRole.
const SecretStoreOpenBao = "openbao"

const secretStoreCols = `id,name,kind,address,trusted_roots_pem,namespace,role_id,credential_secret_id,revision,created_ms`

func scanSecretStore(r interface{ Scan(...any) error }) (SecretStore, error) {
	var s SecretStore
	var created int64
	err := r.Scan(&s.ID, &s.Name, &s.Kind, &s.Address, &s.TrustedRootsPEM, &s.Namespace, &s.RoleID, &s.CredentialSecretID, &s.Revision, &created)
	s.Created = T(created)
	return s, notFound(err)
}

// GetSecretStore loads one store.
func GetSecretStore(ctx context.Context, q Querier, id string) (SecretStore, error) {
	return scanSecretStore(q.QueryRowContext(ctx, `SELECT `+secretStoreCols+` FROM secret_stores WHERE id=?`, id))
}

// ListSecretStores lists the stores by name.
func ListSecretStores(ctx context.Context, q Querier) ([]SecretStore, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+secretStoreCols+` FROM secret_stores ORDER BY name COLLATE NOCASE,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecretStore
	for rows.Next() {
		s, err := scanSecretStore(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// SaveSecretStore adds a store or replaces what is stored for its id.
func SaveSecretStore(ctx context.Context, q Querier, s SecretStore) error {
	_, err := q.ExecContext(ctx, `INSERT INTO secret_stores(`+secretStoreCols+`) VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name,address=excluded.address,trusted_roots_pem=excluded.trusted_roots_pem,
		namespace=excluded.namespace,role_id=excluded.role_id,credential_secret_id=excluded.credential_secret_id,revision=excluded.revision`,
		s.ID, s.Name, s.Kind, s.Address, s.TrustedRootsPEM, s.Namespace, s.RoleID, s.CredentialSecretID, s.Revision, Ms(s.Created))
	return mapUnique(err)
}

// DeleteSecretStore removes a store that nothing uses, with the replaced
// credentials that still name it. The caller has checked the use.
func DeleteSecretStore(ctx context.Context, tx *sql.Tx, id string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE id IN (SELECT secret_id FROM secret_store_credentials WHERE store_id=?)`, id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM secret_stores WHERE id=?`, id)
	return err
}

// StoreField says which field of the secret fills a field of the credential.
type StoreField struct {
	Name string `json:"name"`
	From string `json:"from"`
}

// How the fields make the credential: one JSON object, or the values joined
// with colons, as the systems expect that take one text.
const (
	StoreFormObject = "object"
	StoreFormText   = "text"
)

// StoreCredential is the place in a secret store that a credential is read from.
type StoreCredential struct {
	SecretID, StoreID, Mount, Path, Form string
	Fields                               []StoreField
	RefusedVersion                       string
}

const storeCredentialCols = `secret_id,store_id,mount,path,form,fields,refused_version`

func scanStoreCredential(r interface{ Scan(...any) error }) (StoreCredential, error) {
	var c StoreCredential
	var fields string
	err := r.Scan(&c.SecretID, &c.StoreID, &c.Mount, &c.Path, &c.Form, &fields, &c.RefusedVersion)
	decodeJSON(fields, &c.Fields)
	return c, notFound(err)
}

// GetStoreCredential returns ErrNotFound for a credential that was typed.
func GetStoreCredential(ctx context.Context, q Querier, secretID string) (StoreCredential, error) {
	return scanStoreCredential(q.QueryRowContext(ctx, `SELECT `+storeCredentialCols+` FROM secret_store_credentials WHERE secret_id=?`, secretID))
}

// PutStoreCredential records the place of the credential SecretID.
func PutStoreCredential(ctx context.Context, q Querier, c StoreCredential) error {
	_, err := q.ExecContext(ctx, `INSERT INTO secret_store_credentials(`+storeCredentialCols+`) VALUES(?,?,?,?,?,?,?)`,
		c.SecretID, c.StoreID, c.Mount, c.Path, c.Form, jsonString(c.Fields), c.RefusedVersion)
	return err
}

// RefuseStoreCredential records which version of the secret was refused.
func RefuseStoreCredential(ctx context.Context, q Querier, secretID, version string) error {
	_, err := q.ExecContext(ctx, `UPDATE secret_store_credentials SET refused_version=? WHERE secret_id=?`, version, secretID)
	return err
}

// StoreCredentialUse is a DNS provider or a connection whose current
// credential is read from a store.
type StoreCredentialUse struct {
	StoreCredential
	Kind, ID, Name string // Kind is dns_profile or connection_profile
	Status         string
}

// StoreCredentialUses lists them by name, for all stores.
func StoreCredentialUses(ctx context.Context, q Querier) ([]StoreCredentialUse, error) {
	rows, err := q.QueryContext(ctx, `SELECT c.secret_id,c.store_id,c.mount,c.path,c.form,c.fields,c.refused_version,u.kind,u.id,u.name,u.status
		FROM secret_store_credentials c JOIN (
			SELECT 'dns_profile' AS kind,id,name,status,credential_secret_id AS sid FROM dns_profiles
			UNION ALL SELECT 'connection_profile',id,name,status,auth_secret_id FROM connection_profiles) u ON u.sid=c.secret_id
		ORDER BY u.name COLLATE NOCASE,u.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoreCredentialUse
	for rows.Next() {
		var u StoreCredentialUse
		var fields string
		if err := rows.Scan(&u.SecretID, &u.StoreID, &u.Mount, &u.Path, &u.Form, &fields, &u.RefusedVersion, &u.Kind, &u.ID, &u.Name, &u.Status); err != nil {
			return nil, err
		}
		decodeJSON(fields, &u.Fields)
		out = append(out, u)
	}
	return out, rows.Err()
}
