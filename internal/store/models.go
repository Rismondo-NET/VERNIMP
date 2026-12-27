package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/leafnames"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Credential states of a profile.
const (
	StatusOK                 = "ok"
	StatusCredentialRejected = "credential_rejected"
)

// Environments. Anything not "lab" or "staging" is production for gating.
const (
	EnvLab        = "lab"
	EnvStaging    = "staging"
	EnvProduction = "production"
)

// ValidEnv reports whether e is a known environment.
func ValidEnv(e string) bool { return e == EnvLab || e == EnvStaging || e == EnvProduction }

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func mapUnique(err error) error {
	if IsUnique(err) {
		return ErrConflict
	}
	return err
}

// orEmpty keeps an absent object from being stored as null.
func orEmpty(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

func jsonString(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic("store: marshal: " + err.Error())
	}
	return string(b)
}

func decodeJSON(s string, v any) {
	if s == "" {
		return
	}
	_ = json.Unmarshal([]byte(s), v)
}

// ---- secrets ----

// PutSecret stores a sealed secret and returns its id.
func PutSecret(ctx context.Context, q Querier, id, objectID, purpose string, sl vault.Sealed, now time.Time) error {
	_, err := q.ExecContext(ctx, `INSERT INTO secrets(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms) VALUES(?,?,?,?,?,?,?)`,
		id, objectID, purpose, sl.KeyVersion, sl.WrappedDEK, sl.Ciphertext, Ms(now))
	return mapUnique(err)
}

// SecretRow is a stored sealed secret with its binding metadata.
type SecretRow struct {
	ID, ObjectID, Purpose string
	Sealed                vault.Sealed
}

// GetSecret loads a sealed secret.
func GetSecret(ctx context.Context, q Querier, id string) (SecretRow, error) {
	var r SecretRow
	var kv int64
	err := q.QueryRowContext(ctx, `SELECT id,object_id,purpose,key_version,wrapped_dek,ciphertext FROM secrets WHERE id=?`, id).
		Scan(&r.ID, &r.ObjectID, &r.Purpose, &kv, &r.Sealed.WrappedDEK, &r.Sealed.Ciphertext)
	r.Sealed.KeyVersion = uint32(kv)
	return r, notFound(err)
}

// FirstSecret returns the oldest sealed secret, or ErrNotFound when there is
// none. With a purpose, the oldest of that purpose.
func FirstSecret(ctx context.Context, q Querier, purpose string) (SecretRow, error) {
	var r SecretRow
	var kv int64
	query := `SELECT id,object_id,purpose,key_version,wrapped_dek,ciphertext FROM secrets`
	var args []any
	if purpose != "" {
		query += ` WHERE purpose=?`
		args = append(args, purpose)
	}
	err := q.QueryRowContext(ctx, query+` ORDER BY rowid LIMIT 1`, args...).
		Scan(&r.ID, &r.ObjectID, &r.Purpose, &kv, &r.Sealed.WrappedDEK, &r.Sealed.Ciphertext)
	r.Sealed.KeyVersion = uint32(kv)
	return r, notFound(err)
}

// ---- users and sessions ----

// User is an account: a local one with a password, or one linked to an identity
// of a directory, which has none.
type User struct {
	ID, Username, PasswordHash, Role string
	Disabled, Retired                bool
	Created                          time.Time
	// IDPTenant and IDPSubject identify the directory identity; both empty for a
	// local account. DisplayName is what the directory called the person at the
	// latest sign-in.
	IDPTenant, IDPSubject, DisplayName, IDPLogin string
	// TeamGrants are resolved for an authenticated request, not stored in users.
	TeamGrants []TeamGrant
}

// External reports whether the account signs in with the directory.
func (u User) External() bool { return u.IDPSubject != "" }

// Name is what people know the account by.
func (u User) Name() string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	return u.Username
}

// CreateUser inserts a user.
func CreateUser(ctx context.Context, q Querier, u User) error {
	role, teamOnly, requestOnly := storedUserRole(u.Role)
	_, err := q.ExecContext(ctx, `INSERT INTO users(id,username,password_hash,role,disabled,created_ms,idp_tenant,idp_subject,display_name,idp_login,team_only,request_only) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		u.ID, u.Username, u.PasswordHash, role, b2i(u.Disabled), Ms(u.Created), u.IDPTenant, u.IDPSubject, u.DisplayName, u.IDPLogin, teamOnly, requestOnly)
	return mapUnique(err)
}

func scanUser(r interface{ Scan(...any) error }) (User, error) {
	var u User
	var dis int
	var c int64
	err := r.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &dis, &c, &u.IDPTenant, &u.IDPSubject, &u.DisplayName, &u.IDPLogin, &u.Retired)
	u.Disabled = dis != 0
	u.Created = T(c)
	return u, err
}

const userCols = `id,username,password_hash,CASE WHEN request_only THEN 'requester' WHEN team_only THEN 'scoped' ELSE role END,disabled,created_ms,idp_tenant,idp_subject,display_name,idp_login,retired`

// GetUserByName loads a user by username.
func GetUserByName(ctx context.Context, q Querier, name string) (User, error) {
	u, err := scanUser(q.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE username=?`, name))
	return u, notFound(err)
}

// GetUser loads a user by id.
func GetUser(ctx context.Context, q Querier, id string) (User, error) {
	u, err := scanUser(q.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id=?`, id))
	return u, notFound(err)
}

// ListUsers returns all users by name.
func ListUsers(ctx context.Context, q Querier) ([]User, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CountAdmins returns the number of enabled admins.
func CountAdmins(ctx context.Context, q Querier) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0`).Scan(&n)
	return n, err
}

// SessionIdle is the earliest idle expiry used by authentication and audit replay.
const SessionIdle = 30 * time.Minute

// Session is a server-side session. Only hashes of the secrets are stored.
type Session struct {
	IDHash, UserID, CSRFHash   string
	Created, Expires, LastSeen time.Time
}

// CreateSession inserts a session.
func CreateSession(ctx context.Context, q Querier, s Session) error {
	_, err := q.ExecContext(ctx, `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms) VALUES(?,?,?,?,?,?)`,
		s.IDHash, s.UserID, s.CSRFHash, Ms(s.Created), Ms(s.Expires), Ms(s.LastSeen))
	return err
}

// GetSession loads a session by id hash.
func GetSession(ctx context.Context, q Querier, idHash string) (Session, error) {
	var s Session
	var c, e, l int64
	err := q.QueryRowContext(ctx, `SELECT id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms FROM sessions WHERE id_hash=?`, idHash).
		Scan(&s.IDHash, &s.UserID, &s.CSRFHash, &c, &e, &l)
	s.Created, s.Expires, s.LastSeen = T(c), T(e), T(l)
	return s, notFound(err)
}

// TouchSession records activity.
func TouchSession(ctx context.Context, q Querier, idHash string, now time.Time) error {
	_, err := q.ExecContext(ctx, `UPDATE sessions SET last_seen_ms=? WHERE id_hash=?`, Ms(now), idHash)
	return err
}

// DeleteSession removes a session.
func DeleteSession(ctx context.Context, q Querier, idHash string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash=?`, idHash)
	return err
}

// ---- bootstrap token ----

// SetBootstrap stores the hash of the single-use first-admin token.
func SetBootstrap(ctx context.Context, q Querier, tokenHash string, expires time.Time) error {
	_, err := q.ExecContext(ctx, `INSERT INTO bootstrap(id,token_hash,expires_ms) VALUES(1,?,?)
		ON CONFLICT(id) DO UPDATE SET token_hash=excluded.token_hash, expires_ms=excluded.expires_ms WHERE used_ms IS NULL`,
		tokenHash, Ms(expires))
	return err
}

// Bootstrap is the stored first-admin token state.
type Bootstrap struct {
	TokenHash string
	Expires   time.Time
	Used      bool
}

// GetBootstrap reads it.
func GetBootstrap(ctx context.Context, q Querier) (Bootstrap, error) {
	var b Bootstrap
	var e int64
	var used sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT token_hash,expires_ms,used_ms FROM bootstrap WHERE id=1`).Scan(&b.TokenHash, &e, &used)
	b.Expires, b.Used = T(e), used.Valid
	return b, notFound(err)
}

// UseBootstrap marks the token used; it returns false if it already was.
func UseBootstrap(ctx context.Context, q Querier, now time.Time) (bool, error) {
	res, err := q.ExecContext(ctx, `UPDATE bootstrap SET used_ms=? WHERE id=1 AND used_ms IS NULL`, Ms(now))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// ---- CA profiles ----

// CAProfile is the shared record for a certificate issuer.
type CAProfile struct {
	ID, Name, DirectoryURL, Environment string
	Source                              string
	TLSRootsPEM, IssuerRootsPEM         string
	ContactEmail, AccountURL            string
	AccountKeySecretID                  string
	AllowLoopback                       bool
	PrivateDirectory                    bool
	AbandonedOrders                     int
	Status, StatusDetail                string
	Created                             time.Time
	// CatalogueID is the row of the CA catalogue the profile was made from, if any.
	CatalogueID string
	// EABKid and EABSecretID are the External Account Binding credential: the key
	// ID, and the sealed HMAC key. Both are empty for a profile without one.
	EABKid, EABSecretID string
	// EABRefused says that the CA refused that credential, see SetCAEABRefused.
	EABRefused bool
	// Retired is when an administrator retired the profile, zero while it can be used.
	Retired time.Time
}

const caCols = `id,name,directory_url,environment,tls_roots_pem,issuer_roots_pem,contact_email,account_url,account_key_secret_id,allow_loopback,abandoned_orders,status,status_detail,created_ms,catalogue_id,eab_kid,eab_hmac_secret_id,eab_refused,source`

const caSelectCols = caCols + `,retired_ms,EXISTS(SELECT 1 FROM private_acme_profiles WHERE ca_profile_id=ca_profiles.id)`

func scanCA(r interface{ Scan(...any) error }) (CAProfile, error) {
	var p CAProfile
	var al int
	var c int64
	var retired sql.NullInt64
	err := r.Scan(&p.ID, &p.Name, &p.DirectoryURL, &p.Environment, &p.TLSRootsPEM, &p.IssuerRootsPEM, &p.ContactEmail, &p.AccountURL, &p.AccountKeySecretID, &al, &p.AbandonedOrders, &p.Status, &p.StatusDetail, &c,
		&p.CatalogueID, &p.EABKid, &p.EABSecretID, &p.EABRefused, &p.Source, &retired, &p.PrivateDirectory)
	p.AllowLoopback, p.Created, p.Retired = al != 0, T(c), FromNullMs(retired)
	return p, err
}

// CreateCAProfile inserts a CA profile.
func CreateCAProfile(ctx context.Context, q Querier, p CAProfile) error {
	if p.Status == "" {
		p.Status = StatusOK
	}
	if p.Source == "" {
		p.Source = CASourceACME
	}
	if p.PrivateDirectory {
		if _, ok := q.(*sql.Tx); !ok || p.Source != CASourceACME || p.Environment != EnvProduction {
			return errors.New("private ACME profiles require a production profile transaction")
		}
	}
	_, err := q.ExecContext(ctx, `INSERT INTO ca_profiles(`+caCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.Name, p.DirectoryURL, p.Environment, p.TLSRootsPEM, p.IssuerRootsPEM, p.ContactEmail, p.AccountURL, p.AccountKeySecretID, b2i(p.AllowLoopback), p.AbandonedOrders, p.Status, p.StatusDetail, Ms(p.Created),
		p.CatalogueID, p.EABKid, p.EABSecretID, b2i(p.EABRefused), p.Source)
	if err == nil && p.PrivateDirectory {
		_, err = q.ExecContext(ctx, "INSERT INTO private_acme_profiles(ca_profile_id) VALUES(?)", p.ID)
	}
	return mapUnique(err)
}

// GetCAProfile loads a CA profile.
func GetCAProfile(ctx context.Context, q Querier, id string) (CAProfile, error) {
	p, err := scanCA(q.QueryRowContext(ctx, `SELECT `+caSelectCols+` FROM ca_profiles WHERE id=?`, id))
	return p, notFound(err)
}

// ListCAProfiles lists CA profiles.
func ListCAProfiles(ctx context.Context, q Querier) ([]CAProfile, error) {
	return listCAProfiles(ctx, q, ` ORDER BY name`)
}

// CAProfilesOf lists the CA profiles of these certificates.
func CAProfilesOf(ctx context.Context, q Querier, certs []Certificate) ([]CAProfile, error) {
	ids := map[string]bool{}
	for _, c := range certs {
		ids[c.CAProfileID] = true
	}
	return listCAProfiles(ctx, q, ` WHERE id IN (SELECT key FROM json_each(?))`, jsonString(ids))
}

func listCAProfiles(ctx context.Context, q Querier, where string, args ...any) ([]CAProfile, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+caSelectCols+` FROM ca_profiles`+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CAProfile
	for rows.Next() {
		p, err := scanCA(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetCAAccountKey records the sealed account key if none is recorded yet. It
// returns false when another writer was first.
func SetCAAccountKey(ctx context.Context, q Querier, id, keySecretID string) (bool, error) {
	res, err := q.ExecContext(ctx, `UPDATE ca_profiles SET account_key_secret_id=? WHERE id=? AND account_key_secret_id=''`, keySecretID, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// SetCAAccountURL records the registered ACME account.
func SetCAAccountURL(ctx context.Context, q Querier, id, accountURL string) error {
	_, err := q.ExecContext(ctx, `UPDATE ca_profiles SET account_url=? WHERE id=?`, accountURL, id)
	return err
}

// SetCAStatus records ok / credential_rejected.
func SetCAStatus(ctx context.Context, q Querier, id, status, detail string) error {
	_, err := q.ExecContext(ctx, `UPDATE ca_profiles SET status=?, status_detail=?, eab_refused=0 WHERE id=?`, status, detail, id)
	return err
}

// SetCAEABRefused records that the rejection of a profile is the CA refusing its
// EAB credential. Any later status change forgets it.
func SetCAEABRefused(ctx context.Context, q Querier, id string) error {
	_, err := q.ExecContext(ctx, `UPDATE ca_profiles SET eab_refused=1 WHERE id=?`, id)
	return err
}

// SetCAEAB replaces the External Account Binding credential and allows calls
// again. It does nothing, and returns false, for a profile that already has an
// account: the credential is only ever used to register one.
func SetCAEAB(ctx context.Context, q Querier, id, kid, secretID string) (bool, error) {
	res, err := q.ExecContext(ctx, `UPDATE ca_profiles SET eab_kid=?, eab_hmac_secret_id=?, status='ok', status_detail='', eab_refused=0 WHERE id=? AND account_url=''`, kid, secretID, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// CountAbandonedOrder counts an order abandoned after an unknown newOrder.
func CountAbandonedOrder(ctx context.Context, q Querier, id string) error {
	_, err := q.ExecContext(ctx, `UPDATE ca_profiles SET abandoned_orders=abandoned_orders+1 WHERE id=?`, id)
	return err
}

// ---- DNS profiles ----

// DNSProfile maps a provider id to a sealed credential and the zones it may write.
type DNSProfile struct {
	ID, Name, Provider, CredentialSecretID, Environment string
	Zones                                               []string
	AllowLoopback                                       bool
	Status, StatusDetail                                string
	Created                                             time.Time
	// Retired is when an administrator retired the profile, zero while it can be used.
	Retired time.Time
}

const dnsCols = `id,name,provider,credential_secret_id,zones,environment,allow_loopback,status,status_detail,created_ms`

const dnsSelectCols = dnsCols + `,retired_ms`

func scanDNS(r interface{ Scan(...any) error }) (DNSProfile, error) {
	var p DNSProfile
	var z string
	var al int
	var c int64
	var retired sql.NullInt64
	err := r.Scan(&p.ID, &p.Name, &p.Provider, &p.CredentialSecretID, &z, &p.Environment, &al, &p.Status, &p.StatusDetail, &c, &retired)
	decodeJSON(z, &p.Zones)
	p.AllowLoopback, p.Created, p.Retired = al != 0, T(c), FromNullMs(retired)
	return p, err
}

// CreateDNSProfile inserts a DNS profile.
func CreateDNSProfile(ctx context.Context, q Querier, p DNSProfile) error {
	if p.Status == "" {
		p.Status = StatusOK
	}
	_, err := q.ExecContext(ctx, `INSERT INTO dns_profiles(`+dnsCols+`) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.Name, p.Provider, p.CredentialSecretID, jsonString(p.Zones), p.Environment, b2i(p.AllowLoopback), p.Status, p.StatusDetail, Ms(p.Created))
	return mapUnique(err)
}

// GetDNSProfile loads a DNS profile.
func GetDNSProfile(ctx context.Context, q Querier, id string) (DNSProfile, error) {
	p, err := scanDNS(q.QueryRowContext(ctx, `SELECT `+dnsSelectCols+` FROM dns_profiles WHERE id=?`, id))
	return p, notFound(err)
}

// ListDNSProfiles lists DNS profiles.
func ListDNSProfiles(ctx context.Context, q Querier) ([]DNSProfile, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+dnsSelectCols+` FROM dns_profiles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DNSProfile
	for rows.Next() {
		p, err := scanDNS(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetDNSStatus records ok / credential_rejected.
func SetDNSStatus(ctx context.Context, q Querier, id, status, detail string) error {
	_, err := q.ExecContext(ctx, `UPDATE dns_profiles SET status=?, status_detail=? WHERE id=?`, status, detail, id)
	return err
}

// SetDNSCredential replaces the sealed credential and clears the status.
func SetDNSCredential(ctx context.Context, q Querier, id, secretID string) error {
	_, err := q.ExecContext(ctx, `UPDATE dns_profiles SET credential_secret_id=?, status='ok', status_detail='' WHERE id=?`, secretID, id)
	return err
}

// ---- connection profiles ----

// ConnectionProfile is how VERNIMP reaches one target's management interface.
type ConnectionProfile struct {
	ID, Name, Adapter, Host      string
	Port                         int
	AuthSecretID                 string
	Pins                         []string // lower-case hex SHA-256 of acceptable leaf SubjectPublicKeyInfo
	TrustedRootsPEM, Environment string
	AllowLoopback                bool
	Status, StatusDetail         string
	Created                      time.Time
	// DeviceIdentity is what the device said it is at first contact, "" before.
	DeviceIdentity           string
	Config                   map[string]string
	CredentialCertificatePEM string
}

const connCols = `id,name,adapter,host,port,auth_secret_id,pins,trusted_roots_pem,environment,allow_loopback,status,status_detail,created_ms,device_identity,connection_config,credential_certificate_pem`

func scanConn(r interface{ Scan(...any) error }) (ConnectionProfile, error) {
	var p ConnectionProfile
	var pins, config string
	var al int
	var c int64
	err := r.Scan(&p.ID, &p.Name, &p.Adapter, &p.Host, &p.Port, &p.AuthSecretID, &pins, &p.TrustedRootsPEM, &p.Environment, &al, &p.Status, &p.StatusDetail, &c, &p.DeviceIdentity, &config, &p.CredentialCertificatePEM)
	decodeJSON(pins, &p.Pins)
	decodeJSON(config, &p.Config)
	p.AllowLoopback, p.Created = al != 0, T(c)
	return p, err
}

// CreateConnectionProfile inserts a connection profile.
func CreateConnectionProfile(ctx context.Context, q Querier, p ConnectionProfile) error {
	if p.Status == "" {
		p.Status = StatusOK
	}
	_, err := q.ExecContext(ctx, `INSERT INTO connection_profiles(`+connCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.Name, p.Adapter, p.Host, p.Port, p.AuthSecretID, jsonString(p.Pins), p.TrustedRootsPEM, p.Environment, b2i(p.AllowLoopback), p.Status, p.StatusDetail, Ms(p.Created), p.DeviceIdentity, jsonString(p.Config), p.CredentialCertificatePEM)
	return mapUnique(err)
}

// SetConnectionCertificate atomically selects a new sealed key and its public certificate.
func SetConnectionCertificate(ctx context.Context, q Querier, id, secretID, pem string) error {
	_, err := q.ExecContext(ctx, `UPDATE connection_profiles SET auth_secret_id=?, credential_certificate_pem=?, status='ok', status_detail='' WHERE id=?`, secretID, pem, id)
	return err
}

// GetConnectionProfile loads a connection profile.
func GetConnectionProfile(ctx context.Context, q Querier, id string) (ConnectionProfile, error) {
	p, err := scanConn(q.QueryRowContext(ctx, `SELECT `+connCols+` FROM connection_profiles WHERE id=?`, id))
	return p, notFound(err)
}

// ListConnectionProfiles lists connection profiles.
func ListConnectionProfiles(ctx context.Context, q Querier) ([]ConnectionProfile, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+connCols+` FROM connection_profiles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConnectionProfile
	for rows.Next() {
		p, err := scanConn(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ConnectionUse records the references that govern connection changes.
type ConnectionUse struct {
	Consumers, EnrolledHost, Production bool
}

// GetConnectionUse checks consumers, hosts, and the profiles behind each certificate binding.
func GetConnectionUse(ctx context.Context, q Querier, p ConnectionProfile) (ConnectionUse, error) {
	var use ConnectionUse
	err := q.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM active_consumers WHERE connection_profile_id = ?1),
		EXISTS(SELECT 1 FROM worker_hosts WHERE connection_id = ?1),
		EXISTS(SELECT 1 FROM active_consumers WHERE connection_profile_id = ?1 AND environment = 'production') OR
		EXISTS(SELECT 1 FROM bindings b JOIN certificates c ON c.id = b.certificate_id
			JOIN ca_profiles ca ON ca.id = c.ca_profile_id
			WHERE b.connection_profile_id = ?1 AND (c.environment = 'production' OR ca.environment = 'production' OR
				EXISTS(SELECT 1 FROM json_each(c.dns_profile_ids) j JOIN dns_profiles dns ON dns.id = j.value
					WHERE dns.environment = 'production')))`, p.ID).Scan(&use.Consumers, &use.EnrolledHost, &use.Production)
	use.Production = use.Production || (use.Consumers && p.Environment == EnvProduction)
	return use, err
}

// ConnectionHasCertificatesIn reports whether a certificate bound through the
// connection belongs to any of the given environments.
func ConnectionHasCertificatesIn(ctx context.Context, q Querier, id string, environments []string) (bool, error) {
	var exists bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM bindings b JOIN certificates c ON c.id=b.certificate_id
		WHERE b.connection_profile_id=? AND c.environment IN (SELECT value FROM json_each(?)))`, id, jsonString(environments)).Scan(&exists)
	return exists, err
}

// UpdateConnectionProfile updates the profile and, on reclassification, its consumers.
func UpdateConnectionProfile(ctx context.Context, tx *sql.Tx, p ConnectionProfile, reclassified bool) error {
	if _, err := tx.ExecContext(ctx, `UPDATE connection_profiles SET name=?, environment=? WHERE id=?`, p.Name, p.Environment, p.ID); err != nil {
		return mapUnique(err)
	}
	if reclassified {
		_, err := tx.ExecContext(ctx, `UPDATE consumers SET environment=? WHERE connection_profile_id=? AND removed_name IS NULL`, p.Environment, p.ID)
		return err
	}
	return nil
}

// DeleteConnectionProfile removes an unused profile and its sealed credentials.
func DeleteConnectionProfile(ctx context.Context, tx *sql.Tx, id string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM connection_profiles WHERE id=?`, id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE object_id=?`, id)
	return err
}

// SetConnectionPins replaces the acceptable pins.
func SetConnectionPins(ctx context.Context, q Querier, id string, pins []string) error {
	_, err := q.ExecContext(ctx, `UPDATE connection_profiles SET pins=? WHERE id=?`, jsonString(pins), id)
	return err
}

// SetConnectionTrustedRoots replaces the CA certificates a connection accepts.
func SetConnectionTrustedRoots(ctx context.Context, q Querier, id, pem string) error {
	_, err := q.ExecContext(ctx, `UPDATE connection_profiles SET trusted_roots_pem=? WHERE id=?`, pem, id)
	return err
}

// DeviceLockKey is the lock of every job that writes to one device. It is the
// profile's and never changes. A device has one profile: the identity a device
// reports is unique across profiles and is checked before every read and write,
// so a second profile that reaches the same device is stopped at its first
// contact, whichever lock it holds.
//
// The key was once moved to the device's identity at first contact. A job that
// was parked before that kept the old key, and after a retry ran beside new
// jobs for the same device (review of M3, finding 1). A key that never changes
// cannot split like that.
func DeviceLockKey(p ConnectionProfile) string {
	return "connection:" + p.ID
}

// RecordDeviceIdentity records what the device said it is at first contact,
// and in the same transaction moves the jobs that are waiting for or running on
// the device from the profile's lock to the device's. A device already recorded
// for another profile is ErrConflict and nothing changes.
func RecordDeviceIdentity(ctx context.Context, tx *sql.Tx, id, identity string) error {
	p, err := GetConnectionProfile(ctx, tx, id)
	if err != nil {
		return err
	}
	if p.DeviceIdentity != "" {
		if p.DeviceIdentity == identity {
			return nil
		}
		return fmt.Errorf("%w: connection profile %s already has a device identity", ErrConflict, id)
	}
	res, err := tx.ExecContext(ctx, `UPDATE connection_profiles SET device_identity=? WHERE id=? AND device_identity=''`, identity, id)
	if err != nil {
		return mapUnique(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: connection profile %s already has a device identity", ErrConflict, id)
	}
	return nil
}

// ConnectionProfileByIdentity finds the profile that holds a device identity.
func ConnectionProfileByIdentity(ctx context.Context, q Querier, identity string) (ConnectionProfile, error) {
	p, err := scanConn(q.QueryRowContext(ctx, `SELECT `+connCols+` FROM connection_profiles WHERE device_identity=?`, identity))
	return p, notFound(err)
}

// SetConnectionCredential replaces the sealed credential and clears the status.
func SetConnectionCredential(ctx context.Context, q Querier, id, secretID string) error {
	_, err := q.ExecContext(ctx, `UPDATE connection_profiles SET auth_secret_id=?, status='ok', status_detail='' WHERE id=?`, secretID, id)
	return err
}

// SetConnectionStatus records ok / credential_rejected.
func SetConnectionStatus(ctx context.Context, q Querier, id, status, detail string) error {
	_, err := q.ExecContext(ctx, `UPDATE connection_profiles SET status=?, status_detail=? WHERE id=?`, status, detail, id)
	return err
}

// ---- certificates and versions ----

// Certificate is a managed certificate entry.
type Certificate struct {
	ID, Name    string
	Names       []string
	CAProfileID string
	// DNSProfileIDs are the DNS profiles the certificate may use. Which one
	// answers a name is decided per name, from the zones the profiles list.
	DNSProfileIDs     []string
	KeyPolicy         string
	RenewBeforeDays   int
	Paused            bool
	Archived          bool
	Deleted           bool // Only the historical identity is left, see DeleteCertificate.
	Environment       string
	Created           time.Time
	TemplateID        string
	TemplateVersionID string
	Identity          *pki.Identity
	OwnerTeamID       string
	// ACMEPreauthorizedOnly limits issuance to pre-authorized names. The
	// schema accepts it only when DNSProfileIDs is empty.
	ACMEPreauthorizedOnly bool
}

const newCertCols = `id,name,names,ca_profile_id,dns_profile_ids,key_policy,renew_before_days,paused,environment,created_ms,template_id,template_version_id,identity,owner_team_id,acme_preauthorized_only`
const certCols = newCertCols + ",archived"

func scanCert(r interface{ Scan(...any) error }) (Certificate, error) {
	var c Certificate
	var names, dnsIDs string
	var templateID, templateVersionID, identity, owner sql.NullString
	var paused int
	var cr int64
	err := r.Scan(&c.ID, &c.Name, &names, &c.CAProfileID, &dnsIDs, &c.KeyPolicy, &c.RenewBeforeDays, &paused, &c.Environment, &cr, &templateID, &templateVersionID, &identity, &owner, &c.ACMEPreauthorizedOnly, &c.Archived)
	if err != nil {
		return c, err
	}
	c.TemplateID, c.TemplateVersionID = templateID.String, templateVersionID.String
	if identity.Valid {
		c.Identity = new(pki.Identity)
		if err := json.Unmarshal([]byte(identity.String), c.Identity); err != nil {
			return c, fmt.Errorf("decode certificate identity: %w", err)
		}
	}
	decodeJSON(names, &c.Names)
	decodeJSON(dnsIDs, &c.DNSProfileIDs)
	c.Paused, c.Created = paused != 0, T(cr)
	c.OwnerTeamID = owner.String
	c.markDeleted()
	return c, err
}

// CreateCertificate inserts a certificate entry.
func CreateCertificate(ctx context.Context, q Querier, c Certificate) error {
	if c.Name == generatedName(c) {
		var err error
		if c.Name, err = freeCertificateName(ctx, q, c.Names[0]); err != nil {
			return err
		}
	}
	var identity any
	if c.Identity != nil {
		identity = jsonString(c.Identity)
	}
	_, err := q.ExecContext(ctx, `INSERT INTO certificates(`+newCertCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,NULLIF(?,''),NULLIF(?,''),?,NULLIF(?,''),?)`,
		c.ID, c.Name, jsonString(c.Names), c.CAProfileID, jsonString(c.DNSProfileIDs), c.KeyPolicy, c.RenewBeforeDays, b2i(c.Paused), c.Environment, Ms(c.Created), c.TemplateID, c.TemplateVersionID, identity, c.OwnerTeamID, b2i(c.ACMEPreauthorizedOnly))
	return mapUnique(err)
}

// GetCertificate loads a certificate entry.
func GetCertificate(ctx context.Context, q Querier, id string) (Certificate, error) {
	c, err := scanCert(q.QueryRowContext(ctx, `SELECT `+certCols+` FROM certificates WHERE id=?`, id))
	return c, notFound(err)
}

// CertificatesByID reads several certificates. An unknown one has no entry.
func CertificatesByID(ctx context.Context, q Querier, ids []string) (map[string]Certificate, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+certCols+` FROM certificates WHERE id IN (SELECT value FROM json_each(?))`, jsonString(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Certificate{}
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			return nil, err
		}
		out[c.ID] = c
	}
	return out, rows.Err()
}

// ListCertificates lists certificate entries, archived ones included. Deleted
// certificates are history, not entries.
func ListCertificates(ctx context.Context, q Querier) ([]Certificate, error) {
	all, err := ListRecordedCertificates(ctx, q)
	return slices.DeleteFunc(all, func(c Certificate) bool { return c.Deleted }), err
}

// ListRecordedCertificates is ListCertificates with the identities that deleted
// certificates leave behind, for views of what happened.
func ListRecordedCertificates(ctx context.Context, q Querier) ([]Certificate, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+certCols+` FROM certificates ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Certificate
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Version is one issued certificate. Immutable.
type Version struct {
	ID, CertificateID, OrderID string
	LeafPEM, ChainPEM          string
	KeySecretID, Fingerprint   string
	NotBefore, NotAfter        time.Time
	Serial                     string
	Created                    time.Time // monotonic sequence time, not a wall-clock observation
	Received                   time.Time
	ClockDisagreement          time.Time
	ClockSetback               time.Time
	// RenewalHold spreads the orders a changed default renewal time makes due.
	RenewalHold time.Time
	// CAProfileID is set when the certificate moved to another CA since, see
	// IssuedBy.
	CAProfileID       string
	ImportRestriction string
	ImportBindingID   string
	// Number counts from the certificate's first version. Deleting an older
	// version does not change it. Only ListVersions fills it in.
	Number int
	// ListVersions includes certificates awaiting or refused by the device
	// enrollment check, so an administrator can revoke them.
	DeviceCheck string `json:"-"` // pending or withheld, empty for an accepted version
}

// A new version never carries a hold.
const newVerCols = `id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms,received_ms,clock_disagreement_ms,clock_setback_ms,import_restriction,import_binding_id`
const verCols = newVerCols + `,renewal_hold_ms,COALESCE(ca_profile_id,'')`

func scanVersion(r interface{ Scan(...any) error }, extra ...any) (Version, error) {
	var v Version
	var nb, na, c int64
	var received, disagreement, setback, hold sql.NullInt64
	fields := []any{&v.ID, &v.CertificateID, &v.OrderID, &v.LeafPEM, &v.ChainPEM, &v.KeySecretID, &v.Fingerprint, &nb, &na, &v.Serial, &c, &received, &disagreement, &setback,
		&v.ImportRestriction, &v.ImportBindingID, &hold, &v.CAProfileID}
	err := r.Scan(append(fields, extra...)...)
	v.NotBefore, v.NotAfter, v.Created = T(nb), T(na), T(c)
	v.Received, v.ClockDisagreement, v.ClockSetback, v.RenewalHold = FromNullMs(received), FromNullMs(disagreement), FromNullMs(setback), FromNullMs(hold)
	return v, err
}

// IssuedAt returns a display time, never the internal sequence timestamp or a
// date in the future. NotBefore is the fallback when a receipt is unavailable.
// When the server's clock and the CA's dates were found to disagree, the
// receipt time is that clock's and NotBefore (the CA's own) is the better date,
// also after the clock has been corrected past a receipt that was ahead.
func (v Version) IssuedAt(now time.Time) time.Time {
	if !v.ClockDisagreement.IsZero() && !v.NotBefore.After(now) {
		return v.NotBefore
	}
	if !v.Received.IsZero() && !v.Received.After(now) {
		return v.Received
	}
	if !v.NotBefore.After(now) {
		return v.NotBefore
	}
	return time.Time{}
}

// CreateVersion inserts an immutable version.
//
// The versions of a certificate are a sequence, and "newest" is read from the
// stored time. A version is therefore never stored with a time earlier than
// the one before it: a clock that was set back must not put a new version
// behind an old one, where it would never be delivered or renewed.
//
// A certificate takes on what the order of the version changes about it.
func CreateVersion(ctx context.Context, q Querier, v Version) error {
	if err := takeChange(ctx, q, v.CertificateID, v.OrderID); err != nil {
		return err
	}
	_, err := q.ExecContext(ctx, `INSERT INTO versions(`+newVerCols+`,deleted_before,purpose) VALUES(?,?,?,?,?,?,?,?,?,?,
		MAX(?, COALESCE((SELECT MAX(created_ms)+1 FROM versions WHERE certificate_id=?), 0)),?,?,?,?,?,
		COALESCE((SELECT MAX(deleted_before) FROM versions WHERE certificate_id=?), 0),?)`,
		v.ID, v.CertificateID, v.OrderID, v.LeafPEM, v.ChainPEM, v.KeySecretID, v.Fingerprint, Ms(v.NotBefore), Ms(v.NotAfter), v.Serial, Ms(v.Created), v.CertificateID,
		NullMs(v.Created), NullMs(v.ClockDisagreement), NullMs(v.ClockSetback), v.ImportRestriction, v.ImportBindingID, v.CertificateID, string(pki.PurposeOfPEM(v.LeafPEM)))
	return mapUnique(err)
}

// IssuedBy is the CA profile that issued the version. The certificate names the
// CA of its next one.
func (v Version) IssuedBy(c Certificate) string {
	if v.CAProfileID != "" {
		return v.CAProfileID
	}
	return c.CAProfileID
}

// GetVersion loads a version.
func GetVersion(ctx context.Context, q Querier, id string) (Version, error) {
	v, err := scanVersion(q.QueryRowContext(ctx, `SELECT `+verCols+` FROM versions WHERE id=?`, id))
	return v, notFound(err)
}

// GetVersionByOrder loads the version issued by an order.
func GetVersionByOrder(ctx context.Context, q Querier, orderID string) (Version, error) {
	v, err := scanVersion(q.QueryRowContext(ctx, `SELECT `+verCols+` FROM versions WHERE order_id=?`, orderID))
	return v, notFound(err)
}

// ListVersions lists a certificate's versions, newest first.
func ListVersions(ctx context.Context, q Querier, certificateID string) ([]Version, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+verCols+`,deleted_before,
		COALESCE((SELECT CASE WHEN r.state='refused' THEN 'withheld' ELSE 'pending' END `+unreleasedDeviceOrder+`),'')
		FROM versions WHERE certificate_id=? ORDER BY created_ms DESC, rowid DESC`, certificateID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Version
	for rows.Next() {
		var deleted int
		var check string
		v, err := scanVersion(rows, &deleted, &check)
		if err != nil {
			return nil, err
		}
		v.Number = deleted
		v.DeviceCheck = check
		out = append(out, v)
	}
	for i := range out {
		out[i].Number += len(out) - i
	}
	return out, rows.Err()
}

// UnreleasedDeviceVersion is a predicate on the versions table. A device
// order is current only after the enrollment has accepted that exact version.
// A certificate of a VERNIMP CA that the enrollment withheld never is.
const UnreleasedDeviceVersion = `EXISTS(SELECT 1 ` + unreleasedDeviceOrder + `)`

const unreleasedDeviceOrder = `FROM scep_requests r WHERE r.certificate_id=versions.certificate_id AND r.version_id IS NOT versions.id
	AND (r.job_id=(SELECT job_id FROM acme_orders WHERE id=versions.order_id) OR 'scep:'||r.id=versions.order_id)`

// CurrentVersionID selects the current version of certificate c for read models.
const CurrentVersionID = `(SELECT id FROM versions WHERE certificate_id=c.id AND NOT ` + UnreleasedDeviceVersion + ` ORDER BY created_ms DESC,rowid DESC LIMIT 1)`

func CurrentVersion(ctx context.Context, q Querier, certificateID string) (Version, error) {
	v, err := scanVersion(q.QueryRowContext(ctx, `SELECT `+verCols+` FROM versions WHERE certificate_id=? AND NOT `+UnreleasedDeviceVersion+` ORDER BY created_ms DESC,rowid DESC LIMIT 1`, certificateID))
	return v, notFound(err)
}

// LatestVersion returns the newest stored version, including withheld orders.
// Use it for order sequencing. CurrentVersion is the one to monitor.
func LatestVersion(ctx context.Context, q Querier, certificateID string) (Version, error) {
	v, err := scanVersion(q.QueryRowContext(ctx, `SELECT `+verCols+` FROM versions WHERE certificate_id=? ORDER BY created_ms DESC, rowid DESC LIMIT 1`, certificateID))
	return v, notFound(err)
}

// VersionUnreleased says that a device enrollment has not accepted this version,
// or that no device got it yet although it was signed without a device ID list.
// The latter is current all the same, so that its renewal is announced.
func VersionUnreleased(ctx context.Context, q Querier, id string) (unreleased bool, err error) {
	err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM versions WHERE id=? AND (`+UnreleasedDeviceVersion+`
		OR EXISTS(SELECT 1 FROM scep_requests r WHERE r.certificate_id=versions.certificate_id AND r.version_id=versions.id AND r.signed_mark<>'' AND r.released_ms IS NULL)))`, id).Scan(&unreleased)
	return unreleased, err
}

// VersionLifetimes maps the fingerprint of each version to how long it is valid.
func VersionLifetimes(ctx context.Context, q Querier, certificateID string) (map[string]time.Duration, error) {
	rows, err := q.QueryContext(ctx, `SELECT fingerprint,not_after_ms-not_before_ms FROM versions WHERE certificate_id=?`, certificateID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Duration{}
	for rows.Next() {
		var fingerprint string
		var life int64
		if err := rows.Scan(&fingerprint, &life); err != nil {
			return nil, err
		}
		out[fingerprint] = time.Duration(life) * time.Millisecond
	}
	return out, rows.Err()
}

// ---- consumers and bindings ----

// Consumer is a system that serves a certificate.
type Consumer struct {
	ID, Name, Adapter, ConnectionProfileID, Environment string
	Paused                                              bool
	Config                                              json.RawMessage
	Created                                             time.Time
	OwnerTeamID                                         string
	Removed                                             bool // Only set for the historical identity of a removed consumer.
	// Blackouts are the periods for this consumer, ended ones included, by start.
	// Every read of consumers adds them, with one query and only if there is such
	// a period, so that no reader misses them. The consumers of one read share
	// the periods.
	Blackouts []*Blackout
}

const consCols = `id,name,adapter,connection_profile_id,environment,paused,config,created_ms,owner_team_id`

const readConsCols = `id,COALESCE(removed_name,name),adapter,COALESCE(connection_profile_id,''),environment,paused,config,created_ms,owner_team_id,removed_name IS NOT NULL,EXISTS(SELECT 1 FROM delivery_blackouts)`

func scanConsumer(r interface{ Scan(...any) error }) (c Consumer, periods bool, err error) {
	var p int
	var cfg string
	var cr int64
	var owner sql.NullString
	err = r.Scan(&c.ID, &c.Name, &c.Adapter, &c.ConnectionProfileID, &c.Environment, &p, &cfg, &cr, &owner, &c.Removed, &periods)
	c.Paused, c.Config, c.Created = p != 0, json.RawMessage(cfg), T(cr)
	c.OwnerTeamID = owner.String
	return c, periods, err
}

// CreateConsumer inserts a consumer.
func CreateConsumer(ctx context.Context, q Querier, c Consumer) error {
	if len(c.Config) == 0 {
		c.Config = json.RawMessage(`{}`)
	}
	_, err := q.ExecContext(ctx, `INSERT INTO consumers(`+consCols+`) VALUES(?,?,?,?,?,?,?,?,NULLIF(?, ''))`,
		c.ID, c.Name, c.Adapter, c.ConnectionProfileID, c.Environment, b2i(c.Paused), string(c.Config), Ms(c.Created), c.OwnerTeamID)
	return mapUnique(err)
}

// GetConsumer loads a consumer.
func GetConsumer(ctx context.Context, q Querier, id string) (Consumer, error) {
	return oneConsumer(ctx, q, `SELECT `+readConsCols+` FROM active_consumers WHERE id=?`, id)
}

// ListConsumers lists consumers.
func ListConsumers(ctx context.Context, q Querier) ([]Consumer, error) {
	return listConsumers(ctx, q, `SELECT `+readConsCols+` FROM active_consumers ORDER BY name`)
}

// ListCertificateConsumers returns each consumer paired with one of these
// certificates once, in the same order as ListConsumers. Approval previews also
// need the paused ones.
func ListCertificateConsumers(ctx context.Context, q Querier, certificateIDs ...string) ([]Consumer, error) {
	return listConsumers(ctx, q, `SELECT `+readConsCols+` FROM active_consumers
		WHERE id IN (SELECT consumer_id FROM bindings WHERE certificate_id IN (SELECT value FROM json_each(?))) ORDER BY name`, jsonString(certificateIDs))
}

// ListDeliveryConsumers includes historical identities for displaying delivery
// evidence. It must not be used to find targets for new work.
func ListDeliveryConsumers(ctx context.Context, q Querier) ([]Consumer, error) {
	return listConsumers(ctx, q, `SELECT `+readConsCols+` FROM consumers`)
}

func oneConsumer(ctx context.Context, q Querier, query, id string) (Consumer, error) {
	c, periods, err := scanConsumer(q.QueryRowContext(ctx, query, id))
	if err != nil || !periods {
		return c, notFound(err)
	}
	all := []Consumer{c}
	err = addBlackouts(ctx, q, all)
	return all[0], err
}

func listConsumers(ctx context.Context, q Querier, query string, args ...any) ([]Consumer, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Consumer
	var periods bool
	for rows.Next() {
		var c Consumer
		if c, periods, err = scanConsumer(rows); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil || !periods {
		return out, err
	}
	rows.Close()
	return out, addBlackouts(ctx, q, out)
}

// Endpoint is where a binding is observable on the wire.
type Endpoint struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	SNI  string `json:"sni"`
}

// Binding is one place on a consumer where a certificate is selected, plus the
// endpoints where that selection is observable.
type Binding struct {
	// FirstDelivery is cleared only in the transaction admitting the first delivery.
	FirstDelivery                                            string
	ID, ConsumerID, ConnectionProfileID, CertificateID, Kind string
	Params                                                   map[string]string
	Endpoints                                                []Endpoint
	Created                                                  time.Time
	// Replaced is what a person agreed to lose here, until VERNIMP's own
	// certificate is in this place. Nil: nobody was asked.
	Replaced *Replaced
}

const (
	FirstDeliveryHold      = "hold"
	FirstDeliveryAutomatic = "automatic"
)

const bindCols = `id,consumer_id,connection_profile_id,certificate_id,kind,params,endpoints,created_ms,first_delivery,replaced`

func scanBinding(r interface{ Scan(...any) error }) (Binding, error) {
	var b Binding
	var p, e, replaced string
	var c int64
	err := r.Scan(&b.ID, &b.ConsumerID, &b.ConnectionProfileID, &b.CertificateID, &b.Kind, &p, &e, &c, &b.FirstDelivery, &replaced)
	if replaced != "" {
		decodeJSON(replaced, &b.Replaced)
	}
	decodeJSON(p, &b.Params)
	// The store slot is a database key, not an operator or agent parameter.
	if len(b.Params) == 1 && b.Params[storeSlot] == b.CertificateID {
		delete(b.Params, storeSlot)
	}
	decodeJSON(e, &b.Endpoints)
	b.Created = T(c)
	return b, err
}

const storeSlot = "$certificate"

// CertificateSlot names a certificate's non-exclusive place in an import-only
// store. The ordinary uniqueness constraints still reject duplicate pairings.
func CertificateSlot(certificateID string) map[string]string {
	return map[string]string{storeSlot: certificateID}
}

// CreateBinding inserts a binding.
func CreateBinding(ctx context.Context, q Querier, b Binding) error {
	if b.Params == nil {
		b.Params = map[string]string{}
	}
	_, err := q.ExecContext(ctx, `INSERT INTO bindings(`+bindCols+`) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		b.ID, b.ConsumerID, b.ConnectionProfileID, b.CertificateID, b.Kind, jsonString(b.Params), jsonString(b.Endpoints), Ms(b.Created), b.FirstDelivery, b.Replaced.stored())
	return mapUnique(err)
}

// FindBindingByPlace returns the binding that pairs a place on a device with a
// certificate, whichever consumer names it.
func FindBindingByPlace(ctx context.Context, q Querier, connectionProfileID, kind string, params map[string]string, optionNames ...string) (Binding, error) {
	if params == nil {
		params = map[string]string{}
	}
	args := []any{connectionProfileID, kind}
	selection := "params"
	if len(optionNames) > 0 {
		selection = "json_remove(params" + strings.Repeat(",?", len(optionNames)) + ")"
		for _, name := range optionNames {
			args = append(args, "$."+strconv.Quote(name))
		}
	}
	args = append(args, jsonString(params))
	b, err := scanBinding(q.QueryRowContext(ctx, `SELECT `+bindCols+` FROM bindings WHERE connection_profile_id=? AND kind=? AND `+selection+`=?`, args...))
	return b, notFound(err)
}

// ListConnectionBindings lists the pairings on one connection profile.
func ListConnectionBindings(ctx context.Context, q Querier, connectionID string) ([]Binding, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+bindCols+` FROM bindings WHERE connection_profile_id=? ORDER BY id`, connectionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var bindings []Binding
	for rows.Next() {
		binding, err := scanBinding(rows)
		if err != nil {
			return nil, err
		}
		bindings = append(bindings, binding)
	}
	return bindings, rows.Err()
}

// GetBinding loads a pairing by ID.
func GetBinding(ctx context.Context, q Querier, id string) (Binding, error) {
	b, err := scanBinding(q.QueryRowContext(ctx, `SELECT `+bindCols+` FROM bindings WHERE id=?`, id))
	return b, notFound(err)
}

// ListBindings lists the bindings of a certificate on a consumer.
func ListBindings(ctx context.Context, q Querier, consumerID, certificateID string) ([]Binding, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+bindCols+` FROM bindings WHERE consumer_id=? AND certificate_id=? ORDER BY kind,params`, consumerID, certificateID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Binding
	for rows.Next() {
		b, err := scanBinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// ListConsumerBindings lists every binding on a consumer.
func ListConsumerBindings(ctx context.Context, q Querier, consumerID string) ([]Binding, error) {
	return listBindings(ctx, q, ` WHERE consumer_id=? ORDER BY kind`, consumerID)
}

// BindingsOfCertificates lists every binding of these certificates. Those of one
// consumer and certificate are in the order of ListBindings.
func BindingsOfCertificates(ctx context.Context, q Querier, certificateIDs []string) ([]Binding, error) {
	return listBindings(ctx, q, ` WHERE certificate_id IN (SELECT value FROM json_each(?)) ORDER BY kind,params`, jsonString(certificateIDs))
}

// EarlyReplacements lists by certificate when versions were stored that the CA
// had asked for early.
func EarlyReplacements(ctx context.Context, q Querier, certificateIDs []string) (map[string][]time.Time, error) {
	rows, err := q.QueryContext(ctx, `SELECT certificate_id,created_ms FROM versions WHERE early_replacement=1 AND certificate_id IN (SELECT value FROM json_each(?))`, jsonString(certificateIDs))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]time.Time{}
	for rows.Next() {
		var id string
		var created int64
		if err := rows.Scan(&id, &created); err != nil {
			return nil, err
		}
		out[id] = append(out[id], T(created))
	}
	return out, rows.Err()
}

// ListAllBindings lists every binding of the tenant.
func ListAllBindings(ctx context.Context, q Querier) ([]Binding, error) {
	return listBindings(ctx, q, ` ORDER BY id`)
}

func listBindings(ctx context.Context, q Querier, where string, args ...any) ([]Binding, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+bindCols+` FROM bindings`+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Binding
	for rows.Next() {
		b, err := scanBinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// ---- deployments and observations ----

// Deployment stages in order.
var Stages = []string{"issued", "staged", "imported", "bound", "verified"}

// Deployment is the delivery of one Version to one Consumer.
type Deployment struct {
	ID, VersionID, ConsumerID, CertificateID, JobID string
	Stage, State, ObjectName                        string
	// Retired is read from the recorded retirement and its cancelled job.
	Retired bool
	// Mode is "deploy", or "import" for a delivery that selects the
	// certificate nowhere.
	Mode                 string
	Cause, RollbackJobID string
	SupersededBy         string
	// SeparatedFrom is the delivery this place belonged to until its host held
	// it, see migration 0138.
	SeparatedFrom string
	// FailureCode and FailureEvidence say why the delivery failed, see
	// internal/cause; empty while nothing has gone wrong.
	FailureCode                       string
	FailureEvidence                   map[string]any
	ManagementPinBefore               string
	LastBind                          time.Time
	Staged, Imported, Bound, Verified time.Time
	LastError                         string
	Created, Updated                  time.Time
}

const depCols = `id,version_id,consumer_id,certificate_id,job_id,stage,state,object_name,mode,cause,failure_code,failure_evidence,rollback_job_id,management_pin_before,last_bind_ms,staged_ms,imported_ms,bound_ms,verified_ms,last_error,created_ms,updated_ms,superseded_by`

const readDepCols = depCols + `,separated_from,EXISTS (SELECT 1 FROM retired_deliveries r WHERE r.id=d.id)`

func scanDeployment(r interface{ Scan(...any) error }, extra ...any) (Deployment, error) {
	var d Deployment
	var lb, st, im, bo, ve sql.NullInt64
	var c, u int64
	var evidence string
	fields := []any{&d.ID, &d.VersionID, &d.ConsumerID, &d.CertificateID, &d.JobID, &d.Stage, &d.State, &d.ObjectName,
		&d.Mode, &d.Cause, &d.FailureCode, &evidence, &d.RollbackJobID, &d.ManagementPinBefore, &lb, &st, &im, &bo, &ve, &d.LastError, &c, &u, &d.SupersededBy, &d.SeparatedFrom, &d.Retired}
	err := r.Scan(append(fields, extra...)...)
	decodeJSON(evidence, &d.FailureEvidence)
	d.LastBind = FromNullMs(lb)
	d.Staged, d.Imported, d.Bound, d.Verified = FromNullMs(st), FromNullMs(im), FromNullMs(bo), FromNullMs(ve)
	d.Created, d.Updated = T(c), T(u)
	return d, err
}

// CreateDeployment inserts a deployment.
func CreateDeployment(ctx context.Context, q Querier, d Deployment) error {
	if d.Stage == "" {
		d.Stage = "issued"
	}
	if d.State == "" {
		d.State = "pending"
	}
	if d.Mode == "" {
		d.Mode = "deploy"
	}
	_, err := q.ExecContext(ctx, `INSERT INTO deployments(`+depCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.VersionID, d.ConsumerID, d.CertificateID, d.JobID, d.Stage, d.State, d.ObjectName, d.Mode, d.Cause, d.FailureCode, jsonString(orEmpty(d.FailureEvidence)), d.RollbackJobID, d.ManagementPinBefore,
		NullMs(d.LastBind), NullMs(d.Staged), NullMs(d.Imported), NullMs(d.Bound), NullMs(d.Verified), d.LastError, Ms(d.Created), Ms(d.Updated), d.SupersededBy)
	if err != nil || d.SeparatedFrom == "" {
		return mapUnique(err)
	}
	return changedOne(q.ExecContext(ctx, `UPDATE deployments SET separated_from=? WHERE id=?`, d.SeparatedFrom, d.ID))
}

// GetDeployment loads a deployment.
func GetDeployment(ctx context.Context, q Querier, id string) (Deployment, error) {
	d, err := scanDeployment(q.QueryRowContext(ctx, `SELECT `+readDepCols+` FROM deployments d WHERE id=?`, id))
	return d, notFound(err)
}

// ListDeployments lists deployments, newest first, optionally for one consumer.
func ListDeployments(ctx context.Context, q Querier, consumerID string) ([]Deployment, error) {
	query := `SELECT ` + readDepCols + ` FROM deployments d`
	var args []any
	if consumerID != "" {
		query += ` WHERE consumer_id=?`
		args = append(args, consumerID)
	}
	return listDeployments(ctx, q, query, args...)
}

func listDeployments(ctx context.Context, q Querier, query string, args ...any) ([]Deployment, error) {
	rows, err := q.QueryContext(ctx, query+` ORDER BY created_ms DESC, rowid DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Deployment
	for rows.Next() {
		d, err := scanDeployment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// UpdateDeployment writes every mutable field of d.
func UpdateDeployment(ctx context.Context, q Querier, d Deployment) error {
	_, err := q.ExecContext(ctx, `UPDATE deployments SET job_id=?,stage=?,state=?,object_name=?,cause=?,failure_code=?,failure_evidence=?,rollback_job_id=?,management_pin_before=?,last_bind_ms=?,staged_ms=?,imported_ms=?,bound_ms=?,verified_ms=?,last_error=?,updated_ms=? WHERE id=?`,
		d.JobID, d.Stage, d.State, d.ObjectName, d.Cause, d.FailureCode, jsonString(orEmpty(d.FailureEvidence)), d.RollbackJobID, d.ManagementPinBefore, NullMs(d.LastBind), NullMs(d.Staged), NullMs(d.Imported), NullMs(d.Bound), NullMs(d.Verified), d.LastError, Ms(d.Updated), d.ID)
	return err
}

// Binding states within a deployment. "binding" and "restoring" are recorded
// before the write that may or may not take effect.
const (
	BindPlanned   = "planned"
	BindWriting   = "binding"
	BindBound     = "bound"
	BindVerified  = "verified"
	BindRestoring = "restoring"
	BindRestored  = "restored"
)

// DeploymentBinding is one place a deployment changes.
type DeploymentBinding struct {
	DeploymentID, Key, BindingID, Kind string
	Params                             map[string]string
	ControlChannel                     bool
	Endpoints                          []Endpoint
	// Previous is what was selected there before the first bind; Replaces is
	// the object the new one takes the place of ("" when nothing changes).
	Previous            []string
	Replaces            string
	ReplacesFingerprint string
	ReplacesNotAfter    time.Time
	State               string
	SupersededBy        string
	// ConfiguredFP and ConfiguredRead are what the last read-back from the system
	// showed as selected at this place; zero until there was one that could say.
	ConfiguredFP   string
	ConfiguredRead time.Time
	Factory        *FactoryCertificate
	LossyBaseline  *string
}

// FactoryCertificate is the fallback authorised in a delivery's stored plan.
type FactoryCertificate struct {
	Selection   string
	Fingerprint string
	SPKI        string
	NotAfter    time.Time
	DER         []byte `json:"der,omitempty"`
}

// RestoredUnverified reports whether a place was written back but could not be
// proved by a probe: nothing is known to serve it, or the fingerprint of what
// it was restored to is not known. A rollback that ends with such a place says
// so instead of claiming everything was checked.
func (b DeploymentBinding) RestoredUnverified() bool {
	return b.State == BindRestored && (b.ReplacesFingerprint == "" && b.Factory == nil || len(b.Endpoints) == 0)
}

const depBindCols = `deployment_id,binding_key,binding_id,kind,params,control_channel,endpoints,previous,replaces,replaces_fp,replaces_not_after_ms,state,configured_fp,configured_read_ms,factory_rollback,lossy_baseline_fp,superseded_by`

// CreateDeploymentBinding records a place once; a second plan keeps what was
// recorded first.
func CreateDeploymentBinding(ctx context.Context, q Querier, b DeploymentBinding) error {
	if b.Params == nil {
		b.Params = map[string]string{}
	}
	if b.State == "" {
		b.State = BindPlanned
	}
	_, err := q.ExecContext(ctx, `INSERT INTO deployment_bindings(`+depBindCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(deployment_id,binding_key) DO NOTHING`,
		b.DeploymentID, b.Key, b.BindingID, b.Kind, jsonString(b.Params), b2i(b.ControlChannel), jsonString(b.Endpoints),
		jsonString(b.Previous), b.Replaces, b.ReplacesFingerprint, NullMs(b.ReplacesNotAfter), b.State, b.ConfiguredFP, NullMs(b.ConfiguredRead), jsonString(b.Factory), b.LossyBaseline, b.SupersededBy)
	return err
}

// ListDeploymentBindings lists the places of a deployment, the ones that affect
// the management connection last.
func ListDeploymentBindings(ctx context.Context, q Querier, deploymentID string) ([]DeploymentBinding, error) {
	return listDeploymentBindings(ctx, q, `deployment_id=?`, deploymentID)
}

func listDeploymentBindings(ctx context.Context, q Querier, where string, arg string) ([]DeploymentBinding, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+depBindCols+` FROM deployment_bindings WHERE `+where+` ORDER BY control_channel, binding_key`, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeploymentBinding
	for rows.Next() {
		var b DeploymentBinding
		var params, endpoints, previous, factory string
		var control int
		var notAfter, read sql.NullInt64
		if err := rows.Scan(&b.DeploymentID, &b.Key, &b.BindingID, &b.Kind, &params, &control, &endpoints, &previous,
			&b.Replaces, &b.ReplacesFingerprint, &notAfter, &b.State, &b.ConfiguredFP, &read, &factory, &b.LossyBaseline, &b.SupersededBy); err != nil {
			return nil, err
		}
		b.ConfiguredRead = FromNullMs(read)
		decodeJSON(params, &b.Params)
		decodeJSON(endpoints, &b.Endpoints)
		decodeJSON(previous, &b.Previous)
		decodeJSON(factory, &b.Factory)
		b.ControlChannel, b.ReplacesNotAfter = control != 0, FromNullMs(notAfter)
		out = append(out, b)
	}
	return out, rows.Err()
}

// SetDeploymentBindingConfigured records what a read-back from the system
// showed as selected at a place, and when.
func SetDeploymentBindingConfigured(ctx context.Context, q Querier, deploymentID, key, fingerprint string, at time.Time) error {
	_, err := q.ExecContext(ctx, `UPDATE deployment_bindings SET configured_fp=?, configured_read_ms=? WHERE deployment_id=? AND binding_key=?`,
		fingerprint, Ms(at), deploymentID, key)
	return err
}

// SetDeploymentBindingState moves one place to a state.
func SetDeploymentBindingState(ctx context.Context, q Querier, deploymentID, key, state string) error {
	_, err := q.ExecContext(ctx, `UPDATE deployment_bindings SET state=? WHERE deployment_id=? AND binding_key=?`, state, deploymentID, key)
	return err
}

// ---- policy ----

// Policy is the operator-adjustable behaviour.
type Policy struct {
	// AutoRollback restores the previous selection when a bind or its
	// verification fails for good.
	AutoRollback bool
	// RenewalAttempts bounds the unattended renewal attempts per version,
	// RenewalSpacing the wait between them.
	RenewalAttempts int
	RenewalSpacing  time.Duration
	// DNSFixedDelay is how long issuance waits for a DNS record when it cannot
	// look for it (no resolver, or none of the name servers could be asked).
	DNSFixedDelay time.Duration
	// BackupMaxAgeDays bounds the age of the last backup; zero disables the alert.
	BackupMaxAgeDays int
	// ApprovalNoticeDays is how long before a renewal that needs an approval the
	// warning opens. Writing zero keeps the stored value.
	ApprovalNoticeDays int
	// ExpiryAlertDays is how long before its end a certificate raises the
	// expiry warning. Discovery uses the same value. Writing zero keeps it.
	ExpiryAlertDays int
	// Redelivery starts a delivery again that ended in a verified rollback, at
	// most RedeliveryAttempts times. Writing zero attempts keeps both.
	Redelivery         bool
	RedeliveryAttempts int
	// RenewalShare is the percentage of the lifetime left when a certificate
	// without its own days renews; zero is automatic. SetPolicy leaves it alone,
	// see SetRenewalShare.
	RenewalShare int
	// ContinueHeld lets the server look again by itself at a delivery that a host
	// holds, and continue it when the service is free.
	ContinueHeld bool
	// InspectDays is the age at which the server inspects a host again. 0: never.
	InspectDays int
}

// ExpiryNotice is the warning time of a certificate valid for life: the
// configured days, but never more than a share of its life. VERNIMP renews its
// own certificates before the last sixth. One that a person or a client has to
// renew is due with about a third left. So a healthy short-lived certificate is
// not warned about. An unknown life is 0.
func (p Policy) ExpiryNotice(life time.Duration, automatic bool) time.Duration {
	notice := time.Duration(p.ExpiryAlertDays) * 24 * time.Hour
	if life > 0 {
		share := life / 3
		if automatic {
			share = life / 6
		}
		notice = min(notice, share)
	}
	return notice
}

// GetPolicy reads the policy row.
func GetPolicy(ctx context.Context, q Querier) (Policy, error) {
	var p Policy
	var auto, again int
	var spacing, delay int64
	err := q.QueryRowContext(ctx, `SELECT auto_rollback,renewal_attempts,renewal_spacing_ms,dns_fixed_delay_ms,backup_max_age_days,approval_notice_days,
		COALESCE((SELECT expiring_days FROM discovery_policy WHERE id=1),14),COALESCE(renewal_share,0),redelivery,redelivery_attempts,continue_held,inspect_days FROM policy WHERE id=1`).Scan(&auto, &p.RenewalAttempts, &spacing, &delay, &p.BackupMaxAgeDays, &p.ApprovalNoticeDays, &p.ExpiryAlertDays, &p.RenewalShare, &again, &p.RedeliveryAttempts, &p.ContinueHeld, &p.InspectDays)
	p.Redelivery = again != 0
	p.AutoRollback, p.RenewalSpacing, p.DNSFixedDelay = auto != 0, time.Duration(spacing)*time.Millisecond, time.Duration(delay)*time.Millisecond
	return p, notFound(err)
}

// SetPolicy writes the policy row.
func SetPolicy(ctx context.Context, q Querier, p Policy) error {
	_, err := q.ExecContext(ctx, `UPDATE policy SET auto_rollback=?,renewal_attempts=?,renewal_spacing_ms=?,dns_fixed_delay_ms=?,backup_max_age_days=?,approval_notice_days=COALESCE(NULLIF(?,0),approval_notice_days),continue_held=?,inspect_days=? WHERE id=1`,
		b2i(p.AutoRollback), p.RenewalAttempts, p.RenewalSpacing.Milliseconds(), p.DNSFixedDelay.Milliseconds(), p.BackupMaxAgeDays, p.ApprovalNoticeDays, b2i(p.ContinueHeld), p.InspectDays)
	if err == nil && p.RedeliveryAttempts != 0 {
		_, err = q.ExecContext(ctx, `UPDATE policy SET redelivery=?,redelivery_attempts=? WHERE id=1`, b2i(p.Redelivery), p.RedeliveryAttempts)
	}
	if err == nil && p.ExpiryAlertDays != 0 {
		_, err = q.ExecContext(ctx, `UPDATE discovery_policy SET expiring_days=? WHERE id=1`, p.ExpiryAlertDays)
	}
	return err
}

// SetBackupMaxAge changes only the limit for the age of the last backup.
func SetBackupMaxAge(ctx context.Context, q Querier, days int) error {
	return platformChange(q.ExecContext(ctx, `UPDATE policy SET backup_max_age_days=? WHERE id=1`, days))
}

// ConfirmAgain is after how long a person confirms approvals again; authn knows
// the values. Empty is the default.
func ConfirmAgain(ctx context.Context, q Querier) (string, error) {
	var value string
	err := q.QueryRowContext(ctx, `SELECT confirm_again FROM policy WHERE id=1`).Scan(&value)
	return value, err
}

// SetConfirmAgain changes it.
func SetConfirmAgain(ctx context.Context, q Querier, value string) error {
	return platformChange(q.ExecContext(ctx, `UPDATE policy SET confirm_again=? WHERE id=1`, value))
}

// StageConfirmAgain gives a new platform the value of the installation that is
// converted, so that no tenant asks its people less often than before.
func StageConfirmAgain(ctx context.Context, source, target *sql.Tx) error {
	value, err := ConfirmAgain(ctx, source)
	if err != nil {
		return err
	}
	return SetConfirmAgain(ctx, target, value)
}

// Observation is what an endpoint served at a point in time. Fingerprint match,
// chain result and name match are separate facts.
type Observation struct {
	ID, DeploymentID, BindingID string
	Host                        string
	Port                        int
	SNI                         string
	Checked                     time.Time
	ServedLeafFP                string
	ServedNames                 *leafnames.Names
	ServedNotAfter              time.Time
	FingerprintMatch            bool
	ChainResult                 string
	NameMatch                   bool
	PresentedCerts              int
	Error                       string
	// Purpose is "deploy" or "rollback"; Expected the leaf looked for.
	Purpose, Expected string
}

const obsCols = `id,deployment_id,binding_id,host,port,sni,checked_ms,served_leaf_fp,fingerprint_match,chain_result,name_match,presented_certs,error,purpose,expected_fp,served_not_after_ms,served_names`

// CreateObservation inserts an observation.
func CreateObservation(ctx context.Context, q Querier, o Observation) error {
	if o.Purpose == "" {
		o.Purpose = "deploy"
	}
	var names string
	if o.ServedLeafFP != "" && o.ServedNames != nil {
		raw, err := json.Marshal(o.ServedNames)
		if err != nil {
			return err
		}
		names = string(raw)
	}
	_, err := q.ExecContext(ctx, `INSERT INTO observations(`+obsCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		o.ID, o.DeploymentID, o.BindingID, o.Host, o.Port, o.SNI, Ms(o.Checked), o.ServedLeafFP, b2i(o.FingerprintMatch), o.ChainResult, b2i(o.NameMatch), o.PresentedCerts, o.Error, o.Purpose, o.Expected, NullMs(o.ServedNotAfter), names)
	return err
}

// ListObservations lists probes in recording order. An adjustment to the clock
// must not hide a later recorded failure behind an older successful probe.
func ListObservations(ctx context.Context, q Querier, deploymentID string) ([]Observation, error) {
	return listObservations(ctx, q, `deployment_id=?`, deploymentID)
}

func listObservations(ctx context.Context, q Querier, where string, arg string) ([]Observation, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+obsCols+` FROM observations WHERE `+where+` ORDER BY rowid`, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Observation
	for rows.Next() {
		var o Observation
		var fm, nm int
		var expiry sql.NullInt64
		var c int64
		var names string
		if err := rows.Scan(&o.ID, &o.DeploymentID, &o.BindingID, &o.Host, &o.Port, &o.SNI, &c, &o.ServedLeafFP, &fm, &o.ChainResult, &nm, &o.PresentedCerts, &o.Error, &o.Purpose, &o.Expected, &expiry, &names); err != nil {
			return nil, err
		}
		if names != "" && o.ServedLeafFP != "" {
			if err := json.Unmarshal([]byte(names), &o.ServedNames); err != nil {
				return nil, err
			}
		}
		o.ServedNotAfter = FromNullMs(expiry)
		o.Checked, o.FingerprintMatch, o.NameMatch = T(c), fm != 0, nm != 0
		out = append(out, o)
	}
	return out, rows.Err()
}

// ---- alerts ----

// Alert is keyed by (object, condition): it opens once, updates in place and
// closes when the condition clears.
type Alert struct {
	ID, ObjectType, ObjectID, Condition, State, Message string
	Occurrences                                         int
	clearRevision                                       int64
	Opened, Updated, Closed                             time.Time
	RenewalEvidence                                     map[string]any
}

// SetAlertEvidence stores structured facts for an alert that has been raised.
// Call it in the same transaction when those facts describe a new outcome.
func SetAlertEvidence(ctx context.Context, q Querier, objectType, objectID, condition string, evidence map[string]any) error {
	_, err := q.ExecContext(ctx, `UPDATE alerts SET renewal_evidence=? WHERE object_type=? AND object_id=? AND condition=?`,
		JSONString(evidence), objectType, objectID, condition)
	return err
}

// OpenAlertEvidence reads the facts stored with an alert, and whether it is open.
func OpenAlertEvidence(ctx context.Context, q Querier, objectType, objectID, condition string) (evidence map[string]any, open bool, err error) {
	var raw string
	err = q.QueryRowContext(ctx, `SELECT renewal_evidence FROM alerts WHERE object_type=? AND object_id=? AND condition=? AND state='open'`,
		objectType, objectID, condition).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	decodeJSON(raw, &evidence)
	return evidence, true, nil
}

// NameRemovedObject keeps the name of an object that is being removed with its
// alerts, so that the history still says what they were about.
func NameRemovedObject(ctx context.Context, q Querier, objectType, objectID, name string) error {
	_, err := q.ExecContext(ctx, `UPDATE alerts SET renewal_evidence=json_set(CASE WHEN json_type(renewal_evidence)='object' THEN renewal_evidence ELSE '{}' END,'$.objectName',?)
		WHERE object_type=? AND object_id=?`, name, objectType, objectID)
	return err
}

// RaiseAlert opens the alert or updates it in place (re-opening a closed one).
// It returns true when a new alert was opened (or re-opened). Each statement is
// atomic, so concurrent callers cannot create a second row.
func RaiseAlert(ctx context.Context, q Querier, objectType, objectID, condition, message string, now time.Time) (bool, error) {
	return raiseAlert(ctx, q, objectType, objectID, condition, message, now, 1)
}

// RaiseAlertEpisode counts openings and reopenings. Changes to an open
// alert's cause leave the episode count in place.
func RaiseAlertEpisode(ctx context.Context, q Querier, objectType, objectID, condition, message string, now time.Time) (bool, error) {
	return raiseAlert(ctx, q, objectType, objectID, condition, message, now, 0)
}

func raiseAlert(ctx context.Context, q Querier, objectType, objectID, condition, message string, now time.Time, increment int) (bool, error) {
	res, err := q.ExecContext(ctx, `INSERT INTO alerts(id,object_type,object_id,condition,state,message,occurrences,opened_ms,updated_ms) VALUES(?,?,?,?,'open',?,1,?,?)
		ON CONFLICT(object_type,object_id,condition) DO NOTHING`,
		NewID("alr"), objectType, objectID, condition, message, Ms(now), Ms(now))
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return true, nil
	}
	res, err = q.ExecContext(ctx, `UPDATE alerts SET state='open', message=?, occurrences=occurrences+1, opened_ms=?, updated_ms=?, closed_ms=NULL
		WHERE object_type=? AND object_id=? AND condition=? AND state='closed'`,
		message, Ms(now), Ms(now), objectType, objectID, condition)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return true, nil
	}
	_, err = q.ExecContext(ctx, `UPDATE alerts SET message=?, occurrences=occurrences+?, updated_ms=? WHERE object_type=? AND object_id=? AND condition=?`,
		message, increment, Ms(now), objectType, objectID, condition)
	return false, err
}

// CloseAlert closes the alert if open. It reports whether it was open.
func CloseAlert(ctx context.Context, q Querier, objectType, objectID, condition string, now time.Time) (bool, error) {
	res, err := q.ExecContext(ctx, `UPDATE alerts SET state='closed', closed_ms=?, updated_ms=? WHERE object_type=? AND object_id=? AND condition=? AND state='open'`,
		Ms(now), Ms(now), objectType, objectID, condition)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// AlertOpen says whether this alert is open.
func AlertOpen(ctx context.Context, q Querier, objectType, objectID, condition string) (open bool, err error) {
	err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM alerts WHERE object_type=? AND object_id=? AND condition=? AND state='open')`,
		objectType, objectID, condition).Scan(&open)
	return open, err
}

// ConditionClockSkew is the alert that says this server's clock and the dates a
// CA put into a certificate disagree.
const ConditionClockSkew = "clock_skew"

// HasOpenAlert says whether an alert of this condition is open for any object.
func HasOpenAlert(ctx context.Context, q Querier, condition string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE condition=? AND state='open'`, condition).Scan(&n)
	return n > 0, err
}

// OpenAlertObjects returns the objects of one type that have an open alert of a
// condition.
func OpenAlertObjects(ctx context.Context, q Querier, objectType, condition string) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT object_id FROM alerts WHERE object_type=? AND condition=? AND state='open'`, objectType, condition)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// ListAlerts lists alerts, open first.
func ListAlerts(ctx context.Context, q Querier) ([]Alert, error) {
	return ListAlertsByState(ctx, q, "")
}

// ListAlertsByState lets inbox and startup checks omit closed history.
func ListAlertsByState(ctx context.Context, q Querier, state string) ([]Alert, error) {
	query := `SELECT id,object_type,object_id,condition,state,message,occurrences,opened_ms,updated_ms,closed_ms,renewal_evidence,clear_revision FROM alerts`
	var args []any
	if state != "" {
		query += " WHERE state=?"
		args = append(args, state)
	}
	rows, err := q.QueryContext(ctx, query+" ORDER BY state DESC, updated_ms DESC", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		var a Alert
		var o, u int64
		var c sql.NullInt64
		var renewalEvidence string
		if err := rows.Scan(&a.ID, &a.ObjectType, &a.ObjectID, &a.Condition, &a.State, &a.Message, &a.Occurrences, &o, &u, &c, &renewalEvidence, &a.clearRevision); err != nil {
			return nil, err
		}
		decodeJSON(renewalEvidence, &a.RenewalEvidence)
		a.Opened, a.Updated, a.Closed = T(o), T(u), FromNullMs(c)
		out = append(out, a)
	}
	return out, rows.Err()
}

// JSONString encodes a value for a JSON column.
func JSONString(v any) string { return jsonString(v) }

// DecodeJSON reads a JSON column; an empty string leaves v alone.
func DecodeJSON(s string, v any) { decodeJSON(s, v) }
