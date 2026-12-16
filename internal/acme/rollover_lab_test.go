package acme

import (
	"context"
	"crypto"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	xacme "golang.org/x/crypto/acme"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Isolated F-019 experiment. Only the test fixture implements this transport
// and installs its journal. No default HTTP client, API or production path.
type offlineCA interface {
	http.RoundTripper
	inProcessOnly()
}

type rolloverLab struct {
	*Issuer
	ca offlineCA
}

type rolloverIntent struct {
	id, profile, directory, account, oldID, newID, state string
}

const (
	rollUnknown = "unknown"
	rollOld     = "old_observed"
	rollChanged = "changed"
)

var (
	errRollBlocked = errors.New("ACME account key change blocked")
	errRollUnknown = errors.New("ACME account key change needs reconciliation")
)

func labOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || !strings.HasSuffix(u.Hostname(), ".test") {
		return ""
	}
	return u.Host
}

func (r rolloverIntent) matches(p store.CAProfile) bool {
	return p.Environment == store.EnvLab && p.Source == store.CASourceACME && p.Status == store.StatusOK &&
		!p.PrivateDirectory && p.AccountKeySecretID != "" && p.AccountKeySecretID == r.oldID &&
		p.ID == r.profile && p.DirectoryURL == r.directory && p.AccountURL == r.account &&
		labOrigin(r.directory) != "" && labOrigin(r.account) == labOrigin(r.directory)
}

func (l *rolloverLab) record(ctx context.Context, tx *sql.Tx, r rolloverIntent, actor string) error {
	return l.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "acme.account.key_change." + r.state,
		ObjectType: "ca_profile", ObjectID: r.profile, Detail: map[string]any{"operation": r.id}})
}

func (l *rolloverLab) key(ctx context.Context, profile, id string) (crypto.Signer, error) {
	sec, err := l.Keys.Get(ctx, l.DB.SQL(), id, profile, keystore.PurposeAccountKey)
	if err != nil {
		return nil, errRollBlocked
	}
	defer sec.Zero()
	return pki.ParsePKCS8(sec)
}

// start is the only sender. Its authority to send exists solely in this
// stack frame after the commit. Neither a duplicate ID nor a restart can
// recreate that authority. A different ID cannot displace an open intent.
func (l *rolloverLab) start(ctx context.Context, actor string, role authz.Role, profile, operation string) (string, error) {
	if !authz.Allow(role, authz.Manage) || actor == "" || operation == "" || l.ca == nil {
		return "", errRollBlocked
	}
	r := rolloverIntent{id: operation, profile: profile, state: rollUnknown}
	err := l.DB.Tx(ctx, func(tx *sql.Tx) error {
		p, err := store.GetCAProfile(ctx, tx, profile)
		if err != nil {
			return err
		}
		r.directory, r.account, r.oldID = p.DirectoryURL, p.AccountURL, p.AccountKeySecretID
		if !r.matches(p) {
			return errRollBlocked
		}
		var busy bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM acme_orders WHERE ca_profile_id=?
			AND state IN ('creating','open','finalizing'))`, profile).Scan(&busy); err != nil || busy {
			return errRollBlocked
		}
		next, err := pki.GenerateKey(pki.ECDSAP256)
		if err != nil {
			return err
		}
		sec, err := pki.MarshalPKCS8(next)
		if err != nil {
			return err
		}
		defer sec.Zero()
		r.newID, err = l.Keys.Put(ctx, tx, profile, keystore.PurposeAccountKey, sec)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO acme_key_changes
			(id,profile_id,directory_url,account_url,old_id,new_id,state,requested_ms)
			VALUES (?,?,?,?,?,?,?,?)`, r.id, profile, r.directory, r.account, r.oldID, r.newID, r.state, store.Ms(l.Clock.Now())); err != nil {
			return err
		}
		return l.record(ctx, tx, r, actor)
	})
	if err != nil {
		return "", errRollBlocked
	}
	old, err := l.key(ctx, profile, r.oldID)
	if err != nil {
		return rollUnknown, errRollUnknown
	}
	next, err := l.key(ctx, profile, r.newID)
	if err != nil {
		return rollUnknown, errRollUnknown
	}
	c, _ := l.client(r, old)
	d, err := c.Discover(ctx)
	if err != nil || labOrigin(d.KeyChangeURL) != labOrigin(r.directory) ||
		labOrigin(d.RegURL) != labOrigin(r.directory) || d.KeyChangeURL == d.RegURL {
		return rollUnknown, errRollUnknown
	}
	// Refuse a stale account snapshot before attempting any mutation.
	if found, err := l.lookup(ctx, r, r.oldID); err != nil || !found {
		return rollUnknown, errRollUnknown
	}
	current, err := store.GetCAProfile(ctx, l.DB.SQL(), r.profile)
	if err != nil || !r.matches(current) {
		return rollUnknown, errRollUnknown
	}
	c.KID = xacme.KeyID(r.account)
	// Even a successful POST is not proof of the active key. Discard all
	// untrusted response text and determine the outcome by two signed reads.
	_ = c.AccountKeyRollover(ctx, next)
	return l.reconcile(ctx, operation)
}

func (l *rolloverLab) client(r rolloverIntent, key crypto.Signer) (*xacme.Client, *revokeTransport) {
	// Reuse the revocation transport's single-POST bound. Each signed lookup
	// or keyChange has its own client, independent of library retry behaviour.
	tr := &revokeTransport{base: privateCAOrigin{host: labOrigin(r.directory), base: l.ca}}
	return &xacme.Client{Key: key, DirectoryURL: r.directory, UserAgent: userAgent,
		RetryBackoff: func(int, *http.Request, *http.Response) time.Duration { return 0 },
		HTTPClient: &http.Client{Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, tr
}

func (l *rolloverLab) lookup(ctx context.Context, r rolloverIntent, id string) (bool, error) {
	key, err := l.key(ctx, r.profile, id)
	if err != nil {
		return false, errRollUnknown
	}
	// GetReg sends onlyReturnExisting and never creates an account or uses EAB.
	c, tr := l.client(r, key)
	d, err := c.Discover(ctx)
	if err != nil || labOrigin(d.RegURL) != labOrigin(r.directory) || d.RegURL == d.KeyChangeURL {
		return false, errRollUnknown
	}
	account, err := c.GetReg(ctx, "")
	// GetReg translates accountDoesNotExist even on a gateway error. A
	// transient failure must never qualify as proof of the old key's absence.
	if errors.Is(err, xacme.ErrNoAccount) && tr.status.Load() == http.StatusBadRequest {
		return false, nil
	}
	if err != nil || account.URI != r.account || account.Status != xacme.StatusValid {
		return false, errRollUnknown
	}
	return true, nil
}

// reconcile only reads from the CA. Seeing the old key alone may mean the
// original request is still in flight. Preserve both keys and keep the lock.
func (l *rolloverLab) reconcile(ctx context.Context, id string) (string, error) {
	r := rolloverIntent{id: id}
	err := l.DB.SQL().QueryRowContext(ctx, `SELECT profile_id,directory_url,account_url,old_id,new_id,state
		FROM acme_key_changes WHERE id=?`, id).Scan(&r.profile, &r.directory, &r.account, &r.oldID, &r.newID, &r.state)
	if err != nil || l.ca == nil {
		return "", errRollBlocked
	}
	if r.state == rollChanged {
		return r.state, nil
	}
	p, err := store.GetCAProfile(ctx, l.DB.SQL(), r.profile)
	if err != nil || !r.matches(p) {
		return rollUnknown, errRollUnknown
	}
	next, err := l.lookup(ctx, r, r.newID)
	if err != nil {
		return rollUnknown, errRollUnknown
	}
	old, err := l.lookup(ctx, r, r.oldID)
	if err != nil || old == next {
		return rollUnknown, errRollUnknown
	}
	previous := r.state
	r.state = rollOld
	if next {
		r.state = rollChanged
	}
	err = l.DB.Tx(ctx, func(tx *sql.Tx) error {
		current, err := store.GetCAProfile(ctx, tx, r.profile)
		if err != nil || !r.matches(current) {
			return errRollUnknown
		}
		if previous == r.state {
			return nil
		}
		res, err := tx.ExecContext(ctx, `UPDATE acme_key_changes SET state=?,observed_ms=? WHERE id=? AND state=?`,
			r.state, store.Ms(l.Clock.Now()), id, previous)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return errRollUnknown
		}
		if next {
			if _, err := tx.ExecContext(ctx, "UPDATE ca_profiles SET account_key_secret_id=? WHERE id=?", r.newID, r.profile); err != nil {
				return err
			}
			if err := l.Keys.Delete(ctx, tx, r.oldID, r.profile, keystore.PurposeAccountKey); err != nil {
				return err
			}
		}
		return l.record(ctx, tx, r, "system")
	})
	if err != nil {
		return rollUnknown, errRollUnknown
	}
	return r.state, nil
}
