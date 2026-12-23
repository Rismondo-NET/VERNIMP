package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	recoveryPurpose  = "administrator recovery v1"
	recoveryLifetime = 15 * time.Minute
	recoveryLimit    = 4096
)

// An adminRecovery is the order of a person with root access to the server.
// It lies beside the original database, in the combined and in the tenant
// service, and carries only the digest of the code. The MAC proves that its
// author can read the installation key. The running service redeems it, so
// nobody but the service ever opens a database.
type adminRecovery struct {
	Digest  string `json:"code_sha256"`
	Actor   string `json:"actor"`
	Issued  int64  `json:"issued_ms"`
	Expires int64  `json:"expires_ms"`
	MAC     string `json:"mac,omitempty"`
}

func recoveryPath(cfg Config) string {
	return filepath.Join(filepath.Dir(cfg.Database), "admin-recovery.json")
}

func (r adminRecovery) mac(v *vault.Vault) (string, error) {
	r.MAC = ""
	body, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum, err := v.MAC(recoveryPurpose, body)
	return hex.EncodeToString(sum), err
}

// recoveryDigest accepts the code as shown, with or without its separators.
func recoveryDigest(code string) string {
	plain := strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' {
			return -1
		}
		return r
	}, strings.ToUpper(code))
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

// IssueAdminRecovery writes a new order and shows its code on out, which must
// be a terminal. A second call replaces the first order. actor names the
// person for the audit log.
func IssueAdminRecovery(cfg Config, clk clock.Clock, actor string, out io.Writer) (err error) {
	if err := CheckInitTerminal(out); err != nil {
		return errors.New("the recovery code is shown on a terminal only; do not redirect standard output to a file or pipe")
	}
	cfg = OfflineConfig(cfg)
	key, err := vault.Load(cfg.KEKFile, cfg.KEKVersion)
	if err != nil {
		return err
	}
	defer key.Zero()
	var raw [20]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return err
	}
	code := base32.StdEncoding.EncodeToString(raw[:])
	clear(raw[:])
	now := clk.Now()
	order := adminRecovery{Digest: recoveryDigest(code), Actor: actor, Issued: now.UnixMilli(), Expires: now.Add(recoveryLifetime).UnixMilli()}
	if order.MAC, err = order.mac(key); err != nil {
		return err
	}
	body, err := json.Marshal(order)
	if err != nil {
		return err
	}
	if err := writeOrder(cfg, recoveryPath(cfg), append(body, '\n')); err != nil {
		return fmt.Errorf("the recovery order could not be written: %w", err)
	}
	var shown []string
	for i := 0; i < len(code); i += 4 {
		shown = append(shown, code[i:i+4])
	}
	_, err = fmt.Fprintf(out, `Recovery code: %s

It works once, until %s, and is not shown again.
Open the console, choose "Recover administrator access" below the sign-in with a
name and password, and set a new password for a local administrator. All sessions
of that account end.
The service must be running. It does not need a restart.
`, strings.Join(shown, "-"), time.UnixMilli(order.Expires).UTC().Format("15:04 MST"))
	return err
}

// writeOrder replaces an order at path in the service's own directory without
// following a link there, and gives the file to the service user.
func writeOrder(cfg Config, path string, data []byte) (err error) {
	stage := path + ".new"
	if err := os.Remove(stage); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(stage, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(stage)
		}
	}()
	_, err = f.Write(data)
	if err == nil && runtime.GOOS != "windows" && cfg.ServiceUser != "" {
		var uid, gid int
		if uid, gid, err = lookupUser(cfg.ServiceUser); err == nil {
			err = f.Chown(uid, gid)
		}
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(stage, path)
}

// recoverer redeems orders for the running service.
type recoverer struct {
	path  string
	key   *vault.Vault
	clock clock.Clock
	auth  *authn.Service
	log   *slog.Logger
	// peer admits an open tenant, see admitPeer. It is nil without tenants.
	peer func(context.Context, string) (*httpapi.Server, func(), error)
	mu   sync.Mutex
}

func (a *App) recoverer(v *vault.Vault, clk clock.Clock, auth *authn.Service) *recoverer {
	return &recoverer{path: recoveryPath(a.Config), key: v, clock: clk, auth: auth, log: a.Log}
}

// read returns the present order. An expired one is removed.
func (r *recoverer) read() (adminRecovery, error) {
	var order adminRecovery
	info, err := os.Lstat(r.path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > recoveryLimit {
		return order, authn.ErrRecovery
	}
	body, err := os.ReadFile(r.path)
	if err != nil || json.Unmarshal(body, &order) != nil {
		return order, authn.ErrRecovery
	}
	want, err := order.mac(r.key)
	if err != nil {
		return order, err
	}
	if subtle.ConstantTimeCompare([]byte(want), []byte(order.MAC)) != 1 {
		return order, authn.ErrRecovery
	}
	if now := r.clock.Now().UnixMilli(); now >= order.Expires || now < order.Issued-time.Minute.Milliseconds() {
		_ = os.Remove(r.path)
		return order, authn.ErrRecovery
	}
	return order, nil
}

// recover checks the code and lets the account service change the password.
// The file is removed first: a code is never valid twice, also not after a
// crash between the two.
func (r *recoverer) recover(ctx context.Context, code vault.Secret, username string, password vault.Secret) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	order, err := r.read()
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(recoveryDigest(string(code.Reveal()))), []byte(order.Digest)) != 1 {
		return authn.ErrRecovery
	}
	var open func(context.Context, string) (authn.TenantDatabase, bool, error)
	if r.peer != nil {
		var held []func()
		defer func() {
			for _, leave := range held {
				leave()
			}
		}()
		open = func(ctx context.Context, id string) (authn.TenantDatabase, bool, error) {
			cell, leave, err := r.peer(ctx, id)
			if err != nil || cell == nil {
				return authn.TenantDatabase{}, false, err
			}
			held = append(held, leave)
			return authn.TenantDatabase{ID: id, DB: cell.Service.DB, Audit: cell.Audit}, true, nil
		}
	}
	unfinished, err := r.auth.RecoverAdmin(ctx, order.Actor, username, password, func() error {
		if err := os.Remove(r.path); err != nil {
			return authn.ErrRecovery
		}
		return syncRecoveryDir(filepath.Dir(r.path))
	}, open)
	if unfinished != nil {
		// Without the reason, which can name what belongs to a tenant.
		r.log.Error("a tenant did not end the MCP tokens of a recovered administrator; they are refused until the next start of the service ends them")
	}
	return err
}

func syncRecoveryDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
