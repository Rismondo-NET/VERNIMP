package app

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// InitTokenLifetime is how long the first-administrator token that `init`
// prints is accepted.
const InitTokenLifetime = 2 * time.Hour

// ErrAdministratorExists is why no token can be issued for the first
// administrator any more.
var ErrAdministratorExists = errors.New("an administrator already exists, so there is no first-administrator token to issue")

// credentialsDir is where systemd puts the credentials of a service, which
// exist only while it runs: init never creates a key there.
const credentialsDir = "/run/credentials/"

// InitOptions are the parts of `vernimpd init` that are not configuration.
type InitOptions struct {
	// Stdout is the terminal: the only place the internal CA's fingerprint and
	// the first-administrator token are written to.
	Stdout io.Writer
	// Token receives a newly issued first-administrator token instead of
	// Stdout, for a caller that hands it over itself. It stays empty when no
	// token was issued.
	Token *vault.Secret
	Log   *slog.Logger
	Clock clock.Clock
	// AllowPublicListen accepts a listen address that is not private or
	// loopback.
	AllowPublicListen bool
	// NewToken issues another first-administrator token while there is no
	// administrator, also if an earlier one is still valid.
	NewToken bool
	Version  string
	// Identity receives only the public identity established by a successful init.
	Identity *InitIdentity
	// Chown changes the owner of an open file; nil means its own Chown. Tests
	// replace it, because they do not run as root.
	Chown func(f *os.File, uid, gid int) error
	// Euid is the effective user id; nil means os.Geteuid.
	Euid func() int
	// LookupUser finds the numeric ids of the service user; nil means the
	// system's account database.
	LookupUser func(name string) (uid, gid int, err error)
}

// InitIdentity is the non-secret result needed to pin first-start readiness.
type InitIdentity struct {
	InstanceID string
	CAPEM      []byte
}

// Init makes a first start possible and safe. It creates what is missing and
// changes nothing that exists: the key-encryption key file, the database with
// its schema, the instance id, the internal CA, the console's certificate when
// the configuration names none, and the token of the first administrator. What
// the operator must note (the CA's fingerprint, the token) goes to Stdout only.
//
// It stops, changing nothing, when the database exists without its key or the
// key without its database: a fresh key for an existing database would make
// every stored secret unreadable.
func Init(ctx context.Context, cfg Config, opt InitOptions) (err error) {
	if opt.Stdout == nil || opt.Clock == nil || opt.Log == nil {
		return errors.New("init: output, clock and log are required")
	}
	if opt.Token == nil {
		if err := CheckInitTerminal(opt.Stdout); err != nil {
			return err
		}
	}
	if err := CheckListenAddress(cfg.Listen, opt.AllowPublicListen); err != nil {
		return err
	}
	chown, euid := opt.Chown, opt.Euid
	if chown == nil {
		chown = (*os.File).Chown
	}
	if euid == nil {
		euid = os.Geteuid
	}
	var owner *ownerIDs
	if euid() == 0 {
		if cfg.ServiceUser == "" {
			return errors.New("init: run as root, it needs service_user in the configuration: the account the service runs as, which must own the database files")
		}
		lookup := opt.LookupUser
		if lookup == nil {
			lookup = lookupUser
		}
		uid, gid, lerr := lookup(cfg.ServiceUser)
		if lerr != nil {
			return fmt.Errorf("init: service_user %q: %w (create the account first, see the runbook)", cfg.ServiceUser, lerr)
		}
		owner = &ownerIDs{uid, gid}
	}

	keyPath := cfg.KEKSourceFile
	if keyPath == "" {
		keyPath = cfg.KEKFile
	}
	dbExists, keyExists := exists(cfg.Database), exists(keyPath)
	if !dbExists {
		if err := backup.AfterInterruptedRestore(cfg.Database); errors.Is(err, backup.ErrUnfinished) {
			return fmt.Errorf("init: %w", err)
		}
	}
	switch {
	case dbExists && !keyExists:
		return fmt.Errorf("init: the database %s exists but the key-encryption key %s does not. Creating a new key would make every secret in the database unreadable, so nothing was changed. Restore the key file that belongs to this database", cfg.Database, keyPath)
	case !dbExists && keyExists:
		return fmt.Errorf("init: the key-encryption key %s exists but the database %s does not exist. Nothing was changed: a key that was made for a database that is gone is not reused, and a database is not made for a key whose history is unknown. If the key was made by an init that stopped before the database existed, and nothing was ever sealed with it, remove the key file and run init again. To restore a backup made with this key: sudo %s", keyPath, cfg.Database, backup.RestoreCommand)
	}
	out := &report{w: opt.Stdout}
	if !keyExists {
		if strings.HasPrefix(filepath.ToSlash(keyPath), credentialsDir) {
			return fmt.Errorf("init: kek_file %s is a systemd credential path, which exists only while the service runs; set kek_source_file to the file LoadCredential reads (for example /etc/vernimp/kek)", keyPath)
		}
		if err := createKeyFile(keyPath); err != nil {
			return err
		}
		out.line("key-encryption key", "created", keyPath)
	} else {
		out.line("key-encryption key", "exists", keyPath)
		if runtime.GOOS != "windows" {
			if st, err := os.Stat(keyPath); err == nil && st.Mode().Perm()&0o077 != 0 {
				out.line("WARNING", "key file mode", fmt.Sprintf("%s is %#o; it should be 0600 and owned by root", keyPath, st.Mode().Perm()))
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(cfg.Database), 0o750); err != nil {
		return fmt.Errorf("init: %w", err)
	}
	defer func() {
		// Whatever was created is handed to the service, also after a failure,
		// so that a repeated init or the service can use it.
		err = errors.Join(err, tighten(cfg.Database))
		if owner != nil {
			err = errors.Join(err, handOver(cfg.Database, owner, chown))
		}
	}()

	run := cfg
	run.KEKFile = keyPath
	run.BootstrapTokenFile = ""
	a, err := New(ctx, run, Options{Create: true, Clock: opt.Clock, Adapters: adapters.NewRegistry(), DNS: dnsprovider.NewRegistry(), Log: opt.Log, Version: opt.Version})
	if errors.Is(err, instancelock.ErrHeld) {
		return fmt.Errorf("init: the server is running on this database; stop it before running init (nothing was changed): %w", err)
	}
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, a.Close()) }()
	if dbExists {
		out.line("database", "exists", cfg.Database)
	} else {
		out.line("database", "created", cfg.Database)
	}

	instanceID, created, err := a.ensureInstance(ctx)
	if err != nil {
		return err
	}
	out.line("instance id", map[bool]string{true: "created", false: "exists"}[created], instanceID)

	ca, created, err := a.Platform.InternalCA.Ensure(ctx, instanceID)
	if err != nil {
		return err
	}
	a.useInternalCA(ca)
	out.line("internal CA", map[bool]string{true: "created", false: "exists"}[created], ca.Certificate().Subject.CommonName)

	switch {
	case cfg.TLSCert != "":
		out.line("console certificate", "not needed", "tls_cert is configured and is served instead")
	default:
		_, issued, err := a.ensureConsoleCertificate(ctx)
		if err != nil {
			return err
		}
		out.line("console certificate", map[bool]string{true: "issued", false: "exists"}[issued], strings.Join(a.Config.AllowedHosts, ", "))
	}

	token, state, err := a.ensureFirstAdminToken(ctx, opt.NewToken)
	if err != nil {
		return err
	}
	out.line("first administrator", state.word, state.detail)

	out.blank()
	out.printf("Internal CA SHA-256 fingerprint (check it in the browser or with openssl before you trust the CA):\n  %s\n", colonFingerprint(ca.Fingerprint()))
	if token != "" && opt.Token != nil {
		*opt.Token = vault.SecretString(token)
	} else if token != "" {
		out.blank()
		out.printf("First-administrator token (valid for %s, single use). It is shown only here and is not stored anywhere:\n  %s\n", InitTokenLifetime, token)
		if link := SetupLink(consoleOrigin(cfg), token); link != "" {
			out.blank()
			out.printf("Once the server runs, this link opens the page for the first administrator with the token filled in:\n  %s\n", link)
		}
	}
	if out.err == nil && opt.Identity != nil {
		*opt.Identity = InitIdentity{InstanceID: instanceID, CAPEM: ca.CertificatePEM()}
	}
	return out.err
}

// SetupLink is the address that opens the first-administrator page with the
// token filled in. The token stands in the fragment, which a browser keeps to
// itself: it is in no request, no referrer and no server or proxy log. The
// page removes it from the address bar as soon as it has read it.
func SetupLink(origin, token string) string {
	if origin == "" || token == "" {
		return ""
	}
	return strings.TrimSuffix(origin, "/") + "/#setup=" + token
}

// consoleOrigin is where a browser reaches the console: the public URL when one
// is set, else the first console name with the listen port. It is empty when
// the configuration does not say, for example with a port chosen at start.
func consoleOrigin(cfg Config) string {
	if cfg.PublicURL != "" {
		return cfg.PublicURL
	}
	_, port, err := splitHostPort(cfg.Listen)
	if err != nil || port == "0" || len(cfg.AllowedHosts) == 0 {
		return ""
	}
	return "https://" + net.JoinHostPort(cfg.AllowedHosts[0], port)
}

// state of the first administrator, for the report.
type adminState struct{ word, detail string }

// ensureFirstAdminToken issues the first-administrator token when there is
// no administrator and no valid token yet (or newToken asks for another), and
// returns it; only its hash is stored. It returns "" and says why otherwise.
func (a *App) ensureFirstAdminToken(ctx context.Context, newToken bool) (string, adminState, error) {
	admins, err := store.CountAdmins(ctx, a.Platform.DB.SQL())
	if err != nil {
		return "", adminState{}, err
	}
	if admins > 0 {
		if newToken {
			return "", adminState{}, fmt.Errorf("init: %w", ErrAdministratorExists)
		}
		return "", adminState{"exists", "an administrator account has been made; no token is issued"}, nil
	}
	now := a.Service.Clock.Now()
	if b, err := store.GetBootstrap(ctx, a.Platform.DB.SQL()); err == nil && !b.Used && now.Before(b.Expires) && !newToken {
		return "", adminState{"token issued earlier", "still valid until " + b.Expires.UTC().Format(time.RFC3339) +
			"; it cannot be shown again, run init with -new-token for another"}, nil
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", adminState{}, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", adminState{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	if err := a.Platform.Auth.InstallBootstrap(ctx, vault.SecretString(token), InitTokenLifetime); err != nil {
		return "", adminState{}, err
	}
	return token, adminState{"token issued", "valid until " + now.Add(InitTokenLifetime).UTC().Format(time.RFC3339)}, nil
}

// ensureInstance returns the id of this installation, making one when there is
// none.
func (a *App) ensureInstance(ctx context.Context) (id string, created bool, err error) {
	id, _, err = store.GetInstance(ctx, a.Platform.DB.SQL())
	if err == nil {
		return id, false, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return "", false, err
	}
	id = store.NewID("inst")
	err = a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.CreateInstance(ctx, tx, id, a.Service.Clock.Now()); err != nil {
			return err
		}
		return a.Platform.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "instance.created", ObjectType: "instance", ObjectID: id})
	})
	if errors.Is(err, store.ErrConflict) {
		id, _, err = store.GetInstance(ctx, a.Platform.DB.SQL())
		return id, false, err
	}
	return id, err == nil, err
}

// EnsureInternalCA makes the instance id and the internal CA when they are
// missing and puts the CA in use. It is what init does for them; tests that wire
// a whole server use it so that the API has a CA to show.
func (a *App) EnsureInternalCA(ctx context.Context) error {
	id, _, err := a.ensureInstance(ctx)
	if err != nil {
		return err
	}
	ca, _, err := a.Platform.InternalCA.Ensure(ctx, id)
	if err != nil {
		return err
	}
	a.useInternalCA(ca)
	return nil
}

// InstanceID is the id of this installation: "" before init.
func (a *App) InstanceID(ctx context.Context) string {
	id, _, err := store.GetInstance(ctx, a.Platform.DB.SQL())
	if err != nil {
		return ""
	}
	return id
}

// CheckListenAddress refuses a listen address that is not private or loopback,
// unless allowPublic: the console is for the local network. An address that
// listens everywhere (":8443", "0.0.0.0") is not private either.
func CheckListenAddress(listen string, allowPublic bool) error {
	host, _, err := splitHostPort(listen)
	if err != nil {
		return fmt.Errorf("init: listen %q: %w", listen, err)
	}
	if allowPublic {
		return nil
	}
	if host == "localhost" {
		return nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("init: listen %q does not name an address; write the private address of this host, or pass -allow-public-listen", listen)
	}
	addr = addr.WithZone("").Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() {
		return nil
	}
	return fmt.Errorf("init: listen %q is not a private or loopback address. The console is meant for the local network; give a private address, or pass -allow-public-listen if you are sure", listen)
}

func splitHostPort(listen string) (host, port string, err error) {
	ap, err := netip.ParseAddrPort(listen)
	if err == nil {
		return ap.Addr().String(), strconv.Itoa(int(ap.Port())), nil
	}
	i := strings.LastIndex(listen, ":")
	if i < 0 || i == len(listen)-1 {
		return "", "", errors.New("it must be host:port")
	}
	if _, perr := strconv.ParseUint(listen[i+1:], 10, 16); perr != nil {
		return "", "", errors.New("the port is not a number")
	}
	return strings.Trim(listen[:i], "[]"), listen[i+1:], nil
}

// CheckInitTerminal rejects redirected process output. An injected writer is
// the caller's terminal abstraction (for example, an in-process test double).
func CheckInitTerminal(w io.Writer) error {
	if f, ok := w.(*os.File); ok && !isTerminal(f.Fd()) {
		return errors.New("the token and CA fingerprint are shown on a terminal only; do not redirect standard output to a file or pipe")
	}
	return nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil || !errors.Is(err, fs.ErrNotExist)
}

// createKeyFile makes the key-encryption key: 256 random bits, mode 0600, never
// over an existing file. It is written to a file of its own first and linked
// into place, so that a stopped init never leaves half a key at the final path.
func createKeyFile(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("init: %w", err)
	}
	key := make([]byte, vault.KeySize)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	defer clear(key)
	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	tmp := path + ".new-" + hex.EncodeToString(suffix[:])
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("init: create the key file: %w", err)
	}
	_, werr := f.Write(key)
	var serr error
	if werr == nil {
		serr = f.Sync()
	}
	cerr := f.Close()
	defer os.Remove(tmp)
	if err := errors.Join(werr, serr, cerr); err != nil {
		return fmt.Errorf("init: write the key file: %w", err)
	}
	if err := os.Link(tmp, path); err != nil {
		return fmt.Errorf("init: put the key file in place (an existing file is never replaced): %w", err)
	}
	return nil
}

type ownerIDs struct{ uid, gid int }

func lookupUser(name string) (uid, gid int, err error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, err
	}
	uid, uerr := strconv.Atoi(u.Uid)
	gid, gerr := strconv.Atoi(u.Gid)
	if uerr != nil || gerr != nil {
		return 0, 0, errors.New("it has no numeric user and group id on this system")
	}
	return uid, gid, nil
}

// OfflineConfig is the configuration as a command sees it that runs beside the
// stopped service (init, audit accept-head). On the target the server reads the
// key-encryption key from a systemd credential path, which exists only while
// the service runs; such a command reads it where LoadCredential reads it.
func OfflineConfig(cfg Config) Config {
	if cfg.KEKSourceFile != "" {
		cfg.KEKFile = cfg.KEKSourceFile
	}
	return cfg
}

// HandOverToService gives the database files back to the service user after a
// command run as root opened the database: a journal file left owned by root
// would keep the service from starting. Not root, or no service_user: nothing.
func HandOverToService(cfg Config) error {
	if os.Geteuid() != 0 || cfg.ServiceUser == "" {
		return nil
	}
	uid, gid, err := lookupUser(cfg.ServiceUser)
	if err != nil {
		return fmt.Errorf("service_user %q: %w", cfg.ServiceUser, err)
	}
	return handOver(cfg.Database, &ownerIDs{uid, gid}, (*os.File).Chown)
}

// tighten makes the database and the files beside it readable by their owner
// only. init runs as root with root's file mode mask, which would leave them
// readable by every account on the host (seen on the first lab installation);
// the directory alone should not be what keeps them private.
func tighten(database string) error {
	if runtime.GOOS == "windows" || !exists(filepath.Dir(database)) {
		return nil // nothing was created
	}
	return databaseFiles(database, func(f *os.File) error { return f.Chmod(0o600) })
}

// handOver gives the database directory and the files beside the database (the
// database, its journal, the lock file and the audit anchor) to the service
// user. The key file stays with root.
func handOver(database string, o *ownerIDs, chown func(*os.File, int, int) error) error {
	give := func(f *os.File) error { return chown(f, o.uid, o.gid) }
	dir, err := os.Open(filepath.Dir(database))
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	return errors.Join(give(dir), dir.Close(), databaseFiles(database, give))
}

// databaseFiles hands every file whose name starts with that of the database to
// change. The service user can replace names in this directory at any time, and
// root must not change anything outside of it. So change gets the open file, and
// OpenPlain opens no link and nothing that has a second name elsewhere.
func databaseFiles(database string, change func(*os.File) error) error {
	dir, base := filepath.Dir(database), filepath.Base(database)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	var errs []error
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), base) || !e.Type().IsRegular() {
			continue
		}
		f, err := instancelock.OpenPlain(filepath.Join(dir, e.Name()), os.O_RDONLY, 0)
		if errors.Is(err, fs.ErrNotExist) {
			continue // SQLite removed it
		}
		if err == nil {
			err = errors.Join(change(f), f.Close())
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("init: %s: %w", e.Name(), err))
		}
	}
	return errors.Join(errs...)
}

// checkDatabaseNames refuses a database whose name, or that of a file SQLite
// keeps beside it, leads to a file elsewhere. SQLite opens them by name and
// would write there.
func checkDatabaseNames(database string) error {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		f, err := instancelock.OpenPlain(database+suffix, os.O_RDONLY, 0)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil {
			err = f.Close()
		}
		if err != nil {
			return fmt.Errorf("%s: %w", database+suffix, err)
		}
	}
	return nil
}

// readOwnFile reads a file of the service's directory of at most limit bytes.
func readOwnFile(path string, limit int64) ([]byte, error) {
	f, err := instancelock.OpenPlain(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(raw)) > limit {
		return nil, errors.New("it is too large")
	}
	return raw, err
}

// colonFingerprint writes a lower-case hex digest the way openssl and browsers
// do: upper case, in pairs, with colons.
func colonFingerprint(digest string) string {
	digest = strings.ToUpper(digest)
	var b strings.Builder
	for i := 0; i+1 < len(digest); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(digest[i : i+2])
	}
	return b.String()
}

// report prints what init found and did, one line per thing.
type report struct {
	w   io.Writer
	err error
}

func (r *report) printf(format string, args ...any) {
	if r.err == nil {
		_, r.err = fmt.Fprintf(r.w, format, args...)
	}
}

func (r *report) blank() { r.printf("\n") }

func (r *report) line(what, state, detail string) {
	r.printf("%-22s %-22s %s\n", what, state, detail)
}
