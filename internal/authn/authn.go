// Package authn handles local users, Argon2id password hashes, server-side
// sessions, CSRF tokens and the single-use first-administrator token.
package authn

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/ratelimit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Errors.
var (
	ErrCredentials = errors.New("unknown user or wrong password")
	ErrSession     = errors.New("no valid session")
	// ErrDirectoryDown says nothing about the password.
	ErrDirectoryDown = errors.New("the directory could not check your password; try again when it answers")
	ErrBootstrap     = errors.New("the bootstrap token is not valid")
	ErrLastAdmin     = errors.New("this is the last enabled local administrator, the way in when the directory is not; create or enable another one first")
	ErrWeak          = errors.New("the password must have at least 12 characters, the user name 1 to 64 of a-z, 0-9, dot, hyphen, underscore")
)

// Argon2id parameters.
const (
	argonTime    = 2
	argonMemory  = 64 * 1024 // KiB
	argonThreads = 4
	argonSaltLen = 16
	argonKeyLen  = 32
)

// Session lifetimes.
const (
	SessionLifetime = 12 * time.Hour
	SessionIdle     = store.SessionIdle
)

// freeAttempts is how many failures of one account at one address are not
// slowed down, wideAttempts how many of one address or one account in total.
const (
	freeAttempts = 5
	wideAttempts = 50
	maxSlowdown  = 10 * time.Second
)

var userName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Service authenticates users.
type Service struct {
	DB     *store.DB // platform: identities, sessions, bootstrap and sign-in policy
	cellDB *store.DB // team grants and the tenant side of combined transactions
	Clock  clock.Clock
	Audit  *audit.Writer

	mu sync.Mutex
	// Only the service that prepared the offline fixture may use its
	// projection. Opening a platform file at startup does not activate it.
	split              bool // platform-only sessions; no combined mutations or grant reader
	preparedProjection string
	failures           map[string]*failure
	proven             map[string]time.Time // account and address that signed in, see attempt
	recovered          map[string]int64     // see fenceTokens
	owed               map[string]duty      // tenants that have to follow, see SettleTenant
	duties             int
	directories        map[string]chan struct{} // see enterDirectory
	// hashing bounds concurrent Argon2 runs, which each use 64 MiB.
	hashing chan struct{}
	dummy   string
}

// New builds a service with a single combined store.
func New(db *store.DB, clk clock.Clock, aud *audit.Writer) *Service {
	return NewForCell(db, db, clk, aud)
}

// NewForCell binds platform authentication to one cell's team grants.
func NewForCell(platform, cell *store.DB, clk clock.Clock, aud *audit.Writer) *Service {
	s := &Service{DB: platform, cellDB: cell, Clock: clk, Audit: aud, failures: map[string]*failure{}, proven: map[string]time.Time{}, recovered: map[string]int64{}, hashing: make(chan struct{}, 4)}
	// A missing password needs the full verification cost at login. There
	// is no password to derive a key from at startup. Use a fresh salt and
	// a random comparison value with the same format as a local credential.
	var dummy [argonSaltLen + argonKeyLen]byte
	rand.Read(dummy[:])
	s.dummy = encodePasswordHash(dummy[:argonSaltLen], dummy[argonSaltLen:])
	return s
}

// CombinedWith lets construction verify both bindings without exposing the
// grant reader to callers of the platform service.
func (s *Service) CombinedWith(db *store.DB) bool {
	return db != nil && s.DB == db && s.cellDB == db
}

var errCombinedDB = errors.New("authn: a combined transaction requires one database")

// combinedTx keeps session changes atomic with team grants, MCP revocations
// and approval callbacks. Never substitute a second transaction or silently
// run the cell half on a different database.
func (s *Service) combinedTx(ctx context.Context, fn func(*sql.Tx) error) error {
	if !s.CombinedWith(s.DB) {
		return errCombinedDB
	}
	return s.DB.Tx(ctx, fn)
}

func (s *Service) hash(password vault.Secret) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	s.hashing <- struct{}{}
	key := argon2.IDKey(password.Reveal(), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	<-s.hashing
	return encodePasswordHash(salt, key), nil
}

func encodePasswordHash(salt, key []byte) string {
	b := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads, b.EncodeToString(salt), b.EncodeToString(key))
}

func (s *Service) verify(encoded string, password vault.Secret) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var version int
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m > 1<<20 || t == 0 || t > 16 || p == 0 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) == 0 || len(want) > 64 {
		return false
	}
	s.hashing <- struct{}{}
	got := argon2.IDKey(password.Reveal(), salt, t, m, p, uint32(len(want)))
	<-s.hashing
	return subtle.ConstantTimeCompare(got, want) == 1
}

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// NewUser validates and builds a user record with a hashed password.
// CheckPassword refuses a password no account may have.
func CheckPassword(password vault.Secret) error {
	if password.Len() < 12 || password.Len() > 1024 {
		return ErrWeak
	}
	return nil
}

func validAccount(username string, role authz.Role) error {
	if !userName.MatchString(username) || !authz.ValidAccountRole(role) {
		return ErrWeak
	}
	return nil
}

// CheckNewUser says why CreateUser would refuse a user of this name and role,
// so that it can be said before anybody is asked to confirm.
func (s *Service) CheckNewUser(ctx context.Context, username string, role authz.Role) error {
	if err := validAccount(username, role); err != nil {
		return err
	}
	_, err := store.GetUserByName(ctx, s.DB.SQL(), username)
	switch {
	case err == nil:
		return store.ErrConflict
	case errors.Is(err, store.ErrNotFound):
		return nil
	}
	return err
}

func (s *Service) newUser(username string, password vault.Secret, role authz.Role) (store.User, error) {
	if err := errors.Join(validAccount(username, role), CheckPassword(password)); err != nil {
		return store.User{}, ErrWeak
	}
	h, err := s.hash(password)
	if err != nil {
		return store.User{}, err
	}
	return store.User{ID: store.NewID("usr"), Username: username, PasswordHash: h, Role: string(role), Created: s.Clock.Now()}, nil
}

// CreateUser adds a local user.
func (s *Service) CreateUser(ctx context.Context, actor, username string, password vault.Secret, role authz.Role) (store.User, error) {
	u, err := s.newUser(username, password, role)
	if err != nil {
		return u, err
	}
	return u, s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requirePlatformAdmin(ctx, tx, actor); err != nil {
			return err
		}
		if err := store.CreateUser(ctx, tx, u); err != nil {
			return err
		}
		if err := s.localRole(ctx, tx, u.ID, u.Role); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "user.created", ObjectType: "user", ObjectID: u.ID,
			Detail: map[string]any{"username": u.Username, "role": u.Role}})
	})
}

// InstallBootstrap stores the hash of the first-administrator token. It does
// nothing once an administrator exists, and a token that is already stored is
// not given a new lifetime.
func (s *Service) InstallBootstrap(ctx context.Context, token vault.Secret, ttl time.Duration) error {
	if token.Len() < 32 {
		return errors.New("authn: the bootstrap token must have at least 32 characters")
	}
	n, err := store.CountAdmins(ctx, s.DB.SQL())
	if err != nil || n > 0 {
		return err
	}
	h := digest(string(token.Reveal()))
	if b, err := store.GetBootstrap(ctx, s.DB.SQL()); err == nil && b.TokenHash == h {
		return nil
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.SetBootstrap(ctx, tx, h, s.Clock.Now().Add(ttl)); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "bootstrap.installed", ObjectType: "bootstrap"})
	})
}

// Bootstrap creates the first administrator with the single-use token.
func (s *Service) Bootstrap(ctx context.Context, token vault.Secret, username string, password vault.Secret) (store.User, error) {
	b, err := store.GetBootstrap(ctx, s.DB.SQL())
	if err != nil || b.Used || !s.Clock.Now().Before(b.Expires) ||
		subtle.ConstantTimeCompare([]byte(b.TokenHash), []byte(digest(string(token.Reveal())))) != 1 {
		return store.User{}, ErrBootstrap
	}
	u, err := s.newUser(username, password, authz.Admin)
	if err != nil {
		return u, err
	}
	return u, s.DB.Tx(ctx, func(tx *sql.Tx) error {
		n, err := store.CountAdmins(ctx, tx)
		if err != nil {
			return err
		}
		ok, err := store.UseBootstrap(ctx, tx, s.Clock.Now())
		if err != nil {
			return err
		}
		if !ok || n > 0 {
			return ErrBootstrap
		}
		if err := store.CreateUser(ctx, tx, u); err != nil {
			return err
		}
		if err := s.localRole(ctx, tx, u.ID, u.Role); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: u.ID, Action: "bootstrap.used", ObjectType: "user", ObjectID: u.ID,
			Detail: map[string]any{"username": u.Username}})
	})
}

// attempt names what one password check is counted under.
//
// Tight is the account at this address. Wide holds the counts that people
// share: everything from this address, and this account from everywhere. A wide
// count starts to slow down much later, and never slows an account down at an
// address where it signed in before. So somebody who guesses, behind a shared
// address or from far away, does not hold up the people who know their password.
type attempt struct {
	tight string
	wide  []string
}

func signInAttempt(username, source string) attempt {
	account, address := "user:"+username, "source:"+ratelimit.SourceKey(source)
	return attempt{tight: account + "\x00" + address, wide: []string{account, address}}
}

// confirmAttempt is the count of a signed-in person who confirms an action. It
// is apart from sign-in: only somebody with a session of the account reaches it.
func confirmAttempt(userID string) attempt { return attempt{tight: "confirm:" + userID} }

// failure counts the failed password checks under one key.
type failure struct {
	n    float64 // a wide count forgets a part of a failure at a time
	last time.Time
	wide bool
}

const (
	// failureMemory is how long without a failure it takes to be forgotten.
	failureMemory = time.Hour
	// wideMemory is how long it takes a wide count to forget one failure, so
	// that the usual mistyped passwords of an office never add up.
	wideMemory = time.Minute
	// maxFailureKeys bounds the table. Entries are never dropped to make room
	// unless they are old or have not yet reached the slowdown, so sending
	// many names cannot erase the count of an account that is being attacked.
	maxFailureKeys = 10000
	// maxProven bounds the pairs of account and address that signed in.
	maxProven = 4096
)

// at is what is left of the count, and what it may reach before it slows down.
func (f *failure) at(now time.Time) (n float64, free int) {
	quiet := max(0, now.Sub(f.last)) // a clock that was set back forgives nothing and adds nothing
	if quiet >= failureMemory {
		return 0, freeAttempts
	}
	if f.wide {
		return max(0, f.n-float64(quiet)/float64(wideMemory)), wideAttempts
	}
	return f.n, freeAttempts
}

// slow delays a password check that follows repeated failures. It never locks
// an account or an address out.
func (s *Service) slow(ctx context.Context, a attempt) error {
	s.mu.Lock()
	keys := []string{a.tight}
	if _, proven := s.proven[a.tight]; !proven {
		keys = append(keys, a.wide...)
	}
	worst := -1
	now := s.Clock.Now()
	for _, k := range keys {
		if f := s.failures[k]; f != nil {
			n, free := f.at(now)
			worst = max(worst, int(math.Ceil(n))-free)
		}
	}
	s.mu.Unlock()
	if worst < 0 {
		return nil
	}
	d := time.Second << min(worst, 6)
	return s.Clock.Sleep(ctx, min(d, maxSlowdown))
}

// count records the result. A success clears the count of this account at this
// address only: whoever has an account of their own must not be able to clear
// what they did to others from the same address.
func (s *Service) count(ok bool, a attempt) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Clock.Now()
	if ok {
		delete(s.failures, a.tight)
		if len(a.wide) > 0 {
			s.prove(a.tight, now)
		}
		return
	}
	s.failed(a.tight, false, now)
	for _, k := range a.wide {
		s.failed(k, true, now)
	}
}

func (s *Service) failed(k string, wide bool, now time.Time) {
	f := s.failures[k]
	if f == nil {
		s.makeRoom(now)
		if len(s.failures) >= maxFailureKeys {
			return
		}
		f = &failure{wide: wide}
		s.failures[k] = f
	}
	n, _ := f.at(now)
	f.n, f.last = n+1, now
}

// prove remembers that an account signed in from an address, the longest unused
// pair giving way.
func (s *Service) prove(k string, now time.Time) {
	if _, known := s.proven[k]; !known && len(s.proven) >= maxProven {
		oldest, at := "", now
		for p, t := range s.proven {
			if oldest == "" || t.Before(at) {
				oldest, at = p, t
			}
		}
		delete(s.proven, oldest)
	}
	s.proven[k] = now
}

// forgive forgets the failures of an account whose password was just set again.
func (s *Service) forgive(username string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	account := "user:" + username
	for k := range s.failures {
		if k == account || strings.HasPrefix(k, account+"\x00") {
			delete(s.failures, k)
		}
	}
}

// makeRoom keeps the table within its bound. It forgets entries that have
// expired, then those that have not yet reached the slowdown, oldest first. An
// entry that is being slowed down stays until it expires; if the table is full
// of those, a new name is simply not counted.
func (s *Service) makeRoom(now time.Time) {
	if len(s.failures) < maxFailureKeys {
		return
	}
	for k, f := range s.failures {
		if n, _ := f.at(now); n == 0 {
			delete(s.failures, k)
		}
	}
	if len(s.failures) < maxFailureKeys {
		return
	}
	// Drop a tenth of the table at a time, oldest first among the entries that
	// have not reached the slowdown, so that the work is not repeated per name.
	type candidate struct {
		key  string
		last time.Time
	}
	var weak []candidate
	for k, f := range s.failures {
		if n, free := f.at(now); n < float64(free) {
			weak = append(weak, candidate{k, f.last})
		}
	}
	sort.Slice(weak, func(i, j int) bool { return weak[i].last.Before(weak[j].last) })
	for _, c := range weak[:min(len(weak), maxFailureKeys/10)] {
		delete(s.failures, c.key)
	}
}

// Session is a new session. Token goes into the cookie only.
type Session struct {
	TenantSession
	Token, CSRF string
	User        store.User
	Expires     time.Time

	// proof is what this sign-in proved. It counts as a confirmation.
	proof Confirmation
}

// CSRFToken derives the CSRF token of a session. It can be recomputed from the
// cookie, and a cross-site page can read neither.
func CSRFToken(sessionToken string) string {
	m := hmac.New(sha256.New, []byte(sessionToken))
	m.Write([]byte("vernimp-csrf-v1"))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// CheckCSRF compares a presented token with the session's.
func CheckCSRF(sessionToken, presented string) bool {
	return hmac.Equal([]byte(CSRFToken(sessionToken)), []byte(presented))
}

// Login verifies a password and creates a session.
func (s *Service) Login(ctx context.Context, username string, password vault.Secret, source string) (Session, error) {
	var out Session
	counted := signInAttempt(username, source)
	if err := s.slow(ctx, counted); err != nil {
		return out, err
	}
	u, err := store.GetUserByName(ctx, s.DB.SQL(), username)
	found := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return out, err
	}
	// A user of the directory has no password; checking the dummy hash keeps
	// the time the same.
	hash := s.dummy
	if found && u.PasswordHash != "" {
		hash = u.PasswordHash
	}
	// An account without a hash has no password at all, whatever was checked.
	ok := password.Len() <= 1024 && s.verify(hash, password) && found && u.PasswordHash != "" && !u.Disabled
	s.count(ok, counted)
	if !ok {
		name := username
		if len(name) > 64 {
			name = name[:64]
		}
		if err := s.Audit.Aggregate(ctx, audit.Event{Actor: "anonymous", Action: "session.sign_in", Outcome: audit.OutcomeDenied,
			Detail: map[string]any{"username": name, "source": source}}); err != nil {
			return out, err
		}
		return out, ErrCredentials
	}
	settings, err := signInSettings(ctx, s.DB.SQL())
	if err != nil {
		return out, err
	}
	allowed, err := s.localSessionAllowed(ctx, s.DB.SQL(), u, localRestricted(settings))
	if err != nil {
		return out, err
	}
	if !allowed {
		// Only someone who knows the password learns that it is not enough.
		if err := s.Audit.Aggregate(ctx, audit.Event{Actor: u.ID, Action: "session.sign_in", Outcome: audit.OutcomeDenied,
			Detail: map[string]any{"reason": "local_sign_in_restricted", "source": source}}); err != nil {
			return out, err
		}
		return out, ErrBreakGlassOnly
	}
	if out, err = s.newSession(); err != nil {
		return out, err
	}
	out.User = u
	out.proof = Confirmation{Method: "password", At: s.Clock.Now()}
	if err := s.openSession(ctx, &out, source); err != nil {
		return Session{}, err
	}
	return out, nil
}

// openSession records the session of a password sign-in, unless the user was
// disabled or the role or password changed while the password was being checked.
func (s *Service) openSession(ctx context.Context, out *Session, source string) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		u, err := store.GetUser(ctx, tx, out.User.ID)
		if err != nil {
			return err
		}
		if u.Disabled || u.Role != out.User.Role || u.External() || u.PasswordHash != out.User.PasswordHash {
			return ErrCredentials
		}
		target, err := s.sessionProjection(ctx, tx)
		if err != nil {
			return err
		}
		if target != "" {
			settings, err := signInSettings(ctx, tx)
			if err != nil {
				return err
			}
			allowed, err := s.localSessionAllowed(ctx, tx, u, localRestricted(settings))
			if err != nil {
				return err
			}
			if !allowed {
				return ErrBreakGlassOnly
			}
		}
		return s.storeSession(ctx, tx, out, map[string]any{"source": source})
	})
}

// directorySession is how long a session of a directory user lasts from its
// start.
func directorySession(minutes int) time.Duration {
	return min(time.Duration(minutes)*time.Minute, SessionLifetime)
}

// SetDisabled disables or enables a user, local or of the directory. Disabling
// ends every session of the user at once. The last enabled local administrator
// stays enabled. also runs in the same transaction, for what else follows from
// the change; its error undoes everything.
func (s *Service) SetDisabled(ctx context.Context, actor, id string, disabled bool, also func(*sql.Tx, store.User) error, by ...Confirmed) (store.User, error) {
	var u store.User
	err := s.combinedTx(ctx, func(tx *sql.Tx) error {
		var err error
		detail := map[string]any{}
		if err := confirmed(tx, detail, by); err != nil {
			return err
		}
		if u, err = store.GetUser(ctx, tx, id); err != nil {
			return err
		}
		if err := mayDisable(ctx, tx, u, disabled); err != nil {
			return err
		}
		if err := requirePlatformAdmin(ctx, tx, actor); err != nil {
			return err
		}
		if err := store.SetUserDisabled(ctx, tx, id, disabled); err != nil {
			return err
		}
		u.Disabled = disabled
		action := "user.enabled"
		if disabled {
			action = "user.disabled"
		}
		// Enabling ends them too: nothing from before comes back.
		if err := store.DeleteUserSessions(ctx, tx, id); err != nil {
			return err
		}
		if err := store.RevokeUserMCPTokens(ctx, tx, id, s.Clock.Now()); err != nil {
			return err
		}
		if also != nil {
			if err := also(tx, u); err != nil {
				return err
			}
		}
		detail["username"] = u.Username
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: action, ObjectType: "user", ObjectID: u.ID, Detail: detail})
	})
	return u, err
}

// mayDisable keeps a way in without the directory.
func mayDisable(ctx context.Context, q store.Querier, u store.User, disabled bool) error {
	if u.Retired {
		return errRetired
	}
	if !disabled {
		// No-access projections share the account's disabled bit in this cell.
		// Re-enabling must not restore a role without a corresponding grant.
		return checkProjection(ctx, q, u)
	}
	if u.Disabled || u.External() {
		return nil
	}
	admin, err := recoveryAdmin(ctx, q, u)
	if err != nil || !admin {
		return err
	}
	n, err := recoveryCount(ctx, q)
	if err == nil && n <= 1 {
		return ErrLastAdmin
	}
	return err
}

// CheckSetDisabled says why SetDisabled would refuse.
func (s *Service) CheckSetDisabled(ctx context.Context, id string, disabled bool) error {
	u, err := store.GetUser(ctx, s.DB.SQL(), id)
	if err != nil {
		return err
	}
	return mayDisable(ctx, s.DB.SQL(), u, disabled)
}

// newSession makes the token of a session that has no user yet.
func (s *Service) newSession() (Session, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return Session{}, err
	}
	out := Session{Token: base64.RawURLEncoding.EncodeToString(raw), Expires: s.Clock.Now().Add(SessionLifetime)}
	out.CSRF = CSRFToken(out.Token)
	return out, nil
}

// storeSession records a session of out.User and audits the sign-in.
func (s *Service) storeSession(ctx context.Context, tx *sql.Tx, out *Session, detail map[string]any) error {
	now := s.Clock.Now()
	id := digest(out.Token)
	if err := store.CreateSession(ctx, tx, store.Session{IDHash: id, UserID: out.User.ID, CSRFHash: digest(out.CSRF),
		Created: now, Expires: out.Expires, LastSeen: now}); err != nil {
		return err
	}
	if err := s.bindLogin(ctx, tx, out); err != nil {
		return err
	}
	if !out.proof.At.IsZero() {
		if err := s.remember(ctx, tx, id, out.User, signInMethod+out.proof.Method, out.proof.At); err != nil {
			return err
		}
	}
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: out.User.ID, Action: "session.sign_in", ObjectType: "user", ObjectID: out.User.ID, Detail: detail})
}

// Reauthenticate checks the password of the user of a session again, before an
// action that has to come from a person at the console: it is slowed down like
// a sign-in, but counted apart from it, and refusals are audited in aggregate.
func (s *Service) Reauthenticate(ctx context.Context, user store.User, password vault.Secret, source string) error {
	counted := confirmAttempt(user.ID)
	if err := s.slow(ctx, counted); err != nil {
		return err
	}
	u, err := store.GetUser(ctx, s.DB.SQL(), user.ID)
	if err != nil {
		return err
	}
	ok := password.Len() <= 1024 && s.verify(u.PasswordHash, password) && !u.Disabled
	s.count(ok, counted)
	if !ok {
		if err := s.Audit.Aggregate(ctx, audit.Event{Actor: user.ID, Action: "session.reauthenticate", Outcome: audit.OutcomeDenied,
			Detail: map[string]any{"source": source}}); err != nil {
			return err
		}
		return ErrCredentials
	}
	return nil
}

// sessionAllowed also observes a shorter directory lifetime configured since
// the session was created.
func sessionAllowed(ctx context.Context, q store.Querier, sess store.Session, u store.User, now time.Time) (bool, error) {
	if !now.Before(sess.Expires) || now.Sub(sess.LastSeen) > SessionIdle {
		return false, nil
	}
	allowed, minutes, err := accountSignInPolicy(ctx, q, u)
	return allowed && (!u.External() || now.Sub(sess.Created) < directorySession(minutes)), err
}

// Authenticate resolves a session cookie to its user.
func (s *Service) Authenticate(ctx context.Context, token string) (store.User, error) {
	u, _, err := s.AuthenticateSession(ctx, token)
	return u, err
}

func (s *Service) authenticateCombined(ctx context.Context, token string) (store.User, error) {
	var u store.User
	h := digest(token)
	sess, err := store.GetSession(ctx, s.DB.SQL(), h)
	if err != nil {
		return u, ErrSession
	}
	now := s.Clock.Now()
	u, err = store.GetUser(ctx, s.DB.SQL(), sess.UserID)
	if err != nil || u.Disabled {
		return u, ErrSession
	}
	allowed, err := sessionAllowed(ctx, s.DB.SQL(), sess, u, now)
	if err != nil {
		return u, err
	}
	if !allowed {
		_ = store.DeleteSession(ctx, s.DB.SQL(), h)
		return store.User{}, ErrSession
	}
	if dueTouch(sess.LastSeen, now) {
		if err := touch(ctx, s.DB.SQL(), h, sess.LastSeen, now); err != nil {
			return u, err
		}
	}
	u.TeamGrants, err = store.TeamGrants(ctx, s.cellDB.SQL(), u)
	if err != nil {
		return u, err
	}
	return u, nil
}

// Logout ends a session.
func (s *Service) Logout(ctx context.Context, token string, userID string) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.DeleteSession(ctx, tx, digest(token)); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: userID, Action: "session.sign_out", ObjectType: "user", ObjectID: userID})
	})
}
