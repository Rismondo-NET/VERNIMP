package app

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const consoleOrderLifetime = 2 * time.Minute

const conversionPurpose = "tenant console approval v1"

// Bind the interactive confirmation to the installation, the administrator and
// the audit history seen at submission. The privileged service receives only a
// sealed packet over a private socket. The service keeps working until it is
// stopped, so its history may have grown by then but must still contain the
// head of the order. The stopped daemon runs every check again, reopens the
// session and authenticates the password or spent Microsoft confirmation again
// in the regular single-use admission path.
type consoleOrder struct {
	Directory                                  bool
	Installation, Admin, Version, Name, Source string
	Head                                       audit.Head
	Issued                                     int64
	TokenBytes                                 int
}

func (a *App) consoleConversion(cfg Config, version string) func(context.Context, store.User, string, string, string, vault.Secret) httpapi.ConversionCheck {
	var busy atomic.Bool
	var until time.Time // protected by busy
	blocked := func(codes ...string) httpapi.ConversionCheck {
		var c httpapi.ConversionCheck
		for _, code := range codes {
			c.Blockers = append(c.Blockers, conversionBlocker(code))
		}
		return c.Done()
	}
	return func(ctx context.Context, user store.User, token, source, name string, password vault.Secret) httpapi.ConversionCheck {
		if cfg.Database != "/var/lib/vernimp/vernimp.db" || cfg.KEKFile != TenantServiceKey || cfg.KEKSourceFile != "/etc/vernimp/kek" ||
			cfg.KEKVersion > 1 || !updates.ValidVersion(version) {
			return blocked("managed_service_required")
		}
		if !busy.CompareAndSwap(false, true) {
			return blocked("busy")
		}
		defer busy.Store(false)
		if a.Platform.Keys.Clock.Now().Before(until) {
			return blocked("busy")
		}
		// What the host lacks is reported together with everything the database
		// shows, so that one check names all that has to be done.
		var host []string
		if code := conversionHostReady(version); code != "" {
			host = append(host, code)
		}
		order := consoleOrder{Admin: user.ID, Version: version, Name: name, Source: source}
		check := a.checkConsoleOrder(ctx, cfg, token, &order, password)
		check.Blockers = withHostBlockers(blocked(host...).Blockers, check.Blockers)
		if check = check.Done(); check.Reason != httpapi.ConversionReady || name == "" {
			return check
		}
		if !splitrecovery.ValidPlanTarget(name, version) || !validConversionSource(source) {
			return blocked("busy")
		}
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return blocked("busy")
		}
		id := "update_" + hex.EncodeToString(nonce[:])
		packet, err := order.seal(a.Platform.Vault, id, token, password)
		if err != nil {
			return blocked("busy")
		}
		defer clear(packet)
		result := sendConsoleOrder(ctx, a.Platform.Keys.Clock, updates.Request{ID: id, Action: updates.TenantConversion, Version: version}, packet)
		if result == httpapi.ConversionAccepted || result == httpapi.ConversionUnknown {
			// A refused stop can leave this same process alive. Never allow
			// another submission while the first approval can still be spent.
			until = time.UnixMilli(order.Issued).Add(consoleOrderLifetime)
			return httpapi.ConversionCheck{Reason: result}
		}
		return blocked(result)
	}
}

// conversionUpdater names what the update service still has to do. An
// installation that was never updated has no status.
func conversionUpdater(status updates.Status, err error, version string) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return ""
	case err != nil:
		return "updater_status_unreadable"
	case status.State == updates.Recovery:
		return "updater_recovery"
	case status.Installed != version && status.State != updates.Installing:
		// Another release was installed by hand. The updater adopts it, and
		// drops what it had prepared for the old one, at its next start.
		return "updater_status_unreadable"
	case !status.CanConvert(version):
		return "update_running"
	}
	return ""
}

// withHostBlockers puts what the host lacks first. The database often says the
// same about an update in more detail, and then only that entry counts.
func withHostBlockers(host, found []httpapi.ConversionBlocker) []httpapi.ConversionBlocker {
	host = slices.DeleteFunc(host, func(h httpapi.ConversionBlocker) bool {
		return slices.ContainsFunc(found, func(b httpapi.ConversionBlocker) bool { return b.Code == h.Code })
	})
	return append(host, found...)
}

func validConversionSource(source string) bool {
	addr, err := netip.ParseAddr(source)
	return err == nil && addr.Zone() == "" && addr.String() == source
}

// checkConsoleOrder lists everything in the way of a conversion, in the order
// in which it makes sense to act: first what the installation still has to do,
// then the other sessions and last the caller's own. With an empty list, the
// order is bound to the reviewed state.
func (a *App) checkConsoleOrder(ctx context.Context, cfg Config, token string, o *consoleOrder, credential vault.Secret) httpapi.ConversionCheck {
	var check httpapi.ConversionCheck
	add := func(codes ...string) {
		for _, code := range codes {
			check.Blockers = append(check.Blockers, conversionBlocker(code))
		}
	}
	dir := filepath.Dir(cfg.Database)
	if !splitDestinationVacant(dir) {
		b := conversionBlocker("recovery_required")
		for _, name := range splitRemnants(dir) {
			b.Objects = append(b.Objects, httpapi.ConversionObject{Label: name})
		}
		check.Blockers = append(check.Blockers, b)
		return check.Done()
	}
	if b, short := conversionSpace(cfg.Database); short {
		check.Blockers = append(check.Blockers, b)
	}
	r := splitLocalReview{database: cfg.Database, keyFile: cfg.KEKFile, version: o.Version, clock: a.Platform.Keys.Clock}
	err := r.readSource(ctx, func(s splitPreviewSource, tx *sql.Tx) error {
		id, _, e := store.GetInstance(ctx, tx)
		if e != nil || store.CheckNoSplitAttempt(ctx, tx, false) != nil {
			add("recovery_required")
			return nil
		}
		h, e := splitSnapshotHead(ctx, tx)
		if e != nil || audit.CheckSnapshot(ctx, tx, h.Seq, h.Hash) != nil {
			add("audit_hold")
			return nil
		}
		s.installation = id
		found, e := combinedObstacles(ctx, tx, s.path, s.keys)
		if e != nil {
			return e
		}
		user, e := store.GetUser(ctx, tx, o.Admin)
		if e != nil || user.Disabled || user.Retired || (authn.UserSource(user) != authn.SourceLocal && authn.UserSource(user) != authn.SourceDirectory) || user.Role != string(authz.Admin) {
			add("administrator_required")
			return nil
		}
		if len(found.codes) == 0 && store.CheckSplitSource(ctx, tx, o.Admin) != nil {
			found.codes = append(found.codes, "source_profile_unverified")
		}
		list, e := describeConversion(ctx, tx, found.codes, found.objects)
		if e != nil {
			return e
		}
		check.Blockers = append(check.Blockers, list...)
		others, e := otherSessions(ctx, tx, r.clock)
		if e != nil {
			return e
		}
		if others > 0 {
			add("other_sessions")
		}
		current, e := a.Platform.Auth.ConfirmationSessionValid(ctx, tx, token, user)
		if e != nil {
			return e
		}
		if !current || a.Platform.Auth.CheckAccountSession(ctx, tx, user, token) != nil {
			add("sign_in_again")
		}
		if len(check.Blockers) != 0 {
			return nil
		}
		fits, e := s.paceFits(ctx, tx, o.Admin, consoleOrderLifetime)
		if e != nil {
			return e
		}
		if !fits {
			add("conversion_too_slow")
			return nil
		}
		o.Directory = authn.UserSource(user) == authn.SourceDirectory
		o.Issued = r.clock.Now().UnixMilli()
		if o.Directory && o.Name != "" {
			deadline := time.UnixMilli(o.Issued).Add(consoleOrderLifetime)
			if a.Platform.Auth.CheckSpentTenantConversion(ctx, tx, user, token, o.Name, string(credential.Reveal()), deadline) != nil {
				add("sign_in_again")
				return nil
			}
		}
		o.Installation, o.Head = id, h
		return nil
	})
	if err != nil {
		check.Blockers = []httpapi.ConversionBlocker{conversionBlocker("storage_unavailable")}
	}
	return check.Done()
}

func (o consoleOrder) seal(v *vault.Vault, id, token string, pw vault.Secret) ([]byte, error) {
	if len(token) == 0 || len(token) > 1024 || pw.Len() == 0 || pw.Len() > 1024 {
		return nil, tenancy.ErrUnavailable
	}
	o.TokenBytes = len(token)
	header, err := json.Marshal(o)
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	raw := make([]byte, 4, 4+len(header)+len(token)+pw.Len())
	binary.BigEndian.PutUint32(raw, uint32(len(header)))
	raw = append(raw, header...)
	raw = append(raw, token...)
	raw = append(raw, pw.Reveal()...)
	defer clear(raw)
	secret := vault.NewSecret(raw)
	defer secret.Zero()
	box, err := v.Seal(id, conversionPurpose, secret)
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	return json.Marshal(box)
}

// WithConsoleOrder returns false only while admission is known not to have
// started: before the continuation, or when it reports ErrNotAdmitted. Any
// other failure once the continuation runs requires offline inspection.
func WithConsoleOrder(ctx context.Context, cfg Config, clk clock.Clock, version, id, cold string, packet []byte,
	run func(string, LocalConversion, string, func(splitrecovery.Plan) (vault.Secret, error)) error) (bool, error) {
	bad := tenancy.ErrUnavailable
	var box vault.Sealed
	if ctx.Err() != nil || run == nil || !updates.ValidConversionID(id) || len(packet) > 16384 || json.Unmarshal(packet, &box) != nil {
		return false, bad
	}
	v, err := vault.Load(cfg.KEKFile, 1)
	if err != nil {
		return false, bad
	}
	defer v.Zero()
	plain, err := v.Open(id, conversionPurpose, box)
	if err != nil {
		return false, bad
	}
	defer plain.Zero()
	raw := plain.Reveal()
	if len(raw) < 5 {
		return false, bad
	}
	n := int(binary.BigEndian.Uint32(raw[:4]))
	var o consoleOrder
	if n < 1 || n > len(raw)-4 || json.Unmarshal(raw[4:4+n], &o) != nil || o.TokenBytes < 1 || o.TokenBytes > 1024 ||
		4+n+o.TokenBytes >= len(raw) || len(raw)-4-n-o.TokenBytes > 1024 || o.Version != version ||
		!validConversionSource(o.Source) || !splitrecovery.ValidPlanTarget(o.Name, version) {
		return false, bad
	}
	deadline := time.UnixMilli(o.Issued).Add(consoleOrderLifetime)
	now := clk.Now()
	if now.UnixMilli() < o.Issued || !now.Before(deadline) {
		return false, bad
	}
	token := string(raw[4+n : 4+n+o.TokenBytes])
	c := LocalConversion{directory: o.Directory, Admin: o.Admin, Name: o.Name, Source: o.Source, Cold: cold, Deadline: deadline}
	r := splitLocalReview{database: cfg.Database, keyFile: cfg.KEKFile, installation: o.Installation, version: version, admin: o.Admin, name: o.Name, clock: clk, directory: c.directory, since: o.Head}
	matches := func(p splitrecovery.Plan) bool {
		return p.InstallationID == o.Installation && p.AdminID == o.Admin && p.ServerVersion == version && p.TenantName == o.Name &&
			p.H0.Seq >= o.Head.Seq && p.DeadlineMS == deadline.UnixMilli() && clk.Now().Before(deadline)
	}
	// Refuse an expired order before the cold copy is written. A copy
	// left behind by a later refusal is the installer's to inspect.
	if r.review(ctx, token, deadline, func(p splitrecovery.Plan) error {
		if !matches(p) {
			return bad
		}
		return nil
	}) != nil || ctx.Err() != nil || !clk.Now().Before(deadline) ||
		CopyStoppedTenantSource(ctx, cfg, cold) != nil || !clk.Now().Before(deadline) {
		return false, bad
	}
	err = run(o.Installation, c, token, func(p splitrecovery.Plan) (vault.Secret, error) {
		if !matches(p) {
			return vault.Secret{}, bad
		}
		return vault.NewSecret(raw[4+n+o.TokenBytes:]), nil
	})
	// Only a refusal known to precede admission restores single operation.
	// Anything else, including success, has crossed or may have crossed it.
	if err != nil && errors.Is(err, ErrNotAdmitted) && !errors.Is(err, errAdmissionUnknown) {
		return false, bad
	}
	return true, err
}
