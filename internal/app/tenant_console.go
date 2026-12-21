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
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const consoleOrderLifetime = 2 * time.Minute

const conversionPurpose = "tenant console approval v1"

// Bind the interactive confirmation to the inventory seen at submission.
// The privileged service receives only a sealed packet over a private socket.
// The stopped daemon reopens the session, checks the plan and authenticates
// the password or spent Microsoft confirmation again in the regular single-use admission path.
type consoleOrder struct {
	Directory                                              bool
	Installation, Admin, Version, Name, Source, Projection string
	Head                                                   audit.Head
	Issued                                                 int64
	TokenBytes                                             int
}

func (a *App) consoleConversion(cfg Config, version string) func(context.Context, store.User, string, string, string, vault.Secret) string {
	var busy atomic.Bool
	var until time.Time // protected by busy
	return func(ctx context.Context, user store.User, token, source, name string, password vault.Secret) string {
		if cfg.Database != "/var/lib/vernimp/vernimp.db" || cfg.KEKFile != TenantServiceKey || cfg.KEKSourceFile != "/etc/vernimp/kek" ||
			cfg.KEKVersion > 1 || !updates.ValidVersion(version) {
			return "managed_service_required"
		}
		if !busy.CompareAndSwap(false, true) {
			return "busy"
		}
		defer busy.Store(false)
		if a.Platform.Keys.Clock.Now().Before(until) {
			return "busy"
		}
		if reason := conversionHostReady(version); reason != "" {
			return reason
		}
		order := consoleOrder{Admin: user.ID, Version: version, Name: name, Source: source}
		if reason := a.checkConsoleOrder(ctx, cfg, token, &order, password); reason != "ready" || name == "" {
			return reason
		}
		if !splitrecovery.ValidPlanTarget(name, version) || !validConversionSource(source) {
			return "history_unsupported"
		}
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return "busy"
		}
		id := "update_" + hex.EncodeToString(nonce[:])
		packet, err := order.seal(a.Platform.Vault, id, token, password)
		if err != nil {
			return "busy"
		}
		defer clear(packet)
		result := sendConsoleOrder(ctx, a.Platform.Keys.Clock, updates.Request{ID: id, Action: updates.TenantConversion, Version: version}, packet)
		if result == "accepted" || result == "unknown" {
			// A refused stop can leave this same process alive. Never allow
			// another submission while the first approval can still be spent.
			until = time.UnixMilli(order.Issued).Add(consoleOrderLifetime)
		}
		return result
	}
}

func validConversionSource(source string) bool {
	addr, err := netip.ParseAddr(source)
	return err == nil && addr.Zone() == "" && addr.String() == source
}

func (a *App) checkConsoleOrder(ctx context.Context, cfg Config, token string, o *consoleOrder, credential vault.Secret) string {
	if !splitDestinationVacant(filepath.Dir(cfg.Database)) {
		return "recovery_required"
	}
	r := splitLocalReview{database: cfg.Database, keyFile: cfg.KEKFile, version: o.Version, clock: a.Platform.Keys.Clock, anchors: cfg.IssuingCAAnchors}
	reason := "busy"
	err := r.readSource(ctx, func(s splitPreviewSource, tx *sql.Tx) error {
		id, _, e := store.GetInstance(ctx, tx)
		if e != nil || store.CheckNoSplitAttempt(ctx, tx, false) != nil {
			reason = "recovery_required"
			return nil
		}
		var sessions int
		now := store.Ms(r.clock.Now())
		if tx.QueryRowContext(ctx, "SELECT count(*) FROM main.sessions WHERE expires_ms>?", now).Scan(&sessions) != nil {
			return tenancy.ErrUnavailable
		}
		user, e := store.GetUser(ctx, tx, o.Admin)
		if e != nil || user.Disabled || user.Retired || (authn.UserSource(user) != authn.SourceLocal && authn.UserSource(user) != authn.SourceDirectory) || user.Role != "admin" {
			reason = "single_admin_required"
			return nil
		}
		if sessions != 1 {
			reason = "other_sessions"
			return nil
		}
		if store.CheckSplitAdministrator(ctx, tx, id, o.Admin) != nil {
			reason = "credentials_unsupported"
			return nil
		}
		if a.Platform.Auth.CheckAccountSession(ctx, tx, user, token) != nil {
			reason = "sign_in_again"
			return nil
		}
		h, e := splitSnapshotHead(ctx, tx)
		if e != nil || audit.CheckSnapshot(ctx, tx, h.Seq, h.Hash) != nil {
			reason = "recovery_required"
			return nil
		}
		s.installation, s.usedLocal = id, h.Seq != 6
		blockers, e := combinedBlockers(ctx, tx, s.path, s.keys)
		if e != nil {
			return e
		}
		for _, b := range blockers {
			switch {
			case b == "update_transfer_unsupported":
				reason = "update_check_required"
			case strings.Contains(b, "directory") || strings.Contains(b, "secret") || strings.Contains(b, "tls") || strings.Contains(b, "user_transfer"):
				reason = "credentials_unsupported"
			case strings.Contains(b, "certificate"):
				reason = "certificates_unverified"
			case strings.Contains(b, "unsupported") || strings.Contains(b, "unverified"):
				reason = "history_unsupported"
			default:
				reason = "maintenance_pending"
			}
			return nil
		}
		if !s.certificatesOK(ctx, tx) {
			reason = "certificates_unverified"
			return nil
		}
		// Revoking other browsers never turns their newer login into proof
		// for this one. Ask for a fresh login when the retained one is older.
		var plain bool
		if tx.QueryRowContext(ctx, `WITH last AS (
			SELECT seq, action, actor, ts_ms FROM main.audit_log WHERE actor<>'system:update'
			AND action NOT IN ('update.check_intent','update.check_result','session.others_signed_out')
			AND NOT (outcome='denied' AND action IN ('session.reauthenticate','session.reauthenticate.repeated','request.denied','request.denied.repeated'))
			ORDER BY seq DESC LIMIT 1)
			SELECT last.action='session.sign_in' AND last.actor=s.user_id AND s.created_ms BETWEEN prev.ts_ms AND last.ts_ms
			AND (prev.action<>'session.sign_in' OR prev.actor<>s.user_id OR s.created_ms>prev.ts_ms)
			AND s.order_install_confirm=0 AND s.renewal_confirm=0 AND s.host_adoption_confirm=0
			AND NOT EXISTS(SELECT 1 FROM main.sessions WHERE expires_ms>last.ts_ms AND expires_ms<=?1)
			FROM main.sessions s JOIN last JOIN main.audit_log prev ON prev.seq=last.seq-1 WHERE s.expires_ms>?1`, now).Scan(&plain) != nil {
			return tenancy.ErrUnavailable
		}
		if !plain {
			reason = "sign_in_again"
			return nil
		}
		projection, e := splitrecovery.PlanProjectionSHA256(ctx, tx, id, o.Admin)
		if e != nil || store.CheckSplitLocalDefaults(ctx, tx) != nil || s.localHistory(ctx, tx, o.Admin) != nil {
			reason = "history_unsupported"
			return nil
		}
		o.Directory = authn.UserSource(user) == authn.SourceDirectory
		o.Issued = r.clock.Now().UnixMilli()
		if o.Directory && o.Name != "" {
			deadline := time.UnixMilli(o.Issued).Add(consoleOrderLifetime)
			if a.Platform.Auth.CheckSpentTenantConversion(ctx, tx, user, token, o.Name, string(credential.Reveal()), deadline) != nil {
				reason = "sign_in_again"
				return nil
			}
		}
		o.Installation, o.Head, o.Projection = id, h, projection
		reason = "ready"
		return nil
	})
	if err != nil {
		return "storage_unavailable"
	}
	return reason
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
	c := LocalConversion{directory: o.Directory, Admin: o.Admin, Name: o.Name, Source: o.Source, Cold: cold, UsedLocal: o.Head.Seq != 6, Deadline: deadline}
	r := splitLocalReview{database: cfg.Database, keyFile: cfg.KEKFile, installation: o.Installation, version: version, admin: o.Admin, name: o.Name, clock: clk, directory: c.directory, usedLocal: c.UsedLocal, anchors: cfg.IssuingCAAnchors}
	matches := func(p splitrecovery.Plan) bool {
		return p.InstallationID == o.Installation && p.AdminID == o.Admin && p.ServerVersion == version && p.TenantName == o.Name &&
			p.H0 == o.Head && p.ProjectionSHA256 == o.Projection && p.DeadlineMS == deadline.UnixMilli() && clk.Now().Before(deadline)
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
