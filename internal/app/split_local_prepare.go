package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// The offline operator supplies a separately protected cold copy, never the
// later migration archive. It may contain session state. Keep it offline and
// invalidate sessions before returning a restored installation to service.
type splitPreparationPaths struct {
	cold, attempt, state string
}

func (p splitPreparationPaths) ready(r splitLocalReview) bool {
	roots := []string{filepath.Dir(r.database), filepath.Dir(r.keyFile)}
	for _, path := range []string{p.cold, p.attempt, p.state} {
		var pin splitFlipPath
		if !pin.pinDir(path) || !separateSplitDirectory(path, roots...) {
			return false
		}
		roots = append(roots, path)
	}
	if files, err := os.ReadDir(p.attempt); err != nil || len(files) != 1 || files[0].Name() != "backup" {
		return false
	}
	if files, err := os.ReadDir(p.state); err != nil || len(files) != 2 || files[0].Name() != "reserved" || files[1].Name() != "restart" {
		return false
	}
	for _, path := range []string{filepath.Join(p.attempt, "backup"), filepath.Join(p.state, "reserved"), filepath.Join(p.state, "restart")} {
		var pin splitFlipPath
		if !pin.pinDir(path) || !pin.empty() {
			return false
		}
	}
	return true
}

func (p splitPreparationPaths) matches(path string, anchor *splitAnchorPin) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	want, err := splitClosedPair(path, info, anchor)
	if err != nil {
		return false
	}
	ledger, ok := pinSplitLedger(path)
	if !ok {
		return false
	}
	names, sums := []string{"database", "database.audit-anchor"}, want[:]
	if ledger.info != nil {
		names, sums = append(names, "database"+erasure.Suffix), append(sums, ledger.digest)
	}
	name := filepath.Join(p.cold, "database")
	entries, err := os.ReadDir(p.cold)
	if err != nil || len(entries) != len(names) {
		return false
	}
	for i, entry := range entries {
		copyInfo, err := entry.Info()
		if err != nil || entry.Name() != names[i] || !stopFileMode(copyInfo.Mode(), runtime.GOOS == "windows") || os.SameFile(info, copyInfo) || os.SameFile(anchor.file, copyInfo) {
			return false
		}
		got, err := splitClosedHash(filepath.Join(p.cold, entry.Name()), copyInfo)
		if err != nil || got != sums[i] {
			return false
		}
	}
	return splitClosedSidecars(name) == nil
}

func (r splitLocalReview) withWriter(ctx context.Context, current func() bool, visit func(*store.DB) error) error {
	if !current() {
		return tenancy.ErrUnavailable
	}
	db, err := store.OpenExisting(ctx, r.database)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	if !current() {
		_ = db.Close()
		return tenancy.ErrUnavailable
	}
	err = visit(db)
	if db.Close() != nil || !current() {
		return errAdmissionUnknown
	}
	return err
}

// ErrNotAdmitted reports a refusal known to precede the admission
// commit. Nothing was committed, published or provisioned.
var ErrNotAdmitted = errors.New("conversion not admitted")

func notAdmitted() error {
	return fmt.Errorf("%w: %w", tenancy.ErrUnavailable, ErrNotAdmitted)
}

// prepareLocal crosses the admission boundary only for an explicitly
// reconfirmed plan. It never retries. The supervisor receives the observation
// only after a successful unlock; its borrowed keys die when it returns.
func (r splitLocalReview) prepareLocal(ctx context.Context, token, source string, deadline time.Time, paths splitPreparationPaths,
	confirm func(splitrecovery.Plan) (vault.Secret, error), provision func() error, supervise func(splitPreparedObservation, *splitAnchorPin) error) error {
	if confirm == nil || supervise == nil {
		return tenancy.ErrUnavailable
	}
	var password vault.Secret
	defer func() { password.Zero() }()
	var ring *vault.Vault
	defer func() {
		if ring != nil {
			ring.Zero()
		}
	}()
	var observed splitPreparedObservation
	var pin *splitAnchorPin
	var admitted bool
	err := r.withReview(ctx, token, deadline, func(plan splitrecovery.Plan) error {
		var err error
		password, err = confirm(plan)
		if err != nil || password.Len() == 0 {
			return tenancy.ErrUnavailable
		}
		return nil
	}, func(plan splitrecovery.Plan, proof vault.Secret, anchor *splitAnchorPin, current func() bool) error {
		if !paths.ready(r) || !paths.matches(r.database, anchor) || !current() {
			return tenancy.ErrUnavailable
		}
		var err error
		ring, err = vault.Load(r.keyFile, 1)
		if err != nil {
			return tenancy.ErrUnavailable
		}
		s := splitPreviewSource{path: r.database, installation: r.installation, version: r.version,
			keys: &keystore.Keystore{Vault: ring, Clock: r.clock}, directory: r.directory}
		var ref approval.SplitOrderRef
		err = r.withWriter(ctx, current, func(db *store.DB) error {
			aud := audit.New(db, r.clock)
			issuer := &approval.Service{DB: db, Clock: r.clock, Audit: aud}
			auth := authn.New(db, r.clock, aud)
			if !current() || !paths.ready(r) || !paths.matches(r.database, anchor) {
				return tenancy.ErrUnavailable
			}
			var e error
			ref, e = s.registerWithStorage(ctx, auth, issuer, plan, proof, token, source, password, paths.attempt, provision)
			admitted = e == nil || e == errAdmissionUnknown
			return e
		})
		password.Zero()
		if err != nil {
			return err
		}
		var ready *splitFreshPreparation
		err = r.withWriter(ctx, current, func(db *store.DB) error {
			got, e := approval.ReadSplitHandoff(ctx, ring, r.installation, plan.AttemptID, paths.attempt)
			if e != nil || got != ref {
				return errAdmissionUnknown
			}
			if db.Tx(ctx, func(tx *sql.Tx) error {
				order, e := s.readRegistered(ctx, tx, got)
				if e != nil || order.Spent.Plan != plan || !s.anchorAt(ctx, tx, plan.H0) {
					return errAdmissionUnknown
				}
				return nil
			}) != nil || !current() {
				return errAdmissionUnknown
			}
			ready, e = s.prepareAttempt(ctx, db, paths.attempt, plan.AttemptID)
			return e
		})
		if err != nil || !current() {
			return errAdmissionUnknown
		}
		pin = anchor
		observed, err = s.anchorPrepared(ctx, ready, anchor, paths.state, r.keyFile)
		return err
	})
	if err != nil {
		if admitted || errors.Is(err, errAdmissionUnknown) {
			return errAdmissionUnknown
		}
		return notAdmitted()
	}
	if !admitted || observed.guard == nil || pin == nil || ctx.Err() != nil {
		return errAdmissionUnknown
	}
	return supervise(observed, pin)
}
