package updates

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	InstalledOutside = "Installed outside the console"
	Unconfirmed      = "Request unconfirmed"
	requestTimeout   = 10 * time.Minute
	failureChecked   = "failure_checked"
)

func rootInProgress(root Status) bool {
	return root.State == Recovery || root.State == Installing || root.State == Preparing
}

func installedAtLeast(installed, target string) bool {
	if !ValidVersion(target) {
		return false
	}
	if installed == target {
		return true
	}
	base, commit, dev := strings.Cut(installed, "-dev.")
	return (!dev || commitRE.MatchString(commit)) && Newer(base, target)
}

// snapshot runs on startup (RecordOutcome) and on each status read. The live
// root journal and hold take precedence, including during a managed restart
// before the new version has passed readiness and can still roll back.
func (s *Service) snapshot(ctx context.Context) (policy, Status, error) {
	db := s.DB.SQL()
	p, err := s.sourcePolicy(ctx, db)
	if err != nil || s.Dir == "" {
		return p, Status{}, err
	}
	root, err := ReadStatus(s.Dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return p, root, err
	}
	if p.request == "" || p.request == root.RequestID || rootInProgress(root) || p.resolution == InstalledOutside || p.resolution == failureChecked {
		return p, root, nil
	}
	if held, err := Hold(s.Dir); err != nil || held {
		return p, root, err
	}
	// Older daemons recorded the target only in the request's audit event.
	// The mutable catalog candidate may have been cleared or superseded.
	target := p.target
	if target == "" {
		release, err := requestedRelease(ctx, db, p.request)
		if err != nil {
			return p, root, err
		}
		target = release.Version
	}
	now := s.Clock.Now()
	resolution := InstalledOutside
	if !installedAtLeast(s.Version, target) {
		if cleared, err := s.clearRestored(ctx, p); err != nil {
			return p, root, err
		} else if cleared {
			p, err = s.sourcePolicy(ctx, db)
			return p, root, err
		}
		// A large backwards correction makes the recorded age unusable. As
		// after a timeout, require an empty inbox and explicit reconciliation.
		age := now.Sub(store.T(p.requested))
		if p.observed == p.request || p.resolution != "" || age > -requestTimeout && age < requestTimeout {
			return p, root, nil
		}
		if _, err := os.Lstat(filepath.Join(s.Dir, Inbox, RequestFile)); !errors.Is(err, fs.ErrNotExist) {
			return p, root, err
		}
		resolution = Unconfirmed
	}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE platform_updates SET request_resolution=?,request_installed_version=?,request_resolved_ms=?
			WHERE one=1 AND request_id=? AND request_resolution=? AND observed_request=?`,
			resolution, s.Version, store.Ms(now), p.request, p.resolution, p.observed)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 || resolution != InstalledOutside {
			return err
		}
		if err := s.Audit.CloseAlert(ctx, tx, "system", object, UpdateFailed); err != nil {
			return err
		}
		return s.audit(ctx, tx, "system:update", "installed_outside_console", map[string]any{
			"request_id": p.request, "version": target, "installed": s.Version, "observed_ms": store.Ms(now),
		})
	})
	if err != nil {
		return p, root, err
	}
	p, err = s.sourcePolicy(ctx, db)
	return p, root, err
}

// clearRestored ends a request that came back with a backup. An update makes its
// own backup with the request open, and no updater has that request any more
// once the backup is restored on a server without it.
func (s *Service) clearRestored(ctx context.Context, p policy) (cleared bool, err error) {
	if _, err := os.Lstat(filepath.Join(s.Dir, Inbox, RequestFile)); !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE platform_updates SET request_id='',request_action='',request_ms=0,request_version='',
			request_resolution='',request_installed_version='',request_resolved_ms=0 WHERE one=1 AND request_id=?1 AND request_resolution=?2
			AND (SELECT max(seq) FROM audit_log WHERE action='backup.restored')>
				(SELECT max(seq) FROM audit_log WHERE object_type='system' AND object_id=?3 AND action GLOB 'update.*_requested'
					AND json_extract(detail,'$.request_id')=?1)`, p.request, p.resolution, object)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 {
			return err
		}
		cleared = true
		return s.audit(ctx, tx, "system:update", "cleared_after_restore", map[string]any{"request_id": p.request, "installed": s.Version})
	})
	return cleared, err
}

func clearUnconfirmed(ctx context.Context, tx *sql.Tx, id string) (int64, error) {
	res, err := tx.ExecContext(ctx, `UPDATE platform_updates SET request_id='',request_action='',request_ms=0,request_version='',
		request_resolution='',request_installed_version='',request_resolved_ms=0 WHERE one=1 AND request_id=? AND request_resolution=?`, id, Unconfirmed)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Service) clearAfterCheck(ctx context.Context, tx *sql.Tx, actor string, v View, root Status) error {
	switch {
	case v.State == Unconfirmed:
		n, err := clearUnconfirmed(ctx, tx, v.RequestID)
		if err != nil || n == 0 {
			return err
		}
		return s.audit(ctx, tx, actor, "unconfirmed_cleared", map[string]any{"request_id": v.RequestID, "installed": s.Version})
	case v.State == Failed && idRE.MatchString(root.RequestID):
		at := store.Ms(root.ChangedAt)
		res, err := tx.ExecContext(ctx, `UPDATE platform_updates SET request_id=?,request_resolution=?,request_resolved_ms=?
			WHERE one=1 AND (request_id=? OR request_id='' OR request_resolution=?)
			AND (request_id<>? OR request_resolution<>? OR request_resolved_ms<>?)`,
			root.RequestID, failureChecked, at, root.RequestID, failureChecked, root.RequestID, failureChecked, at)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrStale
		}
		return s.audit(ctx, tx, actor, "failure_cleared", map[string]any{"request_id": root.RequestID, "installed": s.Version, "cause": root.Cause})
	}
	return nil
}

func clearedFailure(p policy, root Status) bool {
	return root.State == Failed && p.resolution == failureChecked && p.request == root.RequestID && p.resolved == store.Ms(root.ChangedAt)
}

// Dismiss clears only the specified terminal unconfirmed request. It does not
// remove files or send a command to root.
func (s *Service) Dismiss(ctx context.Context, actor, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, root, err := s.snapshot(ctx)
	if err != nil {
		return err
	}
	v, err := s.view(p, root)
	if err != nil {
		return err
	}
	if !idRE.MatchString(id) || v.RequestID != id || v.State != Unconfirmed {
		return ErrStale
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		n, err := clearUnconfirmed(ctx, tx, id)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrStale
		}
		return s.audit(ctx, tx, actor, "dismissed", map[string]any{"request_id": id, "installed": s.Version})
	})
}
