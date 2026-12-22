package app

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/netip"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

var errAdmissionUnknown = errors.New("offline admission unconfirmed; inspect handoff and original without retry")

// registerLocal requires a drained combined installation, a checked preview
// and an interactive request without delegation. The caller retains the
// maintenance hold through independent readback, even on an uncertain commit.
// The password check runs outside the writer. Only its own live session can
// spend the resulting confirmation in this transaction.
func (s splitPreviewSource) registerLocal(ctx context.Context, auth *authn.Service, issuer *approval.Service, plan splitrecovery.Plan, proof vault.Secret, token, source string, password vault.Secret, dir string) (approval.SplitOrderRef, error) {
	return s.registerWithStorage(ctx, auth, issuer, plan, proof, token, source, password, dir, nil)
}

func (s splitPreviewSource) registerWithStorage(ctx context.Context, auth *authn.Service, issuer *approval.Service, plan splitrecovery.Plan, proof vault.Secret, token, source string, password vault.Secret, dir string, provision func() error) (approval.SplitOrderRef, error) {
	var zero approval.SplitOrderRef
	// The authenticated H0 makes the two interactive profiles disjoint.
	// A generic projection proof alone must not select a wider history.
	if !s.usedLocal && plan.H0.Seq != 6 || s.usedLocal && plan.H0.Seq < 8 {
		return zero, tenancy.ErrUnavailable
	}
	addr, err := netip.ParseAddr(source)
	if err != nil || addr.Zone() != "" || addr.String() != source {
		return zero, tenancy.ErrUnavailable
	}
	if ctx == nil || ctx.Err() != nil || approval.IsMCP(ctx) || auth == nil || issuer == nil ||
		auth.Clock == nil || issuer.Clock == nil || auth.DB == nil || auth.DB != issuer.DB || auth.DB.Path() != s.path ||
		auth.Audit == nil || auth.Audit != issuer.Audit ||
		s.keys == nil || s.keys.Clock == nil || s.keys.Vault == nil || token == "" || password.Len() == 0 ||
		s.version != plan.ServerVersion || s.installation != plan.InstallationID ||
		splitrecovery.CheckPreview(s.keys.Vault, plan, plan.AdminID, s.keys.Clock.Now(), proof) != nil {
		return zero, tenancy.ErrUnavailable
	}
	digest, err := plan.Digest()
	if err != nil {
		return zero, tenancy.ErrUnavailable
	}
	user, err := auth.Authenticate(ctx, token)
	if err != nil || user.ID != plan.AdminID || user.Role != string(authz.Admin) || user.Disabled || user.Retired ||
		!s.matchesConversionSource(user) || (!s.directory && auth.Reauthenticate(ctx, user, password, source) != nil) {
		return zero, tenancy.ErrUnavailable
	}
	confirmed := authn.Confirmation{Method: "password", At: s.keys.Clock.Now()}
	var ref approval.SplitOrderRef
	publishing := false
	err = issuer.DB.Tx(ctx, func(tx *sql.Tx) error {
		if s.directory {
			if auth.CheckSpentTenantConversion(ctx, tx, user, token, plan.TenantName, string(password.Reveal()), time.UnixMilli(plan.DeadlineMS)) != nil {
				return tenancy.ErrUnavailable
			}
			confirmed = authn.Confirmation{Method: "directory", At: s.keys.Clock.Now()}
		}
		if s.localHistory(ctx, tx, user.ID) != nil {
			return tenancy.ErrUnavailable
		}
		bound := approval.WithSplitConfirmation(ctx, confirmed, user.ID, approval.PurposeSplitConfirmation, digest,
			func(ctx context.Context, q store.Querier) (string, error) {
				if q != tx || auth.CheckAccountSession(ctx, tx, user, token) != nil {
					return "", tenancy.ErrUnavailable
				}
				if ok, err := auth.ConfirmationSessionValid(ctx, tx, token, user); err != nil || !ok {
					return "", tenancy.ErrUnavailable
				}
				return user.ID, nil
			})
		var err error
		ref, err = s.registerTx(bound, tx, issuer, plan, user.ID, proof)
		if err != nil {
			return err
		}
		// End only the confirming session and discard already expired rows
		// atomically with the approval. Any other live session blocks admission.
		var before, after, count int64
		now := store.Ms(auth.Clock.Now())
		if auth.CheckAccountSession(ctx, tx, user, token) != nil ||
			tx.QueryRowContext(ctx, `SELECT total_changes(),count(*) FROM main.sessions HAVING count(*) FILTER (WHERE expires_ms>?1)=1`, now).Scan(&before, &count) != nil {
			return tenancy.ErrUnavailable
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM main.sessions WHERE user_id=? OR expires_ms<=?`, user.ID, now); err != nil ||
			tx.QueryRowContext(ctx, `SELECT total_changes() WHERE NOT EXISTS(SELECT 1 FROM main.sessions)`).Scan(&after) != nil ||
			after-before != count {
			return tenancy.ErrUnavailable
		}
		// Reject unsupported histories while both the admission and the
		// logout can still roll back. Recheck the sealed order at the same
		// boundary, after the last write and before any backup can start.
		if store.CheckSplitLocalAdmission(ctx, tx, plan.InstallationID, plan.AttemptID, plan.ApprovalID) != nil {
			return tenancy.ErrUnavailable
		}
		if _, err := s.readRegistered(ctx, tx, ref); err != nil || !s.anchorAt(ctx, tx, plan.H0) {
			return tenancy.ErrUnavailable
		}
		// Sustain a crash immediately after Commit. A file can outlive a
		// rollback, so the file alone must never authorize the next step.
		publishing = true
		// The external enrollment may survive a rollback. Create it only
		// after the fresh confirmation and all in-transaction checks.
		if provision != nil && provision() != nil {
			return errAdmissionUnknown
		}
		if approval.WriteSplitHandoff(ctx, s.keys.Vault, ref, dir) != nil {
			return errAdmissionUnknown
		}
		saved, err := approval.ReadSplitHandoff(ctx, s.keys.Vault, plan.InstallationID, plan.AttemptID, dir)
		if err != nil || saved != ref || !s.anchorAt(ctx, tx, plan.H0) || plan.CheckWindow(s.keys.Clock.Now()) != nil {
			return errAdmissionUnknown
		}
		return ctx.Err()
	})
	if err != nil || ctx.Err() != nil {
		if publishing {
			return zero, errAdmissionUnknown
		}
		return zero, tenancy.ErrUnavailable
	}
	return ref, nil
}

// registerTx is provisional until the caller's transaction commits. On any
// error roll back the whole admission. Never retry an uncertain commit.
func (s splitPreviewSource) registerTx(ctx context.Context, tx *sql.Tx, service *approval.Service, p splitrecovery.Plan, actor string, proof vault.Secret) (approval.SplitOrderRef, error) {
	var invalid approval.SplitOrderRef
	order, err := s.admitTx(ctx, tx, service, p, actor, proof)
	if err != nil {
		return invalid, tenancy.ErrUnavailable
	}
	ref := approval.SplitOrderRef{IntentRef: p.IntentRef, Digest: order.Spent.Digest, ChainHead: order.Intent.ChainHead}
	body, tag, err := approval.SealSplitOrder(s.keys.Vault, order)
	if err != nil {
		return invalid, tenancy.ErrUnavailable
	}
	defer tag.Zero()
	at := store.Ms(s.keys.Clock.Now())
	phase := approval.SplitPhase{Phase: "admitted", AdmittedMS: at, ChangedMS: at}
	mac, err := approval.SealSplitPhase(s.keys.Vault, order, phase)
	if err != nil {
		return invalid, tenancy.ErrUnavailable
	}
	defer mac.Zero()
	const insert = `INSERT INTO main.split_attempts
		(attempt_id,installation_id,approval_id,order_body,order_tag,phase,revision,admitted_ms,changed_ms,phase_tag)
		VALUES (?,?,?,?,?,'admitted',0,?,?,?)`
	res, err := tx.ExecContext(ctx, insert, ref.AttemptID, ref.InstallationID, ref.ApprovalID, body, tag.Reveal(), at, at, mac.Reveal())
	if err != nil {
		return invalid, tenancy.ErrUnavailable
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return invalid, tenancy.ErrUnavailable
	}
	got, err := s.readRegistered(ctx, tx, ref)
	if err != nil || got != order {
		return invalid, tenancy.ErrUnavailable
	}
	return ref, nil
}

// Exact admitted boundary only. The caller verifies file identity, schema,
// anchor and hold and supplies an independently pinned reference on reopen.
func (s splitPreviewSource) readRegistered(ctx context.Context, tx *sql.Tx, ref approval.SplitOrderRef) (approval.SplitOrder, error) {
	row, err := s.progress(ctx, tx, ref, "admitted", ref.ChainHead)
	return row.order, err
}

type splitProgress struct {
	order       approval.SplitOrder
	phase       approval.SplitPhase
	orderSHA256 [32]byte
}

// boundary is either the admission head or the exact H+2 head independently
// verified by the backup receipt reader. Never accept an arbitrary suffix.
func (s splitPreviewSource) progress(ctx context.Context, tx *sql.Tx, ref approval.SplitOrderRef, want string, boundary audit.Head) (splitProgress, error) {
	var invalid splitProgress
	if tx == nil || s.keys == nil || s.keys.Clock == nil || s.installation != ref.InstallationID ||
		(boundary != ref.ChainHead && (boundary.Seq-ref.ChainHead.Seq != 2 || (want != "backup_started" && want != "staging_started"))) {
		return invalid, tenancy.ErrUnavailable
	}
	row, err := s.authenticatedRegister(ctx, tx, ref, want, boundary)
	if err != nil {
		return invalid, err
	}
	p := row.order.Spent.Plan
	if p.H0.Seq >= 8 && store.CheckSplitUsedLocalTeams(ctx, tx, p.AdminID, p.H0.Seq) != nil {
		return invalid, tenancy.ErrUnavailable
	}
	projection, err := splitrecovery.PlanProjectionSHA256(ctx, tx, s.installation, p.AdminID)
	now := s.keys.Clock.Now()
	if err != nil || projection != p.ProjectionSHA256 || p.ServerVersion != s.version || store.Ms(now) < row.phase.ChangedMS || p.CheckWindow(now) != nil || ctx.Err() != nil {
		return invalid, tenancy.ErrUnavailable
	}
	return row, nil
}

// authenticatedRegister checks historical evidence only. The caller must prove
// the exact suffix after admission and, for new work, current eligibility.
func (s splitPreviewSource) authenticatedRegister(ctx context.Context, tx *sql.Tx, ref approval.SplitOrderRef, want string, boundary audit.Head) (splitProgress, error) {
	var invalid splitProgress
	if tx == nil || s.keys == nil || s.keys.Vault == nil || s.installation != ref.InstallationID {
		return invalid, tenancy.ErrUnavailable
	}
	const query = `SELECT order_body,order_tag,phase_tag,admitted_ms,changed_ms,revision FROM main.split_attempts
		WHERE attempt_id=? AND installation_id=? AND approval_id=? AND phase=?
		AND typeof(revision)='integer' AND typeof(changed_ms)='integer' AND typeof(admitted_ms)='integer'
		AND typeof(order_body)='blob' AND length(order_body) BETWEEN 1 AND 16384
		AND typeof(order_tag)='blob' AND length(order_tag)=32 AND typeof(phase_tag)='blob' AND length(phase_tag)=32
		AND admitted_ms >= (SELECT ts_ms FROM main.audit_log WHERE seq=?)`
	var body, rawTag, rawPhase []byte
	phase := approval.SplitPhase{Phase: want}
	err := tx.QueryRowContext(ctx, query, ref.AttemptID, ref.InstallationID, ref.ApprovalID, want, ref.ChainHead.Seq).Scan(&body, &rawTag, &rawPhase, &phase.AdmittedMS, &phase.ChangedMS, &phase.Revision)
	defer clear(rawTag)
	defer clear(rawPhase)
	if err != nil {
		return invalid, tenancy.ErrUnavailable
	}
	tag, mac := vault.NewSecret(rawTag), vault.NewSecret(rawPhase)
	defer tag.Zero()
	defer mac.Zero()
	var order approval.SplitOrder
	if boundary == ref.ChainHead {
		order, err = readSplitAdmission(ctx, tx, s.keys.Vault, ref, body, tag)
	} else {
		order, err = approval.OpenSplitOrder(s.keys.Vault, ref, body, tag)
		head, headErr := splitSnapshotHead(ctx, tx)
		if err != nil || headErr != nil || head != boundary || approval.CheckSplitHistory(ctx, tx, order.Spent, order.AuthenticatedMS) != nil ||
			!splitAdmissionEvents(ctx, tx, order.Spent) || audit.CheckSnapshot(ctx, tx, ref.ChainHead.Seq, ref.ChainHead.Hash) != nil {
			return invalid, tenancy.ErrUnavailable
		}
	}
	if err != nil || approval.CheckSplitPhase(s.keys.Vault, order, phase, mac) != nil {
		return invalid, tenancy.ErrUnavailable
	}
	if ctx.Err() != nil {
		return invalid, tenancy.ErrUnavailable
	}
	return splitProgress{order: order, phase: phase, orderSHA256: sha256.Sum256(body)}, nil
}
