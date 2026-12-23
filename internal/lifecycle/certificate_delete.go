package lifecycle

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func errDeleted() error {
	return conflictf("this certificate was deleted permanently. Only its history is left")
}

// What holds a certificate. The console links each kind to where it is resolved.
const (
	HoldNotArchived  = "not_archived"
	HoldBinding      = "binding"
	HoldSwitch       = "binding_switch"
	HoldJob          = "job"
	HoldOrder        = "ca_order"
	HoldRequest      = "certificate_request"
	HoldCSR          = "signing_request"
	HoldEnrollment   = "enrollment"
	HoldApproval     = "approval"
	HoldConsole      = "console_certificate"
	HoldNotification = "notification_rule"
	HoldRegistration = "enrollment_profile"
)

// DeletionHold is one thing that has to be resolved before a certificate can
// be deleted.
type DeletionHold struct {
	Kind string `json:"kind"`
	// Message says what it is and where to resolve it.
	Message string `json:"message"`
}

// DeletedVersion is a version whose private key the deletion removes.
type DeletedVersion struct {
	ID          string    `json:"id"`
	Number      int       `json:"number"`
	Fingerprint string    `json:"fingerprint"`
	Serial      string    `json:"serial"`
	NotAfter    time.Time `json:"notAfter"`
	// Valid: not expired and not revoked, as far as this server knows. Copies
	// of it stay valid at the CA after the deletion.
	Valid bool `json:"valid"`
}

// CertificateDeletion is what deleting an archived certificate would remove
// and what is in the way. Review binds the deletion to exactly this.
type CertificateDeletion struct {
	CertificateID string           `json:"certificateId"`
	Name          string           `json:"name"`
	Versions      []DeletedVersion `json:"versions"`
	// Keys counts the private keys in the vault, including those of orders and
	// signing requests that never became a version.
	Keys int `json:"keys"`
	// MonitoredEndpoints are watched on, without a certificate to compare with.
	MonitoredEndpoints int            `json:"monitoredEndpoints"`
	Holds              []DeletionHold `json:"holds"`
	Review             string         `json:"review"`

	keys []store.CertificateKey
}

// CertificateDeletion previews DeleteCertificate. It changes nothing.
func (a Acting) CertificateDeletion(ctx context.Context, id string) (CertificateDeletion, error) {
	if err := a.allowCertificateDeletion(ctx); err != nil {
		return CertificateDeletion{}, err
	}
	q := a.s.DB.SQL()
	if err := requireGlobalAdministrator(ctx, q, a.who.ID); err != nil {
		return CertificateDeletion{}, err
	}
	plan, _, err := a.s.certificateDeletion(ctx, q, id)
	return plan, err
}

// CheckCertificateDeletion says whether DeleteCertificate would refuse, so that
// nobody is asked to confirm a deletion that cannot be made.
func (a Acting) CheckCertificateDeletion(ctx context.Context, id, review string) error {
	plan, err := a.CertificateDeletion(ctx, id)
	if err != nil {
		return err
	}
	if err := a.s.checkRestore(ctx); err != nil {
		return err
	}
	return plan.check(review)
}

// DeleteCertificate deletes every private key of an archived certificate and
// removes its definition, so that its name is free again. Nothing is revoked
// and nothing is written to a target: copies that were issued or installed stay
// as they are. What was issued, delivered, ordered and approved stays on record.
//
// Only a global administrator may, with a fresh confirmation and, when the
// certificate or its CA is production, a single-use approval. Team managers and
// MCP tokens may not. Rights, state and everything that holds the certificate
// are checked in the transaction that deletes it.
func (a Acting) DeleteCertificate(ctx context.Context, id, review string) error {
	if err := a.allowCertificateDeletion(ctx); err != nil {
		return err
	}
	s := a.s
	if err := s.checkRestore(ctx); err != nil {
		return err
	}
	// As for archiving: a scheduler pass that already read the certificate
	// must not open an alert about it afterwards.
	if !s.approvalSchedule.mu.TryLock() {
		return conflictf("the renewal scheduler is checking certificates. Try again shortly")
	}
	defer s.approvalSchedule.mu.Unlock()
	// A new or replayed intent stands even if this transaction fails.
	// Retry it after rollback, or checkpoint after commit.
	var intended bool
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		plan, c, err := s.certificateDeletion(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := plan.check(review); err != nil {
			return err
		}
		if err := approval.RequireConfirmation(ctx, tx, s.Clock.Now(), approval.ActionCertificateDelete); err != nil {
			return err
		}
		scope, err := s.certificateDeletionScope(ctx, tx, c)
		if err != nil {
			return err
		}
		grant, err := s.Approvals.Admit(ctx, tx, scope, a.who.ID, "certificate-delete:"+c.ID)
		if err != nil {
			return err
		}
		intended, err = s.deletePlannedCertificate(ctx, tx, a.who.ID, plan, c, grant)
		return err
	})
	return s.settleErasure(ctx, intended, err)
}

// deletePlannedCertificate deletes the certificate as planned in the same
// transaction. Rights, holds and approval are checked before. intended says
// that the erasure ledger holds an intent, whatever becomes of the transaction.
func (s *Service) deletePlannedCertificate(ctx context.Context, tx *sql.Tx, actor string, plan CertificateDeletion, c store.Certificate, grant string) (intended bool, err error) {
	keys := plan.keyDeletion()
	// Everything that can refuse comes before the intent is recorded.
	if err := s.checkCertificateKeys(ctx, tx, keys); err != nil {
		return false, err
	}
	if err := store.ReleaseCertificateKeys(ctx, tx, keys.CertificateID); err != nil {
		return false, err
	}
	alerts, err := store.OpenCertificateAlerts(ctx, tx, c.ID)
	if err != nil {
		return false, err
	}
	for _, alert := range alerts {
		if err := s.Audit.CloseAlertWithReason(ctx, tx, alert.ObjectType, alert.ObjectID, alert.Condition, "certificate deleted"); err != nil {
			return false, err
		}
	}
	removed, err := store.DeleteCertificate(ctx, tx, c.ID, c.Name, approval.ActionCertificateDelete)
	if err != nil {
		return false, err
	}
	versions := make([]map[string]any, len(plan.Versions))
	for i, v := range plan.Versions {
		versions[i] = map[string]any{"version": v.ID, "fingerprint": v.Fingerprint, "serial": v.Serial, "not_after": v.NotAfter.UTC().Format(time.RFC3339)}
	}
	detail := map[string]any{"name": c.Name, "ownerTeamId": c.OwnerTeamID, "environment": c.Environment, "ca_profile": c.CAProfileID,
		"names": c.Names, "versions": versions, "keys_deleted": plan.Keys, "monitored_endpoints_released": removed.Endpoints, "approval": grant}
	approval.ConfirmationDetail(ctx, detail)
	if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "certificate.deleted", ObjectType: "certificate", ObjectID: c.ID, Detail: detail}); err != nil {
		return false, err
	}
	if len(keys.Keys) == 0 {
		// Even the last step of an interrupted deletion must refuse a
		// damaged ledger, and finish any earlier intents after repair.
		entries, err := erasure.ReplayIn(ctx, tx, s.DB.Path(), s.Keys, s.Audit)
		return entries > 0, err
	}
	return true, s.deleteCertificateKeys(ctx, tx, actor, keys)
}

// settleErasure follows the transaction that erases keys, whose result is err.
func (s *Service) settleErasure(ctx context.Context, intended bool, err error) error {
	if err != nil {
		if intended || errors.Is(err, erasure.ErrLedger) {
			// The intent stands. Complete it now if possible, so that backups
			// need not wait for the next start; a ledger that cannot be
			// trusted opens its alert here.
			if replayErr := erasure.Replay(context.WithoutCancel(ctx), s.DB, s.Keys, s.Audit); replayErr != nil {
				s.logError("completing an interrupted certificate key deletion failed", replayErr)
			}
		}
		if errors.Is(err, erasure.ErrLedger) {
			return conflictf("Permanent deletion is stopped: the record of deleted certificate keys next to the database is missing, damaged or belongs to another installation. Put back an intact copy as the runbook section Certificate key erasure describes, then try again.")
		}
		return err
	}
	if intended {
		// The deletion is done. If emptying the WAL cannot be confirmed, an
		// alert says so; the answer stays a success.
		if err := erasure.Truncate(ctx, s.DB, s.Audit); err != nil {
			s.logError("emptying the write-ahead log after a certificate key deletion was not confirmed", err)
		}
	}
	return nil
}

func (s *Service) logError(msg string, err error) {
	if s.Log != nil {
		s.Log.Error(msg, "error", err)
	}
}

func (a Acting) allowCertificateDeletion(ctx context.Context) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	if approval.IsMCP(ctx) {
		return authz.ErrRole
	}
	return nil
}

// keyDeletion is everything the deletion of a certificate's private keys
// needs to know, read in the same transaction.
type keyDeletion struct {
	CertificateID string
	Keys          []deletedKey
}

// deletedKey is one sealed key. A key of an order or request that never became
// a version has no version and no fingerprint.
type deletedKey struct{ SecretID, SealedFor, VersionID, Fingerprint string }

func (p CertificateDeletion) keyDeletion() keyDeletion {
	fingerprints := map[string]string{}
	for _, v := range p.Versions {
		fingerprints[v.ID] = v.Fingerprint
	}
	out := keyDeletion{CertificateID: p.CertificateID}
	for _, k := range p.keys {
		out.Keys = append(out.Keys, deletedKey{SecretID: k.SecretID, SealedFor: k.ObjectID, VersionID: k.VersionID, Fingerprint: fingerprints[k.VersionID]})
	}
	return out
}

// checkCertificateKeys refuses, before anything is recorded, a key that the
// vault would not delete: one that is gone or was sealed for another object.
func (s *Service) checkCertificateKeys(ctx context.Context, q store.Querier, d keyDeletion) error {
	for _, key := range d.Keys {
		row, err := store.GetSecret(ctx, q, key.SecretID)
		if err == nil && (row.ObjectID != key.SealedFor || row.Purpose != keystore.PurposeCertificateKey) {
			err = store.ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("delete a private key of the certificate: %w", err)
		}
	}
	return nil
}

// deleteCertificateKeys is the one step that deletes private keys. It first
// records the intent in the erasure ledger next to the database, so that no
// restore, rollback or crash brings a key back. Then it deletes each key
// through the vault's own API, which refuses one that was sealed for another
// object, proves that none is left and records each in the audit log. The
// references from the records that stay are already released. It changes
// nothing else.
func (s *Service) deleteCertificateKeys(ctx context.Context, tx *sql.Tx, actor string, d keyDeletion) error {
	if len(d.Keys) == 0 {
		return nil
	}
	erase := make([]erasure.Key, len(d.Keys))
	for i, key := range d.Keys {
		erase[i] = erasure.Key{SecretID: key.SecretID, VersionID: key.VersionID, Fingerprint: key.Fingerprint}
	}
	if err := erasure.Record(ctx, tx, s.DB.Path(), s.Keys, s.Audit, erase); err != nil {
		return err
	}
	for i, key := range d.Keys {
		if err := s.Keys.Delete(ctx, tx, key.SecretID, key.SealedFor, keystore.PurposeCertificateKey); err != nil {
			return fmt.Errorf("delete a private key of the certificate: %w", err)
		}
		if _, err := store.GetSecret(ctx, tx, key.SecretID); !errors.Is(err, store.ErrNotFound) {
			return errors.Join(errors.New("a private key of the certificate is still in the vault"), err)
		}
		if err := s.Audit.AppendTx(ctx, tx, erasure.ErasedEvent(actor, d.CertificateID, erase[i])); err != nil {
			return err
		}
	}
	return nil
}

// certificateDeletionScope is production when the certificate, its CA or the
// root that signed one of its versions is, as for downloading its keys.
func (s *Service) certificateDeletionScope(ctx context.Context, q store.Querier, c store.Certificate) (approval.Scope, error) {
	scope := approval.Scope{Action: approval.ActionCertificateDelete, Certificate: c.ID, CAProfile: c.CAProfileID}
	if s.Monitor == nil {
		// Only the monitor knows the root that signed a manual version. Without
		// it a manual certificate's scope is unknown, never lab by default.
		ca, err := store.GetCAProfile(ctx, q, c.CAProfileID)
		if err != nil {
			return scope, err
		}
		if ca.Source == store.CASourceManual {
			return scope, errors.New("the roots of manual versions cannot be checked: the monitor is not available")
		}
		return scope, nil
	}
	versions, err := store.ListVersions(ctx, q, c.ID)
	if err != nil {
		return scope, err
	}
	for _, v := range versions {
		export, err := s.Monitor.ExportScope(ctx, q, c.ID, v.ID)
		if err != nil {
			return scope, err
		}
		scope.CAProduction = scope.CAProduction || export.CAProduction
	}
	return scope, nil
}

func (p CertificateDeletion) check(review string) error {
	if len(p.Holds) > 0 {
		messages := make([]string, len(p.Holds))
		for i, h := range p.Holds {
			messages[i] = h.Message
		}
		return conflictf("%q cannot be deleted yet. %s", p.Name, strings.Join(messages, " "))
	}
	if review == "" || review != p.Review {
		return conflictf("the certificate changed since you opened this. Review the deletion again")
	}
	return nil
}

func (s *Service) certificateDeletion(ctx context.Context, q store.Querier, id string) (CertificateDeletion, store.Certificate, error) {
	plan := CertificateDeletion{Versions: []DeletedVersion{}, Holds: []DeletionHold{}}
	c, err := store.GetCertificate(ctx, q, id)
	if err != nil {
		return plan, c, err
	}
	if c.Deleted {
		return plan, c, errDeleted()
	}
	plan.CertificateID, plan.Name = c.ID, c.Name
	versions, err := store.ListVersions(ctx, q, id)
	if err != nil {
		return plan, c, err
	}
	revoked, err := reports.RevokedFingerprints(ctx, q)
	if err != nil {
		return plan, c, err
	}
	now := s.Clock.Now()
	for _, v := range versions {
		plan.Versions = append(plan.Versions, DeletedVersion{ID: v.ID, Number: v.Number, Fingerprint: v.Fingerprint, Serial: v.Serial,
			NotAfter: v.NotAfter, Valid: now.Before(v.NotAfter) && !revoked[v.Fingerprint]})
	}
	keys, err := store.CertificateKeys(ctx, q, id)
	if err != nil {
		return plan, c, err
	}
	plan.keys, plan.Keys = keys, len(keys)
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM monitored_endpoints WHERE certificate_id=?`, id).Scan(&plan.MonitoredEndpoints); err != nil {
		return plan, c, err
	}
	if plan.Holds, err = s.certificateHolds(ctx, q, c); err != nil {
		return plan, c, err
	}
	plan.Review = fmt.Sprintf("%x", sha256.Sum256([]byte(store.JSONString([]any{c, plan.Versions, keys, plan.MonitoredEndpoints}))))
	return plan, c, nil
}

// certificateHolds names everything that still needs the certificate, each
// with where to resolve it.
func (s *Service) certificateHolds(ctx context.Context, q store.Querier, c store.Certificate) ([]DeletionHold, error) {
	out := []DeletionHold{}
	add := func(kind string, n int, one, many string) {
		switch {
		case n == 1:
			out = append(out, DeletionHold{kind, one})
		case n > 1:
			out = append(out, DeletionHold{kind, fmt.Sprintf(many, n)})
		}
	}
	if !c.Archived {
		add(HoldNotArchived, 1, "Archive the certificate first.", "")
	}
	use, err := store.GetCertificateUse(ctx, q, c.ID, approval.ActionCertificateDelete, s.Clock.Now())
	if err != nil {
		return nil, err
	}
	add(HoldEnrollment, use.Enrollments, "A request of its device is not finished. Let it finish or close it on the certificate page.",
		"%d requests of its device are not finished. Let them finish or close them on the certificate page.")
	add(HoldBinding, use.Bindings, "It has a binding. Remove it on the page of the certificate or the system.", "It has %d bindings. Remove them on the page of the certificate or the system.")
	add(HoldSwitch, use.Switches, "A binding was switched to another certificate that is not delivered yet. Deliver it from the page of the system.",
		"%d bindings were switched to other certificates that are not delivered yet. Deliver them from the page of the system.")
	add(HoldJob, use.OpenJobs, "A job for it is queued, running or waiting for attention. Let it finish, or open it under Jobs and close it.",
		"%d jobs for it are queued, running or waiting for attention. Let them finish, or open them under Jobs and close them.")
	orders := use.OpenOrders
	if orders == 0 {
		// Orders the CA may have fulfilled although their job is over.
		if orders, err = s.unresolvedIssuance(ctx, q, c.ID); err != nil {
			return nil, err
		}
	}
	add(HoldOrder, orders, "An order at the CA is not settled, or its DNS records are not removed. Open its job under Jobs, then retry it or choose Close this order…",
		"%d orders at the CA are not settled, or their DNS records are not removed. Open their jobs under Jobs, then retry them or choose Close this order…")
	add(HoldRequest, use.OpenRequests, "A certificate request for it is open. Finish or reject it under Requests.",
		"%d certificate requests for it are open. Finish or reject them under Requests.")
	add(HoldCSR, use.PendingCSRs, "A signing request waits for its certificate. Upload it or cancel the request on the certificate page.",
		"%d signing requests wait for their certificates. Upload them or cancel the requests on the certificate page.")
	add(HoldApproval, use.LiveApprovals-use.UnreadableApprovals, "An active approval names it. Revoke it under Approvals or let it expire.",
		"%d active approvals name it. Revoke them under Approvals or let them expire.")
	add(HoldApproval, use.UnreadableApprovals, "An active approval is stored in a form this server cannot read, so it may name this certificate. Revoke it under Approvals or let it expire.",
		"%d active approvals are stored in a form this server cannot read, so they may name this certificate. Revoke them under Approvals or let them expire.")
	if len(use.ConsoleNames) > 0 {
		add(HoldConsole, 1, "The console serves it for "+strings.Join(use.ConsoleNames, ", ")+". Choose another certificate for the console first.", "")
	}
	if profiles, err := registrationUse(ctx, q, c.ID); err != nil {
		return nil, err
	} else if profiles != "" {
		add(HoldRegistration, 1, "SCEP profiles use it as their registration certificate: "+profiles+". Choose another one there first.", "")
	}
	if len(use.NotificationRules) > 0 {
		quoted := make([]string, len(use.NotificationRules))
		for i, name := range use.NotificationRules {
			quoted[i] = fmt.Sprintf("%q", name)
		}
		add(HoldNotification, 1, "Notification rules select it: "+strings.Join(quoted, ", ")+". Change them under Settings, Notifications.", "")
	}
	return out, nil
}

// unresolvedIssuance counts ended issue jobs whose certificate the CA may still
// hold for collection.
func (s *Service) unresolvedIssuance(ctx context.Context, q store.Querier, id string) (int, error) {
	jobs, err := s.Engine.JobsOfIn(ctx, q, acme.Kind, id)
	if err != nil {
		return 0, err
	}
	var open []string
	if pending, err := acme.CollectionJob(ctx, q, id); err != nil {
		return 0, err
	} else if pending != "" {
		open = append(open, pending)
	}
	sources := s.issuers()
	for _, job := range jobs {
		h, ok := sources.forJob(job).(issuerSubmission)
		if !ok || job.State == engine.JobSucceeded || slices.Contains(open, job.ID) {
			continue
		}
		pending, err := h.SubmissionUnresolved(ctx, q, job.ID)
		if err != nil {
			return 0, err
		}
		if pending {
			open = append(open, job.ID)
		}
	}
	return len(open), nil
}
