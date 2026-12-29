package deploy

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A target that keeps uploads under an ID of ours (adapters.UploadOutcomeAdapter)
// is asked for the outcome by that ID. The ID is written to the job together
// with the place's writing state before the first call, and removed only when the
// outcome is known, so a restart or a lost answer never leads to a second
// installation. The audit log keeps every ID.

// uploadOperationPath addresses the ID of one binding in the job's parameters.
func uploadOperationPath(bindingID string) string {
	return `$."upload_operation.` + bindingID + `"`
}

// uploadOperation reads the recorded ID from the database: the job a step
// received can be older than its latest upload.
func uploadOperation(ctx context.Context, q store.Querier, jobID, bindingID string) (string, error) {
	var id sql.NullString
	if err := q.QueryRowContext(ctx, `SELECT json_extract(params,?) FROM jobs WHERE id=?`, uploadOperationPath(bindingID), jobID).Scan(&id); err != nil {
		return "", remote.New(remote.Retryable, "read the upload ID", err)
	}
	return id.String, nil
}

const deliveredPrefix = "delivered_version."

// beginUpload records the intent to write place and returns the upload's ID.
func (d *Deployer) beginUpload(ctx context.Context, job engine.Job, place store.DeploymentBinding, state string, adapter adapters.Adapter) (string, error) {
	var id string
	err := d.DB.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if id, err = uploadOperation(ctx, tx, job.ID, place.BindingID); err != nil {
			return err
		}
		if id == "" {
			if id, err = newOperationID(); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE jobs SET params=json_set(params,?,?) WHERE id=?`, uploadOperationPath(place.BindingID), id, job.ID); err != nil {
				return err
			}
		}
		// Keep the version with the forward job even after endUpload clears
		// its operation. A crash after the remote move cannot lose the ID.
		if a, ok := adapter.(adapters.VersionedUploadAdapter); ok && state == store.BindWriting {
			version := a.UploadVersion(selection(place), id)
			if _, err := tx.ExecContext(ctx, `UPDATE jobs SET params=json_set(params,?,?) WHERE id=?`, `$."`+deliveredPrefix+place.BindingID+`"`, version, job.ID); err != nil {
				return err
			}
		}
		if err := markIn(ctx, tx, []store.DeploymentBinding{place}, state); err != nil {
			return err
		}
		return d.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: atomicUploadIntent,
			ObjectType: "deployment", ObjectID: place.DeploymentID,
			Detail: map[string]any{"job": job.ID, "binding": place.BindingID, "attempt": job.Attempt, "operation": id}})
	})
	if err != nil {
		if _, classified := remote.As(err); !classified {
			err = remote.New(remote.Retryable, "record the upload", err)
		}
		return "", err
	}
	return id, nil
}

// endUpload forgets the ID of an upload whose outcome is known and, unless
// state is empty, records what that means for the place.
func (d *Deployer) endUpload(ctx context.Context, job engine.Job, place store.DeploymentBinding, state string) error {
	return d.DB.Tx(ctx, func(tx *sql.Tx) error {
		if state != "" {
			if err := markIn(ctx, tx, []store.DeploymentBinding{place}, state); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE jobs SET params=json_remove(params,?) WHERE id=?`, uploadOperationPath(place.BindingID), job.ID)
		return err
	})
}

// newOperationID returns a random version 4 UUID.
func newOperationID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", errors.New("no randomness for an upload ID")
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

// uploadChange describes the write of one place in the direction of the job.
type uploadChange func(store.DeploymentBinding) adapters.Change

func (s subject) forward(p store.DeploymentBinding) adapters.Change {
	return adapters.Change{From: p.Replaces, To: s.dep.ObjectName}
}

func (s subject) back(p store.DeploymentBinding) adapters.Change {
	return adapters.Change{From: s.dep.ObjectName, To: rollbackSelection(p), Restoring: true, DeliveredVersion: s.delivered[p.Key]}
}

// uploadOutcomes asks for the outcome of every recorded upload, before the
// selection is read back: an upload that ends between the two calls is then
// seen as unfinished, never as undone. Places without a recorded upload have no
// entry.
func (d *Deployer) uploadOutcomes(ctx context.Context, s subject, t adapters.Target, job engine.Job, places []store.DeploymentBinding, change uploadChange) (map[string]adapters.UploadOutcome, error) {
	a, ok := s.adapter.(adapters.UploadOutcomeAdapter)
	if !ok {
		return nil, nil
	}
	out := map[string]adapters.UploadOutcome{}
	for _, p := range places {
		id, err := uploadOperation(ctx, d.DB.SQL(), job.ID, p.BindingID)
		if err != nil {
			return nil, err
		}
		if id == "" {
			continue
		}
		c := change(p)
		c.OperationID = id
		c.Planned = p.Previous
		if out[p.Key], err = a.UploadOutcome(ctx, t, selection(p), c); err != nil {
			if remote.KindOf(err) == remote.Conflict {
				// The ID stands for something else on the target. It proves
				// nothing about this place and is not used again.
				err = errors.Join(err, d.endUpload(ctx, job, p, ""))
			}
			return nil, err
		}
	}
	return out, nil
}

// settleUpload applies the outcome of one recorded upload. selected says
// whether the read-back shows the intended selection; before is the state the
// place returns to when the upload changed nothing; pin is the management key
// that was accepted for this upload only. An error ends the step: repeating the
// upload is then a person's decision.
func (d *Deployer) settleUpload(ctx context.Context, s subject, job engine.Job, p store.DeploymentBinding, outcomes map[string]adapters.UploadOutcome, selected bool, before, pin string) error {
	o, recorded := outcomes[p.Key]
	switch {
	case !recorded || !o.Ended && !selected:
		return nil // it never arrived; it is sent again under the same ID
	case o.Failure != nil && !o.Undone:
		// Nothing says which certificate the target uses. The place stays
		// unresolved; after a person has checked it, a retry starts over.
		if err := d.endUpload(ctx, job, p, ""); err != nil {
			return err
		}
		return o.Failure
	case !selected && o.Ended && s.delivered != nil:
		// checkVersions has excluded every selection except the exact state
		// before the write. Keep the ID for the engine's bounded reconciliation.
		return unobservedUpload()
	case selected:
		return d.endUpload(ctx, job, p, "")
	}
	if err := d.endUpload(ctx, job, p, before); err != nil {
		return err
	}
	if err := d.takeBackPin(ctx, s.conn.ID, pin); err != nil {
		return err
	}
	if o.Undone {
		return o.Failure
	}
	return cause.With(remote.Errorf(remote.Conflict, "the target installed the certificate but selects another one now"),
		cause.UploadReplacedAfterwards, map[string]any{"binding": p.Key})
}

// refusedUpload forgets the ID after the target refused the upload for good.
// The ID covers every repeat, so such an answer also settles earlier attempts,
// and with them the management key that one of them accepted.
func (d *Deployer) refusedUpload(ctx context.Context, s subject, job engine.Job, p store.DeploymentBinding, before, pin string, refusal error) error {
	switch remote.KindOf(refusal) {
	case remote.Terminal, remote.Conflict:
		if err := d.endUpload(ctx, job, p, before); err != nil {
			return err
		}
		return d.takeBackPin(ctx, s.conn.ID, pin)
	}
	return nil
}

// takeBackPin removes the management key that newManagementPin named.
func (d *Deployer) takeBackPin(ctx context.Context, connectionID, pin string) error {
	if pin == "" {
		return nil
	}
	_, _, err := d.changePins(ctx, connectionID, "connection.pins.restored", func(pins []string) []string {
		return slices.DeleteFunc(pins, func(have string) bool { return have == pin })
	})
	return err
}

// newManagementPin is the pin accepted for a delivery, "" if it was accepted before.
func newManagementPin(p store.DeploymentBinding, pin, kept string) string {
	if !p.ControlChannel || pin == kept {
		return ""
	}
	return pin
}

// issuerRoots are the public roots recorded for the issuing CA. A target that
// needs none ignores them, so unreadable ones are not an error here.
func issuerRoots(ca store.CAProfile) []*x509.Certificate {
	if ca.IssuerRootsPEM == "" {
		return nil
	}
	roots, err := pki.ParseCertificatesPEM([]byte(ca.IssuerRootsPEM))
	if err != nil {
		return nil
	}
	return roots
}

// checkVersions runs before the ordinary fingerprint checks. Only the exact
// planned and delivered selections may be interpreted as either side of a move.
func (s subject) checkVersions(st adapters.State, places []store.DeploymentBinding, restoring bool) error {
	if s.delivered == nil {
		return nil
	}
	for _, p := range places {
		id := s.delivered[p.Key]
		got := st.Bindings[p.Key]
		if id != "" && slices.Equal(got, []string{s.dep.ObjectName, id}) {
			continue
		}
		if (!restoring || id != "") && slices.Equal(got, p.Previous) {
			continue
		}
		return cause.With(remote.Errorf(remote.Conflict, "the selected version differs from the recorded delivery and its previous version"), cause.UploadReplacedAfterwards, nil)
	}
	return nil
}
