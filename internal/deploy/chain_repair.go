package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A chain repair writes a certificate that is selected already, because the
// target reports that it lacks an intermediate of it. The selection cannot tell
// afterwards whether the write arrived, so the job keeps what was sent and
// whether the target answered. The certificate is the same one, so sending it
// again changes nothing else; it still needs a read-back that shows the gap, and
// happens at most once for each attempt of the job. A target that does not report
// its chain leaves the result unknown.

const (
	chainRewritten = "deployment.chain_rewritten"
	// maxChainUploads bounds the uploads of one repair without an answer.
	maxChainUploads = 2
)

// chainRepair is the record of one place in the job's parameters.
type chainRepair struct {
	Attempt      int   `json:"attempt"` // of the job, when it was last sent
	Sent         int   `json:"sent"`
	At           int64 `json:"at"` // when it was last sent or answered, in milliseconds
	Acknowledged bool  `json:"acknowledged"`
}

// uploads counts what was sent without an answer. A retry by a person allows
// one more upload.
func (r chainRepair) uploads(attempt int) int {
	if r.Attempt != attempt {
		return min(r.Sent, maxChainUploads-1)
	}
	return r.Sent
}

func chainRepairPath(bindingID string) string { return `$."chain_repair.` + bindingID + `"` }

// readChainRepair reads the database: the job a step received can be older.
func readChainRepair(ctx context.Context, q store.Querier, jobID, bindingID string) (chainRepair, error) {
	var out chainRepair
	var raw sql.NullString
	err := q.QueryRowContext(ctx, `SELECT json_extract(params,?) FROM jobs WHERE id=?`, chainRepairPath(bindingID), jobID).Scan(&raw)
	if err == nil && raw.String != "" {
		err = json.Unmarshal([]byte(raw.String), &out)
	}
	if err != nil {
		return out, remote.New(remote.Retryable, "read the chain repair", err)
	}
	return out, nil
}

func (d *Deployer) saveChainRepair(ctx context.Context, job engine.Job, p store.DeploymentBinding, change func(*chainRepair)) error {
	err := d.DB.Tx(ctx, func(tx *sql.Tx) error {
		r, err := readChainRepair(ctx, tx, job.ID, p.BindingID)
		if err != nil {
			return err
		}
		change(&r)
		_, err = tx.ExecContext(ctx, `UPDATE jobs SET params=json_set(params,?,?) WHERE id=?`, chainRepairPath(p.BindingID), store.JSONString(r), job.ID)
		return err
	})
	if err != nil {
		return remote.New(remote.Retryable, "record the chain repair", err)
	}
	return nil
}

func (d *Deployer) sendChainRepair(ctx context.Context, job engine.Job, p store.DeploymentBinding) error {
	return d.saveChainRepair(ctx, job, p, func(r *chainRepair) {
		if p.State == store.BindPlanned {
			*r = chainRepair{}
		}
		*r = chainRepair{Attempt: job.Attempt, Sent: r.uploads(job.Attempt) + 1, At: store.Ms(d.Clock.Now())}
	})
}

// takeBackChainRepair forgets a second upload that the target refused. The
// first one stays unanswered.
func (d *Deployer) takeBackChainRepair(ctx context.Context, job engine.Job, p store.DeploymentBinding) error {
	return d.saveChainRepair(ctx, job, p, func(r *chainRepair) { r.Sent-- })
}

// acknowledgeChainRepair keeps that the target answered. The upload happened, so
// a failure to save this leaves its result unknown.
func (d *Deployer) acknowledgeChainRepair(ctx context.Context, job engine.Job, p store.DeploymentBinding) error {
	if err := d.saveChainRepair(ctx, job, p, func(r *chainRepair) {
		r.At, r.Acknowledged = store.Ms(d.Clock.Now()), true
	}); err != nil {
		return remote.New(remote.Unknown, "record the answer to the chain repair", err)
	}
	return nil
}

// chainRepairDue says whether the certificate has to be sent, or sent again,
// for its chain. A repair that is over is written to the history first, so no
// caller can move the place on without it. An error leaves the place as it is.
func (d *Deployer) chainRepairDue(ctx context.Context, s subject, job engine.Job, p store.DeploymentBinding, delivered pki.Bundle, st adapters.State) (bool, error) {
	if !st.Selects(p.Key, s.dep.ObjectName) {
		return false, nil
	}
	missing, reported := st.MissingChain(p.Key, delivered)
	if p.State == store.BindPlanned {
		return len(missing) != 0, nil
	}
	if p.State != store.BindWriting {
		return false, nil
	}
	r, err := readChainRepair(ctx, d.DB.SQL(), job.ID, p.BindingID)
	if err != nil || r.Sent == 0 {
		return false, err
	}
	over, wait := r.over(s.adapter.Manifest().Capabilities, d.Clock.Now(), len(missing) == 0 && reported)
	switch {
	case over:
		return false, d.DB.Tx(ctx, func(tx *sql.Tx) error { return d.recordChainRepairIn(ctx, tx, s, p, delivered, st) })
	case wait > 0:
		why := "The system took the certificate with its chain but does not show the chain yet."
		if !r.Acknowledged {
			why = "The system did not answer the upload of the certificate with its chain. VERNIMP reads it back until the system had time to show it."
		}
		return false, &engine.Wait{After: min(wait, time.Minute), Reason: why, Free: true}
	case reported && r.uploads(job.Attempt) < maxChainUploads:
		return true, nil
	}
	return false, chainUnconfirmed()
}

// over says whether the outcome of the repair is known: the target shows the
// whole chain, or it answered the upload and shows what it made of it. A target
// that reports later than it writes gets its propagation window first; wait is
// what is left of that.
func (r chainRepair) over(caps adapters.Capabilities, now time.Time, complete bool) (over bool, wait time.Duration) {
	if complete {
		return true, 0
	}
	if caps.EventuallyConsistentReadBack {
		if wait = store.T(r.At).Add(caps.VerificationPropagationDelay).Sub(now); wait > 0 {
			return false, wait
		}
	}
	return r.Acknowledged, 0
}

// recordChainRepairIn keeps in the history why a selected certificate was
// written again, once for each place, and whether the target shows the chain
// now. A target that does not report its chain gets no "complete".
func (d *Deployer) recordChainRepairIn(ctx context.Context, tx *sql.Tx, s subject, p store.DeploymentBinding, delivered pki.Bundle, after adapters.State) error {
	var recorded bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM audit_log WHERE object_type='deployment' AND object_id=? AND action=?
		AND json_extract(detail,'$.binding')=?)`, s.dep.ID, chainRewritten, p.BindingID).Scan(&recorded); err != nil || recorded {
		return err
	}
	detail := map[string]any{"binding": p.BindingID, "versionFingerprint": s.ver.Fingerprint}
	missing, reported := after.MissingChain(p.Key, delivered)
	detail["reported"] = reported
	if reported {
		prints := []string{}
		for _, c := range missing {
			prints = append(prints, pki.Fingerprint(c))
		}
		detail["complete"], detail["missing"] = len(missing) == 0, prints
	}
	return d.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: chainRewritten, ObjectType: "deployment", ObjectID: s.dep.ID, Detail: detail})
}

func chainUnconfirmed() error {
	why := cause.Cause{Code: cause.BindingChainUnconfirmed}
	return cause.With(remote.Errorf(remote.Unknown, "%s", cause.Sentence(why, false)), why.Code, nil)
}
