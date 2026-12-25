package workerchan

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	// TrustRoot adds a root certificate to the trusted roots of a computer, or
	// removes one that VERNIMP added. ReadRoot only looks.
	TrustRoot = "trust_root"
	ReadRoot  = "read_root"

	RootInstall = "install"
	RootRemove  = "remove"

	TrustRootKind    = "trust_root"
	TrustRootsHeader = "Vernimp-Trust-Roots" // of Windows
	// LinuxTrustRootsHeader is one of its own, so that a server that knows only
	// the other one ignores its values and does not refuse the poll.
	LinuxTrustRootsHeader = "Vernimp-Linux-Trust-Roots"
	TrustRootsCondition   = "trusted_root_failed"
	// trustRootWait is how long an offer waits for a computer that is away.
	trustRootWait = 7 * 24 * time.Hour
	// maxTrustRoot is the longest certificate that fits into a lease.
	maxTrustRoot = 16 << 10
)

// What an agent reports in the header of its system. It can only narrow what the server
// offers; the agent decides on its own.
const (
	TrustRootsOn          = "on"
	TrustRootsBlocked     = "blocked"     // a local administrator of Windows stopped all changes
	TrustRootsOff         = "off"         // not allowed on this Linux computer
	TrustRootsUnsupported = "unsupported" // no known way on this Linux computer
	TrustRootsUnclear     = "unclear"     // the Linux agent cannot tell which roots it added
)

func validTrustRoots(v string, linux bool) bool {
	if linux {
		return slices.Contains([]string{"", TrustRootsOn, TrustRootsOff, TrustRootsUnsupported, TrustRootsUnclear}, v)
	}
	return slices.Contains([]string{"", TrustRootsOn, TrustRootsBlocked}, v)
}

// RootTrust names the root of a TrustRoot or ReadRoot operation.
type RootTrust struct {
	Action      string `json:"action,omitempty"`
	Fingerprint string `json:"fingerprint"`
	Certificate []byte `json:"certificate,omitempty"` // DER, only to install
}

func (r RootTrust) valid(kind string) bool {
	if !fingerprint(r.Fingerprint) {
		return false
	}
	if kind == TrustRoot && r.Action == RootInstall {
		cert, err := x509.ParseCertificate(r.Certificate)
		return err == nil && len(cert.Raw) <= maxTrustRoot && pki.Fingerprint(cert) == r.Fingerprint && pki.IsRoot(cert)
	}
	return len(r.Certificate) == 0 && (kind == TrustRoot && r.Action == RootRemove || kind == ReadRoot && r.Action == "")
}

// RootResult is what the agent read back after it was done.
type RootResult struct {
	Trusted *bool `json:"trusted"`
	Added   *bool `json:"added"` // by VERNIMP
	// Source is the file that brings in a root that VERNIMP did not add, if a
	// Linux agent found it.
	Source string `json:"source,omitempty"`
}

// RootSource reports whether a person can read this as the path of a file.
func RootSource(path string) bool {
	return len(path) <= 4096 && strings.HasPrefix(path, "/") && utf8.ValidString(path) && !strings.ContainsFunc(path, func(r rune) bool { return !unicode.IsPrint(r) })
}

func (r RootResult) valid(o Operation) bool {
	if r.Trusted == nil || r.Added == nil || r.Source != "" && (!*r.Trusted || *r.Added || !RootSource(r.Source)) {
		return false
	}
	return o.Kind == ReadRoot || rootDone(o.Root.Action, r)
}

func rootDone(action string, r RootResult) bool {
	if action == RootInstall {
		return *r.Trusted
	}
	return !*r.Added
}

// rootProven holds a Linux computer to more: that a root is trusted counts only
// with the file that brings it in, VERNIMP's or the one that is named. Without
// one, the list can be an older one.
func rootProven(action string, r RootResult) bool {
	return rootDone(action, r) && (!*r.Trusted || *r.Added || r.Source != "")
}

// rootUnproven refuses the report of a removal. An installation needs no more
// here: the agent itself sees whether its file is missing. See Reconcile.
func rootUnproven(o Operation, result string) bool {
	var r RootResult
	return o.Kind == TrustRoot && o.Root.Action == RootRemove && json.Unmarshal([]byte(result), &r) == nil && r.Trusted != nil && r.Added != nil && !rootProven(o.Root.Action, r)
}

// TrustableRoots are the root certificates of a CA that a computer can be told
// to trust: those of a VERNIMP CA, of AD CS and of a private ACME directory.
func TrustableRoots(ca store.CAProfile) ([]*x509.Certificate, error) {
	if ca.Source != store.CASourceVernimp && ca.Source != store.CASourceADCS && !ca.PrivateDirectory || ca.IssuerRootsPEM == "" {
		return nil, nil
	}
	certs, err := pki.ParseCertificatesPEM([]byte(ca.IssuerRootsPEM))
	return slices.DeleteFunc(certs, func(c *x509.Certificate) bool { return !pki.IsRoot(c) || len(c.Raw) > maxTrustRoot }), err
}

// TrustBlock says why the trusted roots of a computer cannot be changed, as a
// cause code. A computer that is only silent can: the change waits for it.
func (c *Channel) TrustBlock(h Host) string {
	switch {
	case h.State == "suspended":
		return cause.HostSuspended
	case h.State != "active" || h.ConnectionID == "":
		return cause.HostRevoked
	case !c.Clock.Now().Before(h.NotAfter):
		return cause.HostIdentityExpired
	case h.Mode != ModeDeliver:
		return cause.HostInspectOnly
	case !c.addressAllowed(h):
		return cause.TrustAgentAddress
	case h.AgentVersion == "":
		return cause.TrustNotReported
	}
	switch h.TrustRoots {
	case TrustRootsOn:
		return ""
	case TrustRootsBlocked:
		return cause.TrustBlocked
	case TrustRootsOff:
		return cause.TrustPermissionOff
	case TrustRootsUnsupported:
		return cause.TrustUnsupported
	case TrustRootsUnclear:
		return cause.TrustRecordUnclear
	}
	return cause.TrustAgentUpdate
}

func parkTrust(code, hostID string) error {
	evidence := map[string]any{"workerHost": hostID}
	return &engine.Parked{Code: code, Evidence: evidence, Reason: cause.Sentence(cause.Cause{Code: code, Evidence: evidence}, false)}
}

func rootAction(wanted string) string {
	if wanted == store.RootTrusted {
		return RootInstall
	}
	return RootRemove
}

// rootOperation is the change that the job of this row makes.
func rootOperation(row store.HostRoot) (Operation, error) {
	o := Operation{Kind: TrustRoot, Root: &RootTrust{Action: rootAction(row.Wanted), Fingerprint: row.Fingerprint}}
	if o.Root.Action == RootInstall {
		certs, err := pki.ParseCertificatesPEM([]byte(row.CertificatePEM))
		if err != nil || len(certs) != 1 {
			return o, ErrInvalid
		}
		o.Root.Certificate = certs[0].Raw
	}
	return o, o.Validate()
}

// authorizeRoot checks that this is exactly what the row of the job wants, that
// the computer allows it, that the CAs under the root are those that were
// confirmed, and that the approval names them, the root and the computer.
func (c *Channel) authorizeRoot(ctx context.Context, q store.Querier, j engine.Job, h identity, o Operation) error {
	if c.Approvals == nil {
		return ErrUnavailable
	}
	if j.Kind != TrustRootKind || j.SubjectType != inspectionSubject || j.SubjectID != h.ID || j.Params["connection"] != h.ConnectionID || o.Root == nil {
		return ErrInvalid
	}
	row, err := store.GetHostRoot(ctx, q, h.ID, o.Root.Fingerprint)
	if errors.Is(err, store.ErrNotFound) || err == nil && row.JobID != j.ID {
		return ErrInvalid
	}
	if err != nil {
		return err
	}
	if o.Kind == ReadRoot {
		return nil
	}
	want, err := rootOperation(row)
	if err != nil {
		return err
	}
	if o.Root.Action != want.Root.Action || !bytes.Equal(o.Root.Certificate, want.Root.Certificate) {
		return ErrInvalid
	}
	if code := c.TrustBlock(h.Host); code != "" {
		return parkTrust(code, h.ID)
	}
	action := approval.ActionUntrustRoot
	if want.Root.Action == RootInstall {
		action = approval.ActionTrustRoot
		ca, err := store.GetCAProfile(ctx, q, row.CAProfileID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		roots, err := TrustableRoots(ca)
		if err != nil {
			return err
		}
		now := c.Clock.Now()
		if !slices.ContainsFunc(roots, func(r *x509.Certificate) bool {
			return pki.Fingerprint(r) == row.Fingerprint && !now.Before(r.NotBefore) && now.Before(r.NotAfter)
		}) {
			return parkTrust(cause.TrustRootExpired, h.ID)
		}
	}
	if j.Params["action"] != action {
		return ErrInvalid
	}
	scope, err := RootScope(ctx, q, row.CAProfileID, row.Fingerprint)
	if err != nil {
		return err
	}
	// The person confirmed this root for these CAs. With another one under it, it is another decision.
	if scope.RootCAs() != j.Params["cas"] {
		return parkTrust(cause.TrustCAsChanged, h.ID)
	}
	scope.WorkerHost = h.ID
	_, err = c.Approvals.Check(ctx, q, j, scope)
	return err
}

// RootScope is what a change of a root involves apart from the computers: the CA
// that it is recorded for and all others with the same root, so that the
// strictest of them decides. The environment of a deleted CA is not known any
// more and counts as production.
func RootScope(ctx context.Context, q store.Querier, caID, fingerprint string) (approval.Scope, error) {
	sc := approval.Scope{CAProfile: caID, TrustRoot: fingerprint, CAProduction: true}
	all, err := store.ListCAProfiles(ctx, q)
	for _, ca := range all {
		if ca.ID == caID {
			sc.CAProduction = false
		} else if HoldsRoot(ca, fingerprint) {
			sc.TrustCAs = append(sc.TrustCAs, ca.ID)
		}
	}
	return sc, err
}

// HoldsRoot reports whether a CA issues under this root, whatever its source.
func HoldsRoot(ca store.CAProfile, fingerprint string) bool {
	certs, _ := pki.ParseCertificatesPEM([]byte(ca.IssuerRootsPEM))
	return slices.ContainsFunc(certs, func(c *x509.Certificate) bool { return pki.Fingerprint(c) == fingerprint })
}

// recordRoot keeps what the agent saw and lets its job go on at once.
func (c *Channel) recordRoot(ctx context.Context, tx *sql.Tx, r record, o Operation, result string) error {
	now := c.Clock.Now()
	for _, wake := range []string{
		`UPDATE steps SET next_run_ms=?1 WHERE job_id=?2 AND state IN ('waiting','unknown') AND next_run_ms>?1`,
		`UPDATE jobs SET next_run_ms=?1 WHERE id=?2 AND state='queued' AND next_run_ms>?1`,
	} {
		if _, err := tx.ExecContext(ctx, wake, store.Ms(now), r.job); err != nil {
			return err
		}
	}
	var seen RootResult
	if json.Unmarshal([]byte(result), &seen) != nil || seen.Trusted == nil || seen.Added == nil {
		return nil // a failed report
	}
	row, err := store.GetHostRoot(ctx, tx, r.host, o.Root.Fingerprint)
	if err != nil {
		return err
	}
	if err := store.SeeHostRoot(ctx, tx, r.host, o.Root.Fingerprint, r.job, *seen.Trusted, *seen.Added, now); err != nil {
		return err
	}
	if !row.Seen.IsZero() && row.Trusted == *seen.Trusted && row.Added == *seen.Added {
		return nil
	}
	detail := map[string]any{"root": o.Root.Fingerprint, "ca_profile": row.CAProfileID, "trusted": *seen.Trusted, "added": *seen.Added, "job": r.job}
	if seen.Source != "" {
		detail["source"] = seen.Source
	}
	return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: r.host, Action: "worker.root_reported", ObjectType: "worker_host", ObjectID: r.host, Detail: detail})
}

func rootFailure(result string) error {
	var report FailureReason
	_ = json.Unmarshal([]byte(result), &report)
	switch report.Reason {
	case cause.TrustPermissionOff, cause.TrustUnsupported, cause.TrustRecordUnclear, cause.TrustBlocked, cause.TrustRootInvalid, cause.TrustRootDistrusted, cause.TrustRootNotUsed:
		return cause.With(remote.Errorf(remote.Terminal, "the agent refused to change the trusted roots"), report.Reason, nil)
	case "worker_read_only":
		return cause.With(remote.Errorf(remote.Terminal, "the agent only inspects"), cause.HostInspectOnly, nil)
	case cause.TrustRootUnfinished:
		return cause.With(remote.Errorf(remote.Unknown, "the agent could not finish a change of the trusted roots"), report.Reason, nil)
	}
	return cause.With(remote.Errorf(remote.Unknown, "the agent could not change the trusted roots; read back before repeating it"), cause.TrustRootWriteFailed, nil)
}

// RootBusy says whether an agent has a change of this job right now.
func (c *Channel) RootBusy(ctx context.Context, q store.Querier, jobID string) (bool, error) {
	var busy bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_operations WHERE job_id=? AND `+openLease+`)`, jobID, store.Ms(c.Clock.Now())).Scan(&busy)
	return busy, err
}

// RootReached says whether an agent ever took a change of this root.
func (c *Channel) RootReached(ctx context.Context, q store.Querier, hostID, fingerprint string) (bool, error) {
	var reached bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_operations WHERE host_id=? AND lease<>'' AND json_extract(operation,'$.root.fingerprint')=?)`,
		hostID, fingerprint).Scan(&reached)
	return reached, err
}

// SettleRootAlert closes the alert of a computer once no root failed there.
func (c *Channel) SettleRootAlert(ctx context.Context, tx *sql.Tx, hostID string, except string) error {
	var failed bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM host_roots r JOIN jobs j ON j.id=r.job_id
		WHERE r.host_id=? AND j.id<>? AND j.state IN ('failed','needs_attention'))`, hostID, except).Scan(&failed); err != nil || failed {
		return err
	}
	return c.Audit.CloseAlert(ctx, tx, "worker_host", hostID, TrustRootsCondition)
}

func (c *Channel) TrustRootHandler() engine.Handler { return trustRoots{c} }

type trustRoots struct{ c *Channel }

func (t trustRoots) row(ctx context.Context, j engine.Job) (store.HostRoot, error) {
	row, err := store.GetHostRoot(ctx, t.c.DB.SQL(), j.SubjectID, j.Params["root"])
	if errors.Is(err, store.ErrNotFound) {
		err = cause.With(remote.Errorf(remote.Terminal, "the computer is not known any more"), cause.HostRevoked, nil)
	}
	return row, err
}

func (t trustRoots) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: "change_root",
		Do: func(ctx context.Context, j engine.Job) error {
			row, err := t.row(ctx, j)
			if err != nil {
				return err
			}
			o, err := rootOperation(row)
			if err != nil {
				return remote.Errorf(remote.Terminal, "the stored root certificate cannot be used")
			}
			_, err = t.call(ctx, j, o)
			return err
		},
		Reconcile: func(ctx context.Context, j engine.Job) (bool, error) {
			row, err := t.row(ctx, j)
			if err != nil {
				return false, err
			}
			seen, err := t.call(ctx, j, Operation{Kind: ReadRoot, Root: &RootTrust{Fingerprint: row.Fingerprint}})
			if err != nil {
				return false, err
			}
			h, err := GetHost(ctx, t.c.DB.SQL(), j.SubjectID)
			if err == nil && h.Linux != nil {
				return rootProven(rootAction(row.Wanted), seen), nil
			}
			return err == nil && rootDone(rootAction(row.Wanted), seen), err
		},
	}}
}

func (t trustRoots) call(ctx context.Context, j engine.Job, o Operation) (RootResult, error) {
	var out RootResult
	var offered int64
	if err := t.c.DB.SQL().QueryRowContext(ctx, `SELECT COALESCE(MIN(offered_ms),0) FROM worker_operations WHERE job_id=? AND state='offered'`, j.ID).Scan(&offered); err != nil {
		return out, err
	}
	if offered != 0 && t.c.Clock.Now().Sub(store.T(offered)) >= trustRootWait {
		return out, parkTrust(cause.TrustNoAnswer, j.SubjectID)
	}
	raw, err := t.c.Call(ctx, j.Params["connection"], o)
	var wait *engine.Wait
	if errors.As(err, &wait) {
		// The report wakes the job, see recordRoot. This only notices a lost
		// lease, and hundreds of computers can be away for days.
		wait.After = 10 * time.Second
		if h, err := GetHost(ctx, t.c.DB.SQL(), j.SubjectID); err == nil && t.c.silent(h) {
			wait.After = 2 * time.Minute
		}
	}
	if err == nil {
		err = json.Unmarshal(raw, &out)
	}
	return out, err
}

func (t trustRoots) Gate(ctx context.Context, j engine.Job, _ string) error {
	h, err := get(ctx, t.c.DB.SQL(), j.SubjectID)
	if errors.Is(err, store.ErrNotFound) {
		return parkTrust(cause.HostRevoked, j.SubjectID)
	}
	if err != nil {
		return err
	}
	if err := h.deliveryStatus(t.c.Clock.Now()); err != nil {
		return err
	}
	row, err := t.row(ctx, j)
	if err != nil {
		return err
	}
	o, err := rootOperation(row)
	if err == nil {
		err = t.c.authorizeRoot(ctx, t.c.DB.SQL(), j, h, o)
	}
	if errors.Is(err, ErrInvalid) {
		return remote.Errorf(remote.Terminal, "the computer or its root no longer matches this job")
	}
	return err
}

func (t trustRoots) Rejected(context.Context, engine.Job, string, *remote.Error) error { return nil }
func (t trustRoots) Retrying(context.Context, *sql.Tx, engine.Job) ([]string, error)   { return nil, nil }

func (t trustRoots) Finished(ctx context.Context, j engine.Job, _ string, err error) error {
	return t.c.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err == nil {
			return t.c.SettleRootAlert(ctx, tx, j.SubjectID, j.ID)
		}
		why := cause.Of(err)
		message := "A root certificate could not be added to the trusted roots of this computer. "
		if j.Params["action"] == approval.ActionUntrustRoot {
			message = "A root certificate could not be removed from the trusted roots of this computer. "
		}
		return t.c.Audit.RaiseAlertWithEvidence(ctx, tx, inspectionSubject, j.SubjectID, TrustRootsCondition, message+cause.Sentence(why, false),
			map[string]any{"job": j.ID, "root": j.Params["root"], "cause": why.Code})
	})
}
