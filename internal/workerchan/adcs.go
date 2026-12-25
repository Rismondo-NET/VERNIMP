package workerchan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	SubmitCSR       = "submit_csr"
	RetrieveRequest = "retrieve_request"
)

type EnrollmentOperation struct {
	CAConfig  string `json:"ca_config"`
	Template  string `json:"template"`
	Intent    string `json:"intent"`
	RequestID int32  `json:"request_id,omitempty"`
	CSR       []byte `json:"csr,omitempty"`
	Poll      int    `json:"poll,omitempty"`
	Resubmit  bool   `json:"resubmit,omitempty"`
	// The entries of the profile that allow the requested names. They are only
	// part of a lease, never of the journaled operation.
	AllowedNames    []string `json:"allowed_names,omitempty"`
	AllowedSuffixes []string `json:"allowed_suffixes,omitempty"`
	// Device marks the request of a SCEP or EST device in the journal. A lease
	// has Devices instead: what the profile allows this request to contain.
	Device  bool                   `json:"device,omitempty"`
	Devices *approval.DeviceLimits `json:"devices,omitempty"`
}

type EnrollmentResult struct {
	State       string   `json:"state"`
	RequestID   int32    `json:"request_id,omitempty"`
	Disposition string   `json:"disposition,omitempty"`
	Leaf        []byte   `json:"leaf,omitempty"`
	Chain       [][]byte `json:"chain,omitempty"`
}

var caHost = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$`)
var templateName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

func ValidEnrollmentPair(config, template string) bool {
	host, ca, ok := strings.Cut(config, "\\")
	return ok && caHost.MatchString(host) && len(ca) > 0 && len(ca) <= 256 &&
		strings.TrimSpace(ca) == ca && !strings.Contains(ca, "\\") &&
		!strings.ContainsFunc(ca, unicode.IsControl) && templateName.MatchString(template)
}

func (o Operation) enrollmentValid() bool {
	e := o.Enrollment
	if e == nil || e.Devices != nil || len(e.AllowedNames)+len(e.AllowedSuffixes) != 0 || !ValidEnrollmentPair(e.CAConfig, e.Template) || !validID(e.Intent) ||
		o.Fingerprint != "" || o.Binding != nil || len(o.Bindings) != 0 || o.Previous != nil || o.Current != "" {
		return false
	}
	switch o.Kind {
	case SubmitCSR:
		return len(e.CSR) > 0 && len(e.CSR) <= 32<<10 && e.RequestID == 0 && e.Poll >= 0 && (!e.Resubmit || (e.Poll > 0 && !e.Device))
	case RetrieveRequest:
		return len(e.CSR) == 0 && e.RequestID >= 0 && e.Poll > 0 && !e.Resubmit && !e.Device
	}
	return false
}

// ForeignKeyIdentifier says why VERNIMP and the agent withhold a certificate
// with the key identifier of another key.
const ForeignKeyIdentifier = "AD CS returned a subject key identifier that does not belong to the key. Active Directory can map it to another account. Install the update KB5055523 on the CA"

func (r EnrollmentResult) valid(o EnrollmentOperation) bool {
	if r.RequestID < 0 || len(r.Disposition) > 2048 || strings.ContainsFunc(r.Disposition, unicode.IsControl) ||
		(o.RequestID > 0 && r.RequestID != o.RequestID) {
		return false
	}
	if r.State != "issued" {
		if len(r.Leaf) != 0 || len(r.Chain) != 0 {
			return false
		}
		switch r.State {
		case "pending":
			return r.RequestID > 0 && r.Disposition == ""
		case "unknown":
			return r.Disposition == "" || r.Disposition == cause.ADCSReplyMissing || r.Disposition == cause.ADCSReceiptUnavailable
		case "not_submitted":
			return len(o.CSR) > 0 && r.RequestID == 0 && (r.Disposition == cause.ADCSRPCNotDispatched || r.Disposition == cause.ADCSLeaseNotUsed)
		case "parked":
			return r.Disposition == cause.ADCSCAError || r.Disposition == cause.ADCSIssuedOutOfBand || r.Disposition == cause.ADCSRevoked ||
				r.Disposition == cause.ADCSInvalidCertificate && r.RequestID > 0
		case "denied":
			return r.Disposition != ""
		case "refused":
			return r.Disposition == "adcs_pair_not_allowed" || r.Disposition == "adcs_client_unavailable" || r.Disposition == cause.ADCSAgentNamePolicy || r.Disposition == cause.ADCSAgentDeviceLimits || r.Disposition == cause.ADCSPermissionOff ||
				r.Disposition == "worker_read_only" || r.Disposition == "worker_logging_policy"
		}
		return false
	}
	if r.RequestID == 0 || r.Disposition != "" || len(r.Leaf) == 0 || len(r.Leaf) > 32<<10 || len(r.Chain) > 8 {
		return false
	}
	for _, der := range r.Chain {
		if len(der) == 0 || len(der) > 12<<10 {
			return false
		}
	}
	return true
}

// authorizeEnrollment binds the operation to the running job's durable
// intent, current host, CA and template. It runs both at offer and lease.
func (c *Channel) authorizeEnrollment(ctx context.Context, tx *sql.Tx, j engine.Job, h identity, o Operation) error {
	if c.Approvals == nil || j.Kind != "issue" || j.SubjectType != "certificate" ||
		j.Params["issue_source"] != store.CASourceADCS || j.ID != o.Enrollment.Intent || h.Mode != ModeDeliver {
		return ErrConflict
	}
	crt, err := store.CertificateForJob(ctx, tx, j.SubjectID, j.ID)
	if err != nil {
		return err
	}
	ca, err := store.CAForWork(ctx, tx, crt.CAProfileID)
	var retired *store.RetiredError
	if errors.As(err, &retired) {
		return ErrConflict
	} else if err != nil {
		return err
	}
	p, err := store.GetADCSProfile(ctx, tx, ca.ID)
	if err != nil {
		return err
	}
	e := o.Enrollment
	if device := approval.IsDeviceOrder(j); device {
		p.Template = j.Params[approval.SCEPTemplateParam]
		if e.Resubmit || (o.Kind == SubmitCSR && !e.Device) {
			return ErrConflict
		}
	} else if e.Device {
		return ErrConflict
	}
	if h.BindingPlatform() != "windows" || ca.Source != store.CASourceADCS || !slices.Contains(p.HostIDs, h.ID) || p.CAConfig != e.CAConfig || p.Template != e.Template ||
		(ca.Environment != store.EnvProduction && ca.Environment != h.Environment) {
		return ErrConflict
	}
	var state string
	var requestID int32
	var poll int
	var csr []byte
	var recoveryApproval, host string
	err = tx.QueryRowContext(ctx, `SELECT state,request_id,poll,csr_der,resubmit_approval_id,COALESCE(host_id,'') FROM adcs_requests WHERE job_id=? AND ca_profile_id=?`,
		j.ID, ca.ID).Scan(&state, &requestID, &poll, &csr, &recoveryApproval, &host)
	if err != nil {
		return err
	}
	// The request belongs to one agent. No other may submit or read it back.
	if host != h.ID {
		return ErrConflict
	}
	switch o.Kind {
	case SubmitCSR:
		if state != "submitting" || poll != e.Poll || e.Resubmit != (recoveryApproval != "") || !bytes.Equal(csr, e.CSR) {
			return ErrConflict
		}
		if e.Resubmit {
			scope := approval.ADCSResubmitScope(j.ID, crt.ID, ca.ID, h.ID)
			resubmit := j
			resubmit.ApprovalID, resubmit.Params = recoveryApproval, map[string]string{"action": scope.Action}
			if _, err := c.Approvals.Check(ctx, tx, resubmit, scope); err != nil {
				return err
			}
		}
	case RetrieveRequest:
		if (state != "pending" && state != "unknown" && state != "parked") || requestID != e.RequestID || poll != e.Poll {
			return ErrConflict
		}
	default:
		return ErrConflict
	}
	grant, err := c.Approvals.Check(ctx, tx, j, approval.Scope{Certificate: crt.ID, CAProfile: ca.ID, WorkerHost: h.ID})
	if err != nil || o.Kind != SubmitCSR || o.Enrollment.Resubmit {
		return err
	}
	// The approval has to name this agent, not just one of the CA's agents.
	approved, err := c.Approvals.ApprovedAgents(ctx, tx, grant, ca.ID, []string{h.ID})
	if err == nil && len(approved) == 0 {
		return ErrConflict
	}
	return err
}

// Enroll uses a stable call key for submission across crashes and job retries.
// Each read-back poll has its own key. A lost submit lease can only be read
// back, even if the original worker has no receipt to identify the request.
func (c *Channel) Enroll(ctx context.Context, hostID string, o Operation) (EnrollmentResult, error) {
	var result EnrollmentResult
	call, ok := engine.NextExternalCall(ctx)
	if !ok || o.Validate() != nil || o.Enrollment == nil || call.JobID != o.Enrollment.Intent {
		return result, remote.Errorf(remote.Terminal, "invalid journaled enrollment operation")
	}
	key := enrollmentKey(call.JobID, o.Enrollment.Poll)
	var r record
	raw, _ := json.Marshal(o)
	err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := ready(ctx, tx); err != nil {
			return err
		}
		h, err := scanIdentity(tx.QueryRowContext(ctx, `SELECT `+hostCols+` FROM worker_hosts WHERE id=?`, hostID))
		if err != nil {
			return err
		}
		if err := c.expire(ctx, tx); err != nil {
			return err
		}
		r, err = scanOp(tx.QueryRowContext(ctx, `SELECT `+opCols+` FROM worker_operations WHERE call_key=?`, key))
		if err == nil {
			if r.host != h.ID || r.raw != string(raw) {
				return ErrConflict
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err := h.deliveryStatus(c.Clock.Now()); err != nil {
			return err
		}
		if err := h.requireDelivery(); err != nil {
			return err
		}
		if o.Enrollment.Device && !h.supportsDeviceRequest(o.Enrollment.CSR) {
			return cause.With(&engine.Wait{After: 5 * time.Minute, Free: true, Reason: "The Windows agent is too old to submit requests of devices. Update it."}, cause.ADCSAgentUpdate, nil)
		}
		j, err := engine.JobIn(ctx, tx, call.JobID)
		if err != nil || j.State != engine.JobRunning {
			return errors.Join(ErrConflict, err)
		}
		if err := c.authorizeEnrollment(ctx, tx, j, h, o); err != nil {
			return err
		}
		r.id = store.NewID("wop")
		r.offered = store.Ms(c.Clock.Now())
		_, err = tx.ExecContext(ctx, `INSERT INTO worker_operations(id,call_key,host_id,job_id,state,operation,offered_ms)
			VALUES(?,?,?,?,'offered',?,?)`, r.id, key, h.ID, j.ID, string(raw), r.offered)
		if err != nil {
			return err
		}
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "worker.operation_offered", ObjectType: "worker_host", ObjectID: h.ID,
			Detail: map[string]any{"operation": r.id, "kind": o.Kind, "job": j.ID}})
	})
	var parked *engine.Parked
	var wait *engine.Wait
	switch {
	case errors.As(err, &wait):
		return result, err
	case errors.As(err, &parked):
		return result, parked
	case errors.Is(err, ErrConflict), errors.Is(err, ErrAuth), errors.Is(err, sql.ErrNoRows):
		return result, remote.Errorf(remote.Retryable, "the assigned enrollment operation is unavailable")
	case err != nil:
		return result, remote.Errorf(remote.Retryable, "the enrollment operation could not be journaled")
	}
	switch r.state {
	case "reported":
		if r.status == "ok" && json.Unmarshal([]byte(r.result), &result) == nil {
			return result, nil
		}
		fallthrough
	case "unknown":
		// Only invalidation on the live database can prove an offer was never leased.
		// A restored snapshot may predate the lease and still have an empty token.
		return result, remote.Errorf(remote.Unknown, "the enrollment lease ended without a usable result")
	default:
		return result, &engine.Wait{After: enrollmentWait(r, c.Clock.Now()), Free: true, Reason: "waiting for the Windows enrollment agent"}
	}
}

func enrollmentWait(r record, now time.Time) time.Duration {
	// The offer time persists across restarts. Let an active agent answer
	// promptly, then decrease the frequency of checks for an offline agent.
	age := now.Sub(store.T(r.offered))
	base := min(24*time.Second, 2*time.Second<<max(0, min(4, int(age/(8*time.Second)))))
	sum := sha256.Sum256([]byte(r.id))
	return base + time.Duration(binary.BigEndian.Uint32(sum[:4]))%(base/4)
}
