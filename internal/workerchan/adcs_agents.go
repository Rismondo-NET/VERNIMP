package workerchan

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// What an agent reports about its local permission for certificate requests.
// It can only narrow what the server offers; the agent decides on its own.
const (
	ADCSPermissionOff     = "off"     // never enabled on the computer
	ADCSPermissionOn      = "on"      // enabled by a local administrator
	ADCSPermissionFile    = "file"    // limited by adcs-operations.json
	ADCSPermissionInvalid = "invalid" // adcs-operations.json cannot be used
)

// ADCSPermissionHeader carries the report. An agent that sends it also accepts
// the allowed names of an enrollment and can read the directory.
const ADCSPermissionHeader = "Vernimp-Adcs-Permission"

// Label is the name of the host as the console shows it.
func (h Host) Label() string {
	if h.DisplayName != "" {
		return h.DisplayName
	}
	return h.Hostname
}

func validADCSPermission(v string) bool {
	return slices.Contains([]string{"", ADCSPermissionOff, ADCSPermissionOn, ADCSPermissionFile, ADCSPermissionInvalid}, v)
}

func enrollmentKey(jobID string, poll int) string { return fmt.Sprintf("adcs/%s/%d", jobID, poll) }

// EnrollmentBlock says why an agent cannot take a new certificate request for a
// CA of this environment, as a cause code. It is empty when the agent can.
func (c *Channel) EnrollmentBlock(ctx context.Context, q store.Querier, hostID, environment string) (string, error) {
	h, err := get(ctx, q, hostID)
	if errors.Is(err, store.ErrNotFound) {
		return cause.HostRevoked, nil
	}
	if err != nil {
		return "", err
	}
	return c.enrollmentBlock(h.Host, environment), nil
}

// DeviceEnrollmentBlock says why an agent cannot take this request of a SCEP or
// EST device, although it can take others.
func (c *Channel) DeviceEnrollmentBlock(ctx context.Context, q store.Querier, hostID string, csr []byte) (string, error) {
	h, err := GetHost(ctx, q, hostID)
	if err != nil || h.supportsDeviceRequest(csr) {
		return "", err
	}
	return cause.ADCSAgentUpdate, nil
}

func (c *Channel) enrollmentBlock(h Host, environment string) string {
	switch now := c.Clock.Now(); {
	case h.State == "suspended":
		return cause.HostSuspended
	case h.State != "active" || h.ConnectionID == "":
		return cause.HostRevoked
	case !now.Before(h.NotAfter):
		return cause.HostIdentityExpired
	case h.BindingPlatform() != "windows":
		return cause.ADCSAgentPlatform
	case environment != store.EnvProduction && h.Environment != environment:
		return cause.ADCSAgentEnvironment
	case h.Mode != ModeDeliver:
		return cause.HostInspectOnly
	case !c.addressAllowed(h):
		return cause.ADCSAgentAddress
	case h.ADCSPermission == ADCSPermissionOff:
		return cause.ADCSPermissionOff
	case h.ADCSPermission == ADCSPermissionInvalid:
		return cause.ADCSPermissionFile
	case c.silent(h):
		return cause.ADCSAgentOffline
	}
	return ""
}

// EnrollmentOffer describes the offer of one poll of a request.
type EnrollmentOffer struct {
	Exists bool
	// Open means that no agent has leased the offer yet.
	Open    bool
	Offered time.Time
}

// EnrollmentOffer reads whether this poll of a request was offered to an
// agent. Until then the request may go to any agent.
func (c *Channel) EnrollmentOffer(ctx context.Context, q store.Querier, jobID string, poll int) (EnrollmentOffer, error) {
	var ms int64
	out := EnrollmentOffer{Exists: true}
	err := q.QueryRowContext(ctx, `SELECT offered_ms,state='offered' AND lease='' FROM worker_operations WHERE call_key=?`, enrollmentKey(jobID, poll)).Scan(&ms, &out.Open)
	if errors.Is(err, sql.ErrNoRows) {
		return EnrollmentOffer{}, nil
	}
	out.Offered = store.T(ms)
	return out, err
}

// EnrollmentAnswered says whether an agent reported this poll of a request. The
// answer stays until the job reads it, also after the time for the request. An
// offer that ended without a lease is no answer.
func EnrollmentAnswered(ctx context.Context, q store.Querier, jobID string, poll int) (bool, error) {
	var answered bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_operations WHERE call_key=? AND state='reported' AND lease<>'')`, enrollmentKey(jobID, poll)).Scan(&answered)
	return answered, err
}

// WithdrawEnrollment ends an offer that no agent has leased. It changes
// nothing once a lease was given out: that agent may have called the CA.
func (c *Channel) WithdrawEnrollment(ctx context.Context, tx *sql.Tx, jobID string, poll int) error {
	return c.invalidate(ctx, tx, `call_key=? AND state='offered' AND lease=''`, enrollmentKey(jobID, poll))
}

// enrollmentNames selects the entries of the profile that allow the requested
// names. The agent checks the request against them once more.
func enrollmentNames(p store.ADCSProfile, requested []string) (names, suffixes []string) {
	for _, name := range requested {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		if slices.Contains(p.AllowedNames, name) {
			names = append(names, name)
			continue
		}
		for _, suffix := range p.AllowedSuffixes {
			if strings.HasSuffix(name, "."+suffix) && !strings.HasPrefix(name, "*.") {
				suffixes = append(suffixes, suffix)
				break
			}
		}
	}
	slices.Sort(names)
	slices.Sort(suffixes)
	return slices.Compact(names), slices.Compact(suffixes)
}

// addEnrollmentNames completes a leased submission for an agent that reports
// its permission. The journal keeps the operation as it was offered.
func (c *Channel) addEnrollmentNames(ctx context.Context, q store.Querier, jobID string, o Operation) (Operation, error) {
	if o.Enrollment.Device {
		return c.addDeviceLimits(ctx, q, jobID, o)
	}
	var certificateID string
	if err := q.QueryRowContext(ctx, `SELECT subject_id FROM jobs WHERE id=?`, jobID).Scan(&certificateID); err != nil {
		return o, err
	}
	crt, err := store.CertificateForJob(ctx, q, certificateID, jobID)
	if err != nil {
		return o, err
	}
	p, err := store.GetADCSProfile(ctx, q, crt.CAProfileID)
	if err != nil {
		return o, err
	}
	csr, err := x509.ParseCertificateRequest(o.Enrollment.CSR)
	if err != nil {
		return o, ErrInvalid
	}
	e := *o.Enrollment
	e.AllowedNames, e.AllowedSuffixes = enrollmentNames(p, csr.DNSNames)
	o.Enrollment = &e
	return o, nil
}

// addDeviceLimits replaces the mark of a device request with the entries of its
// SCEP or EST profile that allow it.
func (c *Channel) addDeviceLimits(ctx context.Context, q store.Querier, jobID string, o Operation) (Operation, error) {
	if c.Approvals.DeviceOrder == nil {
		return o, ErrConflict
	}
	j, err := engine.JobIn(ctx, q, jobID)
	if err != nil {
		return o, err
	}
	order, err := c.Approvals.DeviceOrder(ctx, q, j)
	if err != nil {
		return o, err
	}
	e := *o.Enrollment
	e.Device, e.Devices = false, &order.Limits
	o.Enrollment = &e
	return o, nil
}
