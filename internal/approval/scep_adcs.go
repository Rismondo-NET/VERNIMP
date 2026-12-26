package approval

import (
	"context"
	"errors"
	"slices"
	"strings"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ADCSTemplateType is the object that names an AD CS CA and one of its
// templates: the CA configuration, a backslash and the template.
const ADCSTemplateType = "adcs_template"

// RestoreCheckpoint is the last restore that the audit log knows of.
const RestoreCheckpoint = `(SELECT COALESCE(MAX(seq),0) FROM audit_log WHERE action='backup.restored')`

// SCEPTemplateParam is the template an order of a device was placed for.
const SCEPTemplateParam = "scep_template"

// ADCSEnrollment is what a SCEP or EST profile enrolls with at an AD CS CA. The
// zero value belongs to every other CA. A grant names all of it. It covers
// nothing any more once the CA configuration or the template changes, or none
// of its agents is left. An agent added later needs a new grant.
type ADCSEnrollment struct {
	CAConfig, Template string
	Agents             []string
}

// ProfileEnrollment reads the CA configuration and the agents of the CA profile.
// The template is the one of the SCEP or EST profile.
func ProfileEnrollment(ctx context.Context, q store.Querier, ca, template string) (ADCSEnrollment, error) {
	p, err := store.GetADCSProfile(ctx, q, ca)
	return ADCSEnrollment{CAConfig: p.CAConfig, Template: template, Agents: p.HostIDs}, err
}

func (e ADCSEnrollment) refs() []Ref {
	if e.CAConfig == "" {
		return nil
	}
	out := []Ref{{Type: ADCSTemplateType, ID: e.CAConfig + `\` + e.Template}}
	for _, id := range e.Agents {
		out = append(out, Ref{Type: workerHostType, ID: id})
	}
	return out
}

func validADCSTemplate(id string) bool {
	parts := strings.Split(id, `\`)
	return len(id) <= 640 && len(parts) == 3 && !slices.Contains(parts, "") && !strings.ContainsFunc(id, unicode.IsControl)
}

func namesSCEPProfile(objects []Ref) bool {
	count := map[string]int{}
	for _, o := range withoutEnrollmentDays(objects) {
		count[o.Type]++
	}
	named := count["scep_profile"] == 1 && count[SCEPSettingsType] == 1
	delete(count, "scep_profile")
	delete(count, SCEPSettingsType)
	if len(count) == 0 {
		return named
	}
	return named && len(count) == 2 && count[ADCSTemplateType] == 1 && count[workerHostType] > 0
}

// IsDeviceOrder says whether the job gets a certificate for a device from an
// AD CS CA.
func IsDeviceOrder(job engine.Job) bool {
	return job.Params[SCEPProfileParam] != "" && job.Params["issue_source"] == store.CASourceADCS
}

// DeviceOrder is the present grant of the profile, what it has to cover and
// what the agent may send for this request.
type DeviceOrder struct {
	Grant  string
	Scope  Scope
	Limits DeviceLimits
}

// DeviceLimits are the entries of a profile that allow one request. The agent
// checks the request against them and against its own limits of the same form.
type DeviceLimits struct {
	Usages       []string `json:"usages,omitempty"`
	CommonNames  []string `json:"common_names,omitempty"`
	DNSNames     []string `json:"dns_names,omitempty"`
	DNSSuffixes  []string `json:"dns_suffixes,omitempty"`
	IPRanges     []string `json:"ip_ranges,omitempty"`
	EmailDomains []string `json:"email_domains,omitempty"`
	UPNSuffixes  []string `json:"upn_suffixes,omitempty"`
	URIPrefixes  []string `json:"uri_prefixes,omitempty"`
	Subject      []string `json:"subject,omitempty"` // FIELD=value
}

// coversEnrollment says whether the grant names this CA configuration, this
// template and at least one of the present agents.
func (a Approval) coversEnrollment(sc Scope) bool {
	agents := sc.Enrollment.Agents
	sc.Enrollment.Agents = nil
	named := slices.DeleteFunc(slices.Clone(a.Objects), func(o Ref) bool { return o.Type == workerHostType })
	return slices.Equal(named, sc.Named()) &&
		(len(agents) == 0 || slices.ContainsFunc(agents, func(host string) bool { return a.coversAgent("", host) }))
}

// DeviceRequestSent says whether the CA may have the request of a job: an agent
// took it and did not prove that nothing was sent. An agent refuses before it
// calls the CA, and never once it has a receipt.
//
// After a restore a request that was still to be submitted counts as sent: the
// original server may have done so after the backup.
func DeviceRequestSent(ctx context.Context, q store.Querier, job string) (bool, error) {
	var sent bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM adcs_requests WHERE job_id=?1 AND state IN ('unknown','pending','parked'))
		OR EXISTS(SELECT 1 FROM adcs_requests WHERE job_id=?1 AND state='submitting' AND restore_audit_seq<>`+RestoreCheckpoint+`)
		OR EXISTS(SELECT 1 FROM worker_operations WHERE job_id=?1 AND (state='unknown' OR (lease<>'' AND NOT (state='reported' AND reported_status='ok'
			AND CASE WHEN json_valid(result) THEN json_extract(result,'$.state') IN ('not_submitted','refused') ELSE 0 END))))`, job).Scan(&sent)
	return sent, err
}

// checkDeviceOrder is checkSCEPOrder for AD CS. It runs in every environment,
// before each submission: the profile must still allow the request and its
// template. Once the CA may have the request, only its result is
// left to read. That submits nothing, and leaving it unread would hide a
// certificate that exists.
func (s *Service) checkDeviceOrder(ctx context.Context, q store.Querier, job engine.Job, sc Scope, production bool) (string, error) {
	if sc.Action != ActionIssue || sc.Certificate == "" || s.DeviceOrder == nil {
		return "", ErrUnavailable
	}
	if sent, err := DeviceRequestSent(ctx, q, job.ID); err != nil {
		return "", err
	} else if sent {
		return job.ApprovalID, nil
	}
	order, err := s.DeviceOrder(ctx, q, job)
	if err != nil {
		return "", err
	}
	// The agent of each submission is checked against the grant when the request
	// is routed and again when it is leased, as with every AD CS request.
	if order.Scope.CAProfile != sc.CAProfile {
		return "", ErrUnavailable
	}
	if !production {
		return "", nil
	}
	err = s.CheckSCEPEnrollment(ctx, q, order.Grant, order.Scope)
	if errors.Is(err, store.ErrNotFound) {
		err = ErrUnavailable
	}
	return order.Grant, err
}
