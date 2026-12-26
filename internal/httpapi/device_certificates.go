package httpapi

import (
	"cmp"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The state of the certificate of a device. Each has exactly one, so the counts
// add up. In order means issued and valid: nobody sees where a device uses it.
const (
	deviceInOrder = "in_order"
	deviceEnding  = "ending"  // ends soon, and no renewal came
	deviceEnded   = "ended"   // ended, and no renewal came
	deviceWaiting = "waiting" // something needs a person before the next renewal
	deviceRevoked = "revoked" // and nobody has to do anything about it
)

var deviceStates = []string{deviceInOrder, deviceEnding, deviceEnded, deviceWaiting, deviceRevoked}

// The caller learns that something uses the certificate, not what.
const keptInUse = "in_use"

// category puts the answer of the one rule on a view, see store.Categories.
func (v *certificateView) category(all map[string]store.Enrolled, limited bool) {
	v.Category = store.CategoryOf(all, v.ID)
	e, ok := all[v.ID]
	if !ok {
		return
	}
	v.CategoryReason, v.EnrollmentProtocol, v.IntuneReport = e.Reason, e.Protocol, e.Report
	if !limited {
		v.EnrollmentProfile = &nameRef{ID: e.ProfileID, Name: e.ProfileName}
	} else if slices.Contains([]string{store.KeptOnSystem, store.KeptConsole, store.KeptWatched}, e.Reason) && len(v.Systems) == 0 {
		v.CategoryReason = keptInUse
	}
}

// enrolledBy is what devices are grouped by, as a filter of their list: the
// profile, or the protocol for a reader who may not learn which profile it is.
// SCEPProfileID stays set for that reader, so nothing here may use it.
func (v certificateView) enrolledBy() (filter, value string) {
	if v.EnrollmentProfile != nil {
		return "profile", v.EnrollmentProfile.ID
	}
	return "protocol", v.EnrollmentProtocol
}

// deviceState says how the certificate of a device is, and for one that is not
// in order what the reason is, in the word of its alert.
func (f *fleet) deviceState(v certificateView) (state, reason string) {
	if v.Archived {
		return "", ""
	}
	newest := f.newest(v.ID)
	ended := newest.number > 0 && !f.now.Before(newest.notAfter)
	about := f.deviceAlerts()[v.ID]
	switch {
	case about.other != "":
		return deviceWaiting, about.other
	case f.revoked[newest.fingerprint]:
		return deviceRevoked, ""
	case ended:
		return deviceEnded, about.expiry
	case about.expiry != "":
		return deviceEnding, about.expiry
	}
	switch needs := f.needs(v); {
	case len(needs) == 0:
		return deviceInOrder, ""
	case needs[0].code == "by_client":
		return deviceEnding, ""
	default:
		return deviceWaiting, needs[0].code
	}
}

// deviceAlert is what the open alerts and stopped jobs of one certificate say:
// why its renewal did not come, and whatever else is wrong with it.
type deviceAlert struct{ expiry, other string }

// deviceAlerts leaves out what is wrong with a CA or a profile. That has a row
// of its own, and the certificates that it issued are valid all the same.
func (f *fleet) deviceAlerts() map[string]deviceAlert {
	if f.alertsOf != nil {
		return f.alertsOf
	}
	f.alertsOf = map[string]deviceAlert{}
	for _, row := range f.incidents {
		for _, m := range row.members {
			if m.certificate == "" {
				continue
			}
			about := f.alertsOf[m.certificate]
			if m.kind == lifecycle.ConditionExpiring {
				about.expiry = "ends"
				if m.alert != nil {
					if why, _ := m.alert.RenewalEvidence["deviceRenewal"].(string); why != "" {
						about.expiry = why
					}
				}
			} else if about.other == "" || m.kind < about.other {
				about.other = m.kind
			}
			f.alertsOf[m.certificate] = about
		}
	}
	return f.alertsOf
}

// deviceRow is a row of the list of clients and devices. The certificate has
// the same fields on its page, and these are few because the rows are many.
type deviceRow struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Names       []string `json:"names"`
	Environment string   `json:"environment"`
	CAProfile   string   `json:"caProfile"`
	Serial      string   `json:"serial,omitempty"`
	OwnerTeam   string   `json:"ownerTeamName,omitempty"`
	Profile     *nameRef `json:"enrollmentProfile,omitempty"`
	Protocol    string   `json:"enrollmentProtocol"`
	IssuedAt    *string  `json:"issuedAt"`
	NotAfter    *string  `json:"notAfter"`
	State       string   `json:"deviceState,omitempty"` // none for an archived one
	Reason      string   `json:"deviceReason,omitempty"`
	Intune      string   `json:"intuneReport,omitempty"`
	Archived    bool     `json:"archived,omitempty"`
	Removable   *string  `json:"removableAfter,omitempty"`
}

func deviceRowOf(v certificateView) deviceRow {
	return deviceRow{ID: v.ID, Name: v.Name, Names: v.Names, Environment: v.Environment, CAProfile: v.CAProfile, Serial: v.Serial, OwnerTeam: v.OwnerTeamName,
		Profile: v.EnrollmentProfile, Protocol: v.EnrollmentProtocol, IssuedAt: v.IssuedAt, NotAfter: v.NotAfter, State: v.DeviceState, Reason: v.DeviceReason,
		Intune: v.IntuneReport, Archived: v.Archived, Removable: v.RemovableAfter}
}

// listCounts are of everything the caller may see without the archived
// ones, whatever part of it the answer lists.
type listCounts struct {
	Total        int            `json:"total"`
	Services     int            `json:"services"`
	Devices      int            `json:"devices"`
	DeviceStates map[string]int `json:"deviceStates"`
	// DevicesIssued is how many of the devices got their certificate in the
	// last seven days, for the first time or again.
	DevicesIssued int `json:"devicesIssued"`
	// DeviceProfiles are the devices by profile, the largest first.
	DeviceProfiles []*deviceProfile `json:"deviceProfiles"`
}

type deviceProfile struct {
	Profile  *nameRef       `json:"profile,omitempty"`
	Protocol string         `json:"protocol"`
	Devices  int            `json:"devices"`
	States   map[string]int `json:"states"`
	Issued   int            `json:"issued"`  // in the last seven days
	Renewed  int            `json:"renewed"` // of the issued ones, those that had a certificate before
}

func noStates() map[string]int {
	out := map[string]int{}
	for _, state := range deviceStates {
		out[state] = 0
	}
	return out
}

// deviceWords says how the certificates are, without the states that none has.
func deviceWords(states map[string]int) string {
	var out []string
	for i, words := range []string{"in order", "end soon without a renewal", "ended without a renewal", "wait for somebody", "revoked"} {
		if n := states[deviceStates[i]]; n > 0 || i == 0 {
			out = append(out, fmt.Sprintf("%d %s", n, words))
		}
	}
	return strings.Join(out, ", ")
}

func countCertificates(all []certificateView, now time.Time) listCounts {
	out, profiles := listCounts{DeviceStates: noStates(), DeviceProfiles: []*deviceProfile{}}, map[string]*deviceProfile{}
	for _, v := range all {
		switch {
		case v.Archived:
			continue
		case v.Category == store.Devices:
			out.Total++
			out.Devices++
			out.DeviceStates[v.DeviceState]++
			_, key := v.enrolledBy()
			of := profiles[key]
			if of == nil {
				of = &deviceProfile{Profile: v.EnrollmentProfile, Protocol: v.EnrollmentProtocol, States: noStates()}
				profiles[key], out.DeviceProfiles = of, append(out.DeviceProfiles, of)
			}
			of.Devices++
			of.States[v.DeviceState]++
			if v.IssuedAt == nil {
				continue
			}
			if issued, err := time.Parse(time.RFC3339, *v.IssuedAt); err == nil && !issued.Before(now.AddDate(0, 0, -7)) {
				out.DevicesIssued++
				of.Issued++
				if v.CurrentVersion > 1 {
					of.Renewed++
				}
			}
		default:
			out.Total++
			out.Services++
		}
	}
	slices.SortStableFunc(out.DeviceProfiles, func(a, b *deviceProfile) int {
		return cmp.Or(b.Devices-a.Devices, strings.Compare(a.name(), b.name()))
	})
	return out
}

// name is the profile, or the protocol for a reader who may not see profiles.
func (p *deviceProfile) name() string {
	if p.Profile == nil {
		return strings.ToUpper(p.Protocol)
	}
	return p.Profile.Name
}

// joinDevices makes one row of the rows about devices of one profile with the
// same reason. A thousand of them would hide everything else that needs
// somebody. The row leads to the list with exactly these certificates. Systems
// and single certificates keep reading f.incidents, where each has its own.
func (f *fleet) joinDevices(rows []*incidentView, certificates []certificateView) []*incidentView {
	devices := map[string]certificateView{}
	for _, v := range certificates {
		if v.Category == store.Devices {
			devices[v.ID] = v
		}
	}
	type group struct {
		v     certificateView
		parts []*incidentView
	}
	groups, order := map[string]*group{}, []string{}
	for _, row := range rows {
		for _, c := range row.Certificates {
			if _, ok := devices[c.ID]; ok {
				row.Devices++
			}
		}
		if len(row.Certificates) != 1 || row.Devices != 1 || row.Hidden {
			continue
		}
		v := devices[row.Certificates[0].ID]
		_, by := v.enrolledBy()
		key := strings.Join([]string{by, v.DeviceState, v.DeviceReason}, ":")
		if groups[key] == nil {
			groups[key], order = &group{v: v}, append(order, key)
		}
		groups[key].parts = append(groups[key].parts, row)
	}
	gone := map[*incidentView]bool{}
	for _, key := range order {
		g := groups[key]
		row := deviceIncident(key, g.v, g.parts)
		if len(row.Certificates) < 2 {
			continue
		}
		for _, part := range g.parts {
			gone[part] = true
		}
		rows = append(rows, row)
	}
	return slices.DeleteFunc(rows, func(row *incidentView) bool { return gone[row] })
}

func deviceIncident(key string, v certificateView, parts []*incidentView) *incidentView {
	// Another alert of the same certificate may be among them. The words are
	// those of the reason that all of them share.
	shown := parts[max(0, slices.IndexFunc(parts, func(p *incidentView) bool {
		return (p.shown.kind == lifecycle.ConditionExpiring) == (v.DeviceState == deviceEnding || v.DeviceState == deviceEnded)
	}))]
	row := *shown
	row.ID, row.members, row.Certificates, row.Alerts, row.Jobs = "devices:"+key, nil, nil, []incidentAlert{}, []incidentJob{}
	known := map[string]bool{}
	for _, p := range parts {
		row.members, row.Alerts, row.Jobs = append(row.members, p.members...), append(row.Alerts, p.Alerts...), append(row.Jobs, p.Jobs...)
		row.Failed, row.Urgent = row.Failed || p.Failed, row.Urgent || p.Urgent
		if p.Level == levelRed {
			row.Level = levelRed
		}
		if p.Since != nil && (row.Since == nil || byEnd(p.Since, row.Since) < 0) {
			row.Since = p.Since
		}
		if c := p.Certificates[0]; !known[c.ID] {
			known[c.ID] = true
			row.Certificates = append(row.Certificates, c)
		}
	}
	slices.SortStableFunc(row.Certificates, func(a, b incidentCertificate) int {
		return cmp.Or(byEnd(a.EndsAt, b.EndsAt), strings.Compare(a.Name, b.Name))
	})
	row.Devices, row.FirstEnd = len(row.Certificates), row.Certificates[0].EndsAt
	// The next attempt and the place of one of them say nothing about the others.
	row.NextAttemptAt, row.NextAttemptOf, row.Systems = nil, nil, []nameRef{}
	row.Object = incidentObject{Type: "scep_profile"}
	of := ""
	if v.EnrollmentProfile != nil {
		row.Object.ID, row.Object.Name, of = v.EnrollmentProfile.ID, v.EnrollmentProfile.Name, " of "+v.EnrollmentProfile.Name
	}
	switch v.DeviceState {
	case deviceEnded:
		row.Title = fmt.Sprintf("%d device certificates%s ended without a renewal", row.Devices, of)
	case deviceEnding:
		row.Title = fmt.Sprintf("%d device certificates%s end soon without a renewal", row.Devices, of)
	default:
		title := shown.Title
		for _, name := range []string{shown.Object.Name + " ", shown.Object.Name + ": "} {
			title = strings.TrimPrefix(title, name)
		}
		row.Title = fmt.Sprintf("%d device certificates%s: %s", row.Devices, of, title)
	}
	filter, value := v.enrolledBy()
	row.Page = "certificates?" + url.Values{"list": {string(store.Devices)}, filter: {value}, "state": {v.DeviceState}, "reason": {v.DeviceReason}}.Encode()
	row.PageName = "certificates"
	if row.Cause != nil {
		// The evidence is that of one certificate.
		row.Cause = &causeView{Code: cmp.Or(row.Cause.Code, cause.Expiring), Summary: row.Cause.Summary, Severity: row.Cause.Severity, Evidence: map[string]any{}}
	}
	return &row
}
