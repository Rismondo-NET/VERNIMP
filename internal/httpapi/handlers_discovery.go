package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

func (s *Server) discoverySources(c *call) (int, any, error) {
	sources, networks, err := s.as(c).DiscoverySources(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(struct {
		Items []discovery.Source `json:"items"`
		lifecycle.DiscoveryNetworks
	}{sources, networks})
}

type networkEdit struct {
	revision   string
	entries    []string
	useDefault bool
}

// Neither a missing nor a null list means "block all" or "restore". Require
// exactly one choice and a revision, including exact spelling and no repeats.
func (in *networkEdit) UnmarshalJSON(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	if first, err := d.Token(); err != nil || first != json.Delim('{') {
		return errBadRequest
	}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return errBadRequest
		}
		switch key {
		case "networkRevision":
			if in.revision != "" || d.Decode(&in.revision) != nil || in.revision == "" {
				return errBadRequest
			}
		case "scanAllowlist":
			if in.entries != nil || in.useDefault || d.Decode(&in.entries) != nil || in.entries == nil {
				return errBadRequest
			}
		case "useDefault":
			if in.entries != nil || in.useDefault || d.Decode(&in.useDefault) != nil || !in.useDefault {
				return errBadRequest
			}
		default:
			return errBadRequest
		}
	}
	if in.revision == "" || in.entries == nil && !in.useDefault {
		return errBadRequest
	}
	return nil
}

func (s *Server) setDiscoveryNetworks(c *call) (int, any, error) {
	var in networkEdit
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	networks, err := s.as(c).SetDiscoveryNetworks(c.r.Context(), in.revision, in.entries, in.useDefault)
	if err != nil {
		return failed(err)
	}
	return ok(networks)
}

func (s *Server) discoveryScanJobs(c *call) (int, any, error) {
	jobs, err := s.as(c).DiscoveryScanJobs(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"items": jobs})
}

func (s *Server) createDiscoveryScan(c *call) (int, any, error) {
	return s.saveDiscoveryScan(c, "", http.StatusCreated)
}

func (s *Server) deleteDiscoveryScan(c *call) (int, any, error) {
	if err := s.as(c).DeleteDiscoveryScan(c.r.Context(), c.id()); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) updateDiscoveryScan(c *call) (int, any, error) {
	return s.saveDiscoveryScan(c, c.id(), http.StatusOK)
}

func (s *Server) saveDiscoveryScan(c *call, id string, status int) (int, any, error) {
	var in discovery.ScanInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	job, err := s.as(c).SaveDiscoveryScan(c.r.Context(), id, in)
	if err != nil {
		return failed(err)
	}
	return status, job, nil
}

func (s *Server) runDiscoveryScan(c *call) (int, any, error) {
	key, err := c.key()
	if err != nil {
		return failed(err)
	}
	job, err := s.as(c).RunDiscoveryScan(c.r.Context(), c.id(), key)
	if err != nil {
		return failed(err)
	}
	return http.StatusAccepted, viewJob(job), nil
}

type discoveryEndpointView struct {
	discovery.EndpointResult
	Cause *causeView `json:"cause"`
}

func (s *Server) discoveryScanRun(c *call) (int, any, error) {
	job, results, err := s.as(c).DiscoveryScanRun(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	items := make([]discoveryEndpointView, 0, len(results))
	counts := make(map[string]int)
	for _, result := range results {
		counts[result.Outcome]++
		var why *causeView
		if result.Cause.Code != "" {
			why = newCause(result.Cause, false, "warning")
		}
		items = append(items, discoveryEndpointView{result, why})
	}
	return ok(map[string]any{"job": viewJob(job), "items": items, "counts": counts})
}

type discoverySightingView struct {
	discovery.Sighting
	Findings []*causeView `json:"findings"`
	// IssuerName is what a choice not to be warned calls the issuer. Only in the detail.
	IssuerName string `json:"issuerName,omitempty"`
}

func discoveryFindings(in []cause.Cause) []*causeView {
	out := make([]*causeView, 0, len(in))
	for _, finding := range in {
		tone := "warning"
		if finding.Code == cause.DiscoveryExpired {
			tone = "error"
		}
		out = append(out, newCause(finding, false, tone))
	}
	return out
}

func (s *Server) discoverySummary(c *call) (int, any, error) {
	out, err := s.as(c).DiscoverySummary(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(out)
}

func (s *Server) discoverySightings(c *call) (int, any, error) {
	q := c.r.URL.Query()
	filter := discovery.SightingFilter{Finding: q.Get("finding"), Match: q.Get("match")}
	switch filter.Match {
	case "", "outside", "unmanaged", "candidate", "matched", discovery.MatchExpired:
	default:
		return failed(fmt.Errorf("%w: match must be outside, unmanaged, candidate, matched or expired", errBadRequest))
	}
	if raw := q.Get("expiresBy"); raw != "" {
		at, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return failed(fmt.Errorf("%w: expiresBy must be an RFC3339 timestamp", errBadRequest))
		}
		filter.ExpiresBy = at
	}
	for _, value := range []struct {
		name string
		into *int
		min  int
		max  int
	}{{"limit", &filter.Limit, 1, 250}, {"offset", &filter.Offset, 0, 1_000_000}} {
		if raw := q.Get(value.name); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < value.min || n > value.max {
				return failed(fmt.Errorf("%w: %s must be between %d and %d", errBadRequest, value.name, value.min, value.max))
			}
			*value.into = n
		}
	}
	if q.Has("q") || q.Has("sort") || q.Has("after") {
		return answer(s.askedSightings(c, filter))
	}
	got, more, err := s.as(c).DiscoverySightings(c.r.Context(), filter)
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"items": sightingViews(got), "more": more})
}

func sightingViews(got []discovery.Sighting) []discoverySightingView {
	items := make([]discoverySightingView, 0, len(got))
	for _, x := range got {
		items = append(items, discoverySightingView{Sighting: x, Findings: discoveryFindings(x.Findings)})
	}
	return items
}

func (s *Server) askedSightings(c *call, filter discovery.SightingFilter) (any, error) {
	ask, err := discovery.ParseSightings(c.r.URL.Query())
	if err != nil {
		return nil, err
	}
	page, err := s.as(c).DiscoverySightingPage(c.r.Context(), filter, ask)
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": sightingViews(page.Items), "total": page.Total, "all": page.All, "next": page.Next, "more": page.Next != ""}, nil
}

func (s *Server) discoverySighting(c *call) (int, any, error) {
	x, err := s.as(c).DiscoverySighting(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(discoverySightingView{x, discoveryFindings(x.Findings), x.IssuerName()})
}

type discoveryManagedView struct {
	discovery.Managed
	Findings []*causeView `json:"findings"`
}

func (s *Server) discoveryManaged(c *call) (int, any, error) {
	got, err := s.as(c).DiscoveryManaged(c.r.Context())
	if err != nil {
		return failed(err)
	}
	items := make([]discoveryManagedView, 0, len(got))
	for _, x := range got {
		items = append(items, discoveryManagedView{x, discoveryFindings(x.Findings)})
	}
	return ok(map[string]any{"items": items})
}

type discoveryPolicyView struct {
	ExpiringDays int `json:"expiringDays"`
}

func (s *Server) discoveryPolicy(c *call) (int, any, error) {
	days, err := s.as(c).DiscoveryPolicy(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(discoveryPolicyView{days})
}

func (s *Server) setDiscoveryPolicy(c *call) (int, any, error) {
	var in discoveryPolicyView
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).SetDiscoveryPolicy(c.r.Context(), in.ExpiringDays); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) createCTSource(c *call) (int, any, error) {
	return s.saveCTSource(c, "", http.StatusCreated)
}

func (s *Server) updateCTSource(c *call) (int, any, error) {
	return s.saveCTSource(c, c.id(), http.StatusOK)
}

func (s *Server) saveCTSource(c *call, id string, status int) (int, any, error) {
	var in struct {
		discovery.CTSourceInput
		Token      secretField `json:"token"`
		ClearToken bool        `json:"clearToken"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	defer in.Token.value.Zero()
	in.CTSourceInput.Token, in.CTSourceInput.ClearToken = in.Token.value, in.ClearToken
	out, err := s.as(c).SaveCTSource(c.r.Context(), id, in.CTSourceInput)
	if err != nil {
		return failed(err)
	}
	return status, out, nil
}

func (s *Server) listCTWatches(c *call) (int, any, error) {
	out, err := s.as(c).CTWatches(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"items": out})
}

func (s *Server) createCTWatch(c *call) (int, any, error) {
	return s.saveCTWatch(c, "", http.StatusCreated)
}

func (s *Server) deleteCTWatch(c *call) (int, any, error) {
	if err := s.as(c).DeleteCTWatch(c.r.Context(), c.id()); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) updateCTWatch(c *call) (int, any, error) {
	return s.saveCTWatch(c, c.id(), http.StatusOK)
}

func (s *Server) saveCTWatch(c *call, id string, status int) (int, any, error) {
	var in discovery.CTWatchInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	out, err := s.as(c).SaveCTWatch(c.r.Context(), id, in)
	if err != nil {
		return failed(err)
	}
	return status, out, nil
}

func (s *Server) pollCTWatch(c *call) (int, any, error) {
	key, err := c.key()
	if err != nil {
		return failed(err)
	}
	job, err := s.as(c).PollCT(c.r.Context(), c.id(), key)
	if err != nil {
		return failed(err)
	}
	return http.StatusAccepted, viewJob(job), nil
}

func (s *Server) getCTFindings(c *call) (int, any, error) {
	items, err := s.as(c).CTFindings(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"items": items})
}

// A null, empty or repeated condition must never become an unconditional edit.
type ctExpectedFingerprint string

func (fp *ctExpectedFingerprint) UnmarshalJSON(raw []byte) error {
	var value string
	if *fp != "" || json.Unmarshal(raw, &value) != nil || value == "" {
		return errBadRequest
	}
	*fp = ctExpectedFingerprint(value)
	return nil
}

func (s *Server) putCTAcknowledgement(c *call) (int, any, error) {
	var in struct {
		Note                string                `json:"note"`
		ExpectedFingerprint ctExpectedFingerprint `json:"expectedFingerprint"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.ExpectedFingerprint != "" {
		if err := s.as(c).AcknowledgeSelectedCT(c.r.Context(), c.id(), c.r.PathValue("sightingId"), in.Note, string(in.ExpectedFingerprint)); err != nil {
			return failed(err)
		}
		return nothing()
	}
	return s.changeCTAcknowledgement(c, in.Note, false)
}

func (s *Server) deleteCTAcknowledgement(c *call) (int, any, error) {
	return s.changeCTAcknowledgement(c, "", true)
}

func (s *Server) changeCTAcknowledgement(c *call, note string, undo bool) (int, any, error) {
	if err := s.as(c).AcknowledgeCT(c.r.Context(), c.id(), c.r.PathValue("sightingId"), note, undo); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) claimDiscovery(c *call) (int, any, error) {
	var in lifecycle.DiscoveryClaimInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	out, err := s.as(c).ClaimDiscovery(c.r.Context(), c.id(), in)
	if err != nil {
		return discoveryRefused(err)
	}
	return made(out)
}

// removeDiscoveryDraft drops the delivery that a claim proposes. The
// certificate and its claim stay.
func (s *Server) removeDiscoveryDraft(c *call) (int, any, error) {
	if err := s.as(c).RemoveDiscoveryDraft(c.r.Context(), c.id()); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) importDiscoveryKey(c *call) (int, any, error) {
	var in struct {
		CertificateID string      `json:"certificateId"`
		PFX           secretField `json:"pfx"`
		Password      secretField `json:"password"`
		KeyPEM        secretField `json:"keyPem"`
		ChainPEM      secretField `json:"chainPem"`
	}
	defer func() {
		in.PFX.value.Zero()
		in.Password.value.Zero()
		in.KeyPEM.value.Zero()
		in.ChainPEM.value.Zero()
	}()
	if err := decode(c, &in); err != nil {
		return discoveryRefused(err)
	}
	out, err := s.as(c).ImportDiscoveryKey(c.r.Context(), c.id(), lifecycle.DiscoveryImportInput{
		CertificateID: in.CertificateID, PFX: in.PFX.value, Password: in.Password.value, KeyPEM: in.KeyPEM.value, ChainPEM: in.ChainPEM.value,
	})
	if err != nil {
		return discoveryRefused(err)
	}
	return made(out)
}

func discoveryRefused(err error) (int, any, error) {
	why := cause.Of(err)
	var size *http.MaxBytesError
	if errors.As(err, &size) {
		why.Code = cause.DiscoveryUploadTooLarge
	}
	status := http.StatusBadRequest
	switch why.Code {
	case cause.DiscoveryUploadTooLarge:
		status = http.StatusRequestEntityTooLarge
	case cause.DiscoveryPFXPassword, cause.DiscoveryKeyMismatch, cause.DiscoveryImportInvalid, cause.DiscoveryImportLeaf, cause.DiscoveryClaimNames, cause.DiscoveryClaimDNS:
	default:
		return failed(err)
	}
	v := newCause(why, false, "warning")
	return status, map[string]any{"error": v.Summary, "cause": v}, nil
}
