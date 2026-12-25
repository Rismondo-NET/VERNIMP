package httpapi

import "github.com/Rismondo-NET/VERNIMP/internal/lifecycle"

func (s *Server) setDNSZones(c *call) (int, any, error) {
	var in struct {
		Expected []string `json:"expectedZones"`
		Zones    []string `json:"zones"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.Expected == nil {
		return failed(errBadRequest)
	}
	if err := s.as(c).SetDNSZones(c.r.Context(), c.id(), in.Expected, in.Zones); err != nil {
		return failed(err)
	}
	return nothing()
}

type profileConfirmation struct {
	ConfirmName string `json:"confirmName"`
}

func (s *Server) deleteDNSProfile(c *call) (int, any, error) {
	var in profileConfirmation
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).DeleteDNSProfile(c.r.Context(), c.id(), in.ConfirmName); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) deleteCAProfile(c *call) (int, any, error) {
	var in profileConfirmation
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).DeleteCAProfile(c.r.Context(), c.id(), in.ConfirmName); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) retireDNSProfile(c *call) (int, any, error) {
	var in struct {
		profileConfirmation
		RemovedRecords []lifecycle.TXTRecord `json:"removedRecords"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).RetireDNSProfile(c.r.Context(), c.id(), in.ConfirmName, in.RemovedRecords); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) retireCAProfile(c *call) (int, any, error) {
	var in profileConfirmation
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).RetireCAProfile(c.r.Context(), c.id(), in.ConfirmName); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) dnsProfileRetirement(c *call) (int, any, error) {
	found, err := s.as(c).ReviewDNSProfileRetirement(c.r.Context(), c.id())
	if err != nil || found.Need != lifecycle.NeedCertificates {
		return retirementView(found, err)
	}
	others, err := s.as(c).ReviewDNSReplacements(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	status, view, err := retirementView(found, nil)
	if out, ok := view.(map[string]any); ok {
		out["replacements"] = replacementsView(others)
	}
	return status, view, err
}

func replacementsView(found lifecycle.DNSReplacements) any {
	type kept struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Need   string `json:"need"`
		Reason string `json:"reason"`
	}
	keptView := func(all []lifecycle.KeptCertificate) []kept {
		out := []kept{}
		for _, k := range all {
			out = append(out, kept{k.ID, k.Name, k.Need, k.Reason})
		}
		return out
	}
	type ready struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		ApprovalEnds bool   `json:"approvalEnds"`
	}
	type provider struct {
		ID          string  `json:"id"`
		Name        string  `json:"name"`
		Environment string  `json:"environment"`
		Ready       []ready `json:"certificates"`
		Kept        []kept  `json:"kept"`
		Reviewed    string  `json:"reviewed"`
	}
	providers := []provider{}
	for _, p := range found.Providers {
		moves := make([]ready, len(p.Ready))
		for i, c := range p.Ready {
			moves[i] = ready{c.ID, c.Name, len(c.Approvals) != 0}
		}
		providers = append(providers, provider{p.Profile.ID, p.Profile.Name, p.Profile.Environment, moves, keptView(p.Kept), p.Reviewed()})
	}
	return map[string]any{"providers": providers, "kept": keptView(found.Kept)}
}

func (s *Server) moveDNSCertificates(c *call) (int, any, error) {
	var in struct {
		Target   string `json:"dnsProfileId"`
		Reviewed string `json:"reviewed"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	moved, err := s.as(c).MoveCertificatesToDNSProfile(c.r.Context(), c.id(), in.Target, in.Reviewed)
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"moved": moved})
}

func (s *Server) caProfileRetirement(c *call) (int, any, error) {
	return retirementView(s.as(c).ReviewCAProfileRetirement(c.r.Context(), c.id()))
}

func retirementView(found lifecycle.ProfileRetirement, err error) (int, any, error) {
	if err != nil {
		return failed(err)
	}
	type certificate struct {
		ID         string  `json:"id"`
		Name       string  `json:"name"`
		ValidUntil *string `json:"validUntil,omitempty"`
	}
	certificates := []certificate{}
	for _, c := range found.Certificates {
		certificates = append(certificates, certificate{c.ID, c.Name, stamp(c.NotAfter)})
	}
	out := map[string]any{"name": found.Name, "ready": found.Need == "", "certificates": certificates}
	if found.Need != "" {
		out["need"], out["reason"] = found.Need, found.Summary()
	}
	if found.JobID != "" {
		out["jobId"] = found.JobID
	}
	if len(found.Records) != 0 {
		out["records"] = found.Records
	}
	if r := found.Issuing; r != nil {
		type hold struct {
			Need string `json:"need"`
			ID   string `json:"id,omitempty"`
			Name string `json:"name,omitempty"`
		}
		holds, losing, unsigned := []hold{}, []certificate{}, []certificate{}
		for _, h := range r.Holds {
			holds = append(holds, hold(h))
		}
		// A CA can have signed for thousands of devices. The longest valid ones
		// are first, so the first one says how long any of them is valid.
		for _, c := range r.Losing[:min(len(r.Losing), 100)] {
			losing = append(losing, certificate{c.ID, c.Name, stamp(c.NotAfter)})
		}
		for _, u := range r.Unsigned {
			unsigned = append(unsigned, certificate{ID: u.ID, Name: u.Name})
		}
		out["issuing"] = map[string]any{"restored": r.Restored, "unsignedRequests": unsigned, "unpublished": append([]lifecycle.UnpublishedGeneration{}, r.Unpublished...), "kind": r.Kind, "validUntil": stamp(r.NotAfter), "production": r.Production, "holds": holds,
			"withoutRenewal": map[string]any{"count": len(r.Losing), "certificates": losing}}
	}
	return ok(out)
}

// retiredProfileView is a profile that is kept only for the history. The lists
// name it apart from the profiles that can be chosen.
type retiredProfileView struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Environment string `json:"environment"`
	// Type is the source of a CA profile and the provider of a DNS profile.
	Type string `json:"type"`
	// Scope is the directory of an ACME CA, or the zones or names.
	Scope     []string `json:"scope"`
	RetiredAt *string  `json:"retiredAt"`
	// ValidUntil is the latest end of the certificates that a VERNIMP CA publishes.
	ValidUntil *string `json:"validUntil,omitempty"`
}

func (s *Server) issuanceSettings(c *call) (int, any, error) {
	settings, err := s.as(c).IssuanceSettings(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(settings)
}

func (s *Server) saveIssuanceSettings(c *call) (int, any, error) {
	var in struct {
		Revision string `json:"revision"`
		lifecycle.IssuanceSelection
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).SaveIssuanceSettings(c.r.Context(), in.Revision, in.IssuanceSelection); err != nil {
		return failed(err)
	}
	return nothing()
}
