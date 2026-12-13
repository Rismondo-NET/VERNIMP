package dnscheck

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

const (
	CAAAllowed   = "allowed"
	CAAForbidden = "forbidden"
	CAAUnchecked = "cannot_check"
	CAAExempt    = "not_applicable"
)

// CAAResult describes the pre-flight decision for one requested DNS name.
// Record describes the owner, flag, tag and (where applicable) issuer. Opaque
// DNS values and issuer parameters never enter the console or the job log.
type CAAResult struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Message string `json:"message"`
	Record  string `json:"record,omitempty"`
}

var caaName = regexp.MustCompile(`^[a-z0-9_][a-z0-9_.-]{0,253}$`)
var caaTag = regexp.MustCompile(`^[a-z0-9]{1,15}$`)
var caaIssuer = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)*$`)

// CheckCAA uses the configured recursive view. RFC 8659 climbs the original
// name tree, chasing aliases independently at each level.
func (r *Resolver) CheckCAA(ctx context.Context, names, issuers []string, exempt bool) []CAAResult {
	ctx, cancel := clock.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	type answer struct {
		set []*dns.CAA
		err error
	}
	cache := map[string]answer{}
	results := make([]CAAResult, 0, len(names))
	for _, name := range names {
		out := CAAResult{Name: name, Status: CAAUnchecked}
		switch {
		case exempt:
			out.Status, out.Message = CAAExempt, "CAA does not apply to this certificate authority."
		case len(issuers) == 0:
			out.Message = "CAA could not be checked because the certificate authority has no known CAA issuer identifier."
		case !r.Configured():
			out.Message = "CAA could not be checked because no recursive DNS resolver is configured."
		default:
			base, wildcard := strings.CutPrefix(strings.ToLower(name), "*.")
			for owner := dns.Fqdn(base); ; {
				a, ok := cache[owner]
				if !ok {
					a.set, a.err = r.caaAt(ctx, owner)
					cache[owner] = a
				}
				if a.err != nil {
					out.Message = "CAA could not be checked because the recursive DNS lookup failed."
					break
				}
				if len(a.set) > 0 {
					out = caaDecision(name, wildcard, issuers, a.set)
					break
				}
				parent, end := dns.NextLabel(owner, 0)
				if end || parent == len(owner) {
					out.Status, out.Message = CAAAllowed, "No CAA record restricts issuance for this name."
					break
				}
				owner = owner[parent:]
			}
		}
		results = append(results, out)
	}
	return results
}

func (r *Resolver) caaAt(ctx context.Context, name string) ([]*dns.CAA, error) {
	visited := map[string]bool{}
	for range maxCNAMEChain + 1 {
		if visited[name] || ctx.Err() != nil {
			break
		}
		m, err := r.ask(ctx, name, dns.TypeCAA)
		if err != nil {
			return nil, err
		}
		if !m.Response || m.Truncated || len(m.Question) != 1 || m.Question[0].Qtype != dns.TypeCAA ||
			m.Question[0].Qclass != dns.ClassINET || !strings.EqualFold(m.Question[0].Name, name) {
			return nil, errors.New("DNS reply did not match the CAA query")
		}
		// A recursive reply can contain the complete chain and final RRset.
		for len(visited) <= maxCNAMEChain && !visited[name] {
			visited[name] = true
			set, alias, err := caaAnswer(m, name)
			if err != nil || len(set) > 0 {
				return set, err
			}
			if alias == "" {
				if strings.EqualFold(name, m.Question[0].Name) || m.Rcode == dns.RcodeNameError {
					return nil, nil
				}
				delete(visited, name) // the alias target needs its own query
				break
			}
			name = alias
		}
	}
	return nil, errors.New("CAA lookup did not finish within the alias limit")
}

func caaAnswer(m *dns.Msg, name string) ([]*dns.CAA, string, error) {
	var records []*dns.CAA
	var alias string
	for _, entry := range m.Answer {
		h := entry.Header()
		if h.Class != dns.ClassINET || !strings.EqualFold(h.Name, name) {
			continue
		}
		switch rr := entry.(type) {
		case *dns.CAA:
			records = append(records, rr)
		case *dns.CNAME:
			target := strings.ToLower(rr.Target)
			if (alias != "" && alias != target) || !caaName.MatchString(target) {
				return nil, "", errors.New("invalid CAA lookup alias")
			}
			alias = target
		}
	}
	if len(records) > 0 && (alias != "" || m.Rcode != dns.RcodeSuccess) {
		return nil, "", errors.New("inconsistent CAA reply")
	}
	return records, alias, nil
}

func caaDecision(name string, wildcard bool, issuers []string, set []*dns.CAA) CAAResult {
	out := CAAResult{Name: name, Status: CAAAllowed, Message: "The applicable CAA records allow this certificate authority."}
	tag := "issue"
	for _, rr := range set {
		property := strings.ToLower(rr.Tag)
		if property == "issuewild" && wildcard {
			tag = property
		}
		if rr.Flag&128 != 0 && property != "issue" && property != "issuewild" && property != "iodef" {
			out.Status, out.Record = CAAForbidden, caaRecord(rr, "")
			out.Message = "This name has a critical CAA property VERNIMP does not recognize. Review the property with the DNS operator."
			return out
		}
	}
	scoped := false
	for _, rr := range set {
		if !strings.EqualFold(rr.Tag, tag) {
			continue
		}
		domain, params, _ := strings.Cut(rr.Value, ";")
		domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
		if slices.Contains(issuers, domain) {
			if strings.TrimSpace(params) == "" {
				out.Record = ""
				return out
			}
			scoped = true
		}
		if out.Record == "" {
			out.Record = caaRecord(rr, domain)
		}
	}
	if scoped {
		out.Status = CAAUnchecked
		out.Message = "CAA names this certificate authority with additional restrictions. The certificate authority checks those restrictions when it receives the order."
		out.Record = ""
	} else if out.Record != "" {
		out.Status = CAAForbidden
		out.Message = fmt.Sprintf("The applicable CAA records do not authorize this certificate authority. Add a CAA %s record for %s to the applicable record set if issuance should be allowed.", tag, issuers[0])
	}
	return out
}

func caaRecord(rr *dns.CAA, domain string) string {
	tag := strings.ToLower(rr.Tag)
	if !caaTag.MatchString(tag) {
		tag = "(invalid tag)"
	}
	record := fmt.Sprintf("%s CAA %d %s", strings.TrimSuffix(strings.ToLower(rr.Hdr.Name), "."), rr.Flag, tag)
	if len(domain) <= 253 && caaIssuer.MatchString(domain) {
		record += " " + domain
	} else if (tag == "issue" || tag == "issuewild") && strings.TrimSpace(rr.Value) == ";" {
		record += " \";\""
	}
	return record
}
