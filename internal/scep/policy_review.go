package scep

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// leaf is what the profile asks its VERNIMP CA for, without the key.
func (p Settings) leaf(who identity) issuingca.CSRLeaf {
	leaf := issuingca.CSRLeaf{ValidityDays: p.ValidityDays, Enrolled: &issuingca.Enrolled{Usage: p.usage()}}
	cn := who.commonName()
	named := cn == ""
	for _, san := range who.SANs {
		named = named || san.Value == cn || (san.Type == pki.SANDNS && strings.EqualFold(san.Value, cn))
		switch san.Type {
		case pki.SANDNS:
			leaf.DNSNames = append(leaf.DNSNames, san.Value)
		case pki.SANIP:
			leaf.IPAddresses = append(leaf.IPAddresses, net.ParseIP(san.Value))
		default:
			leaf.Enrolled.OtherNames = true
		}
	}
	leaf.Enrolled.OtherNames = leaf.Enrolled.OtherNames || !named
	return leaf
}

// asks are the non-DNS names that the profile allows, each with what it asks for.
func (p Settings) asks() ([]issuingca.Ask, error) {
	var out []issuingca.Ask
	var failed error
	add := func(name string, who identity) {
		order, err := issuingca.ProfileOrder(p.KeyTypes, p.leaf(who))
		if err != nil {
			failed = err
		}
		out = append(out, issuingca.Ask{Name: name, Order: order})
	}
	san := func(name string, kind pki.SANType, value string) {
		add(name, identity{SANs: []pki.SAN{{Type: kind, Value: value}}})
	}
	for _, value := range p.Names.IPRanges {
		if prefix, err := netip.ParsePrefix(value); err == nil {
			san(value, pki.SANIP, prefix.Addr().String())
		} else {
			san(value, pki.SANIP, value)
		}
	}
	for _, other := range []struct {
		kind   pki.SANType
		at     string
		values []string
	}{{pki.SANEmail, "@", p.Names.EmailDomains}, {pki.SANUPN, "@", p.Names.UPNSuffixes}, {pki.SANURI, "", p.Names.URIPrefixes}} {
		for _, value := range other.values {
			san(other.at+value, other.kind, value)
		}
	}
	for _, value := range p.Names.CommonNames {
		add(value, identity{Subject: []attribute{{"CN", value}}})
	}
	if p.WithoutList {
		add("Entra device IDs", identity{Subject: []attribute{{"CN", "00000000-0000-4000-8000-000000000001"}}})
	}
	if p.manages(managedCommonName) {
		add("Common names from Intune", identity{Subject: []attribute{{"CN", "device"}}})
	}
	return out, failed
}

// PolicyUsers are the profiles of a VERNIMP CA and the requests that wait
// there, for the review of another policy.
func PolicyUsers(ctx context.Context, q store.Querier, caID string) ([]issuingca.Prospect, error) {
	rows, err := q.QueryContext(ctx, `SELECT p.id,p.name,p.policy,COALESCE(r.id,''),COALESCE(r.identity,'{}'),COALESCE(r.key_type,''),
			CASE WHEN 'production' IN (p.environment,c.environment) THEN COALESCE((SELECT ca_policy FROM approvals WHERE id=p.grant_id AND state='active'),'') ELSE '' END
		FROM scep_profiles p JOIN ca_profiles c ON c.id=p.ca_id
		LEFT JOIN scep_requests r ON r.profile_id=p.id AND r.state IN ('pending','issuing')
		WHERE p.ca_id=? AND p.enabled=1 ORDER BY p.name,p.id,r.id`, caID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []issuingca.Prospect
	seen := ""
	for rows.Next() {
		var id, name, request, who, key, version string
		var raw []byte
		if err := rows.Scan(&id, &name, &raw, &request, &who, &key, &version); err != nil {
			return nil, err
		}
		var p Settings
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, err
		}
		versions := slices.DeleteFunc([]string{version}, func(v string) bool { return v == "" })
		if id != seen {
			seen = id
			asks, err := p.asks()
			if err != nil {
				return nil, err
			}
			u := issuingca.Prospect{Kind: "scep", ID: id, Name: name, Asks: asks, Patterns: p.Names.DNS, Versions: versions}
			if len(u.Patterns) > 0 {
				settings := p
				u.OrderFor = func(dns string) (issuingca.Order, error) {
					return issuingca.ProfileOrder(settings.KeyTypes, settings.leaf(identity{SANs: []pki.SAN{{Type: pki.SANDNS, Value: dns}}}))
				}
			}
			out = append(out, u)
		}
		if request == "" {
			continue
		}
		var i identity
		if err := json.Unmarshal([]byte(who), &i); err != nil {
			return nil, err
		}
		order, err := issuingca.ProfileOrder([]string{key}, p.leaf(i))
		if err != nil {
			return nil, err
		}
		title := strings.Join(i.names(), ", ")
		out = append(out, issuingca.Prospect{Kind: "scep_request", ID: id, ItemID: request, Name: title, Asks: []issuingca.Ask{{Name: title, Order: order}}, Versions: versions})
	}
	return out, rows.Err()
}
