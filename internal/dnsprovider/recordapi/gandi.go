package recordapi

import (
	"context"
	"net/http"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// Gandi uses LiveDNS. Its PATCH adds and removes single values of a set. The
// last value goes with the set itself: the documentation does not say what a
// PATCH does that leaves nothing, and acme.sh deletes the set there as well.
//
// https://api.gandi.net/docs/livedns/
func Gandi() dnsprovider.Definition { return gandi().definition() }

func gandi() service {
	return service{
		id: "gandi", name: "Gandi LiveDNS", hosts: []string{"api.gandi.net"},
		fields: []dnsprovider.Field{{Name: "api_token", Description: "Gandi personal access token", Secret: true, Required: true,
			Hint: "Create the token in the organization that owns the domains, limit it to the validation domains and grant it to manage their technical configuration. Older API keys are not accepted."}},
		help: "VERNIMP adds and removes single values in the TXT record set of the challenge name. It deletes the set together with its own value when no other value is left.",
		connect: func(s *session) (zoneAPI, error) {
			return &gandiAPI{s.bearer("/v5/livedns", "api_token")}, nil
		},
	}
}

type gandiAPI struct{ *conn }

// find reads the list of domains. The call for a single domain answers 403 both
// for a domain that the token does not cover and for a name that is none.
func (a *gandiAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	var zones []hosted
	t := tally{conn: a.conn}
	err := a.pages(func(page int) (bool, error) {
		var out *[]struct{ FQDN string }
		var header http.Header
		if _, err := a.do(ctx, call{path: []string{"domains"}, query: values("page", strconv.Itoa(page), "per_page", "100"), out: &out, headers: &header}); err != nil {
			return false, err
		}
		total, err := strconv.Atoi(header.Get("Total-Count"))
		if err != nil || out == nil {
			return false, a.invalid()
		}
		for _, z := range *out {
			zones = append(zones, hosted{name: z.FQDN, id: z.FQDN})
		}
		return t.last(page, len(*out), total)
	})
	z, ok := closest(candidates, zones)
	return z, ok && err == nil, err
}

func (a *gandiAPI) set(o owner) []string {
	return []string{"domains", o.zone.id, "records", o.name, "TXT"}
}

func (a *gandiAPI) list(ctx context.Context, o owner) ([]entry, error) {
	var out struct {
		Type   string   `json:"rrset_type"`
		Values []string `json:"rrset_values"`
	}
	status, err := a.do(ctx, call{path: a.set(o), out: &out})
	if status == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if out.Type != "TXT" {
		return nil, a.invalid()
	}
	var entries []entry
	for _, v := range out.Values {
		entries = append(entries, entry{value: unquote(v), raw: v})
	}
	return entries, nil
}

func (a *gandiAPI) add(ctx context.Context, o owner, value string, current []entry) error {
	if len(current) == 0 {
		status, err := a.do(ctx, call{method: http.MethodPost, path: a.set(o),
			body: map[string]any{"rrset_values": []string{quote(value)}, "rrset_ttl": 300}})
		return a.conflict(status, err, http.StatusConflict)
	}
	status, err := a.do(ctx, call{method: http.MethodPatch, path: a.set(o), body: map[string]any{"add_rrset_values": []string{quote(value)}}})
	return a.conflict(status, err, http.StatusNotFound, http.StatusConflict)
}

func (a *gandiAPI) remove(ctx context.Context, o owner, e entry, current []entry) error {
	if len(current) == 1 {
		return gone(a.do(ctx, call{method: http.MethodDelete, path: a.set(o)}))
	}
	return gone(a.do(ctx, call{method: http.MethodPatch, path: a.set(o), body: map[string]any{"remove_rrset_values": []string{e.raw}}}))
}
