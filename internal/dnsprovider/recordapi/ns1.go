package recordapi

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// NS1 keeps all values of a name in one record, with metadata per answer. The
// answers of others go back exactly as they were read.
//
// https://www.ibm.com/docs/en/ns1-connect
// https://github.com/ns1/ns1-go/blob/v2/rest/record.go
func NS1() dnsprovider.Definition { return ns1().definition() }

func ns1() service {
	return service{
		id: "ns1-connect", name: "IBM NS1 Connect", hosts: []string{"api.nsone.net"},
		fields: []dnsprovider.Field{{Name: "api_key", Description: "API key", Secret: true, Required: true,
			Hint: "Create a key for VERNIMP that may view and manage zones, limited to the validation zones. Give it no account or monitoring permissions."}},
		help:  "VERNIMP changes only the answers of the TXT record at the challenge name and keeps the other answers. NS1 can lose a value that another tool writes in the same moment.",
		reset: quotaReset{header: "X-Ratelimit-Period", delta: true},
		connect: func(s *session) (zoneAPI, error) {
			c := s.open(s.service.hosts[0], "/v1")
			c.headers.Set("X-Nsone-Key", s.cred["api_key"])
			return &ns1API{c}, nil
		},
	}
}

type ns1API struct{ *conn }

func (a *ns1API) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	return a.probe(candidates, func(name string) (hosted, int, error) {
		var out struct{ Zone string }
		status, err := a.do(ctx, call{path: []string{"zones", name}, query: values("records", "false"), out: &out})
		return hosted{name: out.Zone, id: out.Zone}, status, err
	})
}

func (a *ns1API) record(o owner) []string { return []string{"zones", o.zone.id, o.fqdn, "TXT"} }

func (a *ns1API) list(ctx context.Context, o owner) ([]entry, error) {
	var out struct {
		Type    string            `json:"type"`
		Answers []json.RawMessage `json:"answers"`
	}
	status, err := a.do(ctx, call{path: a.record(o), out: &out})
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
	for _, raw := range out.Answers {
		var one struct {
			Text []string `json:"answer"`
		}
		if json.Unmarshal(raw, &one) != nil {
			return nil, a.invalid()
		}
		e := entry{raw: string(raw)}
		if len(one.Text) == 1 {
			e.value = unquote(one.Text[0])
		}
		entries = append(entries, e)
	}
	return entries, nil
}

func ns1Answers(raw []string) []json.RawMessage {
	out := []json.RawMessage{}
	for _, r := range raw {
		out = append(out, json.RawMessage(r))
	}
	return out
}

func (a *ns1API) add(ctx context.Context, o owner, value string, current []entry) error {
	added, _ := json.Marshal(map[string][]string{"answer": {value}})
	answers := ns1Answers(append(raws(current), string(added)))
	if len(current) == 0 {
		_, err := a.do(ctx, call{method: http.MethodPut, path: a.record(o), body: map[string]any{
			"zone": o.zone.id, "domain": o.fqdn, "type": "TXT", "ttl": 60, "answers": answers}})
		return err
	}
	status, err := a.do(ctx, call{method: http.MethodPost, path: a.record(o), body: map[string]any{"answers": answers}})
	return a.conflict(status, err, http.StatusNotFound)
}

func (a *ns1API) remove(ctx context.Context, o owner, e entry, current []entry) error {
	if left := without(raws(current), e.raw); len(left) != 0 {
		return gone(a.do(ctx, call{method: http.MethodPost, path: a.record(o), body: map[string]any{"answers": ns1Answers(left)}}))
	}
	return gone(a.do(ctx, call{method: http.MethodDelete, path: a.record(o)}))
}
