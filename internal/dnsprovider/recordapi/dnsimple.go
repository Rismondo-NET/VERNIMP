package recordapi

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// DNSimple uses zone names within a numbered account. The profile does not
// need permission to enumerate accounts or unrelated zones.
func DNSimple() dnsprovider.Definition { return dnsimple.definition() }

var dnsimple = api{
	id: "dnsimple", name: "DNSimple", host: "api.dnsimple.com", valueField: "content", createZones: []string{"dnsimple"},
	alwaysJSON: true, resetHeader: "X-RateLimit-Reset",
	account: &dnsprovider.Field{Name: "account_id", Description: "DNSimple account ID", Required: true,
		Hint: "Select the account in DNSimple and enter the number after /a/ in the address bar."},
	field: dnsprovider.Field{Name: "api_token", Description: "DNSimple account access token", Secret: true, Required: true,
		Hint: "In API & Access, create a scoped token. Give Zones full access only for the validation zones. Leave other permissions off."},
	query: func(t target, page int, _ string) url.Values {
		return url.Values{"name": {t.name}, "type": {"TXT"}, "page": {strconv.Itoa(page)}}
	},
	decode: decodeDNSimple, recordID: numericID,
}

type dnsimpleRecord struct {
	ID      json.RawMessage
	Zone    string          `json:"zone_id"`
	Parent  json.RawMessage `json:"parent_id"`
	System  *bool           `json:"system_record"`
	Regions []string
	Name    string
	Type    string
	Content *string
}

func (r dnsimpleRecord) checked(t target) (record, error) {
	if !dnsprovider.EqualDNSName(r.Zone, t.zone) {
		return record{}, errors.New("unexpected DNSimple zone")
	}
	// DNSimple accepts raw and serialized TXT. Normalize only the exact
	// single-string representation of our URL-safe challenge.
	if r.Type == "TXT" && r.Content != nil && *r.Content == strconv.Quote(t.value) {
		r.Content = &t.value
	}
	// A regional or generated copy cannot prove global presentation and
	// must never be treated as our own removable challenge.
	if r.Type == "TXT" && dnsprovider.EqualDNSName(r.Name, t.name) && r.Content != nil && *r.Content == t.value &&
		(r.System == nil || *r.System || string(r.Parent) != "null" || !slices.Equal(r.Regions, []string{"global"})) {
		return record{}, errors.New("ambiguous DNSimple record scope")
	}
	return record{ID: r.ID, Name: r.Name, Type: r.Type, Data: r.Content}, nil
}

// DNSimple wraps both individual records and lists under "data". Select
// the expected shape from the request rather than guessing from the reply.
func decodeDNSimple(data []byte, t target, page int) (response, error) {
	if page == 0 {
		var wire struct{ Data dnsimpleRecord }
		if err := json.Unmarshal(data, &wire); err != nil {
			return response{}, err
		}
		r, err := wire.Data.checked(t)
		return response{record: r}, err
	}
	var wire struct {
		Data       []dnsimpleRecord
		Pagination struct {
			Current int  `json:"current_page"`
			Size    int  `json:"per_page"`
			Total   *int `json:"total_entries"`
			Pages   *int `json:"total_pages"`
		}
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return response{}, err
	}
	p := wire.Pagination
	if wire.Data == nil || p.Current != page || p.Size <= 0 || p.Size > pageSize ||
		p.Total == nil || *p.Total < 0 || *p.Total > maxPages*pageSize || p.Pages == nil {
		return response{}, errors.New("missing or out-of-range DNSimple pagination")
	}
	pages := (*p.Total + p.Size - 1) / p.Size
	emptyFirstPage := *p.Total == 0 && *p.Pages == 1
	if (*p.Pages != pages && !emptyFirstPage) || len(wire.Data) != min(p.Size, *p.Total-(page-1)*p.Size) {
		return response{}, errors.New("inconsistent DNSimple pagination")
	}
	out := response{total: p.Total, records: make([]record, len(wire.Data))}
	if page < *p.Pages {
		out.next = strconv.Itoa(page + 1)
	}
	for i, r := range wire.Data {
		v, err := r.checked(t)
		if err != nil {
			return response{}, err
		}
		out.records[i] = v
	}
	return out, nil
}
