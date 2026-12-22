// Package recordapi implements DNS-01 for APIs that create individual records
// and address them by ID under the zone.
package recordapi

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// The endpoint and wire format come from code. Profiles supply zones,
// a sealed bearer credential and, where needed, a numeric account ID.
type api struct {
	id, name, host string
	rank           int
	field          dnsprovider.Field
	account        *dnsprovider.Field
	valueField     string
	createZones    []string
	query          func(target, int, string) url.Values
	decode         func([]byte, target, int) (response, error)
	recordID       func(json.RawMessage) string
	quotedTXT      bool
	listMayUseFQDN bool
	alwaysJSON     bool   // Content-Type required even on bodyless requests
	resetHeader    string // optional Unix timestamp for a 429 quota reset
}

// DigitalOcean lists by full name, writes a relative name and returns numeric IDs.
func DigitalOcean() dnsprovider.Definition {
	return digitalOcean.definition()
}

var digitalOcean = api{
	id: "digitalocean", name: "DigitalOcean DNS", host: "api.digitalocean.com", valueField: "data",
	field: dnsprovider.Field{Name: "api_token", Description: "DigitalOcean API token", Secret: true, Required: true,
		Hint: "Grant domain:read and domain:update in a team dedicated to validation zones."},
	query: func(t target, page int, _ string) url.Values {
		return url.Values{"name": {t.name + "." + t.zone}, "type": {"TXT"}, "page": {strconv.Itoa(page)}}
	},
	decode: func(data []byte, _ target, _ int) (response, error) {
		var wire struct {
			Records []record `json:"domain_records"`
			Record  record   `json:"domain_record"`
			Meta    struct{ Total *int }
			Links   struct{ Pages struct{ Next string } }
		}
		err := json.Unmarshal(data, &wire)
		// The next link is evidence of another page, never a request URL.
		return response{wire.Records, wire.Record, wire.Meta.Total, wire.Links.Pages.Next}, err
	},
	recordID: numericID,
}

func numericID(raw json.RawMessage) string {
	var id uint64
	if json.Unmarshal(raw, &id) != nil || id == 0 {
		return ""
	}
	return strconv.FormatUint(id, 10)
}

// Vultr lists by relative name and uses an opaque cursor and string IDs.
func Vultr() dnsprovider.Definition {
	return vultr.definition()
}

var vultrID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)

var vultr = api{
	id: "vultr", name: "Vultr DNS", host: "api.vultr.com", valueField: "data",
	field: dnsprovider.Field{Name: "api_key", Description: "Vultr API key", Secret: true, Required: true,
		Hint: "Use a service user with permission to list, read, create and delete DNS records in the validation zones."},
	quotedTXT: true, listMayUseFQDN: true,
	query: func(t target, _ int, cursor string) url.Values {
		q := url.Values{"name": {t.name}, "type": {"TXT"}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		return q
	},
	decode: func(data []byte, _ target, _ int) (response, error) {
		var wire struct {
			Records []record
			Record  record
			Meta    struct {
				Total *int
				Links struct{ Next string }
			}
		}
		err := json.Unmarshal(data, &wire)
		return response{wire.Records, wire.Record, wire.Meta.Total, wire.Meta.Links.Next}, err
	},
	recordID: func(raw json.RawMessage) string {
		var id string
		if json.Unmarshal(raw, &id) != nil || !vultrID.MatchString(id) {
			return ""
		}
		return id
	},
}
