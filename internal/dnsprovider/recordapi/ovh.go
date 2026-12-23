package recordapi

import (
	"context"
	"crypto/sha1" // #nosec G505 -- the request signature OVHcloud prescribes
	"encoding/hex"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
)

// OVH signs every request. A changed zone is served only after a refresh.
//
// https://help.ovhcloud.com/csm/en-gb-api-getting-started-ovhcloud-api?id=kb_article_view&sysparm_article=KB0042777
// https://eu.api.ovh.com/console/?section=%2Fdomain&branch=v1#get-/domain/zone
func OVH() dnsprovider.Definition { return ovh().definition() }

func ovh() service {
	return service{
		id: "ovhcloud", name: "OVHcloud DNS", hosts: []string{"eu.api.ovh.com", "ca.api.ovh.com", "api.us.ovhcloud.com"}, rank: 90,
		fields: []dnsprovider.Field{
			{Name: "region", Description: "API region", Required: true, Default: "eu", Hint: "Choose the region in which the account was created.",
				Choices: dnsprovider.FixedChoices(dnsprovider.Choice{Value: "eu", Label: "Europe"}, dnsprovider.Choice{Value: "ca", Label: "Canada"}, dnsprovider.Choice{Value: "us", Label: "United States"})},
			{Name: "application_key", Description: "Application key", Required: true},
			{Name: "application_secret", Description: "Application secret", Secret: true, Required: true},
			{Name: "consumer_key", Description: "Consumer key", Secret: true, Required: true,
				Hint: "Create it with these rights only: GET /domain/zone, GET /domain/zone/ZONE/record*, POST /domain/zone/ZONE/record, DELETE /domain/zone/ZONE/record/* and POST /domain/zone/ZONE/refresh. Repeat them for each validation zone."},
		},
		help: "VERNIMP creates one TXT record per challenge, deletes only that record and refreshes the zone.",
		connect: func(s *session) (zoneAPI, error) {
			region := slices.Index([]string{"eu", "ca", "us"}, s.cred["region"])
			c := s.open(s.service.hosts[region], "/1.0")
			key, secret, consumer := s.cred["application_key"], s.cred["application_secret"], s.cred["consumer_key"]
			c.authorize = func(_ context.Context, req *http.Request, body []byte) error {
				stamp := strconv.FormatInt(c.now().Unix(), 10)
				// #nosec G401 -- the request signature OVHcloud prescribes
				sum := sha1.Sum([]byte(strings.Join([]string{secret, consumer, req.Method, req.URL.String(), string(body), stamp}, "+")))
				req.Header.Set("X-Ovh-Application", key)
				req.Header.Set("X-Ovh-Consumer", consumer)
				req.Header.Set("X-Ovh-Timestamp", stamp)
				req.Header.Set("X-Ovh-Signature", "$1$"+hex.EncodeToString(sum[:]))
				return nil
			}
			return &ovhAPI{c}, nil
		},
	}
}

type ovhAPI struct{ *conn }

type ovhRecord struct {
	ID     uint64 `json:"id,omitempty"`
	Type   string `json:"fieldType"`
	Name   string `json:"subDomain"`
	Target string `json:"target"`
	TTL    int    `json:"ttl"`
}

func (a *ovhAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	var names []string
	if _, err := a.do(ctx, call{path: []string{"domain", "zone"}, out: &names}); err != nil {
		return hosted{}, false, err
	}
	var zones []hosted
	for _, n := range names {
		zones = append(zones, hosted{name: n, id: n})
	}
	z, ok := closest(candidates, zones)
	return z, ok, nil
}

func (a *ovhAPI) list(ctx context.Context, o owner) ([]entry, error) {
	var ids []uint64
	if _, err := a.do(ctx, call{path: []string{"domain", "zone", o.zone.id, "record"}, query: values("fieldType", "TXT", "subDomain", o.name), out: &ids}); err != nil {
		return nil, err
	}
	if len(ids) > pageSize {
		return nil, a.refused("the challenge name has more TXT records than VERNIMP reads")
	}
	var entries []entry
	for _, id := range ids {
		var r ovhRecord
		status, err := a.do(ctx, call{path: []string{"domain", "zone", o.zone.id, "record", strconv.FormatUint(id, 10)}, out: &r})
		if status == http.StatusNotFound {
			continue // removed since the listing
		}
		if err != nil {
			return nil, err
		}
		if r.ID != id || id == 0 {
			return nil, a.invalid()
		}
		if r.Type == "TXT" && o.relative(r.Name) {
			entries = append(entries, entry{id: strconv.FormatUint(id, 10), value: unquote(r.Target), raw: r.Target})
		}
	}
	return entries, nil
}

func (a *ovhAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	_, err := a.do(ctx, call{method: http.MethodPost, path: []string{"domain", "zone", o.zone.id, "record"},
		body: ovhRecord{Type: "TXT", Name: o.name, Target: quote(value), TTL: 60}})
	return err
}

func (a *ovhAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return gone(a.do(ctx, call{method: http.MethodDelete, path: []string{"domain", "zone", o.zone.id, "record", e.id}}))
}

func (a *ovhAPI) publish(ctx context.Context, z hosted) error {
	_, err := a.do(ctx, call{method: http.MethodPost, path: []string{"domain", "zone", z.id, "refresh"}})
	return err
}
