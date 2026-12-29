package recordapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- DNS Made Easy requires HMAC-SHA1
	"encoding/hex"
	"net/http"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// DNSMadeEasy uses managed domains and individual domain records.
// https://api-docs.dnsmadeeasy.com/
func DNSMadeEasy() dnsprovider.Definition { return dnsMadeEasy().definition() }

func dnsMadeEasy() service {
	return service{
		id: "dnsmadeeasy", name: "DNS Made Easy", hosts: []string{"api.dnsmadeeasy.com"},
		fields: []dnsprovider.Field{
			{Name: "api_key", Description: "DNS Made Easy API key", Secret: true, Required: true},
			{Name: "secret_key", Description: "DNS Made Easy secret key", Secret: true, Required: true, Hint: "Use a separate account with only the validation domains."},
		},
		help: "VERNIMP creates one TXT record in the default location and deletes only that record.",
		connect: func(s *session) (zoneAPI, error) {
			c := s.open(s.service.hosts[0], "/V2.0/dns/managed")
			c.headers.Set("X-Dnsme-ApiKey", s.cred["api_key"])
			c.headers.Set("Content-Type", "application/json")
			c.authorize = func(_ context.Context, r *http.Request, _ []byte) error {
				date := c.now().UTC().Format(http.TimeFormat)
				mac := hmac.New(sha1.New, []byte(s.cred["secret_key"]))
				mac.Write([]byte(date))
				r.Header.Set("X-Dnsme-RequestDate", date)
				r.Header.Set("X-Dnsme-Hmac", hex.EncodeToString(mac.Sum(nil)))
				return nil
			}
			return &madeEasyAPI{c}, nil
		},
	}
}

type madeEasyAPI struct{ *conn }

// Do not send the next page or a write when the last request used the quota.
// The API specifies a rolling window and no reset time.
func (a *madeEasyAPI) readPage(ctx context.Context, r call) error {
	var headers http.Header
	r.headers = &headers
	if _, err := a.do(ctx, r); err != nil {
		return err
	}
	if headers.Get("X-Dnsme-RequestsRemaining") == "0" {
		return cause.With(&remote.Error{Kind: remote.RateLimited, Host: a.base.Host, RetryAfter: 5 * time.Minute, Msg: "DNS Made Easy: the API request limit was reached"}, cause.DNSProviderThrottled, nil)
	}
	return nil
}

func (a *madeEasyAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	// The domain endpoint returns all domains. Only records support rows/page.
	var out struct {
		TotalRecords *int
		Data         []struct {
			Name string
			ID   uint64
		}
	}
	if err := a.readPage(ctx, call{slash: true, out: &out}); err != nil {
		return hosted{}, false, err
	}
	if out.Data == nil || out.TotalRecords == nil || len(out.Data) != *out.TotalRecords {
		return hosted{}, false, a.invalid()
	}
	var zones []hosted
	for _, d := range out.Data {
		if d.ID == 0 || d.Name == "" {
			return hosted{}, false, a.invalid()
		}
		zones = append(zones, hosted{name: d.Name, id: strconv.FormatUint(d.ID, 10)})
	}
	z, ok := closest(candidates, zones)
	return z, ok, nil
}

func (a *madeEasyAPI) list(ctx context.Context, o owner) ([]entry, error) {
	l, t := listing{conn: a.conn}, tally{conn: a.conn}
	err := a.pages(func(page int) (bool, error) {
		var out struct {
			Page, TotalRecords *int
			Data               []struct {
				ID                             uint64
				Name, Type, Value, GTDLocation string
				Source                         *int
				SourceID                       uint64
			}
		}
		q := values("type", "TXT", "rows", "100", "page", strconv.Itoa(page-1))
		if err := a.readPage(ctx, call{path: []string{o.zone.id, "records"}, query: q, out: &out}); err != nil {
			return false, err
		}
		if out.Page == nil || *out.Page != page-1 || out.TotalRecords == nil || out.Data == nil {
			return false, a.invalid()
		}
		for _, r := range out.Data {
			if r.Type != "TXT" {
				return false, a.invalid()
			}
			if !o.relative(r.Name) {
				continue
			}
			if r.Source == nil || r.GTDLocation == "" || r.ID == 0 {
				return false, a.invalid()
			}
			// Never delete a record inherited from a template or another location.
			if *r.Source == 1 && r.GTDLocation == "DEFAULT" {
				if strconv.FormatUint(r.SourceID, 10) != o.zone.id {
					return false, a.invalid()
				}
				l.add(identifier(strconv.FormatUint(r.ID, 10)), r.Value)
			}
		}
		return t.last(page, len(out.Data), *out.TotalRecords)
	})
	return l.result(err)
}

func (a *madeEasyAPI) add(ctx context.Context, o owner, value string, _ []entry) error {
	_, err := a.do(ctx, call{method: http.MethodPost, path: []string{o.zone.id, "records"}, slash: true,
		body: map[string]any{"name": o.name, "type": "TXT", "value": strconv.Quote(value), "ttl": 300, "gtdLocation": "DEFAULT"}})
	return err
}

func (a *madeEasyAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return gone(a.do(ctx, call{method: http.MethodDelete, path: []string{o.zone.id, "records", e.id}}))
}
