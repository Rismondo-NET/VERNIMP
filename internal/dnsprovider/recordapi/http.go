package recordapi

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func (p *provider) failure(kind remote.Kind, code, message string) error {
	return cause.With(&remote.Error{Kind: kind, Host: p.host, Msg: p.name + ": " + message}, code, nil)
}

type operation struct {
	method, id, cursor string
	page               int // positive for a listing
	body               []byte
}

// request never forwards a response body, a cursor or a transport error to
// logs or callers. A write whose response cannot be trusted needs read-back.
func (p *provider) request(ctx context.Context, t target, op operation) (response, int, error) {
	method, body := op.method, op.body
	u := p.base.JoinPath(t.zone, "records", op.id)
	if op.page > 0 {
		q := p.query(t, op.page, op.cursor)
		q.Set("per_page", strconv.Itoa(pageSize))
		u.RawQuery = q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return response{}, 0, p.failure(remote.Terminal, cause.DNSUpdateRefused, "invalid API request")
	}
	req.Header.Set("Authorization", "Bearer "+string(p.token.Reveal()))
	req.Header.Set("Accept", "application/json")
	if len(body) != 0 || p.alwaysJSON {
		req.Header.Set("Content-Type", "application/json")
	}
	write := method != http.MethodGet
	var retryAfter string
	uncertain := func(code, message string) error {
		kind := remote.Retryable
		if write {
			kind, code, message = remote.Unknown, cause.DNSWriteUnknown, "the API did not confirm the change"
		}
		return cause.With(&remote.Error{Kind: kind, Host: p.host, Msg: p.name + ": " + message,
			RetryAfter: remote.ParseRetryAfter(retryAfter, p.now())}, code, nil)
	}
	res, err := p.client.Do(req)
	if err != nil {
		if marker := netguard.Refusal(err); marker != nil {
			return response{}, 0, cause.With(&remote.Error{Kind: remote.Terminal, Host: p.host, Msg: p.name + ": the network policy refused the endpoint", Err: marker}, cause.DNSUpdateRefused, nil)
		}
		return response{}, 0, uncertain(cause.DNSProviderUnavailable, "could not reach the API")
	}
	defer res.Body.Close()
	status := res.StatusCode
	retryAfter = res.Header.Get("Retry-After")
	if status == http.StatusRequestTimeout {
		return response{}, status, uncertain(cause.DNSProviderUnavailable, "the API request timed out")
	}
	if status < 200 || status >= 300 {
		now := p.now()
		e := remote.FromStatus(status, retryAfter, now, p.host, p.name+" record request", write)
		code := cause.DNSUpdateRefused
		switch e.Kind {
		case remote.Unauthorized:
			code = cause.DNSProviderAuth
		case remote.RateLimited:
			code = cause.DNSProviderThrottled
			// Some hourly quotas omit Retry-After. Honour the later deadline
			// and cap the wait before converting seconds to a duration.
			if p.resetHeader != "" {
				if reset, err := strconv.ParseInt(res.Header.Get(p.resetHeader), 10, 64); err == nil && reset > now.Unix() {
					seconds := min(reset-now.Unix(), int64(24*time.Hour/time.Second))
					e.RetryAfter = max(e.RetryAfter, time.Duration(seconds)*time.Second)
				}
			}
		case remote.Retryable:
			code = cause.DNSProviderUnavailable
		case remote.Unknown:
			code = cause.DNSWriteUnknown
		}
		return response{}, status, cause.With(e, code, nil)
	}
	if method == http.MethodDelete && status == http.StatusNoContent {
		return response{}, status, nil
	}
	if method == http.MethodGet && status == http.StatusOK || method == http.MethodPost && status == http.StatusCreated {
		data, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
		defer clear(data)
		if err == nil && len(data) <= maxBody {
			if decoded, err := p.decode(data, t, op.page); err == nil {
				return decoded, status, nil
			}
		}
	}
	return response{}, status, uncertain(cause.DNSResponseInvalid, "the API returned an unusable response")
}
