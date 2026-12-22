package recordapi

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func (p *provider) failure(kind remote.Kind, code, message string) error {
	return fail(p.name, p.host, kind, code, message)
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
	res, err := p.client.Do(req)
	if err != nil {
		return response{}, 0, transportError(p.name, p.host, err, write)
	}
	defer res.Body.Close()
	status := res.StatusCode
	if status < 200 || status >= 300 {
		return response{}, status, statusError(p.name, p.host, res, quotaReset{header: p.resetHeader}, write, p.now())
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
	return response{}, status, unusable(p.name, p.host, res, write, p.now())
}
