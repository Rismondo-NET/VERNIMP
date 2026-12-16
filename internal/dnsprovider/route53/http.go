package route53

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/sigv4"
)

func invalidResponse(write bool) error {
	if write {
		return cause.With(&remote.Error{Kind: remote.Unknown, Host: host, Msg: "Route 53 did not confirm the change"}, cause.DNSWriteUnknown, nil)
	}
	return cause.With(&remote.Error{Kind: remote.Retryable, Host: host, Msg: "Route 53 returned an incomplete response"}, cause.DNSResponseInvalid, nil)
}

func (p *provider) call(ctx context.Context, suffix string, body []byte, out any) error {
	write := body != nil
	method := http.MethodGet
	if write {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+host+"/2013-04-01/hostedzone/"+p.id+suffix, bytes.NewReader(body))
	if err != nil {
		return remote.Errorf(remote.Terminal, "Invalid Route 53 request")
	}
	if write {
		req.Header.Set("Content-Type", "application/xml")
	}
	if sigv4.SignRoute53(req, body, p.now(), p.creds) != nil {
		return remote.Errorf(remote.Terminal, "Could not sign the Route 53 request")
	}
	res, err := p.client.Do(req)
	if err != nil {
		if errors.Is(err, netguard.ErrRefused) {
			return remote.New(remote.Terminal, "The network policy refused the Route 53 endpoint", netguard.Refusal(err))
		}
		if write {
			return invalidResponse(true)
		}
		return cause.With(&remote.Error{Kind: remote.Retryable, Host: host, Msg: "Cannot reach Route 53"}, cause.DNSProviderUnavailable, nil)
	}
	defer res.Body.Close()
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	defer clear(data)
	if res.StatusCode != http.StatusOK {
		if err != nil || len(data) > limit {
			data = nil
		}
		return p.failure(res, data, write)
	}
	if err != nil || len(data) > limit || xml.Unmarshal(data, out) != nil {
		return invalidResponse(write)
	}
	return nil
}

// Never expose a transport error, service message, record contents or request
// headers. Retries belong to the scheduler and always start with readback.
func (p *provider) failure(res *http.Response, data []byte, write bool) error {
	status := res.StatusCode
	now := p.now()
	retry := res.Header.Get("Retry-After")
	e := remote.FromStatus(status, retry, now, host, "Route 53 refused the request", write)
	if status == http.StatusBadRequest {
		var problem struct {
			Code string `xml:"Error>Code"`
		}
		if xml.Unmarshal(data, &problem) == nil {
			switch problem.Code {
			case "Throttling", "ThrottlingException", "PriorRequestNotComplete":
				e.Kind = remote.RateLimited
			case "InvalidChangeBatch":
				if write {
					if e.RetryAfter = remote.ParseRetryAfter(retry, now); e.RetryAfter > 0 {
						// Respect the pause instead of issuing an immediate diagnostic GET.
						e.Kind = remote.Retryable
					}
					return cause.With(e, cause.DNSChangeRejected, nil)
				}
			case "ExpiredToken", "InvalidClientTokenId", "SignatureDoesNotMatch", "AccessDenied":
				e.Kind = remote.Unauthorized
			}
		}
	}
	if status == http.StatusRequestTimeout || status >= 200 && status < 400 {
		e.Kind = remote.Retryable
		if write {
			e.Kind = remote.Unknown
		}
	}
	var code string
	switch e.Kind {
	case remote.Unknown:
		code = cause.DNSWriteUnknown
	case remote.Retryable:
		code = cause.DNSProviderUnavailable
	case remote.Unauthorized:
		code = cause.DNSProviderAuth
	case remote.RateLimited:
		code = cause.DNSProviderThrottled
	default:
		return e
	}
	e.RetryAfter = remote.ParseRetryAfter(retry, now)
	return cause.With(e, code, nil)
}
