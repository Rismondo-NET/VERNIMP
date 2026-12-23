package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// idempotentCreates are the requests that create an object and so answer a repeat
// with a name conflict when the first answer was lost. With an Idempotency-Key
// the repeat gets the first answer.
var idempotentCreates = map[string]bool{
	"POST /api/v1/requests":                      true,
	"POST /api/v1/ca-profiles":                   true,
	"POST /api/v1/issuing-cas":                   true,
	"POST /api/v1/issuing-cas/subordinate":       true,
	"POST /api/v1/dns-profiles":                  true,
	"POST /api/v1/connection-profiles":           true,
	"POST /api/v1/certificates":                  true,
	"POST /api/v1/consumers":                     true,
	"POST /api/v1/customer-reports":              true,
	"POST /api/v1/consumers/{id}/bindings":       true,
	"POST /api/v1/consumers/{id}/move":           true,
	"POST /api/v1/certificates/{id}/replacement": true,
	"POST /api/v1/certificates/{id}/revisions":   true,

	"POST /api/v1/ca-profiles/{id}/templates": true,
}

// Giving an approval is not among them, on purpose. An approval is one decision
// of a person who has just typed the password again; a repeat must be a second
// decision, not the replay of a stored answer, which could also show an
// approval as active after it was revoked.

// idempotently wraps the handler of a create. Without a key nothing changes.
// With one, the answer of the first success is kept under (user, request, key)
// for store.IdempotentLifetime: the same key and the same body gets that answer
// again, with Idempotent-Replay, and no second object; the same key with another
// body is a conflict, since a key names one request.
func (s *Server) idempotently(rt route, handle func(*call) (int, any, error)) func(*call) (int, any, error) {
	return func(c *call) (int, any, error) {
		key, err := c.key()
		if err != nil || key == "" || s.RequestDigest == nil {
			if err != nil {
				return failed(err)
			}
			return handle(c)
		}
		body, err := io.ReadAll(c.r.Body)
		if err != nil {
			return failed(err)
		}
		c.r.Body = io.NopCloser(bytes.NewReader(body))
		// Keyed, not a plain hash: these bodies carry DNS and device tokens.
		hash, err := s.RequestDigest(append([]byte(c.r.URL.Path+"\n"), body...))
		if err != nil {
			return failed(err)
		}
		route := rt.method + " " + rt.path
		ctx, now := c.r.Context(), s.Clock.Now()
		kept, found, err := store.GetIdempotentAnswer(ctx, s.db(), c.user.ID, route, key, now)
		if err != nil {
			return failed(err)
		}
		if found {
			if kept.RequestHash != hash {
				return failed(fmt.Errorf("%w: this Idempotency-Key was used for a different request; a key names one request", lifecycle.ErrConflict))
			}
			c.w.Header().Set("Idempotent-Replay", "true")
			return kept.Status, rawBody{contentType: "application/json", data: []byte(kept.Response)}, nil
		}
		status, out, err := handle(c)
		if err != nil || out == nil {
			return status, out, err
		}
		if encoded, merr := json.Marshal(out); merr == nil {
			if perr := store.PutIdempotentAnswer(ctx, s.db(), c.user.ID, route, key, store.IdempotentAnswer{RequestHash: hash, Status: status, Response: string(encoded)}, now); perr != nil {
				s.Log.Error("keeping the answer of a create failed", "error", perr.Error())
			}
		}
		return status, out, nil
	}
}
