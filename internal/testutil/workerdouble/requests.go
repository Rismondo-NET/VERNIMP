package workerdouble

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// RequestCodeHeader carries the short code an agent shows on its host so that
// someone at the host can ask the console for a certificate without signing in.
const RequestCodeHeader = "Vernimp-Request-Code"

// RequestCodeLength and RequestCodeAlphabet describe a well-formed code: no
// separator, no lower case, and none of the characters people confuse
// (0/O, 1/I).
const (
	RequestCodeLength   = 10
	RequestCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

// ValidRequestCode reports whether code has the published form. It says
// nothing about whether the console still accepts it.
func ValidRequestCode(code string) bool {
	if len(code) != RequestCodeLength {
		return false
	}
	for i := 0; i < len(code); i++ {
		if strings.IndexByte(RequestCodeAlphabet, code[i]) < 0 {
			return false
		}
	}
	return true
}

// PollRequestCode polls as the agent does and returns the request code the
// console put on the answer, if any, with the status. A lease offered with it
// is recorded in Last and Trace as Poll records it; the caller decides whether
// to work on it. The error never contains the code.
func (d *Double) PollRequestCode(ctx context.Context) (string, int, error) {
	body := map[string]any{"agent_version": "1.0.0-test"}
	if d.Linux != nil {
		body["linux"] = d.Linux
	}
	status, header, raw, err := d.exchange(ctx, prefix+"poll", body, &d.Peer)
	if err != nil {
		return "", status, err
	}
	d.Features = header.Get("Vernimp-Worker-Features")
	destinations := header.Values("Vernimp-Request-Destinations")
	if len(destinations) > 1 {
		return "", status, errors.New("poll answer carries more than one destination list")
	}
	d.RequestDestinations = header.Get("Vernimp-Request-Destinations")
	if len(header.Values("Vernimp-Request-Status")) > 1 {
		return "", status, errors.New("poll answer carries more than one request status")
	}
	d.RequestStatus = header.Get("Vernimp-Request-Status")
	codes := header.Values(RequestCodeHeader)
	if len(codes) > 1 {
		return "", status, errors.New("poll answer carries more than one request code")
	}
	code := ""
	if len(codes) == 1 {
		code = codes[0]
	}
	if status == http.StatusOK {
		var l Lease
		if err := json.Unmarshal(raw, &l); err != nil {
			return code, status, errors.New("poll lease is not JSON")
		}
		l.Features = d.Features
		if err := l.Operation.Validate(); err != nil {
			return code, status, err
		}
		d.record(l)
	}
	return code, status, nil
}

// RequestCertificate asks the console, over the agent's own mTLS channel, for a
// certificate for this host. It sends neither a code nor a hostname: the
// client certificate says who is asking.
func (d *Double) RequestCertificate(ctx context.Context, destination string) (int, []byte, error) {
	status, _, raw, err := d.exchange(ctx, prefix+"certificate-requests", map[string]string{"destination": destination}, &d.Peer)
	return status, raw, err
}

// exchange is Request with the answer's headers.
func (d *Double) exchange(ctx context.Context, path string, body any, peer *tls.Certificate) (int, http.Header, []byte, error) {
	status, b, header, err := d.request(ctx, path, body, peer)
	return status, header, b, err
}
