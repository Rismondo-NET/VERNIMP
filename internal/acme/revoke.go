package acme

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"

	legoacme "github.com/go-acme/lego/v4/acme"

	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Enforce a single signed POST even if the ACME library would recover a
// bad nonce. A redirect or another 2xx is not proof of revocation.
type revokeTransport struct {
	base   http.RoundTripper
	sent   atomic.Bool
	status atomic.Int32
}

func (t *revokeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodPost {
		return t.base.RoundTrip(req)
	}
	if !t.sent.CompareAndSwap(false, true) {
		return nil, errors.New("ACME revocation already attempted")
	}
	resp, err := t.base.RoundTrip(req)
	if err == nil {
		t.status.Store(int32(resp.StatusCode))
	}
	return resp, err
}

// RevokeOwned runs only after a committed version-specific intent. Use the
// existing account key directly. No registration, key creation or new order.
func (s *Issuer) RevokeOwned(ctx context.Context, ca store.CAProfile, der []byte, reason int) string {
	sec, err := s.Keys.Get(ctx, s.DB.SQL(), ca.AccountKeySecretID, ca.ID, keystore.PurposeAccountKey)
	if err != nil {
		return "not_sent"
	}
	defer sec.Zero()
	key, err := pki.ParsePKCS8(sec)
	if err != nil {
		return "not_sent"
	}
	hc, err := s.caHTTPClient(ca)
	if err != nil {
		return "not_sent"
	}
	tr := &revokeTransport{base: hc.Transport}
	hc.Transport = tr
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	cl, err := dial(ctx, hc, ca.ID, ca.DirectoryURL, ca.AccountURL, key, s.Clock.Now, nil)
	if err != nil {
		return "not_sent"
	}
	endpoint, err := url.Parse(cl.core.GetDirectory().RevokeCertURL)
	directory, _ := url.Parse(ca.DirectoryURL)
	if err != nil || endpoint.Scheme != "https" || endpoint.User != nil || !strings.EqualFold(endpoint.Host, directory.Host) {
		return "not_sent"
	}
	code := uint(reason)
	err = cl.core.Certificates.Revoke(legoacme.RevokeCertMessage{Certificate: base64.RawURLEncoding.EncodeToString(der), Reason: &code})
	status := tr.status.Load()
	if !tr.sent.Load() {
		return "not_sent"
	}
	if err == nil && status == http.StatusOK {
		return "revoked"
	}
	var problem *legoacme.ProblemDetails
	if status >= 400 && status < 500 && errors.As(err, &problem) {
		if problem.Type == errNS+"alreadyRevoked" {
			return "revoked"
		}
		if strings.HasPrefix(problem.Type, errNS) {
			return "rejected"
		}
	}
	// Never expose CA prose or transport details to the journal or operator.
	return "unknown"
}
