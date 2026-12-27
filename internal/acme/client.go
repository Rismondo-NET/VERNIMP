// Package acme runs the ACME order flow on lego's lower-level acme/api package:
// account handling, resumable orders and DNS-01 through the provider registry.
// lego's one-call Obtain is not used because it cannot resume an order.
package acme

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"time"

	legoacme "github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/acme/api"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const userAgent = "vernimp"

const errNS = "urn:ietf:params:acme:error:"

// client is a thin, context-aware, classified wrapper around lego's Core.
type client struct {
	core        *api.Core
	caProfileID string
	host        string
	// pause is the key of a rate limit of this directory (DirectoryPauseKey).
	pause          string
	now            func() time.Time
	seen           retryAfterBox
	directoryRetry string
}

// retryAfterBox keeps the Retry-After of the latest refusal that carried one,
// because lego's error value only has it for a problem type it knows.
type retryAfterBox struct {
	mu sync.Mutex
	v  string
}

func (b *retryAfterBox) set(v string) {
	b.mu.Lock()
	b.v = v
	b.mu.Unlock()
}

func (b *retryAfterBox) take() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	v := b.v
	b.v = ""
	return v
}

// responseObserver is told of every response with what the clock read when the
// request left and the answer arrived.
type responseObserver func(sent, received time.Time, h http.Header)

// ctxTransport attaches the step's context to requests lego builds without one,
// notes the Retry-After of an HTTP refusal and reports when each response came.
type ctxTransport struct {
	ctx     context.Context
	base    http.RoundTripper
	seen    *retryAfterBox
	now     func() time.Time
	observe responseObserver
}

func (t ctxTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	sent := t.now()
	resp, err := t.base.RoundTrip(r.WithContext(t.ctx))
	if err == nil && t.observe != nil {
		t.observe(sent, t.now(), resp.Header)
	}
	if err == nil && resp.StatusCode >= 400 {
		t.seen.set(resp.Header.Get("Retry-After"))
	}
	return resp, err
}

// dial fetches the directory and returns a client signing with key. hc must be
// a guarded client; it is copied because lego replaces its transport.
func dial(ctx context.Context, hc *http.Client, caProfileID, directoryURL, accountURL string, key crypto.Signer, now func() time.Time, observe responseObserver) (*client, error) {
	u, err := url.Parse(directoryURL)
	if err != nil || u.Scheme != "https" {
		return nil, remote.New(remote.Terminal, "CA directory URL must be https", err)
	}
	c := &client{caProfileID: caProfileID, host: u.Host, pause: DirectoryPauseKey(directoryURL), now: now}
	cp := *hc
	cp.Transport = ctxTransport{ctx: ctx, base: hc.Transport, seen: &c.seen, now: now, observe: observe}
	core, err := api.New(&cp, userAgent, directoryURL, accountURL, key)
	if err != nil {
		c.directoryRetry = c.seen.take()
		c.seen.set(c.directoryRetry)
		return c, c.classify("read CA directory", err, false)
	}
	c.core = core
	return c, nil
}

// classify turns a lego error into the shared outcome classes. write says
// whether the request could have changed something at the CA.
func (c *client) classify(what string, err error, write bool) error {
	if err == nil {
		return nil
	}
	lost := remote.Retryable
	if write {
		lost = remote.Unknown
	}
	if errors.Is(err, netguard.ErrRefused) {
		return addressRefusal(&remote.Error{Kind: remote.Terminal, Host: c.host, Err: err}, "caProfileId", c.caProfileID)
	}
	var rl *legoacme.RateLimitedError
	if errors.As(err, &rl) {
		return &remote.Error{Kind: remote.RateLimited, Host: c.host, Pause: c.pause, Msg: what + ": rate limited by the CA", RetryAfter: remote.ParseRetryAfter(rl.RetryAfter, c.now())}
	}
	var p *legoacme.ProblemDetails
	if !errors.As(err, &p) {
		return &remote.Error{Kind: lost, Host: c.host, Msg: what, Err: err}
	}
	e := &remote.Error{Host: c.host, Msg: what, Err: p}
	switch {
	case p.Type == errNS+"rateLimited": // whatever status it came with
		e.Kind, e.Pause = remote.RateLimited, c.pause
		e.RetryAfter = remote.ParseRetryAfter(c.seen.take(), c.now())
	case p.Type == errNS+"unauthorized" || p.Type == errNS+"accountDoesNotExist" ||
		p.Type == errNS+"externalAccountRequired" || p.HTTPStatus == http.StatusUnauthorized:
		e.Kind = remote.Unauthorized
		if c.caProfileID != "" {
			return cause.With(e, cause.CredentialRejected, map[string]any{"caProfileId": c.caProfileID, "endpoint": c.host})
		}
	case p.Type == errNS+"orderNotReady" || p.Type == errNS+"badNonce":
		e.Kind = remote.Retryable
	case p.HTTPStatus == http.StatusTooManyRequests:
		e.Kind, e.Pause = remote.RateLimited, c.pause
		e.RetryAfter = remote.ParseRetryAfter(c.seen.take(), c.now())
	case p.HTTPStatus >= 500:
		e.Kind = lost
	default:
		e.Kind = remote.Terminal
		return c.withIssuanceProblem(e, p)
	}
	return e
}

// Refusals can arrive as HTTP problems or inside a later order or
// challenge. Preserve the outcome and never infer policy from CA prose.
func (c *client) withIssuanceProblem(err error, p *legoacme.ProblemDetails) error {
	if p == nil {
		return err
	}
	var code string
	switch p.Type {
	case errNS + "rejectedIdentifier", errNS + "unsupportedIdentifier":
		code = cause.CANameRefused
	case errNS + "badCSR":
		code = cause.CACSRRefused
	case errNS + "caa":
		code = cause.CAAForbidden
	default:
		return err
	}
	evidence := map[string]any{"endpoint": c.host, "problem": p.Type}
	if c.caProfileID != "" {
		evidence["caProfileId"] = c.caProfileID
	}
	return cause.With(err, code, evidence)
}

// existingAccount asks the CA for the account of this client's key without
// creating one (RFC 8555 §7.3.1). It sends no External Account Binding, so it
// uses up no credential. found is false when the CA says it has none, and when
// it refuses to look without a binding (review R2-1): some CAs check for an
// External Account Binding before they look up the key, and parking the profile
// on that answer would stop it for good. The registration that follows then
// carries the binding, as it would have without this look-up.
func (c *client) existingAccount(hasBinding bool) (accountURL string, found bool, err error) {
	acc, err := c.core.Accounts.New(legoacme.Account{OnlyReturnExisting: true})
	var p *legoacme.ProblemDetails
	if errors.As(err, &p) {
		if p.Type == errNS+"accountDoesNotExist" {
			return "", false, nil
		}
		wantsBinding := p.Type == errNS+"externalAccountRequired" || p.Type == errNS+"unauthorized"
		if hasBinding && wantsBinding && (p.HTTPStatus == http.StatusBadRequest || p.HTTPStatus == http.StatusUnauthorized || p.HTTPStatus == http.StatusForbidden) {
			return "", false, nil
		}
	}
	if err != nil {
		return "", false, c.classify("look for the account", err, false)
	}
	if acc.Location == "" {
		return "", false, remote.Errorf(remote.Retryable, "look for the account: no account URL returned")
	}
	return acc.Location, true, nil
}

// register creates the account, or returns the existing one for the same key.
// eab is nil for a CA profile without an External Account Binding credential.
func (c *client) register(contact string, eab *externalAccount) (string, error) {
	req := legoacme.Account{TermsOfServiceAgreed: true}
	if contact != "" {
		req.Contact = []string{"mailto:" + contact}
	}
	var acc legoacme.ExtendedAccount
	var err error
	if eab == nil {
		acc, err = c.core.Accounts.New(req)
	} else {
		acc, err = c.core.Accounts.NewEAB(req, eab.kid, string(eab.key.Reveal()))
	}
	if err != nil {
		return "", c.refusedRegistration(err, eab)
	}
	if acc.Location == "" {
		return "", remote.Errorf(remote.Retryable, "register account: no account URL returned")
	}
	return acc.Location, nil
}

func (c *client) checkOrderProfile(profile string) error {
	if profile != "" {
		if _, advertised := c.core.GetDirectory().Meta.Profiles[profile]; !advertised {
			return cause.With(remote.Errorf(remote.Terminal, "the ACME directory does not advertise the selected profile"),
				cause.ACMEProfileUnavailable, map[string]any{"profile": profile})
		}
	}
	return nil
}

func (c *client) newOrder(names []string, replaces, profile string) (legoacme.ExtendedOrder, error) {
	o, err := c.core.Orders.NewWithOptions(names, &api.OrderOptions{ReplacesCertID: replaces, Profile: profile})
	if err != nil {
		return o, c.classify("create order", err, true)
	}
	if o.Location == "" {
		return o, remote.Errorf(remote.Unknown, "create order: no order URL returned")
	}
	return o, nil
}

func (c *client) order(orderURL string) (legoacme.ExtendedOrder, error) {
	o, err := c.core.Orders.Get(orderURL)
	return o, c.classify("read order", err, false)
}

func (c *client) authorization(u string) (legoacme.Authorization, error) {
	a, err := c.core.Authorizations.Get(u)
	return a, c.classify("read authorization", err, false)
}

// txtValue is the DNS-01 record value for a challenge token (RFC 8555 §8.4).
func (c *client) txtValue(token string) (string, error) {
	ka, err := c.core.GetKeyAuthorization(token)
	if err != nil {
		return "", remote.New(remote.Terminal, "key authorization", err)
	}
	sum := sha256.Sum256([]byte(ka))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// answer is what a challenge of the method has to be answered with: the key
// authorization itself, or for DNS-01 ("") its digest as a TXT value.
func (c *client) answer(method, token string) (string, error) {
	if method == "" {
		return c.txtValue(token)
	}
	ka, err := c.core.GetKeyAuthorization(token)
	if err != nil {
		return "", remote.New(remote.Terminal, "key authorization", err)
	}
	return ka, nil
}

func (c *client) accept(challengeURL string) error {
	_, err := c.core.Challenges.New(challengeURL)
	return c.classify("respond to challenge", err, true)
}

func (c *client) finalize(finalizeURL string, csr []byte) error {
	_, err := c.core.Orders.UpdateForCSR(finalizeURL, csr)
	return c.classify("finalize order", err, true)
}

func (c *client) certificate(certURL string) ([]byte, error) {
	cert, _, err := c.core.Certificates.Get(certURL, true)
	return cert, c.classify("download certificate", err, false)
}
