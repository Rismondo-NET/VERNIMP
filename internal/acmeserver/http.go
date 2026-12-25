package acmeserver

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Rismondo-NET/VERNIMP/internal/ratelimit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const maxJWSBytes = 256 << 10

type Problem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

func (p *Problem) Error() string { return p.Detail }
func problem(code int, kind, detail string) *Problem {
	return &Problem{"urn:ietf:params:acme:error:" + kind, detail, code}
}

// retiredCA answers a client of a CA that no longer issues.
var retiredCA = problem(403, "unauthorized", "the issuing CA was retired; use a directory of another CA")

func malformed(detail string) *Problem { return problem(400, "malformed", detail) }

var (
	badNonce        = problem(400, "badNonce", "use a fresh Replay-Nonce")
	unauthorized    = problem(403, "unauthorized", "this account does not control the requested resource")
	missingAccount  = problem(400, "accountDoesNotExist", "the account key is not registered for this profile")
	missingResource = problem(404, "malformed", "the requested resource does not exist")
	rateLimited     = problem(429, "rateLimited", "this request exceeded a rate limit")
	pausedProblem   = problem(503, "serverInternal", "enrollment is paused for maintenance")
	internalProblem = problem(500, "serverInternal", "the enrollment request could not be completed")
)

type response struct {
	status                     int
	body                       any
	location, link, retryAfter string
	chain                      string
}

func (res response) write(w http.ResponseWriter) {
	if res.location != "" {
		w.Header().Set("Location", res.location)
	}
	if res.link != "" {
		w.Header().Add("Link", res.link)
	}
	if res.retryAfter != "" {
		w.Header().Set("Retry-After", res.retryAfter)
	}
	if res.chain != "" {
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.WriteHeader(res.status)
		_, _ = io.WriteString(w, res.chain)
		return
	}
	if p, ok := res.body.(*Problem); ok {
		w.Header().Set("Content-Type", "application/problem+json")
		res.status = p.Status
	} else if res.body != nil {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(res.status)
	if res.body != nil {
		_ = json.NewEncoder(w).Encode(res.body)
	}
}

// Missing is shared by the split edge and a selected profile. Neither a
// directory URL nor a fresh challenge nonce accompanies a routing miss.
func Missing(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Del("Replay-Nonce")
	w.Header().Del("Link")
	response{body: missingResource}.write(w)
}

func (s *Server) writeProblem(w http.ResponseWriter, route, profile string, err error) {
	var p *Problem
	if !errors.As(err, &p) {
		p = internalProblem
		if errors.Is(err, store.ErrNotFound) {
			p = missingResource
		} else if errors.As(err, new(*store.RetiredError)) {
			p = retiredCA
		}
	}
	if s.ca.Environments.TenantNetworks != nil && (p == missingResource || p == unauthorized || p == missingAccount) {
		Missing(w)
		return
	}
	s.opts.Log.Warn("ACME request failed", "route", route, "profile", profile, "error_class", p.Type)
	res := response{body: p}
	if p == rateLimited {
		res.retryAfter = "3600"
	}
	if p == pausedProblem {
		res.retryAfter = "60"
	}
	res.write(w)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	route, profile := "unknown", ""
	writeFailure := func(err error) {
		if errors.Is(err, badNonce) && profile != "" {
			n, _ := s.createNonce(r.Context(), profile)
			w.Header().Set("Replay-Nonce", n)
		}
		s.writeProblem(w, route, profile, err)
	}
	if r.TLS == nil || s.opts.Origin == "" {
		writeFailure(missingResource)
		return
	}
	parts := strings.Split(r.URL.Path, "/")
	if (len(parts) != 4 && len(parts) != 5) || parts[0] != "" || parts[1] != "acme" || parts[2] == "" ||
		r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeFailure(missingResource)
		return
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if allowed, wait := s.source.Allow(ratelimit.SourceKey(host)); !allowed {
		response{body: rateLimited, retryAfter: seconds(wait)}.write(w)
		return
	}
	endpoint := parts[3]
	switch endpoint {
	case "directory", "new-nonce", "new-account", "account", "new-order", "orders", "order", "authz", "challenge", "finalize", "certificate", "revoke-cert", "key-change":
		route = endpoint
	}
	ctx := r.Context()
	p, err := s.getProfile(ctx, s.db(), parts[2])
	if err != nil {
		writeFailure(err)
		return
	}
	profile = p.ID
	if p.ActivationPending {
		writeFailure(missingResource)
		return
	}
	base := s.base(p.ID)
	n, err := s.createNonce(ctx, p.ID)
	if err != nil {
		writeFailure(err)
		return
	}
	w.Header().Set("Replay-Nonce", n)
	w.Header().Add("Link", "<"+base+"/directory>;rel=\"index\"")
	switch {
	case len(parts) == 4 && route == "directory" && r.Method == http.MethodGet:
		response{status: 200, body: map[string]any{
			"newNonce": base + "/new-nonce", "newAccount": base + "/new-account", "newOrder": base + "/new-order",
			"revokeCert": base + "/revoke-cert", "keyChange": base + "/key-change", "meta": map[string]bool{"externalAccountRequired": true},
		}}.write(w)
		return
	case len(parts) == 4 && route == "new-nonce" && r.Method == http.MethodHead:
		w.WriteHeader(http.StatusOK)
		return
	case len(parts) == 4 && route == "new-nonce" && r.Method == http.MethodGet:
		w.WriteHeader(http.StatusNoContent)
		return
	case r.Method != http.MethodPost:
		w.Header().Set("Allow", "POST")
		writeFailure(problem(http.StatusMethodNotAllowed, "malformed", "this resource requires POST"))
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/jose+json" {
		writeFailure(problem(415, "malformed", "content type must be application/jose+json"))
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxJWSBytes))
	if err != nil {
		writeFailure(malformed("invalid or oversized signed request"))
		return
	}
	algs := accountAlgorithms
	if route == "revoke-cert" {
		algs = []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.RS256}
	}
	j, err := parseJWS(b, algs)
	if err != nil {
		writeFailure(err)
		return
	}
	h := j.Signatures[0].Protected
	canonical := s.opts.Origin + r.URL.Path
	if protectedURL(h) != canonical {
		writeFailure(malformed("the protected URL does not match the request"))
		return
	}
	req := signedRequest{ctx: ctx, profile: p, base: base, route: route}
	if len(parts) == 5 {
		req.id = parts[4]
	}
	if err := s.verifyRequest(&req, j); err != nil {
		writeFailure(err)
		return
	}
	if err := s.consumeNonce(ctx, p.ID, h.Nonce); err != nil {
		writeFailure(err)
		return
	}
	out, err := s.dispatchSigned(req)
	if err != nil {
		var pErr *Problem
		if errors.As(err, &pErr) && pErr.Type == "urn:ietf:params:acme:error:rejectedIdentifier" {
			if auditErr := s.auditRejectedOrder(ctx, req.account.ID, p.ID); auditErr != nil {
				err = auditErr
			}
		}
		writeFailure(err)
		return
	}
	out.write(w)
}

type signedRequest struct {
	ctx             context.Context
	tx              *sql.Tx
	profile         Profile
	account         Account
	jwk             *jose.JSONWebKey
	thumb           string
	payload         []byte
	base, route, id string
}

func (r *signedRequest) activeAccount(q store.Querier, id string) (Account, error) {
	a, err := getAccount(r.ctx, q, r.profile.ID, id)
	if errors.Is(err, store.ErrNotFound) {
		return Account{}, missingAccount
	}
	if err != nil {
		return Account{}, err
	}
	if a.Status != "valid" {
		return Account{}, unauthorized
	}
	return a, nil
}

func (r *signedRequest) refreshAccount() error {
	if r.account.ID == "" {
		return nil
	}
	// A key rollover or deactivation can commit after signature verification.
	// Check the signing key and state again under the write lock.
	a, err := r.activeAccount(r.tx, r.account.ID)
	if err != nil {
		return err
	}
	if a.Thumbprint != r.thumb {
		return unauthorized
	}
	r.account = a
	return nil
}

func (s *Server) dispatchSigned(r signedRequest) (response, error) {
	var out response
	err := s.ca.DB.Tx(r.ctx, func(tx *sql.Tx) error {
		r.tx = tx
		if err := r.refreshAccount(); err != nil {
			return err
		}
		var err error
		out, err = s.dispatch(r)
		return err
	})
	return out, err
}

func (s *Server) verifyRequest(r *signedRequest, j *jose.JSONWebSignature) error {
	h := j.Signatures[0].Protected
	switch {
	case h.JSONWebKey != nil && h.KeyID == "" && (r.route == "new-account" || r.route == "revoke-cert"):
		r.jwk = h.JSONWebKey
	case h.JSONWebKey == nil && h.KeyID != "" && r.route != "new-account":
		prefix := r.base + "/account/"
		id, ok := strings.CutPrefix(h.KeyID, prefix)
		if !ok || id == "" {
			return missingAccount
		}
		a, err := r.activeAccount(s.db(), id)
		if err != nil {
			return err
		}
		r.account = a
		r.jwk = &a.key
	default:
		return malformed("use exactly one protected JWK or account URL for this action")
	}
	if r.route == "revoke-cert" && r.account.ID == "" {
		if !r.jwk.IsPublic() || !r.jwk.Valid() {
			return unauthorized
		}
	} else {
		if h.Algorithm == string(jose.ES384) {
			return unauthorized
		}
		hash, err := thumbprint(r.jwk)
		if err != nil {
			return err
		}
		r.thumb = hash
	}
	payload, err := j.Verify(r.jwk.Key)
	if err != nil {
		return unauthorized
	}
	r.payload = payload
	return nil
}

func (s *Server) dispatch(r signedRequest) (response, error) {
	switch r.route {
	case "new-account", "new-order", "key-change", "revoke-cert":
		if r.id != "" {
			return response{}, missingResource
		}
	case "account", "orders", "order", "authz", "challenge", "finalize", "certificate":
		if r.id == "" {
			return response{}, missingResource
		}
	default:
		return response{}, missingResource
	}
	switch r.route {
	case "new-account":
		return s.newAccount(r)
	case "account":
		return s.updateAccount(r)
	case "new-order":
		return s.newOrder(r)
	case "orders":
		return s.accountOrders(r)
	case "order":
		return s.getOrderResponse(r)
	case "authz":
		return s.authorizationResponse(r)
	case "challenge":
		return s.challengeResponse(r)
	case "finalize":
		return s.finalize(r)
	case "certificate":
		return s.certificateResponse(r)
	case "revoke-cert":
		return s.revokeCert(r)
	case "key-change":
		return s.keyChange(r)
	}
	return response{}, missingResource
}

func postAsGet(r signedRequest) error {
	if len(r.payload) != 0 {
		return malformed("use an empty payload for POST-as-GET")
	}
	return nil
}

func seconds(d time.Duration) string {
	return strconv.FormatInt(max(1, int64((d+time.Second-1)/time.Second)), 10)
}
