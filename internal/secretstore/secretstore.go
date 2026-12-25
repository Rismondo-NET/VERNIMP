// Package secretstore reads credentials from OpenBao or HashiCorp Vault at the
// moment they are used. Every read signs in, reads one secret and revokes its
// token. What it returns is kept nowhere; the caller uses it for one call.
package secretstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	callTimeout   = 10 * time.Second
	revokeTimeout = 5 * time.Second
	// OpenBao and Vault count refused sign-ins for 15 minutes and lock the role at
	// the fifth. One refusal in this time never gets there.
	signInPause = 20 * time.Minute
	maxAnswer   = 1 << 20
)

// Reader reads from the stores of one tenant.
type Reader struct {
	Keystore *keystore.Keystore
	Guard    *netguard.Guard
	// Policies are where a store may be: the device networks of the tenant, one
	// policy for each environment.
	Policies func() []netguard.Policy
	Clock    clock.Clock

	signIns sync.Map // identity of the sign-in to *signIns
}

// signIns are the sign-ins with one secret ID that no person asked for: one at a
// time, and none for a while after a refusal.
type signIns struct {
	turn    chan struct{}
	refused atomic.Pointer[refusedSignIn]
}

type refusedSignIn struct {
	until time.Time
	code  string
}

// Read is the hook of the keystore: the credential of one place, completed with
// what was typed.
func (r *Reader) Read(ctx context.Context, q store.Querier, place store.StoreCredential, typed vault.Secret) (vault.Secret, error) {
	st, signIn, err := r.load(ctx, q, place.StoreID)
	if err != nil {
		return vault.Secret{}, err
	}
	defer signIn.Zero()
	value, version, err := r.fetch(ctx, st, signIn, place, typed, false)
	if err != nil {
		return vault.Secret{}, err
	}
	remote.UseCredential(ctx, place.SecretID, version)
	return value, nil
}

// Refused records, in the transaction that marks a credential as refused, which
// version of the secret was sent. False means that the refusal is about another
// credential than secretID. The caller marks nothing then.
func Refused(ctx context.Context, tx *sql.Tx, secretID string) (bool, error) {
	if _, err := store.GetStoreCredential(ctx, tx, secretID); errors.Is(err, store.ErrNotFound) {
		return true, nil // it was typed
	} else if err != nil {
		return false, err
	}
	version, err := remote.UsedCredential(ctx, secretID)
	if err != nil || version == "" {
		return false, err
	}
	return true, store.RefuseStoreCredential(ctx, tx, secretID, version)
}

func (r *Reader) load(ctx context.Context, q store.Querier, id string) (store.SecretStore, vault.Secret, error) {
	for last := false; ; last = true {
		st, err := store.GetSecretStore(ctx, q, id)
		if err != nil {
			return st, vault.Secret{}, fmt.Errorf("secretstore: load: %w", err)
		}
		signIn, err := r.Keystore.Get(ctx, q, st.CredentialSecretID, st.ID, keystore.PurposeSecretStore)
		// The secret ID can be replaced between the two reads.
		if last || !errors.Is(err, store.ErrNotFound) {
			return st, signIn, err
		}
	}
}

// Fetch reads the credential of a place that need not be stored yet, with the
// version of the secret. A person asks for it.
func (r *Reader) Fetch(ctx context.Context, st store.SecretStore, signIn vault.Secret, place store.StoreCredential, typed vault.Secret) (vault.Secret, string, error) {
	return r.fetch(ctx, st, signIn, place, typed, true)
}

func (r *Reader) fetch(ctx context.Context, st store.SecretStore, signIn vault.Secret, place store.StoreCredential, typed vault.Secret, asked bool) (vault.Secret, string, error) {
	got, err := r.read(ctx, st, signIn, place.Mount, place.Path, asked)
	if err != nil {
		return vault.Secret{}, "", err
	}
	defer got.zero()
	value, field, colon, err := compose(place, typed, got.fields)
	if field != "" {
		code := cause.SecretStoreFieldMissing
		if colon {
			code = cause.SecretStoreFieldColon
		}
		return vault.Secret{}, "", failure(st, code, nil, "storePath", place.Mount+"/"+place.Path, "storeField", field)
	}
	return value, got.version, err
}

// Version is the version of the secret that a store holds now.
func (r *Reader) Version(ctx context.Context, q store.Querier, place store.StoreCredential) (string, error) {
	st, signIn, err := r.load(ctx, q, place.StoreID)
	if err != nil {
		return "", err
	}
	defer signIn.Zero()
	got, err := r.read(ctx, st, signIn, place.Mount, place.Path, false)
	got.zero()
	return got.version, err
}

// Names signs in and, with a path, reads the secret there. It returns the names
// of its fields and nothing about their values. A person asks for it.
func (r *Reader) Names(ctx context.Context, st store.SecretStore, signIn vault.Secret, mount, path string) ([]string, error) {
	got, err := r.read(ctx, st, signIn, mount, path, true)
	if err != nil {
		return nil, err
	}
	defer got.zero()
	names := make([]string, 0, len(got.fields))
	for name := range got.fields {
		if ValidField(name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// secret is one answer of the store. It lives as long as one read.
type secret struct {
	fields  map[string]json.RawMessage
	version string
}

func (s secret) zero() {
	for _, v := range s.fields {
		clear(v)
	}
}

// read signs in, reads mount/path (nothing with an empty path) and revokes the
// token. No call to the system the credential is for was made when it fails, so
// every failure may be repeated. asked says that a person waits for the answer.
func (r *Reader) read(ctx context.Context, st store.SecretStore, signIn vault.Secret, mount, path string, asked bool) (secret, error) {
	c, err := r.client(ctx, st)
	if err != nil {
		return secret{}, err
	}
	defer c.http.CloseIdleConnections()
	token, err := r.signIn(ctx, c, signIn, asked)
	if err != nil {
		return secret{}, err
	}
	defer c.revoke(ctx, token)
	if path == "" {
		return secret{}, nil
	}
	return c.kv(ctx, token, mount, path)
}

// signIn gets a token. What nobody asked for does not run into a refusal again and
// again: that locks the role, also for the person who repairs it.
func (r *Reader) signIn(ctx context.Context, c *client, secretID vault.Secret, asked bool) (string, error) {
	v, _ := r.signIns.LoadOrStore(identity(c.st, secretID), &signIns{turn: make(chan struct{}, 1)})
	known := v.(*signIns)
	if !asked {
		select {
		case known.turn <- struct{}{}:
			defer func() { <-known.turn }()
		case <-ctx.Done():
			return "", c.unreachable(ctx.Err())
		}
		if last := known.refused.Load(); last != nil && c.now().Before(last.until) {
			return "", retryAfter(failure(c.st, last.code, nil), last.until.Sub(c.now()))
		}
	}
	token, err := c.signIn(ctx, secretID)
	switch code := cause.Of(err).Code; {
	case err == nil:
		known.refused.Store(nil)
	case code == cause.SecretStoreSignIn || code == cause.SecretStoreLocked:
		known.refused.Store(&refusedSignIn{c.now().Add(signInPause), code})
		err = retryAfter(err, signInPause)
	}
	return token, err
}

// identity is what the store counts refusals for. The same AppRole can be entered
// as more than one store in VERNIMP, and a new secret ID is another sign-in.
func identity(st store.SecretStore, secretID vault.Secret) [sha256.Size]byte {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\x00%s\x00%s\x00", st.Address, st.Namespace, st.RoleID)
	_, _ = h.Write(secretID.Reveal())
	return [sha256.Size]byte(h.Sum(nil))
}

func retryAfter(err error, wait time.Duration) error {
	if e, ok := remote.As(err); ok {
		e.RetryAfter = wait
	}
	return err
}

type client struct {
	st   store.SecretStore
	http *http.Client
	now  func() time.Time
}

func (r *Reader) client(ctx context.Context, st store.SecretStore) (*client, error) {
	u, err := url.Parse(st.Address)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, failure(st, cause.SecretStoreUnexpected, nil)
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS12, Time: r.Clock.Now}
	if st.TrustedRootsPEM != "" {
		if conf, err = netguard.DeviceTLS(u.Hostname(), nil, st.TrustedRootsPEM, r.Clock.Now); err != nil {
			return nil, failure(st, cause.SecretStoreUntrusted, err)
		}
	}
	limited, cancel := clock.WithTimeout(ctx, callTimeout)
	defer cancel()
	h := r.Guard.Client(r.Guard.FirstAllowing(limited, u.Hostname(), r.Policies()), netguard.Options{TLS: conf, Timeout: callTimeout, DisableKeepAlives: true})
	// The sign-in never follows the store to another place.
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client{st: st, http: h, now: r.Clock.Now}, nil
}

// call sends one request. The body of a refusal is returned only so that kv can
// tell a deleted secret; no text of it goes further.
func (c *client) call(ctx context.Context, method, path, token string, body []byte) (int, http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.st.Address+"/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, failure(c.st, cause.SecretStoreUnexpected, nil)
	}
	req.Header.Set("X-Vault-Request", "true")
	if c.st.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.st.Namespace)
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, c.unreachable(err)
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		clear(answer)
		return 0, nil, nil, c.unreachable(err)
	}
	return resp.StatusCode, resp.Header, answer, nil
}

func (c *client) unreachable(err error) error {
	var verify *tls.CertificateVerificationError
	switch {
	case errors.Is(err, netguard.ErrRefused):
		return failure(c.st, cause.SecretStoreAddressRefused, netguard.Refusal(err))
	case errors.Is(err, netguard.ErrUntrusted) || errors.As(err, &verify):
		return failure(c.st, cause.SecretStoreUntrusted, nil)
	}
	return failure(c.st, cause.SecretStoreUnreachable, nil)
}

// status tells the failures that every call has in common.
func (c *client) status(status int, header http.Header) error {
	if status != http.StatusTooManyRequests && status < 500 {
		return failure(c.st, cause.SecretStoreUnexpected, nil, "status", strconv.Itoa(status))
	}
	err := failure(c.st, cause.SecretStoreUnreachable, nil, "status", strconv.Itoa(status))
	return retryAfter(err, remote.ParseRetryAfter(header.Get("Retry-After"), c.now()))
}

func (c *client) signIn(ctx context.Context, secretID vault.Secret) (string, error) {
	body, err := json.Marshal(map[string]string{"role_id": c.st.RoleID, "secret_id": string(secretID.Reveal())})
	if err != nil {
		return "", err
	}
	defer clear(body)
	status, header, answer, err := c.call(ctx, http.MethodPost, "auth/approle/login", "", body)
	if err != nil {
		return "", err
	}
	defer clear(answer)
	switch status {
	case http.StatusOK:
	case http.StatusForbidden:
		// A wrong secret ID gets another status.
		return "", failure(c.st, cause.SecretStoreLocked, nil)
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusNotFound:
		return "", failure(c.st, cause.SecretStoreSignIn, nil)
	default:
		return "", c.status(status, header)
	}
	var got struct {
		Auth struct {
			Token string `json:"client_token"`
		} `json:"auth"`
	}
	if json.Unmarshal(answer, &got) != nil || got.Auth.Token == "" || strings.ContainsFunc(got.Auth.Token, unicode.IsControl) {
		return "", failure(c.st, cause.SecretStoreUnexpected, nil)
	}
	return got.Auth.Token, nil
}

// revoke ends the token at once, also when the caller has given up. If it fails,
// the token ends by itself at the end of the lifetime its role gives it.
func (c *client) revoke(ctx context.Context, token string) {
	ctx, cancel := clock.WithTimeout(context.WithoutCancel(ctx), revokeTimeout)
	defer cancel()
	_, _, _, _ = c.call(ctx, http.MethodPost, "auth/token/revoke-self", token, nil)
}

func (c *client) kv(ctx context.Context, token, mount, path string) (secret, error) {
	place := mount + "/" + path
	status, header, answer, err := c.call(ctx, http.MethodGet, escape(mount)+"/data/"+escape(path), token, nil)
	if err != nil {
		return secret{}, err
	}
	defer clear(answer)
	var got struct {
		Data struct {
			Data     map[string]json.RawMessage `json:"data"`
			Metadata *struct {
				Version   int64  `json:"version"`
				Created   string `json:"created_time"`
				Deleted   string `json:"deletion_time"`
				Destroyed bool   `json:"destroyed"`
			} `json:"metadata"`
		} `json:"data"`
	}
	parsed := json.Unmarshal(answer, &got) == nil
	meta := got.Data.Metadata
	// A deletion can be planned for later; the values are there until then.
	gone := parsed && meta != nil && (meta.Destroyed || meta.Deleted != "" && got.Data.Data == nil)
	switch {
	case (status == http.StatusOK || status == http.StatusNotFound) && gone:
		return secret{}, failure(c.st, cause.SecretStoreDeleted, nil, "storePath", place)
	case status == http.StatusOK && parsed && meta != nil && got.Data.Data != nil:
		// The time tells a secret that was deleted and made again from the old one.
		// It is saved, so nothing but a time gets through.
		created, _ := time.Parse(time.RFC3339Nano, meta.Created)
		return secret{fields: got.Data.Data, version: strconv.FormatInt(meta.Version, 10) + "@" + created.UTC().Format(time.RFC3339Nano)}, nil
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return secret{}, failure(c.st, cause.SecretStoreNoAccess, nil, "storePath", place)
	case status == http.StatusNotFound:
		return secret{}, failure(c.st, cause.SecretStoreMissing, nil, "storePath", place)
	}
	secret{fields: got.Data.Data}.zero()
	return secret{}, c.status(status, header)
}

// failure names the store and the place, never what the store answered.
func failure(st store.SecretStore, code string, err error, evidence ...string) error {
	host := Endpoint(st.Address)
	ev := map[string]any{"secretStore": st.Name}
	if host != "" {
		ev["endpoint"] = host
	}
	for i := 0; i+1 < len(evidence); i += 2 {
		ev[evidence[i]] = evidence[i+1]
	}
	e := remote.New(remote.Retryable, "secret store: "+strings.TrimPrefix(code, "secret_store_"), err)
	e.Host = host
	return cause.With(e, code, ev)
}

// Is reports whether err is a failure to read a credential from a store. Such an
// error goes up as it is: it says that the system itself was not called.
func Is(err error) bool {
	return err != nil && strings.HasPrefix(cause.Of(err).Code, "secret_store_")
}

// Unusable reports whether err is about the store and not about one secret in it:
// nothing else can be read from it now either.
func Unusable(err error) bool {
	switch cause.Of(err).Code {
	case cause.SecretStoreUnreachable, cause.SecretStoreUntrusted, cause.SecretStoreAddressRefused, cause.SecretStoreSignIn, cause.SecretStoreLocked:
		return true
	}
	return false
}

// Endpoint is host and port of an address.
func Endpoint(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if strings.Contains(u.Hostname(), ":") {
		return "[" + u.Hostname() + "]:" + port
	}
	return u.Hostname() + ":" + port
}

func escape(path string) string {
	parts := strings.Split(path, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// CleanPath takes a mount or a path as it is copied from the store and removes
// the slashes around it. False means that it cannot be one.
func CleanPath(s string) (string, bool) {
	s = strings.Trim(strings.TrimSpace(s), "/")
	if s == "" || len(s) > 512 {
		return "", false
	}
	for p := range strings.SplitSeq(s, "/") {
		if p == "" || p == "." || p == ".." || strings.ContainsFunc(p, unicode.IsControl) {
			return "", false
		}
	}
	return s, true
}

// ValidField reports whether s can be the name of a field.
func ValidField(s string) bool {
	return s != "" && len(s) <= 200 && !strings.ContainsFunc(s, unicode.IsControl)
}

// compose puts the credential together. field names the field of the secret that
// is not there or empty, or with colon the one that cannot contain a colon.
func compose(place store.StoreCredential, typed vault.Secret, fields map[string]json.RawMessage) (_ vault.Secret, field string, colon bool, _ error) {
	values := make([]string, len(place.Fields))
	for i, f := range place.Fields {
		if values[i] = plain(fields[f.From]); values[i] == "" {
			return vault.Secret{}, f.From, false, nil
		}
	}
	if place.Form == store.StoreFormText {
		for i, v := range values[:max(len(values)-1, 0)] {
			if strings.Contains(v, ":") {
				return vault.Secret{}, place.Fields[i].From, true, nil
			}
		}
		return vault.SecretString(strings.Join(values, ":")), "", false, nil
	}
	whole := map[string]json.RawMessage{}
	if !typed.IsZero() {
		if err := json.Unmarshal(typed.Reveal(), &whole); err != nil {
			return vault.Secret{}, "", false, errors.New("secretstore: the typed part of the credential is not readable")
		}
	}
	for i, f := range place.Fields {
		raw, err := json.Marshal(values[i])
		if err != nil {
			return vault.Secret{}, "", false, err
		}
		whole[f.Name] = raw
	}
	b, err := json.Marshal(whole)
	if err != nil {
		return vault.Secret{}, "", false, err
	}
	defer clear(b)
	return vault.NewSecret(b), "", false, nil
}

// plain is a value as text: a string without the line end that a file brings
// along, a number as it is written. Null, objects and lists are no values.
func plain(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimRight(s, "\r\n")
	}
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		return n.String()
	}
	return ""
}
