package discovery

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	ctSpacing          = time.Second
	ctSearchLimit      = 2 << 20
	ctCertificateLimit = 64 << 10
	ctMaxEntries       = 2048
	ctPacingReason     = "the CT request pacing window"
)

type ctSearchPage struct {
	IDs     []int64 `json:"ids"`
	Partial bool    `json:"partial"`
}

type ctResult struct {
	searchResult string
	entryID      int64
	certificate  []byte
	spotter      *spotterPage
}

func ctInvalidReply(message string) error {
	return cause.With(remote.Errorf(remote.Terminal, "%s", message), cause.DiscoveryCTReply, nil)
}

func (h ctHandler) recoverCalls(ctx context.Context, jobID string) error {
	_, err := h.s.DB.SQL().ExecContext(ctx, `UPDATE discovery_ct_calls SET outcome='unknown',outcome_ms=?,cause_code=?
		WHERE job_id=? AND outcome='intended'`, store.Ms(h.s.Clock.Now()), cause.DiscoveryCTPollFailed, jobID)
	return err
}

// reserve records one request intent and its host's next eligible time in
// the same transaction. The handler serializes calls per host, and pacing
// survives both a restart and an operator asking to poll a second watch.
func (h ctHandler) reserve(ctx context.Context, job engine.Job, plan ctPlan, key string) (int64, error) {
	var id int64
	err := h.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		current, err := loadCTPlan(ctx, tx, job)
		if err != nil {
			return err
		}
		if current.source.ID != plan.source.ID {
			return store.ErrConflict
		}
		host := plan.host
		now := h.s.Clock.Now()
		var next int64
		err = tx.QueryRowContext(ctx, `SELECT COALESCE(max(until_ms),0) FROM (
			SELECT next_ms AS until_ms FROM discovery_ct_pacing WHERE host=?
			UNION ALL SELECT until_ms FROM host_pauses WHERE host=?
			UNION ALL SELECT fallback_after_ms FROM discovery_ct_calls WHERE job_id=? AND fallback_reason<>'')`, host, host, job.ID).Scan(&next)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if next != 0 && store.T(next).After(now) {
			return &engine.Wait{After: store.T(next).Sub(now), Reason: ctPacingReason, Free: true}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO discovery_ct_pacing(host,next_ms) VALUES(?,?)
			ON CONFLICT(host) DO UPDATE SET next_ms=excluded.next_ms`, host, store.Ms(now.Add(ctSpacing))); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `INSERT INTO discovery_ct_calls(job_id,request_key,intent_ms,outcome,source_id)
			VALUES(?,?,?,'intended',?) RETURNING id`, job.ID, key, store.Ms(now), plan.source.ID).Scan(&id)
	})
	return id, err
}

func (h ctHandler) request(ctx context.Context, client *http.Client, plan ctPlan, query url.Values, limit int64, token vault.Secret) ([]byte, time.Duration, error) {
	u := *plan.base
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, 0, ctInvalidReply("the configured CT request could not be built")
	}
	if !token.IsZero() {
		req.Header.Set("Authorization", "Bearer "+string(token.Reveal()))
	}
	res, err := client.Do(req)
	if err != nil {
		var verify *tls.CertificateVerificationError
		if errors.Is(err, netguard.ErrRefused) || errors.As(err, &verify) {
			return nil, 0, cause.With(remote.Errorf(remote.Terminal, "the CT source address or certificate was refused"),
				cause.DiscoveryCTRefused, map[string]any{"host": plan.host})
		}
		return nil, 0, ctTransportFailure(ctx, err, "the CT source request did not complete", map[string]any{"host": plan.host})
	}
	defer res.Body.Close()
	evidence := map[string]any{"host": plan.host, "status": res.StatusCode}
	switch {
	case plan.source.Provider == ctCertSpotter && (res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden):
		return nil, 0, cause.With(remote.Errorf(remote.Unauthorized, "the CT source rejected the token"),
			cause.DiscoveryCTTokenRejected, evidence)
	case res.StatusCode == http.StatusTooManyRequests:
		wait := max(ctSpacing, remote.ParseRetryAfter(res.Header.Get("Retry-After"), h.s.Clock.Now()))
		err := &remote.Error{Kind: remote.RateLimited, Host: plan.host, RetryAfter: wait, Msg: "the CT source requested a pause"}
		return nil, 0, cause.With(err, cause.DiscoveryCTPollFailed, evidence)
	case res.StatusCode >= 500:
		return nil, 0, cause.With(remote.FromStatus(res.StatusCode, res.Header.Get("Retry-After"), h.s.Clock.Now(),
			plan.host, "the CT source could not answer", false), cause.DiscoveryCTPollFailed, evidence)
	case res.StatusCode >= 300 && res.StatusCode < 400:
		return nil, 0, cause.With(remote.Errorf(remote.Terminal, "the CT source redirected the request"), cause.DiscoveryCTRedirect, evidence)
	case res.StatusCode != http.StatusOK:
		return nil, 0, cause.With(remote.Errorf(remote.Terminal, "the CT source returned HTTP %d", res.StatusCode), cause.DiscoveryCTReply, evidence)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, 0, ctTransportFailure(ctx, err, "the CT response ended before it could be read", evidence)
	}
	if int64(len(raw)) > limit && !query.Has("q") {
		return nil, 0, ctInvalidReply("the CT response exceeds the size limit")
	}
	return raw, remote.ParseRetryAfter(res.Header.Get("Retry-After"), h.s.Clock.Now()), nil
}

var errCTTimeout = errors.New("CT source timed out")

func ctTransportFailure(ctx context.Context, err error, message string, evidence map[string]any) error {
	failure := cause.With(remote.Errorf(remote.Unknown, "%s", message), cause.DiscoveryCTPollFailed, evidence)
	var network net.Error
	if ctx.Err() == nil && errors.As(err, &network) && network.Timeout() {
		return errors.Join(failure, errCTTimeout)
	}
	return failure
}

// Only a confirmed transient provider failure can change the recipient.
// Unknown outcomes on restart, policy refusals and local errors cannot.
func (p ctPlan) fallbackReason(err error) string {
	if err == nil || p.watch.FallbackSourceID == "" || p.source.ID != p.watch.SourceID {
		return ""
	}
	if errors.Is(err, errCTTimeout) {
		return "timeout"
	}
	if c := cause.Of(err); c.Code == cause.DiscoveryCTPollFailed {
		switch c.Evidence["status"] {
		case http.StatusTooManyRequests:
			return "rate_limit"
		case 500, 502, 503, 504:
			return "server_error"
		}
	}
	return ""
}

func (p ctPlan) callKey(key string) string {
	if p.source.ID != p.watch.SourceID {
		return "fallback:" + key
	}
	return key
}

func (h ctHandler) call(ctx context.Context, client *http.Client, plan ctPlan, job engine.Job, key string, query url.Values, limit int64,
	parse func([]byte) (ctResult, error)) (ctResult, error) {
	if _, busy := h.busy.LoadOrStore(plan.host, true); busy {
		return ctResult{}, &engine.Wait{After: ctSpacing, Reason: ctPacingReason, Free: true}
	}
	defer h.busy.Delete(plan.host)
	id, err := h.reserve(ctx, job, plan, key)
	if err != nil {
		return ctResult{}, err
	}
	var token vault.Secret
	var callErr error
	if plan.source.tokenID != "" {
		token, callErr = h.s.Keys.Get(ctx, h.s.DB.SQL(), plan.source.tokenID, plan.source.ID, ctTokenPurpose)
		if callErr != nil {
			callErr = ctInvalidReply("the Cert Spotter credential could not be opened")
		}
		defer token.Zero()
	}
	var retryAfter time.Duration
	var result ctResult
	if callErr == nil {
		var raw []byte
		raw, retryAfter, callErr = h.request(ctx, client, plan, query, limit, token)
		if callErr == nil {
			result, callErr = parse(raw)
		}
		if callErr == nil && result.spotter != nil && !token.IsZero() && slices.ContainsFunc(result.spotter.Rows, func(row spotterIssuance) bool {
			return bytes.Contains([]byte(row.ID), token.Reveal()) || bytes.Contains(row.DER, token.Reveal()) ||
				bytes.Contains([]byte(row.Fingerprint), token.Reveal())
		}) {
			result = ctResult{}
			callErr = ctInvalidReply("the CT source returned a response containing its credential")
		}
		if callErr == nil && result.spotter != nil {
			if len(result.spotter.Rows) == 0 && retryAfter > 0 {
				interval := time.Duration(plan.watch.IntervalSeconds) * time.Second
				// ParseRetryAfter caps the source's hint at 24 hours.
				delay := max(interval, retryAfter)
				result.spotter.NextRun = store.Ms(h.s.Clock.Now().Add(delay))
			}
			result.searchResult = store.JSONString(result.spotter)
		}
	}
	if err := ctx.Err(); err != nil {
		return ctResult{}, err
	}
	outcome, code := ctOutcome(callErr)
	err = h.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if callErr == nil && result.entryID != 0 {
			_, err := tx.ExecContext(ctx, `INSERT INTO discovery_ct_entries(source_id,source_revision,entry_id,certificate)
				VALUES(?,?,?,?) ON CONFLICT DO NOTHING`, plan.source.ID, plan.source.revision, result.entryID, result.certificate)
			if err != nil {
				return err
			}
		}
		// The engine can stop before it records the retry or pauses the
		// host. Commit both scopes with the decision: a 429 pauses the
		// original host, while Retry-After follows only this job to its fallback.
		now := h.s.Clock.Now()
		reason := plan.fallbackReason(callErr)
		var fallbackAfter *int64
		if re, ok := remote.As(callErr); ok && re.RetryAfter > 0 {
			until := store.Ms(now.Add(re.RetryAfter))
			if reason != "" {
				fallbackAfter = &until
			}
			if re.Kind == remote.RateLimited {
				if _, err := tx.ExecContext(ctx, `INSERT INTO host_pauses(host,until_ms,reason) VALUES(?,?,?)
					ON CONFLICT(host) DO UPDATE SET until_ms=MAX(until_ms,excluded.until_ms), reason=excluded.reason`,
					plan.host, until, re.Error()); err != nil {
					return err
				}
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE discovery_ct_calls SET outcome_ms=?,outcome=?,cause_code=?,result=?,fallback_reason=?,fallback_after_ms=? WHERE id=?`,
			store.Ms(now), outcome, code, result.searchResult, reason, fallbackAfter, id)
		return err
	})
	return result, errors.Join(err, callErr)
}

func ctOutcome(err error) (string, string) {
	if err == nil {
		return engine.OutcomeSucceeded, ""
	}
	code := cause.Of(err).Code
	switch remote.KindOf(err) {
	case remote.Unknown:
		return engine.OutcomeUnknown, code
	case remote.Retryable, remote.RateLimited:
		return engine.OutcomeRetryable, code
	default:
		return engine.OutcomeTerminal, code
	}
}

func ctSearchResult(raw []byte) (ctResult, error) {
	truncated := len(raw) > ctSearchLimit
	decoder := json.NewDecoder(bytes.NewReader(raw[:min(len(raw), ctSearchLimit)]))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('[') {
		return ctResult{}, ctInvalidReply("the CT search did not return a JSON certificate list")
	}
	var ids []int64
	for decoder.More() {
		var row struct {
			ID int64 `json:"id"`
		}
		if err := decoder.Decode(&row); err != nil {
			if truncated && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
				break
			}
			return ctResult{}, ctInvalidReply("the CT search contains an unreadable certificate entry")
		}
		if row.ID <= 0 {
			return ctResult{}, ctInvalidReply("a CT search result does not have a usable certificate entry ID")
		}
		ids = append(ids, row.ID)
	}
	if !truncated {
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return ctResult{}, ctInvalidReply("the CT search certificate list is incomplete")
		}
		if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
			return ctResult{}, ctInvalidReply("the CT search has data after its certificate list")
		}
	}
	page := newestCTEntries(ids, truncated)
	return ctResult{searchResult: store.JSONString(page)}, nil
}

// Choose the same newest IDs for one response and for the union of searches.
// The byte limit bounds how many IDs can be read even from an unordered source.
func newestCTEntries(ids []int64, partial bool) ctSearchPage {
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) > ctMaxEntries {
		ids = ids[len(ids)-ctMaxEntries:]
		partial = true
	}
	return ctSearchPage{IDs: ids, Partial: partial}
}

func (h ctHandler) search(ctx context.Context, client *http.Client, plan ctPlan, job engine.Job, name string) (ctSearchPage, error) {
	key := plan.callKey("search:" + name)
	var saved string
	err := h.s.DB.SQL().QueryRowContext(ctx, `SELECT result FROM discovery_ct_calls WHERE job_id=? AND request_key=? AND outcome='succeeded' ORDER BY id DESC LIMIT 1`,
		job.ID, key).Scan(&saved)
	if errors.Is(err, sql.ErrNoRows) {
		var response ctResult
		response, err = h.call(ctx, client, plan, job, key,
			url.Values{"q": {name}, "output": {"json"}, "exclude": {"expired"}}, ctSearchLimit, ctSearchResult)
		saved = response.searchResult
	}
	if err != nil {
		return ctSearchPage{}, err
	}
	var page ctSearchPage
	if len(saved) > 0 && saved[0] == '[' {
		err = json.Unmarshal([]byte(saved), &page.IDs)
	} else {
		err = json.Unmarshal([]byte(saved), &page)
	}
	return page, err
}

func (h ctHandler) download(ctx context.Context, client *http.Client, plan ctPlan, job engine.Job, id int64) (*x509.Certificate, error) {
	var der []byte
	err := h.s.DB.SQL().QueryRowContext(ctx, `SELECT certificate FROM discovery_ct_entries WHERE source_id=? AND source_revision=? AND entry_id=?`,
		plan.source.ID, plan.source.revision, id).Scan(&der)
	if errors.Is(err, sql.ErrNoRows) {
		idText := strconv.FormatInt(id, 10)
		var response ctResult
		response, err = h.call(ctx, client, plan, job, "certificate:"+idText, url.Values{"d": {idText}}, ctCertificateLimit,
			func(raw []byte) (ctResult, error) {
				leaf, err := x509.ParseCertificate(raw)
				if err != nil {
					certs, err := pki.ParseCertificatesPEM(raw)
					if err != nil {
						return ctResult{}, ctInvalidReply("a CT certificate download did not contain a public certificate")
					}
					leaf = certs[0]
				}
				return ctResult{entryID: id, certificate: leaf.Raw}, nil
			})
		der = response.certificate
	}
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("discovery: invalid stored CT certificate: %w", err)
	}
	return leaf, nil
}
