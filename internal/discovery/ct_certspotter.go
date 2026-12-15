package discovery

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const certSpotterPageLimit = 8

type spotterIssuance struct {
	ID          string `json:"id"`
	DER         []byte `json:"cert_der,omitempty"`
	Fingerprint string `json:"cert_sha256"`
	Problem     string `json:"problem,omitempty"`
}

type spotterPage struct {
	Rows    []spotterIssuance `json:"rows"`
	NextRun int64             `json:"nextRun,omitempty"`
}

func parseSpotterPage(raw []byte, after string) (ctResult, error) {
	var wire []struct {
		ID          string          `json:"id"`
		DER         json.RawMessage `json:"cert_der"`
		Fingerprint string          `json:"cert_sha256"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil || wire == nil {
		return ctResult{}, ctInvalidReply("Cert Spotter did not return a list of issuances")
	}
	seen := map[string]bool{after: true}
	rows := make([]spotterIssuance, 0, len(wire))
	for _, row := range wire {
		if len(row.ID) == 0 || len(row.ID) > 256 || strings.ContainsFunc(row.ID, unicode.IsControl) || seen[row.ID] {
			return ctResult{}, ctInvalidReply("Cert Spotter returned an invalid or repeated issuance cursor")
		}
		seen[row.ID] = true
		issuance := spotterIssuance{ID: row.ID}
		if digest, err := hex.DecodeString(row.Fingerprint); err == nil && len(digest) == 32 {
			issuance.Fingerprint = strings.ToLower(row.Fingerprint)
		}
		var der []byte
		if len(row.DER) <= 2*ctCertificateLimit && json.Unmarshal(row.DER, &der) == nil && len(der) <= ctCertificateLimit {
			if leaf, err := x509.ParseCertificate(der); err == nil {
				if issuance.Fingerprint == pki.Fingerprint(leaf) {
					issuance.DER = leaf.Raw
				} else {
					issuance.Problem = "fingerprint_mismatch"
				}
			}
		}
		if issuance.DER == nil && issuance.Problem == "" {
			issuance.Problem = "unparseable"
		}
		rows = append(rows, issuance)
	}
	return ctResult{spotter: &spotterPage{Rows: rows}}, nil
}

func (p ctPlan) cursorTable() string {
	if p.source.ID == p.watch.SourceID {
		return "discovery_ct_cursors"
	}
	return "discovery_ct_fallback_cursors"
}

func (h ctHandler) pollCertSpotter(ctx context.Context, client *http.Client, plan ctPlan, job engine.Job) error {
	db := h.s.DB.SQL()
	var after string
	if err := db.QueryRowContext(ctx, `SELECT after_id FROM `+plan.cursorTable()+` WHERE watch_id=? AND endpoint_revision=?`,
		plan.watch.ID, plan.source.endpointRevision).Scan(&after); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	seen := map[string]bool{after: true}
	matches := map[string]Sighting{}
	for range certSpotterPageLimit {
		page, err := h.spotterPage(ctx, client, plan, job, after)
		if err != nil {
			return err
		}
		if len(page.Rows) == 0 {
			return h.apply(ctx, job, plan, matches, false, &after, page.NextRun)
		}
		for _, row := range page.Rows {
			if seen[row.ID] {
				return ctInvalidReply("Cert Spotter returned a repeated issuance cursor")
			}
			seen[row.ID] = true
			after = row.ID
			if row.Problem != "" {
				now := h.s.Clock.Now()
				place := "ct-invalid:" + plan.watch.Domain + ":" + row.ID
				matches[place+":"+row.Fingerprint] = Sighting{ID: store.NewID("sight"), SourceID: plan.source.ID,
					Place: place, Fingerprint: row.Fingerprint, FirstSeen: now, LastSeen: now,
					Facts: Facts{Names: []string{}, CTIssuanceID: row.ID, CTProblem: row.Problem, ChainResult: chainNotObserved}}
				continue
			}
			leaf, err := x509.ParseCertificate(row.DER)
			if err != nil {
				return ctInvalidReply("Cert Spotter's saved page contains an invalid certificate")
			}
			if err := h.addCTLeaf(plan, matches, leaf); err != nil {
				return err
			}
		}
	}
	delay := max(time.Minute, time.Duration(plan.watch.IntervalSeconds)*time.Second/8)
	return h.apply(ctx, job, plan, matches, true, &after, store.Ms(h.s.Clock.Now().Add(delay)))
}

func (h ctHandler) spotterPage(ctx context.Context, client *http.Client, plan ctPlan, job engine.Job, after string) (spotterPage, error) {
	key := plan.callKey("issuances:" + after)
	var saved string
	err := h.s.DB.SQL().QueryRowContext(ctx, `SELECT result FROM discovery_ct_calls
		WHERE job_id=? AND request_key=? AND outcome='succeeded' ORDER BY id DESC LIMIT 1`, job.ID, key).Scan(&saved)
	if errors.Is(err, sql.ErrNoRows) {
		query := url.Values{"domain": {plan.watch.Domain}, "include_subdomains": {"true"}, "expand": {"cert_der"}}
		if after != "" {
			query.Set("after", after)
		}
		out, err := h.call(ctx, client, plan, job, key, query, 8<<20, func(raw []byte) (ctResult, error) {
			return parseSpotterPage(raw, after)
		})
		if err != nil {
			return spotterPage{}, err
		}
		return *out.spotter, nil
	}
	if err != nil {
		return spotterPage{}, err
	}
	var page spotterPage
	err = json.Unmarshal([]byte(saved), &page)
	return page, err
}
