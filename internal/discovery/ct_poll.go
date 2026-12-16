package discovery

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type ctHandler struct {
	s *Service
	// The job's engine lock covers its primary. Also serialize actual
	// requests when an alternate is another watch's primary or fallback.
	busy *sync.Map
}

func (s *Service) CTHandler() engine.Handler { return ctHandler{s, &sync.Map{}} }

type ctPlan struct {
	watch  CTWatch
	source CTSource
	base   *url.URL
	host   string
}

func loadCTPlan(ctx context.Context, q store.Querier, job engine.Job) (ctPlan, error) {
	stopped := func() error {
		return &engine.Parked{Reason: cause.Sentence(cause.Cause{Code: cause.DiscoveryCTStopped}, false), Code: cause.DiscoveryCTStopped}
	}
	w, err := ctWatch(ctx, q, job.SubjectID)
	if err != nil {
		return ctPlan{}, err
	}
	if w.Paused || strconv.Itoa(w.revision) != job.Params["revision"] {
		return ctPlan{}, stopped()
	}
	src, err := ctSource(ctx, q, w.SourceID)
	if err != nil {
		return ctPlan{}, err
	}
	if strconv.Itoa(src.revision) != job.Params["sourceRevision"] {
		return ctPlan{}, stopped()
	}
	u, err := ctBase(src.BaseURL)
	if err != nil {
		return ctPlan{}, err
	}
	host := ctHost(u)
	if host != job.Params["host"] || (job.Params["sourceId"] != "" && job.Params["sourceId"] != src.ID) || w.FallbackSourceID != job.Params["fallbackSourceId"] {
		return ctPlan{}, stopped()
	}
	if w.FallbackSourceID != "" {
		alternate, err := ctSource(ctx, q, w.FallbackSourceID)
		if err != nil {
			return ctPlan{}, err
		}
		if alternate.ID == src.ID || strconv.Itoa(alternate.revision) != job.Params["fallbackRevision"] {
			return ctPlan{}, stopped()
		}
		// The job, not the most recent poll of this watch, owns the decision.
		var switched bool
		if err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM discovery_ct_calls
			WHERE job_id=? AND source_id=? AND fallback_reason<>'')`, job.ID, src.ID).Scan(&switched); err != nil {
			return ctPlan{}, err
		}
		if switched {
			src = alternate
			u, err = ctBase(src.BaseURL)
			if err != nil {
				return ctPlan{}, err
			}
			host = ctHost(u)
		}
	}
	return ctPlan{watch: w, source: src, base: u, host: host}, nil
}

func (h ctHandler) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: "poll", Do: h.run, Reconcile: h.reconcile,
		Hosts: func(ctx context.Context, job engine.Job) ([]string, error) {
			plan, err := loadCTPlan(ctx, h.s.DB.SQL(), job)
			if err != nil {
				return nil, err
			}
			return []string{plan.host}, nil
		}}}
}

func (h ctHandler) Gate(ctx context.Context, job engine.Job, _ string) error {
	_, err := loadCTPlan(ctx, h.s.DB.SQL(), job)
	return err
}

func (ctHandler) Rejected(context.Context, engine.Job, string, *remote.Error) error { return nil }
func (h ctHandler) Retrying(ctx context.Context, tx *sql.Tx, job engine.Job) ([]string, error) {
	_, err := loadCTPlan(ctx, tx, job)
	return nil, err
}

func (h ctHandler) Finished(ctx context.Context, job engine.Job, _ string, err error) error {
	db := h.s.DB.SQL()
	if err == nil {
		return h.s.Audit.CloseAlert(ctx, db, ctWatchType, job.SubjectID, cause.DiscoveryCTPollFailed)
	}
	if err := h.recoverCalls(ctx, job.ID); err != nil {
		return err
	}
	c := cause.Of(err)
	if c.Code == cause.DiscoveryCTStopped {
		return nil
	}
	evidence := map[string]any{"job": job.ID, "cause": c.Code}
	message := cause.Sentence(c, false)
	// A fallback can be selected on the final allowed attempt. Attribute
	// a failure to it only if the journal contains a fallback request.
	var source string
	readErr := db.QueryRowContext(ctx, `SELECT COALESCE(source_id,'') FROM discovery_ct_calls
		WHERE job_id=? ORDER BY id DESC LIMIT 1`, job.ID).Scan(&source)
	if readErr != nil && !errors.Is(readErr, sql.ErrNoRows) {
		return readErr
	}
	if source == "" {
		source = job.Params["sourceId"]
	}
	if source != "" {
		evidence["sourceId"] = source
		if source == job.Params["fallbackSourceId"] {
			evidence["primarySourceId"] = job.Params["sourceId"]
			message = "The primary CT source was unavailable. The fallback also failed. " + message
		}
	}
	return h.s.Audit.RaiseAlertWithEvidence(ctx, db, ctWatchType, job.SubjectID, cause.DiscoveryCTPollFailed, message, evidence)
}

func ctComplete(ctx context.Context, q store.Querier, jobID string) (bool, error) {
	var exists bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM discovery_ct_polls WHERE job_id=?)`, jobID).Scan(&exists)
	return exists, err
}

func (h ctHandler) reconcile(ctx context.Context, job engine.Job) (bool, error) {
	if err := h.recoverCalls(ctx, job.ID); err != nil {
		return false, err
	}
	return ctComplete(ctx, h.s.DB.SQL(), job.ID)
}

func (h ctHandler) client(plan ctPlan) (*http.Client, error) {
	roots, system := OfflineSystemRoots()
	if plan.source.TLSRootsPEM == "" && !system {
		return nil, cause.With(remote.Errorf(remote.Terminal, "configure the CT source's public TLS roots"), cause.DiscoveryCTRootsMissing, nil)
	}
	if plan.source.TLSRootsPEM != "" && !roots.AppendCertsFromPEM([]byte(plan.source.TLSRootsPEM)) {
		return nil, errors.New("discovery: invalid CT source TLS roots")
	}
	client := h.s.Guard.Client(netguard.Policy{Hosts: []string{plan.host}, PublicOnly: true}, netguard.Options{
		Timeout: 10 * time.Second, DisableKeepAlives: true,
		TLS: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, Time: h.s.Clock.Now},
	})
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client, nil
}

func (h ctHandler) run(ctx context.Context, job engine.Job) error {
	db := h.s.DB.SQL()
	if err := h.recoverCalls(ctx, job.ID); err != nil {
		return err
	}
	if done, err := ctComplete(ctx, db, job.ID); err != nil || done {
		return err
	}
	plan, err := loadCTPlan(ctx, db, job)
	if err != nil {
		return err
	}
	client, err := h.client(plan)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	if plan.source.Provider == ctCertSpotter {
		return h.pollCertSpotter(ctx, client, plan, job)
	}
	apex, err := h.search(ctx, client, plan, job, plan.watch.Domain)
	if err != nil {
		return err
	}
	subs, err := h.search(ctx, client, plan, job, "%."+plan.watch.Domain)
	if err != nil {
		return err
	}
	page := newestCTEntries(append(apex.IDs, subs.IDs...), apex.Partial || subs.Partial)
	// Complete missing downloads before reading the whole set. Each pacing
	// wait yields the job, so cached leaves need only be parsed once.
	ids := store.JSONString(page.IDs)
	for range len(page.IDs) {
		var id int64
		err := db.QueryRowContext(ctx, `SELECT value FROM json_each(?) j WHERE NOT EXISTS(
			SELECT 1 FROM discovery_ct_entries WHERE source_id=? AND source_revision=? AND entry_id=j.value)
			LIMIT 1`, ids, plan.source.ID, plan.source.revision).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			break
		}
		if err != nil {
			return err
		}
		if _, err := h.download(ctx, client, plan, job, id); err != nil {
			return err
		}
	}
	matches := make(map[string]Sighting)
	for _, id := range page.IDs {
		leaf, err := h.download(ctx, client, plan, job, id)
		if err != nil {
			return err
		}
		if err := h.addCTLeaf(plan, matches, leaf); err != nil {
			return err
		}
	}
	return h.apply(ctx, job, plan, matches, page.Partial, nil, 0)
}

func (h ctHandler) addCTLeaf(plan ctPlan, matches map[string]Sighting, leaf *x509.Certificate) error {
	now := h.s.Clock.Now()
	if !now.Before(leaf.NotAfter) || !matchesDomain(leaf.DNSNames, plan.watch.Domain) {
		return nil
	}
	x, err := observe(Observation{SourceID: plan.source.ID, Place: "ct:" + plan.source.ID, Certificates: []*x509.Certificate{leaf}},
		now, trust{})
	if err != nil {
		return err
	}
	x.ctTBS = ctTBS(leaf)
	matches[x.Fingerprint] = x
	return nil
}

func matchesDomain(names []string, domain string) bool {
	for _, name := range names {
		name = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(name), "*."), ".")
		if validScanHost(name) && (name == domain || strings.HasSuffix(name, "."+domain)) {
			return true
		}
	}
	return false
}

func unexpectedIssuers(out []cause.Cause, f Facts, watches []CTWatch) []cause.Cause {
	for _, w := range watches {
		if w.Paused || len(w.ExpectedIssuers) == 0 || !matchesDomain(f.Names, w.Domain) {
			continue
		}
		if !slices.Contains(w.ExpectedIssuers, f.Issuer) {
			out = append(out, cause.Cause{Code: cause.DiscoveryUnexpectedCA, Evidence: map[string]any{
				"domain": w.Domain, "issuer": f.Issuer, "expectedIssuers": w.ExpectedIssuers,
			}})
		}
	}
	return out
}

// A snapshot or source removal must not clear the other provider's observations.
func clearCTMembership(ctx context.Context, tx *sql.Tx, watchID, sourceID string) error {
	_, err := tx.ExecContext(ctx, `UPDATE discovery_ct_watch_issuances SET present=0 WHERE watch_id=?
		AND sighting_id IN (SELECT id FROM discovery_sightings WHERE source_id=?)`, watchID, sourceID)
	return err
}

func (h ctHandler) apply(ctx context.Context, job engine.Job, plan ctPlan, matches map[string]Sighting, partial bool, after *string, nextRun int64) error {
	return h.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		current, err := loadCTPlan(ctx, tx, job)
		if err != nil {
			return err
		}
		if current.source.ID != plan.source.ID {
			return store.ErrConflict
		}
		if done, err := ctComplete(ctx, tx, job.ID); err != nil || done {
			return err
		}
		held, err := loadMatches(ctx, tx)
		if err != nil {
			return err
		}
		ordered := make([]Sighting, 0, len(matches))
		for _, x := range matches {
			ordered = append(ordered, x)
		}
		slices.SortFunc(ordered, func(a, b Sighting) int {
			if a.Precertificate != b.Precertificate {
				if a.Precertificate {
					return 1
				}
				return -1
			}
			return strings.Compare(a.Fingerprint, b.Fingerprint)
		})
		if after == nil && !partial {
			if err := clearCTMembership(ctx, tx, plan.watch.ID, plan.source.ID); err != nil {
				return err
			}
		}
		now := h.s.Clock.Now()
		for _, x := range ordered {
			if x.CTProblem != "" {
				if err := recordSighting(ctx, tx, &x); err != nil {
					return err
				}
			} else {
				if !now.Before(x.NotAfter) {
					continue
				}
				if err := recordCTIssuance(ctx, tx, &x, held); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO discovery_ct_watch_issuances(watch_id,sighting_id,present)
				VALUES(?,?,1) ON CONFLICT(watch_id,sighting_id) DO UPDATE SET present=1`, plan.watch.ID, x.ID); err != nil {
				return err
			}
		}
		if after != nil {
			if _, err := tx.ExecContext(ctx, `INSERT INTO `+plan.cursorTable()+`(watch_id,endpoint_revision,after_id)
				VALUES(?,?,?) ON CONFLICT(watch_id) DO UPDATE SET endpoint_revision=excluded.endpoint_revision,after_id=excluded.after_id`,
				plan.watch.ID, plan.source.endpointRevision, *after); err != nil {
				return err
			}
		}
		if nextRun != 0 {
			if _, err := tx.ExecContext(ctx, "UPDATE discovery_ct_watches SET next_run_ms=? WHERE id=?", nextRun, plan.watch.ID); err != nil {
				return err
			}
		}
		findings, err := ctFindings(ctx, tx, plan.watch, held, now)
		if err != nil {
			return err
		}
		// If another source reported an already reviewed issuance, retain
		// that review when either observation later drops out of a snapshot.
		for _, finding := range findings {
			if finding.syncReview {
				if err := saveCTReview(ctx, tx, plan.watch.ID, finding, finding.Acknowledgement); err != nil {
					return err
				}
			}
		}
		if err := h.s.updateCTAlert(ctx, tx, plan.watch, findings, partial); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO discovery_ct_polls(job_id,completed_ms,partial,source_id) VALUES(?,?,?,?)`,
			job.ID, store.Ms(h.s.Clock.Now()), partial, plan.source.ID); err != nil {
			return err
		}
		if plan.source.Provider == ctCertSpotter || plan.source.ID != plan.watch.SourceID {
			// A completed poll reconciles from its completion row. Keep the
			// call outcomes but discard the pages in the same commit.
			_, err := tx.ExecContext(ctx, "UPDATE discovery_ct_calls SET result='' WHERE job_id=? AND result<>''", job.ID)
			return err
		}
		return nil
	})
}

type ctIssuance struct {
	SourceIDs   []string   `json:"sourceIds,omitempty"`
	SourceID    string     `json:"sourceId"`
	Sighting    string     `json:"sighting"`
	Fingerprint string     `json:"fingerprint"`
	Issuer      string     `json:"issuer"`
	Serial      string     `json:"serial"`
	NotBefore   *time.Time `json:"notBefore"`
	NotAfter    *time.Time `json:"notAfter"`
	IssuanceID  string     `json:"issuanceId,omitempty"`
	Problem     string     `json:"problem,omitempty"`
}

func issuanceOf(x Sighting) ctIssuance {
	out := ctIssuance{SourceID: x.SourceID, Sighting: x.ID, Fingerprint: x.Fingerprint, Issuer: x.Issuer, Serial: x.Serial,
		IssuanceID: x.CTIssuanceID, Problem: x.CTProblem}
	if x.CTProblem == "" {
		out.NotBefore, out.NotAfter = &x.NotBefore, &x.NotAfter
	}
	return out
}

func (s *Service) updateCTAlert(ctx context.Context, tx *sql.Tx, watch CTWatch, findings []CTFinding, partial bool) error {
	list := make([]ctIssuance, 0, len(findings))
	for _, finding := range findings {
		if finding.Class == ctUnknown {
			list = append(list, finding.ctIssuance)
		}
	}
	if len(list) == 0 {
		return s.Audit.CloseAlert(ctx, tx, ctWatchType, watch.ID, cause.DiscoveryCTExternal)
	}
	message := fmt.Sprintf("Certificate Transparency reported %d unknown issuances for %s.", len(list), watch.Domain)
	if partial {
		message += " The poll was partial."
	}
	evidence := map[string]any{"domain": watch.Domain, "count": len(list), "issuances": list[:min(len(list), 20)], "partial": partial}
	if err := s.Audit.RaiseAlertWithEvidence(ctx, tx, ctWatchType, watch.ID, cause.DiscoveryCTExternal, message, evidence); err != nil {
		return err
	}
	// Keep the preview bounded. A different finding outside it must also
	// invalidate personal clearances when the total count stays the same.
	if len(list) > 20 {
		evidence["additionalIssuances"] = map[string]string{"sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(store.JSONString(list[20:]))))}
	}
	_, err := tx.ExecContext(ctx, `UPDATE alerts SET renewal_evidence=? WHERE object_type=? AND object_id=? AND condition=?`,
		store.JSONString(evidence), ctWatchType, watch.ID, cause.DiscoveryCTExternal)
	return err
}

// Keep the sighting identifier when the final certificate supersedes a
// precertificate. Claims and evidence keep pointing at the same issuance.
func recordCTIssuance(ctx context.Context, tx *sql.Tx, x *Sighting, held matchIndex) error {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT id FROM discovery_sightings
		WHERE source_id=? AND place=? AND (fingerprint=? OR
			(ct_tbs=? AND ct_tbs<>'' AND COALESCE(json_extract(facts,'$.precertificate'),0)<>?))
		ORDER BY (fingerprint=?) DESC,first_seen_ms,id LIMIT 1`,
		x.SourceID, x.Place, x.Fingerprint, x.ctTBS, x.Precertificate, x.Fingerprint).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if id != "" {
		prior, err := GetSighting(ctx, tx, id)
		if err != nil {
			return err
		}
		switch {
		case x.Fingerprint == prior.Fingerprint:
			// A repeated observation updates last seen through recordSighting.
		case prior.Precertificate && !x.Precertificate:
			x.ID, x.FirstSeen = prior.ID, prior.FirstSeen
			x.CTIssueMatch, _ = held.ctHeldMatch(*x)
			_, err := tx.ExecContext(ctx, `UPDATE discovery_sightings SET fingerprint=?,spki_fingerprint=?,
				facts=?,chain_pem=?,last_seen_ms=? WHERE id=?`, x.Fingerprint, x.SPKIFingerprint,
				store.JSONString(x.Facts), x.ChainPEM, store.Ms(x.LastSeen), x.ID)
			return err
		default: // The final certificate was already recorded.
			at := x.LastSeen
			*x = prior
			x.LastSeen = at
		}
	}
	x.CTIssueMatch, _ = held.ctHeldMatch(*x)
	return recordSighting(ctx, tx, x)
}
