package discovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	ctSourceKind   = "ct_log"
	CTKind         = "discovery_ct_poll"
	ctWatchType    = "discovery_ct_watch"
	ctCrtsh        = "crtsh"
	ctCertSpotter  = "cert_spotter"
	ctTokenPurpose = "discovery-cert-spotter-token"
)

var ctBearerToken = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)

type CTSourceInput struct {
	Name        string       `json:"name"`
	BaseURL     string       `json:"baseUrl"`
	TLSRootsPEM string       `json:"tlsRootsPem,omitempty"`
	Provider    string       `json:"provider,omitempty"`
	Token       vault.Secret `json:"-"`
	ClearToken  bool         `json:"-"`
}

type CTSource struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	CTSourceInput
	TokenConfigured  bool `json:"tokenConfigured"`
	tokenID          string
	revision         int
	endpointRevision int
}

func ctProvider(provider string) string {
	if provider == "" {
		return ctCrtsh
	}
	return provider
}

func ctBase(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	bad := fmt.Errorf("%w: CT baseUrl must be an HTTPS URL without credentials, query or fragment", ErrInvalid)
	if err != nil || len(raw) > 1024 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") {
		return nil, bad
	}
	host := u.Hostname()
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return nil, bad
		}
	} else if !validScanHost(strings.ToLower(strings.TrimSuffix(host, "."))) {
		return nil, bad
	}
	if port := u.Port(); port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return nil, bad
		}
	}
	return u, nil
}

func ctSource(ctx context.Context, q store.Querier, id string) (CTSource, error) {
	var s CTSource
	var name, settings string
	err := q.QueryRowContext(ctx, `SELECT id,kind,name,settings,revision,COALESCE(ct_token_secret_id,''),ct_endpoint_revision
		FROM discovery_sources WHERE id=? AND kind=?`, id, ctSourceKind).
		Scan(&s.ID, &s.Kind, &name, &settings, &s.revision, &s.tokenID, &s.endpointRevision)
	if errors.Is(err, sql.ErrNoRows) {
		return s, store.ErrNotFound
	}
	if err != nil {
		return s, err
	}
	err = json.Unmarshal([]byte(settings), &s.CTSourceInput)
	s.Name = name
	s.Provider = ctProvider(s.Provider)
	s.TokenConfigured = s.tokenID != ""
	return s, err
}

func (s *Service) SaveCTSource(ctx context.Context, actor, id string, input CTSourceInput) (CTSource, error) {
	input.Name, input.BaseURL = strings.TrimSpace(input.Name), strings.TrimSpace(input.BaseURL)
	if input.Name == "" || len(input.Name) > 80 || strings.ContainsFunc(input.Name, unicode.IsControl) {
		return CTSource{}, fmt.Errorf("%w: CT source name must contain 1 to 80 bytes of text", ErrInvalid)
	}
	if input.TLSRootsPEM != "" {
		if len(input.TLSRootsPEM) > 64<<10 {
			return CTSource{}, fmt.Errorf("%w: tlsRootsPem must be a public certificate bundle within 64 KiB", ErrInvalid)
		}
		// Store only the parsed public certificates, even if an upload also
		// contained other PEM blocks.
		certs, err := pki.ParseCertificatesPEM([]byte(input.TLSRootsPEM))
		if err != nil {
			return CTSource{}, fmt.Errorf("%w: tlsRootsPem must contain a public certificate", ErrInvalid)
		}
		input.TLSRootsPEM = string(pki.EncodeCertificatesPEM(certs...))
	}
	var result CTSource
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		action := "discovery.ct_source.created"
		var before CTSource
		if id != "" {
			action = "discovery.ct_source.updated"
			var err error
			before, err = ctSource(ctx, tx, id)
			if err != nil {
				return err
			}
		}
		if input.Provider == "" {
			input.Provider = ctProvider(before.Provider)
		}
		switch input.Provider {
		case ctCertSpotter:
			if input.BaseURL == "" {
				input.BaseURL = "https://api.certspotter.com/v1/issuances"
			}
		case ctCrtsh:
			if input.BaseURL == "" {
				input.BaseURL = "https://crt.sh/"
			}
		default:
			return fmt.Errorf("%w: choose crt.sh or Cert Spotter", ErrInvalid)
		}
		if !input.Token.IsZero() && (input.Provider != ctCertSpotter || input.ClearToken ||
			input.Token.Len() > 512 || !ctBearerToken.Match(input.Token.Reveal())) {
			return fmt.Errorf("%w: supply a valid Cert Spotter token or clear it", ErrInvalid)
		}
		if _, err := ctBase(input.BaseURL); err != nil {
			return err
		}
		settings := store.JSONString(ctSourceSettings{input.BaseURL, input.TLSRootsPEM, input.Provider})
		if id == "" {
			id = store.NewID("cts")
			if _, err := tx.ExecContext(ctx, `INSERT INTO discovery_sources(id,kind,name,settings) VALUES(?,?,?,?)`, id, ctSourceKind, input.Name, settings); err != nil {
				return err
			}
		}
		changedEndpoint := before.Provider != input.Provider || before.BaseURL != input.BaseURL || before.TLSRootsPEM != input.TLSRootsPEM
		if changedEndpoint && before.TokenConfigured && input.Token.IsZero() && !input.ClearToken {
			return fmt.Errorf("%w: replace or clear the token when changing the source endpoint, provider or TLS trust", ErrInvalid)
		}
		tokenID := before.tokenID
		if input.ClearToken {
			tokenID = ""
		}
		if !input.Token.IsZero() {
			var err error
			tokenID, err = s.Keys.Put(ctx, tx, id, ctTokenPurpose, input.Token)
			if err != nil {
				return err
			}
		}
		changedEndpoint = before.ID != "" && changedEndpoint
		changed := changedEndpoint || (before.ID != "" && tokenID != before.tokenID)
		if _, err := tx.ExecContext(ctx, `UPDATE discovery_sources SET name=?,settings=?,revision=revision+?,
			ct_token_secret_id=NULLIF(?, ''),ct_endpoint_revision=ct_endpoint_revision+? WHERE id=?`,
			input.Name, settings, changed, tokenID, changedEndpoint, id); err != nil {
			return err
		}
		var detail map[string]any
		switch {
		case before.tokenID == tokenID:
		case tokenID == "":
			detail = map[string]any{"token": "cleared"}
		case before.tokenID == "":
			detail = map[string]any{"token": "set"}
		default:
			detail = map[string]any{"token": "replaced"}
		}
		if before.TokenConfigured && tokenID != before.tokenID {
			if err := store.DeleteSecret(ctx, tx, before.tokenID); err != nil {
				return err
			}
		}
		if changed {
			if _, err := tx.ExecContext(ctx, `UPDATE discovery_ct_watches SET next_run_ms=? WHERE (source_id=? OR fallback_source_id=?) AND paused=0`, store.Ms(s.Clock.Now()), id, id); err != nil {
				return err
			}
		}
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: action, ObjectType: "discovery_source", ObjectID: id, Detail: detail}); err != nil {
			return err
		}
		var err error
		result, err = ctSource(ctx, tx, id)
		return err
	})
	return result, err
}

type ctSourceSettings struct {
	BaseURL     string `json:"baseUrl"`
	TLSRootsPEM string `json:"tlsRootsPem,omitempty"`
	Provider    string `json:"provider"`
}

type CTWatchInput struct {
	FallbackSourceID string   `json:"fallbackSourceId,omitempty"`
	SourceID         string   `json:"sourceId"`
	Domain           string   `json:"domain"`
	IntervalSeconds  int      `json:"intervalSeconds"`
	ExpectedIssuers  []string `json:"expectedIssuers"`
	Paused           bool     `json:"paused"`
}

type CTWatch struct {
	ID string `json:"id"`
	CTWatchInput
	NextRun              *time.Time `json:"nextRun"`
	LastRunID            string     `json:"lastRunId,omitempty"`
	LastRunState         string     `json:"lastRunState,omitempty"`
	LastPollPartial      bool       `json:"lastPollPartial,omitempty"`
	LastPollSourceID     string     `json:"lastPollSourceId,omitempty"`
	LastFallbackSourceID string     `json:"lastFallbackSourceId,omitempty"`
	LastFallbackReason   string     `json:"lastFallbackReason,omitempty"`

	revision, lastRevision, lastSourceRevision, lastFallbackRevision int
}

const selectCTWatch = `SELECT w.id,w.source_id,w.domain,w.interval_seconds,w.expected_issuers,w.paused,w.revision,w.next_run_ms,
	COALESCE(j.id,''),COALESCE(j.state,''),COALESCE(json_extract(j.params,'$.revision'),0),COALESCE(json_extract(j.params,'$.sourceRevision'),0),COALESCE(p.partial,0),
	COALESCE(w.fallback_source_id,''),COALESCE(json_extract(j.params,'$.fallbackRevision'),0),COALESCE(p.source_id,''),
	COALESCE(fc.fallback_reason,''),COALESCE(json_extract(j.params,'$.fallbackSourceId'),'')
	FROM discovery_ct_watches w LEFT JOIN jobs j ON j.rowid=(
		SELECT max(rowid) FROM jobs WHERE subject_type='discovery_ct_watch' AND subject_id=w.id AND kind='discovery_ct_poll')
	LEFT JOIN discovery_ct_polls p ON p.job_id=j.id
	LEFT JOIN discovery_ct_calls fc ON fc.job_id=j.id AND fc.fallback_reason<>''`

func readCTWatch(row interface{ Scan(...any) error }) (CTWatch, error) {
	var w CTWatch
	var next sql.NullInt64
	var issuers string
	err := row.Scan(&w.ID, &w.SourceID, &w.Domain, &w.IntervalSeconds, &issuers, &w.Paused, &w.revision,
		&next, &w.LastRunID, &w.LastRunState, &w.lastRevision, &w.lastSourceRevision, &w.LastPollPartial,
		&w.FallbackSourceID, &w.lastFallbackRevision, &w.LastPollSourceID, &w.LastFallbackReason, &w.LastFallbackSourceID)
	if errors.Is(err, sql.ErrNoRows) {
		return w, store.ErrNotFound
	}
	if err != nil {
		return w, err
	}
	if w.LastFallbackReason == "" {
		w.LastFallbackSourceID = ""
	}
	if next.Valid {
		at := store.T(next.Int64)
		w.NextRun = &at
	}
	return w, json.Unmarshal([]byte(issuers), &w.ExpectedIssuers)
}

func ctWatch(ctx context.Context, q store.Querier, id string) (CTWatch, error) {
	return readCTWatch(q.QueryRowContext(ctx, selectCTWatch+` WHERE w.id=?`, id))
}

func (s *Service) CTWatches(ctx context.Context) ([]CTWatch, error) {
	rows, err := s.DB.SQL().QueryContext(ctx, selectCTWatch+` ORDER BY w.domain`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CTWatch{}
	for rows.Next() {
		w, err := readCTWatch(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *Service) SaveCTWatch(ctx context.Context, actor, id string, in CTWatchInput) (CTWatch, error) {
	in.Domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.Domain), "."))
	if !strings.Contains(in.Domain, ".") || !validScanHost(in.Domain) {
		return CTWatch{}, fmt.Errorf("%w: enter the watched domain without a wildcard", ErrInvalid)
	}
	if _, err := netip.ParseAddr(in.Domain); err == nil {
		return CTWatch{}, fmt.Errorf("%w: a CT watch takes a DNS name", ErrInvalid)
	}
	if in.IntervalSeconds == 0 {
		in.IntervalSeconds = 3600
	}
	if in.IntervalSeconds < 60 || in.IntervalSeconds > 30*24*60*60 || len(in.ExpectedIssuers) > 32 {
		return CTWatch{}, fmt.Errorf("%w: use an interval of 60 seconds to 30 days and at most 32 issuer names", ErrInvalid)
	}
	names := make([]string, 0, len(in.ExpectedIssuers))
	for _, name := range in.ExpectedIssuers {
		name = strings.TrimSpace(name)
		if name == "" || len(name) > 1024 || strings.ContainsFunc(name, unicode.IsControl) {
			return CTWatch{}, fmt.Errorf("%w: expected issuers must be nonempty certificate issuer names", ErrInvalid)
		}
		names = append(names, name)
	}
	slices.Sort(names)
	in.ExpectedIssuers = slices.Compact(names)
	var out CTWatch
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := ctSource(ctx, tx, in.SourceID); err != nil {
			return err
		}
		if in.FallbackSourceID != "" {
			if in.FallbackSourceID == in.SourceID {
				return fmt.Errorf("%w: choose a different fallback source or turn fallback off", ErrInvalid)
			}
			if _, err := ctSource(ctx, tx, in.FallbackSourceID); err != nil {
				return err
			}
		}
		action := "discovery.ct_watch.created"
		var next any
		if !in.Paused {
			next = store.Ms(s.Clock.Now())
		}
		var err error
		if id == "" {
			id = store.NewID("ctw")
			_, err = tx.ExecContext(ctx, `INSERT INTO discovery_ct_watches(id,source_id,fallback_source_id,domain,interval_seconds,expected_issuers,paused,revision,next_run_ms)
				VALUES(?,?,NULLIF(?,''),?,?,?,?,1,?)`, id, in.SourceID, in.FallbackSourceID, in.Domain, in.IntervalSeconds, store.JSONString(in.ExpectedIssuers), in.Paused, next)
		} else {
			action = "discovery.ct_watch.updated"
			old, err := ctWatch(ctx, tx, id)
			if err != nil {
				return err
			}
			changed := old.FallbackSourceID != in.FallbackSourceID || old.SourceID != in.SourceID || old.Domain != in.Domain || old.IntervalSeconds != in.IntervalSeconds ||
				old.Paused != in.Paused || !slices.Equal(old.ExpectedIssuers, in.ExpectedIssuers)
			if changed {
				_, err = tx.ExecContext(ctx, `UPDATE discovery_ct_watches SET source_id=?,fallback_source_id=NULLIF(?,''),domain=?,interval_seconds=?,expected_issuers=?,
					paused=?,revision=revision+1,next_run_ms=? WHERE id=?`,
					in.SourceID, in.FallbackSourceID, in.Domain, in.IntervalSeconds, store.JSONString(in.ExpectedIssuers), in.Paused, next, id)
				if err != nil {
					return ctSettingsError(err)
				}
			}
			reset := old.SourceID != in.SourceID || old.Domain != in.Domain
			if reset || old.FallbackSourceID != in.FallbackSourceID {
				if _, err := tx.ExecContext(ctx, "DELETE FROM discovery_ct_fallback_cursors WHERE watch_id=?", id); err != nil {
					return err
				}
			}
			if !reset && old.FallbackSourceID != "" && old.FallbackSourceID != in.FallbackSourceID {
				if err := clearCTMembership(ctx, tx, id, old.FallbackSourceID); err != nil {
					return err
				}
				old.CTWatchInput = in
				held, err := loadMatches(ctx, tx)
				if err != nil {
					return err
				}
				findings, err := ctFindings(ctx, tx, old, held, s.Clock.Now())
				if err != nil {
					return err
				}
				if err = s.updateCTAlert(ctx, tx, old, findings, old.LastPollPartial); err != nil {
					return err
				}
			}
			if reset {
				if _, err := tx.ExecContext(ctx, `DELETE FROM discovery_ct_cursors WHERE watch_id=?`, id); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `UPDATE discovery_ct_watch_issuances SET present=0 WHERE watch_id=?`, id); err != nil {
					return err
				}
				if err := s.Audit.CloseAlert(ctx, tx, ctWatchType, id, cause.DiscoveryCTExternal); err != nil {
					return err
				}
			}
		}
		if err != nil {
			return ctSettingsError(err)
		}
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: action, ObjectType: ctWatchType, ObjectID: id,
			Detail: map[string]any{"sourceId": in.SourceID, "fallbackSourceId": in.FallbackSourceID}}); err != nil {
			return err
		}
		out, err = ctWatch(ctx, tx, id)
		return err
	})
	return out, err
}

func ctSettingsError(err error) error {
	if store.IsUnique(err) {
		return store.ErrConflict
	}
	return err
}

func ctHost(u *url.URL) string {
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

func (s *Service) PollCT(ctx context.Context, actor, id, key string) (engine.Job, error) {
	if key == "" {
		key = store.NewID("request")
	}
	return s.submitCT(ctx, actor, id, "manual:"+key, false)
}

func (s *Service) submitCT(ctx context.Context, actor, id, key string, scheduled bool) (engine.Job, error) {
	var jobID string
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		w, err := ctWatch(ctx, tx, id)
		if scheduled && errors.Is(err, store.ErrNotFound) {
			return nil // Deleted after the scheduler listed due work.
		}
		if err != nil {
			return err
		}
		src, err := ctSource(ctx, tx, w.SourceID)
		if err != nil {
			return err
		}
		var fallback CTSource
		if w.FallbackSourceID != "" {
			fallback, err = ctSource(ctx, tx, w.FallbackSourceID)
			if err != nil {
				return err
			}
		}
		now := s.Clock.Now()
		if scheduled {
			// Only failures with the current configuration park this watch.
			parked := w.LastRunState == engine.JobNeedsAttention || w.LastRunState == engine.JobFailed
			stopped := parked && w.lastRevision == w.revision && w.lastSourceRevision == src.revision && w.lastFallbackRevision == fallback.revision
			if w.Paused || w.NextRun == nil || w.NextRun.After(now) || stopped {
				return nil
			}
			key = fmt.Sprintf("scheduled:%d:%d:%d:%d", store.Ms(*w.NextRun), w.revision, src.revision, fallback.revision)
		}
		idempotent := CTKind + ":" + id + ":" + key
		err = tx.QueryRowContext(ctx, `SELECT id FROM jobs WHERE idempotency_key=?`, idempotent).Scan(&jobID)
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if w.Paused {
			return fmt.Errorf("%w: the CT watch is paused", store.ErrConflict)
		}
		err = tx.QueryRowContext(ctx, `SELECT id FROM jobs WHERE kind=? AND subject_id=? AND state IN ('queued','running') LIMIT 1`, CTKind, id).Scan(&jobID)
		if err == nil && !scheduled {
			return fmt.Errorf("%w: a poll of this CT watch is already active", store.ErrConflict)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		u, err := ctBase(src.BaseURL)
		if err != nil {
			return err
		}
		host := ctHost(u)
		params := map[string]string{"revision": strconv.Itoa(w.revision), "sourceRevision": strconv.Itoa(src.revision), "host": host, "sourceId": src.ID}
		if fallback.ID != "" {
			params["fallbackSourceId"] = fallback.ID
			params["fallbackRevision"] = strconv.Itoa(fallback.revision)
		}
		queued, _, err := s.Engine.SubmitTx(ctx, tx, engine.JobSpec{Kind: CTKind, SubjectType: ctWatchType, SubjectID: id,
			IdempotencyKey: idempotent, LockKey: CTKind + ":" + host, Actor: actor,
			Params: params,
		})
		if err != nil {
			return err
		}
		jobID = queued.ID
		_, err = tx.ExecContext(ctx, `UPDATE discovery_ct_watches SET next_run_ms=? WHERE id=?`,
			store.Ms(now.Add(time.Duration(w.IntervalSeconds)*time.Second)), id)
		return err
	})
	if err != nil || jobID == "" {
		return engine.Job{}, err
	}
	return s.Engine.Job(ctx, jobID)
}

func (s *Service) ScheduleCT(ctx context.Context) error {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT id FROM discovery_ct_watches WHERE paused=0 AND next_run_ms<=? ORDER BY next_run_ms,id`,
		store.Ms(s.Clock.Now()))
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if _, err := s.submitCT(ctx, "system", id, "", true); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
