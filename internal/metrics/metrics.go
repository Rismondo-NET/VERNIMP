// Package metrics exposes a read-only Prometheus scrape on the console listener.
package metrics

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type Service struct {
	DB      *store.DB
	Clock   clock.Clock
	Audit   *audit.Writer
	Version string
	Refuse  http.HandlerFunc // console admission and audit for invalid credentials
	process bool
}

// Process is the provider's one platform scrape. Domain separation prevents a
// copied combined or tenant credential row granting access to process totals.
func Process(db *store.DB, clk clock.Clock, aud *audit.Writer, refuse http.HandlerFunc) *Service {
	return &Service{DB: db, Clock: clk, Audit: aud, Refuse: refuse, process: true}
}

func (s *Service) digest(token []byte) [32]byte {
	if !s.process {
		return sha256.Sum256(token)
	}
	data := append([]byte("vernimp/process-metrics/v1\x00"), token...)
	defer clear(data)
	return sha256.Sum256(data)
}

type Status struct {
	Enabled                 bool       `json:"enabled"`
	ChangedAt               *time.Time `json:"changedAt,omitempty"`
	IncludeCertificateNames bool       `json:"includeCertificateNames"`
}

func (s *Service) Status(ctx context.Context) (Status, error) {
	var out Status
	var changed sql.NullInt64
	err := s.DB.SQL().QueryRowContext(ctx, `SELECT token_hash IS NOT NULL,changed_ms,include_certificate_names FROM metrics_access WHERE id=1`).
		Scan(&out.Enabled, &changed, &out.IncludeCertificateNames)
	if changed.Valid {
		at := store.T(changed.Int64)
		out.ChangedAt = &at
	}
	return out, err
}

func (s *Service) SetCertificateNames(ctx context.Context, actor string, include bool) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE metrics_access SET include_certificate_names=? WHERE id=1`, include); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "metrics.settings_changed", ObjectType: "system",
			ObjectID: "metrics", Detail: map[string]any{"include_certificate_names": include}})
	})
}

// Rotate enables the endpoint and replaces any previous token. Only this call
// returns the plaintext; a retry creates another token.
func (s *Service) Rotate(ctx context.Context, actor string) (vault.Secret, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return vault.Secret{}, err
	}
	defer clear(raw[:])
	token := base64.RawURLEncoding.AppendEncode(nil, raw[:])
	defer clear(token)
	hash := s.digest(token)
	if err := s.change(ctx, actor, hash[:], "metrics.token_rotated"); err != nil {
		return vault.Secret{}, err
	}
	return vault.NewSecret(token), nil
}

func (s *Service) Revoke(ctx context.Context, actor string) error {
	return s.change(ctx, actor, nil, "metrics.token_revoked")
}

func (s *Service) change(ctx context.Context, actor string, hash []byte, action string) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE metrics_access SET token_hash=?,changed_ms=? WHERE id=1`, hash, store.Ms(s.Clock.Now())); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: action, ObjectType: "system", ObjectID: "metrics"})
	})
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	var stored []byte
	if err := s.DB.SQL().QueryRowContext(ctx, `SELECT token_hash FROM metrics_access WHERE id=1`).Scan(&stored); err != nil {
		http.Error(w, "metrics unavailable", http.StatusServiceUnavailable)
		return
	}
	if len(stored) == 0 {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	auth := r.Header.Values("Authorization")
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	hash := s.digest([]byte(token))
	if len(auth) != 1 || !strings.EqualFold(scheme, "Bearer") || subtle.ConstantTimeCompare(stored, hash[:]) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="vernimp metrics"`)
		if s.Refuse != nil {
			s.Refuse(w, r)
		} else {
			http.Error(w, "valid metrics bearer token required", http.StatusUnauthorized)
		}
		return
	}
	// Complete collection before starting the response. A database failure
	// must not look like a successful partial scrape.
	data, err := s.collect(ctx)
	if err != nil {
		http.Error(w, "metrics unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write(data)
}

var labelEscape = strings.NewReplacer("\\", "\\\\", "\n", "\\n", "\"", "\\\"")

func label(value string) string { return "\"" + labelEscape.Replace(value) + "\"" }

func (s *Service) collect(ctx context.Context) ([]byte, error) {
	q, now := s.DB.SQL(), s.Clock.Now()
	if s.process {
		// Never run a combined collector and filter its output. This fixed,
		// label-free count reads only platform registry state, not cell data.
		var active int
		if err := q.QueryRowContext(ctx, `SELECT count(*) FROM tenants WHERE state='active'`).Scan(&active); err != nil {
			return nil, err
		}
		return fmt.Appendf(nil, "# TYPE vernimp_active_tenants gauge\nvernimp_active_tenants %d\n", active), nil
	}
	var includeNames bool
	if err := q.QueryRowContext(ctx, `SELECT include_certificate_names FROM metrics_access WHERE id=1`).Scan(&includeNames); err != nil {
		return nil, err
	}
	certs, err := reports.Inventory(ctx, q, now, nil, nil)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	states := map[string]int{}
	fmt.Fprintln(&out, "# TYPE vernimp_certificate_expiry_days gauge")
	for _, c := range certs {
		states[c.State]++
		if c.NotAfter != nil {
			fmt.Fprintf(&out, "vernimp_certificate_expiry_days{id=%s", label(c.ID))
			if includeNames {
				fmt.Fprintf(&out, ",name=%s", label(c.Name))
			}
			fmt.Fprintf(&out, "} %g\n", c.NotAfter.Sub(now).Hours()/24)
		}
	}
	fmt.Fprintln(&out, "# TYPE vernimp_certificates gauge")
	for _, state := range []string{"active", "expired", "needs_attention", "not_issued", "paused", reports.StateRevoked} {
		fmt.Fprintf(&out, "vernimp_certificates{state=%s} %d\n", label(state), states[state])
	}
	if err := writeEngineLoad(ctx, q, &out, now); err != nil {
		return nil, err
	}
	if err := writeGrouped(ctx, q, &out, "vernimp_renewals", "outcome", `SELECT state, COUNT(*) FROM jobs
        WHERE kind=? AND json_extract(params,'$.action') IN (?, ?) GROUP BY state ORDER BY state`,
		acme.Kind, approval.ActionRenew, approval.ActionForceRenew); err != nil {
		return nil, err
	}
	if err := writeGrouped(ctx, q, &out, "vernimp_deliveries", "outcome", `SELECT state, COUNT(*) FROM jobs
        WHERE kind=? AND COALESCE(json_extract(params,'$.mode'),'')<>? GROUP BY state ORDER BY state`,
		deploy.Kind, deploy.ModeImport); err != nil {
		return nil, err
	}
	if err := writeGrouped(ctx, q, &out, "vernimp_open_alerts", "condition", `
		SELECT CASE WHEN instr(condition, ':')=0 THEN condition
			ELSE substr(condition,1,instr(condition, ':')-1) END AS code, COUNT(*) FROM alerts
		WHERE state='open' GROUP BY code ORDER BY code`); err != nil {
		return nil, err
	}
	verified, err := backup.LastVerifiedAt(ctx, q)
	if err != nil {
		return nil, err
	}
	fmt.Fprintln(&out, "# TYPE vernimp_backup_last_verified_age_seconds gauge")
	if !verified.IsZero() {
		fmt.Fprintf(&out, "vernimp_backup_last_verified_age_seconds %g\n", max(0, now.Sub(verified).Seconds()))
	}
	var lastSuccess sql.NullInt64
	if err := q.QueryRowContext(ctx, `SELECT last_success_ms FROM heartbeat_settings WHERE id=1`).Scan(&lastSuccess); err != nil {
		return nil, err
	}
	fmt.Fprintln(&out, "# TYPE vernimp_heartbeat_last_success_timestamp_seconds gauge")
	fmt.Fprintf(&out, "vernimp_heartbeat_last_success_timestamp_seconds %d\n", lastSuccess.Int64/1000)
	if err := writeGrouped(ctx, q, &out, "vernimp_worker_last_poll_age_seconds", "id", `SELECT id, MAX(0,(?-last_seen_ms)/1000)
        FROM worker_hosts WHERE state<>'revoked' AND last_seen_ms>0 ORDER BY id`, store.Ms(now)); err != nil {
		return nil, err
	}
	fmt.Fprintln(&out, "# TYPE vernimp_build_info gauge")
	fmt.Fprintf(&out, "vernimp_build_info{version=%s} 1\n", label(s.Version))
	return out.Bytes(), nil
}

func writeGrouped(ctx context.Context, q store.Querier, out *bytes.Buffer, name, key, query string, args ...any) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	fmt.Fprintf(out, "# TYPE %s gauge\n", name)
	for rows.Next() {
		var value string
		var n int64
		if err := rows.Scan(&value, &n); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s{%s=%s} %d\n", name, key, label(value), n)
	}
	return rows.Err()
}
