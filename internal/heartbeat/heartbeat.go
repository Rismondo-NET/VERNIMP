// Package heartbeat sends a periodic health signal to a single configured HTTPS origin.
package heartbeat

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const objectID = "heartbeat"
const purpose = "heartbeat-url"

var ErrInvalid = errors.New("invalid heartbeat settings")
var ErrPrivateAddresses = errors.New("privateAddresses")

type Service struct {
	DB    *store.DB
	Clock clock.Clock
	Guard *netguard.Guard
	Keys  *keystore.Keystore
	Audit *audit.Writer
	// TenantNetworks limits private heartbeat destinations to the heartbeat
	// ranges of the cell's tenant. nil is the combined cell.
	TenantNetworks *netguard.TenantScope
	roots          *x509.CertPool // local TLS doubles; nil uses the server's system trust
}

type Settings struct {
	Enabled          bool     `json:"enabled"`
	IntervalMinutes  int      `json:"intervalMinutes"`
	FailureSuffix    string   `json:"failureSuffix"`
	PrivateAddresses []string `json:"privateAddresses"`
}

type Status struct {
	Settings
	PrivateAddressesPending bool       `json:"privateAddressesPending,omitempty"`
	URLConfigured           bool       `json:"urlConfigured"`
	LastAttempt             *time.Time `json:"lastAttempt,omitempty"`
	LastSuccess             *time.Time `json:"lastSuccess,omitempty"`
	Result                  string     `json:"result"`
	Cause                   string     `json:"cause,omitempty"`
	HTTPStatus              int        `json:"httpStatus,omitempty"`
}

var validSuffix = regexp.MustCompile(`^(/[A-Za-z0-9_-]+)+$`)

func ValidFailureSuffix(s string) bool {
	return s == "" || len(s) <= 128 && validSuffix.MatchString(s)
}

func parseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 4096 || u.Scheme != "https" || u.Opaque != "" ||
		u.User != nil || u.Hostname() == "" || u.Fragment != "" ||
		strings.Contains(u.Host, "%") || strings.HasSuffix(u.Host, ":") {
		return nil, ErrInvalid
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, ErrInvalid
		}
	}
	return u, nil
}

func (s *Service) Configure(ctx context.Context, actor string, cfg Settings, endpoint vault.Secret) error {
	if cfg.IntervalMinutes < 1 || cfg.IntervalMinutes > 1440 || !ValidFailureSuffix(cfg.FailureSuffix) {
		return ErrInvalid
	}
	var addresses sql.NullString
	if cfg.PrivateAddresses != nil {
		list, err := netguard.ParsePrivateAddresses(cfg.PrivateAddresses)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrPrivateAddresses, err)
		}
		cfg.PrivateAddresses = list.Strings()
		encoded, err := json.Marshal(cfg.PrivateAddresses)
		if err != nil {
			return err
		}
		addresses = sql.NullString{String: string(encoded), Valid: true}
	}
	if !endpoint.IsZero() {
		if _, err := parseURL(string(endpoint.Reveal())); err != nil {
			return err
		}
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		var old sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT url_secret_id FROM heartbeat_settings WHERE id=1`).Scan(&old); err != nil {
			return err
		}
		id := old
		changed := !endpoint.IsZero()
		if changed {
			sealed, err := s.Keys.Put(ctx, tx, objectID, purpose, endpoint)
			if err != nil {
				return err
			}
			id = sql.NullString{String: sealed, Valid: true}
		}
		if cfg.Enabled && !id.Valid {
			return ErrInvalid
		}
		if _, err := tx.ExecContext(ctx, `UPDATE heartbeat_settings SET enabled=?,interval_minutes=?,failure_suffix=?,
            private_addresses=COALESCE(?,private_addresses),
            private_addresses_pending=CASE WHEN ? OR ? THEN 0 ELSE private_addresses_pending END,
            url_secret_id=?,generation=generation+1,next_attempt_ms=0,last_attempt_ms=NULL,result='',cause='',http_status=0,
            last_success_ms=CASE WHEN ? THEN NULL ELSE last_success_ms END WHERE id=1`,
			cfg.Enabled, cfg.IntervalMinutes, cfg.FailureSuffix, addresses, addresses.Valid, changed, id, changed); err != nil {
			return err
		}
		if changed && old.Valid {
			if err := store.DeleteSecret(ctx, tx, old.String); err != nil {
				return err
			}
		}
		detail := map[string]any{"enabled": cfg.Enabled, "interval_minutes": cfg.IntervalMinutes, "failure_signal": cfg.FailureSuffix != "", "url_replaced": changed}
		if addresses.Valid {
			detail["private_addresses"] = cfg.PrivateAddresses
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "heartbeat.configured", ObjectType: "system", ObjectID: objectID, Detail: detail})
	})
}

func (s *Service) Status(ctx context.Context) (Status, error) {
	var out Status
	var attempt, success sql.NullInt64
	var addresses string
	err := s.DB.SQL().QueryRowContext(ctx, `SELECT enabled,interval_minutes,failure_suffix,private_addresses,private_addresses_pending,url_secret_id IS NOT NULL,
        last_attempt_ms,last_success_ms,result,cause,http_status FROM heartbeat_settings WHERE id=1`).Scan(
		&out.Enabled, &out.IntervalMinutes, &out.FailureSuffix, &addresses, &out.PrivateAddressesPending, &out.URLConfigured, &attempt, &success, &out.Result, &out.Cause, &out.HTTPStatus)
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal([]byte(addresses), &out.PrivateAddresses); err != nil {
		return out, err
	}
	if attempt.Valid {
		at := store.T(attempt.Int64)
		out.LastAttempt = &at
	}
	if success.Valid {
		at := store.T(success.Int64)
		out.LastSuccess = &at
	}
	return out, nil
}

// Health reports whether the service is healthy and whether enough startup
// evidence exists to send either signal.
type Health func(context.Context) (healthy, ready bool)

// Tick records the intent and next scheduled interval before making a call.
// A crash or transport error leaves the outcome unknown. Such a signal is
// never replayed; the next scheduled signal reports current health.
func (s *Service) Tick(ctx context.Context, health Health) error {
	started := s.Clock.Now()
	var slot struct {
		secret, suffix, addresses string
		minutes, generation, next int64
	}
	err := s.DB.SQL().QueryRowContext(ctx, `SELECT url_secret_id,failure_suffix,private_addresses,interval_minutes,generation,next_attempt_ms
        FROM heartbeat_settings WHERE id=1 AND enabled=1 AND private_addresses_pending=0 AND next_attempt_ms<=?`, store.Ms(started)).Scan(
		&slot.secret, &slot.suffix, &slot.addresses, &slot.minutes, &slot.generation, &slot.next)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	healthy, ready := health(ctx)
	if !ready {
		return nil
	}
	var endpoint *url.URL
	result, cause := "unavailable", "heartbeat_url_unavailable"
	if secret, err := s.Keys.Get(ctx, s.DB.SQL(), slot.secret, objectID, purpose); err == nil {
		endpoint, _ = parseURL(string(secret.Reveal()))
		secret.Zero()
	}
	if !healthy && slot.suffix == "" {
		endpoint, result, cause = nil, "unhealthy", ""
	}
	if endpoint != nil {
		result, cause = "unknown", "heartbeat_outcome_unknown"
		if !healthy {
			rawPath := strings.TrimSuffix(endpoint.EscapedPath(), "/") + slot.suffix
			endpoint.Path, _ = url.PathUnescape(rawPath)
			endpoint.RawPath = rawPath
		}
	}

	wrote, err := s.DB.SQL().ExecContext(ctx, `UPDATE heartbeat_settings SET
        last_attempt_ms=?,next_attempt_ms=?,result=?,cause=?,http_status=0
        WHERE id=1 AND enabled=1 AND generation=? AND next_attempt_ms=?`, store.Ms(started),
		store.Ms(started.Add(time.Duration(slot.minutes)*time.Minute)), result, cause, slot.generation, slot.next)
	if err != nil {
		return err
	}
	n, err := wrote.RowsAffected()
	if err != nil || n == 0 || endpoint == nil {
		return err
	}
	var addresses []string
	code, cause := 0, "heartbeat_policy_refused"
	if err := json.Unmarshal([]byte(slot.addresses), &addresses); err == nil {
		code, cause = s.ping(ctx, endpoint, addresses)
	}
	switch {
	case cause == "heartbeat_outcome_unknown":
		result = "unknown"
	case code == 0:
		result = "not_sent"
	case code < 200 || code >= 300:
		result, cause = "rejected", "heartbeat_receiver_refused"
	case healthy:
		result = "healthy"
	default:
		result = "failure_signalled"
	}
	_, err = s.DB.SQL().ExecContext(ctx, `UPDATE heartbeat_settings SET result=?,cause=?,http_status=?,
        last_success_ms=CASE WHEN ? THEN ? ELSE last_success_ms END
        WHERE id=1 AND enabled=1 AND generation=? AND last_attempt_ms=?`,
		result, cause, code, result == "healthy", store.Ms(s.Clock.Now()), slot.generation, store.Ms(started))
	return err
}

func (s *Service) ping(ctx context.Context, endpoint *url.URL, addresses []string) (int, string) {
	const timeout = 10 * time.Second
	ctx, cancel := clock.WithTimeout(ctx, timeout)
	defer cancel()
	private, err := netguard.ParsePrivateAddresses(addresses)
	if err != nil {
		return 0, "heartbeat_policy_refused"
	}
	policy := netguard.DestinationPolicy(endpoint.Hostname(), private)
	policy.Tenant, policy.Purpose = s.TenantNetworks, netguard.PurposeHeartbeat
	dialer := s.Guard.Dialer(policy)
	if err := dialer.Pin(ctx, endpoint.Hostname()); err != nil {
		if errors.Is(err, netguard.ErrBlockedAddress) {
			return 0, "heartbeat_address_blocked"
		}
		if errors.Is(err, netguard.ErrRefused) {
			return 0, "heartbeat_policy_refused"
		}
		return 0, "heartbeat_dns_failed"
	}
	var connected, handshake, started atomic.Bool
	trace := &httptrace.ClientTrace{
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				connected.Store(true)
			}
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				handshake.Store(true)
			}
		},
		WroteHeaders: func() { started.Store(true) },
		WroteRequest: func(httptrace.WroteRequestInfo) { started.Store(true) },
	}
	client := dialer.Client(netguard.Options{
		TLS:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: s.roots, Time: s.Clock.Now},
		Timeout: timeout, DisableKeepAlives: true,
	})
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return 0, "heartbeat_request_failed"
	}
	resp, err := client.Do(req)
	if err != nil {
		// The error and response body may carry the secret URL.
		switch {
		case started.Load():
			return 0, "heartbeat_outcome_unknown"
		case !connected.Load():
			return 0, "heartbeat_connect_failed"
		case !handshake.Load():
			return 0, "heartbeat_tls_failed"
		default:
			return 0, "heartbeat_request_failed"
		}
	}
	resp.Body.Close()
	return resp.StatusCode, ""
}
