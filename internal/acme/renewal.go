package acme

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	legoacme "github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/acme/api"
	legocert "github.com/go-acme/lego/v4/certificate"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const renewalPoll = 24 * time.Hour

// ParamEarlyReplacement records why a renewal was admitted, even if it
// finishes after a restart or a later poll changes the suggested window.
const ParamEarlyReplacement = "early_replacement"

// Clamp a supplied ARI polling interval to one minute through one day.
// An absent or invalid header leaves the caller to use its default.
func renewalRetryAfter(v string, now time.Time) time.Duration {
	if secs, err := strconv.ParseUint(v, 10, 64); err == nil {
		return time.Duration(min(max(secs, 60), uint64(renewalPoll/time.Second))) * time.Second
	}
	if at, err := http.ParseTime(v); err == nil {
		return min(max(at.Sub(now), time.Minute), renewalPoll)
	}
	return 0
}

// RenewalInfo is the last completed ARI read for one version. A failed read
// preserves the previous pick for reuse if the same window is seen again, but
// the scheduler uses the fraction until a fresh read succeeds.
type RenewalInfo struct {
	Read, Start, End, Pick time.Time
	Problem                string
	failure                remote.Kind
}

func (s *Issuer) CachedRenewalInfo(ctx context.Context, versionID string) (RenewalInfo, error) {
	all, err := CachedRenewalInfos(ctx, s.DB.SQL(), []string{versionID})
	return all[versionID], err
}

// CachedRenewalInfos is CachedRenewalInfo for several versions. One the CA was
// never asked about has no entry.
func CachedRenewalInfos(ctx context.Context, q store.Querier, versionIDs []string) (map[string]RenewalInfo, error) {
	rows, err := q.QueryContext(ctx, `SELECT version_id,read_ms,window_start_ms,window_end_ms,pick_ms,problem FROM renewal_info
		WHERE version_id IN (SELECT value FROM json_each(?))`, store.JSONString(versionIDs))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]RenewalInfo{}
	for rows.Next() {
		var id string
		var v RenewalInfo
		var read, start, end, pick sql.NullInt64
		if err := rows.Scan(&id, &read, &start, &end, &pick, &v.Problem); err != nil {
			return nil, err
		}
		v.Read, v.Start, v.End, v.Pick = store.FromNullMs(read), store.FromNullMs(start), store.FromNullMs(end), store.FromNullMs(pick)
		out[id] = v
	}
	return out, rows.Err()
}

func renewalID(v store.Version) (string, error) {
	leaf, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
	if err != nil {
		return "", err
	}
	// lego also encodes a missing keyIdentifier as an empty first part.
	// That is not a usable ARI ID, including in the next order's replaces.
	if len(leaf[0].AuthorityKeyId) == 0 {
		return "", errors.New("certificate lacks an authority key identifier")
	}
	return legocert.MakeARICertID(leaf[0])
}

// replacementID trusts the order provenance recorded when VERNIMP sent the
// previous newOrder. A leaf's issuer name cannot establish its ACME account.
// Which CA profile ordered it does not matter: the CA knows only the account. It
// accepts only an order that shares a name with what it replaces (RFC 9773).
func (s *Issuer) replacementID(ctx context.Context, ca store.CAProfile, names []string, v store.Version) (string, error) {
	var same bool
	err := s.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM acme_orders
		WHERE id=? AND certificate_id=? AND state='valid'
		AND directory_url=? AND directory_url<>'' AND account_url=? AND account_url<>'')`,
		v.OrderID, v.CertificateID, ca.DirectoryURL, ca.AccountURL).Scan(&same)
	if err != nil || !same {
		return "", err
	}
	leaf, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
	if err != nil || !slices.ContainsFunc(leaf[0].DNSNames, func(name string) bool { return slices.Contains(names, name) }) {
		return "", nil
	}
	id, _ := renewalID(v) // Some leaves have no usable ARI identifier.
	return id, nil
}

// NamesReplaced says whether the next order for these names will name v as the
// certificate it replaces, at a CA that supports it.
func (s *Issuer) NamesReplaced(ctx context.Context, ca store.CAProfile, names []string, v store.Version) (bool, error) {
	id, err := s.replacementID(ctx, ca, names, v)
	return id != "", err
}

// RenewalInfoDue says whether RefreshRenewalInfo would read now. It holds up no
// writer; the reservation still decides.
func (s *Issuer) RenewalInfoDue(ctx context.Context, versionID string) (due bool, err error) {
	now := s.Clock.Now()
	err = s.DB.SQL().QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM renewal_info WHERE version_id=? AND next_read_ms>? AND next_read_ms<=?)`,
		versionID, store.Ms(now), latestRenewalRead(now)).Scan(&due)
	return due, err
}

// latestRenewalRead: a next read further away than the longest interval was
// reserved on a clock that has since been set back. It is not waited for.
func latestRenewalRead(now time.Time) int64 {
	return store.Ms(now.Add(renewalPoll + ClockStepTolerance))
}

// RefreshRenewalInfo makes only credential-free, guarded GETs. It is not an
// issuance action and does not touch the account, order journal or DNS. Reserve
// the poll before the call to avoid concurrent reads and immediate replays after
// a restart. No remote failure prevents using the fraction instead.
func (s *Issuer) RefreshRenewalInfo(ctx context.Context, ca store.CAProfile, v store.Version) error {
	if err := s.Environments.CheckStaging(ca.Environment, ca.DirectoryURL); err != nil {
		return err
	}
	if v.CAProfileID != "" && v.CAProfileID != ca.ID {
		return nil // another CA issued this version
	}
	if ca.Status == store.StatusCredentialRejected {
		return nil // the existing credential refusal policy also silences these reads
	}
	now := s.Clock.Now()
	// Reserve longer than the 10-second I/O deadline. A crashed poll must
	// not silence a new CA instruction for a day. Recheck the version and
	// policy here in case they changed during the scheduler's pass.
	reserved := store.Ms(now.Add(time.Minute))
	var lastRead sql.NullInt64
	var lastProblem string
	err := s.DB.SQL().QueryRowContext(ctx, `INSERT INTO renewal_info(version_id,next_read_ms)
		SELECT ?, ? FROM certificates c
		WHERE c.id=? AND c.ca_profile_id=? AND c.paused=0 AND c.renew_before_days=0
		AND ?=(SELECT id FROM versions WHERE certificate_id=c.id ORDER BY created_ms DESC, rowid DESC LIMIT 1)
		ON CONFLICT(version_id) DO UPDATE SET next_read_ms=excluded.next_read_ms WHERE next_read_ms<=? OR next_read_ms>?
		RETURNING read_ms,problem`, v.ID, reserved, v.CertificateID, ca.ID, v.ID, store.Ms(now),
		latestRenewalRead(now)).Scan(&lastRead, &lastProblem)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	readCtx, cancel := clock.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	info, retry := s.readRenewalInfo(readCtx, ca, v)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	readAt := s.Clock.Now()
	// Error backoff takes precedence over an earlier polling hint (RFC
	// 9773 §4.3.2). Keep a longer wait on a transient error. A permanent
	// failure uses the local default, except for an explicit rate limit.
	switch {
	case info.failure == remote.Retryable:
		retry = max(retry, renewalBackoff(now, store.FromNullMs(lastRead), lastProblem))
	case retry <= 0 || (info.Problem != "" && info.failure != remote.RateLimited):
		retry = renewalPoll
	}
	next := store.Ms(readAt.Add(retry))
	if info.Problem != "" {
		_, err = s.DB.SQL().ExecContext(ctx, `UPDATE renewal_info SET next_read_ms=?,read_ms=?,problem=? WHERE version_id=? AND next_read_ms=?`, next, store.Ms(readAt), info.Problem, v.ID, reserved)
		return err
	}
	if info.Start.IsZero() { // The directory does not advertise ARI.
		_, err = s.DB.SQL().ExecContext(ctx, `UPDATE renewal_info SET next_read_ms=?,read_ms=?,problem='',
			window_start_ms=NULL,window_end_ms=NULL,pick_ms=NULL WHERE version_id=? AND next_read_ms=?`, next, store.Ms(readAt), v.ID, reserved)
		return err
	}
	start, end := store.Ms(info.Start), store.Ms(info.End)
	pick := start + rand.Int64N(end-start)
	_, err = s.DB.SQL().ExecContext(ctx, `UPDATE renewal_info SET next_read_ms=?,read_ms=?,problem='',
		pick_ms=CASE WHEN window_start_ms=? AND window_end_ms=? THEN pick_ms ELSE ? END,
		window_start_ms=?,window_end_ms=? WHERE version_id=? AND next_read_ms=?`, next, store.Ms(readAt), start, end, pick, start, end, v.ID, reserved)
	return err
}

// Back off temporary read failures without delaying issuance (RFC 9773
// §4.3.3). The last failed poll is durable. A scheduler that was down during
// a wait skips short retry intervals instead of replaying missed polls.
func renewalBackoff(now, lastRead time.Time, lastProblem string) time.Duration {
	jitter := time.Duration(rand.IntN(60)) * time.Second
	if (lastProblem != "ari_unavailable" && lastProblem != "ari_directory_unavailable") || now.Before(lastRead) {
		return time.Minute + jitter
	}
	switch elapsed := now.Sub(lastRead); {
	case elapsed < 4*time.Minute:
		return 4*time.Minute + jitter
	case elapsed < 16*time.Minute:
		return 16*time.Minute + jitter
	default:
		return 6 * time.Hour
	}
}

func (s *Issuer) readRenewalInfo(ctx context.Context, ca store.CAProfile, v store.Version) (RenewalInfo, time.Duration) {
	cl, err := s.connect(ctx, ca, "", nil)
	if err != nil {
		var retry time.Duration
		if cl != nil {
			retry = renewalRetryAfter(cl.directoryRetry, s.Clock.Now())
		}
		return RenewalInfo{Problem: "ari_directory_unavailable", failure: remote.KindOf(err)}, retry
	}
	endpoint := cl.core.GetDirectory().RenewalInfo
	if endpoint == "" {
		return RenewalInfo{}, 0
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, cl.host) || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return RenewalInfo{Problem: "ari_endpoint_refused"}, 0
	}
	id, err := renewalID(v)
	if err != nil {
		return RenewalInfo{Problem: "ari_certificate_id_unavailable"}, 0
	}
	resp, err := cl.core.Certificates.GetRenewalInfo(id)
	if errors.Is(err, api.ErrNoARI) {
		return RenewalInfo{}, 0
	}
	if err != nil {
		return RenewalInfo{Problem: "ari_unavailable", failure: remote.Retryable}, 0
	}
	defer resp.Body.Close()
	retry := renewalRetryAfter(resp.Header.Get("Retry-After"), s.Clock.Now())
	if resp.StatusCode != http.StatusOK {
		kind := remote.Terminal
		switch {
		case resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode >= 500:
			kind = remote.Retryable
		case resp.StatusCode == http.StatusTooManyRequests:
			kind = remote.RateLimited
		}
		return RenewalInfo{Problem: "ari_unavailable", failure: kind}, retry
	}
	const maxBody = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return RenewalInfo{Problem: "ari_unavailable", failure: remote.Retryable}, retry
	}
	var body legoacme.RenewalInfoResponse
	if len(raw) > maxBody || json.Unmarshal(raw, &body) != nil {
		return RenewalInfo{Problem: "ari_invalid_window"}, retry
	}
	start, end := body.SuggestedWindow.Start, body.SuggestedWindow.End
	if start.IsZero() || end.After(v.NotAfter) {
		return RenewalInfo{Problem: "ari_invalid_window"}, retry
	}
	// The journal stores milliseconds. Round both half-open bounds up
	// to keep exactly those representable instants the CA recommended.
	start = start.Add(time.Millisecond - time.Nanosecond).Truncate(time.Millisecond)
	end = end.Add(time.Millisecond - time.Nanosecond).Truncate(time.Millisecond)
	if !start.Before(end) {
		return RenewalInfo{Problem: "ari_invalid_window"}, retry
	}
	return RenewalInfo{Start: start, End: end}, retry
}
