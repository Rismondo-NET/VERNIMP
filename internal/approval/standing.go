package approval

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Only standing approvals for certificate renewal and for the retention of
// expired certificates interpret zero milliseconds as no end date. Dated grants keep the existing NOT NULL column and end dates.
const noStandingEnd = 0
const liveExpiry = `(expires_ms>? OR (kind='standing' AND action IN ('','` + ActionRetention + `') AND expires_ms=0))`

// StateScopeChanged is the visible state of a standing grant that no longer
// matches the certificate and pairings it was given for.
const StateScopeChanged = "scope_changed"

// Standing approvals store their scope and current confirmer in objects,
// which held an empty reference list before. Single-use references are intact.
type standingRecord struct {
	Scope        string `json:"scope"`
	ConfirmedBy  string `json:"confirmedBy,omitempty"`
	PairingCheck string `json:"pairingCheck,omitempty"`
	// Agents are the AD CS enrollment agents it covers, if it names any.
	Agents []string `json:"agents,omitempty"`
}

// Keep the signed-off snapshot intact. After a pairing addition, require the
// original and the latest full snapshot together. Removing a binding must
// still stop the grant, even if it restores the original set.
func (r standingRecord) pairingCheck(scope string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte("pairing:"+r.Scope+":"+scope)))
}

func (r standingRecord) matches(scope string) bool {
	if r.Scope == "" {
		return false
	}
	if r.PairingCheck != "" {
		return r.PairingCheck == r.pairingCheck(scope)
	}
	return r.Scope == scope
}

func (r standingRecord) legacy() bool { return r.Scope == "" && r.PairingCheck == "" }

func (a Approval) renewalStanding() bool { return a.Kind == Standing && a.Action == "" }

func (a Approval) canHaveNoEnd() bool {
	return a.renewalStanding() || a.Kind == Standing && a.Action == ActionRetention
}

func (a Approval) hasNoEnd() bool { return a.canHaveNoEnd() && a.Expires.IsZero() }

func (a Approval) encodedObjects() string {
	if a.renewalStanding() {
		return store.JSONString(a.standing)
	}
	return store.JSONString(a.Objects)
}

func (a Approval) liveAt(at time.Time) bool {
	return a.hasNoEnd() || at.Before(a.Expires)
}

func (a Approval) expiryMS() int64 {
	if a.hasNoEnd() {
		return noStandingEnd
	}
	return store.Ms(a.Expires)
}

func (a Approval) auditExpiry() any {
	if a.hasNoEnd() {
		return nil
	}
	return a.expiryMS()
}

func (a Approval) ConfirmedBy() string { return a.standing.ConfirmedBy }

func (a Approval) approver() string {
	if a.standing.ConfirmedBy != "" {
		return a.standing.ConfirmedBy
	}
	return a.CreatedBy
}

// PriorGrant is the selection a new standing approval would replace. A changed
// pairing can invalidate an old grant without removing it from the audit trail.
type PriorGrant struct {
	ID               string     `json:"id"`
	BindingIDs       []string   `json:"bindingIds"`
	Actions          []string   `json:"actions"`
	ExpiresAt        *time.Time `json:"expiresAt,omitempty"`
	ScopeChanged     bool       `json:"scopeChanged"`
	AgentIDs         []string   `json:"enrollmentAgentIds,omitempty"`
	ApproverDisabled bool       `json:"approverDisabled,omitempty"`
}

func StandingReplacement(ctx context.Context, q store.Querier, c store.Certificate, now time.Time) (string, *PriorGrant, error) {
	scope, err := standingScope(ctx, q, c)
	if err != nil {
		return "", nil, err
	}
	return replacementHash(ctx, q, c, scope, now)
}

// Keep the stored scope digest unchanged. Only the preview token also
// commits to the prior grant, so two open editors cannot overwrite each other.
func replacementHash(ctx context.Context, q store.Querier, c store.Certificate, scope string, now time.Time) (string, *PriorGrant, error) {
	id := c.ID
	_, agents, err := enrollmentAgents(ctx, q, c.CAProfileID)
	if err != nil {
		return "", nil, err
	}
	current := scope
	if len(agents) > 0 {
		scope += ":agents:" + store.JSONString(agents)
	}
	a, err := scan(q.QueryRowContext(ctx, `SELECT `+cols+` FROM approvals
		WHERE kind='standing' AND action='' AND certificate_id=? AND state='active'
		AND superseded_by='' AND `+liveExpiry+` ORDER BY created_ms DESC,id LIMIT 1`, id, store.Ms(now)))
	if errors.Is(err, store.ErrNotFound) {
		return standingPreviewHash(id, scope), nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	prev := &PriorGrant{ID: a.ID, BindingIDs: append([]string{}, a.BindingIDs...), Actions: a.Actions, ScopeChanged: !a.standing.matches(current), AgentIDs: a.EnrollmentAgents()}
	if prev.ApproverDisabled, err = a.approverDisabled(ctx, q); err != nil {
		return "", nil, err
	}
	if !a.Expires.IsZero() {
		prev.ExpiresAt = &a.Expires
	}
	return standingPreviewHash(id, scope+":"+store.JSONString(prev)), prev, nil
}

func standingPreviewHash(certificateID, scope string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(certificateID+":"+scope)))
}

// Bind the grant to the certificate's identity and its current pairing set.
// The allowed binding subset and the actions are still checked separately.
func standingScope(ctx context.Context, q store.Querier, c store.Certificate) (string, error) {
	current, _, err := standingScopes(ctx, q, c, "")
	return current, err
}

// Compute both digests from the same rows. The pre-insert set excludes only
// the just-inserted ID and must serialize an empty set as null, as before.
func standingScopes(ctx context.Context, q store.Querier, c store.Certificate, added string) (current, before string, err error) {
	type pairing struct{ Binding, Consumer, Environment, Connection, ConnectionEnvironment string }
	snapshot := struct {
		Name, Environment, CA, CAEnvironment string
		Names                                []string
		DNS                                  map[string]string
		Pairings                             []pairing
		TemplateVersion                      string `json:",omitempty"`
	}{Name: c.Name, Environment: c.Environment, CA: c.CAProfileID, Names: slices.Clone(c.Names),
		DNS: map[string]string{}, TemplateVersion: c.TemplateVersionID}
	slices.Sort(snapshot.Names)
	if snapshot.CAEnvironment, err = environment(ctx, q, "ca_profiles", c.CAProfileID); err != nil {
		return "", "", err
	}
	for _, id := range c.DNSProfileIDs {
		if snapshot.DNS[id], err = environment(ctx, q, "dns_profiles", id); err != nil {
			return "", "", err
		}
	}
	rows, err := q.QueryContext(ctx, `SELECT b.id,b.consumer_id,c.environment,c.connection_profile_id,COALESCE(p.environment,'')
		FROM bindings b JOIN consumers c ON c.id=b.consumer_id LEFT JOIN connection_profiles p ON p.id=c.connection_profile_id
		WHERE b.certificate_id=? ORDER BY b.id`, c.ID)
	if err != nil {
		return "", "", err
	}
	defer rows.Close()
	var previous []pairing
	for rows.Next() {
		var b pairing
		if err := rows.Scan(&b.Binding, &b.Consumer, &b.Environment, &b.Connection, &b.ConnectionEnvironment); err != nil {
			return "", "", err
		}
		snapshot.Pairings = append(snapshot.Pairings, b)
		if added != "" && b.Binding != added {
			previous = append(previous, b)
		}
	}
	if err := rows.Err(); err != nil {
		return "", "", err
	}
	digest := func() string { return fmt.Sprintf("%x", sha256.Sum256([]byte(store.JSONString(snapshot)))) }
	current = digest()
	if added != "" {
		if len(previous)+1 != len(snapshot.Pairings) {
			return "", "", errors.New("new binding missing from standing approval snapshot")
		}
		snapshot.Pairings = previous
		before = digest()
	}
	return current, before, nil
}

func (a Approval) scopeMatches(ctx context.Context, q store.Querier) (bool, error) {
	if !a.renewalStanding() {
		return true, nil
	}
	c, err := store.GetCertificate(ctx, q, a.CertificateID)
	if err != nil {
		return false, err
	}
	if a.standing.legacy() {
		// Legacy grants cover CA defaults, or the version recorded as an object.
		return c.TemplateVersionID == a.templateVersion(), nil
	}
	digest, err := standingScope(ctx, q, c)
	return a.standing.matches(digest), err
}

func (a Approval) coversCurrent(ctx context.Context, q store.Querier, sc Scope) (bool, error) {
	if !a.covers(sc) {
		return false, nil
	}
	return a.scopeMatches(ctx, q)
}

func (s *Service) standingDisplay(ctx context.Context, q store.Querier, a *Approval) error {
	if a.Kind != Standing || a.Status(s.Clock.Now()) != StateActive {
		return nil
	}
	matches, err := a.scopeMatches(ctx, q)
	if err != nil {
		return err
	}
	a.scopeChanged = !matches
	a.ApproverDisabled, err = a.approverDisabled(ctx, q)
	return err
}

func (a Approval) approverDisabled(ctx context.Context, q store.Querier) (bool, error) {
	active, err := isActiveGlobalAdmin(ctx, q, a.approver())
	return !active, err
}

func (s *Service) standingCandidates(ctx context.Context, q store.Querier, certificateID string) ([]Approval, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+cols+` FROM approvals WHERE kind='standing' AND action='' AND certificate_id=? AND state='active' AND superseded_by='' AND `+liveExpiry+` ORDER BY created_ms DESC, rowid DESC`,
		certificateID, store.Ms(s.Clock.Now()))
	if err != nil {
		return nil, err
	}
	return collect(rows)
}

// BindingAdded runs in the pairing transaction, immediately after insertion.
// Only an exact match immediately before the insert may advance. It never
// adds to the grant's allowed binding IDs or changes its actions or lifetime.
func (s *Service) BindingAdded(ctx context.Context, tx *sql.Tx, actor string, b store.Binding) error {
	list, err := s.standingCandidates(ctx, tx, b.CertificateID)
	if err != nil || len(list) == 0 {
		return err
	}
	c, err := store.GetCertificate(ctx, tx, b.CertificateID)
	if err != nil {
		return err
	}
	after, before, err := standingScopes(ctx, tx, c, b.ID)
	if err != nil {
		return err
	}
	for _, a := range list {
		if a.CAProfileID != c.CAProfileID || s.Clock.Now().Before(a.Created) || slices.Contains(a.BindingIDs, b.ID) || !a.standing.matches(before) {
			continue
		}
		check := a.standing.pairingCheck(after)
		if _, err := tx.ExecContext(ctx, `UPDATE approvals SET objects=json_set(objects,'$.pairingCheck',?) WHERE id=?`, check, a.ID); err != nil {
			return err
		}
		detail := audit.MCPDetail(ctx, map[string]any{"certificate": c.ID, "excluded_binding": b.ID,
			"previous_scope": before, "current_scope": after, "pairing_check": check})
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "approval.pairing_excluded", ObjectType: "approval", ObjectID: a.ID, Detail: detail}); err != nil {
			return err
		}
	}
	return nil
}

// StandingFor returns the present, unsuperseded standing grants for one
// certificate. Forecasts use these instead of counting single-use approvals.
func (s *Service) StandingFor(ctx context.Context, q store.Querier, certificateID string) ([]Approval, error) {
	list, err := s.standingCandidates(ctx, q, certificateID)
	if err != nil {
		return nil, err
	}
	var grants []Approval
	for _, a := range list {
		matches, err := a.scopeMatches(ctx, q)
		if err != nil {
			return nil, err
		}
		if matches {
			grants = append(grants, a)
		}
	}
	return grants, nil
}

// CoversAt uses the same matching rules as admission, at the predicted time of
// action. It is advisory only and never spends or authorizes anything.
func (a Approval) CoversAt(sc Scope, at time.Time) bool {
	return !at.Before(a.Created) && a.Status(at) == StateActive && a.covers(sc)
}
