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
// expired certificates, approvals of a first delivery and approvals within a CA reissue, interpret zero milliseconds as no end date. Dated grants keep the existing NOT NULL column and end dates.
const noStandingEnd = 0
const liveExpiry = store.LiveApprovalExpiry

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
	return a.renewalStanding() || a.Kind == Standing && a.Action == ActionRetention || a.Action == ActionFirstDelivery || a.reissueItem() != ""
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

// RecordsScope reports whether a change of the CA, the DNS profiles, the names
// or the pairings ends a standing renewal grant. Grants from before scopes were
// recorded lack it until they are confirmed again.
func (a Approval) RecordsScope() bool { return !a.standing.legacy() }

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
	all, err := readStandingScopes(ctx, q, []store.Certificate{c})
	if err != nil {
		return "", "", err
	}
	snapshot := all[c.ID]
	current = snapshot.digest()
	if added != "" {
		pairings := snapshot.Pairings
		snapshot.Pairings = nil
		for _, b := range pairings {
			if b.Binding != added {
				snapshot.Pairings = append(snapshot.Pairings, b)
			}
		}
		if len(snapshot.Pairings)+1 != len(pairings) {
			return "", "", errors.New("new binding missing from standing approval snapshot")
		}
		before = snapshot.digest()
	}
	return current, before, nil
}

// standingPairing and standingSnapshot are hashed as JSON: their fields and the
// order of those are part of every approval that was given.
type standingPairing struct{ Binding, Consumer, Environment, Connection, ConnectionEnvironment string }

type standingSnapshot struct {
	Name, Environment, CA, CAEnvironment string
	Names                                []string
	DNS                                  map[string]string
	Pairings                             []standingPairing
	TemplateVersion                      string `json:",omitempty"`
	KeyComputer                          string `json:",omitempty"`
}

func (s standingSnapshot) digest() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(store.JSONString(s))))
}

// readStandingScopes reads what the standing approvals of several certificates
// are bound to.
func readStandingScopes(ctx context.Context, q store.Querier, certs []store.Certificate) (map[string]standingSnapshot, error) {
	environments, err := readEnvironments(ctx, q, certs, false)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(certs))
	for i, c := range certs {
		ids[i] = c.ID
	}
	computers, err := store.LocalKeyConnections(ctx, q, ids)
	if err != nil {
		return nil, err
	}
	out := make(map[string]standingSnapshot, len(certs))
	for _, c := range certs {
		v := standingSnapshot{Name: c.Name, Environment: c.Environment, CA: c.CAProfileID, Names: slices.Clone(c.Names),
			DNS: map[string]string{}, TemplateVersion: c.TemplateVersionID, KeyComputer: computers[c.ID]}
		slices.Sort(v.Names)
		if v.CAEnvironment, err = environments.of("ca_profiles", c.CAProfileID); err != nil {
			return nil, err
		}
		for _, id := range c.DNSProfileIDs {
			if v.DNS[id], err = environments.of("dns_profiles", id); err != nil {
				return nil, err
			}
		}
		out[c.ID] = v
	}
	rows, err := q.QueryContext(ctx, `SELECT b.certificate_id,b.id,b.consumer_id,c.environment,c.connection_profile_id,COALESCE(p.environment,'')
		FROM bindings b JOIN consumers c ON c.id=b.consumer_id LEFT JOIN connection_profiles p ON p.id=c.connection_profile_id
		WHERE b.certificate_id IN (SELECT value FROM json_each(?)) ORDER BY b.id`, store.JSONString(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var b standingPairing
		if err := rows.Scan(&id, &b.Binding, &b.Consumer, &b.Environment, &b.Connection, &b.ConnectionEnvironment); err != nil {
			return nil, err
		}
		v := out[id]
		v.Pairings = append(v.Pairings, b)
		out[id] = v
	}
	return out, rows.Err()
}

func (a Approval) scopeMatches(ctx context.Context, q store.Querier) (bool, error) {
	matches, err := scopesMatch(ctx, q, []Approval{a})
	return err == nil && matches[0], err
}

// scopeMatchesOf is scopeMatches for the certificate as c describes it.
func (a Approval) scopeMatchesOf(ctx context.Context, q store.Querier, c store.Certificate) (bool, error) {
	if !a.renewalStanding() {
		return true, nil
	}
	if a.standing.legacy() {
		return c.TemplateVersionID == a.templateVersion(), nil
	}
	digest, err := standingScope(ctx, q, c)
	return err == nil && a.standing.matches(digest), err
}

// scopesMatch says of each approval whether its certificate and pairings are
// still those it was given for.
func scopesMatch(ctx context.Context, q store.Querier, list []Approval) ([]bool, error) {
	out := make([]bool, len(list))
	var ids []string
	for i, a := range list {
		if out[i] = !a.renewalStanding(); !out[i] {
			ids = append(ids, a.CertificateID)
		}
	}
	if len(ids) == 0 {
		return out, nil
	}
	certs, err := store.CertificatesByID(ctx, q, ids)
	if err != nil {
		return nil, err
	}
	var bound []store.Certificate
	seen := map[string]bool{}
	for i, a := range list {
		if out[i] {
			continue
		}
		c, known := certs[a.CertificateID]
		if !known {
			return nil, store.ErrNotFound
		}
		if a.standing.legacy() {
			// Legacy grants cover CA defaults, or the version recorded as an object.
			out[i] = c.TemplateVersionID == a.templateVersion()
		} else if !seen[c.ID] {
			seen[c.ID], bound = true, append(bound, c)
		}
	}
	if len(bound) == 0 {
		return out, nil
	}
	scopes, err := readStandingScopes(ctx, q, bound)
	if err != nil {
		return nil, err
	}
	for i, a := range list {
		if a.renewalStanding() && !a.standing.legacy() {
			out[i] = a.standing.matches(scopes[a.CertificateID].digest())
		}
	}
	return out, nil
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

func (s *Service) standingCandidates(ctx context.Context, q store.Querier, certificateIDs ...string) ([]Approval, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+cols+` FROM approvals WHERE kind='standing' AND action='' AND certificate_id IN (SELECT value FROM json_each(?))
		AND state='active' AND superseded_by='' AND `+liveExpiry+` ORDER BY created_ms DESC, rowid DESC`,
		store.JSONString(certificateIDs), store.Ms(s.Clock.Now()))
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
	all, err := s.StandingForAll(ctx, q, []string{certificateID})
	return all[certificateID], err
}

// StandingForAll is StandingFor for several certificates.
func (s *Service) StandingForAll(ctx context.Context, q store.Querier, certificateIDs []string) (map[string][]Approval, error) {
	list, err := s.standingCandidates(ctx, q, certificateIDs...)
	if err != nil {
		return nil, err
	}
	matches, err := scopesMatch(ctx, q, list)
	if err != nil {
		return nil, err
	}
	other := map[string]bool{}
	if s.PolicyAllows != nil {
		if other, err = store.ApprovalsUnderFormerPolicy(ctx, q, certificateIDs); err != nil {
			return nil, err
		}
	}
	grants := map[string][]Approval{}
	for i, a := range list {
		if matches[i] {
			if other[a.ID] {
				if _, err := s.allowsOrder(ctx, q, a, Scope{Action: ActionRenew, Certificate: a.CertificateID}, "", &a.otherLimits); err != nil {
					return nil, err
				}
			}
			grants[a.CertificateID] = append(grants[a.CertificateID], a)
		}
	}
	return grants, nil
}

// EndStanding ends every standing grant for renewal of a certificate, also one
// that does not match at present and could match again.
func (s *Service) EndStanding(ctx context.Context, tx *sql.Tx, actor, certificateID string) error {
	list, err := s.standingCandidates(ctx, tx, certificateID)
	for _, a := range list {
		if err = s.revoke(ctx, tx, actor, a.ID, false); err != nil {
			break
		}
	}
	return err
}

// CoversAt uses the same matching rules as admission, at the predicted time of
// action. It is advisory only and never spends or authorizes anything.
func (a Approval) CoversAt(sc Scope, at time.Time) bool {
	return !at.Before(a.Created) && a.Status(at) == StateActive && a.covers(sc)
}
