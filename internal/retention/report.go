// Package retention summarizes saved delivery evidence. It never contacts a
// target. A review date is not a deletion decision: even a confirmed import
// can be referenced by an application outside VERNIMP's inventory.
package retention

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type Policy struct {
	GraceDays int  `json:"graceDays"`
	Automatic bool `json:"automatic"`
}

type Report struct {
	Policy
	GeneratedAt time.Time `json:"generatedAt"`
	Items       []Item    `json:"items"`
}

type Item struct {
	ReceiptID       string     `json:"receiptId,omitempty"`
	LatestID        string     `json:"-"`
	JobID           string     `json:"cleanupJobId,omitempty"`
	JobState        string     `json:"cleanupState,omitempty"`
	Due             bool       `json:"dueForRecheck"`
	Supported       bool       `json:"cleanupSupported"`
	NotChecked      string     `json:"cleanupNotChecked,omitempty"`
	ConsumerID      string     `json:"consumerId"`
	ConsumerName    string     `json:"consumerName"`
	Adapter         string     `json:"adapter"`
	CertificateID   string     `json:"certificateId"`
	CertificateName string     `json:"certificateName"`
	VersionID       string     `json:"versionId"`
	VersionNumber   int        `json:"versionNumber"`
	Fingerprint     string     `json:"fingerprint"`
	ObjectName      string     `json:"objectName"`
	Ownership       string     `json:"ownership"`
	State           string     `json:"state"`
	Reason          string     `json:"reason"`
	Eligible        bool       `json:"eligible"`
	ObservedAt      *time.Time `json:"observedAt,omitempty"`
	ReviewAfter     *time.Time `json:"reviewAfter,omitempty"`
	// Candidates only. These deliveries still need read-back and live proof.
	PeerChecks []PeerCheck `json:"-"`
}

type PeerCheck struct{ ConsumerID, DeploymentID string }

// A fingerprint can serve several consumers on the same connection. Never
// assess one consumer's superseded leaf independently of the others.
type object struct{ connection, fingerprint string }
type pair struct{ consumer, certificate string }
type evidence struct {
	current, rollback, pending, verified, unprobed bool
	hold                                           string
	observed, displaced                            time.Time
	needsCheck                                     []*history
}

// Keep only the newest answer for each exact listener. Match all expected
// endpoints, so that one healthy listener cannot mask another's failure.
// Version numbering and same-clock deployment order follow store.List*.
const records = `
WITH versions_numbered AS (
 SELECT id, fingerprint, deleted_before+row_number() OVER (PARTITION BY certificate_id ORDER BY created_ms, rowid) AS number
 FROM versions
), latest AS MATERIALIZED (
 SELECT binding_id, deployment_id, host, port, sni, checked_ms, purpose, expected_fp, served_leaf_fp, fingerprint_match, name_match, chain_result, error,
 row_number() OVER (PARTITION BY binding_id, host, port, sni ORDER BY checked_ms DESC, rowid DESC) AS rank
 FROM observations
), pairs AS (
 SELECT consumer_id, certificate_id, count(*) AS places FROM bindings GROUP BY consumer_id, certificate_id
)
SELECT d.id, coalesce(j.id,''),coalesce(j.state,''), c.connection_profile_id, c.id, c.name, c.adapter, cert.id, cert.name, d.version_id, v.number,
 v.fingerprint, d.object_name, d.import_origin, d.state, d.mode, d.bound_ms, d.imported_ms,
 coalesce(pairs.places,0), coalesce(p.binding_id,''), coalesce(p.state,''), coalesce(p.configured_fp,''),
 p.configured_read_ms, coalesce(p.replaces_fp,''), b.id IS NOT NULL, coalesce(json_array_length(p.endpoints),0), b.endpoints IS NOT p.endpoints, coalesce(p.kind,''), coalesce(json_array_length(b.endpoints),0),
 (SELECT count(*) FROM json_each(p.endpoints) ep JOIN latest l ON l.binding_id=p.binding_id AND l.rank=1
  AND l.deployment_id=d.id AND l.host=ep.value->>'host' AND l.port=ep.value->>'port' AND l.sni=ep.value->>'sni'
  WHERE l.checked_ms BETWEEN ? AND ? AND l.checked_ms>=p.configured_read_ms
   AND l.purpose='deploy' AND l.expected_fp=v.fingerprint AND l.fingerprint_match=1 AND l.served_leaf_fp=v.fingerprint
   AND l.name_match=1 AND l.chain_result='trusted' AND l.error=''),
 d.state IN ('pending','running','rolling_back') OR EXISTS (
  SELECT 1 FROM jobs WHERE id IN (d.job_id,d.rollback_job_id) AND state IN ('queued','running')),
 EXISTS (SELECT 1 FROM archived_consumer_holds a
  WHERE a.connection_id=c.connection_profile_id AND a.fingerprint=v.fingerprint)
FROM deployments d
LEFT JOIN jobs j ON j.idempotency_key='retire_import:'||d.id
JOIN versions_numbered v ON v.id=d.version_id
JOIN active_consumers c ON c.id=d.consumer_id
JOIN certificates cert ON cert.id=d.certificate_id
LEFT JOIN pairs ON pairs.consumer_id=c.id AND pairs.certificate_id=cert.id
LEFT JOIN deployment_bindings p ON p.deployment_id=d.id AND p.superseded_by=''
LEFT JOIN bindings b ON b.id=p.binding_id AND b.consumer_id=c.id AND b.certificate_id=cert.id
ORDER BY c.name,cert.name,d.created_ms DESC,d.rowid DESC,p.binding_id`

// A report is an operator review of recent evidence. Treat older observations,
// future timestamps and missing provider coverage as reasons to check again.
const maxAge = 24 * time.Hour

type history struct {
	places   map[string]string // latest target fingerprint by binding
	rollback map[string]string
	newer    map[string]replacement
	failure  string
	pending  bool
	stale    bool
	unprobed bool
	expected int
	plan     *Item // newest delivery, only if it covers every current listener
}

type record struct {
	Item
	connection, state, mode, binding, selection, configured, previous string
	bound, imported, read                                             sql.NullInt64
	expected, endpoints, matched                                      int
	paired, pending, refresh, endpointsChanged                        bool
}

type replacement struct {
	fp string
	at time.Time
}

type summary struct {
	objects   map[object]*evidence
	histories map[pair]*history
}

func (s *summary) evidence(connection, fp string) *evidence {
	k := object{connection, fp}
	if s.objects[k] == nil {
		s.objects[k] = &evidence{}
	}
	return s.objects[k]
}

func (s *summary) observe(r record, now time.Time) {
	k := pair{r.ConsumerID, r.CertificateID}
	h := s.histories[k]
	if h == nil {
		h = &history{places: map[string]string{}, rollback: map[string]string{}, newer: map[string]replacement{}, expected: r.expected}
		if r.refresh && r.mode == "deploy" {
			h.plan = &r.Item
		}
		s.histories[k] = h
	}
	e := s.evidence(r.connection, r.Fingerprint)
	e.pending = e.pending || r.pending
	h.pending = h.pending || r.pending
	if r.state == "superseded" {
		return
	}
	if r.mode == "import" {
		// An import-only operation never supersedes a live selection.
		if !r.imported.Valid || r.state != "succeeded" {
			e.hold = "Check the import job. The target did not confirm a successful import."
		}
		return
	}
	if r.binding == "" || !r.paired {
		e.hold = "Keep this version. The original delivery has no matching binding. Check for remaining uses on the target."
		if r.binding == "" && r.state != "succeeded" && len(h.places) == 0 {
			h.failure = "Check the last delivery. It ended before the target selection could be confirmed."
		}
		return
	}
	checked := store.FromNullMs(r.read)
	if r.configured == r.Fingerprint && checked.After(e.observed) {
		e.observed = checked
	}
	if r.state == "succeeded" && r.configured == r.Fingerprint && r.bound.Valid {
		if later, ok := h.newer[r.binding]; ok && later.fp != r.Fingerprint && later.at.After(e.displaced) {
			e.displaced = later.at
		}
		h.newer[r.binding] = replacement{r.Fingerprint, store.T(r.bound.Int64)}
	}
	if fp, seen := h.places[r.binding]; seen {
		// Repeated deployments of the same version must not consume the
		// previous-known-good slot or reset the start of the grace period.
		if r.Fingerprint != fp && r.state == "succeeded" && (r.selection == "verified" || r.selection == "bound" && r.endpoints == 0) {
			if h.rollback[r.binding] == "" {
				h.rollback[r.binding] = r.Fingerprint
				e.rollback = true
			}
		}
		return
	}
	h.places[r.binding] = r.configured
	// A fresh read can survive a failed cleanup attempt. Only the current
	// binding and its matching, nonempty delivery plan can prove peer use.
	h.unprobed = h.unprobed || r.endpoints == 0 || r.endpointsChanged
	if h.plan != nil && (h.plan.LatestID != r.LatestID || !r.bound.Valid || h.unprobed) {
		h.plan = nil
	}
	if r.previous != "" && r.previous != r.configured {
		s.evidence(r.connection, r.previous).rollback = true
	}
	if r.configured != "" {
		selected := s.evidence(r.connection, r.configured)
		selected.current = true
		if checked.After(selected.observed) {
			selected.observed = checked
		}
	}
	h.stale = h.stale || now.Sub(checked) > maxAge
	if reason := r.failureReason(now, checked); reason != "" {
		h.failure = reason
		e.hold = reason
		return
	}
	e.verified = e.verified || r.endpoints > 0
	e.unprobed = e.unprobed || r.endpoints == 0
}

func (r record) failureReason(now, checked time.Time) string {
	switch {
	case r.state == "rolled_back":
		return "Check the restored selection and live endpoints before reviewing old versions."
	case r.state != "succeeded":
		return "Resolve the incomplete delivery before reviewing old versions."
	case r.endpointsChanged:
		return "The current endpoints differ from the delivery plan. Check the binding and verify the new endpoints before cleanup."
	case checked.UnixMilli() <= 0 || r.configured == "":
		return "Read the binding again. The selected certificate has not been confirmed."
	case r.configured != r.Fingerprint:
		return "Keep both versions. The target selected a different certificate. Check the binding and live certificate."
	case checked.After(now):
		return "The binding check is dated in the future. Check the clock and read the selection again."
	case !r.refresh && now.Sub(checked) > maxAge:
		return "The recorded selection is over 24 hours old. Check the binding and live certificate again."
	case r.endpoints > 0 && r.matched != r.endpoints:
		return fmt.Sprintf("Only %d of %d endpoints on a binding passed the fingerprint, name and trust checks in the last 24 hours. Review the delivery.", r.matched, r.endpoints)
	case r.endpoints > 0 && r.selection != "verified" || r.endpoints == 0 && r.selection != "bound" && r.selection != "verified":
		return "The binding is unsettled. Check the latest delivery and confirm the selected certificate."
	default:
		return ""
	}
}

// Read applies the requested policy to one snapshot of all devices and
// versions. It selects no key material or credentials.
func Read(ctx context.Context, q store.Querier, now time.Time, registry *adapters.Registry) (Report, error) {
	return read(ctx, q, now, registry, false)
}

// Candidates may use older evidence only to schedule fresh read-back and TLS
// checks. The job must establish current use independently before any write.
func Candidates(ctx context.Context, q store.Querier, now time.Time, registry *adapters.Registry) (Report, error) {
	return read(ctx, q, now, registry, true)
}
func read(ctx context.Context, q store.Querier, now time.Time, registry *adapters.Registry, refresh bool) (Report, error) {
	out := Report{GeneratedAt: now, Items: []Item{}}
	if err := q.QueryRowContext(ctx, "SELECT retention_grace_days,cleanup_enabled FROM policy WHERE id=1").Scan(&out.GraceDays, &out.Automatic); err != nil {
		return Report{}, err
	}
	since := store.Ms(now.Add(-maxAge))
	if refresh {
		since = 1
	}
	rows, err := q.QueryContext(ctx, records, since, store.Ms(now))
	if err != nil {
		return Report{}, err
	}
	defer rows.Close()
	s := summary{objects: map[object]*evidence{}, histories: map[pair]*history{}}
	type version struct{ consumer, id string }
	indices := map[version]int{}
	var connections []string
	for rows.Next() {
		var r record
		var kind string
		var configuredEndpoints int
		var archivedUse bool
		if err := rows.Scan(&r.LatestID, &r.JobID, &r.JobState, &r.connection, &r.ConsumerID, &r.ConsumerName, &r.Adapter, &r.CertificateID, &r.CertificateName, &r.VersionID, &r.VersionNumber,
			&r.Fingerprint, &r.ObjectName, &r.Ownership, &r.state, &r.mode, &r.bound, &r.imported, &r.expected, &r.binding, &r.selection, &r.configured, &r.read, &r.previous, &r.paired, &r.endpoints, &r.endpointsChanged, &kind, &configuredEndpoints, &r.matched, &r.pending, &archivedUse); err != nil {
			return Report{}, err
		}
		if registry.ReadBackOnly(r.Adapter, kind, nil) {
			r.endpoints, r.matched, r.endpointsChanged = 0, 0, false
			if r.selection == store.BindVerified {
				r.selection = store.BindBound
			}
		}
		_, newer := indices[version{r.ConsumerID, r.VersionID}]
		if r.mode == "import" && !newer {
			// An explicit import is a fresh placement. Earlier displacement does not release it.
			s.evidence(r.connection, r.Fingerprint).hold = "Keep this import. It was placed on the target without selecting a binding. Review its use on the target."
		}
		if r.Ownership == "created" {
			r.ReceiptID = r.LatestID
		}
		if r.paired && r.endpointsChanged && configuredEndpoints == 0 && r.endpoints > 0 {
			// A target-supplied listener exists only in the saved plan.
			// Unknown adapters and kinds keep the hold.
			if a, err := registry.Get(r.Adapter); err == nil {
				k, known := a.Manifest().BindingKind(kind)
				r.endpointsChanged = !known || !k.EndpointFromTarget
			}
		}
		r.refresh = refresh
		s.observe(r, now)
		if archivedUse {
			s.evidence(r.connection, r.Fingerprint).hold = "A removed consumer used this certificate on the same connection. Keep the copy on the target."
		}
		k := version{r.ConsumerID, r.VersionID}
		if n, ok := indices[k]; ok {
			item := &out.Items[n]
			if item.ObjectName == r.ObjectName && item.Ownership == "unknown" {
				item.Ownership = r.Ownership
				item.ReceiptID, item.JobID, item.JobState = r.ReceiptID, r.JobID, r.JobState
			}
			continue
		}
		indices[k] = len(out.Items)
		connections = append(connections, r.connection)
		out.Items = append(out.Items, r.Item)
	}
	if err := rows.Err(); err != nil {
		return Report{}, err
	}
	if len(out.Items) == 0 {
		return out, nil
	}
	// Carry every other history's holds to the fingerprints it used on this connection,
	// including old versions that no longer appear in its latest plan.
	for n, i := range out.Items {
		h := s.histories[pair{i.ConsumerID, i.CertificateID}]
		e := s.evidence(connections[n], i.Fingerprint)
		e.pending = e.pending || h.pending
		if h.stale || h.unprobed || h.failure != "" || h.expected == 0 || len(h.places) != h.expected {
			e.needsCheck = append(e.needsCheck, h)
		}
	}
	hosts, err := hostInspections(ctx, q)
	if err != nil {
		return Report{}, err
	}
	for n := range out.Items {
		i := &out.Items[n]
		i.classify(s.evidence(connections[n], i.Fingerprint), s.histories[pair{i.ConsumerID, i.CertificateID}], now, out.GraceDays)
		i.checkHost(hosts[connections[n]], now)
	}
	return out, nil
}

// Only a candidate for the very same current delivery can collect peer
// checks. A stale history still protects every older fingerprint it used,
// including the rollback copy. Read never populates plan, even at the last
// gate of a job that was allowed to start with older evidence.
func (i *Item) checkPeers(e *evidence, h *history) bool {
	var checks []PeerCheck
	for _, other := range e.needsCheck {
		if other == h {
			continue
		}
		p := other.plan
		if !e.current || h.plan == nil || h.plan.LatestID != i.LatestID ||
			!other.stale || other.pending || other.failure != "" || other.expected == 0 || len(other.places) != other.expected ||
			p == nil || p.ConsumerID == i.ConsumerID || p.CertificateID != i.CertificateID || p.VersionID != i.VersionID ||
			p.Fingerprint != i.Fingerprint || p.ObjectName != i.ObjectName || p.Adapter != i.Adapter {
			return false
		}
		checks = append(checks, PeerCheck{ConsumerID: p.ConsumerID, DeploymentID: p.LatestID})
	}
	i.PeerChecks = checks
	return true
}

func (i *Item) classify(e *evidence, h *history, now time.Time, days int) {
	if !e.observed.IsZero() {
		i.ObservedAt = &e.observed
	}
	switch {
	case e.pending || h.pending:
		i.State, i.Reason = "pending", "Wait for delivery or rollback to finish before reviewing older versions."
	case e.hold != "":
		i.State, i.Reason = "unknown", e.hold
	case h.failure != "":
		i.State, i.Reason = "unknown", h.failure
	case h.expected == 0:
		i.State, i.Reason = "unknown", "No binding remains for this certificate on the consumer. Check the target for other uses."
	case len(h.places) != h.expected:
		i.State, i.Reason = "unknown", fmt.Sprintf("Only %d of %d bindings have delivery records. Check the remaining bindings.", len(h.places), h.expected)
	case !i.checkPeers(e, h):
		i.State, i.Reason = "unknown", "Keep this shared version. Check the other deliveries of this fingerprint on the same connection."
	case e.current && e.unprobed:
		i.State, i.Reason = "current", "Keep the configured certificate. At least one binding has no live endpoint."
	case e.current && e.verified:
		i.State, i.Reason = "current", "Keep the certificate selected on a binding and verified live."
	case e.current:
		i.State, i.Reason = "unknown", "A binding references this certificate. Check its current selection and live status."
	case e.rollback:
		i.State, i.Reason = "rollback", "Keep the previous selection for rollback."
	case i.Ownership == "unknown":
		i.State, i.Reason = "unknown", "Keep this version. There is no creation receipt. Confirm its origin and usage on the target."
	case e.displaced.IsZero():
		i.State, i.Reason = "unknown", "Keep this version. No successful replacement has been confirmed."
	default:
		until := e.displaced.AddDate(0, 0, days)
		i.ReviewAfter = &until
		if now.Before(until) {
			i.State, i.Reason = "grace", "Keep this version until the review date, then recheck its usage."
		} else {
			i.State, i.Reason = "review", "Review ownership and every reference on the target. External use is unknown."
		}
	}
}
