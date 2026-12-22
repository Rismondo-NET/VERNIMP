package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
)

// Bounds on the ACME inventory one check replays. A larger history is
// refused, not truncated.
const (
	splitACMEMaxObjects = 2000
	splitACMEMaxJobs    = 20000
)

// splitACMEHistory replays the reviewed ACME stock: objects the local
// administrator created in a session, the issuance and delivery the engine
// carried out for them, and approvals that were used, revoked or noted as
// expired. It derives every cardinality it can from the history and binds
// each derived element to rows of the same snapshot afterwards. Anything
// outside the allowlist (edits, renames, deletions, tests, retries, parked
// work, team or template objects, rollbacks) is refused, not interpreted.
type splitACMEHistory struct {
	admin     string
	objects   map[string]*splitACMEObject
	order     []string
	approvals map[string]*splitACMEApproval
	jobs      map[string]*splitACMEJob
	orders    map[string]*splitACMEOrder
	records   map[[2]string]*splitACMERecord
	versions  map[string]*splitACMEVersion
	deploys   map[string]bool
	// An approval spent in the previous event; the next event must be the
	// job or binding it was spent for, by the same actor.
	spent, spentBy, spentFor string
	// A standing grant excluded a binding being paired; the next event
	// must create exactly that binding.
	excluding string
	// The event being replayed, set by at().
	seq  int
	hash string
	// A console backup the admin requested in the previous event; the next
	// event must be its backup.created naming exactly that chain head.
	backupSeq        int
	backupHash, inst string
	backups          []string
}

// at records the sequence and hash of the event about to be replayed. The
// caller calls it for every event, also those other profiles replay.
func (h *splitACMEHistory) at(seq int, hash string) { h.seq, h.hash = seq, hash }

type splitACMEObject struct {
	Kind     string                     `json:"kind"`
	ID       string                     `json:"id"`
	Prev     int64                      `json:"prev"`
	TS       int64                      `json:"ts"`
	Detail   map[string]json.RawMessage `json:"d"`
	Account  bool                       `json:"account"`   // ca_profile: acme.account.registered seen
	Aband    int                        `json:"abandoned"` // ca_profile: acme.order.abandoned count
	Approved string                     `json:"approved"`  // binding: approval spent for it
	Ident    bool                       `json:"identified"`
	// connection_profile: the pin list of the last connection.pins.* event.
	Pins json.RawMessage `json:"pins,omitempty"`
}

type splitACMEApproval struct {
	ID       string                     `json:"id"`
	Prev     int64                      `json:"prev"`
	TS       int64                      `json:"ts"`
	Detail   map[string]json.RawMessage `json:"d"`
	Uses     []string                   `json:"uses"`
	UsedTS   int64                      `json:"used_ts"`
	UsedPrev int64                      `json:"used_prev"`
	Revoked  bool                       `json:"revoked"`
	RevPrev  int64                      `json:"rev_prev"`
	RevTS    int64                      `json:"rev_ts"`
	Expired  bool                       `json:"expired"`
	ExpTS    int64                      `json:"exp_ts"`
	Excluded bool                       `json:"excluded"` // approval.pairing_excluded seen
}

type splitACMEJob struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Subject  string `json:"subject"`
	Type     string `json:"type"`
	State    string `json:"state"`
	Approval string `json:"approval"`
	Prev     int64  `json:"prev"`
	TS       int64  `json:"ts"`
}

type splitACMEOrder struct {
	ID        string `json:"id"`
	Cert      string `json:"cert"`
	Job       string `json:"job"`
	CA        string `json:"ca"`
	State     string `json:"state"`
	Finalized bool   `json:"finalized"`
	Prev      int64  `json:"prev"`
	TS        int64  `json:"ts"`
}

type splitACMERecord struct {
	Order   string `json:"order"`
	Name    string `json:"name"`
	Profile string `json:"profile"`
	Removed bool   `json:"removed"`
}

type splitACMEVersion struct {
	ID          string `json:"id"`
	Cert        string `json:"cert"`
	Fingerprint string `json:"fingerprint"`
	Prev        int64  `json:"prev"`
	TS          int64  `json:"ts"`
}

func newSplitACMEHistory(admin string) *splitACMEHistory {
	return &splitACMEHistory{admin: admin, objects: map[string]*splitACMEObject{}, approvals: map[string]*splitACMEApproval{},
		jobs: map[string]*splitACMEJob{}, orders: map[string]*splitACMEOrder{}, records: map[[2]string]*splitACMERecord{},
		versions: map[string]*splitACMEVersion{}, deploys: map[string]bool{}}
}

func (h *splitACMEHistory) empty() bool {
	return len(h.objects) == 0 && len(h.approvals) == 0 && len(h.jobs) == 0 && len(h.deploys) == 0
}

// splitACMEDetail accepts only the canonical encoding audit.Writer produces
// for a map: sorted members, no duplicates, the exact required members and at
// most the named optional ones.
func splitACMEDetail(detail string, required []string, optional ...string) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal([]byte(detail), &m) != nil || m == nil {
		return nil, false
	}
	n := 0
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return nil, false
		}
		n++
	}
	for _, k := range optional {
		if _, ok := m[k]; ok {
			n++
		}
	}
	if n != len(m) || jsonString(m) != detail {
		return nil, false
	}
	return m, true
}

func splitACMEText(m map[string]json.RawMessage, key string) (string, bool) {
	var s string
	return s, json.Unmarshal(m[key], &s) == nil && len(m[key]) > 0 && m[key][0] == '"'
}

// splitACMECreated names the ID prefix of each created object type and the
// exact detail members its reviewed creator writes (lifecycle/objects.go).
// A connection profile with an assertion or fixed credential, a team owner,
// a template, a replacement or an MCP origin has more members and is refused.
func splitACMECreated(kind string) (prefix string, members []string, ok bool) {
	switch kind {
	case "ca_profile":
		return "ca_", []string{"catalogue", "directory_url", "eab", "environment", "name", "private_directory"}, true
	case "dns_profile":
		return "dns_", []string{"environment", "name", "provider", "zones"}, true
	case "connection_profile":
		return "con_", []string{"adapter", "environment", "host", "name", "port"}, true
	case "consumer":
		// doCreateConsumer always records the environment taken from the device.
		return "cns_", []string{"adapter", "environment", "name"}, true
	case "certificate":
		return "crt_", []string{"dns_plan", "dns_profiles", "environment", "name", "names"}, true
	case "binding":
		return "bnd_", []string{"certificate", "consumer", "first_delivery", "kind", "params", "receives_private_key"}, true
	}
	return "", nil, false
}

// splitACMERefs lists what an object of each type names in its detail.
// References must name an object created earlier in the history. A
// certificate's CA and DNS profiles are bound through its row.
func splitACMERefs(kind string) [][2]string {
	if kind == "binding" {
		return [][2]string{{"consumer", "consumer"}, {"certificate", "certificate"}}
	}
	return nil
}

// event applies one event in sequence order. The caller checked the hash
// link, the time order, the detail size and that the actor is the local
// administrator or "system". signedIn reports the administrator's session.
func (h *splitACMEHistory) event(actor, action, kind, id, outcome, detail string, ts, prev int64, signedIn bool) bool {
	admin := actor == h.admin
	if !admin && actor != "system" || admin && (!signedIn || outcome != "ok") {
		return false
	}
	if outcome != "ok" && !(outcome == "failed" && action == "job.failed") {
		return false
	}
	if h.spent != "" && action != "job.submitted" && action != "binding.created" && action != "approval.pairing_excluded" {
		return false
	}
	if h.excluding != "" && action != "binding.created" && action != "approval.pairing_excluded" {
		return false
	}
	if h.backupSeq != 0 && action != "backup.created" {
		return false
	}
	if obj, ok := strings.CutSuffix(action, ".created"); ok && admin && obj == kind {
		if _, _, known := splitACMECreated(kind); known {
			return h.created(kind, id, detail, ts, prev)
		}
	}
	switch action {
	case "approval.created":
		return admin && kind == "approval" && h.approvalCreated(id, detail, ts, prev)
	case "approval.used":
		return kind == "approval" && h.approvalUsed(actor, id, detail, ts, prev)
	case "approval.revoked":
		a := h.approvals[id]
		if !admin || kind != "approval" || a == nil || a.Revoked || a.Expired {
			return false
		}
		m, ok := splitACMEDetail(detail, []string{"action", "kind"})
		if !ok || string(m["action"]) != string(a.Detail["action"]) || string(m["kind"]) != string(a.Detail["kind"]) {
			return false
		}
		a.Revoked, a.RevPrev, a.RevTS = true, prev, ts
		return true
	case "approval.pairing_excluded":
		// BindingAdded records it after the insert and before binding.created.
		a := h.approvals[id]
		if !admin || kind != "approval" || a == nil || a.Revoked || a.Expired || string(a.Detail["kind"]) != `"standing"` {
			return false
		}
		m, ok := splitACMEDetail(detail, []string{"certificate", "current_scope", "excluded_binding", "pairing_check", "previous_scope"})
		binding, okBinding := splitACMEText(m, "excluded_binding")
		cert, okCert := splitACMEText(m, "certificate")
		if !ok || !okBinding || !okCert || !splitAdminID(binding, "bnd_") || h.objects[binding] != nil ||
			cert != string(splitACMEUnquote(a.Detail["certificate"])) || h.excluding != "" && h.excluding != binding ||
			h.spent != "" && h.spentFor != "binding:"+binding {
			return false
		}
		h.excluding, a.Excluded = binding, true
		return true
	case "approval.expired":
		a := h.approvals[id]
		if admin || kind != "approval" || a == nil || a.Revoked || a.Expired {
			return false
		}
		m, ok := splitACMEDetail(detail, []string{"action", "expired_ms", "kind"})
		if !ok || string(m["action"]) != string(a.Detail["action"]) || string(m["kind"]) != string(a.Detail["kind"]) {
			return false
		}
		a.Expired, a.ExpTS = true, ts
		return true
	case "backup.requested", "backup.created":
		return admin && kind == "instance" && h.backup(action, id, detail)
	case "job.submitted":
		return kind == "job" && h.jobSubmitted(actor, id, detail, ts, prev)
	case "job.succeeded", "job.failed", "job.cancelled":
		j := h.jobs[id]
		if kind != "job" || j == nil || j.State != "" || admin && action != "job.cancelled" {
			return false
		}
		if action != "job.cancelled" {
			m, ok := splitACMEDetail(detail, []string{"error", "kind", "step"})
			if k, _ := splitACMEText(m, "kind"); !ok || k != j.Kind {
				return false
			}
		} else if !splitACMEBounded(detail) {
			return false
		}
		j.State = strings.TrimPrefix(action, "job.")
		return true
	}
	if admin {
		return false
	}
	return h.system(action, kind, id, detail, ts, prev)
}

func (h *splitACMEHistory) created(kind, id, detail string, ts, prev int64) bool {
	prefix, members, known := splitACMECreated(kind)
	if !known || !splitAdminID(id, prefix) || h.objects[id] != nil || len(h.objects) >= splitACMEMaxObjects {
		return false
	}
	m, ok := splitACMEDetail(detail, members)
	if !ok {
		return false
	}
	for _, ref := range splitACMERefs(kind) {
		target, ok := splitACMEText(m, ref[0])
		if o := h.objects[target]; !ok || o == nil || o.Kind != ref[1] {
			return false
		}
	}
	o := &splitACMEObject{Kind: kind, ID: id, Prev: prev, TS: ts, Detail: m}
	if h.excluding != "" && (kind != "binding" || h.excluding != id) {
		return false
	}
	h.excluding = ""
	if kind == "binding" {
		if h.spent != "" {
			if h.spentFor != "binding:"+id || h.spentBy != h.admin {
				return false
			}
			o.Approved, h.spent, h.spentBy, h.spentFor = h.spent, "", "", ""
		}
	} else if h.spent != "" {
		return false
	}
	h.objects[id] = o
	h.order = append(h.order, id)
	return true
}

// backup replays a console backup (lifecycle/console_backup.go and
// backup.Create): backup.requested with an empty detail, immediately followed
// by backup.created whose authenticated chain head is that request. A failed
// or unconfirmed backup is refused. The instance is bound in rows.
func (h *splitACMEHistory) backup(action, id, detail string) bool {
	if !splitAdminID(id, "inst_") || h.spent != "" || h.excluding != "" {
		return false
	}
	if action == "backup.requested" {
		if h.backupSeq != 0 || detail != "{}" || h.seq < 2 {
			return false
		}
		h.backupSeq, h.backupHash, h.inst = h.seq, h.hash, id
		return true
	}
	m, ok := splitACMEDetail(detail, []string{"authenticated", "created_at", "head_hash", "head_rows", "head_seq", "name", "size_bytes"})
	name, okName := splitACMEText(m, "name")
	created, okCreated := splitACMEText(m, "created_at")
	head, okHead := splitACMEText(m, "head_hash")
	var seq, rows, size int64
	if !ok || !okName || !okCreated || !okHead || h.backupSeq == 0 || h.seq != h.backupSeq+1 || id != h.inst ||
		string(m["authenticated"]) != "true" || json.Unmarshal(m["head_seq"], &seq) != nil || json.Unmarshal(m["head_rows"], &rows) != nil ||
		json.Unmarshal(m["size_bytes"], &size) != nil || seq != int64(h.backupSeq) || rows != seq || head != h.backupHash ||
		size <= 0 || created == "" || !strings.HasPrefix(name, "vernimp-"+id+"-") || !strings.HasSuffix(name, ".vbackup") ||
		strings.ContainsAny(name, `/\:`) || len(name) > 255 {
		return false
	}
	h.backups = append(h.backups, id)
	h.backupSeq, h.backupHash, h.inst = 0, "", ""
	return true
}

func (h *splitACMEHistory) approvalCreated(id, detail string, ts, prev int64) bool {
	if !splitAdminID(id, "apv_") || h.approvals[id] != nil || len(h.approvals) >= splitACMEMaxObjects {
		return false
	}
	m, ok := splitACMEDetail(detail, []string{"action", "actions", "bindings", "certificate", "expires_ms", "kind", "objects", "reason"},
		"authenticated_ms", "authentication", "authentication_reused")
	action, okAction := splitACMEText(m, "action")
	kind, okKind := splitACMEText(m, "kind")
	// A standing grant is the renewal grant (no action): renew, deliver and
	// retry of one certificate. Every other standing kind is refused.
	if !ok || !okAction || !okKind || action == "activate_tenant_separation" ||
		!(kind == "single_use" && action != "" || kind == "standing" && action == "") {
		return false
	}
	h.approvals[id] = &splitACMEApproval{ID: id, Prev: prev, TS: ts, Detail: m}
	return true
}

func (h *splitACMEHistory) approvalUsed(actor, id, detail string, ts, prev int64) bool {
	a := h.approvals[id]
	if a == nil || a.Revoked || a.Expired || h.spent != "" {
		return false
	}
	// A rollback scope names places; it is not part of this profile.
	m, ok := splitACMEDetail(detail, []string{"action", "kind", "named", "used_by"})
	usedBy, okUse := splitACMEText(m, "used_by")
	if !ok || !okUse || usedBy == "" || string(m["kind"]) != string(a.Detail["kind"]) {
		return false
	}
	if string(a.Detail["kind"]) == `"single_use"` {
		if len(a.Uses) != 0 || string(m["action"]) != string(a.Detail["action"]) {
			return false
		}
	}
	a.Uses = append(a.Uses, usedBy)
	a.UsedTS, a.UsedPrev = ts, prev
	h.spent, h.spentBy, h.spentFor = id, actor, usedBy
	return true
}

func (h *splitACMEHistory) jobSubmitted(actor, id, detail string, ts, prev int64) bool {
	if !splitAdminID(id, "job_") || h.jobs[id] != nil || len(h.jobs) >= splitACMEMaxJobs {
		return false
	}
	m, ok := splitACMEDetail(detail, []string{"kind", "subject_id", "subject_type"})
	j := &splitACMEJob{ID: id, Prev: prev, TS: ts}
	okKind := false
	j.Kind, okKind = splitACMEText(m, "kind")
	subject, okSubject := splitACMEText(m, "subject_id")
	typ, okType := splitACMEText(m, "subject_type")
	if !ok || !okKind || !okSubject || !okType || j.Kind == "" || subject == "" || typ == "" {
		return false
	}
	j.Subject, j.Type = subject, typ
	if h.spent != "" {
		if h.spentFor != id || h.spentBy != actor {
			return false
		}
		j.Approval, h.spent, h.spentBy, h.spentFor = h.spent, "", "", ""
	}
	h.jobs[id] = j
	return true
}

// system applies the engine's issuance and delivery events. Each names an
// object the history created or a job it submitted.
func (h *splitACMEHistory) system(action, kind, id, detail string, ts, prev int64) bool {
	object := func(want string) *splitACMEObject {
		if o := h.objects[id]; o != nil && o.Kind == want && kind == want {
			return o
		}
		return nil
	}
	switch action {
	case "acme.account.registered":
		o := object("ca_profile")
		if o == nil || o.Account || detail != "{}" {
			return false
		}
		o.Account = true
	case "acme.order.intended":
		m, ok := splitACMEDetail(detail, []string{"ca", "job", "order"})
		order, _ := splitACMEText(m, "order")
		job, _ := splitACMEText(m, "job")
		ca, _ := splitACMEText(m, "ca")
		if !ok || object("certificate") == nil || !splitAdminID(order, "ord_") || h.orders[order] != nil ||
			h.jobs[job] == nil || h.jobs[job].State != "" || h.jobs[job].Subject != id || h.objects[ca] == nil || h.objects[ca].Kind != "ca_profile" {
			return false
		}
		h.orders[order] = &splitACMEOrder{ID: order, Cert: id, Job: job, CA: ca, Prev: prev, TS: ts}
	case "acme.finalize.intended":
		m, ok := splitACMEDetail(detail, []string{"job", "order"})
		o := h.splitACMEOrderFor(m, id)
		if !ok || object("certificate") == nil || o == nil || o.Finalized || o.State != "" {
			return false
		}
		o.Finalized = true
	case "acme.order.abandoned":
		m, ok := splitACMEDetail(detail, []string{"order", "reason"})
		o := h.splitACMEOrderFor(m, id)
		if !ok || object("certificate") == nil || o == nil || o.State != "" {
			return false
		}
		o.State = "abandoned"
		h.objects[o.CA].Aband++
	case "dns.record.created", "dns.record.removed":
		if object("dns_profile") == nil {
			return false
		}
		var m map[string]json.RawMessage
		var ok bool
		if action == "dns.record.created" {
			m, ok = splitACMEDetail(detail, []string{"domain", "name", "order", "via_cname"})
		} else {
			m, ok = splitACMEDetail(detail, []string{"name", "order"})
		}
		order, _ := splitACMEText(m, "order")
		name, okName := splitACMEText(m, "name")
		o := h.orders[order]
		key := [2]string{order, name}
		r := h.records[key]
		// The issuer removes the challenge records after version.issued
		// (acme/issuer.go), so a removal may follow the order becoming valid.
		if !ok || !okName || name == "" || o == nil || o.State != "" && (action == "dns.record.created" || o.State != "valid") {
			return false
		}
		if action == "dns.record.created" {
			if r != nil {
				return false
			}
			h.records[key] = &splitACMERecord{Order: order, Name: name, Profile: id}
		} else {
			if r == nil || r.Removed || r.Profile != id {
				return false
			}
			r.Removed = true
		}
	case "version.issued":
		m, ok := splitACMEDetail(detail, []string{"fingerprint", "not_after", "version"})
		version, okVersion := splitACMEText(m, "version")
		fp, okFP := splitACMEText(m, "fingerprint")
		if !ok || !okVersion || !okFP || object("certificate") == nil || !splitAdminID(version, "ver_") || h.versions[version] != nil {
			return false
		}
		// Exactly one finalized order of this certificate becomes valid.
		var issued *splitACMEOrder
		for _, o := range h.orders {
			if o.Cert == id && o.Finalized && o.State == "" {
				if issued != nil {
					return false
				}
				issued = o
			}
		}
		if issued == nil {
			return false
		}
		issued.State = "valid"
		h.versions[version] = &splitACMEVersion{ID: version, Cert: id, Fingerprint: fp, Prev: prev, TS: ts}
	case "deployment.state", "deployment.staged", "deployment.imported", "deployment.bound", "deployment.verified":
		if kind != "deployment" || !splitACMEAnyID(id) || !splitACMEBounded(detail) {
			return false
		}
		h.deploys[id] = true
	case "acme.caa.unchecked":
		// preflightCAA warns about names it could not check, during the
		// certificate's open issue job. Nothing else is written with it.
		m, ok := splitACMEDetail(detail, []string{"job", "warnings"})
		job, _ := splitACMEText(m, "job")
		var warnings []string
		j := h.jobs[job]
		if !ok || object("certificate") == nil || j == nil || j.State != "" || j.Subject != id || j.Type != "certificate" ||
			json.Unmarshal(m["warnings"], &warnings) != nil || len(warnings) == 0 || len(warnings) > 100 {
			return false
		}
	case "connection.pins.handover", "connection.pins.replaced":
		// The deployer accepts a further management key and then retires the
		// old one while a delivery replaces the device's own certificate.
		o := object("connection_profile")
		m, ok := splitACMEDetail(detail, []string{"pins"})
		var pins []string
		if o == nil || !ok || json.Unmarshal(m["pins"], &pins) != nil || len(pins) == 0 || len(pins) > 16 || !h.delivering() {
			return false
		}
		for i, pin := range pins {
			if len(pin) != 64 || strings.Trim(pin, "0123456789abcdef") != "" || slices.Contains(pins[:i], pin) {
				return false
			}
		}
		o.Pins = m["pins"]
	case "binding.probed":
		return object("binding") != nil && splitACMEBounded(detail)
	case "connection_profile.device_identified":
		o := object("connection_profile")
		if o == nil || o.Ident || !splitACMEBounded(detail) {
			return false
		}
		o.Ident = true
	case "alert.opened", "alert.updated", "alert.closed":
		return splitACMEBounded(detail)
	default:
		return false
	}
	return true
}

// delivering reports an open delivery job.
func (h *splitACMEHistory) delivering() bool {
	for _, j := range h.jobs {
		if j.State == "" && j.Type == "deployment" {
			return true
		}
	}
	return false
}

func (h *splitACMEHistory) splitACMEOrderFor(m map[string]json.RawMessage, cert string) *splitACMEOrder {
	id, _ := splitACMEText(m, "order")
	if o := h.orders[id]; o != nil && o.Cert == cert {
		if job, ok := splitACMEText(m, "job"); ok && job != o.Job {
			return nil
		}
		return o
	}
	return nil
}

// splitACMEAnyID accepts the opaque prefix_hex form store.NewID writes.
func splitACMEAnyID(id string) bool {
	prefix, _, ok := strings.Cut(id, "_")
	return ok && prefix != "" && strings.Trim(prefix, "abcdefghijklmnopqrstuvwxyz") == "" && splitAdminID(id, prefix+"_")
}

func splitACMEUnquote(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

// A detail this profile does not bind to rows must still be one JSON object.
func splitACMEBounded(detail string) bool {
	var m map[string]json.RawMessage
	return json.Unmarshal([]byte(detail), &m) == nil && m != nil && jsonString(m) == detail
}

// finish closes the replay: every job, order and record reached its end and
// no approval spend is left without its job or binding.
func (h *splitACMEHistory) finish() bool {
	if h.spent != "" || h.excluding != "" || h.backupSeq != 0 {
		return false
	}
	for _, j := range h.jobs {
		if j.State == "" {
			return false
		}
	}
	for _, o := range h.orders {
		if o.State == "" {
			// Without a version or an abandonment the job ended the order.
			if j := h.jobs[o.Job]; j.State != "failed" && j.State != "cancelled" {
				return false
			}
			o.State = "failed"
		}
	}
	for _, r := range h.records {
		if !r.Removed {
			return false
		}
	}
	return true
}

func (h *splitACMEHistory) list(kind string) string {
	out := []*splitACMEObject{}
	for _, id := range h.order {
		if o := h.objects[id]; o.Kind == kind {
			out = append(out, o)
		}
	}
	return jsonString(out)
}

func splitACMEValues[K comparable, T any](m map[K]T) []T {
	out := make([]T, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// splitACMEOwned binds a referenced envelope to its owner and purpose. Only
// compiled column names and purposes enter the query.
func splitACMEOwned(id, owner, purpose string) string {
	return `EXISTS(SELECT 1 FROM main.secrets s WHERE s.id=` + id + ` COLLATE BINARY AND s.object_id=` + owner +
		` COLLATE BINARY AND s.purpose='` + purpose + `' AND typeof(s.id)='text' AND length(s.id)=28 AND substr(s.id,1,4)='sec_'
	AND substr(s.id,5) NOT GLOB '*[^0-9a-f]*' AND ` + splitEnvelopeShape + `)`
}

// Each query compares one table with the history list passed as ?1 and
// requires that every row matches exactly one history entry and vice versa.
func splitACMERowsSQL(table string) string {
	switch table {
	case "ca_profiles":
		return `WITH h AS (SELECT value v FROM json_each(?1))
	SELECT (SELECT count(*) FROM main.ca_profiles WHERE source='acme')=(SELECT count(*) FROM h)
	AND NOT EXISTS(SELECT 1 FROM main.ca_profiles WHERE source NOT IN ('acme','manual'))
	AND (SELECT count(*) FROM h JOIN main.ca_profiles c ON c.id=json_extract(h.v,'$.id') COLLATE BINARY
		WHERE c.source='acme' AND typeof(c.id)='text'
		AND c.name=json_extract(h.v,'$.d.name') COLLATE BINARY AND c.environment=json_extract(h.v,'$.d.environment')
		AND c.directory_url=json_extract(h.v,'$.d.directory_url') COLLATE BINARY AND c.directory_url<>''
		AND c.catalogue_id=json_extract(h.v,'$.d.catalogue') COLLATE BINARY
		AND json_type(h.v,'$.d.eab') IN ('true','false') AND (c.eab_hmac_secret_id<>'')=json_extract(h.v,'$.d.eab')
		AND (c.eab_kid<>'')=(c.eab_hmac_secret_id<>'') AND c.eab_refused=0
		AND json_type(h.v,'$.d.private_directory')='false'
		AND NOT EXISTS(SELECT 1 FROM main.private_acme_profiles)
		AND (c.allow_loopback=0 OR c.environment='lab') AND c.status='ok' AND c.status_detail=''
		AND c.abandoned_orders=json_extract(h.v,'$.abandoned')
		AND (c.account_url<>'')=json_extract(h.v,'$.account')
		AND (c.account_key_secret_id='' OR ` + "ACCOUNTKEY" + `)
		AND (c.eab_hmac_secret_id='' OR ` + "EABKEY" + `)
		AND typeof(c.created_ms)='integer' AND c.created_ms BETWEEN json_extract(h.v,'$.prev') AND json_extract(h.v,'$.ts')
	)=(SELECT count(*) FROM h)`

	case "dns_profiles":
		return `WITH h AS (SELECT value v FROM json_each(?1))
	SELECT (SELECT count(*) FROM main.dns_profiles)=(SELECT count(*) FROM h)
	AND (SELECT count(*) FROM h JOIN main.dns_profiles p ON p.id=json_extract(h.v,'$.id') COLLATE BINARY
		WHERE typeof(p.id)='text' AND p.name=json_extract(h.v,'$.d.name') COLLATE BINARY
		AND p.provider=json_extract(h.v,'$.d.provider') COLLATE BINARY
		AND p.environment=json_extract(h.v,'$.d.environment')
		AND json_valid(p.zones) AND json(p.zones)=(h.v -> '$.d.zones')
		AND (p.allow_loopback=0 OR p.environment='lab') AND p.status='ok' AND p.status_detail=''
		AND (p.credential_secret_id='' OR ` + "DNSKEY" + `)
		AND typeof(p.created_ms)='integer' AND p.created_ms BETWEEN json_extract(h.v,'$.prev') AND json_extract(h.v,'$.ts')
	)=(SELECT count(*) FROM h)`

	// A device profile dialled by host and port with a plain device token.
	case "connection_profiles":
		return `WITH h AS (SELECT value v FROM json_each(?1))
	SELECT (SELECT count(*) FROM main.connection_profiles)=(SELECT count(*) FROM h)
	AND (SELECT count(*) FROM h JOIN main.connection_profiles p ON p.id=json_extract(h.v,'$.id') COLLATE BINARY
		WHERE typeof(p.id)='text' AND p.name=json_extract(h.v,'$.d.name') COLLATE BINARY
		AND p.adapter=json_extract(h.v,'$.d.adapter') COLLATE BINARY AND p.host=json_extract(h.v,'$.d.host') COLLATE BINARY
		AND typeof(p.port)='integer' AND p.port=json_extract(h.v,'$.d.port') AND p.port BETWEEN 1 AND 65535
		AND p.environment=json_extract(h.v,'$.d.environment')
		AND p.credential_certificate_pem='' AND p.connection_config IN ('{}','null')
		AND (p.allow_loopback=0 OR p.environment='lab') AND p.status='ok' AND p.status_detail=''
		AND (p.device_identity<>'')=json_extract(h.v,'$.identified')
		AND json_valid(p.pins) AND json_type(p.pins)='array'
		AND (json_type(h.v,'$.pins') IS NULL OR json(p.pins)=(h.v -> '$.pins'))
		AND (p.auth_secret_id='' OR ` + "DEVICEKEY" + `)
		AND typeof(p.created_ms)='integer' AND p.created_ms BETWEEN json_extract(h.v,'$.prev') AND json_extract(h.v,'$.ts')
	)=(SELECT count(*) FROM h)`

	case "consumers":
		return `WITH h AS (SELECT value v FROM json_each(?1))
	SELECT (SELECT count(*) FROM main.consumers)=(SELECT count(*) FROM h)
	AND (SELECT count(*) FROM h JOIN main.consumers c ON c.id=json_extract(h.v,'$.id') COLLATE BINARY
		JOIN main.connection_profiles p ON p.id=c.connection_profile_id
		WHERE typeof(c.id)='text' AND c.name=json_extract(h.v,'$.d.name') COLLATE BINARY
		AND c.adapter=json_extract(h.v,'$.d.adapter') COLLATE BINARY AND c.adapter=p.adapter COLLATE BINARY
		AND c.environment=json_extract(h.v,'$.d.environment')
		AND c.environment=p.environment AND c.paused=0 AND c.config='{}' AND c.removed_name IS NULL AND c.owner_team_id IS NULL
		AND typeof(c.created_ms)='integer' AND c.created_ms BETWEEN json_extract(h.v,'$.prev') AND json_extract(h.v,'$.ts')
	)=(SELECT count(*) FROM h)`

	// Manual certificates are bound by their own profile.
	case "certificates":
		return `WITH h AS (SELECT value v FROM json_each(?1))
	SELECT (SELECT count(*) FROM main.certificates c JOIN main.ca_profiles a ON a.id=c.ca_profile_id WHERE a.source='acme')=(SELECT count(*) FROM h)
	AND (SELECT count(*) FROM h JOIN main.certificates c ON c.id=json_extract(h.v,'$.id') COLLATE BINARY
		JOIN main.ca_profiles a ON a.id=c.ca_profile_id AND a.source='acme'
		WHERE typeof(c.id)='text' AND c.name=json_extract(h.v,'$.d.name') COLLATE BINARY
		AND json_valid(c.names) AND json(c.names)=(h.v -> '$.d.names')
		AND c.environment=json_extract(h.v,'$.d.environment') AND c.environment=a.environment
		AND json_valid(c.dns_profile_ids) AND json(c.dns_profile_ids)=(h.v -> '$.d.dns_profiles')
		AND NOT EXISTS(SELECT 1 FROM json_each(c.dns_profile_ids) d WHERE json_valid(c.dns_profile_ids) AND json_type(c.dns_profile_ids)='array'
			AND NOT EXISTS(SELECT 1 FROM main.dns_profiles p WHERE p.id=d.value AND p.environment=c.environment))
		AND typeof(c.renew_before_days)='integer' AND c.renew_before_days BETWEEN 0 AND 365
		AND c.paused=0 AND c.archived=0 AND c.acme_preauthorized_only=0
		AND c.owner_team_id IS NULL AND c.template_id IS NULL AND c.template_version_id IS NULL AND c.identity IS NULL
		AND typeof(c.created_ms)='integer' AND c.created_ms BETWEEN json_extract(h.v,'$.prev') AND json_extract(h.v,'$.ts')
		AND a.created_ms<=c.created_ms
	)=(SELECT count(*) FROM h)`

	// A binding that hands over the private key or acts on production was
	// paired with an approval spent for exactly this binding.
	case "bindings":
		return `WITH h AS (SELECT value v FROM json_each(?1))
	SELECT (SELECT count(*) FROM main.bindings)=(SELECT count(*) FROM h)
	AND NOT EXISTS(SELECT 1 FROM main.binding_switches)
	AND (SELECT count(*) FROM h JOIN main.bindings b ON b.id=json_extract(h.v,'$.id') COLLATE BINARY
		JOIN main.consumers n ON n.id=b.consumer_id JOIN main.certificates c ON c.id=b.certificate_id
		WHERE typeof(b.id)='text' AND b.consumer_id=json_extract(h.v,'$.d.consumer') COLLATE BINARY
		AND b.certificate_id=json_extract(h.v,'$.d.certificate') COLLATE BINARY
		AND b.connection_profile_id=n.connection_profile_id COLLATE BINARY AND n.environment=c.environment
		AND b.kind=json_extract(h.v,'$.d.kind') COLLATE BINARY
		AND json_valid(b.params) AND json(b.params)=(h.v -> '$.d.params')
		AND b.first_delivery=json_extract(h.v,'$.d.first_delivery') COLLATE BINARY
		AND json_valid(b.endpoints) AND json_type(b.endpoints)='array'
		AND json_type(h.v,'$.d.receives_private_key') IN ('true','false')
		AND ((json_extract(h.v,'$.d.receives_private_key')=0 AND c.environment<>'production')
			OR json_extract(h.v,'$.approved')<>'')
		AND typeof(b.created_ms)='integer' AND b.created_ms BETWEEN json_extract(h.v,'$.prev') AND json_extract(h.v,'$.ts')
	)=(SELECT count(*) FROM h)`

	// Closed grants only. The split's own grant is checked by its phase.
	case "approvals":
		return `WITH h AS (SELECT value v FROM json_each(?1))
	SELECT (SELECT count(*) FROM main.approvals WHERE action<>'activate_tenant_separation')=(SELECT count(*) FROM h)
	AND (SELECT count(*) FROM h JOIN main.approvals a ON a.id=json_extract(h.v,'$.id') COLLATE BINARY
		WHERE typeof(a.id)='text' AND a.kind=json_extract(h.v,'$.d.kind') AND a.action=json_extract(h.v,'$.d.action') COLLATE BINARY
		AND a.certificate_id=json_extract(h.v,'$.d.certificate') COLLATE BINARY
		AND json_valid(a.binding_ids) AND json(a.binding_ids)=(h.v -> '$.d.bindings')
		AND json_valid(a.actions) AND json(a.actions)=(h.v -> '$.d.actions')
		AND a.created_by=?2 COLLATE BINARY AND a.auto=0 AND a.via='' AND a.superseded_by=''
		AND typeof(a.created_ms)='integer' AND a.created_ms BETWEEN json_extract(h.v,'$.prev') AND json_extract(h.v,'$.ts')
		AND typeof(a.expires_ms)='integer'
		AND CASE
			WHEN json_extract(h.v,'$.revoked') THEN a.state='revoked' AND a.revoked_by=?2 COLLATE BINARY
				AND typeof(a.revoked_ms)='integer' AND a.revoked_ms BETWEEN json_extract(h.v,'$.rev_prev') AND json_extract(h.v,'$.rev_ts')
				AND (a.kind='standing' OR json_array_length(h.v,'$.uses')=0)
			WHEN json_extract(h.v,'$.expired') THEN a.state='active' AND a.expiry_noted=1 AND a.revoked_ms IS NULL AND a.revoked_by=''
				AND a.expires_ms>0 AND a.expires_ms<=json_extract(h.v,'$.exp_ts')
				AND (a.kind='standing' OR json_array_length(h.v,'$.uses')=0)
			WHEN a.kind='standing' THEN a.state='active' AND a.action='' AND a.expiry_noted=0
				AND a.revoked_ms IS NULL AND a.revoked_by='' AND a.used_ms IS NULL AND a.used_by=''
				AND (a.expires_ms=0 OR a.expires_ms>a.created_ms)
				AND EXISTS(SELECT 1 FROM main.certificates c JOIN main.ca_profiles p ON p.id=c.ca_profile_id AND p.source='acme'
					WHERE c.id=a.certificate_id AND a.ca_profile_id=c.ca_profile_id COLLATE BINARY)
				AND json_type(a.objects)='object' AND json_type(a.objects,'$.scope')='text'
				AND length(json_extract(a.objects,'$.scope'))=64 AND json_extract(a.objects,'$.scope') NOT GLOB '*[^0-9a-f]*'
				AND coalesce(json_extract(a.objects,'$.confirmedBy'),?2)=?2 COLLATE BINARY
				AND (json_type(a.objects,'$.pairingCheck') IS NULL OR (json_extract(h.v,'$.excluded')
					AND json_type(a.objects,'$.pairingCheck')='text'))
				AND NOT EXISTS(SELECT 1 FROM json_each(a.objects) WHERE key NOT IN ('scope','confirmedBy','pairingCheck'))
				AND json_type(a.actions)='array' AND json_array_length(a.actions)>0
				AND NOT EXISTS(SELECT 1 FROM json_each(a.actions) x WHERE x.type<>'text' OR x.value NOT IN ('renew','deliver','retry'))
				AND (SELECT count(DISTINCT x.value) FROM json_each(a.actions) x)=json_array_length(a.actions)
				AND json_type(a.binding_ids) IN ('array','null')
				AND NOT EXISTS(SELECT 1 FROM json_each(a.binding_ids) x LEFT JOIN main.bindings b ON b.id=x.value
					AND b.certificate_id=a.certificate_id WHERE x.type<>'text' OR b.id IS NULL)
			ELSE a.kind='single_use' AND a.state='used' AND json_array_length(h.v,'$.uses')=1
				AND a.used_by=json_extract(h.v,'$.uses[0]') COLLATE BINARY
				AND typeof(a.used_ms)='integer' AND a.used_ms BETWEEN json_extract(h.v,'$.used_prev') AND json_extract(h.v,'$.used_ts')
				AND a.used_ms<a.expires_ms AND a.revoked_ms IS NULL AND a.revoked_by=''
		END
		AND (a.kind='single_use' OR a.state<>'used')
		AND (SELECT count(*) FROM main.jobs j WHERE j.approval_id=a.id)+(SELECT count(*) FROM main.bindings b
			WHERE 'binding:'||b.id=a.used_by AND a.kind='single_use')=json_array_length(h.v,'$.uses')
		AND NOT EXISTS(SELECT 1 FROM main.jobs j WHERE j.approval_id=a.id AND a.certificate_id<>''
			AND j.subject_id<>a.certificate_id AND NOT EXISTS(SELECT 1 FROM main.deployments d
				WHERE d.id=j.subject_id AND d.certificate_id=a.certificate_id))
	)=(SELECT count(*) FROM h)`

	// Terminal jobs only, each submitted once, with the approval spent for it.
	case "jobs":
		return `WITH h AS (SELECT value v FROM json_each(?1))
	SELECT (SELECT count(*) FROM main.jobs)=(SELECT count(*) FROM h)
	AND (SELECT count(*) FROM h JOIN main.jobs j ON j.id=json_extract(h.v,'$.id') COLLATE BINARY
		WHERE typeof(j.id)='text' AND j.kind=json_extract(h.v,'$.kind') COLLATE BINARY
		AND j.subject_type=json_extract(h.v,'$.type') COLLATE BINARY AND j.subject_id=json_extract(h.v,'$.subject') COLLATE BINARY
		AND j.state=json_extract(h.v,'$.state') AND j.approval_id=json_extract(h.v,'$.approval') COLLATE BINARY
		AND (EXISTS(SELECT 1 FROM main.certificates WHERE id=j.subject_id) OR EXISTS(SELECT 1 FROM main.deployments WHERE id=j.subject_id)
			OR EXISTS(SELECT 1 FROM main.bindings WHERE id=j.subject_id) OR EXISTS(SELECT 1 FROM main.consumers WHERE id=j.subject_id))
		AND typeof(j.created_ms)='integer' AND j.created_ms BETWEEN json_extract(h.v,'$.prev') AND json_extract(h.v,'$.ts')
	)=(SELECT count(*) FROM h)
	AND NOT EXISTS(SELECT 1 FROM main.steps s LEFT JOIN main.jobs j ON j.id=s.job_id
		WHERE j.id IS NULL OR s.state NOT IN ('succeeded','failed_terminal','pending'))
	AND NOT EXISTS(SELECT 1 FROM main.journal l LEFT JOIN main.jobs j ON j.id=l.job_id WHERE j.id IS NULL)`

	case "acme_orders":
		return `WITH h AS (SELECT value v FROM json_each(?1))
	SELECT (SELECT count(*) FROM main.acme_orders)=(SELECT count(*) FROM h)
	AND (SELECT count(*) FROM h JOIN main.acme_orders o ON o.id=json_extract(h.v,'$.id') COLLATE BINARY
		JOIN main.certificates c ON c.id=o.certificate_id JOIN main.ca_profiles a ON a.id=o.ca_profile_id AND a.source='acme'
		WHERE typeof(o.id)='text' AND o.certificate_id=json_extract(h.v,'$.cert') COLLATE BINARY
		AND o.job_id=json_extract(h.v,'$.job') COLLATE BINARY AND o.ca_profile_id=json_extract(h.v,'$.ca') COLLATE BINARY
		AND o.state=json_extract(h.v,'$.state') AND (o.finalize_sent_ms IS NOT NULL)=json_extract(h.v,'$.finalized')
		AND (o.key_secret_id='' OR ` + "ORDERKEY" + `)
		AND typeof(o.created_ms)='integer' AND o.created_ms BETWEEN json_extract(h.v,'$.prev') AND json_extract(h.v,'$.ts')
		AND typeof(o.updated_ms)='integer' AND o.updated_ms>=o.created_ms
	)=(SELECT count(*) FROM h)`

	case "dns_records":
		return `WITH h AS (SELECT value v FROM json_each(?1))
	SELECT (SELECT count(*) FROM main.dns_records)=(SELECT count(*) FROM h)
	AND (SELECT count(*) FROM h JOIN main.dns_records r ON r.order_id=json_extract(h.v,'$.order') COLLATE BINARY
		AND r.name=json_extract(h.v,'$.name') COLLATE BINARY
		WHERE r.dns_profile_id=json_extract(h.v,'$.profile') COLLATE BINARY AND r.state='removed'
		AND typeof(r.created_ms)='integer' AND typeof(r.updated_ms)='integer' AND r.updated_ms>=r.created_ms
	)=(SELECT count(*) FROM h)`

	// An issued version holds its order's key and keeps the CA's record.
	case "versions":
		return `WITH h AS (SELECT value v FROM json_each(?1))
	SELECT (SELECT count(*) FROM main.versions v JOIN main.acme_orders o ON o.id=v.order_id)=(SELECT count(*) FROM h)
	AND (SELECT count(*) FROM h JOIN main.versions v ON v.id=json_extract(h.v,'$.id') COLLATE BINARY
		JOIN main.acme_orders o ON o.id=v.order_id AND o.state='valid' AND o.certificate_id=v.certificate_id
		WHERE typeof(v.id)='text' AND v.certificate_id=json_extract(h.v,'$.cert') COLLATE BINARY
		AND v.fingerprint=json_extract(h.v,'$.fingerprint') COLLATE BINARY
		AND typeof(v.fingerprint)='text' AND length(v.fingerprint)=64 AND v.fingerprint NOT GLOB '*[^0-9a-f]*'
		AND v.key_secret_id=o.key_secret_id COLLATE BINARY AND o.key_secret_id<>''
		AND v.import_restriction='' AND v.import_binding_id=''
		AND typeof(v.leaf_pem)='text' AND v.leaf_pem<>'' AND typeof(v.chain_pem)='text'
		AND typeof(v.created_ms)='integer' AND v.created_ms BETWEEN json_extract(h.v,'$.prev') AND json_extract(h.v,'$.ts')
		AND typeof(v.not_before_ms)='integer' AND typeof(v.not_after_ms)='integer' AND v.not_before_ms<v.not_after_ms
	)=(SELECT count(*) FROM h)
	AND (SELECT count(*) FROM main.acme_orders WHERE state='valid')=(SELECT count(*) FROM h)
	AND NOT EXISTS(SELECT 1 FROM main.renewal_info r LEFT JOIN main.versions v ON v.id=r.version_id WHERE v.id IS NULL)`

	// Finished deliveries of the history's versions to its bindings.
	case "deployments":
		return `WITH h AS (SELECT value v FROM json_each(?1))
	SELECT (SELECT count(*) FROM main.deployments)=(SELECT count(*) FROM h)
	AND (SELECT count(*) FROM h JOIN main.deployments d ON d.id=h.v COLLATE BINARY
		JOIN main.versions v ON v.id=d.version_id AND v.certificate_id=d.certificate_id
		JOIN main.jobs j ON j.id=d.job_id
		WHERE typeof(d.id)='text' AND d.state IN ('succeeded','failed','rolled_back','superseded')
		AND EXISTS(SELECT 1 FROM main.bindings b WHERE b.consumer_id=d.consumer_id AND b.certificate_id=d.certificate_id)
		AND (d.rollback_job_id='' OR EXISTS(SELECT 1 FROM main.jobs r WHERE r.id=d.rollback_job_id))
		AND (d.superseded_by='' OR EXISTS(SELECT 1 FROM main.deployments s WHERE s.id=d.superseded_by AND s.id<>d.id))
		AND typeof(d.created_ms)='integer' AND typeof(d.updated_ms)='integer' AND d.updated_ms>=d.created_ms
	)=(SELECT count(*) FROM h)
	AND NOT EXISTS(SELECT 1 FROM main.deployment_bindings x LEFT JOIN main.deployments d ON d.id=x.deployment_id
		LEFT JOIN main.bindings b ON b.id=x.binding_id AND b.consumer_id=d.consumer_id AND b.certificate_id=d.certificate_id
		WHERE b.id IS NULL OR x.state NOT IN ('planned','bound','verified','restored'))
	AND NOT EXISTS(SELECT 1 FROM main.deployment_binding_evidence x LEFT JOIN main.deployments d ON d.id=x.deployment_id WHERE d.id IS NULL)
	AND NOT EXISTS(SELECT 1 FROM main.observations o LEFT JOIN main.deployments d ON d.id=o.deployment_id
		LEFT JOIN main.bindings b ON b.id=o.binding_id WHERE d.id IS NULL OR b.id IS NULL)`
	}
	return ""
}

// The remaining stock tables carry no history of their own. They must be
// closed and refer only to rows bound above.
const splitACMEClosed = `SELECT NOT EXISTS(SELECT 1 FROM main.alerts WHERE state<>'closed' OR typeof(closed_ms)<>'integer')
	AND NOT EXISTS(SELECT 1 FROM main.alert_clearances c LEFT JOIN main.alerts a ON a.id=c.alert_id
		WHERE a.id IS NULL OR c.user_id<>?1 COLLATE BINARY)
	AND NOT EXISTS(SELECT 1 FROM main.ca_time_observations o LEFT JOIN main.ca_profiles a ON a.id=o.ca_profile_id
		WHERE a.id IS NULL OR a.source<>'acme')
	AND NOT EXISTS(SELECT 1 FROM main.certificate_caa_evidence e LEFT JOIN main.certificates c ON c.id=e.certificate_id
		LEFT JOIN main.ca_profiles a ON a.id=c.ca_profile_id
		WHERE a.source IS NOT 'acme' OR typeof(e.checked_ms)<>'integer' OR e.checked_ms<c.created_ms
			OR typeof(e.results)<>'text' OR NOT json_valid(e.results) OR json_type(e.results) NOT IN ('array','null'))
	AND NOT EXISTS(SELECT 1 FROM json_each(?2) b WHERE b.value IS NOT (SELECT CASE r.role WHEN 'tenant' THEN r.platform_instance_id
		ELSE (SELECT i.instance_id FROM main.instance i WHERE i.id=1) END FROM main.database_role r WHERE r.singleton=1) COLLATE BINARY)`

// splitACMEStockTables are the tables an ACME stock may occupy. Their
// counts come from this history or, for tables without their own events,
// from rows the queries above have bound.
// certificate_caa_evidence holds the last CAA preflight (acme/caa.go); it
// is bound by splitACMEClosed to an ACME certificate of the history.
func splitACMEStockTables() []string {
	return []string{"certificate_caa_evidence", "steps", "journal", "renewal_info", "deployment_bindings",
		"deployment_binding_evidence", "observations", "alerts", "alert_clearances", "ca_time_observations"}
}

func splitACMERowsQuery(table string) string {
	key := splitACMEOwned
	return strings.NewReplacer(
		"ACCOUNTKEY", key("c.account_key_secret_id", "c.id", "acme-account-key"),
		"EABKEY", key("c.eab_hmac_secret_id", "c.id", "acme-eab-hmac-key"),
		"DNSKEY", key("p.credential_secret_id", "p.id", "dns-credential"),
		"DEVICEKEY", key("p.auth_secret_id", "p.id", "device-token"),
		"ORDERKEY", key("o.key_secret_id", "o.id", "certificate-key"),
	).Replace(splitACMERowsSQL(table))
}

// rows binds the replayed history to the snapshot and records the counts
// the inventory of every phase expects. The caller authenticates the chain
// and anchor; the app validates each leaf against its key and the secret
// plan before any transfer. Keys stay where they are until RewrapSplitSecrets
// reseals them in place.
func (h *splitACMEHistory) rows(ctx context.Context, tx *sql.Tx, p *splitLocalProfile) bool {
	if !h.finish() {
		return false
	}
	deploys := make([]string, 0, len(h.deploys))
	for id := range h.deploys {
		deploys = append(deploys, id)
	}
	lists := map[string]string{
		"ca_profiles": h.list("ca_profile"), "dns_profiles": h.list("dns_profile"),
		"connection_profiles": h.list("connection_profile"), "consumers": h.list("consumer"),
		"certificates": h.list("certificate"), "bindings": h.list("binding"),
		"approvals": jsonString(splitACMEValues(h.approvals)), "jobs": jsonString(splitACMEValues(h.jobs)),
		"acme_orders": jsonString(splitACMEValues(h.orders)), "dns_records": jsonString(splitACMEValues(h.records)),
		"versions": jsonString(splitACMEValues(h.versions)), "deployments": jsonString(deploys),
	}
	for table, list := range lists {
		args := []any{list}
		if table == "approvals" {
			args = append(args, h.admin)
		}
		if !inactiveCheck(ctx, tx, splitACMERowsQuery(table), args...) {
			return false
		}
	}
	// A console backup names the installation: in the cell that is the
	// platform's instance, recorded as the role's platform link.
	if !inactiveCheck(ctx, tx, splitACMEClosed, h.admin, jsonString(append([]string{}, h.backups...))) {
		return false
	}
	counts := map[string]int{
		"dns_profiles": 0, "connection_profiles": 0, "consumers": 0, "bindings": 0,
		"approvals": len(h.approvals), "jobs": len(h.jobs), "acme_orders": len(h.orders),
		"dns_records": len(h.records), "deployments": len(h.deploys),
	}
	for _, id := range h.order {
		switch o := h.objects[id]; o.Kind {
		case "ca_profile":
			counts["ca_profiles"]++
		case "certificate":
			counts["certificates"]++
		default:
			counts[o.Kind+"s"]++
		}
	}
	counts["versions"] = len(h.versions)
	for _, table := range splitACMEStockTables() {
		var n int
		if tx.QueryRowContext(ctx, `SELECT count(*) FROM main."`+table+`"`).Scan(&n) != nil {
			return false
		}
		counts[table] = n
	}
	var keys int
	if tx.QueryRowContext(ctx, splitACMEKeys).Scan(&keys) != nil {
		return false
	}
	counts["secrets"] = keys
	p.acme = counts
	return ctx.Err() == nil
}

// Every envelope the stock references, each bound above to its owner and
// purpose. Versions share their order's key.
const splitACMEKeys = `SELECT (SELECT count(*) FROM main.ca_profiles WHERE source='acme' AND account_key_secret_id<>'')
	+(SELECT count(*) FROM main.ca_profiles WHERE source='acme' AND eab_hmac_secret_id<>'')
	+(SELECT count(*) FROM main.dns_profiles WHERE credential_secret_id<>'')
	+(SELECT count(*) FROM main.connection_profiles WHERE auth_secret_id<>'')
	+(SELECT count(*) FROM main.acme_orders WHERE key_secret_id<>'')`

// splitStockTotals ties the shared tables to the manual and ACME profiles
// together, so a row outside both, a shared key or a shadowing object blocks.
const splitStockTotals = `SELECT (SELECT count(*) FROM main.ca_profiles)=?1
	AND (SELECT count(*) FROM main.certificates)=?2 AND (SELECT count(*) FROM main.versions)=?3
	AND (SELECT count(*) FROM main.secrets WHERE purpose='certificate-key')=?4
	AND (SELECT count(*) FROM main.database_role)=1
	AND (SELECT count(*) FROM main.secrets WHERE purpose='kek-check' AND object_id='kek-check')=1
	AND (SELECT count(*) FROM main.secrets)=?5+(SELECT CASE role WHEN 'combined' THEN 3+(SELECT count(*) FROM main.sign_in_settings WHERE secret_id<>'') WHEN 'tenant' THEN 1 END FROM main.database_role)
	AND (SELECT count(DISTINCT id) FROM (
		SELECT account_key_secret_id id FROM main.ca_profiles WHERE account_key_secret_id<>''
		UNION ALL SELECT eab_hmac_secret_id FROM main.ca_profiles WHERE eab_hmac_secret_id<>''
		UNION ALL SELECT credential_secret_id FROM main.dns_profiles WHERE credential_secret_id<>''
		UNION ALL SELECT auth_secret_id FROM main.connection_profiles WHERE auth_secret_id<>''
		UNION ALL SELECT key_secret_id FROM main.acme_orders WHERE key_secret_id<>''
		UNION ALL SELECT key_secret_id FROM main.manual_certificate_requests))=?5
	AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
	AND NOT EXISTS(SELECT 1 FROM main.pragma_database_list WHERE name NOT IN ('main','temp'))`

func (p splitLocalProfile) stockTotals(ctx context.Context, tx *sql.Tx) bool {
	orderKeys := 0
	if p.acme != nil {
		var n int
		if tx.QueryRowContext(ctx, `SELECT count(*) FROM main.acme_orders WHERE key_secret_id<>''`).Scan(&n) != nil {
			return false
		}
		orderKeys = n
	}
	return inactiveCheck(ctx, tx, splitStockTotals, p.manualProfiles+p.acme["ca_profiles"],
		p.manualCertificates+p.acme["certificates"], p.manualVersions+p.acme["versions"],
		p.manualVersions+orderKeys, p.manualVersions+p.acme["secrets"]) && ctx.Err() == nil
}
