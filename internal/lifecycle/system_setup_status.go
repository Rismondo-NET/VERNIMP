package lifecycle

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// What a person sees of a setup is decided here and nowhere else.

// States of a step. Only setupJob says "working", and only for a job that runs
// or is queued, and does not wait for the maintenance window. "seen" means observed on the wire; "done" is read back.
const (
	SetupWaiting = "waiting"
	SetupWorking = "working"
	SetupPerson  = "person"
	SetupGone    = "gone"
	SetupDone    = "done"
	SetupSeen    = "seen"
)

// SetupStep is one line of the progress. Key is prepare, issue, place or renew.
// Action is the one thing a person can do about it.
type SetupStep struct {
	Key     string              `json:"key"`
	Place   int                 `json:"place"`
	State   string              `json:"state"`
	JobID   string              `json:"jobId,omitempty"`
	OpensAt *time.Time          `json:"opensAt,omitempty"` // of the delivery window it waits for
	Action  string              `json:"action,omitempty"`
	Problem *store.SetupProblem `json:"problem,omitempty"`
}

func (st *SetupStep) person(action, code string, evidence map[string]any) {
	st.State, st.Action = SetupPerson, action
	if code != "" {
		st.Problem = &store.SetupProblem{Place: st.Place, Code: code, Evidence: evidence, Message: causes.Sentence(causes.Cause{Code: code, Evidence: evidence}, false)}
	}
}

// SetupStatus is a setup with its steps. Review is nil in a list.
type SetupStatus struct {
	store.SystemSetup
	// Version is of the plan as it was read. A save has to name it.
	Version         string
	Connection      store.ConnectionProfile
	CertificateName string
	Steps           []SetupStep
	// Needs is what the setup needs from a person: approval, repair or nothing.
	Needs  string
	Review *SetupReview
}

// setupTodo is one action that is still to be done. approval is what the gate
// is going to ask for; ask is set once the objects it is about exist.
type setupTodo struct {
	step     string
	place    int
	approval string
	ask      *ApprovalQuestion
	err      error
}

// setupStanding names the standing approval among the single-use ones.
const setupStanding = "standing"

// setupNow is a setup with the objects it is about, as they are now.
type setupNow struct {
	setup   store.SystemSetup
	conn    store.ConnectionProfile
	adapter adapters.Adapter
	host    workerchan.Host   // of an enrolled server
	cert    store.Certificate // without an ID until it is made
	ca      store.CAProfile
	dns     []store.DNSProfile
	keyHere bool // the computer makes the private key and keeps it
	version store.Version
	valid   bool // the version can be delivered
	job     engine.Job
	places  []setupPlace
	todo    []setupTodo
	gone    string // connection or certificate, if it is not there any more
	policy  string // version of the policy of a VERNIMP CA that the review shows
	// scheduleOf is read once for all places, see schedule.
	scheduleOf func(c store.Consumer, certificateID string) Schedule
}

// schedule is the time rule of a certificate on a system.
func (n *setupNow) schedule(ctx context.Context, q store.Querier, c store.Consumer, certificateID string) (Schedule, error) {
	if n.scheduleOf == nil {
		var err error
		if n.scheduleOf, err = Schedules(ctx, q); err != nil {
			return Schedule{}, err
		}
	}
	return n.scheduleOf(c, certificateID), nil
}

type setupPlace struct {
	kind     adapters.BindingKind
	want     store.SetupPlace // what is in force there: the plan, or the binding once there is one
	binding  store.Binding    // without an ID until it is made
	consumer string           // that has the binding or can take it
	delivery store.Deployment // of the current version
	shown    string           // SetupSeen or SetupDone, if the current version is there
	lost     *store.Replaced  // as the plan says
	keeps    pki.KeyPolicy    // likewise
	stopped  engine.Job       // the delivery, if it needs a person to agree to what it replaces
	err      error
	window   string // Schedule.Revision of the certificate there, as the review shows it
}

// waits says that there is nothing the setup itself can do now.
func (n *setupNow) waits() bool {
	return n.gone != "" || len(n.todo) == 0 || n.todo[0].err != nil || n.todo[0].asks()
}

func (t setupTodo) asks() bool {
	return t.ask != nil || t.approval == setupStanding && t.step == SetupStepRenewal
}

// stopped says that the refusal stored with the setup is about its next step.
func (n *setupNow) stopped() bool {
	p := n.setup.Problem
	return (p.Code != "" || p.Message != "") && len(n.todo) != 0 && n.todo[0].step == p.Step && n.todo[0].place == p.Place
}

func (n *setupNow) finished() bool {
	return n.gone == "" && len(n.todo) == 0 && n.valid && !slices.ContainsFunc(n.places, func(p setupPlace) bool { return p.shown == "" })
}

// unconfirmed says that a place has something else now than a person agreed to
// lose, or that its first delivery is on hold. The review shows it.
func (n *setupNow) unconfirmed() bool { return slices.ContainsFunc(n.places, setupPlace.unconfirmed) }

func (p setupPlace) unconfirmed() bool {
	lost := cmp.Or(deploy.NotAgreed(p.stopped, p.binding.ID), p.lost)
	return p.binding.FirstDelivery == store.FirstDeliveryHold || p.stopped.ID != "" && lost.Token() != p.binding.Replaced.Token()
}

// confirm records what the person who read the review agreed to: what the places
// that are paired already lose, and that their first delivery starts. A place
// that was delivered keeps what was agreed for it.
func (n *setupNow) confirm(ctx context.Context, tx *sql.Tx, actor string) error {
	for i, p := range n.places {
		if p.binding.ID == "" || p.err != nil || p.binding.FirstDelivery == "" && p.stopped.ID == "" {
			continue
		}
		if lost := n.setup.Plan.Places[i].Replaced; lost != nil {
			agreed := *lost
			agreed.Actor = actor
			if err := store.SetReplaced(ctx, tx, p.binding.ID, &agreed); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE bindings SET first_delivery='automatic' WHERE id=? AND first_delivery='hold'`, p.binding.ID); err != nil {
			return err
		}
	}
	return nil
}

// setupReplaced stands for what the places of a plan lose.
func setupReplaced(plan store.SetupPlan) []string {
	var out []string
	for _, p := range plan.Places {
		if p.Replaced != nil {
			out = append(out, p.Replaced.Token())
		}
	}
	return out
}

func (n *setupNow) newCertificate() CertificateInput {
	in := CertificateInput{Name: n.cert.Name, Names: n.cert.Names, CAProfileID: n.cert.CAProfileID, DNSProfileIDs: n.cert.DNSProfileIDs,
		KeyPolicy: n.cert.KeyPolicy, OwnerTeamID: n.setup.OwnerTeamID, setupID: n.setup.ID}
	if n.setup.Plan.KeyOn == store.KeyOnComputer {
		in.KeyConnectionID = n.conn.ID
	}
	return in
}

// setupGone is the refusal for something that was there and is not any more.
func setupGone(object string) error {
	return refusal(conflictf, causes.SetupObjectRemoved, map[string]any{"removed": object})
}

// setupNow reads the objects of a setup and what is left to do. It changes
// nothing, except that a pairing of this certificate with exactly this place is
// taken as the one of the plan.
func (s *Service) setupNow(ctx context.Context, setup store.SystemSetup) (*setupNow, error) {
	db := s.DB.SQL()
	ctx = ownerView(ctx, setup.OwnerTeamID)
	setup.Plan.Places = slices.Clone(setup.Plan.Places)
	n := &setupNow{setup: setup}
	var err error
	if n.conn, err = store.GetConnectionProfile(ctx, db, setup.ConnectionProfileID); errors.Is(err, store.ErrNotFound) {
		n.gone = "connection"
		return n, nil
	} else if err != nil {
		return n, err
	}
	if n.adapter, err = s.Adapters.Get(n.conn.Adapter); err != nil {
		n.gone = "connection"
		return n, nil
	}
	if n.host, err = s.setupHost(ctx, n.conn.ID); err != nil {
		return n, err
	}
	if err := s.setupCertificateNow(ctx, n); err != nil || n.gone != "" {
		return n, err
	}
	for i := range setup.Plan.Places {
		p, err := s.setupPlaceNow(ctx, n, setup.Plan.Places[i])
		if err != nil {
			return n, err
		}
		n.places = append(n.places, p)
		if found := deploy.NotAgreed(p.stopped, p.binding.ID); found != nil && setup.State == store.SetupOpen {
			setup.Plan.Places[i].Replaced = found
		}
		setup.Plan.Places[i].BindingID = cmp.Or(p.binding.ID, setup.Plan.Places[i].BindingID)
		setup.Plan.Places[i].ConsumerID = cmp.Or(p.binding.ConsumerID, setup.Plan.Places[i].ConsumerID)
	}
	n.todo, err = s.setupTodo(ctx, n)
	return n, err
}

func (s *Service) setupCertificateNow(ctx context.Context, n *setupNow) error {
	db, p := s.DB.SQL(), n.setup.Plan
	var err error
	if setupCertificateID(n.setup) == "" {
		used, err := s.certificateRecordNames(ctx)
		if err != nil {
			return err
		}
		n.cert = store.Certificate{Name: freeName(setupCertificateName(p), used), Names: p.Names, CAProfileID: p.CAProfileID, DNSProfileIDs: p.DNSProfileIDs,
			OwnerTeamID: n.setup.OwnerTeamID, KeyPolicy: string(pki.RSA3072)}
	} else if n.cert, err = s.setupCertificate(ctx, n.setup); errors.Is(err, errCertificateUnavailable) {
		n.gone = "certificate"
		return nil
	} else if err != nil {
		return err
	}
	n.keyHere = n.setup.Plan.KeyOn == store.KeyOnComputer
	if n.cert.ID != "" {
		custody, err := store.CertificateKeyCustody(ctx, db, n.cert.ID)
		if err != nil {
			return err
		}
		n.keyHere = custody.ConnectionID == n.conn.ID
	}
	if n.ca, err = store.GetCAProfile(ctx, db, n.cert.CAProfileID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	rank := slices.Index(environmentOrder, n.ca.Environment)
	for _, id := range n.cert.DNSProfileIDs {
		d, err := store.GetDNSProfile(ctx, db, id)
		if errors.Is(err, store.ErrNotFound) {
			continue // creating the certificate refuses it
		}
		if err != nil {
			return err
		}
		n.dns, rank = append(n.dns, d), max(rank, slices.Index(environmentOrder, d.Environment))
	}
	if n.cert.ID == "" {
		n.cert.Environment = environmentOrder[max(rank, 0)]
		// A place that takes only the key it has already decides for the person.
		for _, place := range p.Places {
			if slices.Contains(managedLeafKeyPolicies(n.ca.Source), pki.KeyPolicy(place.KeepsKey)) {
				n.cert.KeyPolicy = place.KeepsKey
				break
			}
		}
		return nil
	}
	if n.job, err = s.CurrentIssueJob(ctx, n.cert.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if n.version, err = store.LatestVersion(ctx, db, n.cert.ID); errors.Is(err, store.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	blocked, err := store.VersionDeliveryBlocked(ctx, db, n.version.ID)
	n.valid = !blocked && s.Clock.Now().Before(n.version.NotAfter)
	return err
}

// effectivePlace is what is in force at a place, however it was written: options
// with their defaults, no address where the kind takes none, no server name that
// only repeats the address. Review, execution and the end compare this form.
func effectivePlace(kind adapters.BindingKind, p store.SetupPlace) store.SetupPlace {
	p.Params = maps.Clone(p.Params)
	if p.Params == nil {
		p.Params = map[string]string{}
	}
	for _, o := range kind.Options {
		p.Params[o.Name] = cmp.Or(p.Params[o.Name], o.Default)
	}
	var endpoints []store.Endpoint
	if !kind.EndpointFromTarget && !kind.ReadBackOnly && !kind.CertificateStore {
		for _, e := range p.Endpoints {
			e.Host, e.SNI = strings.ToLower(e.Host), strings.ToLower(e.SNI)
			if e.SNI == e.Host {
				e.SNI = ""
			}
			endpoints = append(endpoints, e)
		}
	}
	slices.SortFunc(endpoints, func(a, b store.Endpoint) int { return strings.Compare(endpointText(a), endpointText(b)) })
	p.Endpoints = slices.Compact(endpoints)
	return p
}

func endpointText(e store.Endpoint) string {
	text := fmt.Sprintf("%s:%d", e.Host, e.Port)
	if e.SNI != "" {
		text += " as " + e.SNI
	}
	return text
}

// placeDifference says what an existing binding does otherwise than planned.
func placeDifference(kind adapters.BindingKind, want, have store.SetupPlace) (what, current string) {
	for _, o := range kind.Options {
		if want.Params[o.Name] != have.Params[o.Name] {
			return o.Label, o.Say(have.Params[o.Name])
		}
	}
	if !slices.Equal(want.Endpoints, have.Endpoints) {
		var at []string
		for _, e := range have.Endpoints {
			at = append(at, endpointText(e))
		}
		return "address", strings.Join(at, ", ")
	}
	return "", ""
}

func (s *Service) setupPlaceNow(ctx context.Context, n *setupNow, plan store.SetupPlace) (setupPlace, error) {
	db := s.DB.SQL()
	p := setupPlace{want: plan, lost: plan.Replaced, keeps: pki.KeyPolicy(plan.KeepsKey)}
	var ok bool
	if p.kind, ok = n.adapter.Manifest().KindAt(plan.Kind, plan.Params); !ok {
		p.err = setupGone("kind")
		return p, nil
	}
	p.want = effectivePlace(p.kind, plan)
	var found store.Binding
	var overlap string
	var err error
	if plan.BindingID != "" {
		if found, err = store.GetBinding(ctx, db, plan.BindingID); errors.Is(err, store.ErrNotFound) || err == nil && (found.CertificateID != n.cert.ID || found.ConnectionProfileID != n.conn.ID) {
			p.err = setupGone("place")
			return p, nil
		}
	} else {
		found, overlap, err = bindingAt(ctx, db, n.adapter, p.kind, n.conn.ID, n.cert.ID, adapters.Binding{Kind: plan.Kind, Params: plan.Params})
	}
	if err != nil {
		return p, err
	}
	if found.ID == "" {
		consumer, err := s.reusableConsumer(ctx, n.setup, p.kind, plan.ConsumerID)
		p.consumer = consumer.ID
		return p, err
	}
	conflict := pairingConflict(ctx, db, found, overlap)
	if !errors.Is(conflict, ErrConflict) {
		return p, conflict
	}
	if errors.Is(conflict, errPlaceUnavailable) {
		p.err = conflict
		return p, nil
	}
	have := effectivePlace(p.kind, store.SetupPlace{Kind: found.Kind, Params: found.Params, Endpoints: found.Endpoints})
	evidence := map[string]any{"consumerId": found.ConsumerID, "bindingId": found.ID, "certificateId": found.CertificateID}
	if overlap != "" || found.CertificateID != n.cert.ID {
		p.err = refusal(conflictf, causes.SetupPlaceTaken, evidence)
		return p, nil
	}
	if plan.BindingID == "" {
		if what, current := placeDifference(p.kind, p.want, have); what != "" {
			evidence["setting"], evidence["current"] = what, current
			p.err = refusal(conflictf, causes.SetupPlaceDiffers, evidence)
			return p, nil
		}
	}
	p.want, p.binding, p.consumer = have, found, found.ConsumerID
	if !n.valid {
		return p, nil
	}
	return p, s.setupDeliveryNow(ctx, n, &p)
}

// setupDeliveryNow finds the delivery of the current version to a place and
// whether the version is there, as far as the kind can prove it.
func (s *Service) setupDeliveryNow(ctx context.Context, n *setupNow, p *setupPlace) error {
	db := s.DB.SQL()
	all, err := store.ListDeployments(ctx, db, p.binding.ConsumerID)
	if err != nil {
		return err
	}
	for _, d := range all { // newest first
		if d.VersionID != n.version.ID || d.Retired || d.Mode == deploy.ModeImport {
			continue
		}
		places, err := store.ListDeploymentBindings(ctx, db, d.ID)
		if err != nil {
			return err
		}
		if len(places) == 0 { // not planned yet
			job, err := s.Engine.Job(ctx, d.JobID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			if slices.Contains(strings.Split(job.Params[deploy.ParamDeliveryTargets], ","), p.binding.ID) {
				p.delivery = d
				if job.State == engine.JobNeedsAttention && job.CauseCode == causes.LossyRollbackAcknowledgementRequired {
					p.stopped = job
				}
				return nil
			}
			continue
		}
		at := slices.IndexFunc(places, func(b store.DeploymentBinding) bool { return b.BindingID == p.binding.ID })
		if at < 0 {
			continue
		}
		p.delivery = d
		unseen := p.kind.ReadBackOnly || p.kind.CertificateStore || p.kind.EndpointOptional && len(places[at].Endpoints) == 0
		verified := places[at].State == store.BindVerified
		if unseen {
			if (verified || places[at].State == store.BindBound) && d.State == engine.JobSucceeded {
				p.shown = SetupDone
			}
			return nil
		}
		if !verified {
			return nil
		}
		// Verified is what was seen once. What the last look saw counts.
		observations, err := store.ListObservations(ctx, db, d.ID)
		if deploy.LatestProbesMatch(places[at:at+1], observations, n.version.Fingerprint, time.Time{}, s.Clock.Now()) {
			p.shown = SetupSeen
		}
		return err
	}
	return nil
}

// setupTodo lists the actions that are left, in their order, each with the
// approval it needs. The gate is asked where the objects exist; before that the
// answer follows from the environments.
func (s *Service) setupTodo(ctx context.Context, n *setupNow) ([]setupTodo, error) {
	var out []setupTodo
	add := func(step string, place int, action string, needed bool, q *ApprovalQuestion) error {
		t := setupTodo{step: step, place: place}
		if q != nil {
			q.Action = action
			_, need, err := s.WhatApproval(ctx, *q)
			if err != nil {
				return err
			}
			if needed = !need.Covered(); needed {
				t.ask = q
			}
		}
		if needed {
			t.approval = action
		}
		out = append(out, t)
		return nil
	}
	if n.host.ID != "" && n.host.Mode != workerchan.ModeDeliver {
		if err := add(SetupStepHost, -1, approval.ActionEnableWorkerDelivery, true, &ApprovalQuestion{WorkerHostID: n.host.ID}); err != nil {
			return out, err
		}
	}
	if n.cert.ID == "" {
		out = append(out, setupTodo{step: SetupStepCertificate, place: -1})
	}
	production := slices.Contains([]string{n.conn.Environment, n.cert.Environment, n.ca.Environment}, store.EnvProduction)
	// One delivery reaches every place of a consumer.
	type delivery struct {
		place              int
		first, held, shown bool
	}
	var order []string
	deliveries := map[string]*delivery{}
	bindings := []string{}
	for i, p := range n.places {
		bindings = append(bindings, p.binding.ID)
		key := cmp.Or(p.consumer, "new")
		if p.consumer == "" && p.kind.OwnConsumer {
			key = fmt.Sprint("new ", i)
		}
		d := deliveries[key]
		if d == nil {
			d = &delivery{place: i, shown: true}
			deliveries[key], order = d, append(order, key)
		}
		d.first = d.first || p.binding.FirstDelivery == store.FirstDeliveryAutomatic
		d.held = d.held || p.binding.FirstDelivery == store.FirstDeliveryHold
		d.shown = d.shown && p.shown != ""
		if p.stopped.ID != "" && !p.unconfirmed() {
			out = append(out, setupTodo{step: SetupStepDelivery, place: i})
		}
		switch {
		case p.err != nil:
			out = append(out, setupTodo{step: SetupStepPlace, place: i, err: p.err})
		case p.binding.ID == "":
			var q *ApprovalQuestion
			if p.consumer != "" && n.cert.ID != "" {
				// Without the key there is no approval to ask for. The step says why.
				if err := checkKeyReaches(ownerView(ctx, n.setup.OwnerTeamID), s.DB.SQL(), n.cert.ID, n.conn.ID, p.want.Kind); err != nil {
					if !refusedStep(err) {
						return out, err
					}
					out = append(out, setupTodo{step: SetupStepPlace, place: i, err: err})
					continue
				}
				q = &ApprovalQuestion{CertificateID: n.cert.ID, ConsumerID: p.consumer, BindingKind: p.want.Kind, BindingParams: n.setup.Plan.Places[i].Params, FirstDelivery: true}
			}
			if err := add(SetupStepPlace, i, approval.ActionPair, production || n.adapter.Manifest().Capabilities.ReceivesPrivateKey, q); err != nil {
				return out, err
			}
		}
	}
	// The approvals for the delivery come before the order: the certificate then
	// arrives without another question.
	if production && n.setup.Plan.Unattended {
		covered, err := s.standingCovers(ctx, n.cert.ID, bindings)
		if err != nil {
			return out, err
		}
		if !covered {
			out = append(out, setupTodo{step: SetupStepRenewal, place: -1, approval: setupStanding})
		}
	} else if production {
		for _, key := range order {
			d := deliveries[key]
			if n.setup.State == store.SetupDraft && d.held {
				out = append(out, setupTodo{step: SetupStepDelivery, place: d.place, approval: approval.ActionFirstDelivery})
				continue
			}
			if d.shown || !d.first {
				// A delivery that has begun runs on the approval it was admitted
				// with, and the approval to pair also approves the first delivery.
				continue
			}
			before := len(out)
			if err := add(SetupStepDelivery, d.place, approval.ActionFirstDelivery, true, &ApprovalQuestion{CertificateID: n.cert.ID, ConsumerID: key}); err != nil {
				return out, err
			}
			ask := out[before].ask != nil
			if ask && n.version.ID != "" {
				consumer, err := store.GetConsumer(ctx, s.DB.SQL(), key)
				if err != nil {
					return out, err
				}
				if ask, err = s.firstDeliveryHelps(ctx, s.DB.SQL(), n.cert, consumer, n.version); err != nil {
					return out, err
				}
			}
			if !ask {
				out = out[:before] // approved, or delivered by a person: its step says so
			}
		}
	}
	// An order that exists is repaired with its own actions, and an old version is
	// renewed by the certificate's own rules. A setup only places the first order.
	if n.version.ID == "" && n.job.ID == "" {
		var q *ApprovalQuestion
		if n.cert.ID != "" {
			q = &ApprovalQuestion{CertificateID: n.cert.ID}
		}
		needed := slices.Contains([]string{n.cert.Environment, n.ca.Environment}, store.EnvProduction) ||
			n.setup.Plan.KeyOn != "" && slices.Contains([]string{n.conn.Environment, n.host.Environment}, store.EnvProduction)
		return out, add(SetupStepIssue, -1, approval.ActionIssue, needed, q)
	}
	return out, nil
}

// setupStatus draws the steps from the objects.
func (s *Service) setupStatus(ctx context.Context, setup store.SystemSetup) (SetupStatus, *setupNow, error) {
	n, err := s.setupNow(ctx, setup)
	if err != nil {
		return SetupStatus{}, n, err
	}
	out := SetupStatus{SystemSetup: n.setup, Version: setupVersion(setup), Connection: n.conn, CertificateName: n.cert.Name}
	out.CertificateID, out.Problem = n.cert.ID, store.SetupProblem{}
	// What is gone or belongs to somebody else is not named, not even by its ID.
	if n.gone != "" {
		out.Plan.CertificateID = ""
	}
	for i := range out.Plan.Places {
		if n.gone != "" || n.places[i].err != nil {
			out.Plan.Places[i].BindingID, out.Plan.Places[i].ConsumerID = "", ""
		}
	}
	if setup.State == store.SetupDraft {
		return out, n, nil
	}
	if out.Steps, err = s.setupSteps(ctx, n); err != nil {
		return out, n, err
	}
	for _, st := range out.Steps {
		if st.State == SetupPerson || st.State == SetupGone {
			out.Needs = "repair"
			if st.Action == "approve" || st.Action == "confirm" {
				out.Needs = "approval"
			}
			break
		}
	}
	return out, n, nil
}

func (s *Service) setupSteps(ctx context.Context, n *setupNow) ([]SetupStep, error) {
	steps := []SetupStep{{Key: "prepare", Place: -1, State: SetupDone}, {Key: "issue", Place: -1, State: SetupWaiting}}
	for i := range n.setup.Plan.Places {
		steps = append(steps, SetupStep{Key: "place", Place: i, State: SetupWaiting})
	}
	steps = append(steps, SetupStep{Key: "renew", Place: -1, State: SetupWaiting})
	prepare, issue, places, renew := &steps[0], &steps[1], steps[2:len(steps)-1], &steps[len(steps)-1]
	gone := func(st *SetupStep, err error) {
		p := setupProblem("", st.Place, err)
		st.State, st.Action, st.Problem = SetupGone, "restart", &p
	}
	switch n.gone {
	case "connection":
		gone(prepare, setupGone(n.gone))
		return steps, nil
	case "certificate":
		gone(issue, setupGone(n.gone))
		return steps, nil
	}
	switch {
	case n.valid:
		issue.State = SetupDone
	case n.job.ID != "" && n.job.State != engine.JobSucceeded:
		setupJob(issue, n.job)
	case n.version.ID != "" || n.job.ID != "":
		issue.person("order", causes.SetupCertificateExpired, map[string]any{"certificateId": n.cert.ID})
	}
	delivered, finished := n.valid, n.setup.State == store.SetupFinished
	for i, p := range n.places {
		if p.err != nil && (finished || causes.Of(p.err).Code == causes.SetupObjectRemoved) {
			delivered = false
			gone(&places[i], p.err)
			continue
		}
		if err := s.setupPlaceStep(ctx, n, p, &places[i]); err != nil {
			return steps, err
		}
		delivered = delivered && p.shown != ""
	}
	if delivered {
		renew.State = SetupDone
	}
	if finished {
		return steps, nil // what is left to do is the business of the certificate
	}
	of := func(t setupTodo) *SetupStep {
		switch t.step {
		case SetupStepPlace, SetupStepDelivery:
			return &places[t.place]
		case SetupStepRenewal:
			return renew
		case SetupStepIssue:
			return issue
		}
		return prepare
	}
	for i, t := range slices.Backward(n.todo) {
		st := of(t)
		if st.State == SetupGone {
			continue
		}
		*st = SetupStep{Key: st.Key, Place: st.Place, State: SetupWaiting}
		switch {
		case t.err != nil:
			p := setupProblem(t.step, t.place, t.err)
			st.State, st.Action, st.Problem = SetupPerson, "continue", &p
		case i == 0 && n.stopped():
			p := n.setup.Problem
			st.State, st.Action, st.Problem = SetupPerson, "continue", &p
		case i == 0 && t.asks():
			st.person("approve", "", nil)
			lapsed, err := s.setupLapsed(ctx, n, t)
			if err != nil {
				return steps, err
			}
			if lapsed.ID != "" {
				st.person("approve", causes.SetupApprovalLapsed, map[string]any{"state": lapsed.Status(s.Clock.Now()), "at": cmp.Or(lapsed.Revoked, lapsed.Expires)})
			}
		}
	}
	return steps, nil
}

// setupJob is the only place that says "working": the job runs or is queued.
func setupJob(st *SetupStep, job engine.Job) {
	st.JobID = job.ID
	if job.State == engine.JobQueued && job.CauseCode == causes.DeliveryWindowClosed {
		text, _ := job.CauseEvidence["opensAt"].(string)
		if opens, err := time.Parse(time.RFC3339, text); err == nil {
			st.State, st.OpensAt = SetupWaiting, &opens
		} else {
			st.person("retry", job.CauseCode, job.CauseEvidence)
		}
		return
	}
	if job.State == engine.JobQueued || job.State == engine.JobRunning {
		st.State = SetupWorking
		return
	}
	st.person("retry", cmp.Or(job.CauseCode, causes.Failed), job.CauseEvidence)
}

// setupStartTime is how long a delivery may take to start. The scheduler looks
// more often than that.
const setupStartTime = 5 * time.Minute

func (s *Service) setupPlaceStep(ctx context.Context, n *setupNow, p setupPlace, st *SetupStep) error {
	if p.shown != "" {
		st.State = p.shown
		return nil
	}
	if !n.valid || p.binding.ID == "" {
		return nil
	}
	if p.delivery.ID != "" {
		job, err := s.Engine.Job(ctx, p.delivery.JobID)
		if err != nil {
			return err
		}
		setupJob(st, job)
		switch {
		case job.State == engine.JobSucceeded:
			st.person("check", causes.SetupNotSeen, nil)
		case p.unconfirmed():
			st.person("confirm", job.CauseCode, job.CauseEvidence)
		case job.State == engine.JobNeedsAttention && job.CauseCode == causes.LossyRollbackAcknowledgementRequired:
			// It was planned already, and the system changed before the write.
			st.person("deliver", job.CauseCode, map[string]any{"consumerId": p.binding.ConsumerID, "certificateId": n.cert.ID})
		}
		if job.State != engine.JobNeedsAttention || !slices.Contains(causes.HeldServices(), job.CauseCode) {
			return nil
		}
	}
	consumer, err := store.GetConsumer(ctx, s.DB.SQL(), p.binding.ConsumerID)
	if err != nil {
		return err
	}
	rule, err := n.schedule(ctx, s.DB.SQL(), consumer, p.binding.CertificateID)
	if err != nil {
		return err
	}
	if p.delivery.ID != "" {
		policy, err := s.Policy(ctx)
		if err == nil && policy.ContinueHeld {
			st.Problem.Evidence = WindowEvidence(rule, st.Problem.Evidence, s.Clock.Now())
		}
		return err
	}
	if p.binding.FirstDelivery == store.FirstDeliveryHold {
		st.person("confirm", causes.FirstDeliveryApproval, map[string]any{"consumerId": consumer.ID, "certificateId": n.cert.ID})
		return nil
	}
	return s.firstDeliveryStep(ctx, n.cert, consumer, p.binding, n.version, n.setup.Updated, rule, st)
}
