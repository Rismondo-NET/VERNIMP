package lifecycle

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// RootTrustInput changes the trust in one root of a CA on some computers.
type RootTrustInput struct {
	Action      string   `json:"action"` // trust or remove
	Fingerprint string   `json:"fingerprint"`
	Computers   []string `json:"computers"`
}

// RootTrustView is what the page of a CA shows about its roots.
type RootTrustView struct {
	Roots     []TrustRootView     `json:"roots"`
	Computers []RootTrustComputer `json:"computers"`
}

type TrustRootView struct {
	Fingerprint string    `json:"fingerprint"`
	Name        string    `json:"name"`
	NotAfter    time.Time `json:"notAfter"`
	// Current: the CA issues under this root now.
	Current bool `json:"current"`
	// Available: a computer can be told to trust it.
	Available bool `json:"available"`
	// CAs are the other ones here that issue under the same root.
	CAs []RootCA `json:"cas"`
}

type RootCA struct {
	ID   string `json:"id"`
	Name string `json:"name"` // empty: deleted
}

type RootTrustComputer struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Environment string    `json:"environment"`
	Platform    string    `json:"platform"`
	LastSeen    time.Time `json:"lastSeen,omitzero"`
	// Block is why nothing can be changed there now, empty if it can.
	Block     string         `json:"block,omitempty"`
	BlockText string         `json:"blockText,omitempty"`
	Roots     []ComputerRoot `json:"roots"`
	// Delivered is how many certificates of each CA with one of these roots
	// VERNIMP delivered to the computer, by the identifier of the CA.
	Delivered map[string]int `json:"delivered,omitempty"`
}

// States of a root on a computer.
const (
	rootWaiting    = "waiting"  // to be trusted
	rootRemoving   = "removing" // waiting for the removal
	rootIsTrusted  = "trusted"
	rootNotTrusted = "not_trusted"
	rootNotChecked = "not_checked" // no agent has looked yet
	rootFailed     = "failed"
)

type ComputerRoot struct {
	Fingerprint string `json:"fingerprint"`
	State       string `json:"state"`
	// Removal: the change that failed was a removal.
	Removal bool `json:"removal,omitempty"`
	// Before: the root was there before VERNIMP, which never removes it.
	Before bool `json:"before,omitempty"`
	// Source is the file that brings it in then, if a Linux agent found it.
	Source    string    `json:"source,omitempty"`
	Seen      time.Time `json:"seen,omitzero"`
	Requested time.Time `json:"requested"`
	Cause     string    `json:"cause,omitempty"`
	CauseText string    `json:"causeText,omitempty"`
	JobID     string    `json:"jobId"`
	// CA is where the root was recorded, if that is another one. Only there it
	// can be changed.
	CA *RootCA `json:"ca,omitempty"`
}

// rootChangeStartsAtCA refuses to take up a change of a trusted root as a job,
// whoever asks. A new one, with its own approval, starts at the CA.
func rootChangeStartsAtCA(j engine.Job) error {
	if j.Kind != workerchan.TrustRootKind {
		return nil
	}
	return conflictf("a change of trusted roots is not repeated as a job. Open the certificate authority and start it again there")
}

func trustAction(action string) (string, error) {
	switch action {
	case "trust":
		return approval.ActionTrustRoot, nil
	case "remove":
		return approval.ActionUntrustRoot, nil
	}
	return "", invalid("choose trust or remove")
}

// rootTrustScope checks a change as a whole. Its computers are in the order of
// their identifiers, so a preview and the change name the same objects. A root
// is changed only from the CA that it is recorded for. If that one is deleted,
// another CA with the same root can still remove it.
func rootTrustScope(ctx context.Context, q store.Querier, now time.Time, caID, action, fingerprint string, computers []string) (approval.Scope, *x509.Certificate, error) {
	sc := approval.Scope{Action: action}
	if len(computers) == 0 || len(computers) > approval.MaxTrustHosts {
		return sc, nil, invalid("choose between 1 and %d computers", approval.MaxTrustHosts)
	}
	hosts := slices.Sorted(slices.Values(computers))
	if len(slices.Compact(slices.Clone(hosts))) != len(computers) {
		return sc, nil, invalid("choose distinct computers")
	}
	ca, err := store.GetCAProfile(ctx, q, caID)
	if err != nil {
		return sc, nil, err
	}
	recorded := caID
	for i, id := range hosts {
		row, err := store.GetHostRoot(ctx, q, id, fingerprint)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return sc, nil, err
		}
		at := caID
		if err == nil && row.Recorded() {
			at = row.CAProfileID
		} else if action == approval.ActionUntrustRoot {
			return sc, nil, conflictf("VERNIMP did not add this root to every one of these computers, so it does not remove it")
		}
		if at != caID {
			other, err := store.GetCAProfile(ctx, q, at)
			if err == nil {
				return sc, nil, conflictf("this root is recorded for the certificate authority %s. Change it there", other.Name)
			}
			if !errors.Is(err, store.ErrNotFound) {
				return sc, nil, err
			}
			if action != approval.ActionUntrustRoot || !workerchan.HoldsRoot(ca, fingerprint) {
				return sc, nil, conflictf("the certificate authority that this root was recorded for is deleted. Remove the root at another one that uses it")
			}
		}
		if i > 0 && at != recorded {
			return sc, nil, conflictf("this root is recorded for different certificate authorities on these computers. Change them one after the other")
		}
		recorded = at
	}
	if sc, err = workerchan.RootScope(ctx, q, recorded, fingerprint); err != nil {
		return sc, nil, err
	}
	sc.Action, sc.WorkerHosts = action, hosts
	if action == approval.ActionUntrustRoot {
		return sc, nil, nil
	}
	roots, err := workerchan.TrustableRoots(ca)
	if err != nil {
		return sc, nil, err
	}
	i := slices.IndexFunc(roots, func(r *x509.Certificate) bool { return pki.Fingerprint(r) == fingerprint })
	if i < 0 {
		return sc, nil, invalid("this is not a root certificate of an internal CA of this tenant")
	}
	if !ca.Retired.IsZero() || now.Before(roots[i].NotBefore) || !now.Before(roots[i].NotAfter) {
		return sc, nil, invalid("the root certificate is not valid now, or its CA is retired")
	}
	return sc, roots[i], nil
}

// ChangeRootTrust asks the agents of the computers to trust a root of the CA, or
// to remove one that VERNIMP added. It returns one job for each computer.
func (a Acting) ChangeRootTrust(ctx context.Context, caID string, in RootTrustInput) ([]string, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return nil, err
	}
	action, err := trustAction(in.Action)
	if err != nil {
		return nil, err
	}
	s := a.s
	if s.Workers == nil {
		return nil, store.ErrNotFound
	}
	var jobs []string
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		sc, root, err := rootTrustScope(ctx, tx, s.Clock.Now(), caID, action, in.Fingerprint, in.Computers)
		if err != nil {
			return err
		}
		batch := store.NewID("trb")
		grant, err := s.Approvals.Admit(ctx, tx, sc, a.who.ID, batch)
		if err != nil {
			return err
		}
		for _, id := range sc.WorkerHosts {
			job, err := s.changeRootTrust(ctx, tx, a.who.ID, sc, root, id, batch, grant)
			if err != nil {
				return err
			}
			if job != "" {
				jobs = append(jobs, job)
			}
		}
		return nil
	})
	return jobs, err
}

func (s *Service) changeRootTrust(ctx context.Context, tx *sql.Tx, actor string, sc approval.Scope, root *x509.Certificate, hostID, batch, grant string) (string, error) {
	h, err := workerchan.GetHost(ctx, tx, hostID)
	if errors.Is(err, store.ErrNotFound) {
		return "", invalid("one of the computers is not known here")
	}
	if err != nil {
		return "", err
	}
	row, err := store.GetHostRoot(ctx, tx, hostID, sc.TrustRoot)
	known := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	wanted := store.RootTrusted
	if sc.Action == approval.ActionUntrustRoot {
		wanted = store.RootRemoved
		settled := row.JobState == "" || row.JobState == engine.JobSucceeded || row.JobState == engine.JobCancelled
		if !known || !row.Added && !row.Seen.IsZero() && settled {
			return "", conflictf("%s: VERNIMP did not add this root, so it does not remove it", h.Label())
		}
	} else {
		row = store.HostRoot{HostID: hostID, Fingerprint: sc.TrustRoot, CAProfileID: sc.CAProfile, CertificatePEM: string(pki.EncodeCertificatesPEM(root)), JobID: row.JobID, JobState: row.JobState, Wanted: row.Wanted}
	}
	if row.JobState == engine.JobQueued || row.JobState == engine.JobRunning {
		if row.Wanted == wanted {
			return "", conflictf("%s: this change is already waiting", h.Label())
		}
		if busy, err := s.Workers.RootBusy(ctx, tx, row.JobID); err != nil {
			return "", err
		} else if busy || row.JobState == engine.JobRunning {
			return "", conflictf("%s: the agent works on this root now. Try again in a moment", h.Label())
		}
	}
	event := audit.Event{Actor: actor, ObjectType: "worker_host", ObjectID: hostID,
		Detail: map[string]any{"root": sc.TrustRoot, "ca_profile": sc.CAProfile, "approval": grant}}
	if known && row.JobState != engine.JobSucceeded {
		if err := s.Engine.CancelIn(ctx, tx, row.JobID, actor, "replaced by a newer change of the same root"); err != nil {
			return "", err
		}
		reached, err := s.Workers.RootReached(ctx, tx, hostID, sc.TrustRoot)
		if err != nil {
			return "", err
		}
		if wanted == store.RootRemoved && !reached && row.Seen.IsZero() {
			// No agent ever took it, so there is nothing to remove.
			event.Action = "worker.root_withdrawn"
			if err := store.DeleteHostRoot(ctx, tx, hostID, sc.TrustRoot); err != nil {
				return "", err
			}
			if err := s.Workers.SettleRootAlert(ctx, tx, hostID, ""); err != nil {
				return "", err
			}
			return "", s.Audit.AppendTx(ctx, tx, event)
		}
	}
	if code := s.Workers.TrustBlock(h); code != "" {
		return "", conflictf("%s: %s", h.Label(), causes.Sentence(causes.Cause{Code: code}, false))
	}
	job, _, err := s.Engine.SubmitTx(ctx, tx, engine.JobSpec{Kind: workerchan.TrustRootKind, IdempotencyKey: workerchan.TrustRootKind + ":" + batch + ":" + hostID,
		SubjectType: "worker_host", SubjectID: hostID, LockKey: "worker_host:" + hostID, Actor: actor,
		Params: map[string]string{"action": sc.Action, "covers_job": batch, "connection": h.ConnectionID, "root": sc.TrustRoot, "ca_profile": sc.CAProfile, "cas": sc.RootCAs()},
		Admit:  func(context.Context, *sql.Tx, string) (string, error) { return grant, nil }})
	if err != nil {
		return "", err
	}
	row.CAProfileID, row.Wanted, row.JobID, row.RequestedBy, row.Requested = sc.CAProfile, wanted, job.ID, actor, s.Clock.Now()
	if err := store.WantHostRoot(ctx, tx, row); err != nil {
		return "", err
	}
	if err := s.Workers.SettleRootAlert(ctx, tx, hostID, ""); err != nil {
		return "", err
	}
	event.Action, event.Detail["job"] = "worker.root_trust_requested", job.ID
	if wanted == store.RootRemoved {
		event.Action = "worker.root_removal_requested"
	}
	return job.ID, s.Audit.AppendTx(ctx, tx, event)
}

// RootTrust shows where the roots of a CA are trusted. Computers belong to the
// whole tenant, so a member of a team gets the roots only.
func (a Acting) RootTrust(ctx context.Context, caID string) (RootTrustView, error) {
	out := RootTrustView{Roots: []TrustRootView{}, Computers: []RootTrustComputer{}}
	if err := a.allow(authz.Read); err != nil {
		return out, err
	}
	s := a.s
	q := s.DB.SQL()
	ca, err := store.GetCAProfile(ctx, q, caID)
	if err != nil {
		return out, err
	}
	roots, err := workerchan.TrustableRoots(ca)
	if err != nil {
		return out, err
	}
	current := ""
	if ca.Source == store.CASourceVernimp && s.IssuingCA != nil {
		chain, err := s.IssuingCA.Chain(ctx, q, caID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return out, err
		}
		if len(chain) != 0 {
			current = pki.Fingerprint(chain[len(chain)-1])
		}
	}
	all, err := store.ListCAProfiles(ctx, q)
	if err != nil {
		return out, err
	}
	names := map[string]string{}
	for _, other := range all {
		names[other.ID] = other.Name
	}
	now := s.Clock.Now()
	listed := map[string]bool{}
	add := func(r *x509.Certificate, available bool) {
		fp := pki.Fingerprint(r)
		listed[fp] = true
		valid := !now.Before(r.NotBefore) && now.Before(r.NotAfter)
		name := r.Subject.CommonName
		if name == "" {
			name = r.Subject.String()
		}
		out.Roots = append(out.Roots, TrustRootView{Fingerprint: fp, Name: name, NotAfter: r.NotAfter,
			Current: available && valid && (current == "" || fp == current), Available: available && valid && ca.Retired.IsZero(), CAs: []RootCA{}})
		for _, other := range all {
			if other.ID != caID && workerchan.HoldsRoot(other, fp) {
				v := &out.Roots[len(out.Roots)-1]
				v.CAs = append(v.CAs, RootCA{other.ID, other.Name})
			}
		}
	}
	for _, r := range roots {
		add(r, true)
	}
	if s.Workers == nil || !authz.VisibleOwner(ctx, "") {
		return out, nil
	}
	rows, err := store.ListHostRoots(ctx, q)
	if err != nil {
		return out, err
	}
	states := map[string][]ComputerRoot{}
	for _, r := range rows {
		if !listed[r.Fingerprint] {
			if r.CAProfileID != caID {
				continue
			}
			// The CA lost this root, but it can still be removed.
			certs, err := pki.ParseCertificatesPEM([]byte(r.CertificatePEM))
			if err != nil || len(certs) != 1 {
				continue
			}
			add(certs[0], false)
		}
		v := computerRoot(r)
		if r.Recorded() && r.CAProfileID != caID {
			v.CA = &RootCA{r.CAProfileID, names[r.CAProfileID]}
		}
		states[r.HostID] = append(states[r.HostID], v)
	}
	delivered, err := store.HostDeliveries(ctx, q, now)
	if err != nil {
		return out, err
	}
	hosts, err := s.Workers.Hosts(ctx)
	if err != nil {
		return out, err
	}
	for _, h := range hosts {
		if h.State != "active" && h.State != "suspended" && len(states[h.ID]) == 0 {
			continue // not adopted, or its agent was revoked
		}
		c := RootTrustComputer{ID: h.ID, Name: h.Label(), Environment: h.Environment, Platform: h.BindingPlatform(), LastSeen: h.LastSeen,
			Block: s.Workers.TrustBlock(h), Roots: states[h.ID], Delivered: map[string]int{}}
		for _, r := range out.Roots {
			for _, other := range append(r.CAs, RootCA{ID: caID}) {
				if n := delivered[h.ID][other.ID]; n != 0 {
					c.Delivered[other.ID] = n
				}
			}
		}
		if c.Block != "" {
			c.BlockText = causes.Sentence(causes.Cause{Code: c.Block}, false)
		}
		if c.Roots == nil {
			c.Roots = []ComputerRoot{}
		}
		out.Computers = append(out.Computers, c)
	}
	return out, nil
}

func computerRoot(r store.HostRoot) ComputerRoot {
	v := ComputerRoot{Fingerprint: r.Fingerprint, Seen: r.Seen, Requested: r.Requested, JobID: r.JobID, State: rootNotTrusted}
	removal := r.Wanted == store.RootRemoved
	switch {
	case r.JobState == engine.JobQueued || r.JobState == engine.JobRunning:
		v.State = rootWaiting
		if removal {
			v.State = rootRemoving
		}
	case r.JobState == engine.JobFailed || r.JobState == engine.JobNeedsAttention:
		v.State, v.Removal, v.Cause = rootFailed, removal, r.CauseCode
		v.CauseText = causes.Sentence(causes.Cause{Code: r.CauseCode}, false)
	case r.Seen.IsZero():
		v.State = rootNotChecked
	case r.Trusted:
		v.State, v.Before = rootIsTrusted, !r.Added
		if v.Before {
			v.Source = r.Source
		}
	}
	return v
}
