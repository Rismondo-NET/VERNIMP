package lifecycle

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// "Secure a system" runs the ordinary actions one after the other: host
// delivery, consumer, certificate, pairing, approval, issue. It has no way of
// its own to any of them. What is stored is the plan; what has been done is
// read from the objects, so repeating a step never makes a second one.

// The actions a setup carries out or waits for, in their order.
const (
	SetupStepHost        = "host"        // allow delivery on the enrolled host
	SetupStepCertificate = "certificate" // define the certificate
	SetupStepPlace       = "place"       // allow the certificate on one place
	SetupStepRenewal     = "renewal"     // approve renewal and delivery in advance
	SetupStepDelivery    = "delivery"    // approve this one delivery
	SetupStepIssue       = "issue"       // order it
)

const (
	maxSetupPlaces = 16
	maxOpenSetups  = 200
)

// SetupPlan is what the API shows of a plan.
type SetupPlan = store.SetupPlan

// maySetup refuses a role that could not do the action for any owner.
func (a Acting) maySetup(action authz.Action) error {
	if err := a.allow(action); err != nil && !a.teamScope().MayUseTeamAction(action) {
		return err
	}
	return nil
}

func (a Acting) setupScope(ctx context.Context, action authz.Action, setup store.SystemSetup) error {
	team, err := a.teamScope().Authorize(action, setup.OwnerTeamID)
	if err != nil || team == "" || action == authz.Read {
		return err
	}
	return authz.CheckTeamConnection(ctx, a.s.DB.SQL(), team, setup.ConnectionProfileID)
}

// SystemSetups lists the setups that are not finished, without their reviews.
// scheduleOf is the one of the answer that shows them.
func (a Acting) SystemSetups(ctx context.Context, scheduleOf ScheduleReader) ([]SetupStatus, error) {
	if err := a.maySetup(authz.Read); err != nil {
		return nil, err
	}
	all, err := store.ListUnfinishedSetups(ctx, a.s.DB.SQL())
	if err != nil {
		return nil, err
	}
	var out []SetupStatus
	for _, setup := range all {
		if a.setupScope(ctx, authz.Read, setup) != nil {
			continue
		}
		status, _, err := a.s.setupStatus(ctx, setup, scheduleOf)
		if err != nil {
			return nil, err
		}
		out = append(out, status)
	}
	return out, nil
}

// SystemSetup reads one setup, works out its steps and writes its review. It
// changes nothing.
func (a Acting) SystemSetup(ctx context.Context, id string) (SetupStatus, error) {
	setup, err := a.readSetup(ctx, authz.Read, id)
	if err != nil {
		return SetupStatus{}, err
	}
	status, now, err := a.s.setupStatus(ctx, setup, Schedules(ctx, a.s.DB.SQL()))
	if err != nil {
		return status, err
	}
	status.Review, err = a.setupReview(ctx, now)
	return status, err
}

func (a Acting) readSetup(ctx context.Context, action authz.Action, id string) (store.SystemSetup, error) {
	if err := a.maySetup(action); err != nil {
		return store.SystemSetup{}, err
	}
	setup, err := store.GetSystemSetup(ctx, a.s.DB.SQL(), id)
	if err != nil {
		return setup, err
	}
	if err := a.setupScope(ctx, action, setup); err != nil {
		if action != authz.Read && a.setupScope(ctx, authz.Read, setup) == nil {
			return store.SystemSetup{}, err
		}
		return store.SystemSetup{}, store.ErrNotFound
	}
	return setup, nil
}

// setupVersion tells one saved state of a setup from every other.
func setupVersion(setup store.SystemSetup) string {
	return digest(setup)
}

// SaveSystemSetup stores the plan of a review as a draft. With an ID it
// replaces the plan of that draft, if it still is the one that was read. It
// answers with the ID and the version to save it with the next time.
func (a Acting) SaveSystemSetup(ctx context.Context, id string, in SetupInput) (string, string, error) {
	var setup store.SystemSetup
	if err := a.maySetup(authz.Manage); err != nil {
		return "", "", err
	}
	now := a.s.Clock.Now()
	if id == "" {
		setup = store.SystemSetup{ID: store.NewID("sup"), State: store.SetupDraft, Created: now}
	} else {
		var err error
		if setup, err = a.readSetup(ctx, authz.Manage, id); err != nil {
			return "", "", err
		}
	}
	setup.AuthorID, setup.OwnerTeamID, setup.ConnectionProfileID, setup.Plan, setup.Updated = a.who.ID, in.OwnerTeamID, in.ConnectionProfileID, in.Plan, now
	setup.Problem = store.SetupProblem{}
	if err := a.setupScope(ctx, authz.Manage, setup); err != nil {
		return "", "", err
	}
	if err := a.checkSetupPlan(ctx, &setup); err != nil {
		return "", "", err
	}
	if _, err := a.s.readReplaced(ctx, &setup); err != nil {
		return "", "", err
	}
	err := a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		what := "created"
		if id != "" {
			// Read again: a start or another save since this plan was read wins.
			current, err := store.GetSystemSetup(ctx, tx, id)
			if err != nil {
				return err
			}
			if current.State != store.SetupDraft {
				return conflictf("this setup has already started")
			}
			if setupVersion(current) != in.Version {
				return errSetupChanged
			}
			if err := store.UpdateSystemSetup(ctx, tx, setup); err != nil {
				return err
			}
			what = "changed"
		} else {
			open, err := store.ListUnfinishedSetups(ctx, tx)
			if err != nil {
				return err
			}
			// Whoever starts over goes on with the same draft, so none is left behind.
			i := slices.IndexFunc(open, func(o store.SystemSetup) bool {
				return o.State == store.SetupDraft && o.AuthorID == setup.AuthorID && o.OwnerTeamID == setup.OwnerTeamID &&
					o.ConnectionProfileID == setup.ConnectionProfileID && slices.Equal(placeKeys(o.Plan), placeKeys(setup.Plan))
			})
			switch {
			case i >= 0:
				setup.ID, setup.Created, what = open[i].ID, open[i].Created, "changed"
				err = store.UpdateSystemSetup(ctx, tx, setup)
			case len(open) >= maxOpenSetups:
				err = conflictf("there are %d unfinished setups; finish or remove one first", maxOpenSetups)
			default:
				err = store.CreateSystemSetup(ctx, tx, setup)
			}
			if err != nil {
				return err
			}
		}
		// The version is the one of the stored row, whose times are coarser.
		var err error
		if setup, err = store.GetSystemSetup(ctx, tx, setup.ID); err != nil {
			return err
		}
		return a.s.auditSetup(ctx, tx, a.who.ID, setup, what)
	})
	if err != nil {
		return "", "", err
	}
	return setup.ID, setupVersion(setup), nil
}

// readReplaced reads what each place of the plan loses for good, for the review.
// With an error it says which place could not be read.
func (s *Service) readReplaced(ctx context.Context, setup *store.SystemSetup) (int, error) {
	ctx, cancel := clock.WithTimeout(ctx, setupReadTime)
	defer cancel()
	for i := range setup.Plan.Places {
		p := &setup.Plan.Places[i]
		var err error
		if p.Replaced, p.KeepsKey, err = s.Deployer.Replaced(ctx, setup.ConnectionProfileID, setup.Plan.CertificateID, adapters.Binding{Kind: p.Kind, Params: p.Params}); err != nil {
			return i, unreadPlace(err)
		}
		if p.Before, err = s.setupBefore(ctx, *setup, *p); err != nil {
			return i, err
		}
	}
	return -1, nil
}

// setupBefore is what an enrolled server reported about the certificate that an
// option of the place names.
func (s *Service) setupBefore(ctx context.Context, setup store.SystemSetup, p store.SetupPlace) (*store.SetupBefore, error) {
	conn, err := store.GetConnectionProfile(ctx, s.DB.SQL(), setup.ConnectionProfileID)
	if err != nil {
		return nil, err
	}
	kind, err := s.setupKind(conn.Adapter, p.Kind, p.Params)
	if err != nil {
		return nil, err
	}
	for _, o := range kind.Options {
		if !o.Certificate || p.Params[o.Name] == "" {
			continue
		}
		host, err := s.setupHost(ctx, conn.ID)
		if err != nil || host.ID == "" {
			return nil, err
		}
		before, err := workerchan.ReplacedInUse(ctx, s.DB.SQL(), host.ID, p.Kind, p.Params[o.Name])
		switch {
		case errors.Is(err, workerchan.ErrNoPlan):
			return nil, refusal(conflictf, causes.SetupServicesUnread, map[string]any{"computer": host.Label()})
		case errors.Is(err, workerchan.ErrNotUsed) && p.BindingID != "":
			return nil, nil // VERNIMP replaced it already
		case errors.Is(err, workerchan.ErrNotUsed):
			return nil, refusal(conflictf, causes.SetupCertificateUnused, map[string]any{"computer": host.Label()})
		}
		return before, err
	}
	return nil, nil
}

func (s *Service) auditSetup(ctx context.Context, tx *sql.Tx, actor string, setup store.SystemSetup, what string) error {
	names := setup.Plan.Names
	if id := setupCertificateID(setup); id != "" {
		cert, err := store.GetCertificate(ctx, tx, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		names = cert.Names
	}
	detail := map[string]any{"connection": setup.ConnectionProfileID, "names": names, "places": placeKeys(setup.Plan)}
	if lost := setupReplaced(setup.Plan); len(lost) != 0 {
		detail["replaced"] = lost
	}
	if id := setupCertificateID(setup); id != "" {
		detail["certificate"] = id
	}
	if setup.OwnerTeamID != "" {
		detail["ownerTeamId"] = setup.OwnerTeamID
	}
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "system_setup." + what, ObjectType: "system_setup", ObjectID: setup.ID, Detail: detail})
}

// placeKeys names the places of a plan in its order.
func placeKeys(plan store.SetupPlan) []string {
	keys := make([]string, len(plan.Places))
	for i, p := range plan.Places {
		keys[i] = (adapters.Binding{Kind: p.Kind, Params: p.Params}).Key()
	}
	return keys
}

// setupCertificateID is the certificate a setup made or was told to use.
func setupCertificateID(setup store.SystemSetup) string {
	return cmp.Or(setup.CertificateID, setup.Plan.CertificateID)
}

// checkSetupPlan refuses a plan that no action could carry out and drops what
// only the server may say.
func (a Acting) checkSetupPlan(ctx context.Context, setup *store.SystemSetup) error {
	s, p := a.s, &setup.Plan
	conn, err := store.GetConnectionProfile(ctx, s.DB.SQL(), setup.ConnectionProfileID)
	if errors.Is(err, store.ErrNotFound) {
		return invalid("unknown connection profile")
	}
	if err != nil {
		return err
	}
	if len(p.Places) == 0 || len(p.Places) > maxSetupPlaces {
		return invalid("choose between 1 and %d places", maxSetupPlaces)
	}
	seen := map[string]bool{}
	for i := range p.Places {
		place := &p.Places[i]
		// ConsumerID stays as a wish: which consumer of the connection takes the place.
		place.BindingID, place.Replaced, place.KeepsKey, place.Before, place.Window = "", nil, "", nil, ""
		if place.Params == nil {
			place.Params = map[string]string{}
		}
		if _, err := s.setupKind(conn.Adapter, place.Kind, place.Params); err != nil {
			return err
		}
		if len(place.Params) > 16 || len(place.Endpoints) > 8 {
			return invalid("the description of a place is too long")
		}
		key := (adapters.Binding{Kind: place.Kind, Params: place.Params}).Key()
		if seen[key] {
			return invalid("name each place once")
		}
		seen[key] = true
	}
	if p.CertificateID != "" {
		// The names stay for the review: it says which of them are not covered.
		p.CAProfileID, p.DNSProfileIDs, p.KeyOn = "", nil, ""
		p.Names = slices.DeleteFunc(p.Names[:min(len(p.Names), 100)], func(n string) bool { _, err := certificateNames([]string{n}); return err != nil })
		_, err := s.setupCertificate(ctx, *setup)
		return err
	}
	if p.KeyOn != "" && p.KeyOn != store.KeyOnComputer {
		return invalid("keyOn is computer or empty")
	}
	if p.Names, err = certificateNames(p.Names); err != nil {
		return err
	}
	if p.CAProfileID == "" {
		return invalid("choose a certificate authority")
	}
	team, err := a.teamScope().Authorize(authz.Manage, setup.OwnerTeamID)
	if err != nil {
		return err
	}
	cas, dns, err := s.setupProfiles(ctx, team)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(cas, func(ca store.CAProfile) bool { return ca.ID == p.CAProfileID }) {
		return invalid(setupCAUnavailable)
	}
	for _, id := range p.DNSProfileIDs {
		if !slices.ContainsFunc(dns, func(d store.DNSProfile) bool { return d.ID == id }) {
			return invalid(setupDNSUnavailable)
		}
	}
	return nil
}

// errCertificateUnavailable is one answer for a certificate that does not exist
// and for one of another owner.
var errCertificateUnavailable = conflictf("this certificate is unavailable")

// setupCertificate reads the certificate of a setup if the setup may use it. The
// owner of the setup decides, not the person who looks at it.
func (s *Service) setupCertificate(ctx context.Context, setup store.SystemSetup) (store.Certificate, error) {
	cert, err := store.GetCertificate(ctx, s.DB.SQL(), setupCertificateID(setup))
	if errors.Is(err, store.ErrNotFound) || err == nil && (cert.Deleted || cert.Archived || setup.OwnerTeamID != "" && cert.OwnerTeamID != setup.OwnerTeamID) {
		return store.Certificate{}, errCertificateUnavailable
	}
	return cert, err
}

// RemoveSystemSetup forgets the plan. What was created stays.
func (a Acting) RemoveSystemSetup(ctx context.Context, id string) error {
	setup, err := a.readSetup(ctx, authz.Manage, id)
	if err != nil {
		return err
	}
	return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := a.s.Audit.CloseRemovedObject(ctx, tx, "system_setup", id, ""); err != nil {
			return err
		}
		if err := store.DeleteSystemSetup(ctx, tx, id); err != nil {
			return err
		}
		return a.s.auditSetup(ctx, tx, a.who.ID, setup, "removed")
	})
}

// errSetupChanged refuses a confirmation of something else than what is true now.
var errSetupChanged = refusal(conflictf, causes.SetupChanged, nil)

// ContinueSystemSetup starts a draft, or goes on with an open setup, as far as
// the rights of the caller and the approvals reach. It never waits for one.
// revision is the review the caller saw; anything else is refused.
func (a Acting) ContinueSystemSetup(ctx context.Context, id, revision string) (SetupStatus, error) {
	setup, err := a.readSetup(ctx, authz.Manage, id)
	if err != nil {
		return SetupStatus{}, err
	}
	unlock, err := a.s.lockSetups(ctx, setup.ConnectionProfileID)
	if err != nil {
		return SetupStatus{}, err
	}
	defer unlock()
	if setup, err = a.readSetup(ctx, authz.Manage, id); err != nil {
		return SetupStatus{}, err
	}
	status, now, err := a.s.setupStatus(ctx, setup, Schedules(ctx, a.s.DB.SQL()))
	if err == nil {
		status.Review, err = a.setupReview(ctx, now)
	}
	if err != nil {
		return status, err
	}
	if !sameFacts(status.Review.Revision, revision) {
		return SetupStatus{}, errSetupChanged
	}
	if err := a.s.checkRestore(ctx); err != nil {
		return SetupStatus{}, err
	}
	was := setup
	save := func(next store.SystemSetup, then func(*sql.Tx) error) error {
		return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
			// Another window may have changed the draft since it was read.
			if current, err := store.GetSystemSetup(ctx, tx, id); err != nil {
				return err
			} else if store.JSONString(current) != store.JSONString(was) {
				return errSetupChanged
			}
			if err := store.UpdateSystemSetup(ctx, tx, next); err != nil {
				return err
			}
			return then(tx)
		})
	}
	if setup.State == store.SetupDraft && len(status.Review.Problems) == 0 {
		// The places are read once more before anything is made or ordered.
		fresh := now.setup
		fresh.Plan.Places = slices.Clone(fresh.Plan.Places)
		if _, err := a.s.readReplaced(ctx, &fresh); err != nil {
			return SetupStatus{}, err
		}
		if store.JSONString(fresh.Plan) != store.JSONString(now.setup.Plan) {
			if err := save(fresh, func(*sql.Tx) error { return nil }); err != nil {
				return SetupStatus{}, err
			}
			return SetupStatus{}, errSetupChanged // the review shows what is there now
		}
	}
	// The pairing compares it again, perhaps much later: it can wait for an approval.
	for i, p := range now.places {
		now.setup.Plan.Places[i].Window = cmp.Or(p.window, FollowSystem)
	}
	switch {
	case setup.State == store.SetupFinished || len(status.Review.Problems) != 0:
		return status, nil // nothing is made for a plan that cannot be carried out in full
	case setup.State == store.SetupDraft || setup.AuthorID != a.who.ID || now.unconfirmed():
		// From here on the scheduler acts with the rights of this person.
		what := "taken_over"
		if setup.State == store.SetupDraft {
			what = "started"
		} else if now.unconfirmed() {
			what = "confirmed"
		}
		setup.Plan, setup.State, setup.AuthorID, setup.Updated = now.setup.Plan, store.SetupOpen, a.who.ID, a.s.Clock.Now()
		err := save(setup, func(tx *sql.Tx) error {
			if err := now.confirm(ctx, tx, a.who.ID); err != nil {
				return err
			}
			return a.s.auditSetup(ctx, tx, a.who.ID, setup, what)
		})
		if err != nil {
			return SetupStatus{}, err
		}
	case !slices.EqualFunc(now.setup.Plan.Places, setup.Plan.Places, func(a, b store.SetupPlace) bool { return a.Window == b.Window }):
		setup.Plan = now.setup.Plan
		if err := save(setup, func(*sql.Tx) error { return nil }); err != nil {
			return SetupStatus{}, err
		}
	}
	if err := a.advanceSetup(ctx, setup); err != nil {
		return SetupStatus{}, err
	}
	return a.SystemSetup(ctx, id)
}

// lockSetups lets one caller at a time work on the setups of a connection, so
// that two reviews of the same place cannot both start.
func (s *Service) lockSetups(ctx context.Context, connection string) (func(), error) {
	mine := make(chan struct{})
	for {
		held, busy := s.setupLocks.LoadOrStore(connection, mine)
		if !busy {
			return func() { s.setupLocks.Delete(connection); close(mine) }, nil
		}
		select {
		case <-held.(chan struct{}):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// advanceSetup carries out every step that can be done now. A refusal is saved
// with the setup, so that it is still there after the browser was closed.
func (a Acting) advanceSetup(ctx context.Context, setup store.SystemSetup) error {
	ctx = ownerView(ctx, setup.OwnerTeamID)
	for range 4*maxSetupPlaces + 8 { // more than the steps of the largest plan
		setup.Problem = store.SetupProblem{} // it is tried again
		now, err := a.s.setupNow(ctx, setup)
		if err != nil {
			return err
		}
		if now.waits() {
			return a.s.settleSetup(ctx, a.who.ID, now)
		}
		setup = now.setup
		if err := a.runSetupStep(ctx, now); err != nil {
			if !refusedStep(err) {
				return err
			}
			setup.Problem = setupProblem(now.todo[0].step, now.todo[0].place, err)
			return a.s.saveSetup(ctx, setup)
		}
		if setup, err = store.GetSystemSetup(ctx, a.s.DB.SQL(), setup.ID); err != nil {
			return err
		}
	}
	return fmt.Errorf("system setup %s does not come to an end", setup.ID)
}

func setupProblem(step string, place int, err error) store.SetupProblem {
	why := causes.Of(err)
	if errors.Is(err, authz.ErrRole) {
		why = causes.Cause{Code: causes.SetupNotAllowed}
	}
	return store.SetupProblem{Step: step, Place: place, Message: refusalText(err), Code: why.Code, Evidence: why.Evidence}
}

// refusedStep tells a refusal, which a person can act on, from a failure of the
// server itself.
func refusedStep(err error) bool {
	for _, refusal := range []error{ErrInvalid, ErrConflict, authz.ErrRole, authz.ErrEnvironment, approval.ErrRequired, approval.ErrInvalid, store.ErrNotFound, store.ErrConflict,
		workerchan.ErrUnavailable, workerchan.ErrConflict} {
		if errors.Is(err, refusal) {
			return true
		}
	}
	return false
}

func (s *Service) saveSetup(ctx context.Context, setup store.SystemSetup) error {
	setup.Updated = s.Clock.Now()
	return store.UpdateSystemSetup(ctx, s.DB.SQL(), setup)
}

// settleSetup saves what is known when no step can be done now: the pairings
// found, a problem that is over, and the end.
func (s *Service) settleSetup(ctx context.Context, actor string, now *setupNow) error {
	setup := now.setup
	if !now.stopped() {
		setup.Problem = store.SetupProblem{}
	}
	if !now.finished() {
		stored, err := store.GetSystemSetup(ctx, s.DB.SQL(), setup.ID)
		if err != nil || store.JSONString(stored) == store.JSONString(setup) {
			return err
		}
		return s.saveSetup(ctx, setup)
	}
	setup.State, setup.Updated = store.SetupFinished, s.Clock.Now()
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.UpdateSystemSetup(ctx, tx, setup); err != nil {
			return err
		}
		return s.auditSetup(ctx, tx, actor, setup, "finished")
	})
}

func (a Acting) runSetupStep(ctx context.Context, now *setupNow) error {
	setup, next := now.setup, now.todo[0]
	switch next.step {
	case SetupStepHost:
		_, err := a.SetWorkerHostMode(ctx, now.host.ID, workerchan.ModeDeliver)
		return err
	case SetupStepCertificate:
		_, err := a.CreateCertificate(ctx, now.newCertificate())
		return err
	case SetupStepPlace:
		return a.pairSetupPlace(ctx, now, next.place)
	case SetupStepIssue:
		_, _, err := a.Issue(ctx, setupCertificateID(setup))
		return err
	case SetupStepDelivery:
		_, err := a.Retry(ctx, now.places[next.place].delivery.JobID)
		return err
	}
	return fmt.Errorf("unknown setup step %q", next.step)
}

func namesOf[T any](all []T, name func(T) string) []string {
	out := make([]string, len(all))
	for i, v := range all {
		out[i] = name(v)
	}
	return out
}

// freeName is the wanted name in the form names have here, or the first numbered
// one that is not taken. Creation still refuses a name somebody took in between.
func freeName(want string, used []string) string {
	// German letters are written out, as in a host name.
	want = strings.NewReplacer("ä", "ae", "ö", "oe", "ü", "ue", "Ä", "Ae", "Ö", "Oe", "Ü", "Ue", "ß", "ss").Replace(want)
	want = strings.Trim(notInName.ReplaceAllString(want, " "), " ._-")
	if want == "" {
		want = "System"
	}
	name := truncate(want, 64)
	for i := 2; slices.ContainsFunc(used, func(u string) bool { return strings.EqualFold(u, name) }); i++ {
		name = fmt.Sprintf("%s %d", truncate(want, 58), i)
	}
	return name
}

var notInName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func (s *Service) consumerNames(ctx context.Context) ([]string, error) {
	all, err := store.ListConsumers(ctx, s.DB.SQL())
	return namesOf(all, func(c store.Consumer) string { return c.Name }), err
}

func (s *Service) certificateRecordNames(ctx context.Context) ([]string, error) {
	all, err := store.ListRecordedCertificates(ctx, s.DB.SQL())
	return namesOf(all, func(c store.Certificate) string { return c.Name }), err
}

// pairSetupPlace pairs one place through CreateBinding, on a consumer of the
// connection that may take it. An existing one is used so that a repeated setup
// does not list the same system twice. With a new one the approval comes next.
func (a Acting) pairSetupPlace(ctx context.Context, now *setupNow, i int) error {
	setup, p := now.setup, now.places[i]
	if p.consumer == "" {
		want := now.conn.Name
		if p.kind.OwnConsumer {
			short, _, _ := strings.Cut(p.kind.Description, " (")
			want += " " + short
			for _, name := range p.kind.Params {
				want += " " + setup.Plan.Places[i].Params[name]
			}
		}
		used, err := a.s.consumerNames(ctx)
		if err != nil {
			return err
		}
		_, err = a.CreateConsumer(ctx, ConsumerInput{Name: freeName(want, used), Adapter: now.conn.Adapter, ConnectionProfileID: now.conn.ID, OwnerTeamID: setup.OwnerTeamID})
		return err
	}
	place := &setup.Plan.Places[i]
	b, err := a.CreateBinding(ctx, BindingInput{FirstDelivery: store.FirstDeliveryAutomatic, ConsumerID: p.consumer, CertificateID: now.cert.ID,
		Kind: place.Kind, Params: place.Params, Endpoints: p.want.Endpoints, Names: setup.Plan.Names, Replaced: place.Replaced, Window: cmp.Or(place.Window, FollowSystem)})
	if err != nil {
		return err
	}
	place.BindingID, place.ConsumerID = b.ID, p.consumer
	return a.s.saveSetup(ctx, setup)
}

func setupCertificateName(p store.SetupPlan) string {
	if len(p.Names) == 0 {
		return ""
	}
	return strings.TrimPrefix(p.Names[0], "*.")
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return strings.TrimSpace(string(r[:n]))
	}
	return s
}

func (s *Service) setupKind(adapterType, kind string, params map[string]string) (adapters.BindingKind, error) {
	adapter, err := s.Adapters.Get(adapterType)
	if err != nil {
		return adapters.BindingKind{}, invalid("%v", err)
	}
	k, ok := adapter.Manifest().KindAt(kind, params)
	if !ok {
		return k, invalid("unknown binding kind %q", kind)
	}
	return k, nil
}

// reusableConsumer is an existing consumer of the connection that can take the
// place, or none. Kinds that need a consumer of their own get an empty one.
func (s *Service) reusableConsumer(ctx context.Context, setup store.SystemSetup, kind adapters.BindingKind, wish string) (store.Consumer, error) {
	var none store.Consumer
	db := s.DB.SQL()
	all, err := store.ListConsumers(ctx, db)
	if err != nil {
		return none, err
	}
	if i := slices.IndexFunc(all, func(c store.Consumer) bool { return c.ID == wish }); i > 0 {
		all[0], all[i] = all[i], all[0]
	}
	for _, c := range all {
		if c.ConnectionProfileID != setup.ConnectionProfileID || c.Paused || c.Removed || c.OwnerTeamID != setup.OwnerTeamID {
			continue
		}
		bindings, err := store.ListConsumerBindings(ctx, db, c.ID)
		if err != nil {
			return none, err
		}
		if kind.OwnConsumer && len(bindings) != 0 {
			continue
		}
		if slices.ContainsFunc(bindings, func(b store.Binding) bool {
			other, err := s.setupKind(c.Adapter, b.Kind, b.Params)
			return err != nil || other.OwnConsumer
		}) {
			continue
		}
		return c, nil
	}
	return none, nil
}

// setupHost is the enrolled host behind a connection. Devices have none.
func (s *Service) setupHost(ctx context.Context, connectionID string) (workerchan.Host, error) {
	return agentOf(ctx, s.DB.SQL(), connectionID)
}

// agentOf is the computer behind a connection, or none for any other system.
func agentOf(ctx context.Context, q store.Querier, connectionID string) (workerchan.Host, error) {
	var id string
	err := q.QueryRowContext(ctx, `SELECT id FROM worker_hosts WHERE connection_id=? AND deleted_ms IS NULL`, connectionID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return workerchan.Host{}, nil
	}
	if err != nil {
		return workerchan.Host{}, err
	}
	return workerchan.GetHost(ctx, q, id)
}

// standingCovers says whether a standing approval allows renewal and delivery
// of the certificate to all these pairings.
func (s *Service) standingCovers(ctx context.Context, certificateID string, bindings []string) (bool, error) {
	grants, err := s.Approvals.StandingFor(ctx, s.DB.SQL(), certificateID)
	if err != nil {
		return false, err
	}
	now := s.Clock.Now()
	return slices.ContainsFunc(grants, func(g approval.Approval) bool {
		return g.Status(now) == approval.StateActive && slices.Contains(g.Actions, approval.ActionRenew) && slices.Contains(g.Actions, approval.ActionDeliver) &&
			!slices.ContainsFunc(bindings, func(id string) bool { return !slices.Contains(g.BindingIDs, id) })
	}), nil
}

// scheduleSystemSetups goes on with open setups, so that one that waited for
// another person's approval needs no open browser. It acts as the author with
// the rights the author has now. A refused step waits for a person.
func (s *Service) scheduleSystemSetups(ctx context.Context) error {
	all, err := store.ListUnfinishedSetups(ctx, s.DB.SQL())
	if err != nil {
		return err
	}
	var errs []error
	for _, setup := range all {
		if setup.State == store.SetupOpen {
			errs = append(errs, s.scheduleSystemSetup(audit.ByScheduler(ctx), setup))
		}
	}
	return errors.Join(append(errs, s.alertWaitingSetups(ctx))...)
}

func (s *Service) scheduleSystemSetup(ctx context.Context, setup store.SystemSetup) error {
	unlock, err := s.lockSetups(ctx, setup.ConnectionProfileID)
	if err != nil {
		return err
	}
	defer unlock()
	// A person may have finished, stopped or removed it while this waited.
	if setup, err = store.GetSystemSetup(ctx, s.DB.SQL(), setup.ID); errors.Is(err, store.ErrNotFound) || err == nil && setup.State != store.SetupOpen {
		return nil
	} else if err != nil {
		return err
	}
	now, err := s.setupNow(ctx, setup)
	if err != nil {
		return err
	}
	if now.waits() || now.stopped() {
		return s.settleSetup(ctx, setup.AuthorID, now) // needs nobody's rights
	}
	author, err := s.setupAuthor(ctx, setup.AuthorID)
	if err == nil {
		err = author.setupScope(ctx, authz.Manage, setup)
	}
	if errors.Is(err, authz.ErrRole) || errors.Is(err, store.ErrNotFound) {
		setup.Problem = setupProblem(now.todo[0].step, now.todo[0].place, authz.ErrRole)
		return s.saveSetup(ctx, setup)
	}
	if err != nil {
		return err
	}
	return author.advanceSetup(ctx, setup)
}

func (s *Service) setupAuthor(ctx context.Context, id string) (Acting, error) {
	u, err := store.GetUser(ctx, s.DB.SQL(), id)
	if err != nil {
		return Acting{}, err
	}
	if u.Disabled {
		return Acting{}, authz.ErrRole
	}
	grants, err := store.TeamGrants(ctx, s.DB.SQL(), u)
	return s.As(Actor{ID: u.ID, Role: authz.Role(u.Role), Teams: grants}), err
}
