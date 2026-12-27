package scep

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base32"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A device identity profile has a mark: random text that only its own Intune
// profile puts before the device ID. Without a list of device IDs a request is
// also only accepted while the SCEP profiles that Microsoft Graph shows prove
// that no other one can ask for a name with the mark. deviceProof is what the
// readings showed, and verdict decides from it.

const (
	proofLife = 5 * time.Minute // how long a reading counts for a certificate
	// proofGap is the time without a reading after which it counts as an outage.
	// A profile that is new then may have been another one in between.
	proofGap = 30 * time.Minute
	// proofRetry keeps many devices from asking Graph again and again while a
	// reading does not help.
	proofRetry = time.Minute
	// proofWait is how long a request waits for a reading. The background has
	// longer, and asks before the last reading is too old.
	proofWait = 15 * time.Second

	proofCondition = "scep_device_proof"
)

// What stands between a profile without a list and its first certificate. on is
// only shown. The findings, from proofOpen on, can end a mark.
const (
	proofOn       = "on"
	proofUnread   = "unread"
	proofRefused  = "refused" // Graph answered 403
	proofFailed   = "failed"
	proofMissing  = "missing"  // no Intune profile has the mark
	proofAssign   = "assign"   // it is assigned to nobody
	proofConfirm  = "confirm"  // it is assigned to others than before
	proofNewMark  = "new_mark" // the mark is lost and nothing else is in the way
	proofOpen     = "open"
	proofFormat   = "format"  // a profile has the mark in another format
	proofCopy     = "copy"    // two profiles have the mark
	proofChanged  = "changed" // the pinned profile is another one than before
	lostEarly     = "early"   // assigned before the first reading
	lostGap       = "gap"
	lostRestored  = "restored" // set by internal/store after a restore
	markLength    = 26
	markSeparator = "-"
)

type deviceProof struct {
	mark                  string
	covered, exposed, gap bool
	pinned                *pinnedProfile
	// asking says that the assignments of the pinned profile were seen to
	// change, and assigned is what they were last. It stays until somebody
	// accepts them, also when the change is taken back.
	asking        bool
	assigned      string
	others        map[string]string // the revision of each other profile
	read, tried   int64
	problem       string
	about, detail string // the Intune profile, and what is wrong with it
	lost          string
	// open is stored before Graph is asked, and ends with the answer.
	// interrupted says that a reading never came to its answer.
	open, interrupted bool
}

// pinnedProfile is the one Intune profile whose devices may enroll.
type pinnedProfile struct {
	Tenant      string `json:"tenant"`
	Client      string `json:"client"`
	ID          string `json:"id"`
	Revision    string `json:"revision"`
	Assignments string `json:"assignments"`
}

type deviceReading struct {
	intune.Reading
	started  int64
	app      Intune
	complete bool
	problem  string // why it is not complete: proofRefused or proofFailed
	detail   string
}

func newMark() (string, error) {
	raw := make([]byte, 17)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base32.StdEncoding.EncodeToString(raw)[:markLength], nil
}

func revision(f intune.CertificateProfile) string { return f.Version + " " + f.Modified }

// take adds what a reading showed. A finding counts from every reading, also
// from one with a gap, an older one or that of another profile in the tenant.
// Only a complete one of the profile itself that is not older settles anything.
func (d *deviceProof) take(r deviceReading, itself bool) {
	older := r.started < d.tried
	if itself {
		d.tried = max(d.tried, r.started)
	}
	var own []intune.CertificateProfile
	var found, about, detail string
	find := func(code, name, text string) {
		if found == "" {
			found, about, detail = code, shown(name, 256), text
		}
	}
	others, exposed, seen := map[string]string{}, d.exposed, map[string]string{}
	for _, f := range r.Profiles {
		if before, twice := seen[f.ID]; twice && f.ID != "" && before == revision(f)+f.Custom {
			continue // the list moved between two pages
		}
		seen[f.ID] = revision(f) + f.Custom
		holds, exact := strings.Contains(strings.ToUpper(f.Custom), d.mark), f.CommonNameAlone(d.mark+markSeparator+intuneDevice)
		if holds {
			assigned, known := r.Assignments[f.ID]
			exposed = exposed || assigned != "" || !known
		}
		if d.pinned != nil && f.ID == d.pinned.ID && (!exact || revision(f) != d.pinned.Revision) {
			find(proofChanged, f.Name, "")
		}
		if exact {
			own = append(own, f)
			continue
		}
		others[f.ID] = revision(f)
		v := intune.Classify(f.Type, f.Store, f.Format, f.Custom)
		switch {
		case holds:
			find(proofFormat, f.Name, "")
		case v.KeepsOut(d.mark):
		default:
			find(proofOpen, f.Name, strings.TrimSpace(v.Reason+" "+v.Remedy))
		}
	}
	switch {
	case len(own) > 1:
		find(proofCopy, own[1].Name, "")
	case d.pinned == nil:
	case itself && !d.proves(&r.app),
		len(own) == 1 && own[0].ID != d.pinned.ID, len(own) == 0 && r.complete && !older:
		find(proofChanged, "", "")
	}
	if found != "" {
		d.exposed = exposed
		d.end(found)
		d.about, d.detail = about, detail
		return
	}
	if older {
		return
	}
	d.exposed = exposed
	if d.pinned != nil && len(own) == 1 {
		if now, known := r.Assignments[own[0].ID]; known && (d.asking || now != d.pinned.Assignments) {
			d.asking, d.assigned = true, now
		}
	}
	if !itself {
		if len(own) == 1 && d.asking && (d.problem == "" || d.problem == proofAssign || d.problem == proofConfirm) {
			d.problem, d.about = d.asks(), shown(own[0].Name, 256)
		}
		return
	}
	if !r.complete {
		d.problem, d.about, d.detail, d.gap = r.problem, "", r.detail, true
		return
	}
	if d.covered && (d.gap || r.started-d.read > proofGap.Milliseconds()) && changedOthers(d.others, others) {
		if d.covered = false; exposed && d.lost == "" {
			d.lost = lostGap
		}
	}
	// A mark that a device could know before the first clean reading proves nothing.
	if !d.covered && exposed && d.lost == "" {
		d.lost = lostEarly
	}
	d.covered = d.covered || !exposed
	d.others, d.read, d.gap, d.problem, d.about, d.detail = others, r.started, false, "", "", ""
	switch {
	case len(own) == 0:
		d.problem = proofMissing
	case own[0].ID == "" || own[0].Version == "" || own[0].Modified == "":
		d.problem, d.detail, d.gap = proofFailed, "Microsoft Graph did not say which version of the Intune profile it has, so VERNIMP cannot tell whether it changes.", true
	case d.pinned == nil && !intune.Assigned(r.Assignments[own[0].ID]):
		d.problem, d.about = proofAssign, shown(own[0].Name, 256)
	case d.lost != "":
	case d.pinned == nil:
		d.pinned = &pinnedProfile{Tenant: r.app.TenantID, Client: r.app.ClientID, ID: own[0].ID, Revision: revision(own[0]), Assignments: r.Assignments[own[0].ID]}
	case d.asking:
		d.problem, d.about = d.asks(), shown(own[0].Name, 256)
	}
}

// end stops the issuing because of a finding. A mark that a device can know is
// lost with it.
func (d *deviceProof) end(finding string) {
	if d.problem, d.about, d.detail, d.covered = finding, "", "", false; d.exposed && d.lost == "" {
		d.lost = finding
	}
}

// asks is what the assignments wait for: a group, or somebody who accepts them.
func (d *deviceProof) asks() string {
	if !intune.Assigned(d.assigned) {
		return proofAssign
	}
	return proofConfirm
}

// revision names the assignments, with their filters, that somebody can accept.
func (d *deviceProof) revision() string {
	if d.pinned == nil || !d.asking {
		return ""
	}
	return digestOf([]byte(d.pinned.ID + "\n" + d.assigned))
}

// proves says whether the proof was made through this app registration.
func (d *deviceProof) proves(app *Intune) bool {
	return app != nil && d.pinned != nil && *app == Intune{TenantID: d.pinned.Tenant, ClientID: d.pinned.Client}
}

// changedOthers says whether a profile is new or has another revision. One that
// was deleted can open nothing.
func changedOthers(before, now map[string]string) bool {
	for id, revision := range now {
		if was, ok := before[id]; !ok || was != revision {
			return true
		}
	}
	return false
}

// verdict decides whether a request with the mark may get its certificate now.
// refusal says why not, and is empty only together with proofOn. state is the
// one thing to do next. The page shows what issuing uses, because both come
// from here.
func (d *deviceProof) verdict(app *Intune, now time.Time) (state, refusal string) {
	switch {
	case d == nil:
		return proofUnread, "unproven"
	case d.lost != "":
		if slices.Contains([]string{proofOpen, proofFormat, proofCopy, proofRefused, proofFailed}, d.problem) {
			return d.problem, "lost"
		}
		return proofNewMark, "lost"
	case d.problem != "":
		return d.problem, "unproven"
	case d.interrupted || !d.covered || !d.proves(app):
		return proofUnread, "unproven"
	case now.Before(store.T(d.read)) || now.Sub(store.T(d.read)) > proofLife:
		return proofUnread, "stale"
	}
	return proofOn, ""
}

func (d *deviceProof) refuses(app *Intune, now time.Time) string {
	_, refusal := d.verdict(app, now)
	return refusal
}

func (d *deviceProof) state(app *Intune, now time.Time) string {
	state, _ := d.verdict(app, now)
	return state
}

// DeviceEnrollment says whether devices without a list of IDs can enroll, and
// what is missing if not.
type DeviceEnrollment struct {
	State string `json:"state"`
	// MarkLost says that a new mark is needed, once State is settled.
	MarkLost bool `json:"markLost"`
	// Cause says why the mark was lost.
	Cause string `json:"cause,omitempty"`
	// The next four are only for people who may change the profile. Assignments
	// are what the state confirm is about, and AssignmentsRevision names them.
	IntuneProfile       string              `json:"intuneProfile,omitempty"`
	Detail              string              `json:"detail,omitempty"`
	AssignmentsRevision string              `json:"assignmentsRevision,omitempty"`
	Assignments         []intune.Assignment `json:"assignments,omitempty"`
	ReadAt              *time.Time          `json:"readAt,omitempty"`
}

// proof loads the mark of a device identity profile and what is known about it.
func (s *Server) proof(ctx context.Context, q store.Querier, p *Profile) error {
	if !p.deviceIdentity() {
		return nil
	}
	d := &deviceProof{}
	var pinned, others string
	under := s.readingNow(p.Intune)
	err := q.QueryRowContext(ctx, `SELECT mark,covered,exposed,gap,pinned,asking,assigned,others,reading,read_ms,tried_ms,problem,about,detail,lost FROM scep_device_proofs WHERE profile_id=?`, p.ID).
		Scan(&d.mark, &d.covered, &d.exposed, &d.gap, &pinned, &d.asking, &d.assigned, &others, &d.open, &d.read, &d.tried, &d.problem, &d.about, &d.detail, &d.lost)
	if errors.Is(err, sql.ErrNoRows) { // it accepts nothing until it gets a mark
		d.lost = lostEarly
	} else if err := errors.Join(err, json.Unmarshal([]byte(pinned), &d.pinned), json.Unmarshal([]byte(others), &d.others)); err != nil {
		return err
	}
	// A reading of this server can start or end while the row is read.
	d.interrupted = d.open && !under && !s.readingNow(p.Intune)
	p.proven = d
	if !p.WithoutList || p.Intune == nil {
		return nil
	}
	e := &DeviceEnrollment{State: d.state(p.Intune, s.now()), MarkLost: d.lost != "", Cause: d.lost, IntuneProfile: d.about, Detail: d.detail}
	if e.State == proofConfirm {
		e.AssignmentsRevision, e.Assignments = d.revision(), intune.Targets(d.assigned)
	}
	if d.read != 0 {
		at := store.T(d.read)
		e.ReadAt = &at
	}
	if p.DeviceEnrollment = e; e.State != proofOn && p.Status == "active" {
		p.Status = "proof_needed"
	}
	return nil
}

func saveProof(ctx context.Context, tx *sql.Tx, profile string, d *deviceProof) error {
	if d.others == nil {
		d.others = map[string]string{}
	}
	_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO scep_device_proofs(profile_id,mark,covered,exposed,gap,pinned,asking,assigned,others,reading,read_ms,tried_ms,problem,about,detail,lost) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		profile, d.mark, d.covered, d.exposed, d.gap, store.JSONString(d.pinned), d.asking, d.assigned, store.JSONString(d.others), d.open, d.read, d.tried, d.problem, d.about, d.detail, d.lost)
	return err
}

// freshMark gives a profile a mark that nobody knows yet. The one before it is
// kept nowhere, so it never comes back.
func freshMark(ctx context.Context, tx *sql.Tx, profile string) (*deviceProof, error) {
	mark, err := newMark()
	if err != nil {
		return nil, err
	}
	d := &deviceProof{mark: mark, problem: proofUnread}
	return d, saveProof(ctx, tx, profile, d)
}

// readDevices asks Graph for the SCEP profiles and for the assignments of those
// with one of the marks. The time it counts from is before the first question.
func (s *Server) readDevices(ctx context.Context, p Profile, marks map[string]string, limit time.Duration) (deviceReading, error) {
	ctx, cancel := clock.WithTimeout(ctx, limit)
	defer cancel()
	r := deviceReading{started: store.Ms(s.now()), app: *p.Intune}
	err := s.askIntune(ctx, p, func(ctx context.Context, app intune.App) (err error) {
		r.Reading, err = s.opts.Intune.ReadProfiles(ctx, app, func(f intune.CertificateProfile) bool {
			text := strings.ToUpper(f.Custom)
			for _, mark := range marks {
				if strings.Contains(text, mark) {
					return true
				}
			}
			return false
		})
		return err
	})
	var down *intune.Unavailable
	switch {
	case err == nil:
		r.complete = true
	case !errors.As(err, &down):
		return r, err
	default:
		r.problem, r.detail = proofFailed, profilesText(down)
		if down.Step == intune.StepProfiles && down.Status == http.StatusForbidden {
			r.problem = proofRefused
		}
	}
	return r, nil
}

// tenantReading is the one place for readings of an Entra tenant. active says
// that this server waits for an answer now.
type tenantReading struct {
	turn   chan struct{}
	active atomic.Bool
}

func (s *Server) tenantReading(tenant string) *tenantReading {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readings[tenant] == nil {
		s.readings[tenant] = &tenantReading{turn: make(chan struct{}, 1)}
	}
	return s.readings[tenant]
}

func (s *Server) readingNow(app *Intune) bool {
	return app != nil && s.tenantReading(app.TenantID).active.Load()
}

// oneReading lets one reading at a time ask an Entra tenant.
func (s *Server) oneReading(ctx context.Context, tenant string, do func() error) error {
	turn := s.tenantReading(tenant).turn
	select {
	case turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-turn }()
	return do()
}

// readTenant reads the Intune profiles through p and stores what they prove. The
// caller has the turn of the tenant. Nobody who hangs up can end the reading or
// lose what it finds. Its intent is stored first, so that a server that ends in
// between leaves no proof behind that counts.
func (s *Server) readTenant(ctx context.Context, actor string, p Profile, limit time.Duration) (deviceReading, error) {
	active := &s.tenantReading(p.Intune.TenantID).active
	defer active.Store(false)
	marks := map[string]string{} // by profile
	if err := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		others, err := s.sameEntra(ctx, tx, p.Intune.TenantID)
		if err != nil {
			return err
		}
		for _, o := range others {
			d := o.proven
			if marks[o.ID] = d.mark; d.open { // the reading before this one never ended
				if d.gap = true; d.problem == "" {
					d.problem = proofUnread
				}
			}
			d.open = true
			if err := saveProof(ctx, tx, o.ID, d); err != nil {
				return err
			}
		}
		active.Store(true) // last, while no other transaction can sign
		return nil
	}); err != nil {
		return deviceReading{}, err
	}
	ctx = context.WithoutCancel(ctx)
	r, err := s.readDevices(ctx, p, marks, limit)
	if err != nil {
		return r, err
	}
	return r, s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		others, err := s.sameEntra(ctx, tx, r.app.TenantID)
		if err != nil {
			return err
		}
		for _, o := range others {
			if marks[o.ID] != o.proven.mark {
				continue // a mark that is newer than the question
			}
			who, itself := "system", o.ID == p.ID && *o.Intune == r.app
			if itself {
				who = actor
			}
			o.proven.open = false
			if err := s.keepProof(ctx, tx, who, o, r, itself); err != nil {
				return err
			}
		}
		return nil
	})
}

// sameEntra lists the profiles without a list that are connected to a tenant.
func (s *Server) sameEntra(ctx context.Context, tx *sql.Tx, tenant string) ([]Profile, error) {
	var ids []string
	rows, err := tx.QueryContext(ctx, "SELECT profile_id FROM scep_device_proofs ORDER BY profile_id")
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			break
		}
		ids = append(ids, id)
	}
	if err := errors.Join(err, rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	var out []Profile
	for _, id := range ids {
		p, err := s.profile(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		if p.WithoutList && p.Intune != nil && p.Intune.TenantID == tenant {
			out = append(out, p)
		}
	}
	return out, nil
}

// due says whether it is time for a reading.
func (d *deviceProof) due(now time.Time, life, retry time.Duration) bool {
	last, wait := d.read, life
	if d.problem != "" || d.lost != "" {
		last, wait = d.tried, retry
	}
	since := now.Sub(store.T(last))
	return d.interrupted || since < 0 || since >= wait
}

// proveDevices reads the Intune profiles outside of any transaction, if the
// last one is older than life, or than retry if it settled nothing, and stores
// what it proves.
func (s *Server) proveDevices(ctx context.Context, id string, life, retry, limit time.Duration) error {
	seen, err := s.profile(ctx, s.db(), id)
	if err != nil || !seen.WithoutList || seen.Intune == nil || !seen.Enabled || s.opts.Intune == nil {
		return err
	}
	return s.oneReading(ctx, seen.Intune.TenantID, func() error {
		p, err := s.profile(ctx, s.db(), id)
		if err != nil || !p.WithoutList || p.Intune == nil || p.Intune.TenantID != seen.Intune.TenantID || !p.proven.due(s.now(), life, retry) {
			return err
		}
		_, err = s.readTenant(ctx, "system", p, limit)
		return err
	})
}

// keepProof stores a reading, writes a change of the state to the audit log and
// keeps the one alert.
func (s *Server) keepProof(ctx context.Context, tx *sql.Tx, actor string, p Profile, r deviceReading, itself bool) error {
	d := p.proven
	before, lost := d.state(p.Intune, s.now()), d.lost
	d.take(r, itself)
	if err := saveProof(ctx, tx, p.ID, d); err != nil {
		return err
	}
	if after := d.state(p.Intune, s.now()); after != before || lost != d.lost {
		if err := s.event(ctx, tx, actor, "scep.device_proof_changed", p.ID, map[string]any{"state": after, "lost": d.lost}); err != nil {
			return err
		}
	}
	return s.warnProof(ctx, tx, p)
}

// warnProof keeps one alert while a profile without a list issues nothing
// because of the Intune profiles. The steps of the first setup are no alert.
func (s *Server) warnProof(ctx context.Context, tx *sql.Tx, p Profile) error {
	d := p.proven
	quiet := !p.Enabled || !p.WithoutList || p.Intune == nil || d == nil
	if !quiet {
		switch d.state(p.Intune, s.now()) {
		case proofOn, proofMissing, proofAssign:
			quiet = true
		case proofUnread, proofRefused, proofFailed: // a short outage, or a permission that Entra ID does not apply yet
			quiet = d.lost == "" && s.now().Sub(store.T(max(d.read, p.changed))) < 2*proofLife
		}
	}
	if quiet {
		return s.ca.Audit.CloseAlert(ctx, tx, "scep_profile", p.ID, proofCondition)
	}
	message := p.Label() + " issues no certificates, because the check of the Intune profiles did not succeed. Open the profile to see what is missing."
	if d.lost != "" {
		message = p.Label() + " issues no certificates, because its mark no longer counts. Open the profile to see why."
	}
	var unchanged bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM alerts WHERE object_type='scep_profile' AND object_id=? AND condition=? AND state='open' AND message=?)`,
		p.ID, proofCondition, message).Scan(&unchanged); err != nil || unchanged {
		return err
	}
	return s.ca.Audit.RaiseAlert(ctx, tx, "scep_profile", p.ID, proofCondition, message)
}

var errNoDeviceIdentity = input("only a profile for certificates with the Entra device ID has a mark")

// NewDeviceMark ends the mark of a profile and makes another one. For a profile
// without a list it reads the Intune profiles first: the new mark counts from
// the start only if nothing was open before anybody could know it.
func (s *Server) NewDeviceMark(ctx context.Context, actor, id string) (Profile, error) {
	seen, err := s.profile(ctx, s.db(), id)
	if err != nil {
		return Profile{}, err
	}
	if !seen.deviceIdentity() {
		return Profile{}, errNoDeviceIdentity
	}
	change := func(r *deviceReading) error {
		return s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
			p, err := s.profile(ctx, tx, id)
			if err != nil {
				return err
			}
			if p.proven, err = freshMark(ctx, tx, id); err != nil {
				return err
			}
			if err := s.event(ctx, tx, actor, "scep.device_mark_replaced", id, nil); err != nil {
				return err
			}
			if err := s.withholdEnded(ctx, tx, id); err != nil {
				return err
			}
			if r == nil || !p.WithoutList || p.Intune == nil || *p.Intune != r.app {
				return s.warnProof(ctx, tx, p)
			}
			return s.keepProof(ctx, tx, actor, p, *r, true)
		})
	}
	if seen.WithoutList && seen.Intune != nil && s.opts.Intune != nil {
		err = s.oneReading(ctx, seen.Intune.TenantID, func() error {
			r, err := s.readTenant(ctx, actor, seen, intuneTimeout)
			if err != nil {
				return err
			}
			return change(&r)
		})
	} else {
		err = change(nil)
	}
	if err != nil {
		return Profile{}, err
	}
	return s.Profile(ctx, id)
}

// ConfirmDeviceAssignments accepts the groups and filters that the Intune
// profile is assigned to. revision names the ones that the administrator was
// asked about, and a new reading has to find exactly those.
func (s *Server) ConfirmDeviceAssignments(ctx context.Context, actor, id, revision string) (Profile, error) {
	seen, err := s.profile(ctx, s.db(), id)
	if err != nil {
		return Profile{}, err
	}
	if !seen.WithoutList || seen.Intune == nil || s.opts.Intune == nil {
		return Profile{}, conflict("this profile does not depend on the assignments in Intune")
	}
	other := conflict("the assignments in Intune are no longer those that you were asked about. Open the profile again and compare them")
	asked := func(p Profile) bool {
		return p.WithoutList && p.proven.state(p.Intune, s.now()) == proofConfirm && revision != "" && p.proven.revision() == revision
	}
	if !asked(seen) {
		return Profile{}, other
	}
	if err := s.oneReading(ctx, seen.Intune.TenantID, func() error {
		r, err := s.readTenant(ctx, actor, seen, intuneTimeout)
		if err != nil {
			return err
		}
		return s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
			p, err := s.profile(ctx, tx, id)
			if err != nil {
				return err
			}
			// Only this very reading counts, and only for the profile it was made for.
			if d := p.proven; !asked(p) || !r.complete || d.read != r.started || d.mark != seen.proven.mark || *p.Intune != r.app {
				return other
			}
			d := p.proven
			d.pinned.Assignments, d.asking, d.assigned, d.problem, d.about = d.assigned, false, "", "", ""
			return errors.Join(saveProof(ctx, tx, id, d), s.event(ctx, tx, actor, "scep.device_assignments_confirmed", id, nil), s.warnProof(ctx, tx, p))
		})
	}); err != nil {
		return Profile{}, err
	}
	return s.Profile(ctx, id)
}

// unmark takes the mark out of a request of a device identity profile, before
// anything of it can be stored or shown. What stays is the device ID alone. A
// name that has the mark in another place is not kept at all.
func (p Profile) unmark(r *request) {
	for i, a := range r.identity.Subject {
		if mark, id, ok := strings.Cut(a.Value, markSeparator); ok && a.Type == "CN" && markPattern.MatchString(mark) {
			r.mark, r.identity.Subject[i].Value, r.subject = mark, id, nil
			if encoded, err := deviceSubject(id); err == nil && len(r.identity.Subject) == 1 {
				r.subject = encoded
			}
		}
	}
	held := func(text string) bool {
		return p.proven == nil || p.proven.mark == "" || strings.Contains(strings.ToUpper(text), p.proven.mark)
	}
	kept := slices.ContainsFunc(r.identity.Subject, func(a attribute) bool { return held(a.Value) })
	for _, san := range r.identity.SANs {
		kept = kept || held(san.Value)
	}
	if kept {
		r.hidden, r.identity, r.subject, r.san = true, identity{Subject: []attribute{}}, nil, nil
	}
}

var markPattern = regexp.MustCompile(`^[A-Z2-7]{26}$`)

// proofRefusal is the refusal for a reason of refuses. Only a lost mark is
// final. In every other case the same request can be repeated.
func proofRefusal(reason string) error {
	return &refusal{info: wire.BadRequest, cause: causeDeviceID + ":" + reason, retry: lateReason(reason) == ""}
}

// sweepProofs reads the Intune profiles in the background, so that a finding
// counts also when no device asks.
func (s *Server) sweepProofs(ctx context.Context, profiles []Profile) error {
	var errs []error
	for _, p := range profiles {
		if !p.deviceIdentity() {
			continue
		}
		errs = append(errs, s.proveDevices(ctx, p.ID, proofLife-proofRetry, proofLife-proofRetry, intuneTimeout))
		errs = append(errs, s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
			now, err := s.profile(ctx, tx, p.ID)
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			return errors.Join(s.withholdEnded(ctx, tx, p.ID), s.warnProof(ctx, tx, now))
		}))
	}
	return errors.Join(errs...)
}

// deviceProven runs before Intune is asked about a request of a profile without
// a list. It reads the Intune profiles again if the last reading is too old. The
// transaction that signs decides anew. A lost mark is refused there, so that
// Intune hears of it.
func (s *Server) deviceProven(ctx context.Context, p Profile) error {
	if !p.WithoutList || p.proven.lost != "" {
		return nil
	}
	if err := s.proveDevices(ctx, p.ID, proofLife, proofRetry, proofWait); err != nil {
		return err
	}
	now, err := s.profile(ctx, s.db(), p.ID)
	if err != nil {
		return err
	}
	if reason := now.proven.refuses(now.Intune, s.now()); reason != "" && reason != "lost" {
		return proofRefusal(reason)
	}
	return nil
}
