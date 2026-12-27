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
// readings showed, and refuses decides from it.

const (
	proofLife = 5 * time.Minute // how long a reading counts for a certificate
	// proofGap is the time without a reading after which it counts as an outage.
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
	proofOther    = "other"    // a profile has the mark of another VERNIMP profile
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

// markedName is a mark with the variable of the device ID and nothing else.
var markedName = regexp.MustCompile(`^CN=[A-Z2-7]{26}-\{\{AAD_Device_ID\}\}$`)

type deviceProof struct {
	mark                  string
	covered, exposed, gap bool
	pinned                *pinnedProfile
	others                map[string]string // the revision of each other profile
	read, tried           int64
	problem               string
	about, detail         string // the Intune profile, and what is wrong with it
	lost                  string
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
// from one with a gap or an older one. Only a complete one that is not older
// settles anything.
func (d *deviceProof) take(r deviceReading) {
	older := r.started < d.tried
	d.tried = max(d.tried, r.started)
	var own []intune.CertificateProfile
	var other *intune.CertificateProfile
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
		case v.KeepsOut():
		case f.Format == "custom" && markedName.MatchString(f.Custom):
			other = &f
		default:
			find(proofOpen, f.Name, strings.TrimSpace(v.Reason+" "+v.Remedy))
		}
	}
	switch {
	case len(own) > 1:
		find(proofCopy, own[1].Name, "")
	case d.pinned == nil:
	case r.app != (Intune{TenantID: d.pinned.Tenant, ClientID: d.pinned.Client}),
		len(own) == 1 && own[0].ID != d.pinned.ID, len(own) == 0 && r.complete && !older:
		find(proofChanged, "", "")
	}
	if found != "" {
		d.exposed = exposed
		if d.problem, d.about, d.detail, d.covered = found, about, detail, false; exposed && d.lost == "" {
			d.lost = found
		}
		return
	}
	if older {
		return
	}
	d.exposed = exposed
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
	case other != nil:
		d.problem, d.about = proofOther, shown(other.Name, 256)
	case len(own) == 0:
		d.problem = proofMissing
	case own[0].ID == "" || own[0].Version == "" || own[0].Modified == "":
		d.problem, d.detail, d.gap = proofFailed, "Microsoft Graph did not say which version of the Intune profile it has, so VERNIMP cannot tell whether it changes.", true
	case d.pinned == nil && r.Assignments[own[0].ID] == "":
		d.problem, d.about = proofAssign, shown(own[0].Name, 256)
	case d.lost != "":
	case d.pinned == nil:
		d.pinned = &pinnedProfile{Tenant: r.app.TenantID, Client: r.app.ClientID, ID: own[0].ID, Revision: revision(own[0]), Assignments: r.Assignments[own[0].ID]}
	case d.pinned.Assignments != r.Assignments[own[0].ID]:
		d.problem, d.about = proofConfirm, shown(own[0].Name, 256)
	}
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

// refuses decides whether a request with the mark may get its certificate now.
// It returns the reason why not, or an empty text.
func (d *deviceProof) refuses(app *Intune, now time.Time) string {
	switch {
	case d == nil || app == nil:
		return "unproven"
	case d.lost != "":
		return "lost"
	case d.problem != "" || !d.covered || d.pinned == nil || *app != (Intune{TenantID: d.pinned.Tenant, ClientID: d.pinned.Client}):
		return "unproven"
	case now.Before(store.T(d.read)) || now.Sub(store.T(d.read)) > proofLife:
		return "stale"
	}
	return ""
}

// state is the one thing to do next, or proofOn.
func (d *deviceProof) state(now time.Time) string {
	repair := []string{proofOpen, proofFormat, proofCopy, proofOther, proofRefused, proofFailed}
	switch {
	case d.lost != "" && !slices.Contains(repair, d.problem):
		return proofNewMark
	case d.problem != "":
		return d.problem
	case now.Sub(store.T(d.read)) > proofGap:
		return proofUnread
	}
	return proofOn
}

// DeviceEnrollment says whether devices without a list of IDs can enroll, and
// what is missing if not.
type DeviceEnrollment struct {
	State string `json:"state"`
	// MarkLost says that a new mark is needed, once State is settled.
	MarkLost bool `json:"markLost"`
	// Cause says why the mark was lost.
	Cause string `json:"cause,omitempty"`
	// IntuneProfile and Detail are only for people who may change the profile.
	IntuneProfile string     `json:"intuneProfile,omitempty"`
	Detail        string     `json:"detail,omitempty"`
	ReadAt        *time.Time `json:"readAt,omitempty"`
}

// proof loads the mark of a device identity profile and what is known about it.
func (s *Server) proof(ctx context.Context, q store.Querier, p *Profile) error {
	if !p.deviceIdentity() {
		return nil
	}
	d := &deviceProof{}
	var pinned, others string
	err := q.QueryRowContext(ctx, `SELECT mark,covered,exposed,gap,pinned,others,read_ms,tried_ms,problem,about,detail,lost FROM scep_device_proofs WHERE profile_id=?`, p.ID).
		Scan(&d.mark, &d.covered, &d.exposed, &d.gap, &pinned, &others, &d.read, &d.tried, &d.problem, &d.about, &d.detail, &d.lost)
	if errors.Is(err, sql.ErrNoRows) { // it accepts nothing until it gets a mark
		d.lost = lostEarly
	} else if err := errors.Join(err, json.Unmarshal([]byte(pinned), &d.pinned), json.Unmarshal([]byte(others), &d.others)); err != nil {
		return err
	}
	p.proven = d
	if !p.WithoutList || p.Intune == nil {
		return nil
	}
	e := &DeviceEnrollment{State: d.state(s.now()), MarkLost: d.lost != "", Cause: d.lost, IntuneProfile: d.about, Detail: d.detail}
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
	_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO scep_device_proofs(profile_id,mark,covered,exposed,gap,pinned,others,read_ms,tried_ms,problem,about,detail,lost) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		profile, d.mark, d.covered, d.exposed, d.gap, store.JSONString(d.pinned), store.JSONString(d.others), d.read, d.tried, d.problem, d.about, d.detail, d.lost)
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
// with the mark. The time it counts from is before the first question.
// Nobody who hangs up can end it, because a reading without an end stops the
// issuing.
func (s *Server) readDevices(ctx context.Context, p Profile, limit time.Duration) (deviceReading, error) {
	ctx, cancel := clock.WithTimeout(context.WithoutCancel(ctx), limit)
	defer cancel()
	r := deviceReading{started: store.Ms(s.now()), app: *p.Intune}
	err := s.askIntune(ctx, p, func(ctx context.Context, app intune.App) (err error) {
		r.Reading, err = s.opts.Intune.ReadProfiles(ctx, app, func(f intune.CertificateProfile) bool {
			return strings.Contains(strings.ToUpper(f.Custom), p.proven.mark)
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

// oneReading lets one reading at a time ask an Entra tenant.
func (s *Server) oneReading(ctx context.Context, tenant string, do func() error) error {
	s.mu.Lock()
	turn := s.readings[tenant]
	if turn == nil {
		turn = make(chan struct{}, 1)
		s.readings[tenant] = turn
	}
	s.mu.Unlock()
	select {
	case turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-turn }()
	return do()
}

// due says whether it is time for a reading.
func (d *deviceProof) due(now time.Time, life, retry time.Duration) bool {
	last, wait := d.read, life
	if d.problem != "" || d.lost != "" {
		last, wait = d.tried, retry
	}
	since := now.Sub(store.T(last))
	return since < 0 || since >= wait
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
		if err != nil || !p.WithoutList || p.Intune == nil || !p.proven.due(s.now(), life, retry) {
			return err
		}
		r, err := s.readDevices(ctx, p, limit)
		if err != nil {
			return err
		}
		ctx := context.WithoutCancel(ctx)
		return s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
			now, err := s.profile(ctx, tx, id)
			if err != nil || !now.WithoutList || now.Intune == nil || *now.Intune != r.app || now.proven.mark != p.proven.mark {
				return err // it belongs to another connection or mark
			}
			return s.keepProof(ctx, tx, "system", now, r)
		})
	})
}

// keepProof stores a reading, writes a change of the state to the audit log and
// keeps the one alert.
func (s *Server) keepProof(ctx context.Context, tx *sql.Tx, actor string, p Profile, r deviceReading) error {
	d := p.proven
	before, lost := d.state(s.now()), d.lost
	d.take(r)
	if err := saveProof(ctx, tx, p.ID, d); err != nil {
		return err
	}
	if after := d.state(s.now()); after != before || lost != d.lost {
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
		switch d.state(s.now()) {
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
			if r == nil || !p.WithoutList || p.Intune == nil || *p.Intune != r.app {
				return s.warnProof(ctx, tx, p)
			}
			return s.keepProof(ctx, tx, actor, p, *r)
		})
	}
	if seen.WithoutList && seen.Intune != nil && s.opts.Intune != nil {
		err = s.oneReading(ctx, seen.Intune.TenantID, func() error {
			r, err := s.readDevices(ctx, seen, intuneTimeout)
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

// ConfirmDeviceAssignments accepts the groups that the Intune profile is
// assigned to now.
func (s *Server) ConfirmDeviceAssignments(ctx context.Context, actor, id string) (Profile, error) {
	seen, err := s.profile(ctx, s.db(), id)
	if err != nil {
		return Profile{}, err
	}
	if !seen.WithoutList || seen.Intune == nil {
		return Profile{}, conflict("this profile does not depend on the assignments in Intune")
	}
	err = s.oneReading(ctx, seen.Intune.TenantID, func() error {
		r, err := s.readDevices(ctx, seen, intuneTimeout)
		if err != nil {
			return err
		}
		return s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
			p, err := s.profile(ctx, tx, id)
			if err != nil {
				return err
			}
			if !p.WithoutList || p.Intune == nil || *p.Intune != r.app || p.proven.mark != seen.proven.mark {
				return conflict("this profile was changed at the same time. Try again")
			}
			if err := s.keepProof(ctx, tx, actor, p, r); err != nil {
				return err
			}
			if d := p.proven; d.problem == proofConfirm && d.lost == "" {
				d.pinned.Assignments, d.problem, d.about = r.Assignments[d.pinned.ID], "", ""
				if err := saveProof(ctx, tx, id, d); err != nil {
					return err
				}
				return errors.Join(s.event(ctx, tx, actor, "scep.device_assignments_confirmed", id, nil), s.warnProof(ctx, tx, p))
			}
			return nil
		})
	})
	if err != nil {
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
// final. In every other case the device asks again by itself.
func proofRefusal(reason string) error {
	return &refusal{info: wire.BadRequest, cause: causeDeviceID + ":" + reason, retry: reason != "lost" && reason != "not_listed"}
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
			return s.warnProof(ctx, tx, now)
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
