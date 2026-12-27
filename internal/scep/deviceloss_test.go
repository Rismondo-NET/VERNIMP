package scep

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/intunedouble"
)

const (
	secondGroup = "00000000-0000-4000-8000-0000000000f2"
	thirdGroup  = "00000000-0000-4000-8000-0000000000f3"
)

// twoProven is a tenant with two profiles without a list, both on.
func twoProven(t *testing.T) (*world, *intunedouble.Double, Profile, Profile) {
	t.Helper()
	w, service, p := proven(t, 0, store.EnvLab)
	second, _ := w.profile("Printers sign-in", AuthIntune, func(in *ProfileInput) {
		in.Kind, in.Names = KindDeviceIdentity, Names{}
		in.Intune = &Intune{TenantID: intunedouble.Tenant, ClientID: intunedouble.Client}
	})
	second = w.load(second)
	service.Register(p.IntuneCertificate.PEM, second.IntuneCertificate.PEM)
	service.Configurations("", []any{markedProfile("own", w.mark(p)), markedProfile("second", w.mark(second))})
	w.check(second)
	service.Assign("second", secondGroup)
	w.check(second)
	w.check(p)
	w.wantState(second, proofOn, "")
	w.wantState(p, proofOn, "")
	return w, service, p, second
}

// What the reading of one profile shows counts for every mark of the tenant.
func TestALossCountsForEveryMarkOfTheTenant(t *testing.T) {
	t.Parallel()
	w, service, p, second := twoProven(t)
	service.Configurations("", []any{markedProfile("own", w.mark(p)), markedProfile("second", w.mark(second)), otherProfile("wide", "CN={{DeviceName}}")})
	w.clk.Advance(time.Minute)
	w.check(second)
	w.wantState(second, proofOpen, proofOpen)
	w.wantState(p, proofOpen, proofOpen)
	d := w.asking(p, service, 1, "after", identityRequest(deviceOne))
	d.wantRefusal(d.enroll(), wire.BadRequest, causeDeviceID+":lost")
	if n := w.count("SELECT count(*) FROM alerts WHERE condition=? AND state='open'", proofCondition); n != 2 {
		t.Fatalf("%d alerts", n)
	}
}

// A clean reading of one profile proves nothing for another one, and a change
// that concerns one mark leaves the other alone.
func TestAReadingProvesOnlyItsOwnProfile(t *testing.T) {
	t.Parallel()
	w, service, p, second := twoProven(t)
	w.clk.Advance(4 * time.Minute)
	w.check(second)
	w.clk.Advance(2 * time.Minute)
	if got := w.load(p).proven.refuses(p.Intune, w.clk.Now()); got != "stale" {
		t.Fatalf("the reading of the other profile counts: %q", got)
	}
	w.check(p)
	service.Assign("own", pilotGroup, thirdGroup)
	w.check(second)
	w.wantState(second, proofOn, "")
	w.wantState(p, proofConfirm, "")
	service.Configurations("", []any{markedProfile("second", w.mark(second))})
	w.check(second)
	w.wantState(second, proofOn, "")
	w.wantState(p, proofNewMark, proofChanged)
}

// A reading that fails says nothing about the profile that waits for a yes.
func TestAFailedReadingOfAnotherProfileKeepsTheQuestion(t *testing.T) {
	t.Parallel()
	w, service, p, second := twoProven(t)
	service.Assign("own", pilotGroup, thirdGroup)
	w.check(second)
	w.wantState(p, proofConfirm, "")
	question := w.asked(p)
	service.Fail("deviceConfigurations", http.StatusServiceUnavailable)
	w.clk.Advance(time.Minute)
	w.check(second)
	w.wantState(second, proofFailed, "")
	w.wantState(p, proofConfirm, "")
	if w.asked(p) != question {
		t.Fatal("the question changed")
	}
	service.Fail("deviceConfigurations", 0)
	w.ok(w.accept(w.ctx, p, question))
	w.wantState(p, proofOn, "")
}

// Whoever asked for a reading may be gone when it ends. What it found counts,
// but it approves nothing in the name of that person.
func TestAFindingCountsWithoutItsCaller(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		open  bool
		state string
		lost  string
		call  func(*world, context.Context, Profile) error
	}{
		"an open profile":     {true, proofOpen, proofOpen, func(w *world, ctx context.Context, p Profile) error { return w.accept(ctx, p, w.asked(p)) }},
		"nothing is approved": {false, proofConfirm, "", func(w *world, ctx context.Context, p Profile) error { return w.accept(ctx, p, w.asked(p)) }},
		"a new mark": {true, proofOpen, proofOpen, func(w *world, ctx context.Context, p Profile) error {
			_, err := w.s.NewDeviceMark(ctx, "admin", p.ID)
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, service, p := proven(t, 0, store.EnvLab)
			mark := w.mark(p)
			service.Assign("own", pilotGroup, secondGroup)
			w.check(p)
			w.wantState(p, proofConfirm, "")
			if c.open {
				service.Configurations("", []any{markedProfile("own", mark), otherProfile("wide", "CN={{DeviceName}}")})
			}
			ctx, cancel := context.WithCancel(w.ctx)
			defer cancel()
			release := service.Hold()
			defer release()
			done := make(chan error, 1)
			go func() { done <- c.call(w, ctx, p) }()
			service.Arrived()
			cancel()
			release()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("the caller that is gone gets %v", err)
			}
			w.wantState(p, c.state, c.lost)
			if w.mark(p) != mark || w.count("SELECT count(*) FROM audit_log WHERE action='scep.device_assignments_confirmed'") != 0 {
				t.Fatal("something was approved for a caller that is gone")
			}
		})
	}
}

// A server that ended during a reading does not know what it would have found.
// The profile issues again after a complete new reading, not before.
func TestAReadingThatNeverEndedNeedsANewOne(t *testing.T) {
	t.Parallel()
	w, service, p := proven(t, 0, store.EnvLab)
	release := service.Hold()
	defer release()
	done := make(chan error, 1)
	go func() { done <- w.s.proveDevices(w.ctx, p.ID, 0, 0, proofWait) }()
	service.Arrived()
	if n := w.count("SELECT count(*) FROM scep_device_proofs WHERE reading=1"); n != 1 {
		t.Fatalf("%d intents before the question", n)
	}
	w.wantState(p, proofOn, "") // a reading under way ends nothing
	again, err := New(w.s.ca, w.s.opts)
	w.ok(err)
	release()
	w.ok(<-done)
	// The state in the database when the first server ended.
	_, err = w.s.db().ExecContext(w.ctx, "UPDATE scep_device_proofs SET reading=1 WHERE profile_id=?", p.ID)
	w.ok(err)
	w.s = again
	w.http.Config.Handler = again
	w.wantState(p, proofUnread, "")
	service.Fail("deviceConfigurations", http.StatusServiceUnavailable)
	d := w.asking(p, service, 1, "waits", identityRequest(deviceOne))
	if cause := d.later(); cause != causeDeviceID+":unproven" || w.count("SELECT count(*) FROM versions") != 0 {
		t.Fatalf("after a failed reading: %s", cause)
	}
	service.Fail("deviceConfigurations", 0)
	w.clk.Advance(2 * time.Minute)
	if got := d.enroll(); got.status != wire.SUCCESS {
		t.Fatalf("after a complete reading: %+v", got)
	}
	w.wantState(p, proofOn, "")
}

// Somebody else can have added a profile while nobody was reading.
func TestAChangeDuringAnInterruptedReadingIsALoss(t *testing.T) {
	t.Parallel()
	w, service, p := proven(t, 0, store.EnvLab)
	_, err := w.s.db().ExecContext(w.ctx, "UPDATE scep_device_proofs SET reading=1 WHERE profile_id=?", p.ID)
	w.ok(err)
	service.Configurations("", []any{markedProfile("own", w.mark(p)), otherProfile("new", "CN={{AAD_Device_ID}}")})
	w.check(p)
	w.wantState(p, proofNewMark, lostGap)
}

// An administrator accepts the groups that VERNIMP saw, and only those.
func TestOnlyTheGroupsThatWereSeenAreAccepted(t *testing.T) {
	t.Parallel()
	w, service, p := proven(t, 0, store.EnvLab)
	refused := func(revision, when string) {
		t.Helper()
		if err := w.accept(w.ctx, p, revision); !errors.Is(err, ErrConflict) {
			t.Fatalf("%s: %v", when, err)
		}
	}
	service.Assign("own", pilotGroup, secondGroup)
	refused("", "before VERNIMP saw a change")
	w.wantState(p, proofOn, "")
	w.check(p)
	w.wantState(p, proofConfirm, "")
	seen := w.asked(p)
	if seen == "" {
		t.Fatal("no revision to accept")
	}
	refused("", "without a revision")
	service.Assign("own", pilotGroup, secondGroup, thirdGroup)
	refused(seen, "other groups than those that were seen")
	w.wantState(p, proofConfirm, "")
	next := w.asked(p)
	if next == seen {
		t.Fatal("the revision does not follow the groups")
	}
	refused(seen, "the old revision")
	w.ok(w.accept(w.ctx, p, next))
	w.wantState(p, proofOn, "")
	refused(next, "twice")
	if w.asked(p) != "" {
		t.Fatal("a revision without a question")
	}
	// A filter is part of what is accepted.
	service.AssignTargets("own", map[string]any{"@odata.type": "#microsoft.graph.groupAssignmentTarget", "groupId": pilotGroup, "deviceAndAppManagementAssignmentFilterType": "include"})
	w.check(p)
	filter := w.asked(p)
	service.AssignTargets("own", map[string]any{"@odata.type": "#microsoft.graph.groupAssignmentTarget", "groupId": pilotGroup, "deviceAndAppManagementAssignmentFilterType": "none"})
	refused(filter, "without the filter")
}

// The question shows an administrator what the revision stands for, and nobody else.
func TestTheQuestionNamesTheAssignments(t *testing.T) {
	t.Parallel()
	w, service, p := proven(t, 0, store.EnvLab)
	service.AssignTargets("own",
		map[string]any{"@odata.type": "#microsoft.graph.groupAssignmentTarget", "groupId": pilotGroup, "deviceAndAppManagementAssignmentFilterId": "filter-1", "deviceAndAppManagementAssignmentFilterType": "exclude"},
		map[string]any{"@odata.type": "#microsoft.graph.exclusionGroupAssignmentTarget", "groupId": secondGroup},
		map[string]any{"@odata.type": "#microsoft.graph.allDevicesAssignmentTarget", "deviceAndAppManagementAssignmentFilterId": nil, "deviceAndAppManagementAssignmentFilterType": "none"},
		map[string]any{"@odata.type": "#microsoft.graph.somethingNew"})
	w.check(p)
	w.wantState(p, proofConfirm, "")
	got := w.load(p).DeviceEnrollment.Assignments
	for _, want := range []intune.Assignment{{Kind: "group", GroupID: pilotGroup, FilterID: "filter-1", FilterMode: "exclude"}, {Kind: "excluded_group", GroupID: secondGroup}, {Kind: "all_devices"}, {Kind: "other"}} {
		if !slices.Contains(got, want) {
			t.Errorf("%+v is missing in %+v", want, got)
		}
	}
	if len(got) != 4 {
		t.Errorf("%d assignments", len(got))
	}
	w.ok(w.accept(w.ctx, p, w.asked(p)))
	if left := w.load(p).DeviceEnrollment.Assignments; left != nil {
		t.Fatalf("assignments without a question: %+v", left)
	}
}

// Excluded groups alone give the profile to nobody, before and after a proof.
func TestAnExcludedGroupAloneIsNoAssignment(t *testing.T) {
	t.Parallel()
	excluded := map[string]any{"@odata.type": "#microsoft.graph.exclusionGroupAssignmentTarget", "groupId": secondGroup}
	w, service, p := unlisted(t, 0, store.EnvLab)
	service.Configurations("", []any{markedProfile("own", w.mark(p))})
	w.check(p)
	service.AssignTargets("own", excluded)
	w.check(p)
	w.wantState(p, proofAssign, "")
	service.Assign("own", pilotGroup)
	w.check(p)
	w.wantState(p, proofOn, "")
	service.AssignTargets("own", excluded)
	w.check(p)
	w.wantState(p, proofAssign, "")
}

// A change that was seen keeps asking, also when it is taken back.
func TestAChangeOfTheGroupsStaysUntilSomebodyDecides(t *testing.T) {
	t.Parallel()
	w, service, p := proven(t, 0, store.EnvLab)
	service.Assign("own", pilotGroup, secondGroup)
	w.check(p)
	service.Assign("own", pilotGroup)
	for range 2 {
		w.clk.Advance(2 * time.Minute)
		w.check(p)
		w.wantState(p, proofConfirm, "")
	}
	if w.count("SELECT count(*) FROM alerts WHERE condition=? AND state='open'", proofCondition) != 1 {
		t.Fatal("the alert is gone")
	}
	d := w.asking(p, service, 1, "waits", identityRequest(deviceOne))
	if cause := d.later(); cause != causeDeviceID+":unproven" {
		t.Fatalf("cause = %s", cause)
	}
	w.ok(w.accept(w.ctx, p, w.asked(p)))
	w.wantState(p, proofOn, "")
}

// A profile without any group is assigned to nobody, however it came to that.
func TestWithoutAGroupTheProfileIsNotOn(t *testing.T) {
	t.Parallel()
	w, service, p := proven(t, 0, store.EnvLab)
	service.Assign("own")
	w.check(p)
	w.wantState(p, proofAssign, "")
	if err := w.accept(w.ctx, p, w.asked(p)); !errors.Is(err, ErrConflict) {
		t.Fatalf("no group was accepted: %v", err)
	}
	w.wantState(p, proofAssign, "")
	// The groups from before are compared when some come back.
	service.Assign("own", pilotGroup)
	w.check(p)
	w.wantState(p, proofConfirm, "")
	w.ok(w.accept(w.ctx, p, w.asked(p)))
	w.wantState(p, proofOn, "")
}

// The page says on only while a request would get its certificate.
func TestTheStateIsWhatIssuingUses(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	app := Intune{TenantID: "tenant", ClientID: "client"}
	other := Intune{TenantID: "tenant", ClientID: "other"}
	for name, c := range map[string]struct {
		app    *Intune
		change func(*deviceProof)
	}{
		"all proven":                 {&app, func(*deviceProof) {}},
		"another app":                {&other, func(*deviceProof) {}},
		"no app":                     {nil, func(*deviceProof) {}},
		"never clean":                {&app, func(d *deviceProof) { d.covered = false }},
		"nothing pinned":             {&app, func(d *deviceProof) { d.pinned = nil }},
		"ten minutes old":            {&app, func(d *deviceProof) { d.read -= 2 * proofLife.Milliseconds() }},
		"from the future":            {&app, func(d *deviceProof) { d.read++ }},
		"lost":                       {&app, func(d *deviceProof) { d.lost = lostGap }},
		"a reading that never ended": {&app, func(d *deviceProof) { d.interrupted = true }},
	} {
		d := &deviceProof{covered: true, exposed: true, read: store.Ms(now), pinned: &pinnedProfile{Tenant: app.TenantID, Client: app.ClientID}}
		c.change(d)
		if state, refusal := d.state(c.app, now), d.refuses(c.app, now); (state == proofOn) != (refusal == "") || (state == proofOn) != (name == "all proven") {
			t.Errorf("%s: state %s, refusal %q", name, state, refusal)
		}
	}
}

// Another app registration was never proven. The proof ends when it is saved.
func TestAnotherAppEndsTheProof(t *testing.T) {
	t.Parallel()
	w, _, p := proven(t, 0, store.EnvLab)
	in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
	in.Intune = &Intune{TenantID: intunedouble.Tenant, ClientID: "00000000-0000-4000-8000-0000000000dd"}
	got, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
	w.ok(err)
	if got.DeviceEnrollment.State != proofNewMark || got.DeviceEnrollment.Cause != proofChanged || got.Status == "active" {
		t.Fatalf("%s, %+v", got.Status, got.DeviceEnrollment)
	}
	// The former one does not bring it back.
	in.Intune = p.Intune
	got, _, err = w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
	w.ok(err)
	if got.DeviceEnrollment.State != proofNewMark {
		t.Fatalf("back to the first app: %+v", got.DeviceEnrollment)
	}
}

// The reading asks for the assignments of every mark in the tenant.
func TestTheMarksOfATenantAreReadTogether(t *testing.T) {
	t.Parallel()
	w, service, p, second := twoProven(t)
	service.Assign("second")
	w.check(p)
	w.wantState(p, proofOn, "")
	w.wantState(second, proofAssign, "")
}

// accept answers the question about the groups with a revision.
func (w *world) accept(ctx context.Context, p Profile, revision string) error {
	_, err := w.s.ConfirmDeviceAssignments(ctx, "admin", p.ID, revision)
	return err
}

// asked is the revision that the page asks an administrator to accept.
func (w *world) asked(p Profile) string {
	w.t.Helper()
	return w.load(p).DeviceEnrollment.AssignmentsRevision
}
