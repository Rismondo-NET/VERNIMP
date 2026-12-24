package notify

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
)

const (
	oneFailure = "Failure: web-000.example.test"
	oneEnd     = "Resolved: web-000.example.test"
)

// wants changes what the rule of the fleet asks for.
func (f *fleet) wants(events ...string) {
	f.Helper()
	in := f.rule.RuleInput
	in.Events, in.ReminderHours = events, 0
	r, err := f.s.SaveRule(f.Context(), "admin", f.rule.ID, in)
	checkRouting(f.T, err)
	f.rule = r
}

// fromOlderVersion takes from the waiting messages what an older version did not
// store, and brings the record to what the migration makes of them.
func (f *fleet) fromOlderVersion() {
	f.Helper()
	f.exec(`UPDATE notification_outbox SET route_rule=json_remove(route_rule,'$.events') WHERE route_rule<>''`)
	f.upgrade()
}

// A channel that gets only ends was told of one just before the upgrade.
func TestHourlyLimitOfEndsHoldsAcrossTheUpgrade(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 4} {
		f := newFleet(t, 20)
		f.wants(Resolved)
		f.pass(5 * time.Second)
		f.shortSilence(n)
		f.untilTold()
		hour := f.clk.Now().Add(time.Hour)
		f.upgrade()
		f.shortSilence(n)
		f.pass(hour.Add(-time.Minute).Sub(f.clk.Now()))
		if got := len(f.told()); got != 1 {
			t.Errorf("%d computers: %d ends within the hour: %q", n, got, f.told())
		}
		f.pass(2 * time.Minute)
		if got := len(f.told()); got != 2 {
			t.Errorf("%d computers: %d ends after the hour, want 2: %q", n, got, f.told())
		}
	}
}

// An end waits while the server is upgraded. It goes out if the channel was told
// of the failure or if its rule asks only for ends.
func TestWaitingEndAcrossTheUpgrade(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		events []string
		told   bool
		delete bool
		want   []string
	}{
		"told":            {[]string{Failure, Resolved}, true, false, []string{oneEnd}},
		"told, no rule":   {[]string{Failure, Resolved}, true, true, []string{oneEnd}},
		"untold":          {[]string{Failure, Resolved}, false, false, nil},
		"untold, no rule": {[]string{Failure, Resolved}, false, true, nil},
		"only ends":       {[]string{Resolved}, false, false, []string{oneEnd}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFleet(t, 20)
			f.wants(c.events...)
			f.pass(5 * time.Second)
			if !c.told {
				f.rec.result = Result{}.failed(Parked, "send", "notification_failed", "Refused.")
			}
			f.stop(0, 1)
			f.pass(8 * time.Minute)
			f.rec.result, f.rec.messages = Result{}.accepted(), nil
			f.start(0, 1)
			f.pass(10 * time.Second)
			f.fromOlderVersion()
			if c.delete {
				checkRouting(t, f.s.DeleteRule(t.Context(), "admin", f.rule.ID))
			}
			f.pass(10 * time.Minute)
			f.want(c.want...)
		})
	}
}

// during runs something once, while the channel accepts a message.
type during struct {
	*routingReceiver
	run func()
}

func (d *during) send(ctx context.Context, w transport, p profile, m Message) Result {
	if run := d.run; run != nil && m.Event == Failure {
		d.run = nil
		run()
	}
	return d.routingReceiver.send(ctx, w, p, m)
}

// The computer is back while its failure is being sent. The end follows after its
// five minutes, not after the hour of an earlier end.
func TestEndOfAFailureThatIsBeingSentIsNotLate(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 4} {
		f := newFleet(t, 20)
		f.wants(Resolved)
		f.pass(5 * time.Second)
		f.shortSilence(n)
		f.untilTold()
		f.wants(Failure, Resolved)
		f.rec.messages = nil
		f.s.kinds = []Kind{&during{f.rec, func() {
			f.start(0, n)
			f.sweep(time.Second)
		}}}
		f.stop(0, n)
		f.untilTold()
		f.pass(4 * time.Minute)
		if got := f.told(); len(got) != 1 || !strings.HasPrefix(got[0], "Failure: ") {
			t.Fatalf("%d computers: %q, want the failure", n, got)
		}
		f.pass(2 * time.Minute)
		if got := f.told(); len(got) != 2 || !strings.HasPrefix(got[1], "Resolved: ") {
			t.Errorf("%d computers: %q, want the failure and its end", n, got)
		}
		f.pass(2 * time.Hour)
		if got := f.told(); len(got) != 2 {
			t.Errorf("%d computers: %q", n, got)
		}
	}
}

// A rule for one environment and one for everything serve the same channel. The
// computer leaves the environment while its message waits.
func TestTheOtherRuleStillCoversTheComputer(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		narrow []string
		untold bool // the channel was not told of the failure
		ends   bool // the computer moves while its end waits, not its failure
		want   []string
	}{
		"end":               {[]string{Resolved}, false, true, []string{oneFailure, oneEnd}},
		"end nobody owes":   {[]string{Resolved}, true, true, nil},
		"failure":           {[]string{Failure, Resolved}, false, false, []string{oneFailure}},
		"end, similar rule": {[]string{Failure, Resolved}, false, true, []string{oneFailure, oneEnd}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, first := range []bool{false, true} {
				f := newFleet(t, 20)
				f.pass(5 * time.Second)
				// The order of the rules is that of their ids.
				rs := []Rule{f.rule, f.alsoTo("relay", f.named("Second", Immediately))}
				slices.SortFunc(rs, func(a, b Rule) int { return strings.Compare(a.ID, b.ID) })
				if first {
					slices.Reverse(rs)
				}
				in := rs[1].RuleInput
				in.Events, in.Environment, in.ReminderHours = c.narrow, "lab", 0
				_, err := f.s.SaveRule(t.Context(), "admin", rs[1].ID, in)
				checkRouting(t, err)
				if c.untold {
					f.rec.result = Result{}.failed(Parked, "send", "notification_failed", "Refused.")
				}
				f.stop(0, 1)
				f.pass(5*time.Minute + 30*time.Second)
				if c.ends {
					f.pass(3 * time.Minute)
					if c.untold {
						f.rec.result, f.rec.messages = Result{}.accepted(), nil
					}
					f.start(0, 1)
					f.pass(time.Minute)
				}
				f.exec(`UPDATE worker_hosts SET environment='production' WHERE id='h000'`)
				f.pass(8 * time.Minute)
				f.want(c.want...)
			}
		})
	}
}

// Reminders of other alerts share a message as well, however many are due.
func TestManyOtherRemindersAreOneMessage(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 150)
	for i := range 150 {
		checkRouting(t, f.s.aud.RaiseAlert(t.Context(), f.s.db.SQL(), "worker_host", hostID(i), "worker_lease_unknown", "excluded"))
	}
	checkRouting(t, f.s.Tick(t.Context()))
	f.clk.Advance(2 * time.Hour)
	f.rec.messages = nil
	for range 3 {
		checkRouting(t, f.s.Tick(t.Context()))
	}
	if len(f.rec.messages) != 1 || f.rec.messages[0].Group == nil || f.rec.messages[0].Group.Count != 150 {
		t.Errorf("told %q", f.told())
	}
}

// An alert that a worse one replaces is not over. Nobody is told that it is.
func TestReplacedAlertIsNotResolved(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 1)
	f.wants(Failure, Warning, Resolved)
	raise := func(condition string) {
		checkRouting(t, f.s.aud.RaiseAlert(t.Context(), f.s.db.SQL(), "worker_host", hostID(0), condition, "excluded"))
	}
	raise("host_identity_expiring")
	checkRouting(t, f.s.Tick(t.Context()))
	raise("host_identity_expired")
	checkRouting(t, f.s.aud.CloseAlertWithReason(t.Context(), f.s.db.SQL(), "worker_host", hostID(0), "host_identity_expiring", audit.AlertReplaced))
	f.pass(10 * time.Second)
	checkRouting(t, f.s.aud.CloseAlert(t.Context(), f.s.db.SQL(), "worker_host", hostID(0), "host_identity_expired"))
	f.pass(10 * time.Second)
	f.want("Warning: web-000.example.test", oneFailure, oneEnd)
}

// A message for a rule without limits compares with other computers. When only
// the rule for one environment is left, that text is not sent again: a refused
// message is written anew, one that may have arrived stays as it is.
func TestComparisonIsNotRepeatedForALimitedRule(t *testing.T) {
	t.Parallel()
	const compares = "Other computers in the same network still have contact."
	for _, state := range []string{Retrying, Unknown} {
		for _, wideFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, wide first %v", state, wideFirst), func(t *testing.T) {
				t.Parallel()
				f := newFleet(t, 6)
				f.s.kinds = []Kind{&replayReceiver{f.rec}}
				f.exec(`UPDATE worker_hosts SET environment='production' WHERE id>='h004'`)
				lab := f.named("Second", Immediately)
				lab.Environment = "lab"
				rs := []Rule{f.rule, f.alsoTo("relay", f.named("Second", Immediately))}
				slices.SortFunc(rs, func(a, b Rule) int { return strings.Compare(a.ID, b.ID) }) // the order of the rules
				if !wideFirst {
					slices.Reverse(rs)
				}
				lab.Name = rs[1].Name
				_, err := f.s.SaveRule(t.Context(), "admin", rs[1].ID, lab)
				checkRouting(t, err)
				f.pass(5 * time.Second)
				if state == Unknown {
					f.rec.result = Result{State: Unknown, Steps: []Step{}}
				} else {
					f.rec.result = Result{}.failed(Retrying, "send", "notification_failed", "Try later.")
				}
				f.stop(0, 4)
				f.untilTold()
				if text := f.rec.messages[0].plainText(); strings.Contains(text, compares) != wideFirst {
					t.Fatalf("the first message:\n%s", text)
				}
				f.exec(`INSERT INTO notification_channels(id,name,kind,settings) VALUES ('other','Other','syslog','{"host":"other.example.test","port":6514}')`)
				moved := rs[0].RuleInput
				moved.ChannelIDs = []string{"other"}
				_, err = f.s.SaveRule(t.Context(), "admin", rs[0].ID, moved)
				checkRouting(t, err)
				first := f.rec.messages[0].ID
				f.rec.result, f.rec.messages = Result{}.accepted(), nil
				f.pass(10 * time.Minute)
				for _, m := range f.rec.messages {
					if strings.Contains(m.plainText(), compares) {
						t.Errorf("the limited rule sends a comparison:\n%s", m.plainText())
					}
				}
				if state == Unknown && wideFirst {
					f.want()
					var now string
					checkRouting(t, f.s.db.SQL().QueryRowContext(t.Context(), `SELECT state FROM notification_outbox WHERE id=? AND next_ms IS NULL`, first).Scan(&now))
					if now != Unknown {
						t.Errorf("the uncertain message is %s", now)
					}
					return
				}
				f.want("Failure: 4 computers do not contact VERNIMP")
				if same := f.rec.messages[0].ID == first; same == wideFirst {
					t.Errorf("sent with the same ID: %v", same)
				}
			})
		}
	}
}

// The rule that is left covers the computers, but no longer asks for failures, or
// collects them for a summary. If it was deleted, what is queued still goes out.
func TestTheOtherRuleMustStillAskForTheMessage(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		change func(*fleet, Rule)
		told   bool
	}{
		"ends only": {func(f *fleet, r Rule) {
			r.Events, r.ReminderHours = []string{Resolved}, 0
			_, err := f.s.SaveRule(f.Context(), "admin", r.ID, r.RuleInput)
			checkRouting(f.T, err)
		}, false},
		"in a summary": {func(f *fleet, r Rule) {
			in := f.named(r.Name, Collected)
			in.Environment = ""
			_, err := f.s.SaveRule(f.Context(), "admin", r.ID, in)
			checkRouting(f.T, err)
		}, false},
		"deleted": {func(f *fleet, r Rule) { checkRouting(f.T, f.s.DeleteRule(f.Context(), "admin", r.ID)) }, true},
	} {
		for _, n := range []int{1, 4} {
			t.Run(fmt.Sprintf("%s, %d", name, n), func(t *testing.T) {
				t.Parallel()
				f := newFleet(t, 20)
				wide := f.alsoTo("relay", f.named("Second", Immediately))
				f.receives("lab")
				f.pass(5 * time.Second)
				f.stop(0, n)
				f.pass(5*time.Minute + 30*time.Second)
				f.want()
				c.change(f, wide)
				f.exec(`UPDATE worker_hosts SET environment='production'`)
				f.pass(10 * time.Minute)
				if got := f.told(); (len(got) == 1) != c.told || len(got) > 1 {
					t.Errorf("told %q", got)
				}
			})
		}
	}
}
