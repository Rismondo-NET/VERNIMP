package notify

import (
	"database/sql"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// alsoTo adds a rule of its own for a second channel, or for the same one.
func (f *fleet) alsoTo(channel string, in RuleInput) Rule {
	f.Helper()
	f.exec(`INSERT INTO notification_channels(id,name,kind,settings) VALUES (?1,?1,'syslog','{"host":"relay.example.test","port":6514}') ON CONFLICT DO NOTHING`, channel)
	in.ChannelIDs = []string{channel}
	r, err := f.s.SaveRule(f.Context(), "admin", "", in)
	checkRouting(f.T, err)
	return r
}

// named is the rule of the fleet under another name.
func (f *fleet) named(name, delivery string) RuleInput {
	in := f.rule.RuleInput
	in.Name, in.Delivery = name, delivery
	if delivery == Collected {
		monday := 1 // the clock of the tests starts on a Thursday
		in.ReminderHours, in.Schedule = 0, &Schedule{Frequency: "weekly", TimeZone: "UTC", Weekday: &monday}
	}
	return in
}

// sentTo counts the messages of one event that a channel accepted.
func (f *fleet) sentTo(channel, event string) (n int) {
	f.Helper()
	checkRouting(f.T, f.s.db.SQL().QueryRowContext(f.Context(), `SELECT count(*) FROM notification_outbox WHERE channel_id=? AND event=? AND state='sent'`, channel, event).Scan(&n))
	return n
}

func TestFourSilentWithinAMinuteAreOneMessage(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	for i := range 4 {
		f.stop(i, i+1)
		f.pass(15 * time.Second)
	}
	f.pass(10 * time.Minute)
	f.want("Failure: 4 computers do not contact VERNIMP")
}

func TestReturnOverFourMinutesIsOneMessage(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	f.stop(0, 5)
	f.pass(10 * time.Minute)
	for i := range 5 {
		f.start(i, i+1)
		f.pass(time.Minute)
	}
	f.pass(15 * time.Minute)
	f.want("Failure: 5 computers do not contact VERNIMP", "Resolved: 5 computers contact VERNIMP again")
	if url := f.rec.messages[1].URL; !strings.HasSuffix(url, silentHostList) {
		t.Errorf("the return leads to %s", url)
	}
}

func TestStragglerHasAReturnOfItsOwn(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	f.stop(0, 4)
	f.pass(10 * time.Minute)
	f.rec.messages = nil
	f.start(1, 4)
	f.pass(10 * time.Minute)
	f.want("Resolved: 3 computers contact VERNIMP again")
	if text := f.rec.messages[0].plainText(); strings.Contains(text, "web-000") {
		t.Errorf("the message names one that is still silent:\n%s", text)
	}
	f.start(0, 1)
	f.pass(10 * time.Minute)
	f.want("Resolved: 3 computers contact VERNIMP again", "Resolved: web-000.example.test")
}

// Only one of the queued failures is over when the channel is free again.
func TestQueueThatIsPartlyOver(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	f.busy(true)
	f.stop(0, 4)
	f.pass(10 * time.Minute)
	f.start(0, 1)
	f.pass(10 * time.Second)
	f.busy(false)
	f.pass(10 * time.Minute)
	f.want("Failure: web-001.example.test", "Failure: web-002.example.test", "Failure: web-003.example.test")
}

// What is over does not hold up the channel, one pass for each.
func TestQueueThatIsOverEndsAtOnce(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 60)
	f.pass(5 * time.Second)
	f.busy(true)
	f.stop(0, 50)
	f.pass(8 * time.Minute)
	f.start(0, 50)
	f.pass(10 * time.Second)
	checkRouting(t, f.s.aud.RaiseAlert(t.Context(), f.s.db.SQL(), "certificate", "a", "issuance_failed", "excluded"))
	f.busy(false)
	f.pass(15 * time.Second)
	f.want("Failure: Alpha")
	f.pass(10 * time.Minute)
	f.want("Failure: Alpha")
}

// A channel leaves the rule for production while messages wait for it.
func TestReturnNamesNothingOfAFormerRule(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 6)
	f.receives("lab")
	f.exec(`UPDATE worker_hosts SET environment='production' WHERE id>='h004'`)
	in := f.rule.RuleInput
	in.Name, in.Environment = "Production", "production"
	production := f.alsoTo("relay", in)
	f.pass(5 * time.Second)
	f.stop(0, 6)
	f.pass(10 * time.Minute)
	f.rec.messages = nil
	f.busy(true)
	f.start(0, 5)
	f.pass(10 * time.Minute)
	f.exec(`INSERT INTO notification_channels(id,name,kind,settings) VALUES ('other','Other','syslog','{"host":"other.example.test","port":6514}')`)
	in.ChannelIDs = []string{"other"}
	_, err := f.s.SaveRule(t.Context(), "admin", production.ID, in)
	checkRouting(t, err)
	f.busy(false)
	f.pass(10 * time.Minute)
	f.want("Resolved: 4 computers contact VERNIMP again")
	for _, m := range f.rec.messages {
		if text := m.plainText(); strings.Contains(text, "web-004") || strings.Contains(text, "web-005") {
			t.Errorf("the message names a computer of the former rule:\n%s", text)
		}
	}
}

func TestLateComputerIsToldDespiteHourlyReminders(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	in := f.rule.RuleInput
	in.ReminderHours = 1
	r, err := f.s.SaveRule(t.Context(), "admin", f.rule.ID, in)
	checkRouting(t, err)
	f.rule = r
	f.pass(5 * time.Second)
	f.stop(0, 4)
	f.pass(270 * time.Second)
	f.stop(4, 5)
	f.pass(8 * time.Minute)
	f.want("Failure: 4 computers do not contact VERNIMP", "Failure: web-004.example.test")
	f.pass(70 * time.Minute)
	f.want("Failure: 4 computers do not contact VERNIMP", "Failure: web-004.example.test", "Still open: 4 computers do not contact VERNIMP", "Still open: web-004.example.test")
}

// Only the outage that lasts is told, not the one before it.
func TestFailureOfAnEarlierOutageIsNotTold(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	f.busy(true)
	f.stop(0, 4)
	f.pass(10 * time.Minute)
	f.start(0, 4)
	f.pass(time.Hour)
	f.stop(0, 4)
	f.pass(10 * time.Minute)
	f.busy(false)
	f.pass(10 * time.Minute)
	f.want("Failure: 4 computers do not contact VERNIMP")
	f.start(0, 4)
	f.pass(10 * time.Minute)
	f.want("Failure: 4 computers do not contact VERNIMP", "Resolved: 4 computers contact VERNIMP again")
}

// A channel that gets only the ends keeps its hourly limit, also when another
// one was told of a second failure in that hour.
func TestChannelForEndsKeepsItsLimit(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.alsoTo("ends", RuleInput{Name: "Ends", Events: []string{Resolved}, Delivery: Immediately})
	f.pass(5 * time.Second)
	f.stop(0, 1)
	f.pass(50 * time.Minute)
	f.start(0, 1)
	f.pass(7 * time.Minute)
	f.stop(0, 1)
	f.pass(14 * time.Minute)
	f.start(0, 1)
	f.pass(10 * time.Minute)
	if a, b, c := f.sentTo("relay", Failure), f.sentTo("relay", Resolved), f.sentTo("ends", Resolved); a != 2 || b != 2 || c != 1 {
		t.Errorf("%d failures and %d ends, and %d ends on the other channel; want 2, 2 and 1", a, b, c)
	}
}

// A channel that was not told of the failure is not told of its end.
func TestEndWithoutAFailureIsNotTold(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	f.stop(0, 4)
	f.pass(10 * time.Minute)
	in := f.rule.RuleInput
	in.Name = "New"
	f.alsoTo("new", in)
	f.start(0, 4)
	f.pass(10 * time.Minute)
	if got, late := f.sentTo("relay", Resolved), f.sentTo("new", Resolved); got == 0 || late != 0 {
		t.Errorf("%d and %d messages", got, late)
	}
}

// The history is kept for 90 days. A computer can be silent for longer.
func TestEndAfterALongSilenceIsTold(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	in := f.rule.RuleInput
	in.ReminderHours = 0
	r, err := f.s.SaveRule(t.Context(), "admin", f.rule.ID, in)
	checkRouting(t, err)
	f.rule = r
	f.pass(5 * time.Second)
	f.stop(0, 4)
	f.pass(10 * time.Minute)
	f.clk.Advance(100 * 24 * time.Hour)
	f.pass(time.Minute)
	f.start(0, 4)
	f.pass(10 * time.Minute)
	f.want("Failure: 4 computers do not contact VERNIMP", "Resolved: 4 computers contact VERNIMP again")
	f.clk.Advance(100 * 24 * time.Hour)
	f.pass(time.Minute)
	var left int
	checkRouting(t, f.s.db.SQL().QueryRowContext(t.Context(), `SELECT count(*) FROM notification_outbox`).Scan(&left))
	if left != 0 {
		t.Errorf("%d messages are kept for ever", left)
	}
}

// Nobody knows whether the failure arrived, so its end is told.
func TestEndOfAnUncertainFailureIsTold(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 4} {
		f := newFleet(t, 20)
		f.pass(5 * time.Second)
		f.rec.result = Result{State: Unknown, Steps: []Step{}}
		f.stop(0, n)
		f.pass(10 * time.Minute)
		f.rec.result = Result{}.accepted()
		f.rec.messages = nil
		f.start(0, n)
		f.pass(10 * time.Minute)
		if got := f.told(); len(got) != 1 || !strings.HasPrefix(got[0], "Resolved: ") {
			t.Errorf("%d: %q", n, got)
		}
	}
}

// untilTold lets time pass until the first message was sent.
func (f *fleet) untilTold() {
	f.Helper()
	for range 200 {
		if len(f.told()) > 0 {
			return
		}
		f.pass(5 * time.Second)
	}
	f.Fatal("nothing was sent")
}

// The failure may have arrived, and its one replay is refused. Its end is told.
func TestEndAfterARefusedReplayIsTold(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 4} {
		f := newFleet(t, 20)
		f.s.kinds = []Kind{&replayReceiver{f.rec}}
		f.pass(5 * time.Second)
		f.rec.result = Result{State: Unknown, Steps: []Step{}}
		f.stop(0, n)
		f.untilTold()
		f.rec.result = Result{}.failed(Parked, "send", "notification_failed", "Refused.")
		f.pass(40 * time.Minute)
		if got := len(f.told()); got != 2 {
			t.Fatalf("%d: sent %d times, want the first and one replay", n, got)
		}
		f.rec.result = Result{}.accepted()
		f.rec.messages = nil
		f.start(0, n)
		f.pass(10 * time.Minute)
		if got := f.told(); len(got) != 1 || !strings.HasPrefix(got[0], "Resolved: ") {
			t.Errorf("%d: %q", n, got)
		}
	}
}

// A reminder that failed does not make the accepted failure disposable.
func TestEndIsToldAfterAFailedReminder(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	f.stop(0, 4)
	f.pass(10 * time.Minute)
	f.rec.result = Result{}.failed(Parked, "send", "notification_failed", "Refused.")
	f.clk.Advance(time.Duration(f.rule.ReminderHours) * time.Hour)
	f.pass(10 * time.Minute)
	f.clk.Advance(100 * 24 * time.Hour)
	f.pass(time.Minute)
	f.rec.result = Result{}.accepted()
	f.rec.messages = nil
	f.start(0, 4)
	f.pass(10 * time.Minute)
	if got := f.told(); !slices.Contains(got, "Resolved: 4 computers contact VERNIMP again") {
		t.Errorf("told %q", got)
	}
}

// An outage that was told and ended long ago is not ended again, although the
// failure of the next one never arrived.
func TestFormerFailureIsNotEndedTwice(t *testing.T) {
	t.Parallel()
	for name, first := range map[string]Result{"accepted": Result{}.accepted(), "refused replay": {State: Unknown, Steps: []Step{}}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFleet(t, 20)
			f.s.kinds = []Kind{&replayReceiver{f.rec}}
			refused := Result{}.failed(Parked, "send", "notification_failed", "Refused.")
			f.pass(5 * time.Second)
			f.rec.result = first
			f.stop(0, 1)
			f.untilTold()
			if first.State == Unknown {
				f.rec.result = refused
				f.pass(40 * time.Minute)
			}
			f.rec.result = Result{}.accepted()
			f.start(0, 1)
			f.pass(10 * time.Minute)
			f.clk.Advance(88 * 24 * time.Hour)
			f.pass(5 * time.Second)
			f.rec.result = refused
			f.stop(0, 1)
			f.pass(10 * time.Minute)
			f.clk.Advance(5 * 24 * time.Hour)
			f.pass(time.Minute)
			f.rec.result = Result{}.accepted()
			f.rec.messages = nil
			f.start(0, 1)
			f.pass(10 * time.Minute)
			if got := f.told(); len(got) != 0 {
				t.Errorf("told %q", got)
			}
		})
	}
}

// The receiver refuses for a while. Nothing is told that is over by then.
func TestRefusedFailureThatIsOverIsNotTold(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	f.rec.result = Result{}.failed(Retrying, "send", "notification_failed", "Refused.")
	f.stop(0, 4)
	f.pass(8 * time.Minute)
	f.start(0, 4)
	f.pass(10 * time.Second)
	f.rec.result = Result{}.accepted()
	f.rec.messages = nil
	f.pass(40 * time.Minute)
	if got := f.told(); !slices.Equal(got, nil) {
		t.Errorf("told %q", got)
	}
}

// shortSilence is over within the two minutes that its message waits.
func (f *fleet) shortSilence(n int) {
	f.Helper()
	f.stop(0, n)
	f.pass(6 * time.Minute)
	f.start(0, n)
	f.pass(4 * time.Minute)
}

// A silence that nobody was told of does not delay the next one.
func TestUntoldSilenceDoesNotDelayTheNext(t *testing.T) {
	t.Parallel()
	const failure = "Failure: 4 computers do not contact VERNIMP"
	for name, want := range map[string]struct {
		again func(*fleet) // what else receives the messages
		told  []string
	}{
		"one channel":    {func(*fleet) {}, []string{failure}},
		"two channels":   {func(f *fleet) { f.alsoTo("other", f.named("Other", Immediately)) }, []string{failure, failure}},
		"in a summary":   {func(f *fleet) { f.alsoTo("other", f.named("Other", Collected)) }, []string{failure}},
		"other one told": {func(f *fleet) { f.alsoTo("other", f.named("Other", Immediately)) }, []string{failure}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFleet(t, 20)
			want.again(f)
			f.pass(5 * time.Second)
			if name == "other one told" {
				// The other channel sends its message while this one is busy.
				f.busy(true)
				f.stop(0, 4)
				f.pass(8 * time.Minute)
				f.want(failure)
				f.start(0, 4)
				f.pass(10 * time.Second)
				f.busy(false)
				f.pass(8 * time.Minute)
				f.rec.messages = nil
			} else {
				f.shortSilence(4)
			}
			f.want()
			f.stop(0, 4)
			f.pass(7*time.Minute + 10*time.Second)
			f.want(want.told...)
		})
	}
}

// The next silence began before the channel was free to drop the first one.
func TestUntoldSilenceReleasesTheNext(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	f.busy(true)
	f.shortSilence(4)
	f.stop(0, 4)
	f.pass(6 * time.Minute)
	f.busy(false)
	f.pass(3 * time.Minute)
	f.want("Failure: 4 computers do not contact VERNIMP")
}

// A computer that keeps coming back in time is never mentioned.
func TestFlappingComputerIsNotTold(t *testing.T) {
	t.Parallel()
	const times = 15
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	for range times {
		f.stop(0, 1)
		f.pass(6 * time.Minute)
		f.start(0, 1)
		f.pass(time.Minute)
	}
	f.pass(10 * time.Minute)
	f.want()
	var rows, cancelled int
	checkRouting(t, f.s.db.SQL().QueryRowContext(t.Context(), `SELECT count(*),count(*) FILTER (WHERE state='cancelled') FROM notification_outbox`).Scan(&rows, &cancelled))
	if rows != cancelled || rows != 2*times {
		t.Errorf("%d messages, %d of them cancelled; want a failure and an end for each of %d times", rows, cancelled, times)
	}
}

// record returns what the channel was told about a computer.
func (f *fleet) record(channel string, i int) (told time.Time, open, ok bool) {
	f.Helper()
	var ms int64
	err := f.s.db.SQL().QueryRowContext(f.Context(), `SELECT told_ms,open FROM notification_silence WHERE channel_id=? AND host_id=?`, channel, hostID(i)).Scan(&ms, &open)
	if err != sql.ErrNoRows {
		checkRouting(f.T, err)
	}
	return store.T(ms), open, err == nil
}

// Computers that were told less than an hour ago do not go out with others that
// fall silent now.
func TestToldComputerWaitsForItsHour(t *testing.T) {
	t.Parallel()
	const failure, end = "Failure: 4 computers do not contact VERNIMP", "Resolved: 4 computers contact VERNIMP again"
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	f.stop(0, 4)
	f.untilTold()
	first := f.clk.Now()
	f.start(0, 4)
	f.pass(10 * time.Minute)
	f.stop(0, 8)
	f.pass(10 * time.Minute)
	f.want(failure, end, failure)
	if text := f.rec.messages[2].plainText(); strings.Contains(text, "web-003") || !strings.Contains(text, "web-004") {
		t.Errorf("the message names the wrong computers:\n%s", text)
	}
	f.pass(first.Add(time.Hour - time.Minute).Sub(f.clk.Now()))
	f.want(failure, end, failure)
	f.pass(2 * time.Minute)
	f.want(failure, end, failure, failure)
}

// Also not in the last two minutes of that hour, when others are due.
func TestToldComputerWaitsForTheWholeHour(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	f.stop(0, 4)
	f.untilTold()
	hour := f.clk.Now().Add(time.Hour)
	f.start(0, 4)
	f.pass(10 * time.Minute)
	f.stop(0, 4)
	f.pass(hour.Add(-8 * time.Minute).Sub(f.clk.Now()))
	f.stop(4, 8) // due a minute before the hour is over
	f.rec.messages = nil
	f.pass(hour.Add(-20 * time.Second).Sub(f.clk.Now()))
	f.want("Failure: 4 computers do not contact VERNIMP")
	if text := f.rec.messages[0].plainText(); strings.Contains(text, "web-003") {
		t.Errorf("the message names a computer that was told 59 minutes ago:\n%s", text)
	}
	f.pass(time.Minute)
	f.want("Failure: 4 computers do not contact VERNIMP", "Failure: 4 computers do not contact VERNIMP")
}

// A failure that an older version put off is told once after the upgrade.
func TestDeferredFailureIsToldAfterTheUpgrade(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	f.stop(0, 1)
	f.pass(6 * time.Minute)
	f.exec(`DELETE FROM notification_outbox`)
	f.exec(`INSERT INTO notification_deferred_alerts(object_type,object_id,condition,due_ms) VALUES('worker_host',?,?,?)`, hostID(0), conditionSilent, store.Ms(f.clk.Now().Add(time.Minute)))
	f.pass(2 * time.Hour)
	f.want("Failure: web-000.example.test")
}

// Nobody knows whether the end arrived. It is repeated once and then settled,
// also if the computer goes silent again before that.
func TestUncertainEndIsSettledOnce(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 4} {
		for _, again := range []bool{false, true} {
			f := newFleet(t, 20)
			f.s.kinds = []Kind{&replayReceiver{f.rec}}
			f.pass(5 * time.Second)
			f.stop(0, n)
			f.untilTold()
			f.rec.messages = nil
			f.start(0, n)
			f.pass(10 * time.Second)
			if again {
				f.stop(0, n) // the next alert opens just after the end was sent
			}
			f.rec.result = Result{State: Unknown, Steps: []Step{}}
			f.untilTold()
			f.rec.result = Result{}.accepted()
			f.pass(3 * time.Minute)
			want := 2
			if again {
				want = 1
			}
			f.start(0, n)
			f.pass(10 * time.Minute)
			if got := len(f.told()); got != want {
				t.Errorf("%d computers, again %v: the end was sent %d times, want %d: %q", n, again, got, want, f.told())
			}
		}
	}
}

// Two ends of one computer wait for the channel. Only the latest is told.
func TestOnlyTheLatestEndIsTold(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	f.stop(0, 1)
	f.untilTold()
	f.busy(true)
	f.start(0, 1)
	f.pass(10 * time.Second)
	f.shortSilence(1)
	f.pass(5 * time.Minute)
	f.busy(false)
	f.pass(10 * time.Minute)
	f.want("Failure: web-000.example.test", "Resolved: web-000.example.test")
}

// An end that was refused for good is still owed.
func TestRefusedEndIsToldLater(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 4} {
		f := newFleet(t, 20)
		f.pass(5 * time.Second)
		f.stop(0, n)
		f.untilTold()
		f.rec.result = Result{}.failed(Parked, "send", "notification_failed", "Refused.")
		f.start(0, n)
		f.pass(10 * time.Minute)
		f.rec.result = Result{}.accepted()
		f.rec.messages = nil
		f.shortSilence(n)
		f.pass(10 * time.Minute)
		if got := f.told(); len(got) != 1 || !strings.HasPrefix(got[0], "Resolved: ") {
			t.Errorf("%d: told %q", n, got)
		}
	}
}

// The server stops while it sends the failure, and another one goes on.
func TestEndIsToldAfterARestart(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 4} {
		f := newFleet(t, 20)
		f.pass(5 * time.Second)
		f.stop(0, n)
		f.untilTold()
		f.exec(`DELETE FROM notification_silence`)
		f.exec(`UPDATE notification_outbox SET state='sending' WHERE state='sent' AND (id IN (SELECT id FROM notification_outbox WHERE instr(event_id,'group:')=1) OR ?=1)`, n)
		f.exec(`UPDATE notification_outbox SET state='pending' WHERE state='sent'`)
		f.s.recovered = false
		f.rec.messages = nil
		f.pass(time.Minute)
		f.start(0, n)
		f.pass(10 * time.Minute)
		if got := f.told(); len(got) != 1 || !strings.HasPrefix(got[0], "Resolved: ") {
			t.Errorf("%d: told %q", n, got)
		}
	}
}

// A channel that is deleted, also while it sends, leaves nothing behind. The one
// that replaces it is told of what happens from then on.
func TestReplacedChannelStartsAnew(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	f.stop(0, 4)
	f.untilTold()
	in := f.rule.RuleInput
	f.exec(`INSERT INTO notification_channels(id,name,kind,settings) VALUES ('other','Other','syslog','{"host":"other.example.test","port":6514}')`)
	in.ChannelIDs = []string{"other"}
	_, err := f.s.SaveRule(t.Context(), "admin", f.rule.ID, in)
	checkRouting(t, err)
	checkRouting(t, f.s.DeleteChannel(t.Context(), "admin", "relay"))
	if _, _, ok := f.record("relay", 0); ok {
		t.Error("the record of a deleted channel is kept")
	}
	a := attempt{id: "late", channel: "relay", m: f.rec.messages[0]}
	f.exec(`INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,updated_ms,route_rule)
 SELECT 'late',channel_id,channel_name,event,'group:late',payload,actor,'sending',0,0,route_rule FROM notification_outbox WHERE instr(event_id,'group:')=1`)
	_, err = f.s.recordOutcome(t.Context(), finishedAttempt{a, Result{}.accepted()})
	checkRouting(t, err)
	if _, _, ok := f.record("relay", 0); ok {
		t.Error("a late outcome brings the record of a deleted channel back")
	}
	f.start(0, 4)
	f.pass(10 * time.Minute)
	f.stop(0, 4)
	f.pass(8 * time.Minute)
	f.want("Failure: 4 computers do not contact VERNIMP", "Failure: 4 computers do not contact VERNIMP")
}

// The record of a computer that was removed goes once its end was told and
// an hour has passed.
func TestRemovedComputerLeavesNoRecord(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	f.stop(0, 5)
	f.untilTold()
	told := f.clk.Now()
	if at, open, _ := f.record("relay", 0); !open || !at.Equal(told) {
		t.Fatalf("recorded %v, open %v; want %v, open", at, open, told)
	}
	f.revoke(0, true)
	f.pass(10 * time.Minute)
	if at, open, ok := f.record("relay", 0); !ok || open || !at.Equal(told) {
		t.Errorf("recorded %v, open %v, %v; want %v, ended", at, open, ok, told)
	}
	f.pass(told.Add(70 * time.Minute).Sub(f.clk.Now()))
	f.start(1, 5)
	f.pass(10 * time.Minute)
	if _, _, ok := f.record("relay", 0); ok {
		t.Error("the record of the removed computer is kept")
	}
}

// The throttle of all other alerts knows nothing of silent computers, except for
// those in summaries, which have no record.
func TestSilentComputersDoNotUseTheThrottle(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	f.stop(0, 4)
	f.untilTold()
	f.start(0, 4)
	f.pass(10 * time.Minute)
	f.stop(0, 4)
	f.pass(10 * time.Minute)
	var rows int
	checkRouting(t, f.s.db.SQL().QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM notification_alert_throttle)+(SELECT count(*) FROM notification_deferred_alerts)`).Scan(&rows))
	if rows != 0 {
		t.Errorf("%d rows", rows)
	}
}

// upgrade brings the record to what the migration makes of the outbox.
func (f *fleet) upgrade() {
	f.Helper()
	script, err := os.ReadFile("../store/migrations/0142_notification_silence.sql")
	checkRouting(f.T, err)
	f.exec(`DROP TABLE notification_silence`)
	f.exec(string(script))
}

// The upgrade comes while nobody knows whether the message about many computers
// arrived. All are back before it is repeated, or its repeat is refused.
func TestUncertainGroupHasAnEndAfterTheUpgrade(t *testing.T) {
	t.Parallel()
	refused := Result{}.failed(Parked, "send", "notification_failed", "Refused.")
	for name, steps := range map[string]func(*fleet){
		"before the repeat": func(f *fleet) { f.upgrade() },
		"refused before":    func(f *fleet) { f.rec.result = refused; f.pass(2 * time.Minute); f.upgrade() },
		"refused after":     func(f *fleet) { f.upgrade(); f.rec.result = refused; f.pass(2 * time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFleet(t, 20)
			f.s.kinds = []Kind{&replayReceiver{f.rec}}
			f.pass(5 * time.Second)
			f.rec.result = Result{State: Unknown, Steps: []Step{}}
			f.stop(0, 4)
			f.untilTold()
			steps(f)
			f.rec.result = Result{}.accepted()
			f.rec.messages = nil
			f.start(0, 4)
			f.pass(10 * time.Minute)
			f.want("Resolved: 4 computers contact VERNIMP again")
		})
	}
}

// Told, back, upgraded and silent again, all within the hour.
func TestHourlyLimitHoldsAcrossTheUpgrade(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	f.stop(0, 4)
	f.untilTold()
	hour := f.clk.Now().Add(time.Hour)
	f.start(0, 4)
	f.pass(10 * time.Minute)
	f.rec.messages = nil
	f.upgrade()
	f.stop(0, 4)
	f.pass(hour.Add(-time.Minute).Sub(f.clk.Now()))
	f.want()
	f.pass(2 * time.Minute)
	f.want("Failure: 4 computers do not contact VERNIMP")
}

// The first one is back when its message is due. The others went silent later
// and are back before theirs is.
func TestOnlyADueFailureTakesOthersAlong(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	f.stop(0, 1)
	f.pass(110 * time.Second)
	f.stop(1, 5)
	f.pass(210 * time.Second)
	f.start(0, 1)
	f.pass(110 * time.Second)
	f.start(1, 5)
	f.pass(10 * time.Minute)
	f.want()
}

// A rule that asks only for ends gets the latest one, also when the one before
// it was withdrawn, and at most one in an hour.
func TestChannelForEndsGetsTheLatest(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	ends := f.rule.RuleInput
	ends.Events, ends.ReminderHours = []string{Resolved}, 0
	_, err := f.s.SaveRule(t.Context(), "admin", f.rule.ID, ends)
	checkRouting(t, err)
	f.pass(5 * time.Second)
	f.stop(0, 1)
	f.pass(6 * time.Minute)
	f.start(0, 1)
	f.pass(5 * time.Second)
	f.stop(0, 1) // the next alert opens when the end of the first is due
	f.pass(6 * time.Minute)
	f.want()
	f.start(0, 1)
	f.pass(6 * time.Minute)
	f.want("Resolved: web-000.example.test")
	f.shortSilence(1)
	f.pass(40 * time.Minute)
	f.want("Resolved: web-000.example.test")
	f.pass(20 * time.Minute)
	f.want("Resolved: web-000.example.test", "Resolved: web-000.example.test")
	f.shortSilence(1)
	f.pass(10 * time.Minute)
	f.want("Resolved: web-000.example.test", "Resolved: web-000.example.test")
}

// A new channel has two rules. One of them asks only for ends.
func TestRuleForEndsCountsBesideOthers(t *testing.T) {
	t.Parallel()
	for _, first := range []bool{false, true} {
		f := newFleet(t, 20)
		f.pass(5 * time.Second)
		f.stop(0, 4)
		f.untilTold()
		// The order of the rules is that of their ids.
		rs := []Rule{f.alsoTo("new", f.named("One", Immediately)), f.alsoTo("new", f.named("Two", Immediately))}
		slices.SortFunc(rs, func(a, b Rule) int { return strings.Compare(a.ID, b.ID) })
		ends := rs[1]
		if first {
			ends = rs[0]
		}
		ends.Events, ends.ReminderHours = []string{Resolved}, 0
		_, err := f.s.SaveRule(t.Context(), "admin", ends.ID, ends.RuleInput)
		checkRouting(t, err)
		f.start(0, 4)
		f.pass(10 * time.Minute)
		if n := f.sentTo("new", Resolved); n == 0 {
			t.Errorf("rule for ends first %v: no end", first)
		}
	}
}

// One rule sends the failures and another one the ends. Each failure has its
// end, also when two ends are less than an hour apart.
func TestSeparateRulesForFailuresAndEnds(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	in := f.rule.RuleInput
	in.Events = []string{Failure}
	_, err := f.s.SaveRule(t.Context(), "admin", f.rule.ID, in)
	checkRouting(t, err)
	f.alsoTo("relay", RuleInput{Name: "Ends", Events: []string{Resolved}, Delivery: Immediately})
	f.pass(5 * time.Second)
	f.stop(0, 1)
	f.pass(50 * time.Minute)
	f.start(0, 1)
	f.pass(7 * time.Minute)
	f.stop(0, 1)
	f.pass(14 * time.Minute)
	f.start(0, 1)
	f.pass(10 * time.Minute)
	f.want("Failure: web-000.example.test", "Resolved: web-000.example.test", "Failure: web-000.example.test", "Resolved: web-000.example.test")
}
