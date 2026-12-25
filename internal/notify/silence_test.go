package notify

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// fleet is a set of computers that contact the server until they are stopped.
// It raises and closes their alerts as the server does.
type fleet struct {
	*testing.T
	s       *Service
	clk     *clock.Fake
	rec     *routingReceiver
	stopped map[int]time.Time
	open    map[int]bool
	n       int
	rule    Rule
}

func newFleet(t *testing.T, n int, networks ...string) *fleet {
	s, clk, rec, r := groupFixture(t, n)
	f := &fleet{T: t, s: s, clk: clk, rec: rec, n: n, rule: r, stopped: map[int]time.Time{}, open: map[int]bool{}}
	for i := range n {
		if len(networks) > 0 {
			f.exec(`UPDATE worker_hosts SET address=? WHERE id=?`, fmt.Sprintf(networks[i%len(networks)], i%200+1), hostID(i))
		}
	}
	f.receives("")
	return f
}

// receives sets the environment of the rule. Without one it receives everything.
func (f *fleet) receives(environment string) {
	f.Helper()
	in := f.rule.RuleInput
	in.Environment = environment
	r, err := f.s.SaveRule(f.Context(), "admin", f.rule.ID, in)
	checkRouting(f.T, err)
	f.rule = r
}

func hostID(i int) string { return fmt.Sprintf("h%03d", i) }

func (f *fleet) exec(query string, args ...any) {
	f.Helper()
	_, err := f.s.db.SQL().ExecContext(f.Context(), query, args...)
	checkRouting(f.T, err)
}

// pass lets the time go by in steps, with a sweep and a tick in each.
func (f *fleet) pass(d time.Duration) {
	f.Helper()
	const step = 5 * time.Second
	for ; d > 0; d -= step {
		f.sweep(step)
		checkRouting(f.T, f.s.Tick(f.Context()))
	}
}

// sweep opens and closes the alerts that are due after d.
func (f *fleet) sweep(d time.Duration) {
	f.Helper()
	f.clk.Advance(d)
	now := f.clk.Now()
	f.exec(`UPDATE worker_hosts SET last_seen_ms=? WHERE id NOT IN (SELECT value FROM json_each(?))`, store.Ms(now), f.gone())
	// One transaction for all, as in the sweep of the server.
	checkRouting(f.T, f.s.db.Tx(f.Context(), func(tx *sql.Tx) (err error) {
		for i := 0; i < f.n && err == nil; i++ {
			at, gone := f.stopped[i]
			switch {
			case gone && !f.open[i] && now.Sub(at) >= 5*time.Minute:
				f.open[i] = true
				err = f.s.aud.RaiseAlertWithEvidence(f.Context(), tx, "worker_host", hostID(i), conditionSilent, "silent", map[string]any{"lastSeen": date(at)})
			case !gone && f.open[i]:
				delete(f.open, i)
				err = f.s.aud.CloseAlert(f.Context(), tx, "worker_host", hostID(i), conditionSilent)
			}
		}
		return err
	}))
}

// busy keeps the channel from sending, as a slow message does.
func (f *fleet) busy(yes bool) {
	f.Helper()
	if yes {
		f.exec(`INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,updated_ms) VALUES('slow','relay','Relay','test','slow','{}','system','sending',0,0)`)
	} else {
		f.exec(`DELETE FROM notification_outbox WHERE id='slow'`)
	}
}

// revoke closes the alert as the server does when a person revokes a computer.
func (f *fleet) revoke(i int, remove bool) {
	f.Helper()
	delete(f.stopped, i)
	delete(f.open, i)
	f.exec(`UPDATE worker_hosts SET state='revoked' WHERE id=?`, hostID(i))
	checkRouting(f.T, f.s.aud.CloseAlertWithReason(f.Context(), f.s.db.SQL(), "worker_host", hostID(i), conditionSilent, "host_revoked"))
	if remove {
		f.exec(`DELETE FROM worker_hosts WHERE id=?`, hostID(i))
	}
}

func (f *fleet) gone() string {
	ids := []string{}
	for i := range f.stopped {
		ids = append(ids, hostID(i))
	}
	raw, err := jsonText(ids)
	checkRouting(f.T, err)
	return raw
}

func (f *fleet) stop(from, to int) {
	for i := from; i < to; i++ {
		f.stopped[i] = f.clk.Now()
	}
}

func (f *fleet) start(from, to int) {
	for i := from; i < to; i++ {
		delete(f.stopped, i)
	}
}

// told returns the subjects of the messages since the last call.
func (f *fleet) told() (list []string) {
	for _, m := range f.rec.messages {
		list = append(list, m.Subject)
	}
	return list
}

func (f *fleet) want(subjects ...string) {
	f.Helper()
	if got := f.told(); !slices.Equal(got, subjects) {
		f.Fatalf("messages %q, want %q", got, subjects)
	}
}

func (f *fleet) says(m Message, parts ...string) {
	f.Helper()
	text := m.plainText()
	for _, p := range parts {
		if !strings.Contains(text, p) {
			f.Errorf("the message does not say %q:\n%.900s", p, text)
		}
	}
}

func TestSilentTogether(t *testing.T) {
	t.Parallel()
	at := func(minutes ...int) (list []time.Time) {
		for _, m := range minutes {
			list = append(list, time.Unix(0, 0).Add(time.Duration(m)*time.Minute))
		}
		return
	}
	for _, c := range []struct {
		opened []time.Time
		want   string
	}{
		{at(), "[]"},
		{at(0, 1, 2), "[]"},
		{at(3, 0, 2, 1), "[[1 3 2 0]]"},
		{at(0, 9, 18, 27), "[[0 1 2 3]]"}, // spread, but without a longer pause
		{at(0, 1, 2, 14), "[]"},           // three, and one much later
		{at(0, 1, 2, 3, 60, 61, 62, 63, 200), "[[0 1 2 3] [4 5 6 7]]"},
	} {
		if got := fmt.Sprint(SilentTogether(c.opened)); got != c.want {
			t.Errorf("%v: %s, want %s", c.opened, got, c.want)
		}
	}
}

// Computers that go silent one after another over some minutes are one message,
// and so is their return.
func TestSilentComputersAreOneMessage(t *testing.T) {
	t.Parallel()
	for _, n := range []int{5, 60} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			t.Parallel()
			f := newFleet(t, n)
			f.pass(time.Minute)
			for i := range n {
				f.stop(i, i+1)
				if i%max(n/10, 1) == 0 {
					f.pass(10 * time.Second)
				}
			}
			f.pass(12 * time.Minute)
			f.want(fmt.Sprintf("Failure: %d computers do not contact VERNIMP", n))
			f.says(f.rec.messages[0], "No contact since 1 January 2026, 00:01 UTC", "probably at this server or in front of it", "Open Settings, Server settings and check the address and port for agents", "/#settings/server/listeners?setting=worker_listen", "web-000.example.test")

			f.rec.messages = nil
			for i := range n {
				f.start(i, i+1)
				if i%max(n/10, 1) == 0 {
					f.pass(15 * time.Second)
				}
			}
			f.pass(10 * time.Minute)
			f.want(fmt.Sprintf("Resolved: %d computers contact VERNIMP again", n))
			f.says(f.rec.messages[0], "Their alerts are no longer open.", "Open the list of silent computers")
		})
	}
}

func TestThreeSilentComputersStayThreeMessages(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(time.Minute)
	f.stop(0, 3)
	f.pass(7*time.Minute + 20*time.Second)
	f.want("Failure: web-000.example.test", "Failure: web-001.example.test", "Failure: web-002.example.test")
}

// Some follow after the message has gone out. They share one, minutes later.
func TestLateSilentComputersShareAMessage(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 40)
	f.pass(time.Minute)
	f.stop(0, 20)
	f.pass(8 * time.Minute)
	f.want("Failure: 20 computers do not contact VERNIMP")
	f.stop(20, 25)
	f.pass(8 * time.Minute)
	f.want("Failure: 20 computers do not contact VERNIMP", "Failure: 5 computers do not contact VERNIMP")
}

// A computer that is back before its message was sent is not mentioned at all.
func TestShortSilenceInACrowdIsNotTold(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 40)
	f.pass(time.Minute)
	f.stop(0, 20)
	f.pass(7 * time.Minute)
	f.stop(20, 23)
	f.pass(6 * time.Minute)
	f.start(20, 23)
	f.pass(2 * time.Hour)
	for _, m := range f.rec.messages {
		if text := m.plainText(); strings.Contains(text, "web-021") {
			t.Errorf("%s names a computer that was back in time", m.Subject)
		}
	}
}

func TestSilentRemindersAreOneMessage(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 250)
	f.pass(10 * time.Second)
	f.stop(0, 250)
	f.pass(8 * time.Minute)
	f.pass(2*time.Hour + time.Minute)
	f.want("Failure: 250 computers do not contact VERNIMP", "Still open: 250 computers do not contact VERNIMP")
}

func TestWhatSilentComputersHaveInCommon(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 40, "192.0.2.%d", "198.51.100.%d")
	f.pass(time.Minute)
	hosts := func(step, from, to int) (ids []string) {
		for i := from; i < to; i += step {
			ids = append(ids, hostID(i))
		}
		return
	}
	silent := func(ids []string, evidence map[string]any) {
		f.exec(`UPDATE alerts SET state='closed'`)
		f.exec(`UPDATE worker_hosts SET last_seen_ms=?`, store.Ms(f.clk.Now()))
		for _, id := range ids {
			checkRouting(t, f.s.aud.RaiseAlert(t.Context(), f.s.db.SQL(), "worker_host", id, conditionSilent, "silent"))
			checkRouting(t, store.SetAlertEvidence(t.Context(), f.s.db.SQL(), "worker_host", id, conditionSilent, evidence))
		}
	}
	admin := true
	check := func(name string, ids []string, page string, parts ...string) {
		t.Helper()
		got, err := f.s.Silence(t.Context(), f.s.db.SQL(), ids, admin, false)
		checkRouting(t, err)
		text := got.Title + ". " + got.Summary + " " + got.NextStep
		for _, p := range parts {
			if !strings.Contains(text, p) {
				t.Errorf("%s: %q is not in %q", name, p, text)
			}
		}
		if got.Page != page {
			t.Errorf("%s leads to %s, want %s", name, got.Page, page)
		}
	}
	all := hosts(1, 0, 40)
	silent(all, nil)
	check("everybody", all, agentPort, "40 computers do not contact VERNIMP.", "probably at this server", "Open Settings, Server settings")
	// Another team's silent computers are neither counted nor named.
	check("a part of everybody", hosts(1, 0, 10), agentPort, "10 computers do not contact VERNIMP.")
	f.s.linkHint = "tenant-one"
	check("everybody of a tenant", all, silentHostList, "No other computer of this tenant", "ask the server administrator")
	f.s.linkHint, admin = "", false
	check("everybody for a viewer", all, silentHostList, "probably at this server", "ask the server administrator")
	admin = true
	even := hosts(2, 0, 40)
	silent(even, nil)
	check("a network", even, silentHostList, "All are in 192.0.2.0/24, where no other computer has contact.", "Check the connection, the firewall rules and the route")
	silent(append(slices.Clone(even), "h001"), nil)
	check("most of them in a network", append(slices.Clone(even), "h001"), silentHostList, "20 of them are in 192.0.2.0/24")
	silent(hosts(1, 0, 20), nil)
	check("mixed", hosts(1, 0, 20), silentHostList, "They are in 2 networks. Other computers still have contact.", "Look for what these computers have in common")
	silent(hosts(2, 0, 20), nil)
	check("a part of a network", hosts(2, 0, 20), silentHostList, "Other computers in the same network still have contact.")
	silent(even, map[string]any{"address": "192.0.2.1"})
	check("refused", even, agentNetworks, "All ask from an address in no network that is allowed for agents", "add the network of these computers")
}

// A rule for one environment neither counts nor names what it does not cover.
func TestCrowdStaysInsideTheRule(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.receives("lab")
	f.exec(`UPDATE worker_hosts SET environment='production' WHERE id>='h010'`)
	f.pass(time.Minute)
	f.stop(0, 20)
	f.pass(10 * time.Minute)
	f.want("Failure: 10 computers do not contact VERNIMP")
	f.start(1, 10)
	f.pass(15 * time.Minute)
	f.want("Failure: 10 computers do not contact VERNIMP", "Resolved: 9 computers contact VERNIMP again")
	for _, m := range f.rec.messages {
		if strings.Contains(m.plainText(), "web-01") {
			t.Errorf("%q names a computer outside its rule", m.Subject)
		}
	}
}

func TestSummaryHasOneLineForSilentComputers(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 150)
	f.pass(10 * time.Second)
	f.stop(0, 150)
	f.pass(6 * time.Minute)
	var cut bool
	items, err := f.s.openDigestAlerts(t.Context(), f.s.db.SQL(), Rule{}, &cut)
	checkRouting(t, err)
	if len(items) != 1 || cut || items[0].Detail != "150 computers do not contact VERNIMP" || items[0].Object.Name != "Computers" {
		t.Fatalf("%d entries, cut %v, first %+v", len(items), cut, items[0])
	}
}

// steadyClock goes on by a millisecond whenever somebody reads it.
type steadyClock struct{ *clock.Fake }

func (c steadyClock) Now() time.Time {
	c.Advance(time.Millisecond)
	return c.Fake.Now()
}

func TestSilenceIsToldWhileTheClockRuns(t *testing.T) {
	t.Parallel()
	for n, want := range map[int]string{1: "Failure: web-000.example.test", 5: "Failure: 5 computers do not contact VERNIMP"} {
		f := newFleet(t, 20)
		f.pass(5 * time.Second)
		f.s.clk = steadyClock{f.clk}
		f.stop(0, n)
		f.pass(8 * time.Minute)
		f.want(want)
	}
}

// The server restarts with messages in the queue, and the computers are back
// before the first of them goes out.
func TestSilenceThatIsOverIsNotTold(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 4} {
		f := newFleet(t, 20)
		f.pass(5 * time.Second)
		f.stop(0, n)
		f.sweep(5 * time.Minute)
		f.start(0, n)
		f.sweep(5 * time.Second)
		f.pass(15 * time.Minute)
		f.want()
	}
}

// Whoever was told of a failure is told of its end, whatever happens between.
func TestToldSilenceAlwaysHasAnEnd(t *testing.T) {
	t.Parallel()
	const failure, end = "Failure: 4 computers do not contact VERNIMP", "Resolved: 4 computers contact VERNIMP again"
	begin := func(t *testing.T) *fleet {
		f := newFleet(t, 20)
		f.pass(5 * time.Second)
		f.stop(0, 4)
		f.pass(8 * time.Minute)
		f.want(failure)
		return f
	}
	t.Run("silent again while the channel is busy", func(t *testing.T) {
		t.Parallel()
		f := begin(t)
		f.busy(true)
		f.start(0, 4)
		f.pass(time.Minute)
		f.stop(0, 4)
		f.pass(6 * time.Minute)
		f.busy(false)
		f.pass(time.Minute)
		f.want(failure)
		f.start(0, 4)
		f.pass(10 * time.Minute)
		f.want(failure, end)
	})
	t.Run("told again before the first end went out", func(t *testing.T) {
		t.Parallel()
		f := begin(t)
		f.busy(true)
		f.start(0, 4)
		f.pass(time.Minute)
		f.stop(0, 4)
		f.pass(6 * time.Minute)
		f.busy(false)
		f.pass(time.Hour)
		f.want(failure, failure)
		f.start(0, 4)
		f.pass(10 * time.Minute)
		f.want(failure, failure, end)
		f.says(f.rec.messages[2], "- web-003.example.test")
		if n := len(f.rec.messages[2].Group.Alerts); n != 4 {
			t.Errorf("the end of 4 computers lists %d", n)
		}
	})
	t.Run("told again shortly after the first end", func(t *testing.T) {
		t.Parallel()
		f := begin(t)
		f.pass(40 * time.Minute)
		f.start(0, 4)
		f.pass(6 * time.Minute)
		f.want(failure, end)
		f.stop(0, 4)
		f.pass(17 * time.Minute)
		f.want(failure, end, failure)
		f.start(0, 4)
		f.pass(10 * time.Minute)
		f.want(failure, end, failure, end)
	})
}

// What is said to the reader of a rule for one environment is the same,
// whatever the computers outside of it do.
func TestLimitedRuleLearnsNothingOfOthers(t *testing.T) {
	t.Parallel()
	var texts, summaries []string
	for _, hidden := range []string{"192.0.2.99", "198.51.100.99", "silent", "late"} {
		f := newFleet(t, 6)
		f.receives("lab")
		f.exec(`UPDATE worker_hosts SET environment='production' WHERE id>='h004'`)
		f.pass(5 * time.Second)
		f.stop(0, 4)
		switch hidden {
		case "silent":
			f.stop(4, 6)
		case "late":
			f.pass(2 * time.Minute)
			f.stop(4, 6)
			f.pass(3 * time.Minute)
		default:
			f.exec(`UPDATE worker_hosts SET address=? WHERE id>='h004'`, hidden)
		}
		f.pass(7*time.Minute + 10*time.Second - f.clk.Now().Sub(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)))
		f.want("Failure: 4 computers do not contact VERNIMP")
		f.says(f.rec.messages[0], "All are in 192.0.2.0/24.")
		texts = append(texts, f.rec.messages[0].Cause.Summary+f.rec.messages[0].NextAction+f.rec.messages[0].URL)
		var cut bool
		items, err := f.s.openDigestAlerts(t.Context(), f.s.db.SQL(), f.rule, &cut)
		checkRouting(t, err)
		if len(items) != 1 {
			t.Fatalf("%d entries in the summary", len(items))
		}
		summaries = append(summaries, items[0].Cause.Summary+items[0].URL)
	}
	for _, list := range [][]string{texts, summaries} {
		for _, text := range list {
			if text != list[0] || strings.Contains(strings.ToLower(text), "other computer") {
				t.Errorf("%q, and with another computer elsewhere %q", list[0], text)
			}
		}
	}
}

// Only a contact is a return.
func TestRevokedComputerIsNotBack(t *testing.T) {
	t.Parallel()
	for _, environment := range []string{"", "lab"} {
		for _, remove := range []bool{false, true} {
			f := newFleet(t, 20)
			f.receives(environment)
			f.pass(5 * time.Second)
			f.stop(0, 4)
			f.pass(8 * time.Minute)
			f.rec.messages = nil
			f.revoke(0, remove)
			f.pass(time.Minute)
			f.start(1, 4)
			f.pass(10 * time.Minute)
			f.want("Resolved: 3 computers contact VERNIMP again")
			f.says(f.rec.messages[0], "Computers that were revoked or removed: 1.", "- web-000.example.test")

			f.stop(4, 8)
			f.pass(8 * time.Minute)
			f.rec.messages = nil
			for i := 4; i < 8; i++ {
				f.revoke(i, remove)
			}
			f.pass(10 * time.Minute)
			f.want("Resolved: 4 computers")
			if text := f.rec.messages[0].plainText(); strings.Contains(text, "again") || !strings.Contains(text, "web-007") {
				t.Errorf("four revoked computers:\n%.500s", text)
			}
		}
	}
}

// A joint message about computers that are all silent now is true, also when
// they stopped at different times.
func TestOutagesThatWaitForTheChannelShareAMessage(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 20)
	f.pass(5 * time.Second)
	f.busy(true)
	f.stop(0, 4)
	f.pass(30 * time.Minute)
	f.stop(4, 9)
	f.pass(10 * time.Minute)
	f.busy(false)
	f.pass(time.Minute)
	f.want("Failure: 9 computers do not contact VERNIMP")
	f.says(f.rec.messages[0], "They stopped one after another.")
}

func TestSummaryOfEventsCountsComputers(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 2010)
	at := f.clk.Now()
	collect := func(event string, from, to int, minutes int) {
		t.Helper()
		severity := "error"
		if event == Resolved {
			severity = "info"
		}
		f.exec(`WITH RECURSIVE n(i) AS (SELECT ?1 UNION ALL SELECT i+1 FROM n WHERE i<?2-1)
 INSERT INTO notification_collected(rule_id,event_id,occurred_ms,payload)
 SELECT ?3,?4||?5||'-'||i,?6,json_object('event',?4,'occurred_at',?7,'object',json_object('type','worker_host','id',printf('h%03d',i),'name','web'),'cause',json_object('code','host_silent','severity',?8)) FROM n`,
			from, to, f.rule.ID, event, minutes, store.Ms(at)+int64(minutes)*60000, at.Add(time.Duration(minutes)*time.Minute).Format(time.RFC3339), severity)
	}
	read := func() (subjects []string, cut bool) {
		t.Helper()
		items, err := f.s.collectedDigestEvents(t.Context(), f.s.db.SQL(), f.rule, 0, store.Ms(at.Add(24*time.Hour)), &cut)
		checkRouting(t, err)
		for _, item := range items {
			subjects = append(subjects, item.Detail)
		}
		f.exec(`DELETE FROM notification_collected`)
		return
	}
	collect(Failure, 0, 2000, 0)
	collect(Resolved, 0, 2000, 20)
	collect(Failure, 0, 2000, 80)
	if got, cut := read(); !cut {
		t.Errorf("6,000 events were cut to %q without a word", got)
	}
	// h000 goes silent twice in one crowd.
	for i, minutes := range []int{0, 9, 18, 27, 36, 45, 54} {
		collect(Failure, i, i+1, minutes)
	}
	collect(Failure, 0, 1, 61)
	if got, _ := read(); !slices.Equal(got, []string{"Failure: 7 computers lost contact"}) {
		t.Errorf("7 computers are %q", got)
	}
	// One that was revoked is not back.
	checkRouting(t, f.s.aud.RaiseAlert(t.Context(), f.s.db.SQL(), "worker_host", "h004", conditionSilent, "silent"))
	f.revoke(4, false)
	f.exec(`DELETE FROM notification_collected`)
	collect(Resolved, 0, 5, 0)
	if got, _ := read(); len(got) != 2 || !slices.Contains(got, "Resolved: 4 computers contact VERNIMP again") {
		t.Errorf("4 returns and a revoked computer are %q", got)
	}
}
