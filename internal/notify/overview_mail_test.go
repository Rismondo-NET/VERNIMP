package notify

import (
	"context"
	"database/sql"
	"net/mail"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/mailframe"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type overviewFacts struct {
	answer  Overview
	windows []OverviewWindow
	reading func()
}

func (f *overviewFacts) Overview(_ context.Context, w OverviewWindow) Overview {
	f.windows = append(f.windows, w)
	if f.reading != nil {
		f.reading()
	}
	o := f.answer
	o.OverviewWindow = w
	return o
}

// channelReceiver answers for each channel on its own.
type channelReceiver struct {
	Kind
	mu       sync.Mutex
	messages map[string][]Message
	refuse   map[string]bool
}

func (r *channelReceiver) send(_ context.Context, _ transport, p profile, m Message) Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.messages[p.ID] = append(r.messages[p.ID], m)
	if r.refuse[p.ID] {
		return Result{}.failed(Parked, "message", "notification_message_invalid", "Refused.")
	}
	return Result{}.accepted()
}

func fakeClock(s *Service) *clock.Fake { return s.clk.(*clock.Fake) }

func part(items ...OverviewItem) OverviewPart { return OverviewPart{Count: len(items), Items: items} }

func weeklyInput(channels ...string) RuleInput {
	monday := int(time.Monday)
	return RuleInput{Name: "Weekly", Events: []string{Summary, Success}, ChannelIDs: channels, Delivery: Collected,
		Schedule: &Schedule{Frequency: "weekly", TimeZone: "Europe/Vienna", Weekday: &monday, Hour: 7}}
}

func overviewFixture(t *testing.T) (*Service, *overviewFacts, Schedule) {
	t.Helper()
	s, _, _ := routingFixture(t)
	s.publicURL = "https://vernimp.example.test"
	facts := &overviewFacts{}
	s.Overview = facts
	return s, facts, *weeklyInput("relay").Schedule
}

func TestOverviewMailSaysTheAnswerFirst(t *testing.T) {
	s, _, schedule := overviewFixture(t)
	from := time.Date(2026, 12, 28, 6, 0, 0, 0, time.UTC)
	w := OverviewWindow{From: from, Through: from.AddDate(0, 0, 7), Next: from.AddDate(0, 0, 14)}
	end, due := w.Through.AddDate(0, 0, 4), w.Through.Add(17*time.Hour+30*time.Minute) // in Vienna the next day
	done := part(OverviewItem{Title: "app.example.test", Text: "was renewed and delivered to edge-01, seen live", URL: "certificates/a"})
	coming := part(OverviewItem{Title: "vpn.example.test", Text: "renews by itself", At: &due, URL: "certificates/b"})
	for name, tc := range map[string]struct {
		o       Overview
		subject string
		first   string // line of the text
		want    []string
		never   []string
	}{
		"nothing at all": {Overview{}, "VERNIMP: nothing needs you", "Nothing needs you.",
			[]string{"Nothing was renewed or delivered since Monday, 28 December, and nothing is due until Monday, 11 January."}, []string{"* ", "Not read"}},
		"all is well": {Overview{Done: done, Coming: coming}, "VERNIMP: nothing needs you", "Nothing needs you.",
			[]string{"app.example.test was renewed and delivered to edge-01, seen live.", "vpn.example.test renews by itself on Tuesday, 5 January.", "https://vernimp.example.test/#certificates/b"}, []string{"Not read"}},
		"somebody is needed": {Overview{FirstEnd: &end, Done: done, Needs: OverviewPart{Count: 14, Items: slices.Repeat([]OverviewItem{{Title: "edge-01 does not answer", Text: "3 certificates depend on it.", URL: "systems/e", Page: "system"}}, 14)}},
			"VERNIMP: 14 things need you, the first certificate ends on 8 January", "14 things need you.",
			[]string{"The first certificate ends on Friday, 8 January.", "Open system: https://vernimp.example.test/#systems/e", "4 more\n  https://vernimp.example.test/#overview"}, []string{"Nothing needs you"}},
		"one thing":          {Overview{Needs: part(OverviewItem{Title: "x", Page: "job"})}, "VERNIMP: 1 thing needs you", "1 thing needs you.", nil, nil},
		"the answer is open": {Overview{Needs: OverviewPart{Unread: true}, Coming: OverviewPart{Unread: true}}, "VERNIMP: what needs you could not be read", "What needs you could not be read.", []string{"Not read: what needs you, what comes next."}, []string{"othing needs you", "nothing is due"}},
		"a source is silent": {Overview{Done: OverviewPart{Unread: true}, Coming: coming}, "VERNIMP: not everything could be read", "Not everything could be read.", []string{"What was read needs nobody.", "Not read: what was renewed and delivered."}, []string{"othing needs you", "othing was renewed"}},
	} {
		t.Run(name, func(t *testing.T) {
			o := tc.o
			o.OverviewWindow, o.Schedule = w, schedule
			got, err := s.PreviewOverview(t.Context(), Rule{RuleInput: RuleInput{Schedule: &schedule}}, o)
			checkRouting(t, err)
			first, _, _ := strings.Cut(got.Text, "\n")
			if got.Subject != tc.subject || first != tc.first || !strings.Contains(got.HTML, ">"+tc.first+"</h1>") {
				t.Fatalf("%q, %q\n%s", got.Subject, first, got.HTML)
			}
			for _, want := range append(tc.want, "Sent every Monday at 07:00 (Europe/Vienna).", "https://vernimp.example.test/#reports/weekly") {
				if !strings.Contains(got.Text, want) {
					t.Errorf("the text lacks %q:\n%s", want, got.Text)
				}
			}
			for _, never := range tc.never {
				if strings.Contains(got.Text, never) || strings.Contains(got.HTML, never) {
					t.Errorf("the mail says %q:\n%s", never, got.Text)
				}
			}
			// Nothing is loaded from anywhere, and it has a dark form.
			// Its only picture is inside.
			html, logo := mailframe.Parts(got.HTML, "logo.nmsg_1@vernimp.invalid")
			html = strings.Replace(html, `<img src="cid:logo.nmsg_1@vernimp.invalid"`, "", 1)
			if logo == nil {
				t.Error("no logo")
			}
			for _, never := range []string{"<img", "src=", "url(", "<link", "@import", "<script", "ZgotmplZ"} {
				if strings.Contains(html, never) {
					t.Errorf("the mail contains %s", never)
				}
			}
			if !strings.Contains(got.HTML, "prefers-color-scheme:dark") {
				t.Error("no dark form")
			}
		})
	}
}

// A name comes from outside. It is text in the mail, never markup or a header.
func TestOverviewMailKeepsNamesAsText(t *testing.T) {
	s, _, schedule := overviewFixture(t)
	o := Overview{Schedule: schedule, Needs: part(OverviewItem{Title: "<b>a\r\nBcc: x@example.test", Text: "<script>", URL: "certificates/a", Page: "certificate"})}
	got, err := s.PreviewOverview(t.Context(), Rule{RuleInput: RuleInput{Schedule: &schedule}}, o)
	checkRouting(t, err)
	if strings.Contains(got.HTML, "<b>") || strings.Contains(got.HTML, "<script>") || strings.Contains(got.Text, "\nBcc") || strings.ContainsAny(got.Subject, "\r\n") {
		t.Fatal(got.Text, got.HTML)
	}
}

// The console may quote what a device said. The mail has the sentence that a
// failure message has.
func TestOverviewMailQuotesNoDevice(t *testing.T) {
	s, _, schedule := overviewFixture(t)
	a := store.Alert{ObjectType: "certificate", ObjectID: "a", Condition: cause.IssuanceFailed, Message: "device said hunter2",
		RenewalEvidence: map[string]any{"detail": "device said hunter2"}}
	got, err := s.PreviewOverview(t.Context(), Rule{RuleInput: RuleInput{Schedule: &schedule}}, Overview{Needs: part(OverviewItem{Title: "Alpha could not be renewed", Alert: &a, Page: "certificate"})})
	checkRouting(t, err)
	if m, err := s.alert(t.Context(), s.db.SQL(), a.ObjectType, a.ObjectID, a.Condition, a.RenewalEvidence); err != nil || m.Cause.Summary == "" || !strings.Contains(got.Text, m.Cause.Summary) || strings.Contains(got.Text+got.HTML, "hunter2") {
		t.Fatal(err, got.Text)
	}
}

func TestOverviewMailHasTwoFormsAndNoAttachment(t *testing.T) {
	s, _, schedule := overviewFixture(t)
	m := Message{ID: "nmsg_1", Overview: &Overview{Schedule: schedule}}
	checkRouting(t, s.addOverview(&profile{}, &m))
	to := []*mail.Address{{Address: "ops@example.test"}}
	raw, err := mailBytes(m, to[0], to, s.clk.Now())
	checkRouting(t, err)
	head, body, _ := strings.Cut(string(raw), "\r\n\r\n")
	// The two forms are one part, beside the logo that the second one shows.
	if !strings.Contains(head, "Content-Type: multipart/related;") || !strings.Contains(body, "Content-Type: multipart/alternative;") ||
		strings.Contains(string(raw), "attachment") || strings.Contains(string(raw), "multipart/mixed") ||
		strings.Index(body, "text/plain") < 0 || strings.Index(body, "text/plain") > strings.Index(body, "text/html") {
		t.Fatal(string(raw))
	}
}

func TestMissedSummaryFollowsOnceAndOnlyWhereItIsMissing(t *testing.T) {
	s, facts, _ := overviewFixture(t)
	ctx := t.Context()
	clk := fakeClock(s)
	rec := &channelReceiver{Kind: syslogKind{}, messages: map[string][]Message{}, refuse: map[string]bool{"second": true}}
	s.kinds = []Kind{rec}
	_, err := s.db.SQL().ExecContext(ctx, `INSERT INTO notification_channels(id,name,kind,settings) SELECT 'second','Second',kind,settings FROM notification_channels`)
	checkRouting(t, err)
	r, err := s.SaveRule(ctx, "admin", "", weeklyInput("relay", "second"))
	checkRouting(t, err)
	tick := func(at time.Time, sent, tried int) {
		t.Helper()
		clk.Set(at)
		for range 3 {
			checkRouting(t, s.Tick(ctx))
		}
		if a, b := len(rec.messages["relay"]), len(rec.messages["second"]); a != sent || b != tried {
			t.Fatalf("at %s: %d and %d messages, want %d and %d", at, a, b, sent, tried)
		}
	}
	state := func() SummaryState {
		t.Helper()
		all, err := s.SummaryStates(ctx)
		checkRouting(t, err)
		i := slices.IndexFunc(all, func(v SummaryState) bool { return v.ChannelID == "second" && v.RuleID == r.ID })
		if i < 0 {
			t.Fatalf("states %+v", all)
		}
		return all[i]
	}
	due := *r.NextAt
	tick(due.Add(-time.Hour), 0, 0)
	tick(due, 1, 1)
	if v := state(); v.State != Parked || v.AgainAt == nil || !v.AgainAt.Equal(due.Add(againAfter)) || v.Cause != "Refused." || v.SentAt != nil {
		t.Fatalf("%+v", v)
	}
	if open, err := store.ListAlertsByState(ctx, s.db.SQL(), "open"); err != nil || len(open) != 1 || open[0].ObjectID != "second" {
		t.Fatalf("alerts %+v, %v", open, err)
	}
	tick(due.Add(againAfter-time.Minute), 1, 1)
	rec.refuse["second"] = false
	tick(due.Add(againAfter+time.Minute), 1, 2)
	// It is written afresh and covers the whole time.
	if w := rec.messages["second"][1].Overview; !w.From.Equal(facts.windows[0].From) || !w.Through.Equal(due.Add(againAfter+time.Minute)) || !w.Next.Equal(due.AddDate(0, 0, 7)) {
		t.Fatalf("%+v", w.OverviewWindow)
	}
	if v := state(); v.State != Sent || v.AgainAt != nil || v.SentAt == nil {
		t.Fatalf("%+v", v)
	}
	tick(due.Add(3*24*time.Hour), 1, 2)
	tick(due.AddDate(0, 0, 7), 2, 3) // one for the next week, everywhere

	// A test that arrives says that the way is open again.
	rec.refuse["second"] = true
	tick(due.AddDate(0, 0, 14), 3, 4)
	rec.refuse["second"] = false
	clk.Set(due.AddDate(0, 0, 14).Add(time.Hour))
	_, err = s.TestChannel(ctx, "admin", "second")
	checkRouting(t, err)
	tick(due.AddDate(0, 0, 14).Add(time.Hour), 3, 6) // the test and the summary
	tick(due.AddDate(0, 0, 15), 3, 6)
}

// Whoever changes a rule while its mail is written gets the one they want.
func TestSummaryIsWrittenAgainForAChangedRule(t *testing.T) {
	s, facts, _ := overviewFixture(t)
	ctx := t.Context()
	clk := fakeClock(s)
	rec := s.kinds[0].(*routingReceiver)
	r, err := s.SaveRule(ctx, "admin", "", weeklyInput("relay"))
	checkRouting(t, err)
	facts.reading = func() {
		facts.reading = nil
		in := weeklyInput("relay")
		in.TeamID = "red"
		_, err := s.SaveRule(ctx, "admin", r.ID, in)
		checkRouting(t, err)
	}
	clk.Set(*r.NextAt)
	checkRouting(t, s.Tick(ctx))
	if len(rec.messages) != 0 {
		t.Fatal("the mail for everything went to a rule for one team")
	}
	clk.Set(r.NextAt.AddDate(0, 0, 7))
	checkRouting(t, s.Tick(ctx))
	if len(rec.messages) != 1 || rec.messages[0].Overview != nil || rec.messages[0].Summary == nil || len(facts.windows) != 1 {
		t.Fatalf("%+v", rec.messages)
	}
}

func TestSummaryCanLeaveEveryDay(t *testing.T) {
	s, _, _ := overviewFixture(t)
	ctx := t.Context()
	in := weeklyInput("relay")
	in.Schedule = &Schedule{Frequency: "daily", TimeZone: "UTC", Hour: 7}
	r, err := s.SaveRule(ctx, "admin", "", in)
	checkRouting(t, err)
	rec := s.kinds[0].(*routingReceiver)
	for i := range 3 {
		fakeClock(s).Set(r.NextAt.AddDate(0, 0, i))
		checkRouting(t, s.Tick(ctx))
		if len(rec.messages) != i+1 || !strings.Contains(rec.messages[i].mail.Text, "Sent every day at 07:00 (UTC).") {
			t.Fatalf("day %d: %+v", i, rec.messages)
		}
	}
}

// summaryFixture is a weekly mail whose time has come, and a receiver that
// repeats a message without an answer once, as a mail server does.
func summaryFixture(t *testing.T) (*Service, *overviewFacts, *routingReceiver, Rule) {
	t.Helper()
	s, facts, _ := overviewFixture(t)
	rec := s.kinds[0].(*routingReceiver)
	s.kinds = []Kind{&replayReceiver{rec}}
	r, err := s.SaveRule(t.Context(), "admin", "", weeklyInput("relay"))
	checkRouting(t, err)
	fakeClock(s).Set(*r.NextAt)
	return s, facts, rec, r
}

func ticks(t *testing.T, s *Service, after time.Duration) {
	t.Helper()
	fakeClock(s).Advance(after)
	for range 3 {
		checkRouting(t, s.Tick(t.Context()))
	}
}

func lastSummary(t *testing.T, s *Service) OutboxEntry {
	t.Helper()
	all, err := s.outbox(t.Context(), `WHERE event='summary' ORDER BY created_ms DESC,rowid DESC LIMIT 1`)
	checkRouting(t, err)
	if len(all) != 1 {
		t.Fatal("no summary")
	}
	return all[0]
}

// The mail server had the message once and did not answer. Whatever a repeat
// says, somebody may have read it.
func TestSummaryThatMayHaveArrivedIsNeverWrittenAfresh(t *testing.T) {
	s, _, rec, r := summaryFixture(t)
	ctx := t.Context()
	rec.result = Result{}.failed(Unknown, "accepted", "test_unknown", "No answer.")
	ticks(t, s, 0)
	rec.result = Result{}.failed(Retrying, "connect", "test_retry", "No connection.")
	ticks(t, s, time.Hour)
	if len(rec.messages) != 2 || rec.messages[0].ID != rec.messages[1].ID {
		t.Fatalf("%d messages before the server takes mail again", len(rec.messages))
	}
	states, err := s.SummaryStates(ctx)
	checkRouting(t, err)
	if len(states) != 1 || states[0].State != Unknown || states[0].AgainAt != nil || states[0].NextAt != nil {
		t.Fatalf("%+v", states)
	}
	rec.result = Result{}.accepted()
	ticks(t, s, againAfter+time.Hour)
	_, err = s.TestChannel(ctx, "admin", "relay")
	checkRouting(t, err)
	ticks(t, s, time.Hour)
	if n := len(rec.messages); n != 3 || rec.messages[2].Event != Test {
		t.Fatalf("%d messages, the last one is a %s", n, rec.messages[n-1].Event)
	}
	fakeClock(s).Set(r.NextAt.AddDate(0, 0, 7))
	ticks(t, s, 0)
	if n := len(rec.messages); n != 4 || rec.messages[3].Event != Summary {
		t.Fatalf("%d messages after the next week", n)
	}
}

// Whoever turns the mail off gets none that still waits, and the history does
// not claim more than is known.
func TestSummaryEndsWithItsRule(t *testing.T) {
	for name, end := range map[string]func(*testing.T, *Service, Rule){
		"the rule is deleted": func(t *testing.T, s *Service, r Rule) { checkRouting(t, s.DeleteRule(t.Context(), "admin", r.ID)) },
		"the channel is taken out": func(t *testing.T, s *Service, r Rule) {
			_, err := s.db.SQL().ExecContext(t.Context(), `INSERT INTO notification_channels(id,name,kind,settings) SELECT 'second','Second',kind,settings FROM notification_channels`)
			checkRouting(t, err)
			_, err = s.SaveRule(t.Context(), "admin", r.ID, weeklyInput("second"))
			checkRouting(t, err)
		},
	} {
		for state, want := range map[string]string{Retrying: "cancelled", Unknown: Unknown, Parked: Parked} {
			t.Run(name+", "+state, func(t *testing.T) {
				s, _, rec, r := summaryFixture(t)
				rec.result = Result{}.failed(state, "test", "test_first", "The first attempt.")
				ticks(t, s, 0)
				before := lastSummary(t, s)
				end(t, s, r)
				after := lastSummary(t, s)
				if after.ID != before.ID || after.State != want || after.NextAt != nil || want != "cancelled" && after.Result.Cause.Code != "test_first" {
					t.Fatalf("%+v, %+v", after, after.Result)
				}
				rec.result = Result{}.accepted()
				ticks(t, s, 24*time.Hour)
				if len(rec.messages) != 1 {
					t.Fatalf("%d messages after the end", len(rec.messages))
				}
			})
		}
	}
	// The outcome of an attempt that was under way comes after the end.
	t.Run("under way", func(t *testing.T) {
		s, _, rec, r := summaryFixture(t)
		rec.result = Result{}.failed(Retrying, "test", "test_first", "The first attempt.")
		s.kinds = []Kind{&endingReceiver{rec, func() { checkRouting(t, s.DeleteRule(t.Context(), "admin", r.ID)) }}}
		ticks(t, s, 0)
		ticks(t, s, 24*time.Hour)
		if len(rec.messages) != 1 || lastSummary(t, s).State != "cancelled" {
			t.Fatalf("%d messages, %+v", len(rec.messages), lastSummary(t, s))
		}
	})
}

type endingReceiver struct {
	*routingReceiver
	during func()
}

func (r *endingReceiver) send(ctx context.Context, w transport, p profile, m Message) Result {
	r.during()
	return r.routingReceiver.send(ctx, w, p, m)
}

// A mail that is late says what is true when it is written, and the next one
// goes on from there.
func TestLateSummaryReachesUntilItIsWritten(t *testing.T) {
	s, facts, rec, r := summaryFixture(t)
	due := *r.NextAt
	late := due.Add(50 * time.Hour)
	ticks(t, s, 50*time.Hour)
	if w := facts.windows[0]; !w.Through.Equal(late) || !w.Next.Equal(due.AddDate(0, 0, 7)) || len(rec.messages) != 1 {
		t.Fatalf("written at %s: %+v, %d messages", late, w, len(rec.messages))
	}
	if d := rec.messages[0].Summary; !d.Through.Equal(late) {
		t.Fatalf("the list reaches until %s", d.Through)
	}
	fakeClock(s).Set(due.AddDate(0, 0, 7))
	ticks(t, s, 0)
	if w := facts.windows[len(facts.windows)-1]; !w.From.Equal(late) || len(rec.messages) != 2 {
		t.Fatalf("the next one starts at %s, not %s", w.From, late)
	}
}

// Another day or time is no other mail: it still has everything since the last.
func TestAnotherTimeLosesNothing(t *testing.T) {
	s, facts, rec, r := summaryFixture(t)
	ctx := t.Context()
	in := weeklyInput("relay")
	in.Events = []string{Summary, RequestSubmitted}
	r, err := s.SaveRule(ctx, "admin", r.ID, in)
	checkRouting(t, err)
	ticks(t, s, 0)
	fakeClock(s).Set(*r.NextAt)
	ticks(t, s, 0)
	sent := fakeClock(s).Now()
	fakeClock(s).Advance(24 * time.Hour)
	checkRouting(t, s.db.Tx(ctx, func(tx *sql.Tx) error {
		return s.aud.AppendTx(ctx, tx, audit.Event{Actor: "requester", Action: "request.submitted", ObjectType: "certificate_request", ObjectID: "one", Outcome: audit.OutcomeOK})
	}))
	fakeClock(s).Advance(24 * time.Hour)
	in.Schedule.Hour = 9
	r, err = s.SaveRule(ctx, "admin", r.ID, in)
	checkRouting(t, err)
	rec.result = Result{}.failed(Parked, "test", "test_refused", "Refused.")
	fakeClock(s).Set(*r.NextAt)
	ticks(t, s, 0)
	last := rec.messages[len(rec.messages)-1].Overview
	if len(rec.messages) != 2 || !last.From.Equal(sent) || last.Also.Count != 1 {
		t.Fatalf("%d messages, the last one since %s with %d requests, want %s and 1", len(rec.messages), last.From, last.Also.Count, sent)
	}
	// One that was given up still follows.
	in.Schedule.Hour = 10
	_, err = s.SaveRule(ctx, "admin", r.ID, in)
	checkRouting(t, err)
	rec.result = Result{}.accepted()
	ticks(t, s, againAfter+time.Minute)
	if len(rec.messages) != 3 || !facts.windows[len(facts.windows)-1].From.Equal(sent) {
		t.Fatalf("%d messages, the last one since %s", len(rec.messages), facts.windows[len(facts.windows)-1].From)
	}
	// Nor does a channel lose anything because another one goes.
	_, err = s.db.SQL().ExecContext(ctx, `INSERT INTO notification_channels(id,name,kind,settings) SELECT 'second','Second',kind,settings FROM notification_channels`)
	checkRouting(t, err)
	in.ChannelIDs = []string{"relay", "second"}
	both := fakeClock(s).Now()
	_, err = s.SaveRule(ctx, "admin", r.ID, in)
	checkRouting(t, err)
	fakeClock(s).Advance(time.Hour)
	in.ChannelIDs = []string{"relay"}
	r, err = s.SaveRule(ctx, "admin", r.ID, in)
	checkRouting(t, err)
	if _, w, err := s.OverviewNow(ctx, r.ID, "relay"); err != nil || !w.From.Equal(both) || !slices.Equal(r.ChannelIDs, in.ChannelIDs) {
		t.Fatalf("since %s through %v, want %s, %v", w.From, r.ChannelIDs, both, err)
	}
	// Other events are another mail.
	in.Events = []string{Summary}
	changed := fakeClock(s).Now()
	r, err = s.SaveRule(ctx, "admin", r.ID, in)
	checkRouting(t, err)
	fakeClock(s).Set(*r.NextAt)
	ticks(t, s, 0)
	if from := facts.windows[len(facts.windows)-1].From; !from.Equal(changed) {
		t.Fatalf("since %s, want %s", from, changed)
	}
}

// The mail to one person and the page have what the scheduled one would have:
// the time since the last one on this channel, approvals that end, requests.
func TestOverviewNowIsTheNextMail(t *testing.T) {
	s, _, _, r := summaryFixture(t)
	ctx := t.Context()
	in := weeklyInput("relay")
	in.Events = []string{Summary, RequestSubmitted}
	day := 3
	in.Schedule = &Schedule{Frequency: "monthly", TimeZone: "UTC", Day: &day, Hour: 6}
	r, err := s.SaveRule(ctx, "admin", r.ID, in)
	checkRouting(t, err)
	fakeClock(s).Set(*r.NextAt) // 3 February
	ticks(t, s, 0)
	sent := fakeClock(s).Now()
	fakeClock(s).Set(time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC))
	now := fakeClock(s).Now()
	checkRouting(t, s.db.Tx(ctx, func(tx *sql.Tx) error {
		return s.aud.AppendTx(ctx, tx, audit.Event{Actor: "requester", Action: "request.submitted", ObjectType: "certificate_request", ObjectID: "one", Outcome: audit.OutcomeOK})
	}))
	_, err = s.db.SQL().ExecContext(ctx, `INSERT INTO approvals(id,kind,state,certificate_id,created_by,created_ms,expires_ms)
		VALUES('of-a','standing','active','a','admin',0,?1),('of-none','single_use','active','','admin',0,?1),('later','standing','active','b','admin',0,?2)`,
		store.Ms(now.Add(24*time.Hour)), store.Ms(now.AddDate(0, 1, 0)))
	checkRouting(t, err)
	fakeClock(s).Advance(time.Hour)
	r, w, err := s.OverviewNow(ctx, r.ID, "relay")
	checkRouting(t, err)
	if !w.From.Equal(sent) || !w.Through.Equal(now.Add(time.Hour)) || !w.Next.Equal(*r.NextAt) || w.Channel != "relay" {
		t.Fatalf("%+v, want the time since %s", w, sent)
	}
	got, err := s.PreviewOverview(ctx, r, Overview{OverviewWindow: w})
	checkRouting(t, err)
	for _, want := range []string{"Alpha has a standing approval that ends on Monday, 2 March.", "Single-use approval ends on Monday, 2 March.",
		"A certificate request was submitted on Sunday, 1 March.", "since Tuesday, 3 February", "Audit log: entry "} {
		if !strings.Contains(got.Text, want) {
			t.Errorf("no %q in\n%s", want, got.Text)
		}
	}
	if strings.Contains(got.Text, "Bravo") || strings.Contains(got.Text, "nothing is due") {
		t.Error(got.Text)
	}
	// Without a rule there is no schedule to tell.
	r, w, err = s.OverviewNow(ctx, "", "")
	checkRouting(t, err)
	got, err = s.PreviewOverview(ctx, r, Overview{OverviewWindow: w})
	checkRouting(t, err)
	if strings.Contains(got.Text, "Sent every") || strings.Contains(got.Text, "turn off") || !strings.Contains(got.Text, "Turn on this mail: ") {
		t.Error(got.Text)
	}
}
