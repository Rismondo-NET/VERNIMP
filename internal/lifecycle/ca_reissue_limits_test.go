package lifecycle

import (
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// end ends the open order of a certificate. finish does that at any state, also
// of one that ended before.
func (f reissueFixture) end(id, state string) {
	f.t.Helper()
	if job := f.order(id); job.State != engine.JobQueued {
		f.t.Fatalf("the order of %s is %s", id, job.State)
	}
	f.finish(id, state)
}

func (f reissueFixture) order(id string) engine.Job {
	f.t.Helper()
	job, err := f.s.Engine.LatestJobOf(f.t.Context(), "issue", id)
	f.must(err)
	return job
}

func (f reissueFixture) retry(id string) error {
	f.t.Helper()
	_, err := f.admin().Retry(f.t.Context(), f.order(id).ID)
	return err
}

// The hold is about the CA. What becomes of one order later does not end it.
func TestReplaceHoldOutlastsTheRetryOfOneOrder(t *testing.T) {
	t.Parallel()
	for name, then := range map[string]string{"it succeeds": engine.JobSucceeded, "it fails again": engine.JobFailed, "it is still open": ""} {
		t.Run(name, func(t *testing.T) {
			f := caReissue(t, 10)
			run := f.startSelected(CAReissueInput{})
			for n := range reissueFailures {
				f.schedule()
				f.end(fmt.Sprintf("c%d", n), engine.JobFailed)
			}
			f.schedule()
			f.must(f.retry("c1"))
			if then != "" {
				f.end("c1", then)
			}
			f.end("c5", engine.JobSucceeded)
			f.schedule()
			if _, items := f.items(run.ID); items["c7"].Needs != reissueNeedsSource || items["c7"].State != "waiting" {
				t.Fatalf("the CA is not held any more: %+v", items["c7"])
			}
			f.must(f.admin().RetryCAReissue(t.Context(), run.ID))
			f.schedule()
			if _, items := f.items(run.ID); items["c7"].State != "ordering" {
				t.Fatalf("a person let it go on: %+v", items["c7"])
			}
		})
	}
}

// An order counts each time it ends, in the order in which that happens, and
// exactly reissueFailures of them hold a CA. The trigger has that number too.
func TestReplaceCountsEachOrderWhenItEnds(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 13)
	run := f.startSelected(CAReissueInput{})
	failures := func(want int) {
		t.Helper()
		if n, err := store.ReissueFailures(t.Context(), f.db.SQL(), "ca"); err != nil || n != want {
			t.Fatalf("%d in a row, want %d, %v", n, want, err)
		}
	}
	// next ends an order that is open for the first time.
	next := func(state string) {
		t.Helper()
		f.schedule()
		open := f.ordering(run.ID)
		f.end(open[len(open)-1], state)
	}
	f.schedule()
	f.end("c0", engine.JobFailed)
	f.exec(`UPDATE jobs SET state='needs_attention' WHERE subject_id='c0'`) // parked for a person
	failures(1)
	f.end("c1", engine.JobNeedsAttention)
	failures(2)
	// An earlier failure that succeeds now ends the row now.
	f.must(f.retry("c0"))
	failures(2)
	f.end("c0", engine.JobSucceeded)
	failures(0)
	// The other earlier failure fails once more, which is one failure.
	next(engine.JobFailed)
	f.must(f.retry("c1"))
	f.end("c1", engine.JobFailed)
	failures(2)
	next(engine.JobCancelled)
	failures(2)
	for range reissueFailures - 3 {
		next(engine.JobFailed)
	}
	failures(reissueFailures - 1)
	next(engine.JobSucceeded)
	failures(0)
	for range reissueFailures {
		next(engine.JobFailed)
	}
	failures(reissueFailures)
	f.must(f.retry("c1"))
	f.end("c1", engine.JobSucceeded)
	failures(reissueFailures)
}

// Every open order takes one of the three places at a CA, but only a
// replacement waits for one.
func TestReplaceSharesThePlacesAtACA(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 6)
	ctx := t.Context()
	for _, id := range []string{"r0", "r1", "r2"} {
		f.certificate(store.Certificate{ID: id})
	}
	renew := func(id string) {
		t.Helper()
		if _, created, err := f.admin().ForceRenew(ctx, id, "now"); err != nil || !created {
			t.Fatalf("the renewal of %s waits: %v", id, err)
		}
	}
	renew("r0")
	renew("r1")
	run := f.startSelected(CAReissueInput{}, "c0", "c1", "c2", "c3", "c4", "c5")
	f.schedule()
	if got := f.ordering(run.ID); !slices.Equal(got, []string{"c0"}) {
		t.Fatalf("two renewals are open, and the replacement orders %v", got)
	}
	f.finish("r0", engine.JobSucceeded)
	f.finish("r1", engine.JobSucceeded)
	f.schedule()
	if got := f.ordering(run.ID); !slices.Equal(got, []string{"c0", "c1", "c2"}) {
		t.Fatalf("ordering %v", got)
	}
	// No place is free. The renewal of a single certificate does not ask for one,
	// and it goes before the orders that are waiting already.
	renew("r2")
	if one, many := f.order("r2"), f.order("c0"); one.State != engine.JobQueued || one.Priority <= many.Priority {
		t.Fatalf("the renewal is %s with priority %d, the replacement has %d", one.State, one.Priority, many.Priority)
	}
	f.end("r2", engine.JobFailed)

	// A retry by hand asks for a place in the transaction that takes it.
	f.end("c0", engine.JobFailed)
	f.schedule()
	if err := f.retry("c0"); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "3 orders are already open") {
		t.Fatalf("a fourth order: %v", err)
	}
	// The retry of a renewal of a single certificate asks for none.
	f.must(f.retry("r2"))
	f.end("r2", engine.JobSucceeded)
	// The way out that the refusal names.
	renew("c0")
	f.finish("c0", engine.JobSucceeded)
	f.end("c1", engine.JobFailed)
	f.must(f.retry("c1"))
	f.schedule()
	if got := f.ordering(run.ID); !slices.Equal(got, []string{"c1", "c2", "c3"}) {
		t.Fatalf("after the retry %v", got)
	}
	// A pass that chose before the last place was taken.
	r, err := store.GetCAReissue(ctx, f.db.SQL(), run.ID)
	f.must(err)
	items, err := store.CAReissueItems(ctx, f.db.SQL(), run.ID)
	f.must(err)
	last := items[slices.IndexFunc(items, func(i store.CAReissueItem) bool { return i.State == store.ReissueItemWaiting })]
	before := f.orders()
	if state, reason, err := f.s.orderReissue(ctx, r, last); err != nil || state != store.ReissueItemWaiting || reason != "" || f.orders() != before {
		t.Fatalf("%s %q %v, %d orders instead of %d", state, reason, err, f.orders(), before)
	}
}

// A renewal goes on while a CA is held after failures of a replacement.
func TestReplaceHoldLeavesARenewalAlone(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 7)
	f.certificate(store.Certificate{ID: "single"})
	f.startSelected(CAReissueInput{}, "c0", "c1", "c2", "c3", "c4", "c5", "c6")
	for n := range reissueFailures {
		f.schedule()
		f.end(fmt.Sprintf("c%d", n), engine.JobFailed)
	}
	f.schedule()
	if _, _, err := f.admin().ForceRenew(t.Context(), "single", "now"); err != nil {
		t.Fatal(err)
	}
	f.end("single", engine.JobFailed)
	f.must(f.retry("single"))
}

// The limit is the one of the CA, so no profile of it gets new orders.
func TestReplaceWaitsForARateLimitAtEveryProfileOfTheCA(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 2)
	ctx := t.Context()
	f.exec(`UPDATE ca_profiles SET directory_url='https://acme.example.test/a' WHERE id='ca'`)
	f.exec(`UPDATE ca_profiles SET directory_url='https://other.example.test/a' WHERE id='next'`)
	f.must(store.CreateCAProfile(ctx, f.db.SQL(), store.CAProfile{ID: "second", Name: "Second profile", DirectoryURL: "https://acme.example.test/a", Environment: store.EnvLab, Created: f.clk.Now()}))
	f.certificate(store.Certificate{ID: "s0", CAProfileID: "second"})
	f.certificate(store.Certificate{ID: "n0", CAProfileID: "next"})
	run := f.startSelected(CAReissueInput{})
	until := f.clk.Now().Add(time.Hour)
	f.must(f.s.Engine.PauseHost(ctx, "acme.example.test", until, "rate limited"))
	f.schedule()
	if got := f.ordering(run.ID); !slices.Equal(got, []string{"n0"}) {
		t.Fatalf("ordering %v while the CA takes no orders", got)
	}
	_, items := f.items(run.ID)
	for _, id := range []string{"c0", "s0"} {
		if i := items[id]; i.State != "waiting" || i.Needs != "" || i.OpensAt == nil || !i.OpensAt.Equal(until) {
			t.Fatalf("%s: %+v", id, i)
		}
	}
	f.clk.Advance(time.Hour)
	f.schedule()
	if got := f.ordering(run.ID); !slices.Equal(got, []string{"c0", "c1", "n0", "s0"}) {
		t.Fatalf("ordering %v after the limit", got)
	}
}

// The progress of a replacement asks as often for many certificates as for a few,
// whatever they wait for.
func TestReplaceProgressReadsOnceForAll(t *testing.T) {
	t.Parallel()
	const many = 500
	read := func(count int) (statements int) {
		f := caReissue(t, 0)
		ctx, q := t.Context(), f.db.SQL()
		var items []store.CAReissueItem
		waiting := store.ReissueItemWaiting
		f.must(f.db.Tx(ctx, func(tx *sql.Tx) error {
			for n := range count {
				id := fmt.Sprintf("c%d", n)
				if err := errors.Join(
					store.CreateCertificate(ctx, tx, store.Certificate{ID: id, Name: id, Names: []string{id + ".lab.example.test"}, CAProfileID: "ca", Environment: store.EnvLab, KeyPolicy: "ecdsa-p256", Created: f.clk.Now()}),
					store.CreateVersion(ctx, tx, store.Version{ID: "v_" + id, CertificateID: id, OrderID: "job_" + id, LeafPEM: "-", ChainPEM: "-", KeySecretID: "key", Fingerprint: "fp_" + id, NotBefore: f.clk.Now(), NotAfter: f.clk.Now().Add(testDay), Serial: id, Created: f.clk.Now()}),
					store.CreateBinding(ctx, tx, store.Binding{ID: "b_" + id, CertificateID: id, ConsumerID: "cons", ConnectionProfileID: "conn", Kind: "ldaps", Params: map[string]string{"dc_fqdn": id}, Created: f.clk.Now()}),
				); err != nil {
					return err
				}
				items = append(items, store.CAReissueItem{ID: "i_" + id, CertificateID: id, VersionID: "v_" + id, Review: "r", ApprovalID: fmt.Sprintf("apv_%d", n)})
			}
			return store.CreateCAReissue(ctx, tx, store.CAReissue{ID: "run", State: store.ReissueRunning, Actor: "admin", Created: f.clk.Now()}, items)
		}))
		// A third is delivered next and a third cannot be ordered. The others wait
		// for their order, half of them without an approval that they need.
		f.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
			SELECT 'job_'||id,'issue',id,'certificate',id,'succeeded',0,0,0 FROM certificates WHERE rowid%3=0`)
		f.exec(`UPDATE ca_reissue_items SET state='ordered',ca_profile_id='ca',job_id='job_'||certificate_id WHERE 'job_'||certificate_id IN (SELECT id FROM jobs)`)
		f.exec(`UPDATE ca_reissue_items SET reason='why' WHERE state=? AND rowid%3=1`, waiting)
		f.exec(`UPDATE ca_reissue_items SET approval_id='' WHERE state=? AND rowid%6=2`, waiting)
		r, err := store.GetCAReissue(ctx, q, "run")
		f.must(err)
		f.exec(`INSERT INTO delivery_windows SELECT 'cons',id,'{"days":"off"}' FROM certificates WHERE rowid%2=0`)
		windows := 0
		progress, err := f.s.reissueProgress(ctx, watchedQuerier{q, func(sql string) {
			statements++
			if strings.Contains(sql, "delivery_windows") {
				windows++
			}
		}}, r)
		f.must(err)
		if windows != 1 {
			t.Fatalf("the windows were read %d times with the given querier", windows)
		}
		seen := map[string]int{}
		for _, p := range progress {
			seen[p.State+" "+p.Needs]++
		}
		if len(progress) != count || seen["delivering "] < count/3 || seen["waiting approval"] < count/8 || seen["waiting "] < count/8 || seen["waiting certificate"] < count/4 {
			t.Fatalf("%d certificates: %v", count, seen)
		}
		return statements
	}
	if few, all := read(12), read(many); all != few || all > 12 {
		t.Fatalf("%d statements for %d certificates, %d for 12", all, many, few)
	}
}

// Closing an order, or removing the DNS records it left, queues nothing. So it
// needs no place, unlike the retry of the same order.
func TestReplaceClosesAnOrderWithoutAPlace(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 6)
	ctx, q := t.Context(), f.db.SQL()
	run := f.startSelected(CAReissueInput{})
	f.schedule()
	// No provider is there to remove the records, so both closures only try to.
	f.s.Issuer.Log = slog.New(slog.DiscardHandler)
	f.s.Log = f.s.Issuer.Log
	// c0 ends with its certificate, c1 without one. Both leave a DNS record.
	for id, state := range map[string]string{"c0": "valid", "c1": "failed"} {
		f.exec(`INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms) VALUES('order_'||?1,?1,?2,'ca',?3,'key',0,0)`, id, f.order(id).ID, state)
		f.exec(`INSERT INTO dns_records(id,order_id,dns_profile_id,name,value,state,created_ms,updated_ms) VALUES('record_'||?1,'order_'||?1,'dns','_acme-challenge.'||?1||'.lab.example.test.','v','created',0,0)`, id)
	}
	f.end("c0", engine.JobSucceeded)
	f.end("c1", engine.JobFailed)
	f.schedule()
	if got := f.ordering(run.ID); !slices.Equal(got, []string{"c2", "c3", "c4"}) {
		t.Fatalf("ordering %v", got)
	}
	if err := f.retry("c1"); !errors.Is(err, errReissuePlace) {
		t.Fatalf("a fourth order: %v", err)
	}
	for id, want := range map[string]string{"c0": engine.JobSucceeded, "c1": engine.JobCancelled} {
		job := f.order(id)
		review, err := f.admin().ReviewOrderClosure(ctx, job.ID)
		f.must(err)
		if len(review.DNSRecords) != 1 {
			t.Fatalf("%s left %+v", id, review)
		}
		if _, err := f.admin().CloseOrder(ctx, job.ID, review.Outcome, false); err != nil {
			t.Fatalf("closing %s: %v", id, err)
		}
		if now := f.order(id); now.State != want {
			t.Fatalf("%s is %s", id, now.State)
		}
	}
	if open, err := store.OpenOrders(ctx, q, "ca", ""); err != nil || open != reissueOrders {
		t.Fatalf("%d orders are open, %v", open, err)
	}
}

// A single change to another CA orders there. It takes its place at that CA from
// the start, and none at the CA that the certificate still has.
func TestReplaceCountsAChangeAtTheCAItOrdersFrom(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 0)
	ctx, q := t.Context(), f.db.SQL()
	f.certificate(store.Certificate{ID: "moves"})
	f.certificate(store.Certificate{ID: "stays"})
	if _, _, err := f.admin().ForceRenew(ctx, "stays", "now"); err != nil {
		t.Fatal(err)
	}
	change := CertificateInput{CAProfileID: "next", DNSProfileIDs: []string{"dns"}, Names: []string{"moves.lab.example.test"}, KeyPolicy: "ecdsa-p256"}
	plan, err := f.admin().ReviewCertificateChange(ctx, "moves", change)
	f.must(err)
	job, _, err := f.admin().ChangeCertificate(ctx, "moves", "", change, plan.Review)
	f.must(err)
	expect := func(when, now string) {
		t.Helper()
		if c := f.stored("moves"); c.CAProfileID != now {
			t.Fatalf("%s the certificate has the CA %s", when, c.CAProfileID)
		}
		for ca, except := range map[string]string{"ca": f.order("stays").ID, "next": job.ID} {
			if n, err := store.OpenOrders(ctx, q, ca, ""); err != nil || n != 1 {
				t.Errorf("%s: %d open at %s, %v", when, n, ca, err)
			}
			if n, err := store.OpenOrders(ctx, q, ca, except); err != nil || n != 0 {
				t.Errorf("%s: %d others open at %s, %v", when, n, ca, err)
			}
		}
	}
	expect("before the version", "ca")
	now := f.clk.Now()
	f.must(f.db.Tx(ctx, func(tx *sql.Tx) error {
		return store.CreateVersion(ctx, tx, store.Version{ID: "v2", CertificateID: "moves", OrderID: job.ID, LeafPEM: "-", ChainPEM: "-", KeySecretID: "key", Fingerprint: "fp2", NotBefore: now, NotAfter: now.Add(testDay), Serial: "2", Created: now})
	}))
	expect("after the version", "next")
}
