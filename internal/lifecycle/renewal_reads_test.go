package lifecycle

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// watchedQuerier calls before with every query it passes on.
type watchedQuerier struct {
	store.Querier
	before func(query string)
}

func (q watchedQuerier) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	q.before(query)
	return q.Querier.QueryContext(ctx, query, args...)
}

func (q watchedQuerier) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	q.before(query)
	return q.Querier.QueryRowContext(ctx, query, args...)
}

func certificateOf(certs []store.Certificate, id string) store.Certificate {
	return certs[slices.IndexFunc(certs, func(c store.Certificate) bool { return c.ID == id })]
}

// A production system that is paired while the answer is being read is either
// not there yet or there as production.
func TestApprovalNeedDuringABindingChange(t *testing.T) {
	t.Parallel()
	f, certs, heads, _ := renewalKinds(t)
	ctx := t.Context()
	lab := []store.Certificate{certificateOf(certs, "lab-only")}
	plans, err := f.s.RenewalPlansForReport(ctx, lab, heads, f.clk.Now())
	f.must(err)

	changed := false
	f.must(f.db.Read(ctx, func(tx *sql.Tx) error {
		all, err := f.s.renewalCoverage(ctx, watchedQuerier{tx, func(query string) {
			if !changed && strings.Contains(query, "active_consumers") {
				changed = true
				f.exec(`UPDATE bindings SET certificate_id='lab-only' WHERE id='delivered-cons'`)
			}
		}}, lab, false)
		if got := all["lab-only"]; len(got.bindings) != 0 || len(got.checks) != 0 {
			t.Errorf("half of the change is visible: %+v", got)
		}
		return err
	}))
	if !changed {
		t.Fatal("the pairing did not change during the read")
	}

	// All of the answer comes from one connection, which is one transaction.
	db := f.db.SQL()
	db.SetMaxIdleConns(0)
	before := db.Stats().MaxIdleClosed
	needs, err := f.s.RenewalApprovals(ctx, lab, plans)
	f.must(err)
	if used := db.Stats().MaxIdleClosed - before; used != 1 {
		t.Errorf("the approvals are read in %d transactions", used)
	}
	if need := needs["lab-only"]; need == nil || need.ActionGap() != approval.ActionDeliver {
		t.Errorf("the production system needs no approval: %+v", need)
	}
}

func TestBindingsOfOneKindKeepTheirOrder(t *testing.T) {
	t.Parallel()
	f, certs, _, _ := renewalKinds(t)
	ctx, q := t.Context(), f.db.SQL()
	// Stored last, first by its place.
	f.must(store.CreateBinding(ctx, q, store.Binding{ID: "zzz", ConsumerID: "cons", ConnectionProfileID: "conn", CertificateID: "delivered", Kind: "ldaps",
		Params: map[string]string{"site": "aaa"}, Created: f.clk.Now()}))
	_, bindings, err := f.s.renewalChecks(ctx, q, certificateOf(certs, "delivered"), true)
	f.must(err)
	var got, want []string
	for _, b := range bindings {
		if b.ConsumerID == "cons" {
			got = append(got, b.ID)
		}
	}
	listed, err := store.ListBindings(ctx, q, "cons", "delivered")
	f.must(err)
	for _, b := range listed {
		want = append(want, b.ID)
	}
	if !slices.Equal(got, want) || !slices.Equal(got, []string{"zzz", "delivered-cons"}) {
		t.Fatalf("the preview lists %v, ListBindings %v", got, want)
	}
}

// A plan does not depend on what it does not use.
func TestPlansReadOnlyWhatTheyUse(t *testing.T) {
	t.Parallel()
	f, certs, heads, want := renewalKinds(t)
	ctx := t.Context()
	plan := func(id string) {
		t.Helper()
		p, err := f.s.RenewalPlan(ctx, certificateOf(certs, id), heads[id].Version)
		if err != nil || p.Source != want[id][0] {
			t.Errorf("%s: planned by %q, want %q: %v", id, p.Source, want[id][0], err)
		}
	}
	bad := func(version string) {
		t.Helper()
		f.exec(`INSERT INTO renewal_info(version_id,next_read_ms,read_ms) VALUES(?,0,'bad')`, version)
	}

	f.exec(`UPDATE ca_profiles SET abandoned_orders='bad' WHERE id='manual'`) // another CA
	plan("plain")
	f.exec(`UPDATE ca_profiles SET abandoned_orders=0 WHERE id='manual'`)

	bad("v-days") // the CA's window does not matter beside explicit days
	plan("days")

	f.exec(`INSERT INTO csr_enrollments(certificate_id,source,csr_der) VALUES('internal','csr',x'00')`)
	bad("v-internal") // a client renews this one
	if _, err := f.s.renewalDefaultChange(ctx, 60); err != nil {
		t.Errorf("the default renewal time: %v", err)
	}

	// Six days: orders count until three days ahead of the clock, not seven.
	c := certificateOf(certs, "plain")
	now := f.clk.Now()
	f.version("six-days", "plain", now, 6*testDay)
	f.exec(`UPDATE certificates SET names='bad' WHERE id='paused'`)
	f.exec(`UPDATE acme_orders SET finalize_sent_ms=? WHERE certificate_id='paused'`, store.Ms(now.Add(4*testDay)))
	if _, err := f.s.Issuer.CheckClock(ctx, c); err != nil {
		t.Errorf("an order that does not count: %v", err)
	}
	f.exec(`UPDATE acme_orders SET finalize_sent_ms=? WHERE certificate_id='paused'`, store.Ms(now.Add(3*testDay))-1)
	if _, err := f.s.Issuer.CheckClock(ctx, c); err == nil {
		t.Error("an order that counts was not read")
	}
}

// These reads share a transaction, so counting connections does not see them.
func TestReadsInOneTransactionDoNotGrow(t *testing.T) {
	t.Parallel()
	f, certs, heads, _ := renewalKinds(t)
	ctx := t.Context()
	var pairs []DeliveryPair
	for _, id := range []string{"covered", "delivered", "half-covered"} {
		f.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('d-'||?1,'deploy','d-'||?1,'deployment','d-'||?1,'failed',0,1,1)`, id)
		f.exec(`INSERT INTO deployments(id,version_id,consumer_id,certificate_id,job_id,state,created_ms,updated_ms) VALUES('d-'||?1,'v-'||?1,'cons',?1,'d-'||?1,'failed',1,1)`, id)
		pairs = append(pairs, DeliveryPair{ConsumerID: "cons", CertificateID: id})
	}
	plans, err := f.s.RenewalPlansForReport(ctx, certs, heads, f.clk.Now())
	f.must(err)
	n := 0
	q := watchedQuerier{f.db.SQL(), func(string) { n++ }}
	count := func(read func() error) int {
		t.Helper()
		n = 0
		f.must(read())
		return n
	}
	needs := func(list ...store.Certificate) int {
		return count(func() error { _, err := f.s.renewalNeeds(ctx, q, list, plans); return err })
	}
	issued := slices.DeleteFunc(slices.Clone(certs), func(c store.Certificate) bool { return heads[c.ID].Number == 0 })
	if one, all := needs(certificateOf(certs, "covered")), needs(issued...); one < 1 || one != all {
		t.Errorf("approvals take %d reads for one certificate and %d for %d", one, all, len(issued))
	}
	facts := func(list []DeliveryPair) int {
		return count(func() error {
			facts, err := readRedeliveryFacts(ctx, q, list, nil)
			if len(facts.jobs) != len(list) {
				t.Errorf("%d jobs for %d failed deliveries", len(facts.jobs), len(list))
			}
			return err
		})
	}
	if one, all := facts(pairs[:1]), facts(pairs); one < 1 || one != all {
		t.Errorf("failed deliveries take %d reads for one and %d for %d", one, all, len(pairs))
	} else {
		t.Logf("approvals %d reads, failed deliveries %d", needs(issued...), one)
	}
}
