package deploy

import (
	"context"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestOnlyWorkFromBeforeARestoreIsFromTheArchive(t *testing.T) {
	f := newWindowFixture(t, nil)
	ctx, q := t.Context(), f.db.SQL()
	log := audit.New(f.db, f.clk)
	add := func(actor, action, kind, id string, detail map[string]any) {
		t.Helper()
		f.must(log.Append(ctx, audit.Event{Actor: actor, Action: action, ObjectType: kind, ObjectID: id, Detail: detail}))
	}
	want := func(what string, s subject, archived bool) {
		t.Helper()
		got, err := f.d.fromArchive(ctx, q, s)
		f.must(err)
		if got != archived {
			t.Fatalf("%s: from the archive = %v", what, got)
		}
	}
	s := f.s
	s.ver = store.Version{ID: "ver", CertificateID: "cert"}
	s.dep.JobID = "job-old"
	add("ana", "job.submitted", "job", "job-old", nil)
	want("nothing was restored", s, false)

	// One tenant's recovery point counts only in that tenant's own database.
	add("system", "tenant.restored", "tenant", "ten", nil)
	want("another tenant was restored", s, false)
	f.d.ClaimDevice = func(context.Context, string, string) error { return nil }
	want("this tenant was restored", s, true)
	f.d.ClaimDevice = nil

	add("cli", "backup.restored", "backup", "a", nil)
	want("the person asked before the restore", s, true)

	// A person starts a delivery of the archived version. Two of its places
	// wait for themselves in jobs of the server.
	f.s.dep.JobID = "job-new"
	_, err := q.ExecContext(ctx, `UPDATE deployments SET job_id='job-new' WHERE id='dep'`)
	f.must(err)
	s.dep.JobID = "job-new"
	add("system", "job.submitted", "job", "job-new", nil)
	want("the server asked", s, true)
	apart := s
	apart.dep.ID, apart.dep.SeparatedFrom, apart.dep.JobID = "dep2", "dep", "job-apart"
	add("system", "job.submitted", "job", "job-apart", nil)
	want("a place of the server's own delivery", apart, true)
	add("ana", "job.submitted", "job", "job-new", nil)
	want("a person asked", s, false)
	want("a place of a person's delivery", apart, false)

	s.dep.JobID = "job-auto"
	want("another delivery of the same version", s, true)
	add("system", "version.issued", "certificate", "cert", map[string]any{"version": "ver"})
	want("a version issued after the restore", s, false)
}

// The audit log is never shortened. A server that never restored anything must
// not read all of it before each write.
func TestARestoreIsFoundThroughAnIndex(t *testing.T) {
	f := newWindowFixture(t, nil)
	var id, parent, unused int
	var plan string
	f.must(f.db.SQL().QueryRowContext(t.Context(), `EXPLAIN QUERY PLAN `+lastRestore).Scan(&id, &parent, &unused, &plan))
	if !strings.Contains(plan, "INDEX audit_adcs_restore_history") {
		t.Fatalf("plan: %s", plan)
	}
}
