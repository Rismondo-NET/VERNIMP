package e2e_test

import (
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

// retirementVersions creates three actual deliveries in an isolated world.
// Use one signed-in client for the setup, then sign in again after advancing
// the clock beyond the session idle limit.
func retirementVersions(t *testing.T) (*world, *client) {
	t.Helper()
	w := newWorld(t)
	w.configure(options{})
	setup := w.issue()
	w.drive()
	for range 2 {
		setup.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
		w.drive()
	}
	return w, setup
}

func TestRetirementRetryNeedsExactRemovalApproval(t *testing.T) {
	w, setup := retirementVersions(t)
	setup.must(200, "PUT", retentionPath, map[string]any{"graceDays": 1, "automatic": true})
	w.clk.Advance(25 * time.Hour)
	_, err := w.app.DB.SQL().Exec("UPDATE certificates SET environment='production' WHERE id=?", w.certID)
	backupOK(t, err)
	c := w.admin()
	items := objects(w.get(retentionPath)["items"])
	old := items[2]
	question := map[string]any{"action": "retire_import", "deploymentId": old["receiptId"]}
	preview := c.must(200, "POST", approvals+"/preview", question)
	named := refsOf(preview["named"])
	want := [][2]string{{"certificate", w.certID}, {"connection_profile", w.connID}, {"consumer", w.consumerID},
		{"deployment", old["receiptId"].(string)}, {"version", old["versionId"].(string)}}
	if !slices.Equal(named, want) {
		t.Fatalf("unexpected removal scope: %v", named)
	}
	first := id(w, w.singleUse(c, "retire_import", named...))
	w.dev.SetFaults(fortiosdouble.Faults{MultiVDOM: true})
	w.drive()
	row := objects(w.get(retentionPath)["items"])[2]
	w.expect(row, "cleanupState", "failed")
	job := row["cleanupJobId"].(string)
	path := "/api/v1/jobs/" + job + "/retry"
	spent := w.approvalUsedAt(first)
	retry := map[string]any{"action": "retry", "jobId": job}
	checkPreview := func(want string) {
		t.Helper()
		got := c.must(200, "POST", approvals+"/preview", retry)
		w.expect(got, "action", "retire_import")
		w.expect(got, "required", "single_use")
		w.expect(got, "covered", want != "")
		w.expect(got, "coveredBy", want)
		if !slices.Equal(refsOf(got["named"]), named) {
			t.Fatal("retry preview changed the removal scope")
		}
	}
	w.clk.Set(spent.Add(23 * time.Hour))
	c = w.admin()
	checkPreview(first)
	w.expect(c.must(200, "POST", approvals+"/preview", question), "covered", false)
	w.expect(c.must(200, "POST", approvals+"/preview", map[string]any{"action": "retry", "jobId": job, "mcpPreview": true}), "covered", false)
	// The retry still uses the original grant even if another is available.
	spare := id(w, w.singleUse(c, "retire_import", named...))
	checkPreview(first)
	w.user("operator").must(403, "POST", path, nil)
	c.must(202, "POST", path, nil)
	w.expect(w.approvals(c)[spare], "state", "active")
	w.drive()
	w.expect(w.jobByID(job), "approvalId", first)
	w.expect(w.jobByID(job), "state", "needs_attention")

	// At the boundary, neither a generic job retry nor removal of a different
	// version can replace the grant spent on this creation receipt.
	w.clk.Set(spent.Add(24 * time.Hour))
	w.dev.SetFaults(fortiosdouble.Faults{})
	c = w.admin()
	checkPreview("")
	w.refusedFor(c, "POST", path, nil, "retire_import")
	standing := id(w, w.standing(c, 60, "renew", "deliver", "retry"))
	generic := id(w, w.singleUse(c, "retry", [2]string{"job", job}))
	wrong := slices.Clone(named)
	wrong[len(wrong)-1][1] = items[1]["versionId"].(string)
	other := id(w, w.singleUse(c, "retire_import", wrong...))
	w.clk.Advance(time.Minute)
	checkPreview("")
	w.refusedFor(c, "POST", path, nil, "retire_import")
	w.expect(w.jobByID(job), "state", "needs_attention")
	w.expect(w.jobByID(job), "approvalId", first)
	preview = c.must(200, "POST", approvals+"/preview", question)
	w.expect(preview, "required", "single_use")
	w.expect(preview, "covered", false)
	fresh := id(w, w.singleUse(c, "retire_import", refsOf(preview["named"])...))
	checkPreview(fresh)
	w.expect(w.approvals(c)[fresh], "state", "active")
	c.must(202, "POST", path, nil)
	w.expect(w.jobByID(job), "approvalId", fresh)
	grants := w.approvals(c)
	w.expect(grants[first], "usedBy", job)
	w.expect(grants[standing], "state", "active")
	w.expect(grants[generic], "state", "active")
	w.expect(grants[other], "state", "active")
	w.expect(grants[fresh], "state", "used")
	w.expect(grants[fresh], "usedBy", job)
	w.restart()
	w.drive()
	if w.dev.Calls(fortiosdouble.CallDelete) != 1 || w.versionCount() != 3 || w.jobByID(job)["state"] != "succeeded" {
		t.Fatalf("expected one confirmed removal under the replacement grant and no reissue: %s", w.jobs())
	}
}

func TestRetireImport(t *testing.T) {
	for _, mode := range []string{
		"normal", "after intent", "before outcome", "multi vdom", "referenced", "lost reply", "disabled",
		"production", "approved production", "expired fallback", "import only", "missing chain", "fallback chain", "stale at removal",
	} {
		t.Run(mode, func(t *testing.T) {
			w, setup := retirementVersions(t)
			get := func() []map[string]any { return objects(w.admin().must(200, "GET", retentionPath, nil)["items"]) }
			initial := objects(setup.must(200, "GET", retentionPath, nil)["items"])
			if len(initial) != 3 || initial[2]["state"] != "grace" {
				t.Fatal("expected a superseded confirmed import")
			}
			old := initial[2]["objectName"].(string)
			setup.must(200, "PUT", retentionPath, map[string]any{"graceDays": 1, "automatic": true})
			if mode == "normal" {
				w.user("operator").must(403, "PUT", retentionPath, map[string]any{"graceDays": 2, "automatic": false})
				legacy := setup.must(200, "PUT", retentionPath, map[string]any{"graceDays": 1})
				if legacy["automatic"] != true {
					t.Fatal("omitting automatic changed the cleanup policy")
				}
			}
			w.clk.Advance(time.Hour)
			w.drive()
			if w.dev.Calls(fortiosdouble.CallDelete) != 0 {
				t.Fatal("grace window violated")
			}
			var ageDuringProbe atomic.Bool
			switch mode {
			case "stale at removal":
				// The selection was fresh when verification began. Age it
				// between the job's management read and the live TLS result.
				port := relay(t, w.dev.ServicePort, func() {
					if ageDuringProbe.Swap(false) {
						w.clk.Advance(25 * time.Hour)
					}
				})
				w.setEndpoints(w.bindingID, endpoint{port, "vpn.lab.example.test"})
				w.expect(w.probeBinding(w.bindingID), "verified", true)
				ageDuringProbe.Store(true)
			case "multi vdom":
				w.dev.SetFaults(fortiosdouble.Faults{MultiVDOM: true})
			case "after intent", "before outcome":
				w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
					return kind == "retire_import" && step == kind &&
						(mode == "after intent" && at == engine.AfterIntent || mode == "before outcome" && at == engine.BeforeOutcome)
				}
			case "referenced":
				w.dev.AddUnmanagedReference(old, "vpn.ipsec", "phase1-interface", "certificate", "branch")
			case "lost reply":
				w.dev.SetFaults(fortiosdouble.Faults{DropAfterApply: true})
			case "disabled":
				w.admin().must(200, "PUT", retentionPath, map[string]any{"graceDays": 1, "automatic": false})
			case "expired fallback":
				if _, err := w.app.DB.SQL().Exec("UPDATE versions SET not_after_ms=? WHERE id=?", w.clk.Now().UnixMilli(), initial[1]["versionId"]); err != nil {
					t.Fatal(err)
				}
			case "import only":
				if _, err := w.app.DB.SQL().Exec("UPDATE deployments SET mode='import' WHERE id=?", initial[2]["receiptId"]); err != nil {
					t.Fatal(err)
				}
			case "production", "approved production":
				if _, err := w.app.DB.SQL().Exec("UPDATE certificates SET environment='production' WHERE id=?", w.certID); err != nil {
					t.Fatal(err)
				}
				if mode == "approved production" {
					w.clk.Advance(24 * time.Hour)
					id := initial[2]["receiptId"]
					need := w.admin().must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "retire_import", "deploymentId": id})
					w.admin().must(201, "POST", approvals, map[string]any{"kind": "single_use", "action": "retire_import", "objects": need["named"], "password": adminPassword})
				}
			case "fallback chain":
				// The device holds the retained leaf, but not its intermediate.
				if _, err := w.app.DB.SQL().Exec("UPDATE versions SET chain_pem=? WHERE id=?", otherIntermediate(t, w.clk.Now()), initial[1]["versionId"]); err != nil {
					t.Fatal(err)
				}
			case "missing chain":
				w.dev.SetFaults(fortiosdouble.Faults{LeafOnly: true})
			}
			if mode != "approved production" {
				w.clk.Advance(24 * time.Hour)
			}
			if mode == "after intent" || mode == "before outcome" {
				want := 0
				if mode == "before outcome" {
					want = 1
				}
				if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) || w.dev.Calls(fortiosdouble.CallDelete) != want {
					t.Fatalf("expected interruption with %d removals, got %d and %v", want, w.dev.Calls(fortiosdouble.CallDelete), err)
				}
				w.restart()
			}
			w.drive()
			if mode == "stale at removal" && (ageDuringProbe.Load() || get()[2]["cleanupState"] != "needs_attention") {
				t.Fatal("expected the final gate to hold the import after the selection aged out")
			}
			if mode == "missing chain" {
				if w.dev.Calls(fortiosdouble.CallDelete) != 0 {
					t.Fatal("deleted with incomplete chain")
				}
				job := get()[2]["cleanupJobId"].(string)
				w.dev.SetFaults(fortiosdouble.Faults{})
				// Retry requires healthy evidence. The next scheduled check supplies it.
				w.clk.Advance(31 * time.Minute)
				w.drive()
				w.user("operator").must(403, "POST", "/api/v1/jobs/"+job+"/retry", nil)
				w.admin().must(202, "POST", "/api/v1/jobs/"+job+"/retry", nil)
				w.drive()
			}
			n := w.dev.Calls(fortiosdouble.CallDelete)
			if mode == "missing chain" || mode == "after intent" || mode == "before outcome" || mode == "normal" || mode == "lost reply" || mode == "approved production" {
				if n != 1 || get()[2]["cleanupState"] != "succeeded" {
					t.Fatalf("expected one verified cleanup, got %d: %s", n, w.jobs())
				}
				w.restart()
				w.drive()
				w.expect(get()[0], "state", "current")
				if w.dev.Calls(fortiosdouble.CallDelete) != 1 {
					t.Fatal("repeat delete after restart")
				}
			} else if n != 0 {
				t.Fatal("removed a protected object")
			}
		})
	}
}

func TestRetirementSharedImportNeedsEvidenceFromBothConsumers(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	owner := w.consumerID
	other := id(w, w.admin().must(201, "POST", "/api/v1/consumers", map[string]any{
		"name": "second listener", "adapter": fortios.Type, "connectionProfileId": w.connID, "environment": "lab",
	}))
	w.consumerID = other
	auth := w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	w.admin().must(202, "POST", "/api/v1/consumers/"+other+"/deploy", map[string]string{"bindingId": auth})
	w.drive()
	w.consumerID = owner
	for range 2 {
		w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
		w.drive()
	}
	old := func() map[string]any {
		t.Helper()
		items := objects(w.get(retentionPath)["items"])
		var receipt, shared map[string]any
		for _, item := range items {
			if item["versionNumber"] != float64(1) {
				continue
			}
			switch item["consumerId"] {
			case owner:
				receipt = item
			case other:
				shared = item
			}
		}
		if receipt["ownership"] != "created" || shared["fingerprint"] != receipt["fingerprint"] {
			t.Fatal("expected a shared creation receipt")
		}
		return receipt
	}
	w.expect(old(), "state", "grace")
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
	w.expect(w.admin().must(200, "POST", probePath(other, auth), nil), "verified", false)
	w.expect(old(), "state", "unknown")
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.expect(w.admin().must(200, "POST", probePath(other, auth), nil), "verified", true)
	w.expect(old(), "state", "grace")
	w.admin().must(200, "PUT", retentionPath, map[string]any{"graceDays": 1, "automatic": true})
	w.clk.Advance(25 * time.Hour)
	// Only the owner would be probed by the cleanup job. The other
	// listener stopped serving after its last, now stale observation.
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
	w.expect(old(), "dueForRecheck", false)
	w.restart()
	w.drive()
	if w.dev.Calls(fortiosdouble.CallDelete) != 0 || old()["cleanupJobId"] != nil {
		t.Fatalf("the stale shared import was scheduled, deletes=%d", w.dev.Calls(fortiosdouble.CallDelete))
	}
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.expect(w.admin().must(200, "POST", probePath(other, auth), nil), "verified", true)
	w.expect(old(), "dueForRecheck", false) // TLS alone cannot refresh the peer's selection.
	w.admin().must(202, "POST", "/api/v1/consumers/"+other+"/deploy", map[string]string{"bindingId": auth})
	w.drive()
	w.clk.Advance(time.Minute)
	w.drive()
	if w.dev.Calls(fortiosdouble.CallDelete) != 1 || old()["cleanupState"] != "succeeded" || w.versionCount() != 3 {
		t.Fatal("fresh peer selection and live proof did not allow the owner to finish once")
	}
}
