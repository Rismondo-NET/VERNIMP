package e2e_test

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

// Run an edit when the final gate first reads the clock.
type retirementClock struct {
	clock.Clock
	beforeNow func()
}

func (c retirementClock) Now() time.Time {
	c.beforeNow()
	return c.Clock.Now()
}

// The peer joined after both renewals. It has never used the import to
// retire or the rollback copy, only the owner's current version.
func TestRetirementSharedCurrent(t *testing.T) {
	for _, mode := range []string{
		"unattended", "after live check", "wrong selection", "wrong leaf", "referenced", "paused", "production peer", "approved owner",
		"unassessed manual trust", "failed observation", "pending rollback", "unpaired", "endpoint removed during probe",
		"endpoint removed at final gate", "endpoint missing from saved delivery", "other address",
	} {
		t.Run(mode, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{})
			w.issue()
			w.drive()
			for range 2 {
				w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
				w.drive()
			}
			old := objects(w.get(retentionPath)["items"])[2]
			owner := w.consumerID
			peer := id(w, w.admin().must(201, "POST", "/api/v1/consumers", map[string]any{
				"name": "second listener", "adapter": fortios.Type, "connectionProfileId": w.connID, "environment": "lab",
			}))
			w.consumerID = peer
			port := w.dev.SAMLPort
			var removeEndpoint atomic.Bool
			var binding string
			if mode == "endpoint removed during probe" {
				port = relay(t, port, func() {
					if removeEndpoint.Swap(false) {
						if err := store.SetBindingEndpoints(w.ctx, w.app.DB.SQL(), binding, nil); err != nil {
							t.Error(err)
						}
					}
				})
			}
			binding = w.bindKind(fortios.KindSAMLCert, map[string]string{fortios.ParamEntry: fortiosdouble.SAMLEntry},
				[]endpoint{{port, "saml.lab.example.test"}})
			w.admin().must(202, "POST", "/api/v1/consumers/"+peer+"/deploy", map[string]string{"bindingId": binding})
			w.drive()
			w.consumerID = owner
			dep := w.deploymentFor(peer)
			if dep.Stage != "verified" || dep.VersionID != w.deploymentFor(owner).VersionID {
				t.Fatal("expected peer on the verified current version")
			}
			w.admin().must(200, "PUT", retentionPath, map[string]any{"graceDays": 1, "automatic": true})
			w.clk.Advance(25 * time.Hour)
			if mode == "other address" {
				w.admin().must(204, "PUT", endpointsPath(peer, binding), map[string]any{"endpoints": []map[string]any{
					{"host": "::ffff:127.0.0.1", "port": port, "sni": "saml.lab.example.test"},
				}})
			}
			if mode == "failed observation" {
				w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.SAML})
			}
			if mode != "unattended" {
				w.expect(w.admin().must(200, "POST", probePath(peer, binding), nil), "verified", mode != "failed observation")
			}
			w.dev.SetFaults(fortiosdouble.Faults{})
			row := func(consumer string, number int) map[string]any {
				t.Helper()
				for _, item := range objects(w.get(retentionPath)["items"]) {
					if item["consumerId"] == consumer && item["versionNumber"] == float64(number) {
						return item
					}
				}
				t.Fatal("missing retention row")
				return nil
			}
			w.expect(row(peer, 3), "state", "unknown")
			w.clk.Advance(time.Minute)
			w.restart()
			q := w.app.DB.SQL()
			read := func() time.Time {
				t.Helper()
				places, err := store.ListDeploymentBindings(w.ctx, q, dep.ID)
				backupOK(t, err)
				return places[0].ConfiguredRead
			}
			before, writes := read(), len(w.dev.Writes())
			switch mode {
			case "endpoint removed during probe":
				removeEndpoint.Store(true)
			case "endpoint removed at final gate", "endpoint missing from saved delivery":
				// The API updates the pairing and its delivery together. A split
				// gate could check the old pairing, then accept the new delivery
				// as current with configuration evidence alone.
				const usage = "GET /api/v2/monitor/system/object/usage"
				beforeUsage := w.dev.Calls(usage)
				admin := w.admin()
				removeEndpoint.Store(true)
				w.app.Service.Deployer.Clock = retirementClock{w.clk, func() {
					if w.dev.Calls(usage) > beforeUsage && removeEndpoint.Swap(false) {
						if mode == "endpoint missing from saved delivery" {
							if err := store.SetDeploymentBindingEndpoints(w.ctx, q, dep.ID, binding, nil, false); err != nil {
								t.Error(err)
							}
						} else if status, _ := admin.do("PUT", endpointsPath(peer, binding), map[string]any{"endpoints": []endpoint{}}, nil); status != 204 {
							t.Errorf("removing peer endpoint returned %d", status)
						}
					}
				}}
			case "pending rollback":
				_, err := q.Exec("UPDATE deployments SET state='rolling_back' WHERE id=?", dep.ID)
				backupOK(t, err)
			case "unpaired":
				w.admin().must(204, "DELETE", "/api/v1/consumers/"+peer+"/bindings/"+binding, nil)
			case "wrong selection":
				// TLS keeps serving the expected leaf despite management drift.
				w.dev.AddSAMLEntry(fortiosdouble.SAMLEntry, fortiosdouble.FactoryName)
			case "wrong leaf":
				w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.SAML})
			case "referenced":
				w.dev.AddUnmanagedReference(old["objectName"].(string), "vpn.ipsec", "phase1-interface", "certificate", "branch")
			case "paused":
				w.admin().must(204, "PUT", "/api/v1/consumers/"+peer+"/paused", map[string]any{"paused": true})
			case "unassessed manual trust":
				// A manual profile can require separate approval even when
				// all the stored environment labels still say lab.
				_, err := q.Exec("UPDATE ca_profiles SET source='manual' WHERE id=?", w.caID)
				backupOK(t, err)
			case "production peer":
				_, err := q.Exec("UPDATE consumers SET environment='production' WHERE id=?", peer)
				backupOK(t, err)
			case "approved owner":
				_, err := q.Exec("UPDATE certificates SET environment='production' WHERE id=?", w.certID)
				backupOK(t, err)
				need := w.admin().must(200, "POST", approvals+"/preview", map[string]any{"action": "retire_import", "deploymentId": old["receiptId"]})
				w.approve(w.admin(), map[string]any{"kind": "single_use", "action": "retire_import", "objects": need["named"]})
			}
			calls := w.dev.Calls("")
			if mode == "unattended" {
				w.drive()
			} else {
				// Isolate the retirement job from periodic TLS checks.
				backupOK(t, (deploy.Retirement{D: w.app.Service.Deployer}).Schedule(w.ctx))
				_, err := w.app.Engine.Tick(w.ctx)
				backupOK(t, err)
			}
			done := row(owner, 1)
			if mode == "unattended" || mode == "after live check" {
				if done["cleanupState"] != "succeeded" || w.dev.Calls(fortiosdouble.CallDelete) != 1 ||
					len(w.dev.Writes()) != writes+1 || w.versionCount() != 3 || !read().After(before) {
					t.Fatalf("expected one removal after fresh read-back, got %v\n%s", done, w.jobs())
				}
				w.expect(row(peer, 3), "state", "current")
				w.expect(row(owner, 2), "state", "rollback")
				w.restart()
				w.drive()
				if len(w.dev.Writes()) != writes+1 || w.versionCount() != 3 {
					t.Fatal("repeated a write or reissued after restart")
				}
				return
			}
			if len(w.dev.Writes()) != writes || done["cleanupState"] == "succeeded" {
				t.Fatalf("removed a protected import: %v", done)
			}
			switch mode {
			case "endpoint removed during probe", "endpoint removed at final gate", "endpoint missing from saved delivery":
				w.expect(done, "cleanupState", "needs_attention")
				if removeEndpoint.Load() || !read().After(before) {
					t.Fatal("expected endpoint removal during fresh peer verification")
				}
				// The first attempt saved a fresh selection. It cannot replace
				// the peer's missing listener when the same job runs again.
				retry := func() {
					t.Helper()
					w.admin().must(202, "POST", "/api/v1/jobs/"+done["cleanupJobId"].(string)+"/retry", nil)
					_, err := w.app.Engine.Tick(w.ctx)
					backupOK(t, err)
				}
				retry()
				if got := row(owner, 1)["cleanupState"]; got != "needs_attention" || w.dev.Calls(fortiosdouble.CallDelete) != 0 || len(w.dev.Writes()) != writes {
					t.Fatalf("retry with missing peer endpoint: state=%v, deletes=%d", got, w.dev.Calls(fortiosdouble.CallDelete))
				}
				w.expect(row(owner, 3), "state", "unknown")
				// Clearing both lists leaves only a known configuration. If only
				// one list changed, the delivery and the binding disagree.
				if mode == "endpoint removed at final gate" {
					w.expect(row(peer, 3), "reason", "Keep the configured certificate. At least one binding has no live endpoint.")
				} else {
					w.expect(row(peer, 3), "state", "unknown")
				}
				w.admin().must(204, "PUT", endpointsPath(peer, binding), w.endpointList(endpoint{port, "saml.lab.example.test"}))
				w.expect(w.admin().must(200, "POST", probePath(peer, binding), nil), "verified", true)
				retry()
				if row(owner, 1)["cleanupState"] != "succeeded" || w.dev.Calls(fortiosdouble.CallDelete) != 1 || w.versionCount() != 3 {
					t.Fatal("expected one removal without reissue after restoring live peer evidence")
				}
			case "referenced":
				w.expect(row(peer, 3), "state", "current")
			case "wrong leaf":
				if !read().After(before) {
					t.Fatal("expected management evidence before the failed peer probe")
				}
				w.expect(row(peer, 3), "state", "unknown")
			default:
				if !read().Equal(before) {
					t.Fatal("refreshed a selection without proof or authority")
				}
				if mode == "paused" && w.dev.Calls("") != calls {
					t.Fatal("contacted device despite a paused peer")
				}
				if mode == "production peer" || mode == "approved owner" || mode == "unassessed manual trust" {
					if w.dev.Calls("") != calls || !strings.Contains(w.jobs(), "approval") || !strings.Contains(w.jobs(), peer) {
						t.Fatalf("expected approval hold before device contact: %s", w.jobs())
					}
				}
			}
		})
	}
}
