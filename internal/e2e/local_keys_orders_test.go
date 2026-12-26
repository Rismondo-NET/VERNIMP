package e2e_test

import (
	"crypto"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

const certificatesURL = "/api/v1/certificates/"

// localOrders are certificates with keys from one computer, one for each state
// in which something can order. None of them has a system yet, so nothing but
// the certificate leads to the computer.
type localOrders struct {
	*workerDelivery
	fresh, issued     string
	failed, waiting   string // jobs
	failing, awaiting string // their certificates
}

// ordersOn sets them up. approve gives what an order needs in this world.
func ordersOn(w *workerDelivery, team string, approve func(certificate string)) localOrders {
	w.t.Helper()
	c, out := w.admin(), localOrders{workerDelivery: w}
	add := func(name string) string {
		body := map[string]any{"name": name, "names": []string{name + ".lab.example.test"}, "caProfileId": w.caID, "dnsProfileIds": []string{w.dnsID}, "keyConnectionId": w.connection}
		if team != "" {
			body["ownerTeamId"] = team
		}
		return id(w.world, c.must(201, "POST", "/api/v1/certificates", body))
	}
	order := func(certificate string) string {
		approve(certificate)
		return c.must(202, "POST", certificatesURL+certificate+"/issue", nil)["jobId"].(string)
	}
	out.fresh, out.issued, out.failing, out.awaiting = add("fresh"), add("issued"), add("failing"), add("awaiting")
	w.certID = out.issued
	order(out.issued)
	w.run(func() bool { return len(w.versions()) == 1 })
	w.worker.AlterRequest = func(_ workerchan.KeyRequest, key crypto.Signer) ([]byte, error) {
		other, err := pki.NewLocalRequest(nil, []string{"other.lab.example.test"}, pki.RSA3072)
		if err != nil {
			return nil, err
		}
		return other.Sign(key)
	}
	out.failed = order(out.failing)
	w.run(func() bool { return w.jobState(out.failed) == engine.JobFailed })
	w.worker.AlterRequest = nil
	out.waiting = order(out.awaiting)
	_, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE jobs SET next_run_ms=? WHERE id=?`, store.Ms(w.clk.Now().AddDate(1, 0, 0)), out.waiting)
	backupOK(w.t, err)
	return out
}

// orderWay is one way to an order over the API.
type orderWay struct {
	name, path  string
	body        any
	certificate string
	preview     map[string]any
}

func (o localOrders) ways() []orderWay {
	issue := func(action, certificate string) map[string]any {
		return map[string]any{"action": action, "certificateId": certificate}
	}
	retry := map[string]any{"action": approval.ActionRetry, "jobId": o.failed}
	return []orderWay{
		{"first issue", certificatesURL + o.fresh + "/issue", nil, o.fresh, issue(approval.ActionIssue, o.fresh)},
		{"renew now", certificatesURL + o.issued + "/force-renew", nil, o.issued, issue(approval.ActionForceRenew, o.issued)},
		{"renew now and deliver later", certificatesURL + o.issued + "/force-renew", map[string]any{"delivery": "later"}, o.issued, issue(approval.ActionForceRenew, o.issued)},
		{"retry", "/api/v1/jobs/" + o.failed + "/retry", nil, o.failing, retry},
		{"repair", repairsURL, map[string]any{"items": []map[string]any{{"jobId": o.failed, "review": o.theJob(o.failed)["review"]}}}, o.failing, retry},
	}
}

// did is what the refused orders must leave as it was.
func (o localOrders) did() string {
	o.t.Helper()
	return fmt.Sprint(len(o.worker.MadeKeys), o.count(`SELECT count(*) FROM jobs`), o.count(`SELECT count(*) FROM acme_orders`),
		o.count(`SELECT count(*) FROM jobs WHERE state='queued'`), o.jobState(o.failed))
}

func productionKeyComputer(t *testing.T) *workerDelivery {
	t.Helper()
	w := workerSetupBinding(t, true, adapters.Binding{Kind: linuxbinding.Nginx, Params: map[string]string{"unit": "nginx.service", "combined_path": "/etc/web-tls/server.pem"}})
	w.admin().must(204, "DELETE", "/api/v1/consumers/"+w.consumer+"/bindings/"+w.binding, nil)
	w.connID, w.certID = w.connection, ""
	w.canMakeKeys(true)
	return w
}

// approveOrder names the certificate and who makes its key.
func (w *workerDelivery) approveOrder(action, certificate string) {
	w.t.Helper()
	w.singleUse(w.admin(), action, [2]string{"certificate", certificate}, [2]string{approval.KeyComputerType, w.connection})
}

// The certificate and its CA are lab and it has no system yet. The computer that
// makes the key is production, so every order needs an approval.
func TestEveryLocalKeyOrderOnAProductionComputerNeedsApproval(t *testing.T) {
	w := productionKeyComputer(t)
	c := w.admin()
	o := ordersOn(w, "", func(certificate string) { w.approveOrder(approval.ActionIssue, certificate) })
	// Until then the failed order may be retried under its own approval.
	w.clk.Advance(approval.RetryWindow + time.Hour)
	c = w.admin()
	before := o.did()
	for _, way := range o.ways() {
		t.Run(way.name, func(t *testing.T) {
			need := c.must(200, "POST", approvals+"/preview", way.preview)
			if need["required"] == "none" || !strings.Contains(fmt.Sprint(need["productionObjects"]), w.connection) {
				t.Errorf("the preview does not ask for the computer: %v", need)
			}
			if way.name == "repair" { // it answers for each piece of work
				if out := c.must(200, "POST", way.path, way.body); startedOf(out) != 0 || !strings.Contains(fmt.Sprint(out), "needs an approval") {
					t.Errorf("%v", out)
				}
			} else {
				w.refusedFor(c, "POST", way.path, way.body, w.connection)
			}
			if after := o.did(); after != before {
				t.Fatalf("a refused order did something: %s, before %s", after, before)
			}
		})
	}
	t.Run("renewal with its delivery", func(t *testing.T) {
		params := map[string]string{"unit": "nginx.service", "combined_path": "/etc/web-tls/server.pem"}
		ref := approval.PairRef(linuxbinding.Nginx, params)
		w.singleUse(c, approval.ActionPair, [2]string{"certificate", o.issued}, [2]string{"consumer", w.consumer}, [2]string{ref.Type, ref.ID},
			[2]string{"worker_host", w.worker.ID}, [2]string{approval.KeyComputerType, w.connection})
		c.must(201, "POST", "/api/v1/consumers/"+w.consumer+"/bindings", map[string]any{"certificateId": o.issued, "kind": linuxbinding.Nginx, "params": params,
			"endpoints": []map[string]any{{"host": w.worker.Source, "port": w.probePort, "sni": "issued.lab.example.test"}}})
		need := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "reissue_deliver", "certificateId": o.issued})
		var without []map[string]any
		for _, n := range objects(need["named"]) {
			if n["type"] != approval.KeyComputerType {
				without = append(without, n)
			} else if n["id"] != w.connection {
				t.Errorf("another computer: %v", n)
			}
		}
		if len(without)+1 != len(objects(need["named"])) {
			t.Fatalf("the preview does not say who makes the key: %v", need)
		}
		grant := func(status int, objects any) map[string]any {
			return c.must(status, "POST", approvals, map[string]any{"kind": "single_use", "action": "reissue_deliver", "objects": objects, "password": adminPassword})
		}
		grant(400, without)
		approved := id(w.world, grant(201, need["named"]))
		w.certID = o.issued
		c.must(202, "POST", certificatesURL+o.issued+"/force-renew", map[string]any{"delivery": "after_reissue", "approvalId": approved})
		w.run(func() bool { return len(w.versions()) == 2 && w.delivered() })
	})
	t.Run("approved", func(t *testing.T) {
		w.approveOrder(approval.ActionIssue, o.fresh)
		w.certID = o.fresh
		c.must(202, "POST", certificatesURL+o.fresh+"/issue", nil)
		w.run(func() bool { return len(w.versions()) == 1 })
	})
	t.Run("scheduled", func(t *testing.T) {
		made, orders := len(w.worker.MadeKeys), w.count(`SELECT count(*) FROM acme_orders`)
		// It has no system, so only the computer needs the approval, and the
		// page says so before the time comes.
		w.certID = o.fresh
		w.expect(w.get(certificatesURL+o.fresh), "approvalGap", "renew")
		w.travel(w.versions()[0].NotAfter.Add(-24 * time.Hour))
		c := w.admin()
		for range 20 {
			_, err := w.step()
			backupOK(t, err)
			w.clk.Advance(2 * time.Second)
		}
		if n := w.count(`SELECT count(*) FROM acme_orders`); n != orders || len(w.worker.MadeKeys) != made {
			t.Fatalf("renewed without an approval: %d orders, %d keys", n-orders, len(w.worker.MadeKeys)-made)
		}
		if got := w.openAlerts(); !slices.Contains(got, "approval_missing") {
			t.Fatalf("nothing asks for the approval: %v\n%s", got, w.jobs())
		}
		// The job is there and checks again before each step.
		w.approve(c, map[string]any{"kind": "standing", "certificateId": o.fresh, "actions": []string{"renew", "retry"}, "expiresInMinutes": 60 * 24 * 30, "reason": "test"})
		backupOK(t, w.app.Service.Schedule(w.ctx))
		for id, a := range w.approvals(c) {
			if a["kind"] == "standing" {
				c.must(200, "POST", approvals+"/"+id+"/revoke", w.approvalRevokeBody(id))
			}
		}
		const asked = `SELECT count(*) FROM worker_operations WHERE json_extract(operation,'$.kind')='create_request'`
		before := w.count(asked)
		for range 20 {
			_, err := w.step()
			backupOK(t, err)
			w.clk.Advance(2 * time.Second)
		}
		if n := w.count(asked); n != before {
			t.Fatal("the computer was asked for a key after the approval ended")
		}
		if n := w.count(`SELECT count(*) FROM acme_orders`); n != orders {
			t.Fatal("ordered after the approval ended")
		}
	})
}

// Whoever orders uses the computer. A team that lost it, or whose certificate
// has its keys from the computer of another team, orders nothing.
func TestNoTeamOrdersWithoutItsKeyComputer(t *testing.T) {
	w := localKeyWorld(t)
	admin, member := w.admin(), w.user("scoped")
	policy := func(name string, connections ...string) map[string]any {
		return map[string]any{"name": name, "caProfileIds": []string{w.caID}, "dnsProfileIds": []string{w.dnsID}, "connectionProfileIds": append([]string{}, connections...),
			"allowedNamePatterns": []string{"*.lab.example.test"}, "memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}}}
	}
	own := id(w.world, admin.must(201, "POST", "/api/v1/teams", policy("Engineering", w.connection)))
	other := policy("Operations")
	other["memberSources"] = []map[string]any{}
	otherID := id(w.world, admin.must(201, "POST", "/api/v1/teams", other))
	o := ordersOn(w, own, func(string) {})
	forward := orderWay{"run now", "/api/v1/jobs/" + o.waiting + "/run-now", nil, o.awaiting, nil}

	allowed := func(certificate, action string) bool {
		return member.must(200, "GET", certificatesURL+certificate, nil)["actions"].(map[string]any)[action].(map[string]any)["allowed"] == true
	}
	if !allowed(o.fresh, "issue") || !allowed(o.issued, "forceRenew") {
		t.Fatal("the member cannot order with the computer of the team")
	}
	for _, way := range o.ways() {
		member.must(200, "POST", approvals+"/preview", way.preview)
	}
	refuseAll := func(t *testing.T) {
		before := o.did()
		for _, way := range append(o.ways(), forward) {
			t.Run(way.name, func(t *testing.T) {
				if way.name == "repair" {
					if out := member.must(200, "POST", way.path, way.body); startedOf(out) != 0 {
						t.Errorf("%v", out)
					}
				} else {
					member.must(403, "POST", way.path, way.body)
				}
				if way.preview != nil {
					member.must(403, "POST", approvals+"/preview", way.preview)
				}
				if after := o.did(); after != before {
					t.Fatalf("a refused order did something: %s, before %s", after, before)
				}
			})
		}
		if allowed(o.fresh, "issue") || allowed(o.issued, "forceRenew") {
			t.Error("the page offers an order that is refused")
		}
	}
	t.Run("computer taken from the team", func(t *testing.T) {
		admin.must(200, "PUT", "/api/v1/teams/"+own, policy("Engineering"))
		refuseAll(t)
	})
	t.Run("computer of another team", func(t *testing.T) {
		other["connectionProfileIds"] = []string{w.connection}
		admin.must(200, "PUT", "/api/v1/teams/"+otherID, other)
		refuseAll(t)
	})
	t.Run("another system of the team", func(t *testing.T) {
		second := pendingWorker(t, w.world, w.listener, "second.lab.example.test", "lab")
		conn := activateWorker(t, w.world, second)
		second.Linux = w.worker.Linux
		_, status, err := second.Poll(w.ctx)
		wantWorkerStatus(t, 204, status, err)
		admin.must(200, "PUT", "/api/v1/teams/"+own, policy("Engineering", conn))
		consumer := id(w.world, admin.must(201, "POST", "/api/v1/consumers", map[string]string{"name": "second", "adapter": hostagent.Type, "connectionProfileId": conn, "environment": "lab", "ownerTeamId": own}))
		params := map[string]string{"unit": "nginx.service", "combined_path": "/etc/web-tls/server.pem"}
		refusals := func(c *client) (out []string) {
			for path, body := range map[string]map[string]any{
				approvals + "/preview": {"action": "pair", "certificateId": o.issued, "consumerId": consumer, "bindingKind": linuxbinding.Nginx, "bindingParams": params},
				"/api/v1/consumers/" + consumer + "/bindings": {"certificateId": o.issued, "kind": linuxbinding.Nginx, "params": params,
					"endpoints": []map[string]any{{"host": "127.0.0.1", "port": 443}}},
			} {
				status, answer := c.do("POST", path, body, nil)
				if status != 409 {
					t.Errorf("%s: %d %v", path, status, answer)
				}
				out = append(out, fmt.Sprint(answer))
			}
			body := map[string]any{"connectionProfileId": conn, "ownerTeamId": own, "plan": map[string]any{"places": []map[string]any{{"kind": linuxbinding.Nginx, "params": params,
				"endpoints": []map[string]any{{"host": "127.0.0.1", "port": 443}}}}, "names": []string{}, "certificateId": o.issued}}
			setup := id(w.world, c.must(201, "POST", setups, body))
			// The review says why, and confirming it starts nothing.
			review := c.must(200, "GET", setups+"/"+setup, nil)["review"].(map[string]any)
			if after := c.must(200, "POST", setups+"/"+setup+"/continue", map[string]any{"revision": review["revision"]}); after["state"] != "draft" {
				t.Errorf("the setup went on: %v", after["state"])
			}
			return append(out, fmt.Sprint(review["problems"]))
		}
		name := w.get(certificatesURL + o.issued)["keyComputer"].(map[string]any)["name"].(string)
		for _, says := range refusals(member) {
			if strings.Contains(says, name) || !strings.Contains(says, "cannot leave the computer that made it") {
				t.Errorf("the team reads %s", says)
			}
		}
		for _, says := range refusals(admin)[:2] {
			if !strings.Contains(says, name) {
				t.Errorf("the administrator reads %s", says)
			}
		}
		admin.must(200, "PUT", "/api/v1/teams/"+own, policy("Engineering", w.connection, conn))
		for _, says := range refusals(member) {
			if !strings.Contains(says, name) {
				t.Errorf("the team that may use the computer reads %s", says)
			}
		}
	})
	// The computer is taken after the first check, in the moment of the order.
	t.Run("again at admission", func(t *testing.T) {
		admin.must(200, "PUT", "/api/v1/teams/"+own, policy("Engineering", w.connection))
		for _, way := range o.ways()[:2] {
			_, err := w.app.DB.SQL().ExecContext(w.ctx, `CREATE TRIGGER take_computer AFTER INSERT ON jobs BEGIN DELETE FROM team_connection_profiles WHERE team_id='`+own+`'; END`)
			backupOK(t, err)
			before := o.did()
			member.must(403, "POST", way.path, way.body)
			_, err = w.app.DB.SQL().ExecContext(w.ctx, `DROP TRIGGER take_computer`)
			backupOK(t, err)
			if after := o.did(); after != before {
				t.Fatalf("%s: %s, before %s", way.name, after, before)
			}
		}
	})
	t.Run("computer of the team", func(t *testing.T) {
		member.must(202, "POST", o.ways()[1].path, nil)
		w.certID = o.issued
		w.run(func() bool { return len(w.versions()) == 2 })
		member.must(202, "POST", o.ways()[3].path, nil)
	})
}

// The computer made a key for the first renewal, which the CA then refused. A
// later renewal went through. The certificate request is now for that one, and
// the earlier order must not use it.
func TestLocalKeyOfALaterOrderIsNotUsedByAnEarlierOne(t *testing.T) {
	for _, source := range []string{"acme", "vernimp"} {
		t.Run(source, func(t *testing.T) {
			w := localKeyWorld(t)
			c, ca := w.admin(), w.caID
			refuse := func() {
				w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondRejected, Times: 1})
			}
			accept := func() {}
			if source == "vernimp" {
				ca = w.issuingCA()
				policy := func(name string) func() {
					return func() {
						_, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE issuing_ca_profiles SET policy=json_set(policy,'$.allowedNamePatterns',json_array(?)) WHERE ca_profile_id=?`, name, ca)
						backupOK(t, err)
					}
				}
				refuse, accept = policy("*.other.example.test"), policy("*.lab.example.test")
			}
			w.secureLocally(ca)
			w.run(w.delivered)
			path := certificatesURL + w.certID
			first := c.must(202, "POST", path+"/force-renew", nil)["jobId"].(string)
			refuse()
			w.run(func() bool { return w.jobState(first) == engine.JobFailed })
			if len(w.worker.MadeKeys) != 2 || len(w.versions()) != 1 {
				t.Fatalf("fixture: %d keys, %d versions\n%s", len(w.worker.MadeKeys), len(w.versions()), w.jobs())
			}
			accept()
			c.must(202, "POST", path+"/force-renew", nil)
			w.run(func() bool { return len(w.versions()) == 2 && w.delivered() })
			status, answer := c.do("POST", "/api/v1/jobs/"+first+"/retry", nil, nil)
			if status != 409 || !strings.Contains(fmt.Sprint(answer), "Choose Renew now instead of a retry") {
				t.Errorf("the retry of the earlier order: %d %v", status, answer)
			}
			w.steps(20, 2*time.Second)
			if len(w.versions()) != 2 || len(w.worker.MadeKeys) != 3 {
				t.Fatalf("the earlier order went on: %d versions, %d keys", len(w.versions()), len(w.worker.MadeKeys))
			}
			// The last check before an issuer, however the order got there.
			if _, err := store.CertificateRequestForOrder(w.ctx, w.app.DB.SQL(), w.certID, first); err == nil {
				t.Fatal("an issuer gets the request of another order")
			}
			_, err := store.CertificateRequestForOrder(w.ctx, w.app.DB.SQL(), w.certID, w.keyJob().ID)
			backupOK(t, err)
			_, err = w.app.DB.SQL().ExecContext(w.ctx, `UPDATE jobs SET state='queued',next_run_ms=0 WHERE id=?`, first)
			backupOK(t, err)
			w.steps(20, 2*time.Second)
			if len(w.versions()) != 2 || w.jobState(first) != engine.JobFailed {
				t.Fatalf("the earlier order went on: %d versions, %s", len(w.versions()), w.jobState(first))
			}
		})
	}
}

// The order that "Add a certificate" places needs the same approval.
func TestSetupOnAProductionKeyComputerNeedsApproval(t *testing.T) {
	w := productionKeyComputer(t)
	c := w.admin()
	setup, draft := w.draftSetup(c, w.localPlan(w.caID))
	if got := checkActions(reviewOf(draft)); !slices.Contains(got, approval.ActionIssue) {
		t.Fatalf("the review asks for %v", got)
	}
	out, given := w.runSetup(c, setup)
	w.certID, _ = out["certificateId"].(string)
	if !slices.Contains(given, approval.ActionIssue) || w.orders() != 1 {
		t.Fatalf("approved %v, %d orders", given, w.orders())
	}
	w.run(w.delivered)
}

// travel moves the clock and keeps the agent signed in on the way.
func (w *workerDelivery) travel(to time.Time) {
	w.t.Helper()
	for w.clk.Now().Before(to) {
		w.clk.Advance(min(15*24*time.Hour, to.Sub(w.clk.Now())))
		w.worker.URL = workerServer(w.t, w.world).URL
		_, err := w.worker.Renew(w.ctx)
		backupOK(w.t, err)
	}
}

// A computer that was set back to an old state offers a key from two orders ago.
func TestLocalKeyOfAnOldVersionIsRefused(t *testing.T) {
	w := localKeyWorld(t)
	w.secureLocally(w.caID)
	first := w.keyJob().ID
	w.run(w.delivered)
	path := certificatesURL + w.certID + "/force-renew"
	w.admin().must(202, "POST", path, nil)
	w.run(func() bool { return len(w.versions()) == 2 && w.delivered() })
	old := w.worker.MadeKeys[first].Key
	w.worker.AlterRequest = func(r workerchan.KeyRequest, _ crypto.Signer) ([]byte, error) { return r.Sign(old) }
	w.admin().must(202, "POST", path, nil)
	w.run(func() bool { return w.keyJob().State == engine.JobFailed })
	if job := w.keyJob(); !strings.Contains(job.LastError, "Nothing was ordered") || len(w.versions()) != 2 {
		t.Fatalf("%d versions, %s", len(w.versions()), job.LastError)
	}
}

// The agent cannot tell whether it has the key of the order. Nothing is ordered,
// and after the repair a retry takes the order up again.
func TestLocalKeyInDoubtStopsTheOrderUntilARetry(t *testing.T) {
	w := localKeyWorld(t)
	w.secureLocally(w.caID)
	w.worker.Faults = workerdouble.Faults{Refuse: workerchan.CreateRequest, RefuseReason: "local_key_unreadable"}
	w.run(func() bool { s := w.keyJob().State; return s == engine.JobFailed || s == engine.JobNeedsAttention })
	job := w.keyJob()
	shown := fmt.Sprint(w.get("/api/v1/jobs/" + job.ID))
	if !strings.Contains(shown, "cannot read the record or private key for this certificate") || w.count(`SELECT count(*) FROM acme_orders`) != 0 {
		t.Fatalf("the stopped order: %s", shown)
	}
	w.worker.Faults = workerdouble.Faults{}
	w.admin().must(202, "POST", "/api/v1/jobs/"+job.ID+"/retry", nil)
	w.run(w.delivered)
	if len(w.worker.MadeKeys) != 1 || w.keyJob().ID != job.ID {
		t.Fatalf("%d keys, order %s after %s", len(w.worker.MadeKeys), w.keyJob().ID, job.ID)
	}
}
