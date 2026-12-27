package e2e_test

import (
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/baodouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/cloudflaredouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
)

const (
	storesPath = "/api/v1/secret-stores"
	fwPlace    = "network/firewalls/fw1"
	dnsPlace   = "network/dns"
)

func storeBody(b *baodouble.Server) map[string]any {
	return map[string]any{"name": "Vault one", "address": b.URL, "trustedRootsPem": b.RootsPEM(), "roleId": b.RoleID, "secretId": b.SecretID}
}

// fromStore is a place in a store: for each field of the credential the field of
// the secret.
func fromStore(storeID, place string, fields map[string]string) map[string]any {
	mount, path, _ := strings.Cut(place, "/")
	return map[string]any{"storeId": storeID, "mount": mount, "path": path, "fields": fields}
}

// fwConnection is the connection of the default world with its credential in a store.
func fwConnection(w *world, storeID string) map[string]any {
	return map[string]any{"name": "lab fw", "adapter": fortios.Type, "host": w.dev.Host, "port": w.dev.Port, "environment": "lab",
		"pins": []string{w.dev.FactoryPin()}, "allowLoopback": true, "fromStore": fromStore(storeID, fwPlace, map[string]string{"credential": "token"})}
}

// storeWorld has a store, and a DNS provider and a connection that read their
// credentials from it.
func storeWorld(t *testing.T) (w *world, b *baodouble.Server, storeID string) {
	t.Helper()
	w = newWorldWith(t, worldOptions{loopback: true, cloudflare: true})
	w.mirror()
	w.cf.AddZone("example.test")
	w.serveZones("example.test")
	w.ensureDev()
	b = baodouble.New(t)
	b.Set(fwPlace, map[string]any{"token": w.dev.Token, "note": "rack 4"})
	b.Set(dnsPlace, map[string]any{"api_token": cloudflaredouble.Token})
	c := w.admin()
	storeID = id(w, c.must(201, "POST", storesPath, storeBody(b)))
	w.caID = id(w, c.must(201, "POST", "/api/v1/ca-profiles", w.caBody("lab ca", nil)))
	w.dnsID = id(w, c.must(201, "POST", "/api/v1/dns-profiles", map[string]any{"name": "lab dns", "provider": "cloudflare", "zones": []string{"example.test"},
		"allowLoopback": true, "fromStore": fromStore(storeID, dnsPlace, map[string]string{"api_token": "api_token"})}))
	w.connID = id(w, c.must(201, "POST", "/api/v1/connection-profiles", fwConnection(w, storeID)))
	w.mustCert("lab wildcard", []string{"*.lab.example.test"}, w.dnsID)
	w.consumerID = id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "lab fw", "adapter": fortios.Type, "connectionProfileId": w.connID, "environment": "lab"}))
	w.bind(nil)
	return w, b, storeID
}

// keptOut fails if one of the values, which came from a store or sign in to it,
// is in what the server said or stored. It closes the world.
func (w *world) keptOut(values ...string) {
	w.t.Helper()
	rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
	backupOK(w.t, err)
	journal, err := json.Marshal(rows)
	backupOK(w.t, err)
	places := map[string]string{"logs": w.logs.String(), "API answers": w.answers.String(), "audit rows": string(journal)}
	if !strings.Contains(places["API answers"], "csrfToken") || !strings.Contains(places["audit rows"], "secret_store.created") {
		w.t.Fatal("the scan cannot see what was said")
	}
	w.close()
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(w.cfg.Database + suffix)
		if err != nil && suffix == "" {
			w.t.Fatal(err)
		}
		places["database file"+suffix] = string(data)
	}
	for _, v := range append(values, "invented-token-", baodouble.EchoedText) {
		for place, text := range places {
			if strings.Contains(text, v) {
				w.t.Errorf("a value that starts with %.9q is in the %s", v, place)
			}
		}
	}
}

func (w *world) statusOf(list, objectID string) string {
	w.t.Helper()
	key := map[string]string{"connection-profiles": "connectionProfiles", "dns-profiles": "dnsProfiles"}[list]
	for _, o := range objects(w.get("/api/v1/" + list)[key]) {
		if o["id"] == objectID {
			s, _ := o["status"].(string)
			return s
		}
	}
	w.t.Fatalf("no %s in %s", objectID, list)
	return ""
}

func (w *world) servesVersion(version float64) {
	w.t.Helper()
	if d := w.deployment(); d["versionNumber"] != version || d["stage"] != "verified" {
		w.t.Fatalf("want version %v in use, the newest delivery is %v %v\n%s", version, d["versionNumber"], d["stage"], w.jobs())
	}
}

var secretStoreRoutes = []string{"GET " + storesPath, "POST " + storesPath, "PUT " + storesPath + "/{id}", "DELETE " + storesPath + "/{id}", "POST " + storesPath + "/{id}/test"}

func TestCredentialsFromASecretStore(t *testing.T) { exerciseSecretStores(t) }

// A certificate is issued and delivered with credentials that exist only in the
// store. They change between two uses, and nobody clicks. The way back is to
// enter them.
func exerciseSecretStores(t *testing.T) *world {
	t.Helper()
	w, b, storeID := storeWorld(t)
	c := w.admin()
	w.issue()
	w.drive()
	w.servesVersion(1)

	first, reads := w.dev.Token, b.Reads(fwPlace)
	w.dev.Token = "CANARY-rotated-token-0123456789"
	b.Set(fwPlace, map[string]any{"token": w.dev.Token})
	c = w.admin()
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	w.servesVersion(2)
	if b.Reads(fwPlace) == reads || w.auditActions()["connection_profile.credential_changed_in_store"] != 0 || w.statusOf("connection-profiles", w.connID) != "ok" {
		t.Fatalf("the changed credential was not simply used\n%s", w.jobs())
	}
	if n := b.OpenTokens(); n != 0 {
		t.Errorf("%d tokens were not revoked", n)
	}

	c = w.admin()
	shown := objects(c.must(200, "GET", storesPath, nil)["secretStores"])
	if len(shown) != 1 || len(objects(shown[0]["usedBy"])) != 2 {
		t.Fatalf("the store does not say what uses it: %v", shown)
	}
	refused, _ := c.must(409, "DELETE", storesPath+"/"+storeID, nil)["error"].(string)
	if !strings.Contains(refused, "lab dns") || !strings.Contains(refused, "lab fw") {
		t.Errorf("the refusal does not name what uses the store: %q", refused)
	}
	place := map[string]any{"mount": "network", "path": "firewalls/fw1"}
	if got := c.must(200, "POST", storesPath+"/"+storeID+"/test", place)["fields"].([]any); len(got) != 1 || got[0] != "token" {
		t.Errorf("the test answers %v", got)
	}
	c.must(200, "POST", storesPath+"/"+storeID+"/test", map[string]any{})

	// A change needs the password, and the secret ID stays with its address.
	change := map[string]any{"revision": 1, "name": "Vault one", "address": b.URL, "trustedRootsPem": b.RootsPEM(), "roleId": b.RoleID}
	path := storesPath + "/" + storeID
	if status, _ := c.do("PUT", path, with(change, "ownPassword", "not the password"), nil); status < 400 {
		t.Error("a store changed without the right password")
	}
	c.must(400, "PUT", path, confirmed(with(change, "address", "https://other.example.test:8200")))
	c.must(204, "PUT", path, confirmed(change))
	c.must(409, "PUT", path, confirmed(change)) // an older revision

	c.must(204, "PUT", "/api/v1/dns-profiles/"+w.dnsID+"/credential", map[string]any{"credential": map[string]any{"api_token": cloudflaredouble.Token}})
	c.must(204, "PUT", "/api/v1/connection-profiles/"+w.connID+"/credential", map[string]any{"token": w.dev.Token})
	c.must(204, "DELETE", path, nil)
	if n := w.count(`SELECT (SELECT count(*) FROM secret_store_credentials)+(SELECT count(*) FROM secrets WHERE purpose='secret-store-sign-in')`); n != 0 {
		t.Errorf("%d rows of the store are left", n)
	}
	reads = b.Reads(fwPlace)
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	w.servesVersion(3)
	if b.Reads(fwPlace) != reads {
		t.Error("the typed credential still reads the store")
	}
	w.keptOut(first, w.dev.Token, cloudflaredouble.Token, b.SecretID)
	return w
}

// What a store refuses is said with its cause, and nothing is saved.
func TestASecretStoreThatCannotBeUsedIsNotSaved(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true, noCA: true})
	b := baodouble.New(t)
	b.Set(fwPlace, map[string]any{"token": w.dev.Token})
	c := w.admin()
	w.expectCause(c.must(409, "POST", storesPath, with(storeBody(b), "secretId", "wrong-secret-id"))["cause"], "secret_store_sign_in_refused", "warning")
	w.expectCause(c.must(409, "POST", storesPath, with(storeBody(b), "trustedRootsPem", ""))["cause"], "secret_store_untrusted", "warning")
	c.must(400, "POST", storesPath, with(storeBody(b), "address", "http://bao.example.test:8200"))
	if n := w.count(`SELECT (SELECT count(*) FROM secret_stores)+(SELECT count(*) FROM secrets WHERE purpose='secret-store-sign-in')`); n != 0 {
		t.Fatalf("%d rows were saved", n)
	}
	storeID := id(w, c.must(201, "POST", storesPath, storeBody(b)))
	good := fwConnection(w, storeID)
	for want, from := range map[string]map[string]any{
		"secret_store_secret_missing": fromStore(storeID, "network/other", map[string]string{"credential": "token"}),
		"secret_store_field_missing":  fromStore(storeID, fwPlace, map[string]string{"credential": "password"}),
	} {
		w.expectCause(c.must(409, "POST", "/api/v1/connection-profiles", with(good, "fromStore", from))["cause"], want, "warning")
	}
	b.Deny(fwPlace, true)
	w.expectCause(c.must(409, "POST", "/api/v1/connection-profiles", good)["cause"], "secret_store_no_access", "warning")
	b.Deny(fwPlace, false)
	c.must(400, "POST", "/api/v1/connection-profiles", with(good, "token", "typed as well"))
	if n := w.count(`SELECT count(*) FROM connection_profiles`); n != 0 {
		t.Fatalf("%d connections were saved", n)
	}
	w.connID = id(w, c.must(201, "POST", "/api/v1/connection-profiles", good))
	b.Delete(fwPlace)
	w.expectCause(c.must(409, "POST", storesPath+"/"+storeID+"/test", map[string]any{"mount": "network", "path": "firewalls/fw1"})["cause"], "secret_store_secret_deleted", "warning")

	// Only an administrator sees where a credential is.
	for _, role := range []string{"viewer", "operator"} {
		u := w.user(role)
		u.must(403, "GET", storesPath, nil)
		u.must(403, "PUT", "/api/v1/connection-profiles/"+w.connID+"/credential", map[string]any{"fromStore": good["fromStore"]})
		for _, p := range objects(u.must(200, "GET", "/api/v1/connection-profiles", nil)["connectionProfiles"]) {
			if p["fromStore"] != nil {
				t.Errorf("the %s sees the place in the store", role)
			}
		}
	}
	if p := objects(w.get("/api/v1/connection-profiles")["connectionProfiles"])[0]; p["fromStore"] == nil {
		t.Error("the administrator does not see the place in the store")
	}
	w.keptOut(w.dev.Token, b.SecretID, "wrong-secret-id")
}

// The right to read is taken away between two steps of a delivery. Nothing is
// written, the credential does not count as refused, and the delivery goes on by
// itself when the right is back.
func TestAccessToTheStoreIsRevokedDuringADelivery(t *testing.T) {
	w, b, _ := storeWorld(t)
	w.issue()
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		if kind == "deploy" && step == "plan" && at == engine.BeforeOutcome {
			b.Deny(fwPlace, true)
		}
		return false
	}
	refused := func(attempts int) func() bool {
		return func() bool {
			return w.count(`SELECT count(*) FROM steps WHERE name='stage' AND state='retry' AND attempts>=?`, attempts) > 0
		}
	}
	backupOK(t, w.driveUntil(refused(2)))
	w.app.Engine.Crash = nil
	if len(w.dev.Writes()) != 0 || w.statusOf("connection-profiles", w.connID) != "ok" {
		t.Fatalf("a store that refuses changed the system or its connection\n%s", w.jobs())
	}
	b.Deny(fwPlace, false)
	w.drive()
	w.servesVersion(1)

	// Nobody gives the right back in time: the delivery waits for a person.
	b.Deny(fwPlace, true)
	writes := len(w.dev.Writes())
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	dep := w.deployment()
	ev := w.expectCause(dep["failure"], "secret_store_no_access", "error")
	w.expect(ev, "secretStore", "Vault one")
	if len(w.dev.Writes()) != writes || w.statusOf("connection-profiles", w.connID) != "ok" {
		t.Fatalf("a store that refuses changed the system or its connection\n%s", w.jobs())
	}
	b.Deny(fwPlace, false)
	w.admin().must(202, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/retry", nil)
	w.drive()
	w.servesVersion(2)
	w.keptOut(w.dev.Token, b.SecretID)
}

// storeCheck runs the next look at the stores.
func (w *world) storeCheck() {
	w.t.Helper()
	w.clk.Advance(6 * time.Minute)
	backupOK(w.t, w.app.Service.Schedule(w.ctx))
}

// The system refuses the credential in the store. It is not sent again until the
// store has another one, and then the stopped delivery goes on without a person.
func TestARefusedCredentialIsUsedAgainWhenTheStoreHasAnother(t *testing.T) {
	w, b, _ := storeWorld(t)
	good := w.dev.Token
	b.Set(fwPlace, map[string]any{"token": "CANARY-wrong-token-0123456789"})
	w.issue()
	rejected := func() bool { return w.statusOf("connection-profiles", w.connID) == "credential_rejected" }
	backupOK(t, w.driveUntil(rejected))
	calls := w.dev.Calls("")
	for range 4 {
		w.clk.Advance(6 * time.Minute)
		_, err := w.step()
		backupOK(t, err)
	}
	if n := w.dev.Calls("") - calls; n != 0 || !rejected() {
		t.Fatalf("the refused credential was sent %d times again", n)
	}
	b.Set(fwPlace, map[string]any{"token": "CANARY-again-wrong"})
	w.storeCheck()
	backupOK(t, w.driveUntil(rejected))
	b.Set(fwPlace, map[string]any{"token": good})
	w.storeCheck()
	if rejected() || w.auditActions()["connection_profile.credential_changed_in_store"] != 2 || w.auditActions()["connection_profile.delivery_resumed"] != 2 {
		t.Fatalf("the new credential is not used: %v", w.auditActions())
	}
	w.drive()
	w.servesVersion(1)
	w.keptOut(good, "CANARY-wrong-token-0123456789", "CANARY-again-wrong")
}

// What stopped for another reason, or with an unknown outcome, waits for a person
// also when the credential changes.
func TestOnlyWhatTheRefusalStoppedGoesOn(t *testing.T) {
	for name, change := range map[string]string{
		"unknown outcome": `UPDATE steps SET state='unknown' WHERE state='failed_terminal'`,
		"another cause":   `UPDATE jobs SET cause_code='device_unreachable' WHERE kind='deploy'`,
		"paused":          `UPDATE consumers SET paused=1`,
	} {
		t.Run(name, func(t *testing.T) {
			w, b, _ := storeWorld(t)
			good := w.dev.Token
			b.Set(fwPlace, map[string]any{"token": "CANARY-wrong-token-0123456789"})
			w.issue()
			w.drive()
			w.exec(change)
			b.Set(fwPlace, map[string]any{"token": good})
			w.storeCheck()
			if n := w.count(`SELECT count(*) FROM jobs WHERE kind='deploy' AND state='needs_attention' AND attempt=0`); n != 1 || w.statusOf("connection-profiles", w.connID) != "ok" {
				t.Fatalf("the delivery did not stay as it was\n%s", w.jobs())
			}
		})
	}
}

// A look at the store in between, here for a change of the zones that is refused,
// does not hide the new version. The order that stopped at its DNS provider goes on
// with it, and the history says why.
func TestAReadInBetweenDoesNotHideANewVersion(t *testing.T) {
	w, b, _ := storeWorld(t)
	b.Set(dnsPlace, map[string]any{"api_token": "CANARY-wrong-token-0123456789"})
	w.issue()
	w.drive()
	if w.statusOf("dns-profiles", w.dnsID) != "credential_rejected" {
		t.Fatalf("the DNS credential was not refused\n%s", w.jobs())
	}
	b.Set(dnsPlace, map[string]any{"api_token": cloudflaredouble.Token})
	w.admin().must(409, "PUT", "/api/v1/dns-profiles/"+w.dnsID+"/zones", map[string]any{"expectedZones": []string{"example.test"}, "zones": []string{"other.test"}})
	_, err := w.app.Keys.Credential(w.ctx, w.app.DB.SQL(), w.secretOf("dns_profiles", w.dnsID), w.dnsID, keystore.PurposeDNSCredential)
	backupOK(t, err)
	w.storeCheck()
	if w.statusOf("dns-profiles", w.dnsID) != "ok" {
		t.Fatal("the new version was taken for the refused one")
	}
	w.drive()
	w.servesVersion(1)
	if n := w.count(`SELECT count(*) FROM audit_log WHERE actor='system' AND action='certificate.order_continued' AND object_id=?`, w.certID); n != 1 {
		t.Fatalf("the history names the continued order %d times", n)
	}
}

// stoppedOrder has an order that stopped because its DNS provider refused the
// credential in the store.
func stoppedOrder(t *testing.T) (*world, *baodouble.Server) {
	t.Helper()
	w, b, _ := storeWorld(t)
	b.Set(dnsPlace, map[string]any{"api_token": "CANARY-wrong-token-0123456789"})
	w.issue()
	w.drive()
	if n := w.count(`SELECT count(*) FROM jobs WHERE kind='issue' AND state IN ('failed','needs_attention') AND attempt=0`); n != 1 || w.statusOf("dns-profiles", w.dnsID) != "credential_rejected" {
		t.Fatalf("the order did not stop at its DNS provider\n%s", w.jobs())
	}
	return w, b
}

func TestAnOrderThatMayNotGoOnWaits(t *testing.T) {
	for name, change := range map[string]string{
		"unknown outcome": `UPDATE steps SET state='unknown' WHERE state='failed_terminal'`,
		"another cause":   `UPDATE jobs SET cause_code='device_unreachable' WHERE kind='issue'`,
		"paused":          `UPDATE certificates SET paused=1`,
		"archived":        `UPDATE certificates SET archived=1,paused=1`,
		"ordered again": `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
			SELECT 'later',kind,'later',subject_type,subject_id,'cancelled',0,created_ms,updated_ms FROM jobs WHERE kind='issue'`,
		"continued already": `UPDATE jobs SET params=json_set(params,'$.continued_after_refusal',(SELECT refused_version FROM secret_store_credentials WHERE refused_version<>'')) WHERE kind='issue'`,
	} {
		t.Run(name, func(t *testing.T) {
			w, b := stoppedOrder(t)
			w.exec(change)
			b.Set(dnsPlace, map[string]any{"api_token": cloudflaredouble.Token})
			w.storeCheck()
			w.storeCheck()
			if n := w.count(`SELECT count(*) FROM jobs WHERE kind='issue' AND state IN ('failed','needs_attention') AND attempt=0`); n != 1 || w.statusOf("dns-profiles", w.dnsID) != "ok" {
				t.Fatalf("the order did not stay as it was\n%s", w.jobs())
			}
		})
	}
}

// The credential changes while the certificate is paused. Resume continues the
// order at once, and only once for this change.
func TestResumeContinuesTheOrderAfterARotation(t *testing.T) {
	w, b := stoppedOrder(t)
	pause := func(paused bool) {
		w.admin().must(204, "PUT", "/api/v1/certificates/"+w.certID+"/paused", map[string]any{"paused": paused})
	}
	pause(true)
	b.Set(dnsPlace, map[string]any{"api_token": cloudflaredouble.Token})
	w.storeCheck()
	if n := w.count(`SELECT count(*) FROM jobs WHERE kind='issue' AND attempt=0`); n != 1 || w.statusOf("dns-profiles", w.dnsID) != "ok" {
		t.Fatalf("the order of a paused certificate went on\n%s", w.jobs())
	}
	pause(false)
	if n := w.count(`SELECT count(*) FROM jobs WHERE kind='issue' AND state='queued' AND attempt=1`); n != 1 {
		t.Fatalf("Resume did not continue the order\n%s", w.jobs())
	}
	pause(true)
	pause(false)
	w.drive()
	w.servesVersion(1)
	if n := w.count(`SELECT count(*) FROM audit_log WHERE action='certificate.order_continued'`); n != 1 {
		t.Fatalf("the order was continued %d times", n)
	}
}

// More orders than one pass takes: the ones that may not start do not keep the
// others from their turn.
func TestAPassContinuesABoundedNumberOfOrders(t *testing.T) {
	w, b := stoppedOrder(t)
	w.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<24)
		INSERT INTO certificates(id,name,names,ca_profile_id,dns_profile_ids,key_policy,environment,created_ms)
		SELECT 'copy'||i,'copy'||i,'["copy'||i||'.example.test"]',c.ca_profile_id,c.dns_profile_ids,c.key_policy,c.environment,c.created_ms FROM n,certificates c WHERE c.id='` + w.certID + `'`)
	w.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,lock_key,state,params,next_run_ms,created_ms,updated_ms,cause_code,cause_evidence)
		SELECT 'job-'||c.id,j.kind,'key-'||c.id,'certificate',c.id,'certificate:'||c.id,j.state,j.params,0,j.created_ms,j.updated_ms,j.cause_code,j.cause_evidence
		FROM certificates c,jobs j WHERE c.id LIKE 'copy%' AND j.kind='issue'`)
	b.Set(dnsPlace, map[string]any{"api_token": cloudflaredouble.Token})
	for pass, want := range []int{20, 25, 25} {
		w.storeCheck()
		if n := w.count(`SELECT count(*) FROM jobs WHERE kind='issue' AND attempt=1`); n != want {
			t.Fatalf("pass %d: %d orders went on, want %d", pass, n, want)
		}
	}
}

// refusedCA has an order that stopped at its DNS provider, whose CA has a staging
// directory that is no longer allowed. The store has a good credential again.
func refusedCA(t *testing.T) *world {
	t.Helper()
	w, b := stoppedOrder(t)
	w.exec(`INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca_refused','refused','https://staging.example.test/directory','staging',0)`)
	w.exec(`INSERT INTO certificates(id,name,names,ca_profile_id,dns_profile_ids,key_policy,environment,created_ms)
		SELECT 'copy','copy','["copy.example.test"]',ca_profile_id,dns_profile_ids,key_policy,environment,created_ms FROM certificates WHERE id=?`, w.certID)
	w.exec(`UPDATE certificates SET ca_profile_id='ca_refused' WHERE id=?`, w.certID)
	b.Set(dnsPlace, map[string]any{"api_token": cloudflaredouble.Token})
	return w
}

func (w *world) attempts(certificate string, want int) {
	w.t.Helper()
	if n := w.count(`SELECT count(*) FROM jobs WHERE kind='issue' AND subject_id=? AND attempt=?`, certificate, want); n != 1 {
		w.t.Fatalf("the order of %s is not at attempt %d\n%s", certificate, want, w.jobs())
	}
}

func TestARefusedCADoesNotStopTheOtherOrders(t *testing.T) {
	w := refusedCA(t)
	w.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,lock_key,state,params,next_run_ms,created_ms,updated_ms,cause_code,cause_evidence)
		SELECT 'job-copy',kind,'key-copy','certificate','copy','certificate:copy',state,params,0,created_ms,updated_ms,cause_code,cause_evidence FROM jobs WHERE kind='issue'`)
	w.storeCheck()
	w.attempts(w.certID, 0)
	w.attempts("copy", 1)
}

func TestARefusedCADoesNotStopResume(t *testing.T) {
	w := refusedCA(t)
	resume := func(status int) {
		t.Helper()
		w.admin().must(status, "PUT", "/api/v1/certificates/"+w.certID+"/paused", map[string]any{"paused": false})
	}
	w.exec(`UPDATE certificates SET paused=1 WHERE id=?`, w.certID)
	w.storeCheck()
	resume(204)
	if n := w.count(`SELECT paused FROM certificates WHERE id=?`, w.certID); n != 0 {
		t.Fatal("Resume was undone")
	}
	w.attempts(w.certID, 0)

	// An error of the database is no answer about one order.
	w.exec(`UPDATE certificates SET paused=1 WHERE id=?`, w.certID)
	w.exec(`UPDATE ca_profiles SET created_ms='broken' WHERE id='ca_refused'`)
	resume(500)
	if n := w.count(`SELECT paused FROM certificates WHERE id=?`, w.certID); n != 1 {
		t.Fatal("Resume went on after an error of the database")
	}
}

// stoppedRenewal has a scheduled renewal that stopped because its DNS provider
// refused the credential in the store, which has a good one again.
func stoppedRenewal(t *testing.T) *clockSim {
	t.Helper()
	w, b, _ := storeWorld(t)
	w.ca.DisableARI()
	w.exec(`UPDATE consumers SET paused=1`)
	s := &clockSim{world: w, validity: 30 * renewalDay, backdate: time.Hour, dated: map[string]bool{}}
	s.issueFirst()
	first, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	w.ca.ExpireAuthorizations(t, first.Serial)
	b.Set(dnsPlace, map[string]any{"api_token": "CANARY-wrong-token-0123456789"})
	for range 24 * 25 {
		if s.renewals(0) != 0 {
			break
		}
		s.run(time.Hour, time.Hour)
	}
	if n := s.renewals(0); n != 1 || w.statusOf("dns-profiles", w.dnsID) != "credential_rejected" {
		t.Fatalf("no renewal stopped at the DNS provider\n%s", w.jobs())
	}
	b.Set(dnsPlace, map[string]any{"api_token": cloudflaredouble.Token})
	return s
}

// renewals counts the scheduled renewals that wait after so many retries.
func (s *clockSim) renewals(attempt int) int {
	return s.count(`SELECT count(*) FROM jobs WHERE kind='issue' AND json_extract(params,'$.action')='renew' AND state IN ('failed','needs_attention') AND attempt=?`, attempt)
}

// resume pauses the certificate and resumes it.
func (s *clockSim) resume() {
	for _, paused := range []bool{true, false} {
		s.admin().must(204, "PUT", "/api/v1/certificates/"+s.certID+"/paused", map[string]any{"paused": paused})
	}
}

// A scheduled renewal is no order of a person. A changed credential or Resume does
// not start it past the scheduler, which tries it again by itself when its turn
// comes.
func TestAStoppedRenewalGoesOnWithTheScheduler(t *testing.T) {
	s := stoppedRenewal(t)
	s.storeCheck()
	s.resume()
	if s.statusOf("dns-profiles", s.dnsID) != "ok" || s.renewals(0) != 1 {
		t.Fatalf("the renewal did not wait for its turn\n%s", s.jobs())
	}
	s.run(2*renewalDay, 6*time.Hour)
	if s.versionCount() != 2 || s.count(`SELECT count(*) FROM audit_log WHERE action='certificate.order_continued'`) != 0 {
		t.Fatalf("%d versions, want the renewal by the scheduler\n%s", s.versionCount(), s.jobs())
	}
}

func TestAStoppedRenewalKeepsTheLimitsOfTheScheduler(t *testing.T) {
	for name, stop := range map[string]func(s *clockSim){
		"implausible clock": func(s *clockSim) {
			s.ca.SetDate(func() time.Time { return time.Date(9999, 12, 31, 12, 0, 0, 0, time.UTC) })
			ca, err := store.GetCAProfile(s.ctx, s.app.DB.SQL(), s.caID)
			backupOK(s.t, err)
			s.clk.Advance(2 * time.Hour)
			if asked, err := s.app.Service.Issuer.ProbeClock(s.ctx, ca); err != nil || !asked {
				s.t.Fatalf("the CA was not asked for its time: %v", err)
			}
		},
		"orders for the same names": func(s *clockSim) {
			// They belong to another certificate, so nothing else keeps this order back.
			s.exec(`INSERT INTO certificates(id,name,names,ca_profile_id,dns_profile_ids,key_policy,environment,paused,created_ms)
				SELECT 'twin','twin',names,ca_profile_id,dns_profile_ids,key_policy,environment,1,created_ms FROM certificates WHERE id=?`, s.certID)
			s.exec(`INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,finalize_sent_ms,created_ms,updated_ms)
				SELECT 'sent'||n.value,'twin','none',?1,'valid','none',?2,?2,?2 FROM json_each('[1,2,3,4]') n`, s.caID, s.clk.Now().UnixMilli())
		},
		"attempts used up and expired": func(s *clockSim) {
			s.exec(`UPDATE policy SET renewal_attempts=1`)
			s.clk.Advance(20 * renewalDay)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := stoppedRenewal(t)
			stop(s)
			s.storeCheck()
			s.resume()
			s.run(2*renewalDay, 6*time.Hour)
			if s.statusOf("dns-profiles", s.dnsID) != "ok" || s.renewals(0) != 1 || s.versionCount() != 1 {
				t.Fatalf("the renewal went on past the limits\n%s", s.jobs())
			}
		})
	}
}

// An order that changes the certificate is judged by the providers it will use,
// not by the ones the certificate still has.
func TestAnOrderThatChangesTheProvidersIsJudgedByTheNewOnes(t *testing.T) {
	for name, tc := range map[string]struct {
		both   bool   // from A to A and B, else from A to B
		status string // of the other provider that the order names or no longer names
		goesOn bool
	}{
		"to another, the old one refused":        {status: "credential_rejected", goesOn: true},
		"to both, the other one refused as well": {both: true, status: "credential_rejected"},
		"to both, the other one works":           {both: true, status: "ok", goesOn: true},
	} {
		t.Run(name, func(t *testing.T) {
			w, b := stoppedOrder(t)
			// The provider that refused is the one in the store. Here the other one is A or B.
			other := id(w, w.admin().must(201, "POST", "/api/v1/dns-profiles", map[string]any{"name": "other dns", "provider": "cloudflare", "zones": []string{"example.test"},
				"allowLoopback": true, "credential": map[string]string{"api_token": cloudflaredouble.Token}}))
			w.exec(`UPDATE dns_profiles SET status=? WHERE id=?`, tc.status, other)
			before, wants := other, []string{w.dnsID}
			if tc.both {
				before, wants = w.dnsID, []string{w.dnsID, other}
			}
			w.exec(`UPDATE certificates SET dns_profile_ids=json_array(?) WHERE id=?`, before, w.certID)
			w.exec(`UPDATE jobs SET params=json_set(params,'$.change',?) WHERE kind='issue'`, store.JSONString(map[string]any{"dnsProfileIds": wants}))
			b.Set(dnsPlace, map[string]any{"api_token": cloudflaredouble.Token})
			w.storeCheck()
			if n := w.count(`SELECT count(*) FROM jobs WHERE kind='issue' AND attempt=1`); (n == 1) != tc.goesOn {
				t.Fatalf("goes on: %v, want %v\n%s", n == 1, tc.goesOn, w.jobs())
			}
		})
	}
}

func (w *world) secretOf(table, objectID string) (secretID string) {
	w.t.Helper()
	column := map[string]string{"dns_profiles": "credential_secret_id", "connection_profiles": "auth_secret_id"}[table]
	backupOK(w.t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT `+column+` FROM `+table+` WHERE id=?`, objectID).Scan(&secretID))
	return secretID
}

// A call is still under way with the old version when the new one is written and
// used elsewhere. Its refusal counts for the old version.
func TestALateRefusalCountsForTheVersionThatWasSent(t *testing.T) {
	w, b, _ := storeWorld(t)
	good := w.dev.Token
	b.Set(fwPlace, map[string]any{"token": "CANARY-wrong-token-0123456789"})
	w.app.Engine.Crash = func(kind, _ string, at engine.CrashPoint) bool {
		if kind == "deploy" && at == engine.BeforeOutcome && b.Version(fwPlace) == 2 {
			b.Set(fwPlace, map[string]any{"token": good})
			_, err := w.app.Keys.Credential(w.ctx, w.app.DB.SQL(), w.secretOf("connection_profiles", w.connID), w.connID, keystore.PurposeDeviceToken)
			backupOK(t, err)
		}
		return false
	}
	w.issue()
	backupOK(t, w.driveUntil(func() bool { return w.statusOf("connection-profiles", w.connID) == "credential_rejected" }))
	if n := w.count(`SELECT count(*) FROM secret_store_credentials WHERE refused_version LIKE '2@%'`); n != 1 || b.Version(fwPlace) != 3 {
		t.Fatal("the refusal does not name the version that was sent")
	}
	w.storeCheck()
	w.drive()
	w.servesVersion(1)
}

// The credential changes between two records of one order.
func TestRotationBetweenTwoDNSRecords(t *testing.T) {
	w, b, _ := storeWorld(t)
	w.mustCert("two names", []string{"a.example.test", "b.example.test"}, w.dnsID)
	w.cf.OnChange(func(name, value string, present bool) {
		if !present {
			w.ca.ClearTXT(name)
			return
		}
		w.ca.SetTXT(name, value)
		if b.Version(dnsPlace) == 1 {
			w.cf.Token = "CANARY-rotated-token-0123456789"
			b.Set(dnsPlace, map[string]any{"api_token": w.cf.Token})
		}
	})
	w.issue()
	w.drive()
	if n := w.count(`SELECT count(*) FROM versions WHERE certificate_id=?`, w.certID); n != 1 || w.auditActions()["credential.rejected"] != 0 {
		t.Fatalf("the second record used the old credential\n%s", w.jobs())
	}
}

// One secret that is missing or slow does not keep the others from being looked
// at, and neither does it when it comes first in every pass.
func TestOneSecretDoesNotHideTheOthers(t *testing.T) {
	w, b, storeID := storeWorld(t)
	c := w.admin()
	var places []string
	for _, name := range []string{"one", "two", "three"} {
		place := "network/" + name
		b.Set(place, map[string]any{"api_token": cloudflaredouble.Token})
		dns := id(w, c.must(201, "POST", "/api/v1/dns-profiles", map[string]any{"name": name, "provider": "cloudflare", "zones": []string{name + ".test"},
			"allowLoopback": true, "fromStore": fromStore(storeID, place, map[string]string{"api_token": "api_token"})}))
		places = append(places, dns+" "+place)
	}
	slices.Sort(places) // the order of a pass
	refuse := func() {
		w.exec(`UPDATE dns_profiles SET status='credential_rejected' WHERE name IN ('one','two','three')`)
		w.exec(`UPDATE secret_store_credentials SET refused_version='1@' WHERE path IN ('one','two','three')`)
	}
	left := func() int {
		return w.count(`SELECT count(*) FROM dns_profiles WHERE status='credential_rejected'`)
	}
	_, first, _ := strings.Cut(places[0], " ")
	refuse()
	b.Delete(first)
	w.storeCheck()
	if left() != 1 {
		t.Fatalf("a deleted secret hid the others: %d are still refused", left())
	}

	b.Set(first, map[string]any{"api_token": cloudflaredouble.Token})
	refuse()
	slow := "/v1/" + strings.Replace(first, "/", "/data/", 1)
	b.Fail = func(rw http.ResponseWriter, r *http.Request) bool {
		w.clk.Advance(20 * time.Second) // as long as a pass may take
		if r.URL.Path == slow {
			rw.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		return false
	}
	for pass, want := range []int{3, 2, 1, 1} { // the slow one is first and fourth
		w.storeCheck()
		if left() != want {
			t.Fatalf("pass %d: %d are refused, want %d", pass, left(), want)
		}
	}
	b.Fail = nil
	w.storeCheck()
	if left() != 0 {
		t.Fatal("the slow secret did not get its turn again")
	}

	// A store that fails for the first secret is left out for the rest of a pass.
	// The second secret still gets its turn while another store moves on.
	other := baodouble.New(t)
	_, third, _ := strings.Cut(places[2], " ")
	other.Set(third, map[string]any{"api_token": cloudflaredouble.Token})
	otherID := id(w, w.admin().must(201, "POST", storesPath, with(storeBody(other), "name", "Another store")))
	w.exec(`UPDATE secret_store_credentials SET store_id=? WHERE path=?`, otherID, strings.TrimPrefix(third, "network/"))
	refuse()
	other.Fail = func(rw http.ResponseWriter, _ *http.Request) bool {
		rw.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	b.Fail = func(rw http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != slow {
			return false
		}
		rw.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	for range 3 {
		w.storeCheck()
	}
	if left() != 2 {
		t.Fatalf("%d are refused, want the slow one and the one in the other store", left())
	}
}

// A pass of 15 seconds keeps its limit also when its last read is slow. That read
// says nothing about its secret, and gets its turn in the next pass.
func TestASlowReadDoesNotStretchThePass(t *testing.T) {
	w, b, storeID := storeWorld(t)
	c := w.admin()
	for _, name := range []string{"one", "two", "three"} {
		b.Set("network/"+name, map[string]any{"api_token": cloudflaredouble.Token})
		c.must(201, "POST", "/api/v1/dns-profiles", map[string]any{"name": name, "provider": "cloudflare", "zones": []string{name + ".test"},
			"allowLoopback": true, "fromStore": fromStore(storeID, "network/"+name, map[string]string{"api_token": "api_token"})})
	}
	w.exec(`UPDATE dns_profiles SET status='credential_rejected' WHERE name IN ('one','two','three')`)
	w.exec(`UPDATE secret_store_credentials SET refused_version='1@' WHERE path IN ('one','two','three')`)
	left := func() int {
		return w.count(`SELECT count(*) FROM dns_profiles WHERE status='credential_rejected'`)
	}

	var read []string
	stuck := true
	b.Fail = func(_ http.ResponseWriter, r *http.Request) bool {
		if !strings.Contains(r.URL.Path, "/data/") {
			return false
		}
		read = append(read, r.URL.Path)
		switch {
		case len(read) == 1:
			w.clk.Advance(7500 * time.Millisecond)
		case stuck:
			_ = clock.Real().Sleep(r.Context(), 20*time.Second)
			return true
		}
		return false
	}
	began := clock.Real().Elapsed()
	w.storeCheck()
	if took := clock.Real().Elapsed() - began; took > 9*time.Second {
		t.Fatalf("the pass went on for %v after its first read had used half of it", took)
	}
	if len(read) != 2 || left() != 2 {
		t.Fatalf("read %v, %d are refused, want the first one done and the second one cut short", read, left())
	}
	stuck = false
	w.storeCheck()
	if left() != 0 || len(read) != 4 {
		t.Fatalf("read %v, %d are refused, want both in the next pass", read, left())
	}

	// With too little time left nothing is started.
	w.exec(`UPDATE dns_profiles SET status='credential_rejected' WHERE name IN ('one','two','three')`)
	w.exec(`UPDATE secret_store_credentials SET refused_version='1@' WHERE path IN ('one','two','three')`)
	read = nil
	b.Fail = func(_ http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/data/") {
			read = append(read, r.URL.Path)
			w.clk.Advance(9 * time.Second)
		}
		return false
	}
	w.storeCheck()
	if len(read) != 1 || left() != 2 {
		t.Fatalf("read %v, %d are refused, want one read", read, left())
	}
}

// Only a version and a time are saved of what a store says about a secret.
func TestTheSavedVersionHasNoTextOfTheStore(t *testing.T) {
	w, b, _ := storeWorld(t)
	b.Fail = func(rw http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/"+strings.Replace(fwPlace, "/", "/data/", 1) {
			return false
		}
		const text = "CANARY-wrong-token-0123456789"
		_ = json.NewEncoder(rw).Encode(map[string]any{"data": map[string]any{"data": map[string]any{"token": text}, "metadata": map[string]any{"version": 2, "created_time": text}}})
		return true
	}
	w.issue()
	w.drive()
	if n := w.count(`SELECT count(*) FROM secret_store_credentials WHERE refused_version='2@0001-01-01T00:00:00Z'`); n != 1 {
		t.Fatal("the refused version is not saved as a version and a time")
	}
}

// The secret ID ends while work goes on. VERNIMP does not lock the role with its
// own attempts, and what waits goes on as soon as an administrator has entered a
// new one.
func TestAnEndedSecretIDDoesNotLockTheRole(t *testing.T) {
	w, b, storeID := storeWorld(t)
	w.issue()
	w.drive()
	w.servesVersion(1)
	b.Refuse("invented-new-secret-id")
	signIns := b.SignIns()
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	for range 18 {
		_, err := w.step()
		backupOK(t, err)
		w.clk.Advance(time.Minute)
	}
	if n := b.SignIns() - signIns; n != 1 {
		t.Fatalf("%d sign-ins were refused\n%s", n, w.jobs())
	}
	change := with(with(storeBody(b), "revision", 1), "secretId", b.SecretID)
	w.admin().must(204, "PUT", storesPath+"/"+storeID, confirmed(change))
	repaired := w.clk.Now()
	w.drive()
	w.servesVersion(2)
	if d := w.clk.Now().Sub(repaired); d > 10*time.Minute {
		t.Errorf("the waiting work went on after %s", d)
	}
}

func TestBackupKeepsSecretStores(t *testing.T) {
	w, b, storeID := storeWorld(t)
	_, archive := w.copyBackup()
	w.restoreFrom(archive)
	c := w.admin()
	if got := c.must(200, "POST", storesPath+"/"+storeID+"/test", map[string]any{"mount": "network", "path": "dns"})["fields"].([]any); len(got) != 1 {
		t.Fatalf("the restored store answers %v", got)
	}
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	reads := b.Reads(fwPlace)
	c.must(200, "POST", "/api/v1/connection-profiles/"+w.connID+"/inventory", nil)
	if b.Reads(fwPlace) == reads {
		t.Error("the restored connection does not read its credential from the store")
	}
}

func TestSecretStoresBelongToOneTenant(t *testing.T) {
	w, opt := cellWorld(t)
	opt.LoopbackForTests, w.cfg.DeviceAllowCIDRs = true, []string{"198.51.100.0/24"}
	s := &networkSite{&tenantSite{world: w, t: t}, opt}
	s.start()
	b := baodouble.New(t)
	b.Set(fwPlace, map[string]any{"token": w.dev.Token})
	alpha := cellLogin(t, s.a.API.Handler())
	storeID := id(w, alpha.must(t, 201, "POST", storesPath, storeBody(b)))
	alpha.must(t, 201, "POST", "/api/v1/connection-profiles", fwConnection(w, storeID))
	beta := s.person("beta-admin", map[string]authz.Role{"beta": authz.Admin}, "beta")
	if got := objects(beta.must(t, 200, "GET", storesPath, nil)["secretStores"]); len(got) != 0 {
		t.Fatalf("the other tenant sees %v", got)
	}
	change := map[string]any{"revision": 1, "name": "Taken", "address": b.URL, "roleId": b.RoleID, "ownPassword": userPassword}
	for _, r := range []struct {
		method, path string
		body         any
	}{{"PUT", "", change}, {"DELETE", "", nil}, {"POST", "/test", map[string]any{"mount": "network", "path": "firewalls/fw1"}}} {
		if a := beta.request(t, r.method, storesPath+"/"+storeID+r.path, r.body); a.Code != 404 && a.Code != 403 {
			t.Errorf("%s %s: %d %s", r.method, r.path, a.Code, a.Body)
		}
	}
	reads := b.Reads(fwPlace)
	taken := with(with(with(fwConnection(w, storeID), "host", "198.51.100.7"), "environment", "production"), "allowLoopback", false)
	if a := beta.request(t, "POST", "/api/v1/connection-profiles", taken); a.Code != 409 || !strings.Contains(a.Body.String(), "secret store no longer exists") {
		t.Errorf("a place in the store of another tenant: %d %s", a.Code, a.Body)
	}
	if b.Reads(fwPlace) != reads {
		t.Error("the other tenant read a secret")
	}
	if n := s.count(s.cell("alpha"), `SELECT count(*) FROM secret_stores WHERE name='Vault one'`); n != 1 {
		t.Error("the store of the first tenant changed")
	}
}

const secretStoreReauthRoute = "POST /api/v1/secret-stores/{id}/reauth"

func TestDirectoryAdministratorChangesASecretStore(t *testing.T) { exerciseSecretStoreReauth(t) }

func exerciseSecretStoreReauth(t *testing.T) *world {
	t.Helper()
	w := newWorldWith(t, worldOptions{loopback: true, noCA: true, noDev: true})
	d := activateDirectory(w)
	c, _ := w.directorySignIn(d, entradouble.Admin)
	b := baodouble.New(t)
	path := storesPath + "/" + id(w, c.must(201, "POST", storesPath, storeBody(b)))
	change := map[string]any{"revision": 1, "name": "Vault two", "address": b.URL, "trustedRootsPem": b.RootsPEM(), "roleId": b.RoleID}
	proof, _ := confirm(w, d, c, path+"/reauth", change, entradouble.Admin)
	c.must(403, "PUT", path, with(with(change, "secretId", b.SecretID), "reauthId", proof)) // confirmed without a new secret ID
	proof, _ = confirm(w, d, c, path+"/reauth", with(change, "secretIdReplaced", true), entradouble.Admin)
	c.must(204, "PUT", path, with(with(change, "secretId", b.SecretID), "reauthId", proof))
	return w
}
