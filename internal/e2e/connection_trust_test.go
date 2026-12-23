package e2e_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/kubernetesdouble"
)

func pemFingerprint(t *testing.T, pem string) string {
	t.Helper()
	certs, err := pki.ParseCertificatesPEM([]byte(pem))
	backupOK(t, err)
	return pki.Fingerprint(certs[0])
}

// A connection verified by a CA certificate had no way to follow a new CA
// other than deleting it with everything that uses it.
func TestConnectionCACertificateIsReplacedAfterACheck(t *testing.T) {
	w := newKubernetes(t, false, false)
	c := w.admin()
	base := "/api/v1/connection-profiles/" + w.connID
	path := base + "/trusted-roots"
	trusted := func(v map[string]any) (out []string) {
		for _, item := range objects(v["trustedCertificates"]) {
			out = append(out, item["fingerprint"].(string))
		}
		return out
	}
	before := pemFingerprint(t, w.d.CAPEM)
	if got := trusted(c.must(200, "GET", base+"/pins", nil)); len(got) != 1 || got[0] != before {
		t.Fatalf("shown now: %v", got)
	}
	c.must(204, "POST", base+"/test-connection", nil) // the device is known now
	next := w.d.ReplaceCA()
	after := pemFingerprint(t, next)
	if status, _ := c.do("POST", base+"/test-connection", nil, nil); status == 204 {
		t.Fatal("fixture: the old CA certificate still works")
	}
	body := func(pem string) map[string]any { return map[string]any{"trustedRootsPem": pem} }

	// Looking at the new certificate contacts nothing.
	requests := len(w.d.Requests())
	review := c.must(200, "POST", path+"/review", body(next+next))
	if got := trusted(review); len(got) != 1 || got[0] != after {
		t.Fatalf("review: %v", got)
	}
	if len(w.d.Requests()) != requests {
		t.Fatal("the review contacted the system")
	}
	unchanged := func(why string) {
		t.Helper()
		if got := trusted(c.must(200, "GET", base+"/pins", nil)); len(got) != 1 || got[0] != before {
			t.Fatalf("%s: the connection now accepts %v", why, got)
		}
		if n := w.auditActions()["connection_profile.trusted_roots_replaced"]; n != 0 {
			t.Fatalf("%s: recorded as replaced", why)
		}
	}
	refuse := func(why, pem, want string) {
		t.Helper()
		if msg := str(c.must(409, "PUT", path, body(pem))["error"]); !strings.Contains(msg, want) || !strings.Contains(msg, "Nothing was changed") {
			t.Fatalf("%s: %q", why, msg)
		}
		unchanged(why)
	}

	// The wrong CA certificate never gets the credential sent.
	refuse("wrong CA", kubernetesdouble.Start(t, w.clk).CAPEM, "does not lead to the new CA certificate")
	if len(w.d.Requests()) != requests {
		t.Fatal("the credential went over a connection the new CA certificate does not vouch for")
	}
	own := w.d.Become(kubernetesdouble.UUID(t))
	refuse("another cluster", next, "Another device")
	w.d.Become(own)
	if n := w.auditActions()["connection_profile.trusted_roots_check"]; n != 2 {
		t.Fatalf("%d failed checks recorded", n)
	}
	c.must(400, "PUT", path, body("not a certificate"))
	c.must(400, "POST", path+"/review", body("not a certificate"))
	if msg := str(c.must(409, "PUT", path, body(w.d.CAPEM))["error"]); !strings.Contains(msg, "already accepts") {
		t.Fatalf("the same certificate: %q", msg)
	}
	w.user("operator").must(403, "PUT", path, body(next))
	w.user("operator").must(403, "POST", path+"/review", body(next))
	w.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,lock_key,state,next_run_ms,created_ms,updated_ms)
		SELECT 'busy','deploy','busy','deployment','none',?,'queued',9e15,1,1`, store.DeviceLockKey(w.connection()))
	if msg := str(c.must(409, "PUT", path, body(next))["error"]); !strings.Contains(msg, "queued") {
		t.Fatalf("during a job: %q", msg)
	}
	w.exec(`DELETE FROM jobs WHERE id='busy'`)
	unchanged("refusals")

	// The system passed the check, but the change is refused while it is saved.
	w.exec(`CREATE TRIGGER meanwhile AFTER INSERT ON audit_log WHEN NEW.action='connection_profile.trusted_roots_check.intent'
		BEGIN UPDATE connection_profiles SET name=name||' 2' WHERE id=NEW.object_id; END`)
	if msg := str(c.must(409, "PUT", path, body(next))["error"]); !strings.Contains(msg, "changed during the check") {
		t.Fatalf("refused save: %q", msg)
	}
	w.exec(`DROP TRIGGER meanwhile`)
	unchanged("refused save")
	var outcome, reason string
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT outcome, json_extract(detail,'$.reason') FROM audit_log
		WHERE action LIKE 'connection_profile.trusted_roots_%' ORDER BY seq DESC LIMIT 1`).Scan(&outcome, &reason))
	if outcome != "failed" || !strings.Contains(reason, "passed the check") || !strings.Contains(reason, "not saved") {
		t.Fatalf("the last entry says %s: %s", outcome, reason)
	}

	// A private key pasted along is not stored.
	const label = "PRIVATE KEY"
	pasted := next + "-----BEGIN " + label + "-----\nAAAA\n-----END " + label + "-----\n"
	if got := trusted(c.must(200, "PUT", path, body(pasted))); len(got) != 1 || got[0] != after {
		t.Fatalf("after the change: %v", got)
	}
	if w.connection().TrustedRootsPEM != next {
		t.Fatal("something besides the certificate was stored")
	}
	c.must(204, "POST", base+"/test-connection", nil)
	var detail string
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT detail FROM audit_log WHERE action='connection_profile.trusted_roots_replaced'`).Scan(&detail))
	if !strings.Contains(detail, before) || !strings.Contains(detail, after) {
		t.Fatalf("history: %s", detail)
	}
	w.expect(w.get("/api/v1/audit/verify"), "ok", true)

	// A production consumer makes it a production action.
	w.markLegacyConsumerProduction(w.consumerID)
	requests = len(w.d.Requests())
	last := w.d.ReplaceCA()
	if status, out := c.do("PUT", path, body(last), nil); status != 403 || !strings.Contains(fmt.Sprint(out["error"]), "approval") {
		t.Fatalf("without an approval: %d %v", status, out)
	}
	if len(w.d.Requests()) != requests {
		t.Fatal("the check ran before the approval")
	}
	w.singleUse(c, "pin_change", [2]string{"connection_profile", w.connID})
	// A failed check does not use the approval up.
	c.must(409, "PUT", path, body(w.d.CAPEM))
	c.must(200, "PUT", path, body(last))
	if status, _ := c.do("PUT", path, body(w.d.CAPEM), nil); status != 403 {
		t.Fatalf("the approval was used twice: %d", status)
	}
}

// exerciseConnectionTrust replaces the CA certificate of a connection once.
func exerciseConnectionTrust(t *testing.T) *world {
	t.Helper()
	w := newKubernetes(t, false, false)
	c := w.admin()
	path := "/api/v1/connection-profiles/" + w.connID + "/trusted-roots"
	body := map[string]any{"trustedRootsPem": w.d.ReplaceCA()}
	c.must(200, "POST", path+"/review", body)
	c.must(200, "PUT", path, body)
	return w.world
}

// The check with the new CA certificate must not pass because of a pinned key,
// and a connection without a CA certificate has none to replace.
func TestConnectionCACertificateIsCheckedWithoutThePins(t *testing.T) {
	w := newWorld(t)
	w.configure(options{rootsOnly: true})
	c := w.admin()
	base := "/api/v1/connection-profiles/" + w.connID
	c.must(200, "PUT", base+"/pins", map[string]any{"pins": []string{w.dev.FactoryPin()}})
	other := kubernetesdouble.Start(t, w.clk).CAPEM
	if msg := str(c.must(409, "PUT", base+"/trusted-roots", map[string]any{"trustedRootsPem": other})["error"]); !strings.Contains(msg, "does not lead") {
		t.Fatalf("%q", msg)
	}
	both := c.must(200, "PUT", base+"/trusted-roots", map[string]any{"trustedRootsPem": other + w.dev.FactoryCertPEM()})
	if len(objects(both["trustedCertificates"])) != 2 || len(stringsOf(both["pins"])) != 1 {
		t.Fatalf("%v", both)
	}

	pinned := newWorld(t)
	pinned.configure(options{})
	if msg := str(pinned.admin().must(400, "PUT", "/api/v1/connection-profiles/"+pinned.connID+"/trusted-roots",
		map[string]any{"trustedRootsPem": other})["error"]); !strings.Contains(msg, "pinned keys") {
		t.Fatalf("%q", msg)
	}
}
