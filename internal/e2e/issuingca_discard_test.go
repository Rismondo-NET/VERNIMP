package e2e_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func caDraft(caID string) string { return issuingCAsPath + "/" + caID + "/draft" }

// reviewed is the body without extra confirmations.
func reviewed(found map[string]any) map[string]any {
	return map[string]any{"review": found["review"]}
}

// confirmedDraft adds the confirmations the server requires for this review.
func confirmedDraft(found map[string]any) map[string]any {
	body := reviewed(found)
	if found["restored"] == true {
		body["neverActivatedAcrossRestores"] = true
	}
	if found["kind"] == "subordinate" {
		body["notSignedByParent"] = true
	}
	return body
}

// draftNeed asks what a discard would do, and wants the given blocker.
func (w *world) draftNeed(c *client, caID, need string, words ...string) map[string]any {
	w.t.Helper()
	out := c.must(200, "GET", caDraft(caID), nil)
	got, _ := out["need"].(string)
	if got != need || out["ready"] != (need == "") {
		w.t.Fatalf("want need %q, got %v", need, out)
	}
	for _, word := range words {
		if reason, _ := out["reason"].(string); !strings.Contains(reason, word) {
			w.t.Fatalf("%q does not say %q", reason, word)
		}
	}
	return out
}

// changedSince wants the answer to a question that is no longer true.
func (w *world) changedSince(c *client, caID string, old map[string]any) {
	w.t.Helper()
	before := w.caRows(caID)
	if msg := c.must(409, "DELETE", caDraft(caID), old)["error"].(string); !strings.Contains(msg, "Review it again") {
		w.t.Fatal(msg)
	}
	if after := w.caRows(caID); after != before {
		w.t.Fatalf("a refused discard left %d of %d rows", after, before)
	}
}

// caRows counts everything a CA has besides its history.
func (w *world) caRows(caID string) int {
	w.t.Helper()
	return w.count(`SELECT (SELECT count(*) FROM ca_profiles WHERE id=?1)+(SELECT count(*) FROM issuing_ca_profiles WHERE ca_profile_id=?1)
		+(SELECT count(*) FROM issuing_ca_requests WHERE ca_profile_id=?1)+(SELECT count(*) FROM issuing_ca_root_drafts WHERE ca_profile_id=?1)
		+(SELECT count(*) FROM certificate_templates WHERE ca_profile_id=?1)+(SELECT count(*) FROM secrets WHERE object_id=?1)`, caID)
}

func (w *world) productionRoot(c *client, name string) string {
	w.t.Helper()
	return id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": name, "environment": "production"}))
}

func (w *world) discardEvents(caID string) []string {
	w.t.Helper()
	rows, err := w.app.DB.SQL().QueryContext(w.ctx, `SELECT actor||' '||detail FROM audit_log WHERE action='issuing_ca.draft_discarded' AND object_id=? ORDER BY seq`, caID)
	if err != nil {
		w.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			w.t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		w.t.Fatal(err)
	}
	return out
}

var ownTemplate = map[string]any{"name": "Own template", "extendedKeyUsages": []string{"server_auth"}, "keyUsages": []string{"digital_signature"},
	"keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns"}, "validityDays": 10}

// A CA that was never active goes with its key, whoever signs it, and only
// for a person who may create one. History keeps who, when, name and request.
func TestIssuingCADraftIsDiscarded(t *testing.T) {
	w := exerciseIssuingDraft(t)
	w.requireSound()
}

func exerciseIssuingDraft(t *testing.T) *world {
	t.Helper()
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	sub, csr := createSubordinate(w, c, "lab")
	bare, prepared := w.productionRoot(c, "Bare root"), w.productionRoot(c, "Prepared root")
	fingerprint := c.must(200, "POST", issuingCAsPath+"/"+prepared+"/prepare-activation", map[string]any{})["fingerprint"]
	sum := sha256.Sum256(csr.Raw)
	c.must(201, "POST", "/api/v1/ca-profiles/"+bare+"/templates", ownTemplate)
	for _, p := range objects(c.must(200, "GET", "/api/v1/ca-profiles", nil)["caProfiles"]) {
		w.expect(p, "draft", "ca")
	}
	for caID, want := range map[string]any{sub: hex.EncodeToString(sum[:]), bare: "", prepared: fingerprint} {
		found := w.draftNeed(c, caID, "")
		w.expect(found, "fingerprint", want)
		w.expect(found, "draft", "ca")
		w.expect(found, "deletesKey", caID != bare)
		w.expect(found, "restored", false)
		w.expect(found, "backups", false)
		w.expect(found, "templates", map[bool]float64{true: 1}[caID == bare])
		for _, role := range []string{"viewer", "operator", "scoped"} {
			w.user(role).must(403, "GET", caDraft(caID), nil)
			w.user(role).must(403, "DELETE", caDraft(caID), confirmedDraft(found))
		}
		w.changedSince(c, caID, map[string]any{"review": strings.Repeat("0", 64)})
		c.must(400, "DELETE", caDraft(caID), with(reviewed(found), "neverActivated", true))
		if caID == sub {
			if msg := c.must(409, "DELETE", caDraft(caID), reviewed(found))["error"].(string); !strings.Contains(msg, "parent CA has signed") {
				t.Fatal(msg)
			}
		}
		// Without its entry in the history nothing is deleted.
		before := w.caRows(caID)
		w.exec(`CREATE TRIGGER no_audit BEFORE INSERT ON audit_log WHEN NEW.action='issuing_ca.draft_discarded' BEGIN SELECT RAISE(ABORT,'audit storage unavailable'); END`)
		c.must(500, "DELETE", caDraft(caID), confirmedDraft(found))
		w.exec(`DROP TRIGGER no_audit`)
		if after := w.caRows(caID); after != before || before == 0 {
			t.Fatalf("a failed discard left %d of %d rows", after, before)
		}
		c.must(204, "DELETE", caDraft(caID), confirmedDraft(found))
		if left := w.caRows(caID); left != 0 {
			t.Fatalf("%d rows of the draft are left", left)
		}
		c.must(404, "DELETE", caDraft(caID), confirmedDraft(found)) // a repeated request
		c.must(404, "GET", caDraft(caID), nil)
		c.must(404, "GET", issuingCAsPath+"/"+caID, nil)
		events := w.discardEvents(caID)
		if len(events) != 1 || !strings.Contains(events[0], `"name":"`+found["name"].(string)+`"`) || !strings.Contains(events[0], `"fingerprint":"`+want.(string)+`"`) ||
			strings.Contains(events[0], "PRIVATE") || strings.Contains(events[0], "sec_") {
			t.Fatalf("history of the discard: %v", events)
		}
	}
	w.productionRoot(c, "Bare root") // the name is free again
	return w
}

// Templates go with the CA, so a change to them needs a new look: one that was
// added, edited, or replaced by another with the same name.
func TestIssuingDraftDiscardCoversItsTemplates(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	caID := w.productionRoot(c, "Example Devices CA")
	templates := "/api/v1/ca-profiles/" + caID + "/templates"
	question := reviewed(w.draftNeed(c, caID, ""))
	next := func(count float64) {
		t.Helper()
		w.changedSince(c, caID, question)
		found := w.draftNeed(c, caID, "")
		w.expect(found, "templates", count)
		question = reviewed(found)
	}
	first := templates + "/" + id(w, c.must(201, "POST", templates, ownTemplate))
	next(1)
	c.must(200, "PUT", first, with(with(ownTemplate, "validityDays", 20), "expectedVersionId", c.must(200, "GET", first, nil)["versionId"]))
	next(1)
	c.must(204, "DELETE", first, nil)
	c.must(201, "POST", templates, with(ownTemplate, "validityDays", 20))
	next(1)
	c.must(204, "DELETE", caDraft(caID), question)
}

// What names the CA keeps the draft, and the answer says what it is.
func TestIssuingCADraftIsKeptWhileNeeded(t *testing.T) {
	w := dnsWorld(t)
	c := w.admin()
	other, dns := w.caID, w.labDNS("dns", "example.test")
	draft := w.productionRoot(c, "Example Devices CA")
	kept := func(need string, words ...string) map[string]any {
		t.Helper()
		found := w.draftNeed(c, draft, need, words...)
		before := w.caRows(draft)
		if msg := c.must(409, "DELETE", caDraft(draft), reviewed(found))["error"].(string); !strings.Contains(msg, strings.TrimSuffix(found["reason"].(string), ".")) {
			t.Fatalf("%q is not the reason %v", msg, found["reason"])
		}
		if after := w.caRows(draft); after != before {
			t.Fatalf("%s: %d of %d rows are left", need, after, before)
		}
		return found
	}
	w.draftNeed(c, draft, "")

	// A certificate, also one that was removed.
	cert := w.mustCert("Door controller", []string{"door.example.test"}, dns)
	w.exec(`UPDATE certificates SET ca_profile_id=? WHERE id=?`, draft, cert)
	w.expect(kept("certificates", "Door controller", "another CA"), "objectId", cert)
	w.exec(`UPDATE certificates SET paused=1,archived=1 WHERE id=?`, cert)
	kept("archived", "Door controller", "has to stay")
	w.exec(`UPDATE certificates SET ca_profile_id=? WHERE id=?`, other, cert)
	w.draftNeed(c, draft, "")

	team := id(w, c.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Facilities", "allowedNamePatterns": []string{"*.example.test"},
		"caProfileIds": []string{draft}, "dnsProfileIds": []string{}, "memberSources": []map[string]any{}}))
	w.expect(kept("team", "Facilities"), "objectId", team)
	w.exec(`DELETE FROM team_ca_profiles WHERE team_id=?`, team)

	w.exec(`INSERT INTO system_setups(id,author_id,connection_profile_id,plan,state,created_ms,updated_ms) VALUES('set_1','usr','none',json_object('caProfileId',?),'draft',1,1)`, draft)
	w.expect(kept("setup", "discard that setup"), "objectId", "set_1")
	w.exec(`UPDATE system_setups SET state='finished'`)

	w.exec(`INSERT INTO acmes_profiles(id,name,ca_id,environment,policy,created_by) VALUES('acp_1','Cameras',?,'production','{}','usr')`, draft)
	kept("acme", "Cameras")
	w.exec(`DELETE FROM acmes_profiles`)
	w.exec(`INSERT INTO scep_profiles(id,name,ca_id,environment,policy,created_by,created_ms,updated_ms) VALUES('scp_1','Phones',?,'production','{}','usr',1,1)`, draft)
	kept("scep", "Phones")
	w.exec(`DELETE FROM scep_profiles`)

	// An open approval to activate it. Revoking the approval is the way on.
	_, approval := approveRootActivation(w, c, draft, map[string]any{})
	kept("approval", "Revoke")
	c.must(200, "POST", "/api/v1/approvals/"+id(w, approval)+"/revoke", w.approvalRevokeBody(id(w, approval)))

	w.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms) VALUES('job_1','issue','key_1','certificate','none','needs_attention',json_object('caProfileId',?),1,1,1)`, draft)
	w.expect(kept("work", "unfinished job"), "objectId", "job_1")
	w.exec(`DELETE FROM jobs WHERE id='job_1'`)

	c.must(204, "DELETE", caDraft(draft), reviewed(w.draftNeed(c, draft, "")))
	// Another kind of CA is not discarded here.
	c.must(409, "GET", caDraft(other), nil)
	c.must(409, "DELETE", caDraft(other), map[string]any{"review": ""})
}

// Once active, never discarded: not by an old question, not after a renewal
// and not when its certificate is retired.
func TestActiveIssuingCAIsNeverDiscarded(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	sub, csr := createSubordinate(w, c, "lab")
	old := reviewed(w.draftNeed(c, sub, ""))
	root, _ := newTestCAChain(w, 1)
	bundle := uploadBundle(signTestCertificate(t, signedSubordinateTemplate(w, csr), root.cert, root.key, csr.PublicKey), root.cert)
	approveIssuingCA(w, c, sub, bundle)
	c.must(200, "PUT", issuingCAsPath+"/"+sub+"/signed-certificate", bundle)

	prod := w.productionRoot(c, "Production root")
	input, _ := approveRootActivation(w, c, prod, map[string]any{})
	oldRoot := reviewed(w.draftNeed(c, prod, "approval"))
	c.must(200, "POST", issuingCAsPath+"/"+prod+"/activate", input)

	lab := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Lab root", "environment": "lab"}))
	for caID, body := range map[string]map[string]any{sub: old, prod: oldRoot, lab: {"review": ""}} {
		for _, state := range []string{"active", "retired"} {
			before := w.caRows(caID)
			c.must(409, "GET", caDraft(caID), nil)
			if msg := c.must(409, "DELETE", caDraft(caID), body)["error"].(string); !strings.Contains(msg, "was activated") {
				t.Fatalf("%s: %s", state, msg)
			}
			if w.caRows(caID) != before || len(w.discardEvents(caID)) != 0 {
				t.Fatalf("a refused discard changed the %s CA", state)
			}
			w.exec(`UPDATE issuing_ca_generations SET active=0,serve_until_ms=1 WHERE ca_profile_id=?`, caID)
		}
	}
	for _, p := range objects(c.must(200, "GET", "/api/v1/ca-profiles", nil)["caProfiles"]) {
		if p["draft"] != nil {
			t.Fatalf("an active CA is offered for discarding: %v", p)
		}
	}
}

// Discarding a renewal leaves the active CA, its key and its files as they
// are, also when the renewal shares the key. Afterwards it can be renewed.
func TestIssuingRenewalIsDiscarded(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	// Two requests with one RSA key are the same bytes, so the fingerprint alone
	// does not tell the renewals apart.
	sub := id(w, c.must(201, "POST", issuingCAsPath+"/subordinate", map[string]any{"name": "Lab subordinate", "environment": "lab", "keyPolicy": "rsa-3072",
		"leafValidityDays": 30, "permittedDNSDomains": []string{".lab.example.test"}, "excludedDNSDomains": []string{"blocked.lab.example.test"}}))
	root, _ := newTestCAChain(w, 1)
	w.cfg.IssuingCAAnchors.Lab = []string{pki.SPKIFingerprint(root.cert)}
	w.restart()
	c = w.admin()
	sign := func(serial int64) map[string]any {
		t.Helper()
		csr := downloadIssuingCSR(w, c, issuingCAsPath+"/"+sub)
		template := signedSubordinateTemplate(w, csr)
		template.SerialNumber.SetInt64(serial)
		return uploadBundle(signTestCertificate(t, template, root.cert, root.key, csr.PublicKey), root.cert)
	}
	bundle := sign(3)
	approveIssuingCA(w, c, sub, bundle)
	c.must(200, "PUT", issuingCAsPath+"/"+sub+"/signed-certificate", bundle)
	issueFromCA(w, sub, "Leaf")
	prod := w.productionRoot(c, "Production root")
	input, _ := approveRootActivation(w, c, prod, map[string]any{})
	c.must(200, "POST", issuingCAsPath+"/"+prod+"/activate", input)

	var answers []map[string]any
	for caID, start := range map[string]string{sub: "/renewal", prod: "/prepare-activation"} {
		path := issuingCAsPath + "/" + caID
		active, _, _ := issuingGeneration(w, caID+"-g1")
		var questions []map[string]any
		var fingerprints []any
		for _, reuse := range []bool{true, false, true} {
			keys := w.count(`SELECT count(*) FROM secrets WHERE object_id=?`, caID)
			body := map[string]any{"expectedGeneration": 1, "reuseKey": reuse}
			if reuse {
				body["issuerUrl"], body["crlUrl"] = "http://pki.example.test/2.crt", "http://pki.example.test/2.crl"
			}
			c.must(200, "POST", path+start, body)
			w.expect(c.must(200, "GET", path, nil), "draft", "renewal")
			found := w.draftNeed(c, caID, "")
			w.expect(found, "draft", "renewal")
			w.expect(found, "generation", float64(2))
			w.expect(found, "deletesKey", !reuse)
			fingerprints = append(fingerprints, found["fingerprint"])
			for _, earlier := range questions {
				w.changedSince(c, caID, earlier)
			}
			questions = append(questions, confirmedDraft(found))
			var csrBytes []byte
			if caID == sub {
				csrBytes = downloadIssuingCSR(w, c, path).Raw
				if msg := c.must(409, "DELETE", caDraft(caID), reviewed(found))["error"].(string); !strings.Contains(msg, "parent CA has signed") {
					t.Fatal(msg)
				}
			}
			c.must(204, "DELETE", caDraft(caID), confirmedDraft(found))
			if now := w.count(`SELECT count(*) FROM secrets WHERE object_id=?`, caID); now != keys {
				t.Fatalf("reuse %v: %d keys before the renewal, %d after it was discarded", reuse, keys, now)
			}
			info := c.must(200, "GET", path, nil)
			w.expect(info, "status", "active")
			if info["draft"] != nil || info["pendingGeneration"] != nil {
				t.Fatalf("the renewal is still there: %v", info)
			}
			after, _, _ := issuingGeneration(w, caID+"-g1")
			if after.KeySecretID != active.KeySecretID || !bytes.Equal(after.CertDER, active.CertDER) || !bytes.Equal(after.CRLDER, active.CRLDER) {
				t.Fatal("discarding the renewal changed the active CA")
			}
			if csrBytes != nil { // the parent CA signed after all
				csr, err := x509.ParseCertificateRequest(csrBytes)
				if err != nil {
					t.Fatal(err)
				}
				template := signedSubordinateTemplate(w, csr)
				template.SerialNumber.SetInt64(int64(10 + len(fingerprints)))
				late := uploadBundle(signTestCertificate(t, template, root.cert, root.key, csr.PublicKey), root.cert)
				answers = append(answers, late)
				if msg := c.must(409, "PUT", path+"/signed-certificate", late)["error"].(string); !strings.Contains(msg, "no request") {
					t.Fatal(msg)
				}
				c.must(409, "POST", "/api/v1/approvals/preview", map[string]any{"action": "ca_activate", "caProfileId": caID, "signedCa": late})
				w.expect(c.must(200, "PUT", path+"/signed-certificate", bundle), "status", "active") // a repeat of the first upload
			}
			c.must(409, "DELETE", caDraft(caID), confirmedDraft(found)) // a repeated request
		}
		if caID == sub && fingerprints[0] != fingerprints[2] {
			t.Fatal("the first and the third request differ, so this test proves less than it says")
		}
		if n := len(w.discardEvents(caID)); n != 3 {
			t.Fatalf("%d entries in the history", n)
		}
	}
	// The approval to activate the next certificate holds the renewal. One for
	// a certificate of the active CA does not.
	_, approval := approveRootActivation(w, c, prod, map[string]any{"expectedGeneration": 1})
	c.must(409, "DELETE", caDraft(prod), reviewed(w.draftNeed(c, prod, "approval")))
	c.must(200, "POST", "/api/v1/approvals/"+id(w, approval)+"/revoke", w.approvalRevokeBody(id(w, approval)))
	c.must(204, "DELETE", caDraft(prod), reviewed(w.draftNeed(c, prod, "")))
	// An answer to a discarded request fits a later renewal with the same key
	// and name. It still needs its own approval.
	c.must(200, "POST", issuingCAsPath+"/"+sub+"/renewal", map[string]any{"expectedGeneration": 1, "reuseKey": true,
		"issuerUrl": "http://pki.example.test/2.crt", "crlUrl": "http://pki.example.test/2.crl"})
	c.must(403, "PUT", issuingCAsPath+"/"+sub+"/signed-certificate", answers[0])
	approveIssuingCA(w, c, sub, answers[0])
	w.expect(c.must(200, "PUT", issuingCAsPath+"/"+sub+"/signed-certificate", answers[0]), "activeGeneration", float64(2))
	w.drive()
	w.requireSound()
}

// A key that anything else uses stays.
func TestSharedIssuingKeyIsKept(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	first, _ := createSubordinate(w, c, "lab")
	second := id(w, c.must(201, "POST", issuingCAsPath+"/subordinate", map[string]any{"name": "Second subordinate"}))
	w.exec(`UPDATE issuing_ca_requests SET key_secret_id=(SELECT key_secret_id FROM issuing_ca_requests WHERE ca_profile_id=?) WHERE ca_profile_id=?`, first, second)
	shared := `SELECT count(*) FROM secrets WHERE object_id=?`
	c.must(204, "DELETE", caDraft(first), confirmedDraft(w.draftNeed(c, first, "")))
	if w.count(shared, first) != 1 || w.count(`SELECT count(*) FROM ca_profiles WHERE id=?`, first) != 0 {
		t.Fatal("the shared key has to stay, the draft has to go")
	}
	if !strings.Contains(w.discardEvents(first)[0], `"key_deleted":false`) {
		t.Fatal("the history does not say that the key stayed")
	}
	c.must(204, "DELETE", caDraft(second), confirmedDraft(w.draftNeed(c, second, "")))
	if w.count(shared, first) != 0 {
		t.Fatal("the last user is gone, its key is not")
	}
}

// A discard and an activation at the same moment end with one of the two,
// never with half a CA.
func TestIssuingDraftDiscardRacesWithActivation(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	root, _ := newTestCAChain(w, 1)
	discard, activate := w.admin(), w.admin()
	for i, kind := range []string{"free", "root", "subordinate", "free", "free", "free"} {
		name := "CA " + string(rune('A'+i))
		var caID, method, path string
		var body map[string]any
		switch kind {
		case "subordinate":
			caID = id(w, c.must(201, "POST", issuingCAsPath+"/subordinate", map[string]any{"name": name, "leafValidityDays": 30,
				"permittedDNSDomains": []string{".lab.example.test"}, "excludedDNSDomains": []string{"blocked.lab.example.test"}}))
			csr := downloadIssuingCSR(w, c, issuingCAsPath+"/"+caID)
			body = uploadBundle(signTestCertificate(t, signedSubordinateTemplate(w, csr), root.cert, root.key, csr.PublicKey), root.cert)
			approveIssuingCA(w, c, caID, body)
			method, path = "PUT", issuingCAsPath+"/"+caID+"/signed-certificate"
		case "root":
			caID = w.productionRoot(c, name)
			body, _ = approveRootActivation(w, c, caID, map[string]any{})
			method, path = "POST", issuingCAsPath+"/"+caID+"/activate"
		default: // a lab root needs no approval, so either side can be first
			caID = w.productionRoot(c, name)
			w.exec(`UPDATE ca_profiles SET environment='lab' WHERE id=?`, caID)
			method, path = "POST", issuingCAsPath+"/"+caID+"/activate"
			body = map[string]any{"fingerprint": ""}
		}
		question := confirmedDraft(c.must(200, "GET", caDraft(caID), nil))
		start := make(chan struct{})
		var discarded, activated int
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			discarded, _ = discard.do("DELETE", caDraft(caID), question, nil)
		}()
		go func() {
			defer wg.Done()
			<-start
			activated, _ = activate.do(method, path, body, nil)
		}()
		close(start)
		wg.Wait()
		active := w.count(`SELECT count(*) FROM issuing_ca_generations WHERE ca_profile_id=? AND active=1`, caID)
		switch {
		case discarded == 409 && activated == 200 && active == 1:
		case kind == "free" && discarded == 204 && activated == 404 && w.caRows(caID) == 0:
		default: // the open approval holds the other two until the activation has used it
			t.Fatalf("%s: discard %d, activation %d, %d active", kind, discarded, activated, active)
		}
	}
	// Late requests of the side that lost, in a fixed order.
	caID := w.productionRoot(c, "Late")
	c.must(204, "DELETE", caDraft(caID), reviewed(w.draftNeed(c, caID, "")))
	c.must(404, "POST", issuingCAsPath+"/"+caID+"/prepare-activation", map[string]any{})
	c.must(404, "POST", issuingCAsPath+"/"+caID+"/activate", map[string]any{"fingerprint": strings.Repeat("0", 64)})
	if w.caRows(caID) != 0 {
		t.Fatal("a late request brought part of the CA back")
	}
	// Two simultaneous DELETE requests: exactly one succeeds and writes one
	// history entry; the other sees a missing CA or no renewal.
	for _, kind := range []string{"ca", "renewal"} {
		for i := range 4 {
			name := "Concurrent " + kind + " " + string(rune('A'+i))
			caID := w.productionRoot(c, name)
			if kind == "renewal" {
				input, _ := approveRootActivation(w, c, caID, map[string]any{})
				c.must(200, "POST", issuingCAsPath+"/"+caID+"/activate", input)
				c.must(200, "POST", issuingCAsPath+"/"+caID+"/prepare-activation", map[string]any{"expectedGeneration": 1})
			}
			question := confirmedDraft(w.draftNeed(c, caID, ""))
			start := make(chan struct{})
			var first, second int
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				first, _ = discard.do("DELETE", caDraft(caID), question, nil)
			}()
			go func() {
				defer wg.Done()
				<-start
				second, _ = activate.do("DELETE", caDraft(caID), question, nil)
			}()
			close(start)
			wg.Wait()
			loser := 404
			if kind == "renewal" {
				loser = 409
			}
			if !((first == 204 && second == loser) || (first == loser && second == 204)) {
				t.Fatalf("simultaneous %s discard: got %d and %d", kind, first, second)
			}
			if n := len(w.discardEvents(caID)); n != 1 {
				t.Fatalf("simultaneous %s discard wrote %d history entries", kind, n)
			}
			if kind == "ca" && w.caRows(caID) != 0 {
				t.Fatalf("simultaneous ca discard left %d rows", w.caRows(caID))
			}
			if kind == "renewal" && w.count(`SELECT count(*) FROM issuing_ca_generations WHERE ca_profile_id=? AND active=1`, caID) != 1 {
				t.Fatal("simultaneous renewal discard harmed the active CA")
			}
		}
	}
	w.requireSound()
}

// behind runs request, and change in the first moment after the transaction of
// the request ends. The request has the only connection, and change waits for it.
func (w *world) behind(change func(*sql.Tx), request func()) {
	w.t.Helper()
	db := w.app.DB.SQL()
	wait := func(what string, ready func() bool) {
		w.t.Helper()
		for steady, tries := 0, 0; steady < 60; tries++ {
			if tries > 6000 {
				w.t.Fatalf("%s did not happen", what)
			}
			if steady++; !ready() {
				steady = 0
			}
			if err := clock.Real().Sleep(w.ctx, 5*time.Millisecond); err != nil {
				w.t.Fatal(err)
			}
		}
	}
	var wg sync.WaitGroup
	defer wg.Wait()             // last, also after a failure: both sides need what the others give back
	conn, err := db.Conn(w.ctx) // holds the write lock, then only the connection
	if err != nil {
		w.t.Fatal(err)
	}
	limit := db.Stats().MaxOpenConnections
	db.SetMaxOpenConns(2)
	defer db.SetMaxOpenConns(limit)
	defer func() { _ = conn.Close() }()
	lock, err := conn.BeginTx(w.ctx, nil)
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = lock.Rollback() }()
	wg.Go(request)
	wait("the transaction of the request", func() bool { return db.Stats().InUse == 2 })
	waiting := db.Stats().WaitCount
	wg.Go(func() {
		if err := w.app.DB.Tx(w.ctx, func(tx *sql.Tx) error { change(tx); return nil }); err != nil {
			w.t.Error(err)
		}
	})
	wait("the change behind it", func() bool { return db.Stats().WaitCount == waiting+1 })
	if err := lock.Rollback(); err != nil {
		w.t.Fatal(err)
	}
	wg.Wait() // before the connection that is still held goes back
}

// Both orders, fixed: the other side commits after everything a request reads
// before its own transaction.
func TestIssuingDraftDiscardChecksInItsTransaction(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	activate := func(tx *sql.Tx, caID string) {
		for _, statement := range []string{`INSERT INTO issuing_ca_generations(id,ca_profile_id,generation,active,key_secret_id,cert_der,chain_pem,issuer_url,crl_url,not_after_ms,
			crl_der,crl_number,crl_this_update_ms,crl_next_update_ms,crl_refresh_ms) SELECT ca_profile_id||'-g1',ca_profile_id,1,1,key_secret_id,cert_der,'',issuer_url,crl_url,1,x'00',1,1,1,1
			FROM issuing_ca_root_drafts WHERE ca_profile_id=?`, `DELETE FROM issuing_ca_root_drafts WHERE ca_profile_id=?`} {
			if _, err := tx.Exec(statement, caID); err != nil {
				t.Error(err)
			}
		}
	}
	var status int
	caID := w.productionRoot(c, "Activated first")
	c.must(200, "POST", issuingCAsPath+"/"+caID+"/prepare-activation", map[string]any{})
	question := reviewed(w.draftNeed(c, caID, ""))
	w.between(func(tx *sql.Tx) { activate(tx, caID) }, func() { status, _ = c.do("DELETE", caDraft(caID), question, nil) })
	if status != 409 || w.count(`SELECT count(*) FROM issuing_ca_generations g JOIN secrets s ON s.id=g.key_secret_id WHERE g.ca_profile_id=? AND active=1`, caID) != 1 {
		t.Fatalf("a discard after the activation: %d", status)
	}

	// An activation that waits for the end of the discard's transaction finds
	// nothing. Between a check and a deletion of their own it would find the draft.
	caID = w.productionRoot(c, "Activated behind")
	c.must(200, "POST", issuingCAsPath+"/"+caID+"/prepare-activation", map[string]any{})
	question = reviewed(w.draftNeed(c, caID, ""))
	w.behind(func(tx *sql.Tx) { activate(tx, caID) }, func() { status, _ = c.do("DELETE", caDraft(caID), question, nil) })
	if status != 204 || w.caRows(caID) != 0 || w.count(`SELECT count(*) FROM issuing_ca_generations WHERE ca_profile_id=?`, caID) != 0 {
		t.Fatalf("something came between the check and the deletion: %d, %d rows", status, w.caRows(caID))
	}

	caID = w.productionRoot(c, "Discarded first")
	w.exec(`UPDATE ca_profiles SET environment='lab' WHERE id=?`, caID) // it needs no approval then
	w.between(func(tx *sql.Tx) {
		if _, err := store.DiscardIssuingCADraft(w.ctx, tx, caID, store.IssuingCADraft{Kind: store.IssuingDraftCA}); err != nil {
			t.Error(err)
		}
	}, func() {
		status, _ = c.do("POST", issuingCAsPath+"/"+caID+"/activate", map[string]any{"fingerprint": ""}, nil)
	})
	if status != 404 || w.caRows(caID) != 0 {
		t.Fatalf("an activation after the discard: %d, %d rows", status, w.caRows(caID))
	}
}

// undoUpdate puts an older database in place as the updater does.
func (w *world) undoUpdate(archive string) {
	w.t.Helper()
	instance := w.app.InstanceID(w.ctx)
	w.close()
	w.cfg.Database = filepath.Join(w.t.TempDir(), "undone.sqlite")
	_, err := backup.RestoreUpdate(w.ctx, backup.RestoreOptions{Database: w.cfg.Database, From: archive, KEKFile: w.cfg.KEKFile, Clock: w.clk}, instance, "test")
	backupOK(w.t, err)
	w.open()
}

// An older backup brings the draft back, and it can be discarded again. Only
// a person can know what happened in the time lost to any restore or undone
// update, and whether a parent CA has signed a subordinate request.
func TestRestoredIssuingDraftIsDiscardedAgain(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	w.close()
	w.cfg.Listen = "127.0.0.1:0"
	backupOK(t, app.Init(w.ctx, w.cfg, app.InitOptions{Stdout: io.Discard,
		Log: logging.New(w.logs, slog.LevelDebug), Clock: w.clk, Version: "test", Euid: func() int { return 1000 }}))
	w.open()
	c := w.admin()
	sub, _ := createSubordinate(w, c, "lab")
	rootCA := w.productionRoot(c, "Restored root")
	c.must(200, "POST", issuingCAsPath+"/"+rootCA+"/prepare-activation", map[string]any{})
	// Active subordinate with a prepared renewal that keeps its key.
	renewSub := id(w, c.must(201, "POST", issuingCAsPath+"/subordinate", map[string]any{"name": "Restored renewal subordinate", "environment": "lab",
		"leafValidityDays": 30, "permittedDNSDomains": []string{".lab.example.test"}, "excludedDNSDomains": []string{"blocked.lab.example.test"}}))
	csr := downloadIssuingCSR(w, c, issuingCAsPath+"/"+renewSub)
	parent, _ := newTestCAChain(w, 1)
	w.cfg.IssuingCAAnchors.Lab = []string{pki.SPKIFingerprint(parent.cert)}
	w.restart()
	c = w.admin()
	bundle := uploadBundle(signTestCertificate(t, signedSubordinateTemplate(w, csr), parent.cert, parent.key, csr.PublicKey), parent.cert)
	approveIssuingCA(w, c, renewSub, bundle)
	c.must(200, "PUT", issuingCAsPath+"/"+renewSub+"/signed-certificate", bundle)
	c.must(200, "POST", issuingCAsPath+"/"+renewSub+"/renewal", map[string]any{"expectedGeneration": 1, "reuseKey": true,
		"issuerUrl": "http://pki.example.test/r2.crt", "crlUrl": "http://pki.example.test/r2.crl"})

	w.expect(w.draftNeed(c, sub, ""), "backups", false)
	_, archive := w.copyBackup()
	later := w.productionRoot(c, "After the backup")
	w.expect(w.draftNeed(c, later, ""), "backups", false)
	found := w.draftNeed(c, sub, "")
	w.expect(found, "backups", true)
	w.expect(found, "restored", false)
	// A second backup while backups is already true does not change the review.
	_, _ = w.copyBackup()
	w.expect(w.draftNeed(c, sub, ""), "review", found["review"])

	// Activate rootCA after Backup A and issue a certificate, then restore A
	// and later restore B: the activation before the first restore is gone
	// from the database, so the statement must cover the whole life across all
	// restores, and the old activation-only body is refused.
	input, _ := approveRootActivation(w, c, rootCA, map[string]any{})
	w.expect(c.must(200, "POST", issuingCAsPath+"/"+rootCA+"/activate", input), "activeGeneration", float64(1))

	// An update that is undone brings an older database back, too.
	w.undoUpdate(archive)
	c = w.admin()
	undoneSub := w.draftNeed(c, sub, "")
	w.expect(undoneSub, "restored", true)
	w.changedSince(c, sub, with(confirmedDraft(found), "neverActivatedAcrossRestores", true))
	c.must(400, "DELETE", caDraft(sub), with(reviewed(undoneSub), "neverActivated", true))
	c.must(409, "DELETE", caDraft(sub), reviewed(undoneSub))
	c.must(409, "DELETE", caDraft(sub), with(reviewed(undoneSub), "neverActivatedAcrossRestores", true))
	c.must(409, "DELETE", caDraft(sub), with(reviewed(undoneSub), "notSignedByParent", true))
	c.must(204, "DELETE", caDraft(sub), confirmedDraft(undoneSub))
	if _, err := os.Stat(w.cfg.Database + erasure.Suffix); !os.IsNotExist(err) {
		t.Fatalf("a discarded draft is in the erasure ledger: %v", err)
	}
	undoneRoot := w.draftNeed(c, rootCA, "")
	w.expect(undoneRoot, "restored", true)
	c.must(400, "DELETE", caDraft(rootCA), with(reviewed(undoneRoot), "neverActivated", true))
	c.must(409, "DELETE", caDraft(rootCA), reviewed(undoneRoot))
	c.must(204, "DELETE", caDraft(rootCA), confirmedDraft(undoneRoot))

	// First restore of Backup A.
	w.restoreFrom(archive)
	c = w.admin()
	held := c.must(200, "GET", caDraft(sub), nil)
	w.expect(held, "need", "work")
	c.must(409, "DELETE", caDraft(sub), with(confirmedDraft(held), "neverActivatedAcrossRestores", true))
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true, "revocationsReconciled": true})
	backSub := w.draftNeed(c, sub, "")
	w.expect(backSub, "restored", true)
	w.expect(backSub, "fingerprint", found["fingerprint"])
	backRoot := w.draftNeed(c, rootCA, "")
	w.expect(backRoot, "restored", true)
	if msg := c.must(409, "DELETE", caDraft(rootCA), reviewed(backRoot))["error"].(string); !strings.Contains(msg, "not even before a restore") {
		t.Fatal(msg)
	}
	// Subordinate after restore requires both activation and parent-signing confirmation.
	c.must(400, "DELETE", caDraft(sub), with(reviewed(backSub), "neverActivated", true))
	if msg := c.must(409, "DELETE", caDraft(sub), with(reviewed(backSub), "neverActivatedAcrossRestores", true))["error"].(string); !strings.Contains(msg, "parent CA has signed") || !strings.Contains(msg, "not even before a restore") {
		t.Fatal(msg)
	}
	c.must(409, "DELETE", caDraft(sub), with(reviewed(backSub), "notSignedByParent", true))

	// Renewal that keeps its key after a restore: key stays, both confirmations required.
	backRenew := w.draftNeed(c, renewSub, "")
	w.expect(backRenew, "draft", "renewal")
	w.expect(backRenew, "deletesKey", false)
	w.expect(backRenew, "restored", true)
	c.must(400, "DELETE", caDraft(renewSub), with(reviewed(backRenew), "neverActivated", true))
	c.must(409, "DELETE", caDraft(renewSub), with(reviewed(backRenew), "neverActivatedAcrossRestores", true))
	c.must(409, "DELETE", caDraft(renewSub), with(reviewed(backRenew), "notSignedByParent", true))
	c.must(204, "DELETE", caDraft(renewSub), confirmedDraft(backRenew))
	if w.count(`SELECT count(*) FROM issuing_ca_generations WHERE ca_profile_id=? AND active=1`, renewSub) != 1 ||
		w.count(`SELECT count(*) FROM secrets WHERE object_id=?`, renewSub) != 1 {
		t.Fatal("discarding the restored same-key renewal harmed the active CA or its key")
	}

	// Second backup (B) and second restore: the activation before the first
	// restore is still covered, a stale review from restore 1 fails, and the
	// old activation-only body is refused.
	_, archiveB := w.copyBackup()
	w.restoreFrom(archiveB)
	c = w.admin()
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true, "revocationsReconciled": true})
	w.changedSince(c, sub, confirmedDraft(backSub))
	w.changedSince(c, rootCA, confirmedDraft(backRoot))
	backSub = w.draftNeed(c, sub, "")
	backRoot = w.draftNeed(c, rootCA, "")
	w.expect(backSub, "restored", true)
	w.expect(backRoot, "restored", true)
	past, err := store.GetIssuingCADraftPast(w.ctx, w.app.DB.SQL(), rootCA)
	if err != nil || len(past.Restores) != 2 {
		t.Fatalf("want both restores recorded since draft creation, got %+v (%v)", past, err)
	}
	c.must(400, "DELETE", caDraft(rootCA), with(reviewed(backRoot), "neverActivated", true))
	c.must(400, "DELETE", caDraft(sub), with(reviewed(backSub), "neverActivated", true))
	if msg := c.must(409, "DELETE", caDraft(rootCA), reviewed(backRoot))["error"].(string); !strings.Contains(msg, "not even before a restore") {
		t.Fatal(msg)
	}
	c.must(409, "DELETE", caDraft(sub), with(reviewed(backSub), "neverActivatedAcrossRestores", true))
	c.must(409, "DELETE", caDraft(sub), with(reviewed(backSub), "notSignedByParent", true))
	fresh := w.productionRoot(c, "After the restore")
	w.expect(w.draftNeed(c, fresh, ""), "restored", false)
	c.must(204, "DELETE", caDraft(rootCA), confirmedDraft(backRoot))
	c.must(204, "DELETE", caDraft(sub), confirmedDraft(backSub))
	if w.caRows(sub) != 0 || len(w.discardEvents(sub)) != 1 || w.caRows(rootCA) != 0 || len(w.discardEvents(rootCA)) != 1 {
		t.Fatal("the drafts from the backup are still there")
	}
}

// Each tenant discards its own drafts only, and learns nothing about others.
func TestTenantIssuingDraft(t *testing.T) {
	s := newTenantSite(t)
	alpha := cellLogin(t, s.a.API.Handler())
	beta := cellLogin(t, s.a.API.Handler()).enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	create := func(c cellClient, name string) string {
		t.Helper()
		return id(s.world, c.must(t, 201, "POST", issuingCAsPath+"/subordinate", map[string]any{"name": name}))
	}
	mine, theirs := create(alpha, "Alpha secret project"), create(beta, "Beta CA")
	routes := func() int {
		return s.count(s.a.Platform.DB.SQL(), `SELECT count(*) FROM tenant_routes WHERE kind=?`, store.RouteIssuingCA)
	}
	before := routes()
	found := alpha.must(t, 200, "GET", caDraft(mine), nil)
	for _, method := range []string{"GET", "DELETE"} {
		var body any
		if method == "DELETE" {
			body = confirmedDraft(found)
		}
		if code, out := beta.status(t, method, caDraft(mine), body); code != 404 || strings.Contains(out, "Alpha") || strings.Contains(out, "alpha") {
			t.Fatalf("%s from another tenant: %d %s", method, code, out)
		}
		for _, role := range []authz.Role{authz.Viewer, authz.Operator, authz.Requester} {
			person := s.person(method+string(role), map[string]authz.Role{"alpha": role, "beta": authz.Admin}, "alpha")
			if code, _ := person.status(t, method, caDraft(mine), body); code != 403 {
				t.Fatalf("%s as %s: %d", method, role, code)
			}
		}
	}
	// The role in the tenant counts, not the one somewhere else.
	admin := s.person("beta-only", map[string]authz.Role{"alpha": authz.Viewer, "beta": authz.Admin}, "beta")
	question := confirmedDraft(admin.must(t, 200, "GET", caDraft(theirs), nil))
	if code, out := admin.status(t, "DELETE", caDraft(theirs), question); code != 204 {
		t.Fatalf("%d %s", code, out)
	}
	if code, out := alpha.status(t, "DELETE", caDraft(mine), confirmedDraft(found)); code != 204 {
		t.Fatalf("%d %s", code, out)
	}
	if now := routes(); now != before-2 {
		t.Fatalf("%d of %d addresses are left", now, before)
	}
	for tenant, caID := range map[string]string{"alpha": mine, "beta": theirs} {
		if s.count(s.cell(tenant), `SELECT count(*) FROM audit_log WHERE action='issuing_ca.draft_discarded' AND object_id=?`, caID) != 1 {
			t.Fatalf("no entry in the history of %s", tenant)
		}
	}
}
