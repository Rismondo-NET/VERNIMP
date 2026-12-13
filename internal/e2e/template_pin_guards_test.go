package e2e_test

import (
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestTemplatePinChangesAfterSubmission(t *testing.T) {
	for _, issuer := range []string{"ACME", "VERNIMP"} {
		t.Run(issuer, func(t *testing.T) {
			w := newWorld(t)
			admin := w.admin()
			policy := map[string]any{"name": "Managed TLS", "keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns"}}
			input := map[string]any{"name": "Managed leaf", "names": []string{"leaf.example.test"}, "environment": "lab", "keyPolicy": "ecdsa-p256"}
			var caID string
			if issuer == "ACME" {
				w.configure(options{noBinding: true})
				caID = w.caID
				policy["acmeProfile"] = "default"
				input["dnsProfileId"] = w.dnsID
			} else {
				caID = id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Lab signer", "environment": "lab"}))
				policy["keyUsages"] = []string{"digital_signature"}
				policy["extendedKeyUsages"] = []string{"server_auth"}
			}
			path := "/api/v1/ca-profiles/" + caID + "/templates"
			templateID := id(w, admin.must(201, "POST", path, policy))
			path += "/" + templateID
			input["caProfileId"], input["templateId"] = caID, templateID
			certID := id(w, admin.must(201, "POST", "/api/v1/certificates", input))
			cert, err := store.GetCertificate(w.ctx, w.app.DB.SQL(), certID)
			backupOK(t, err)
			policy["expectedVersionId"] = cert.TemplateVersionID
			newPin := admin.must(200, "PUT", path, policy)["versionId"].(string)
			jobID := admin.must(202, "POST", "/api/v1/certificates/"+certID+"/issue", nil)["jobId"].(string)
			// Simulate a pin change after submission. The assignment API itself
			// refuses to move a certificate with an active issuance job.
			cert.TemplateVersionID = newPin
			backupOK(t, store.UpdateCertificatePin(w.ctx, w.app.DB.SQL(), cert))
			w.drive()
			job, err := w.app.Engine.Job(w.ctx, jobID)
			backupOK(t, err)
			if calls, signatures := w.ca.Requests(""), w.versionCount(); calls != 0 || signatures != 0 ||
				job.State != engine.JobFailed || !strings.Contains(job.LastError, "certificate template changed") {
				t.Fatalf("stale pin caused %d CA requests and %d signed versions; job %s: %s", calls, signatures, job.State, job.LastError)
			}
		})
	}
}

func TestTemplateApprovalAdmissionAndUsedRetryRejectStalePin(t *testing.T) {
	w := productionWorld(t, options{})
	admin := w.admin()
	path := "/api/v1/ca-profiles/" + w.caID
	policy := map[string]any{"name": "Approved TLS", "acmeProfile": "default", "keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns"}}
	templateID := id(w, admin.must(201, "POST", path+"/templates", policy))
	templatePath := path + "/templates/" + templateID
	v1 := admin.must(200, "GET", templatePath, nil)["versionId"].(string)
	certID := id(w, admin.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "Approved leaf", "names": []string{"leaf.example.test"}, "caProfileId": w.caID, "dnsProfileId": w.dnsID,
		"environment": "production", "templateId": templateID, "keyPolicy": "ecdsa-p256",
	}))
	grant := func(version string) string {
		return w.singleUse(admin, approval.ActionIssue, [2]string{"certificate", certID}, [2]string{approval.TemplateVersionType, version})["id"].(string)
	}
	used := grant(v1)
	jobID := admin.must(202, "POST", "/api/v1/certificates/"+certID+"/issue", nil)["jobId"].(string)
	job, err := w.app.Engine.Job(w.ctx, jobID)
	backupOK(t, err)
	w.expect(w.approvals(admin)[used], "state", "used")
	sc := approval.Scope{Action: approval.ActionIssue, Certificate: certID, CAProfile: w.caID, TemplateVersionID: v1}
	service := w.app.Service.Approvals
	got, err := service.CheckRetry(w.ctx, w.app.DB.SQL(), job, sc)
	if err != nil || got != used {
		t.Fatalf("same pin within the retry window: approval %q, error %v", got, err)
	}
	policy["expectedVersionId"] = v1
	v2 := admin.must(200, "PUT", templatePath, policy)["versionId"].(string)
	cert, err := store.GetCertificate(w.ctx, w.app.DB.SQL(), certID)
	backupOK(t, err)
	cert.TemplateVersionID = v2
	backupOK(t, store.UpdateCertificatePin(w.ctx, w.app.DB.SQL(), cert))

	t.Run("used approval on retry", func(t *testing.T) {
		got, err := service.CheckRetry(w.ctx, w.app.DB.SQL(), job, sc)
		var parked *engine.Parked
		if got != "" || !errors.As(err, &parked) || parked.Code != "approval_missing" {
			t.Fatalf("retry after the pin changed: approval %q, error %v", got, err)
		}
	})
	t.Run("stale approval scope at admission", func(t *testing.T) {
		fresh := grant(v2)
		for _, pin := range []string{v1, ""} {
			stale := sc
			stale.TemplateVersionID = pin
			err := w.app.DB.Tx(w.ctx, func(tx *sql.Tx) error {
				_, err := service.Admit(w.ctx, tx, stale, "admin", "stale-job")
				return err
			})
			if err == nil || !strings.Contains(err.Error(), "template version changed") {
				t.Fatalf("admit stale pin %q under the current version's grant: %v", pin, err)
			}
			w.expect(w.approvals(admin)[fresh], "state", "active")
		}
	})
}

func TestADCSTemplateCannotBePinned(t *testing.T) {
	w := newWorld(t)
	_, _, _, settings, _ := adcsFixture(w)
	admin := w.admin()
	caID := id(w, admin.must(201, "POST", adcsPath, settings))
	path := "/api/v1/ca-profiles/" + caID
	templateID := id(w, admin.must(201, "POST", path+"/templates", map[string]any{
		"name": "AD CS policy", "adcsTemplate": "VernimpLabTLS", "keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns"},
	}))
	version := admin.must(200, "GET", path+"/templates/"+templateID, nil)["versionId"].(string)
	certID := strings.TrimPrefix(createADCSCertificate(w, caID, "svc.lab.test"), "/api/v1/certificates/")
	t.Run("creation", func(t *testing.T) {
		admin.must(400, "POST", "/api/v1/certificates", map[string]any{
			"name": "Pinned AD CS leaf", "names": []string{"svc.lab.test"}, "caProfileId": caID, "environment": "lab", "keyPolicy": "ecdsa-p256",
			"templateId": templateID, "templateVersionId": version,
		})
	})
	t.Run("assignment", func(t *testing.T) {
		admin.must(400, "POST", path+"/template-assignments", map[string]any{
			"certificateIds": []string{certID}, "templateId": templateID, "templateVersionId": version,
		})
		cert, err := store.GetCertificate(w.ctx, w.app.DB.SQL(), certID)
		backupOK(t, err)
		if cert.TemplateVersionID != "" {
			t.Fatalf("AD CS certificate picked up pin %s", cert.TemplateVersionID)
		}
	})
}

func TestTemplateSaveRejectsStaleVersion(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	path := "/api/v1/ca-profiles/" + w.caID + "/templates"
	input := map[string]any{"name": "Web", "acmeProfile": "default", "keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns"}}
	path += "/" + id(w, admin.must(201, "POST", path, input))
	initial := admin.must(200, "GET", path, nil)
	input["expectedVersionId"] = initial["versionId"]
	input["name"] = "First editor"
	saved := admin.must(200, "PUT", path, input)
	input["name"] = "Second editor"
	admin.must(409, "PUT", path, input)
	delete(input, "expectedVersionId")
	status, _ := admin.do("PUT", path, input, nil)
	if status != 400 {
		t.Fatalf("save without the version being edited: status %d, want 400", status)
	}
	current := admin.must(200, "GET", path, nil)
	w.expect(current, "name", "First editor")
	w.expect(current, "versionId", saved["versionId"])
	w.expect(current, "version", float64(2))
}

func TestTemplateNamesPreserveLegacyCommonName(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	path := "/api/v1/ca-profiles/" + w.caID
	templateID := id(w, admin.must(201, "POST", path+"/templates", map[string]any{
		"name": "Web", "acmeProfile": "default", "keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns"},
	}))
	version := admin.must(200, "GET", path+"/templates/"+templateID, nil)["versionId"]
	for _, tc := range []struct {
		name, first, want string
	}{
		{"first DNS SAN", " First.Example.Test. ", "first.example.test"},
		{"long DNS SAN", strings.Repeat("a", 60) + ".example.test", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const certificates = "/api/v1/certificates"
			input := map[string]any{"name": tc.name + " legacy", "names": []string{strings.TrimSpace(tc.first), "second.example.test"},
				"caProfileId": w.caID, "dnsProfileId": w.dnsID, "environment": "lab", "keyPolicy": "ecdsa-p256"}
			legacy := id(w, admin.must(201, "POST", certificates, input))
			admin.must(204, "POST", path+"/template-assignments", map[string]any{
				"certificateIds": []string{legacy}, "templateId": templateID, "templateVersionId": version,
			})
			input["name"], input["templateId"] = tc.name+" named", templateID
			named := id(w, admin.must(201, "POST", certificates, input))
			for _, certificate := range []string{legacy, named} {
				w.expect(admin.must(200, "GET", certificates+"/"+certificate, nil), "commonName", tc.want)
			}
			input["name"], input["commonName"] = tc.name+" without CN", ""
			noCN := id(w, admin.must(201, "POST", certificates, input))
			w.expect(admin.must(200, "GET", certificates+"/"+noCN, nil), "commonName", "")
		})
	}
}
