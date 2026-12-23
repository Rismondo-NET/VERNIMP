package httpapi

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestCAChangePlanUsesExactParents(t *testing.T) {
	// Model already parsed public certificates. Equal subjects and different
	// encodings must stay distinct even across two generations of the same CA.
	parent := planCA(&x509.Certificate{Raw: []byte("selected")})
	other := planCA(&x509.Certificate{Raw: []byte("same subject, another certificate")})
	intermediate := planCA(&x509.Certificate{Raw: []byte("intermediate")})
	rows := []changeGeneration{
		{ID: "old", ProfileID: "ca", Chain: []changeCA{parent}},
		{ID: "nested", ProfileID: "child", Chain: []changeCA{intermediate, other, parent}},
		{ID: "new", ProfileID: "child", Chain: []changeCA{intermediate, other}},
		{ID: "unrelated", ProfileID: "another", Chain: []changeCA{other}},
	}
	got := affectedGenerations(rows, "ca", map[string]bool{parent.Fingerprint: true})
	if len(got) != 2 || got[0].ID != "old" || got[1].ID != "nested" {
		t.Fatalf("unexpected generation links: %v", got)
	}
}

type planAdapter struct{ adapters.Adapter }

func (planAdapter) Manifest() adapters.Manifest {
	return adapters.Manifest{Type: "sample", BindingKinds: []adapters.BindingKind{{Kind: "sample", Description: "Listener"}}}
}

type planClock struct {
	clock.Clock
	beforeNow func()
}

func (c *planClock) Now() time.Time {
	if f := c.beforeNow; f != nil {
		c.beforeNow = nil
		f()
	}
	return c.Clock.Now()
}

func TestCAChangePlanScopeEvidenceAndAudit(t *testing.T) {
	s := certificateListServer(t, 8)
	s.Service.Adapters = adapters.NewRegistry(planAdapter{})
	ctx := t.Context()
	q := s.db()
	c := certificateListCall(ctx)
	c.user.Role = "viewer"
	c.r.SetPathValue("id", "ca")
	if _, _, err := s.caChangePlan(c); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("manual CA accepted: %v", err)
	}
	c.r.SetPathValue("id", "managed")
	for _, role := range []string{"requester", "scoped", ""} {
		c.user.Role = role
		if _, _, err := s.caChangePlan(c); !errors.Is(err, errForbidden) {
			t.Fatalf("role %q: %v", role, err)
		}
	}
	c.user.Role = "viewer"
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := q.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.CreateCAProfile(ctx, q, store.CAProfile{ID: "managed", Name: "Issuer", Source: store.CASourceVernimp, Environment: "lab"}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateIssuingCAProfile(ctx, q, "managed", store.IssuingRoot, "{}"); err != nil {
		t.Fatal(err)
	}
	read := func() caChangePlan {
		t.Helper()
		code, body, err := s.caChangePlan(c)
		if err != nil || code != 200 {
			t.Fatalf("plan %d: %v", code, err)
		}
		return body.(caChangePlan)
	}
	if p := read(); len(p.Generations)+len(p.Certificates)+len(p.Services) != 0 {
		t.Fatal("unrelated inventory included")
	}
	// Inert FK placeholder, deliberately unreadable CA and no key material.
	exec(`INSERT INTO secrets(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms) VALUES('sealed-placeholder','managed','unused',1,x'',x'',0)`)
	exec(`INSERT INTO issuing_ca_generations(id,ca_profile_id,generation,active,key_secret_id,cert_der,chain_pem,issuer_url,crl_url,not_after_ms,crl_der,crl_number,crl_this_update_ms,crl_next_update_ms,crl_refresh_ms)
 VALUES('gen','managed',1,0,'sealed-placeholder',x'00','','','',1,x'',1,1,1,1)`)
	exec(`INSERT INTO issuing_ca_versions VALUES('0-0','gen','sealed-placeholder','0')`)
	exec(`UPDATE certificates SET ca_profile_id='managed' WHERE id IN ('1','2')`)
	exec(`UPDATE certificates SET archived=1,paused=1 WHERE id='2'`)
	fp := strings.Repeat("a", 64)
	exec(`UPDATE versions SET fingerprint=? WHERE id='0-0'`, fp)
	exec(`UPDATE bindings SET endpoints='[{"host":"service.invalid","port":443}]' WHERE id='0'`)
	now := s.Service.Clock.Now()
	if err := store.CreateObservation(ctx, q, store.Observation{ID: "check", DeploymentID: "0", BindingID: "0", Host: "service.invalid", Port: 443, Checked: now.Add(-time.Hour), ServedLeafFP: fp, ChainResult: "trusted", NameMatch: false}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO monitored_endpoints(id,name,host,port,protocol,sni,interval_seconds,thresholds,paused,next_probe_ms) VALUES('e','Issuer','service.invalid',443,'tls','',3600,'[]',0,0)`)
	for _, id := range []string{"first", "second"} {
		exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
 VALUES(?, 'monitor_probe', ?, 'monitored_endpoint','e','succeeded',0,0,0)`, id, id)
	}
	exec(`INSERT INTO monitor_observations(endpoint_id,job_id,revision,checked_ms,status,fingerprint,facts,chain_pem)
 VALUES('e','first',1,?,'observed',?,'{"issuer":"Another name","chainResult":"trusted","nameMatches":false}','private-detail')`, store.Ms(now), fp)
	auditCount := func() int {
		var n int
		if err := q.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_log").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := auditCount()
	// Between reading the issuer and the inventory, let a second connection
	// commit changes. A plan must neither block that writer nor mix snapshots.
	s.Service.Clock = &planClock{Clock: s.Service.Clock, beforeNow: func() {
		exec(`UPDATE certificates SET paused=1 WHERE id='1'`)
		if err := store.CreateObservation(ctx, q, store.Observation{ID: "fresh", DeploymentID: "0", BindingID: "0", Host: "service.invalid", Port: 443, Checked: now, ServedLeafFP: fp, ChainResult: "trusted", NameMatch: true}); err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO monitor_observations(endpoint_id,job_id,revision,checked_ms,status) VALUES('e','second',1,?,'unreachable')`, store.Ms(now))
	}}
	p := read()
	if !p.Incomplete || len(p.Generations) != 1 || len(p.Certificates) != 2 || len(p.Services) != 3 {
		t.Fatalf("incomplete projection: %+v", p)
	}
	if v := p.Certificates[1].Versions; v[0].GenerationID != "" || v[1].GenerationID != "gen" {
		t.Fatal("configured profile substituted for version signer")
	}
	for _, svc := range p.Services {
		if svc.BindingID == "1" {
			continue
		}
		if svc.Fingerprint != fp || svc.NameMatch == nil || *svc.NameMatch || svc.ChainResult != "trusted" {
			t.Fatalf("probe facts conflated: %+v", svc)
		}
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := openapi3.NewLoader().LoadFromFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var result any
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if err := doc.Components.Schemas["CAChangePlan"].Value.VisitJSON(result); err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"sealed-placeholder", "private-detail", "secret", "chainPem", "Cert 5", "Cert 4"} {
		if strings.Contains(string(raw), private) {
			t.Errorf("unexpected field %s", private)
		}
	}
	fresh := read()
	if p.Certificates[0].Paused || !fresh.Certificates[0].Paused {
		t.Fatal("certificate change not isolated until refresh")
	}
	if len(fresh.Services) != 2 {
		t.Fatal("unlinked monitor inherited previous result by issuer name or fingerprint")
	}
	if match := fresh.Services[1].NameMatch; match == nil || !*match {
		t.Fatal("refresh missed new binding probe")
	}
	exec(`UPDATE monitored_endpoints SET certificate_id='0' WHERE id='e'`)
	if svc := read().Services[2]; svc.Problem != "failed" || svc.Fingerprint != "" {
		t.Fatal("linked monitor fell back to old result")
	}
	// An address that VERNIMP refuses was not asked, so its check did not fail.
	exec(`UPDATE monitor_observations SET cause_code='monitor_address_refused' WHERE endpoint_id='e' AND status<>'observed'`)
	if svc := read().Services[2]; svc.Problem != "not_checked" || svc.CheckedAt != nil {
		t.Errorf("a refused address counts as a failed check: %+v", svc)
	}
	exec(`UPDATE monitored_endpoints SET revision=2 WHERE id='e'`)
	if svc := read().Services[2]; svc.CheckedAt != nil || svc.Problem != "" {
		t.Fatal("monitor evidence survived revision change")
	}
	exec(`UPDATE deployments SET state='rolled_back' WHERE id='0'`)
	if svc := read().Services[1]; svc.Problem != "rollback" || svc.Fingerprint != "" {
		t.Fatal("rollback retained deploy result")
	}
	c.user.Role = "admin"
	if len(read().Certificates) != 3 {
		t.Fatal("archived entry missing for admin")
	}
	if auditCount() != before {
		t.Fatal("read altered audit")
	}
}
