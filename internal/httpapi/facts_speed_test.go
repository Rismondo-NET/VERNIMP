package httpapi

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// largeServer adds certificates and systems to the 8 of factServer, with five
// deliveries of each certificate and two checks of each delivery, orders stopped
// by one provider and other failures. The systems make the keys.
func largeServer(t testing.TB, certificates, systems, stopped, failed int) *Server {
	t.Helper()
	s := factServer(t)
	now := store.Ms(s.Service.Clock.Now())
	const count = `WITH RECURSIVE n(i) AS (SELECT 100 UNION ALL SELECT i+1 FROM n WHERE i<?1-1+100) `
	run(t, s, `INSERT INTO dns_profiles(id,name,provider,credential_secret_id,environment,created_ms) VALUES('dns','Lab DNS','test','','lab',0)`)
	run(t, s, count+`INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) SELECT 'l'||i,'Gerät '||i,'sample','h'||i||'.invalid',443,'production',0 FROM n`, systems)
	run(t, s, count+`INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,config,created_ms) SELECT 'l'||i,'Gerät '||i,'sample','l'||i,'production','{}',0 FROM n`, systems)
	run(t, s, count+`INSERT INTO certificates(id,name,names,ca_profile_id,environment,key_policy,renew_before_days,created_ms) SELECT 'l'||i,'sehr-langer-name-für-prüfungen-'||i||'.example.test','[]','ca','production','ecdsa-p256',30,0 FROM n`, certificates)
	run(t, s, count+`INSERT INTO bindings(id,certificate_id,consumer_id,connection_profile_id,kind,params,endpoints,created_ms) SELECT 'l'||i,'l'||i,'l'||(100+(i-100)%?2),'l'||(100+(i-100)%?2),'sample',json_object('site',i),json_array(json_object('host','h'||i||'.example.test','port',443,'sni','')),0 FROM n`, certificates, systems)
	run(t, s, count+`INSERT INTO certificate_local_keys(certificate_id,connection_profile_id,created_ms) SELECT 'l'||i,'l'||(100+(i-100)%?2),0 FROM n`, certificates, systems)
	for v := range 5 {
		at := now - int64(5-v)*30*24*3600*1000
		run(t, s, count+`INSERT INTO versions(id,leaf_pem,chain_pem,key_secret_id,serial,certificate_id,order_id,fingerprint,not_before_ms,not_after_ms,created_ms) SELECT 'l'||i||'-'||?2,'','','','','l'||i,'l'||i||'-'||?2,'l'||i||'-'||?2,?3,?3+90*24*3600000,?3 FROM n`, certificates, v, at)
		run(t, s, count+`INSERT INTO deployments(id,version_id,consumer_id,certificate_id,job_id,stage,state,mode,created_ms,updated_ms) SELECT 'l'||i||'-'||?2,'l'||i||'-'||?2,'l'||(100+(i-100)%?4),'l'||i,'','bound','succeeded','deploy',?3,?3 FROM n`, certificates, v, at, systems)
		run(t, s, count+`INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,state,endpoints) SELECT 'l'||i||'-'||?2,'sample','l'||i,'sample','{}','bound',json_array(json_object('host','h'||i||'.example.test','port',443,'sni','')) FROM n`, certificates, v)
		run(t, s, count+`, k(j) AS (SELECT 0 UNION ALL SELECT j+1 FROM k WHERE j<1)
			INSERT INTO observations(id,deployment_id,binding_id,host,port,sni,checked_ms,served_leaf_fp,fingerprint_match,chain_result,name_match,presented_certs,error,purpose,expected_fp)
			SELECT 'l'||i||'-'||?2||'-'||j,'l'||i||'-'||?2,'l'||i,'h'||i||'.example.test',443,'h'||i||'.example.test',?3+j*6*3600000,'l'||i||'-'||?2,1,'ok',1,1,'','deploy','' FROM n,k`, certificates, v, at)
	}
	run(t, s, `UPDATE ca_profiles SET source='acme',environment='production'`) // each certificate asks for its approval
	for i := range failed {
		id := fmt.Sprintf("l%d", 100+i)
		run(t, s, `UPDATE deployments SET state='failed',failure_code='device_refused',failure_evidence='{}',job_id=id WHERE id=?`, id+"-4")
		run(t, s, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms) VALUES(?1,'deploy',?1,'deployment',?1,'failed','{"redelivery":"automatic"}',0,?2,?2)`, id+"-4", now)
		raise(t, s, "consumer", id, "deploy_failed:"+id, nil)
	}
	for i := range stopped {
		raise(t, s, "certificate", fmt.Sprintf("l%d", 100+failed+i), "issuance_failed", map[string]any{"profileCause": cause.DNSProviderUnreachable, "profileEvidence": map[string]any{"dnsProfileId": "dns", "dnsProfile": "Lab DNS"}})
	}
	return s
}

// Statements are counted, not time, which depends on what else the computer does.
func TestFactsReadsDoNotGrow(t *testing.T) {
	type reads struct{ incidents, systems, system, certificate, certificates int64 }
	count := func(certificates, systems, stopped, failed int) reads {
		s := largeServer(t, certificates, systems, stopped, failed)
		of := func(read func(*call) (int, any, error)) int64 {
			return snapshotStatements(t, s, func(*call) (int, any, error) { return read(factCall(t.Context(), everybody, "l100")) })
		}
		return reads{of(s.listIncidents), of(s.listSystems), of(s.getSystem), of(s.getCertificate), of(s.listCertificates)}
	}
	few := count(8, 4, 1, 1)

	if more := count(16, 8, 1, 1); few.incidents < 1 || more != few {
		t.Errorf("reads grow with certificates and systems: %+v, then %+v", few, more)
	}

	// The words of an open alert take a read, and the evidence of a failed
	// delivery four more, in every one of these answers. What follows the failed
	// deliveries is read for all of them at once.
	alerts := count(8, 4, 3, 3)
	const extra = 2*1 + 2*5
	if most := (reads{few.incidents + extra, few.systems + extra, few.system + extra, few.certificate + extra, few.certificates + extra}); alerts.incidents > most.incidents ||
		alerts.systems > most.systems || alerts.system > most.system || alerts.certificate > most.certificate || alerts.certificates > most.certificates {
		t.Errorf("4 more alerts: %+v, at most %+v", alerts, most)
	}
}

// The list shows of each certificate what its own page shows.
func TestCertificateListMatchesEachPage(t *testing.T) {
	s := largeServer(t, 20, 4, 1, 1)
	now := store.Ms(s.Service.Clock.Now())
	run(t, s, `INSERT INTO ca_profiles(id,name,directory_url,source,environment,created_ms) VALUES('byhand','By hand','','manual','lab',0),('own','Own CA','','vernimp','production',0),('windows','Windows CA','','adcs-agent','production',0)`)
	run(t, s, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr) VALUES('agent','agent.example.test','10.0.0.9','production','ab','active',0,x'01')`)
	run(t, s, `INSERT INTO adcs_profiles(ca_profile_id,host_id,ca_config,template,allowed_names,allowed_suffixes,renewal_days) VALUES('windows','agent','ca','web','[]','[]',35)`)
	run(t, s, `INSERT INTO certificate_templates(id,ca_profile_id,name) VALUES('web','own','Web server')`)
	run(t, s, `INSERT INTO certificate_template_versions(id,template_id,version,policy) VALUES('web-1','web',1,'{}'),('web-2','web',2,'{}')`)
	for id, change := range map[string]string{
		"l102": `ca_profile_id='byhand'`, "l103": `ca_profile_id='own',template_id='web',template_version_id='web-2'`,
		"l104": `ca_profile_id='windows',renew_before_days=0`, "l105": `paused=1`, "l106": `renew_before_days=0`, "l107": `renew_before_days=300`,
	} {
		run(t, s, `UPDATE certificates SET `+change+` WHERE id=?`, id)
	}
	run(t, s, `INSERT INTO csr_enrollments(certificate_id,source,csr_der) VALUES('l108','csr',x'00')`)
	run(t, s, `UPDATE versions SET key_secret_id='' WHERE certificate_id='l108'`)
	run(t, s, `INSERT INTO ca_time_observations(ca_profile_id,sent_ms,received_ms,date_ms) VALUES('own',?1,?1,?1-3*24*3600000)`, now)
	run(t, s, `UPDATE versions SET clock_disagreement_ms=1 WHERE id='l109-4'`)
	run(t, s, `INSERT INTO certificates(id,name,names,ca_profile_id,environment,key_policy,renew_before_days,created_ms) VALUES('new','new','[]','ca','production','ecdsa-p256',30,0),('requested','requested','[]','ca','production','ecdsa-p256',30,0)`)
	run(t, s, `INSERT INTO certificate_public_csrs(certificate_id,der) VALUES('requested',x'00')`)
	run(t, s, `INSERT INTO renewal_info(version_id,next_read_ms,read_ms,window_start_ms,window_end_ms,pick_ms) VALUES('l106-4',0,?1,?1+20*86400000,?1+50*86400000,?1+30*86400000)`, now)
	run(t, s, `INSERT INTO acme_revocations(version_id,fingerprint,reason,state,requested_ms) VALUES('l110-4','l110-4',1,'revoked',1)`)

	seen := map[string]int{}
	for id, listed := range certificatesOf(t, s, t.Context(), everybody) {
		_, body, err := s.getCertificate(factCall(t.Context(), everybody, id))
		if err != nil {
			t.Fatal(err)
		}
		alone := body.(certificateDetail).certificateView
		listed.Serial, listed.OwnerTeamName = alone.Serial, alone.OwnerTeamName // columns of the list only
		if !reflect.DeepEqual(listed, alone) {
			t.Errorf("%s: in the list %+v, on its page %+v", id, listed, alone)
		}
		seen[listed.RenewalSource]++
		seen[listed.State]++
		if listed.ApprovalNeededBy != nil {
			seen["approval"]++
		}
	}
	for _, kind := range []string{"", "manual", "template", "override", "fraction", "ari", "approval", reports.StateRevoked} {
		if seen[kind] == 0 {
			t.Errorf("no certificate with %q: %v", kind, seen)
		}
	}
}

// Nothing is read of a failed delivery whose system or certificate the reader
// may not see, so what is wrong there cannot spoil the answer.
func TestHiddenDeliveriesAreNotRead(t *testing.T) {
	s := largeServer(t, 8, 8, 0, 3)
	run(t, s, `INSERT INTO teams(id,name) VALUES('ours','Ours'),('theirs','Theirs')`)
	run(t, s, `UPDATE certificates SET owner_team_id=CASE id WHEN 'l100' THEN 'ours' ELSE 'theirs' END`)
	run(t, s, `UPDATE consumers SET owner_team_id=CASE WHEN id IN ('l100','l101') THEN 'ours' ELSE 'theirs' END`)
	alerts, err := store.ListAlertsByState(t.Context(), s.db(), "open")
	if err != nil {
		t.Fatal(err)
	}
	run(t, s, `UPDATE versions SET not_before_ms='bad' WHERE certificate_id IN ('l101','l102')`)
	ctx, user := inTeam(t.Context(), "ours")
	views, err := s.alertViews(factCall(ctx, user, ""), alerts)
	if err != nil {
		t.Fatal(err)
	}
	if len(views) != 2 {
		t.Errorf("%d alerts for two visible systems", len(views))
	}
	members, err := s.incidentMembers(factCall(ctx, user, ""), &fleet{scheduleOf: lifecycle.Schedules(t.Context(), s.db())})
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 2 {
		t.Errorf("%d members for two visible systems", len(members))
	}
}
