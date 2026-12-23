package notify

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
)

// The message about a delivery that a host refused names the service and the
// host. Of a family of deliveries it is the one that failed.
func TestDeliveryFailureNamesServiceAndHost(t *testing.T) {
	s := scopeFixture(t)
	s.Adapters = adapters.NewRegistry(&hostagent.Adapter{})
	_, err := s.db.SQL().ExecContext(t.Context(), `
 UPDATE connection_profiles SET adapter='`+hostagent.Type+`' WHERE id='p';
 UPDATE consumers SET adapter='`+hostagent.Type+`' WHERE id='target';
 INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms) VALUES('v','b','v','','','','',0,9,'',0);
 INSERT INTO deployments(id,consumer_id,certificate_id,version_id,object_name,mode,state,failure_code,separated_from,created_ms,updated_ms) VALUES
  ('held','target','b','v','x','deploy','needs_attention','worker_bind_refused','rest',5,5),('rest','target','b','v','x','deploy','verified','','',5,5);
 INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,state) VALUES
  ('held','a','a','sql_server','{"instance":"PAYROLL"}','binding'),('rest','c','c','rdgw','{}','verified');`)
	checkRouting(t, err)
	m, err := s.alert(t.Context(), s.db.SQL(), "consumer", "target", "deploy_failed:b", map[string]any{})
	checkRouting(t, err)
	if !strings.HasPrefix(m.Cause.Summary, "SQL Server instance PAYROLL on blue.example.test: ") || strings.Contains(m.Cause.Summary, "Gateway") ||
		m.Cause.Evidence["host"] != "blue.example.test" || m.Cause.Evidence["service"] != "SQL Server instance PAYROLL" {
		t.Fatalf("the message: %+v", m.Cause)
	}
	// Held before there was a plan: only the job knows the service.
	_, err = s.db.SQL().ExecContext(t.Context(), `
 DELETE FROM deployment_bindings WHERE deployment_id='held';
 INSERT INTO bindings(id,certificate_id,consumer_id,connection_profile_id,kind,params,endpoints,created_ms) VALUES('a','b','target','p','sql_server','{"instance":"PAYROLL"}','[]',0);
 INSERT INTO jobs(id,kind,subject_type,subject_id,state,idempotency_key,params,next_run_ms,created_ms,updated_ms) VALUES('heldjob','deploy','deployment','held','needs_attention','heldjob','{"delivery_targets":"a"}',0,0,0);
 UPDATE deployments SET job_id='heldjob' WHERE id='held';`)
	checkRouting(t, err)
	m, err = s.alert(t.Context(), s.db.SQL(), "consumer", "target", "deploy_failed:b", map[string]any{})
	checkRouting(t, err)
	if m.Cause.Evidence["service"] != "SQL Server instance PAYROLL" {
		t.Fatalf("held at planning: %+v", m.Cause)
	}
	// What the host holds continues by itself, unless that is turned off.
	for _, on := range []bool{true, false} {
		_, err = s.db.SQL().ExecContext(t.Context(), `UPDATE deployments SET failure_code='binding_service_down' WHERE id='held'; UPDATE policy SET continue_held=`+map[bool]string{true: "1", false: "0"}[on])
		checkRouting(t, err)
		m, err = s.alert(t.Context(), s.db.SQL(), "consumer", "target", "deploy_failed:b", map[string]any{})
		checkRouting(t, err)
		if m.NextAction != cause.HeldNext(on) {
			t.Fatalf("held service, continue %v: %q", on, m.NextAction)
		}
	}
	if got := shortText("a\nb" + strings.Repeat("x", 200)); strings.ContainsRune(got, '\n') || len([]rune(got)) != 120 {
		t.Fatalf("a typed name breaks the message: %q", got)
	}
}
