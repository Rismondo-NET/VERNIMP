package retention

import (
	"database/sql"
	"strings"
	"testing"
	"time"
)

func TestRetentionInspectionHolds(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	// Deliberately move the host clock back between inspections. The last
	// received inventory wins. Raw selector labels and paths stay private.
	_, err = db.ExecContext(ctx, `
	CREATE TABLE worker_hosts(id,connection_id,linux_scope);
	CREATE TABLE worker_observations(host_id,kind,binding,observed_ms,result);
	INSERT INTO worker_hosts VALUES ('lin','linux','{}'), ('win','windows',''), ('new','empty',''),('broken','broken',''),('legacy','legacy','');
	INSERT INTO worker_observations VALUES
	('lin','inventory','',50000,'{"certificates":[{"fingerprint":"previous","paths":["/hidden"]}]}'),
	('lin','inventory','',40000,'{"certificates":[{"fingerprint":"file","paths":["/hidden"]}],"discovery":{"coverage":{"tomcat":"read"},"uses":[{"fingerprint":"java","place":"hidden"}]}}'),
	('win','inventory','',40000,'{"certificates":[{"fingerprint":"store"}],"discovery":{"coverage":{"iis":"partial"},"uses":[{"fingerprint":"site","place":"hidden"}]}}'),
	('broken','inventory','',40000,'{'),
	('legacy','inventory','',40000,'{}'),
	('win','read_binding','hidden',50000,'{"fingerprint":"past"}'),
	('win','read_binding','hidden',40000,'{"fingerprint":"active"}');`)
	if err != nil {
		t.Fatal(err)
	}
	hosts, err := hostInspections(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if !hosts["broken"].partial || !hosts["legacy"].partial {
		t.Fatal("corrupt inventory or missing Windows coverage marked complete")
	}
	now := time.Unix(42, 0).UTC()
	i := Item{State: "unknown", Reason: "Endpoint mismatch.", Fingerprint: "active"}
	i.checkHost(hosts["windows"], now)
	if !strings.HasPrefix(i.Reason, "Endpoint mismatch. Keep this version.") || strings.Count(i.Reason, "matching service") != 1 {
		t.Fatal("host evidence obscured the original reason", i.Reason)
	}
	for _, tt := range []struct {
		connection, fp, state, want, reason string
	}{
		{"linux", "file", "review", "unknown", "certificate file"},
		{"linux", "java", "grace", "unknown", "matching service"},
		{"linux", "previous", "review", "review", "allowed directories"},
		{"linux", "site", "review", "review", "allowed directories"},
		{"windows", "site", "review", "unknown", "matching service"},
		{"windows", "active", "review", "unknown", "matching service"},
		{"windows", "past", "review", "review", "incomplete inspection"},
		{"windows", "store", "review", "review", "incomplete inspection"},
		{"empty", "site", "review", "review", "Inspect host"},
		{"other", "site", "review", "review", "keep"},
		{"windows", "active", "rollback", "rollback", "keep"},
		{"windows", "active", "current", "current", "keep"},
		{"windows", "active", "pending", "pending", "keep"},
	} {
		t.Run(tt.connection+"/"+tt.fp+"/"+tt.state, func(t *testing.T) {
			i := Item{State: tt.state, Reason: "keep", Fingerprint: tt.fp, ReviewAfter: &now}
			i.checkHost(hosts[tt.connection], now)
			if i.Eligible || i.State != tt.want || !strings.Contains(i.Reason, tt.reason) || strings.Contains(i.Reason, "hidden") || i.State == "unknown" && i.ReviewAfter != nil {
				t.Fatalf("unexpected host evidence: %+v", i)
			}
		})
	}
}

func TestRetentionEvidenceReasons(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	r := record{Item: Item{Fingerprint: "new"}, configured: "new", selection: "verified", state: "succeeded", endpoints: 2, matched: 1}
	if reason := r.failureReason(now, now); !strings.Contains(reason, "1 of 2") {
		t.Fatal(reason)
	}
	if reason := r.failureReason(now, now.Add(-25*time.Hour)); !strings.Contains(reason, "over 24 hours") {
		t.Fatal(reason)
	}
	r.configured = "old"
	if reason := r.failureReason(now, now); !strings.Contains(reason, "different certificate") {
		t.Fatal(reason)
	}
}
