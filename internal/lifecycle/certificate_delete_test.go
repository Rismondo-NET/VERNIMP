package lifecycle

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func init() {
	registerActionRoles(map[string]authz.Action{"CertificateDeletion": authz.Manage, "CheckCertificateDeletion": authz.Manage, "DeleteCertificate": authz.Manage})
}

const gone = "cert_gone"

type certificateDeletion struct {
	consumerRemoval
	keys []string
}

func (r certificateDeletion) exec(query string, args ...any) {
	r.t.Helper()
	_, err := r.db.SQL().ExecContext(r.t.Context(), query, args...)
	r.must(err)
}

func (r certificateDeletion) count(query string, args ...any) int {
	r.t.Helper()
	var n int
	r.must(r.db.SQL().QueryRowContext(r.t.Context(), query, args...).Scan(&n))
	return n
}

// archivedCertificate is an archived lab certificate with two versions, a
// failed order and a collected signing request, each with its own key, and a
// finished delivery. Another certificate with a key stands next to it.
func archivedCertificate(t *testing.T) certificateDeletion {
	t.Helper()
	r := certificateDeletion{consumerRemoval: newConsumerRemoval(t)}
	ctx, q, at := t.Context(), r.db.SQL(), r.clk.Now()
	kek := make([]byte, 32)
	_, err := rand.Read(kek)
	r.must(err)
	sealed, err := vault.New(1, kek)
	r.must(err)
	r.s.Keys = &keystore.Keystore{Vault: sealed, Clock: r.clk}
	r.s.Approvals = &approval.Service{DB: r.db, Clock: r.clk, Audit: r.s.Audit}
	r.s.Engine = engine.New(r.db, r.clk, r.s.Audit, slog.New(slog.DiscardHandler))
	r.must(store.CreateInstance(ctx, q, store.NewID("inst"), at))
	r.must(store.CreateUser(ctx, q, store.User{ID: "usr_admin", Username: "admin", Role: "admin"}))
	r.must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "ca", Environment: store.EnvLab, Created: at}))
	key := func(object string) string {
		id, err := r.s.Keys.Put(ctx, q, object, keystore.PurposeCertificateKey, vault.SecretString("key of "+object))
		r.must(err)
		return id
	}
	for _, id := range []string{gone, "cert_stays"} {
		r.must(store.CreateCertificate(ctx, q, store.Certificate{ID: id, Name: "Name of " + id, CAProfileID: "ca", Names: []string{"device.test"},
			KeyPolicy: "ecdsa-p256", RenewBeforeDays: 12, Environment: store.EnvLab, OwnerTeamID: "team", Created: at}))
	}
	version := func(id, certificate, order string, expires time.Time) {
		secret := key(order)
		r.must(store.CreateVersion(ctx, q, store.Version{ID: id, CertificateID: certificate, OrderID: order, Fingerprint: "fp-" + id, Serial: "serial-" + id,
			KeySecretID: secret, Created: at, NotBefore: at, NotAfter: expires}))
		if certificate == gone {
			r.keys = append(r.keys, secret)
		}
	}
	version("ver_1", gone, "ord_1", at.Add(-time.Hour))
	version("ver_2", gone, "req_2", at.Add(time.Hour))
	version("ver_other", "cert_stays", "ord_other", at.Add(time.Hour))
	failed := key("ord_failed")
	r.keys = append(r.keys, failed)
	r.exec(`INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms) VALUES
		('ord_1',?1,'job_1','ca','valid',?2,0,0),('ord_failed',?1,'job_2','ca','failed',?3,0,0)`, gone, r.keys[0], failed)
	r.exec(`INSERT INTO manual_certificate_profiles(certificate_id,subject) VALUES(?,'{}')`, gone)
	r.exec(`INSERT INTO manual_certificate_requests(id,certificate_id,csr_der,key_secret_id,created_ms,version_id) VALUES('req_2',?,x'00',?,0,'ver_2')`, gone, r.keys[1])
	r.exec(`INSERT INTO deployments(id,version_id,consumer_id,certificate_id,state,created_ms,updated_ms) VALUES('dep_1','ver_1','cns',?,'succeeded',0,0)`, gone)
	r.exec(`INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,state) VALUES('dep_1','k','bnd_old','service','verified')`)
	r.exec(`INSERT INTO renewal_info(version_id,next_read_ms) VALUES('ver_2',0)`)
	r.exec(`INSERT INTO certificate_revisions(revision_id,original_id) VALUES('cert_stays',?)`, gone)
	r.exec(`UPDATE certificates SET archived=1, paused=1 WHERE id=?`, gone)
	return r
}

func (r certificateDeletion) review() string {
	r.t.Helper()
	plan, err := r.as(authz.Admin).CertificateDeletion(r.t.Context(), gone)
	r.must(err)
	return plan.Review
}

// intact asserts that nothing of the certificate changed.
func (r certificateDeletion) intact() {
	r.t.Helper()
	c, err := store.GetCertificate(r.t.Context(), r.db.SQL(), gone)
	r.must(err)
	if c.Deleted || c.Name != "Name of "+gone || c.RenewBeforeDays != 12 {
		r.t.Fatalf("a refused deletion changed the certificate: %+v", c)
	}
	for _, id := range r.keys {
		if _, err := store.GetSecret(r.t.Context(), r.db.SQL(), id); err != nil {
			r.t.Fatalf("a refused deletion destroyed a key: %v", err)
		}
	}
	if n := r.count(`SELECT count(*) FROM versions WHERE certificate_id=? AND key_secret_id<>''`, gone) + r.count(`SELECT count(*) FROM manual_certificate_requests`) +
		r.count(`SELECT count(*) FROM renewal_info`) + r.count(`SELECT count(*) FROM certificate_revisions`); n != 5 {
		r.t.Fatalf("a refused deletion changed records: %d are left", n)
	}
	if n := r.count(`SELECT count(*) FROM audit_log WHERE action='certificate.deleted'`); n != 0 {
		r.t.Fatal("a refused deletion was audited as done")
	}
}

func TestDeleteCertificateRights(t *testing.T) {
	t.Parallel()
	r := archivedCertificate(t)
	review := r.review()
	for _, tt := range []struct {
		name string
		who  Acting
		ctx  context.Context
	}{
		{"viewer", r.as(authz.Viewer), r.confirmedPerson(false)},
		{"operator", r.as(authz.Operator), r.confirmedPerson(false)},
		{"manager of the owner team", r.as(authz.Scoped, store.TeamGrant{TeamID: "team", Access: authz.TeamManage}), r.confirmedPerson(false)},
		{"MCP token of an administrator", r.as(authz.Admin), approval.WithMCPToken(r.confirmedPerson(false), "tok", "admin")},
		{"administrator without an account", r.s.As(Actor{ID: "usr_unknown", Role: authz.Admin}), r.confirmedPerson(false)},
	} {
		if err := tt.who.DeleteCertificate(tt.ctx, gone, review); !errors.Is(err, authz.ErrRole) {
			t.Errorf("%s deletes: %v", tt.name, err)
		}
		if _, err := tt.who.CertificateDeletion(tt.ctx, gone); !errors.Is(err, authz.ErrRole) {
			t.Errorf("%s previews: %v", tt.name, err)
		}
	}
	// An administrator who lost the role after the request was authorized.
	r.exec(`UPDATE users SET disabled=1 WHERE id='usr_admin'`)
	if err := r.as(authz.Admin).DeleteCertificate(r.confirmedPerson(false), gone, review); !errors.Is(err, authz.ErrRole) {
		t.Errorf("a disabled administrator deletes: %v", err)
	}
	r.intact()
}

// Everything that still needs the certificate refuses the deletion by name,
// and the same deletion goes through once that is gone.
func TestDeleteCertificateNamesWhatHoldsIt(t *testing.T) {
	t.Parallel()
	future := "4102444800000"
	job := `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms) VALUES`
	grant := `INSERT INTO approvals(id,kind,state,action,objects,certificate_id,binding_ids,created_by,created_ms,expires_ms) VALUES`
	for _, tt := range []struct{ name, kind, says, add, remove string }{
		{"not archived", HoldNotArchived, "Archive the certificate first", `UPDATE certificates SET archived=0 WHERE id='cert_gone'`, `UPDATE certificates SET archived=1 WHERE id='cert_gone'`},
		{"binding", HoldBinding, "has a binding", `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,created_ms) VALUES('bnd_old','cns','connection','cert_gone','service',0)`,
			`DELETE FROM bindings`},
		{"switched binding", HoldSwitch, "not delivered yet", `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,created_ms) VALUES('bnd_old','cns','connection','cert_stays','service',0);
			INSERT INTO binding_switches(binding_id) VALUES('bnd_old')`, `UPDATE binding_switches SET pending=0`},
		{"parked issue job", HoldJob, "under Jobs", job + `('job_x','other','k','certificate','cert_gone','needs_attention','{}',0,0,0)`, `UPDATE jobs SET state='cancelled'`},
		{"running delivery", HoldJob, "under Jobs", job + `('job_x','deploy','k','deployment','dep_1','running','{}',0,0,0)`, `UPDATE jobs SET state='succeeded'`},
		{"job that names it", HoldJob, "under Jobs", job + `('job_x','other','k','consumer','cns','queued','{"certificate":"cert_gone"}',0,0,0)`, `UPDATE jobs SET state='failed'`},
		{"later delivery to its place", HoldJob, "under Jobs", `INSERT INTO deployments(id,version_id,consumer_id,certificate_id,state,created_ms,updated_ms) VALUES('dep_2','ver_other','cns','cert_stays','running',0,0);
			INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,state) VALUES('dep_2','k','bnd_old','service','binding');` +
			job + `('job_x','deploy','k','deployment','dep_2','running','{}',0,0,0)`, `UPDATE jobs SET state='succeeded'`},
		{"open order", HoldOrder, "order at the CA", `UPDATE acme_orders SET state='open' WHERE id='ord_failed'`, `UPDATE acme_orders SET state='failed' WHERE id='ord_failed'`},
		{"DNS record", HoldOrder, "DNS records", `INSERT INTO dns_profiles(id,name,provider,environment,credential_secret_id,created_ms) VALUES('dns','dns','test','lab','',0);
			INSERT INTO dns_records(id,order_id,dns_profile_id,name,value,state,created_ms,updated_ms) VALUES('rec','ord_failed','dns','n','v','created',0,0)`, `UPDATE dns_records SET state='removed'`},
		{"certificate request", HoldRequest, "under Requests", `INSERT INTO certificate_requests(id,requester_id,team_id,kind,state,environment,production,input,created_ms,updated_ms)
			VALUES('req','usr_admin','team','renew','submitted','lab',0,'{"certificateId":"cert_gone"}',0,0)`, `UPDATE certificate_requests SET state='rejected'`},
		{"signing request", HoldCSR, "cancel the request", `CREATE TEMP TABLE copy AS SELECT * FROM secrets LIMIT 1; UPDATE copy SET id='sec_csr',object_id='req_3'; INSERT INTO secrets SELECT * FROM copy;
			INSERT INTO manual_certificate_requests(id,certificate_id,csr_der,key_secret_id,created_ms) VALUES('req_3','cert_gone',x'00','sec_csr',0)`, `DELETE FROM manual_certificate_requests WHERE id='req_3'`},
		{"device request", HoldEnrollment, "request of its device", `INSERT INTO scep_profiles(id,name,ca_id,environment,policy,created_by,created_ms,updated_ms)
			SELECT 'prf','Devices',ca_profile_id,'lab','{}','usr_admin',0,0 FROM certificates WHERE id='cert_gone';
			INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,identity,key_type,state,certificate_id,created_ms,updated_ms)
			VALUES('scr','prf','t','19','h','k','{}','rsa','pending','cert_gone',0,0)`, `UPDATE scep_requests SET state='refused'`},
		{"standing approval", HoldApproval, "An active approval names it", grant + `('apr','standing','active','','{"scope":"x","confirmedBy":"","pairingCheck":""}','cert_gone','[]','usr_admin',0,0)`, `UPDATE approvals SET state='revoked'`},
		{"approval of a version", HoldApproval, "An active approval names it", grant + `('apr','single_use','active','export_key','[{"type":"version","id":"ver_1"}]','','[]','usr_admin',0,` + future + `)`, `UPDATE approvals SET state='used'`},
		{"unreadable approval", HoldApproval, "cannot read", grant + `('apr','single_use','active','issue','nonsense','','[]','usr_admin',0,` + future + `)`, `UPDATE approvals SET state='revoked'`},
		{"console name", HoldConsole, "console.test", `INSERT INTO console_selections(name,fingerprint,version_id,selected_ms) VALUES('console.test','fp-ver_2','ver_2',0)`, `DELETE FROM console_selections`},
		{"notification rule", HoldNotification, `"Gateway team"`, `INSERT INTO notification_rules(id,name,spec,since_ms) VALUES('rul','Gateway team','{"certificate_ids":["cert_gone"]}',0)`, `DELETE FROM notification_rules`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := archivedCertificate(t)
			admin := r.as(authz.Admin)
			r.exec(tt.add)
			plan, err := admin.CertificateDeletion(t.Context(), gone)
			r.must(err)
			if len(plan.Holds) != 1 || plan.Holds[0].Kind != tt.kind {
				t.Fatalf("holds: %+v, want one %s", plan.Holds, tt.kind)
			}
			err = admin.DeleteCertificate(r.confirmedPerson(false), gone, plan.Review)
			if !errors.Is(err, ErrConflict) || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tt.says)) {
				t.Fatalf("refusal %q does not say %q", err, tt.says)
			}
			if err := admin.CheckCertificateDeletion(t.Context(), gone, plan.Review); !errors.Is(err, ErrConflict) {
				t.Fatalf("the check before the confirmation: %v", err)
			}
			if tt.kind != HoldOrder && tt.kind != HoldCSR {
				r.intact()
			}
			r.exec(tt.remove)
			r.must(admin.DeleteCertificate(r.confirmedPerson(false), gone, r.review()))
		})
	}
}

// The preview, the confirmation and the state have to be current.
func TestDeleteCertificateRefusesWhatWasNotReviewed(t *testing.T) {
	t.Parallel()
	r := archivedCertificate(t)
	admin, review := r.as(authz.Admin), r.review()
	for name, ctx := range map[string]context.Context{"none": t.Context(), "reused": r.confirmedPerson(true)} {
		if err := admin.DeleteCertificate(ctx, gone, review); !errors.Is(err, approval.ErrInvalid) {
			t.Errorf("%s confirmation: %v", name, err)
		}
	}
	r.clk.Set(r.clk.Now().Add(time.Minute))
	for name, change := range map[string][2]string{
		"renamed":     {`UPDATE certificates SET name='Other' WHERE id='cert_gone'`, `UPDATE certificates SET name='Name of cert_gone' WHERE id='cert_gone'`},
		"new owner":   {`UPDATE certificates SET owner_team_id=NULL WHERE id='cert_gone'`, `UPDATE certificates SET owner_team_id='team' WHERE id='cert_gone'`},
		"new version": {`UPDATE versions SET certificate_id='cert_gone' WHERE id='ver_other'`, `UPDATE versions SET certificate_id='cert_stays' WHERE id='ver_other'`},
	} {
		r.exec(change[0])
		for _, seen := range []string{review, ""} {
			if err := admin.DeleteCertificate(r.confirmedPerson(false), gone, seen); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "Review the deletion again") {
				t.Errorf("%s since the review: %v", name, err)
			}
		}
		r.exec(change[1])
	}
	r.must(r.s.Audit.RaiseAlert(t.Context(), r.db.SQL(), "system", "restore", "restored", "restored"))
	if err := admin.DeleteCertificate(r.confirmedPerson(false), gone, review); !errors.Is(err, ErrConflict) {
		t.Errorf("on a restored server: %v", err)
	}
	r.must(r.s.Audit.CloseAlert(t.Context(), r.db.SQL(), "system", "restore", "restored"))
	r.s.approvalSchedule.mu.Lock()
	err := admin.DeleteCertificate(r.confirmedPerson(false), gone, review)
	r.s.approvalSchedule.mu.Unlock()
	if !errors.Is(err, ErrConflict) {
		t.Errorf("during a scheduler pass: %v", err)
	}
	r.intact()
	r.must(admin.DeleteCertificate(r.confirmedPerson(false), gone, review))
}

// A key that cannot be deleted or an audit event that cannot be written leaves
// everything as it was.
func TestDeleteCertificateIsAllOrNothing(t *testing.T) {
	t.Parallel()
	for name, fail := range map[string][2]string{
		"audit":       {`CREATE TRIGGER fail BEFORE INSERT ON audit_log WHEN NEW.action='certificate.deleted' BEGIN SELECT RAISE(ABORT,'no audit'); END`, `DROP TRIGGER fail`},
		"definition":  {`CREATE TRIGGER fail BEFORE UPDATE OF name ON certificates BEGIN SELECT RAISE(ABORT,'no write'); END`, `DROP TRIGGER fail`},
		"foreign key": {`UPDATE secrets SET object_id='somebody else' WHERE object_id='ord_failed'`, `UPDATE secrets SET object_id='ord_failed' WHERE object_id='somebody else'`},
	} {
		r := archivedCertificate(t)
		r.exec(fail[0])
		if err := r.as(authz.Admin).DeleteCertificate(r.confirmedPerson(false), gone, r.review()); err == nil {
			t.Fatalf("%s: the deletion went through", name)
		}
		r.intact()
		r.exec(fail[1])
		r.must(r.as(authz.Admin).DeleteCertificate(r.confirmedPerson(false), gone, r.review()))
	}
}

func TestDeleteCertificateDestroysKeysAndKeepsHistory(t *testing.T) {
	t.Parallel()
	r := archivedCertificate(t)
	ctx, q, admin := t.Context(), r.db.SQL(), r.as(authz.Admin)
	r.exec(`INSERT INTO monitored_endpoints(id,name,host,port,protocol,sni,interval_seconds,thresholds,paused,next_probe_ms,certificate_id) VALUES('mon','mon','h',1,'tls','',60,'[]',0,0,?)`, gone)
	r.must(r.s.Audit.RaiseAlert(ctx, q, "certificate", gone, "expiring", "soon"))
	r.must(r.s.Audit.RaiseAlert(ctx, q, "consumer", "cns", "not_serving:"+gone, "other certificate"))
	before, err := r.s.Audit.Verify(ctx)
	r.must(err)

	plan, err := admin.CertificateDeletion(ctx, gone)
	r.must(err)
	if plan.Keys != 3 || len(plan.Versions) != 2 || len(plan.Holds) != 0 || plan.MonitoredEndpoints != 1 || !plan.Versions[0].Valid && !plan.Versions[1].Valid {
		t.Fatalf("preview: %+v", plan)
	}
	r.must(admin.DeleteCertificate(r.confirmedPerson(false), gone, plan.Review))

	for _, id := range r.keys {
		if _, err := store.GetSecret(ctx, q, id); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("key %s is still in the vault: %v", id, err)
		}
	}
	if n := r.count(`SELECT count(*) FROM secrets`); n != 1 {
		t.Errorf("%d secrets are left, want the key of the other certificate", n)
	}
	// The history reads back, and discovery still recognizes a copy.
	c, err := store.GetCertificate(ctx, q, gone)
	r.must(err)
	if !c.Deleted || !c.Archived || !c.Paused || c.Name != "Name of cert_gone (deleted)" || c.OwnerTeamID != "team" || c.RenewBeforeDays != 0 {
		t.Errorf("historical identity: %+v", c)
	}
	versions, err := store.ListVersions(ctx, q, gone)
	r.must(err)
	v, err := store.VersionByFingerprint(ctx, q, "fp-ver_1")
	if len(versions) != 2 || err != nil || v.CertificateID != gone || v.KeySecretID != "" || v.Serial != "serial-ver_1" {
		t.Errorf("versions: %d, %+v, %v", len(versions), v, err)
	}
	if d, err := store.GetDeployment(ctx, q, "dep_1"); err != nil || d.CertificateID != gone {
		t.Errorf("delivery: %+v, %v", d, err)
	}
	if n := r.count(`SELECT count(*) FROM acme_orders WHERE certificate_id=? AND key_secret_id=''`, gone); n != 2 {
		t.Errorf("%d orders are left", n)
	}
	for _, table := range []string{"manual_certificate_requests", "manual_certificate_profiles", "renewal_info", "certificate_revisions"} {
		if n := r.count(`SELECT count(*) FROM ` + table); n != 0 {
			t.Errorf("%d rows are left in %s", n, table)
		}
	}
	if n := r.count(`SELECT count(*) FROM monitored_endpoints WHERE certificate_id IS NULL`); n != 1 {
		t.Error("the monitored endpoint did not stay")
	}
	if n := r.count(`SELECT count(*) FROM alerts WHERE state='open' AND (object_id=?1 OR instr(condition,?1)>0)`, gone); n != 0 {
		t.Errorf("%d alerts about it are open", n)
	}
	if n := r.count(`SELECT count(*) FROM pragma_foreign_key_check`); n != 0 {
		t.Errorf("%d broken references", n)
	}

	// It is in no list, and nothing brings it back.
	list, err := store.ListCertificates(ctx, q)
	r.must(err)
	if len(list) != 1 || list[0].ID != "cert_stays" {
		t.Errorf("list: %+v", list)
	}
	recorded, err := store.ListRecordedCertificates(ctx, q)
	r.must(err)
	if len(recorded) != 2 {
		t.Errorf("recorded: %+v", recorded)
	}
	for name, err := range map[string]error{
		"restore": admin.SetCertificateArchived(ctx, gone, c.Name, false),
		"rename":  admin.RenameCertificate(ctx, renameTo(gone, c.Name, "Again")),
		"owner":   admin.SetOwnerTeam(ctx, "certificate", gone, "", nil),
		"resume":  admin.SetPaused(ctx, "certificate", gone, false),
		"timing":  admin.SetRenewalTiming(ctx, gone, 0, 10),
		"delete":  admin.DeleteCertificate(r.confirmedPerson(false), gone, plan.Review),
	} {
		if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "deleted permanently") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The name is free, and the next holder of it can be deleted as well.
	r.must(store.CreateCertificate(ctx, q, store.Certificate{ID: "cert_next", Name: "Name of cert_gone", CAProfileID: "ca", Names: []string{"device.test"},
		KeyPolicy: "ecdsa-p256", Environment: store.EnvLab, Created: r.clk.Now()}))

	var actor, raw string
	r.must(q.QueryRowContext(ctx, `SELECT actor,detail FROM audit_log WHERE action='certificate.deleted' AND object_id=?`, gone).Scan(&actor, &raw))
	var detail struct {
		Name, OwnerTeamID, Authentication string
		Keys                              int `json:"keys_deleted"`
		Versions                          []struct{ Version, Fingerprint, Serial string }
	}
	r.must(json.Unmarshal([]byte(raw), &detail))
	if actor != "usr_admin" || detail.Name != "Name of cert_gone" || detail.OwnerTeamID != "team" || detail.Authentication != "password" || detail.Keys != 3 || len(detail.Versions) != 2 ||
		!reflect.DeepEqual(detail.Versions[1], struct{ Version, Fingerprint, Serial string }{"ver_1", "fp-ver_1", "serial-ver_1"}) {
		t.Errorf("audit event by %s: %s", actor, raw)
	}
	after, err := r.s.Audit.Verify(ctx)
	if err != nil || !after.OK || after.Rows <= before.Rows {
		t.Errorf("audit chain: %+v, %v", after, err)
	}
}

// A certificate nothing ever happened with does not hold its CA profile.
func TestDeleteCertificateWithoutHistory(t *testing.T) {
	t.Parallel()
	r := archivedCertificate(t)
	r.exec(`INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms,archived,paused) VALUES('cert_unused','Unused','[]','ca','ecdsa-p256','lab',0,1,1)`)
	admin := r.as(authz.Admin)
	plan, err := admin.CertificateDeletion(t.Context(), "cert_unused")
	r.must(err)
	r.must(admin.DeleteCertificate(r.confirmedPerson(false), "cert_unused", plan.Review))
	if _, err := store.GetCertificate(t.Context(), r.db.SQL(), "cert_unused"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an unused certificate left a record: %v", err)
	}
}

// Production takes a single-use approval that names the certificate, and the
// deletion spends it. A CA in production is enough.
func TestDeleteCertificateInProductionSpendsItsApproval(t *testing.T) {
	t.Parallel()
	for _, table := range []string{"certificates", "ca_profiles"} {
		r := archivedCertificate(t)
		admin := r.as(authz.Admin)
		r.exec(fmt.Sprintf(`UPDATE %s SET environment='production' WHERE id IN ('ca','cert_gone')`, table))
		var required *approval.RequiredError
		if err := admin.DeleteCertificate(r.confirmedPerson(false), gone, r.review()); !errors.As(err, &required) || required.Need.Required != "single_use" {
			t.Fatalf("%s: without an approval: %v", table, err)
		}
		r.intact()
		give := func(id string) (approval.Approval, error) {
			return r.s.Approvals.Create(t.Context(), "usr_admin", approval.CreateInput{Kind: approval.SingleUse, Action: approval.ActionCertificateDelete,
				Objects: []approval.Ref{{Type: "certificate", ID: id}}})
		}
		_, err := give("cert_stays")
		r.must(err)
		if err := admin.DeleteCertificate(r.confirmedPerson(false), gone, r.review()); !errors.As(err, &required) {
			t.Fatalf("%s: with the approval of another certificate: %v", table, err)
		}
		grant, err := give(gone)
		r.must(err)
		r.must(admin.DeleteCertificate(r.confirmedPerson(false), gone, r.review()))
		if used, err := r.s.Approvals.Get(t.Context(), r.db.SQL(), grant.ID); err != nil || used.State != approval.StateUsed || used.UsedBy != "certificate-delete:"+gone {
			t.Fatalf("%s: approval afterwards: %+v, %v", table, used, err)
		}
	}
}

// Without the monitor nobody can tell whether the root that signed a manual
// version is production, so such a deletion is refused rather than taken as lab.
func TestDeleteCertificateOfAManualCANeedsTheMonitor(t *testing.T) {
	t.Parallel()
	r := archivedCertificate(t)
	r.exec(`UPDATE ca_profiles SET source=? WHERE id='ca'`, store.CASourceManual)
	admin := r.as(authz.Admin)
	err := admin.DeleteCertificate(r.confirmedPerson(false), gone, r.review())
	if err == nil || !strings.Contains(err.Error(), "monitor is not available") {
		t.Fatalf("deleting a manual certificate without the monitor: %v", err)
	}
	r.intact()
}
