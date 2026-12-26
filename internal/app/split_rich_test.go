package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
)

// richInstallation is an installation in use: a managed certificate on the
// console, ACME certificates, agents, saved device addresses, and jobs that
// ended without a decided outcome. All names and addresses are invented.
type richInstallation struct {
	erased     []erasure.Key // in the order of the ledger
	ledger     []byte
	console    string // fingerprint of the certificate selected for the console
	agent      *workerdouble.Double
	device     string // one saved production address
	network    string // an address inside a saved network, once networks can be saved
	order      string // ACME order that owns a certificate key
	head       audit.Head
	undecided  map[string]string // job -> its state
	rows       map[string][]string
	auditTrail []string
}

const richConsole = "console.managed.example.org"

// A step or record without a confirmed outcome, on a job that has ended or that
// only reads.
var undecidedWork = []string{
	`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms,last_error)
		VALUES('ended-poll','discovery_ct_poll','ended-poll','discovery','x','needs_attention',0,1,1,'no answer'),
			('ended-poll-2','discovery_ct_poll','ended-poll-2','discovery','x','cancelled',0,1,1,''),
			('ended-inspect','inspect_host','ended-inspect','worker_host','x','needs_attention',0,1,1,'no answer'),
			('ended-deploy','deploy','ended-deploy','deployment','x','needs_attention',0,1,1,'no answer'),
			('ended-plan','deploy','ended-plan','deployment','x','cancelled',0,1,1,''),
			('cut-scan','discovery_scan','cut-scan','discovery','x','running',0,1,1,''),
			('open-poll','discovery_ct_poll','open-poll','discovery','x','queued',0,1,1,'no answer')`,
	`INSERT INTO steps(job_id,seq,name,state,idempotency_key,outcome,intent_ms)
		VALUES('ended-poll',0,'poll','retry','a','failed_retryable',NULL),('ended-poll-2',0,'poll','unknown','b','unknown',1),
			('ended-inspect',0,'read_binding_1','unknown','c','unknown',1),('ended-deploy',0,'bind','unknown','d','unknown',1),
			('ended-plan',0,'plan','waiting','e','waiting',NULL),
			('cut-scan',0,'scan','intended','f','',1),('open-poll',0,'poll','unknown','g','unknown',1)`,
	`INSERT INTO worker_operations(id,call_key,host_id,job_id,state,operation,offered_ms) SELECT 'undecided','undecided',id,'ended-inspect','unknown','{}',1 FROM worker_hosts LIMIT 1`,
	`INSERT INTO service_apply_journal(seq,intent_id,job_id,binding_id,selection,state,intended_ms) VALUES(1,'undecided','ended-deploy','undecided','{}','intended',1)`,
}

func seedRichInstallation(t *testing.T, a *App, admin store.User) *richInstallation {
	t.Helper()
	ctx := t.Context()
	clk := a.Service.Clock
	now := clk.Now().Truncate(time.Second)
	r := &richInstallation{device: "10.41.0.7", undecided: map[string]string{}}
	r.console = seedVersion(t, a, newTestCA(t, now), []string{richConsole}, now.Add(-time.Hour), now.AddDate(0, 2, 0))
	splitCheck(t, consoleHost{a: a, cell: a}.Select(ctx, richConsole, r.console))
	r.order = syntheticACMEInventory(t, ctx, a.DB, a.Keys, now, false, false, false)

	acting := a.Service.As(lifecycle.Actor{ID: admin.ID, Role: authz.Admin})
	confirmed := approval.WithConfirmation(ctx, authn.Confirmation{Method: "password", At: now}, func(context.Context, store.Querier) error { return nil })
	change := func(action, env, from string, addresses ...string) error {
		view, err := acting.DeviceAddresses(ctx)
		splitCheck(t, err)
		_, err = acting.ChangeDeviceAddresses(confirmed, lifecycle.DeviceAddressChange{Revision: view.Revision, Environment: env, FromEnvironment: from, Action: action, Addresses: addresses})
		return err
	}
	splitCheck(t, change("allow", store.EnvStaging, "", r.device, "10.41.0.8"))
	splitCheck(t, change("move", store.EnvProduction, store.EnvStaging, r.device))
	splitCheck(t, change("allow", store.EnvLab, "", "fd12:3456::9"))
	splitCheck(t, change("remove", store.EnvLab, "", "fd12:3456::9"))
	// A build without support for networks refuses the first of them.
	if change("allow", store.EnvProduction, "", "10.42.0.0/16") == nil {
		splitCheck(t, change("allow", store.EnvProduction, "", "10.43.0.16/28", "10.43.0.32/29")) // the range .16 to .39
		r.network = "10.42.3.4"
	}

	r.eraseKey(t, a)
	deleteCertificateBeforeLedger(t, a)
	r.agent = enrolRichAgent(t, a, acting)
	_, err := acting.SaveTeam(ctx, lifecycle.TeamConfig{Team: store.Team{Name: "Sample team"}, MemberSources: []store.TeamMemberSource{
		{Source: "local", Principal: admin.ID, Access: "manage"},
		{Source: "entra", Principal: "00000000-0000-4000-8000-000000000077", Access: "read"}}})
	splitCheck(t, err)
	for _, stmt := range undecidedWork {
		_, err := a.DB.SQL().ExecContext(ctx, stmt)
		splitCheck(t, err)
	}
	for range 40 {
		splitCheck(t, a.Audit.Append(ctx, audit.Event{Actor: admin.ID, Action: "approval.refused", ObjectType: "approval", ObjectID: "x", Outcome: audit.OutcomeDenied,
			Detail: map[string]any{"reason": "production needs an approval"}}))
	}
	// History names objects that were deleted since, and actions of later
	// versions: account recovery on the server and the certificate retention.
	for _, e := range []audit.Event{
		{Actor: "system", Action: "version.issued", ObjectType: "certificate", ObjectID: "crt_deleted", Detail: map[string]any{"version": "ver_deleted"}},
		{Actor: "system:retention", Action: "certificate.deleted", ObjectType: "certificate", ObjectID: "crt_deleted", Detail: map[string]any{"name": "old.example.test"}},
		{Actor: "system:retention", Action: "version.deleted", ObjectType: "certificate_version", ObjectID: "ver_deleted"},
		{Actor: "cli:operator", Action: "user.recover", ObjectType: "user", ObjectID: admin.ID, Detail: map[string]any{"username": "admin"}},
	} {
		splitCheck(t, a.Audit.Append(ctx, e))
	}
	splitCheck(t, a.Audit.RaiseAlert(ctx, a.DB.SQL(), "endpoint", "www.example.test:443", "live_stale", "Not checked for two days."))
	splitCheck(t, a.Audit.RaiseAlert(ctx, a.DB.SQL(), "system", "console", ConditionConsoleNames, "One name has no certificate."))
	fillInstallation(t, ctx, a.DB.SQL(), a.Keys)
	return r
}

// deleteCertificateBeforeLedger leaves what the deletion of a certificate left
// before the record of erased keys existed: the version without its key, and
// the audit event as the only reason.
func deleteCertificateBeforeLedger(t *testing.T, a *App) {
	t.Helper()
	ctx := t.Context()
	now := a.Service.Clock.Now().Truncate(time.Second)
	fingerprint := seedVersion(t, a, newTestCA(t, now), []string{store.NewID("gone") + ".example.test"}, now.Add(-time.Hour), now.AddDate(0, 1, 0))
	splitCheck(t, a.DB.Tx(ctx, func(tx *sql.Tx) error {
		var version, certificate, secret string
		if err := tx.QueryRowContext(ctx, `SELECT id,certificate_id,key_secret_id FROM versions WHERE fingerprint=?`, fingerprint).Scan(&version, &certificate, &secret); err != nil {
			return err
		}
		c, err := store.GetCertificate(ctx, tx, certificate)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE certificates SET archived=1,paused=1 WHERE id=?`, certificate); err != nil {
			return err
		}
		if err := store.ReleaseCertificateKeys(ctx, tx, certificate); err != nil {
			return err
		}
		if _, err := store.DeleteCertificate(ctx, tx, certificate, c.Name, "certificate_delete"); err != nil {
			return err
		}
		return errors.Join(store.DeleteSecret(ctx, tx, secret), a.Audit.AppendTx(ctx, tx, audit.Event{Actor: "usr_admin", Action: "certificate.deleted", ObjectType: "certificate", ObjectID: certificate,
			Detail: map[string]any{"name": c.Name, "keys_deleted": 1, "versions": []map[string]any{{"version": version, "fingerprint": fingerprint}}}}))
	}))
}

// eraseKey destroys the key of a superseded version, as a deletion or the
// cleanup does: ledger, history and database in one transaction.
func (r *richInstallation) eraseKey(t *testing.T, a *App) {
	t.Helper()
	ctx := t.Context()
	now := a.Service.Clock.Now().Truncate(time.Second)
	fingerprint := seedVersion(t, a, newTestCA(t, now), []string{store.NewID("old") + ".example.test"}, now.Add(-time.Hour), now.AddDate(0, 1, 0))
	splitCheck(t, a.DB.Tx(ctx, func(tx *sql.Tx) error {
		k := erasure.Key{Fingerprint: fingerprint}
		if err := tx.QueryRowContext(ctx, `SELECT id,key_secret_id FROM versions WHERE fingerprint=?`, fingerprint).Scan(&k.VersionID, &k.SecretID); err != nil {
			return err
		}
		if err := erasure.Record(ctx, tx, a.DB.Path(), a.Keys, a.Audit, []erasure.Key{k}); err != nil {
			return err
		}
		if err := store.ReleaseKey(ctx, tx, k.SecretID); err != nil {
			return err
		}
		if err := store.DeleteSecret(ctx, tx, k.SecretID); err != nil {
			return err
		}
		r.erased = append(r.erased, k)
		return a.Audit.AppendTx(ctx, tx, erasure.ErasedEvent("system:retention", "example", k))
	}))
}

func (r *richInstallation) checkErased(t *testing.T, a *App) {
	t.Helper()
	ctx := t.Context()
	instance, _, err := store.GetInstance(ctx, a.DB.SQL())
	splitCheck(t, err)
	keys, err := erasure.Verify(ctx, a.DB.SQL(), a.DB.Path(), erasure.Owner{Instance: instance, Vault: a.Keys.Vault})
	if err != nil || !slices.Equal(keys, r.erased) {
		t.Errorf("the record of erased keys was not taken over: %v, %d of %d", err, len(keys), len(r.erased))
	}
}

func richAgentCall(t *testing.T, s *httpapi.Server, d *workerdouble.Double, action string, body any, want int) []byte {
	t.Helper()
	raw, err := json.Marshal(body)
	splitCheck(t, err)
	q := httptest.NewRequest("POST", "https://127.0.0.1/worker/v1/"+action, bytes.NewReader(raw))
	q.RemoteAddr = d.Source + ":20101"
	if d.Peer.Leaf != nil {
		q.TLS.PeerCertificates = []*x509.Certificate{d.Peer.Leaf}
	}
	q.Header.Set("Content-Type", "application/json")
	q.Header.Set("Vernimp-Worker-Version", "1")
	w := httptest.NewRecorder()
	s.WorkerHandler().ServeHTTP(w, q)
	if w.Code != want {
		t.Fatalf("agent %s: got %d want %d: %s", action, w.Code, want, w.Body)
	}
	return w.Body.Bytes()
}

func enrolRichAgent(t *testing.T, a *App, acting lifecycle.Acting) *workerdouble.Double {
	t.Helper()
	ctx := t.Context()
	d, err := workerdouble.New("", "agent.example.test", a.CA.Certificate(), a.Service.Clock.Now)
	splitCheck(t, err)
	d.Source = "10.31.0.5"
	code, _, err := acting.CreateWorkerEnrolment(ctx, lifecycle.WorkerEnrolmentInput{Hostname: d.Name, Address: d.Source, Environment: store.EnvLab})
	splitCheck(t, err)
	defer code.Zero()
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, d.Key)
	splitCheck(t, err)
	var enrolled struct{ ID string }
	splitCheck(t, json.Unmarshal(richAgentCall(t, a.API, d, "enrol", map[string]any{"hostname": d.Name, "receipt": d.Receipt, "csr": csr, "code": string(code.Reveal())}, 202), &enrolled))
	d.ID = enrolled.ID
	_, err = acting.ConfirmWorkerHost(ctx, d.ID, d.Fingerprint())
	splitCheck(t, err)
	var claimed struct{ Certificate []byte }
	splitCheck(t, json.Unmarshal(richAgentCall(t, a.API, d, "claim", map[string]string{"receipt": d.Receipt}, 200), &claimed))
	d.Peer.Leaf, err = x509.ParseCertificate(claimed.Certificate)
	splitCheck(t, err)
	richAgentCall(t, a.API, d, "poll", map[string]string{"agent_version": "1.2.2"}, 204)
	return d
}

// tenantRows is every row of the tables that the default tenant keeps, as text.
func tenantRows(t *testing.T, ctx context.Context, q store.Querier) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, name := range tableNames(t, ctx, q) {
		plan, ok := store.SplitTablePlan(name)
		if !ok {
			t.Fatalf("table %s is not classified", name)
		}
		if name == "split_attempts" || !slices.Contains([]store.SplitDisposition{store.SplitKeepTenant, store.SplitAlerts, store.SplitNotifications, store.SplitHeartbeat,
			store.SplitMetrics, store.SplitSetup, store.SplitAccessPolicy, store.SplitReleaseHalts, store.SplitApprovals}, plan) {
			continue
		}
		out[name] = textRows(t, ctx, q, `SELECT * FROM main."`+name+`"`)
	}
	return out
}

func textRows(t *testing.T, ctx context.Context, q store.Querier, query string, args ...any) []string {
	t.Helper()
	rows, err := q.QueryContext(ctx, query, args...)
	splitCheck(t, err)
	defer rows.Close()
	columns, err := rows.Columns()
	splitCheck(t, err)
	var out []string
	for rows.Next() {
		values, scan := make([]any, len(columns)), make([]any, len(columns))
		for i := range values {
			scan[i] = &values[i]
		}
		splitCheck(t, rows.Scan(scan...))
		var b strings.Builder
		for i, column := range columns {
			fmt.Fprintf(&b, "%s=%T:%v|", column, values[i], values[i])
		}
		out = append(out, b.String())
	}
	splitCheck(t, rows.Err())
	slices.Sort(out)
	return out
}

const auditTrail = `SELECT * FROM main.audit_log WHERE seq<=?`

// capture reads what the conversion must not change, from the stopped source.
func (r *richInstallation) capture(t *testing.T, path string) {
	t.Helper()
	ctx := t.Context()
	db, err := store.OpenReadOnly(ctx, path)
	splitCheck(t, err)
	defer func() { splitCheck(t, db.Close()) }()
	r.head, err = audit.New(db, nil).Head(ctx)
	splitCheck(t, err)
	r.ledger, err = os.ReadFile(path + erasure.Suffix)
	splitCheck(t, err)
	r.rows, r.auditTrail = tenantRows(t, ctx, db.SQL()), textRows(t, ctx, db.SQL(), auditTrail, r.head.Seq)
	if len(r.auditTrail) != r.head.Rows {
		t.Fatal("source history is incomplete")
	}
	for name, rows := range r.rows {
		if len(rows) == 0 {
			t.Errorf("the fixture has no row in %s", name)
		}
	}
	for _, id := range []string{"ended-poll", "ended-poll-2", "ended-inspect", "ended-deploy", "ended-plan"} {
		var state string
		splitCheck(t, db.SQL().QueryRowContext(ctx, `SELECT state FROM jobs WHERE id=?`, id).Scan(&state))
		r.undecided[id] = state
	}
}

// checkConverted compares the converted but not yet started tenant row by row.
func (r *richInstallation) checkConverted(t *testing.T, path string) {
	t.Helper()
	ctx := t.Context()
	db, err := store.OpenReadOnly(ctx, path)
	splitCheck(t, err)
	defer func() { splitCheck(t, db.Close()) }()
	for name, rows := range tenantRows(t, ctx, db.SQL()) {
		if name == "approvals" {
			// The approval of the conversion itself is added to those there were.
			for _, before := range r.rows[name] {
				if !slices.Contains(rows, before) {
					t.Errorf("an approval was lost or changed")
				}
			}
			continue
		}
		if !slices.Equal(rows, r.rows[name]) {
			t.Errorf("%s changed:\n%s\n%s", name, r.rows[name], rows)
		}
	}
	if !slices.Equal(textRows(t, ctx, db.SQL(), auditTrail, r.head.Seq), r.auditTrail) {
		t.Error("the audit history was lost, changed or reordered")
	}
	if ledger, err := os.ReadFile(path + erasure.Suffix); err != nil || !bytes.Equal(ledger, r.ledger) {
		t.Error("the conversion wrote to the record of erased keys")
	}
	journal := audit.New(db, nil)
	splitCheck(t, journal.CheckAnchor(ctx, r.head.Seq, r.head.Hash))
	if _, err := journal.Verify(ctx); err != nil {
		t.Errorf("the carried history does not verify: %v", err)
	}
}

// checkRunning uses the tenant as its people, agents and clients would.
func (r *richInstallation) checkRunning(t *testing.T, live *App) {
	t.Helper()
	ctx := t.Context()
	cell := live.consoleCell()
	if cell == nil || cell == live {
		t.Fatal("no default tenant")
	}
	splitCheck(t, live.reloadManaged(ctx, cell))
	if c := live.managedFor(richConsole); c == nil || pki.Fingerprint(c.Leaf) != r.console {
		t.Error("the console lost its certificate")
	}
	if at := slices.IndexFunc(live.ConsoleNames(ctx), func(n httpapi.ConsoleName) bool {
		return n.Name == richConsole && n.Certificate == httpapi.NameManaged && n.Fingerprint == r.console
	}); at < 0 {
		t.Error("the console certificate is not reported")
	}
	if got, _, err := cell.Deployer.Local.(consoleHost).Selected(ctx, richConsole); err != nil || got != r.console {
		t.Error("a delivery cannot read the console's selection")
	}
	open, err := store.ListAlertsByState(ctx, cell.DB.SQL(), "open")
	splitCheck(t, err)
	if !slices.ContainsFunc(open, func(a store.Alert) bool { return a.Condition == "live_stale" }) ||
		slices.ContainsFunc(open, func(a store.Alert) bool { return a.ObjectID == "console" }) {
		t.Error("alerts were not carried, or the tenant keeps one of the platform")
	}

	richAgentCall(t, live.API, r.agent, "poll", map[string]string{"agent_version": "1.2.2"}, 204)

	allowed := func(environment, address string) bool {
		return cell.Service.Environments.DevicePolicy(environment, false).Check(address, netip.MustParseAddr(address)) == nil
	}
	for _, address := range []string{r.device, r.network} {
		if address != "" && (!allowed(store.EnvProduction, address) || allowed(store.EnvLab, address) || allowed(store.EnvStaging, address)) {
			t.Errorf("saved device address %s does not work in its environment", address)
		}
	}
	if r.network != "" && (!allowed(store.EnvProduction, "10.43.0.39") || allowed(store.EnvProduction, "10.43.0.40")) {
		t.Error("a saved range changed its bounds")
	}
	if !allowed(store.EnvStaging, "10.41.0.8") || allowed(store.EnvLab, "fd12:3456::9") || allowed(store.EnvProduction, "10.44.0.1") {
		t.Error("device addresses changed their meaning")
	}

	// The tenant goes on with the same record, before and after a restart.
	r.checkErased(t, cell)
	r.eraseKey(t, cell)
	r.checkErased(t, cell)

	key, err := cell.Keys.Get(ctx, cell.DB.SQL(), r.key(t, cell), r.order, keystore.PurposeCertificateKey)
	splitCheck(t, err)
	key.Zero()

	splitCheck(t, cell.Engine.RunDue(ctx))
	cell.Engine.Wait()
	for id, state := range r.undecided {
		job, err := cell.Engine.Job(ctx, id)
		splitCheck(t, err)
		if job.State != state {
			t.Errorf("%s became %s", id, job.State)
		}
	}
	steps, err := cell.Engine.Steps(ctx, "ended-deploy")
	splitCheck(t, err)
	if len(steps) != 1 || steps[0].State != engine.StepUnknown {
		t.Error("the undecided write is no longer visible")
	}
	var kept bool
	splitCheck(t, cell.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_operations WHERE id='undecided' AND state='unknown')
		AND EXISTS(SELECT 1 FROM service_apply_journal WHERE intent_id='undecided' AND state='intended')`).Scan(&kept))
	if !kept {
		t.Error("an undecided record was settled")
	}
}

func (r *richInstallation) key(t *testing.T, cell *App) string {
	t.Helper()
	var id string
	splitCheck(t, cell.DB.SQL().QueryRowContext(t.Context(), `SELECT key_secret_id FROM acme_orders WHERE id=?`, r.order).Scan(&id))
	return id
}

// The installation shapes that VERNIMP leaves behind after months of use. Both
// convert, stop, start again and keep working, whatever people sign in with.
func TestConvertUsedInstallation(t *testing.T) {
	for name, shape := range map[string]conversionShape{
		// Sign-in moved from OpenID Connect to SAML; the certificate stayed.
		"previous sign-in certificate": {protocol: store.SignInProtocolSAML, rich: true, previousCertificate: true, ldap: true},
		"managed console certificate":  {protocol: store.SignInProtocolSAML, rich: true, directory: true},
		"OpenID Connect":               {protocol: store.SignInProtocolOIDC, rich: true},
		"OpenID Connect switched off":  {protocol: store.SignInProtocolOIDC, rich: true, switchedOff: true},
		"SAML switched off":            {protocol: store.SignInProtocolSAML, rich: true, switchedOff: true, ldap: true},
		"local after LDAP":             {rich: true, ldap: true},
		"database above 64 MiB":        {rich: true, large: true},
	} {
		t.Run(name, func(t *testing.T) { t.Parallel(); convertInstallation(t, shape) })
	}
}

// leavePreviousCertificate stores what a change from OpenID Connect to SAML
// used to leave behind in the sign-in settings.
func leavePreviousCertificate(t *testing.T, a *App) {
	t.Helper()
	ctx := t.Context()
	leaf, key := syntheticACMEIssuer(t, nil, nil, "Sample sign-in", a.Service.Clock.Now().Truncate(time.Second))
	raw, err := pki.MarshalPKCS8(key)
	splitCheck(t, err)
	defer raw.Zero()
	id, err := a.Platform.Keys.Put(ctx, a.DB.SQL(), "sign-in", "sign_in_certificate", raw)
	splitCheck(t, err)
	_, err = a.DB.SQL().ExecContext(ctx, `UPDATE sign_in_settings SET secret_id=?,certificate_pem=?`, id, string(pki.EncodeCertificatesPEM(leaf)))
	splitCheck(t, err)
}
