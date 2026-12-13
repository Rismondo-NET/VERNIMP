package e2e_test

import (
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/entra"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/graphdouble"
)

func init() {
	openapi3filter.RegisterBodyDecoder("application/pkix-cert", func(body io.Reader, _ http.Header, _ *openapi3.SchemaRef, _ openapi3filter.EncodingFn) (any, error) {
		data, err := io.ReadAll(body)
		if err != nil {
			return nil, err
		}
		_, err = x509.ParseCertificate(data)
		return string(data), err
	})
}

func configureEntra(w *world, c *client, o graphdouble.Options) (*graphdouble.Double, string) {
	w.t.Helper()
	d := graphdouble.Start(w.t, w.clk, o)
	a := entra.New()
	registry := adapters.NewRegistry(fortios.New(), a)
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
	w.app.Deployer.FixedTests = &deploy.FixedTestNetwork{Origins: d.Origins, Endpoints: d.Endpoints, Roots: d.Roots}
	input := map[string]any{"name": "Application Proxy double", "adapter": a.Manifest().Type, "config": map[string]string{"tenant_id": d.Tenant, "client_id": d.Client}}
	conn := id(w, c.must(201, "POST", "/api/v1/connection-profiles", input))
	path := "/api/v1/connection-profiles/" + conn + "/credential-certificate"
	d.Register(downloadConnectionCertificate(w, c, path))
	found := false
	for _, p := range objects(c.must(200, "GET", "/api/v1/connection-profiles", nil)["connectionProfiles"]) {
		if p["id"] != conn {
			continue
		}
		found = true
		w.expect(p, "environment", "production")
		if p["credentialCertificateNotAfter"] == nil || p["host"] != "" {
			w.t.Fatal("connection list did not expose expiry or exposed an internal address")
		}
	}
	if !found {
		w.t.Fatal("fixed connection not listed")
	}
	return d, conn
}

func downloadConnectionCertificate(w *world, c *client, path string) *x509.Certificate {
	w.t.Helper()
	c.must(200, "GET", path, nil)
	res, err := c.http.Get(w.srv.URL + path)
	if err != nil {
		w.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		w.t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil || res.StatusCode != 200 || !strings.Contains(res.Header.Get("Content-Disposition"), ".cer") {
		w.t.Fatal("public credential was not a DER certificate download")
	}
	return cert
}

func exerciseEntraRoutes(w *world, c *client) {
	d, conn := configureEntra(w, c, graphdouble.Options{})
	out := c.must(200, "POST", "/api/v1/connection-profiles/"+conn+"/inventory", nil)
	rows := objects(out["inventory"].(map[string]any)["places"])
	if len(rows) != 3 || rows[0]["managed"] != true || rows[1]["managed"] != false || rows[1]["cause"].(map[string]any)["code"] != "application_not_managed" {
		w.t.Fatalf("inventory did not retain both owned and unowned applications: %v", rows)
	}
	if _, _, tokens, pages := d.Counts(); tokens != 1 || pages != 2 {
		w.t.Fatalf("inventory requested %d tokens, %d pages", tokens, pages)
	}
	c.must(200, "GET", "/api/v1/adapters", nil)
	base := "/api/v1/connection-profiles/" + conn
	path := base + "/credential-certificate"
	c.must(204, "POST", base+"/test-connection", nil)
	c.must(204, "POST", path+"/prepare", nil)
	c.must(204, "DELETE", path+"/prepared", nil)
	c.must(204, "POST", path+"/prepare", nil)
	d.Register(downloadConnectionCertificate(w, c, path+"/prepared"))
	w.singleUse(c, "credential_replace", [2]string{"connection_profile", conn})
	c.must(204, "POST", path+"/activate", nil)
}

func TestEntraDelivery(t *testing.T) {
	for _, tt := range []struct {
		name                   string
		options                graphdouble.Options
		app, attempts, uploads int
		stage, code            string
	}{
		{name: "verified", options: graphdouble.Options{Delay: 45 * time.Second}, attempts: 1, uploads: 1, stage: "verified"},
		{name: "lost answer", options: graphdouble.Options{LostAnswer: true, Delay: 45 * time.Second, Shared: true}, attempts: 1, uploads: 1, stage: "verified"},
		{name: "propagates too slowly", options: graphdouble.Options{Delay: time.Hour}, attempts: 1, uploads: 1, stage: "bound", code: "verification_propagation_pending"},
		{name: "fields refused", options: graphdouble.Options{DenyPatch: true}, attempts: 1, stage: "issued", code: "application_certificate_permission_denied"},
		{name: "unowned", app: 1, stage: "issued", code: "application_not_managed"},
		{name: "missing beta metadata", options: graphdouble.Options{Shape: "missing"}, stage: "issued", code: "application_api_shape_changed"},
		{name: "renamed beta metadata", options: graphdouble.Options{Shape: "renamed"}, stage: "issued", code: "application_api_shape_changed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{loopback: true})
			w.configure(options{noBinding: true})
			w.issue()
			w.drive()
			old, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
			if err != nil {
				t.Fatal(err)
			}
			c := w.admin()
			d, conn := configureEntra(w, c, tt.options)
			if tt.stage == "bound" {
				w.setPolicy(true)
			}
			consumer := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "Application Proxy consumer", "adapter": entra.New().Manifest().Type, "connectionProfileId": conn}))
			params := map[string]string{entra.ParamApplication: d.Apps[tt.app].ID}
			pair := map[string]any{"certificateId": w.certID, "kind": entra.Kind, "params": params}
			pairPath := "/api/v1/consumers/" + consumer + "/bindings"
			w.refusedFor(c, "POST", pairPath, pair, "pair")
			w.approvePair(c, w.certID, consumer, entra.Kind, params)
			w.bindingID = id(w, c.must(201, "POST", pairPath, pair))
			path := "/api/v1/consumers/" + consumer + "/redeploy"
			input := map[string]any{"bindingId": w.bindingID, "versionNumber": 1}
			w.refusedFor(c, "POST", path, input, "deliver")
			if a, _, tokens, _ := d.Counts(); a != 0 || tokens != 0 {
				t.Fatal("target contacted before production approval")
			}
			w.standing(c, 60, "deliver", "retry", "rollback_compensating")
			c.must(202, "POST", path, input)
			driveEntraJobs(w)
			dep := w.deploymentFor(consumer)
			if dep.VersionID != old.ID || dep.Stage != tt.stage || dep.FailureCode != tt.code || dep.RollbackJobID != "" {
				t.Fatalf("unexpected outcome %s/%s (%s); rollback=%q\n%s", dep.Stage, dep.State, dep.FailureCode, dep.RollbackJobID, w.jobs())
			}
			if at, n, _, _ := d.Counts(); at != tt.attempts || n != tt.uploads {
				t.Fatalf("PATCH attempts %d, applied %d; want %d and %d", at, n, tt.attempts, tt.uploads)
			}
			versions, err := store.ListVersions(w.ctx, w.app.DB.SQL(), w.certID)
			if err != nil || len(versions) != 1 {
				t.Fatalf("a delivery changed the issued versions: %d (%v)", len(versions), err)
			}
			if tt.uploads != 0 {
				if !dep.Staged.IsZero() || !dep.Imported.IsZero() || dep.Bound.IsZero() {
					t.Fatal("the upload was presented as separate import or stage")
				}
				obs, err := store.ListObservations(w.ctx, w.app.DB.SQL(), dep.ID)
				if err != nil || len(obs) < 2 || obs[0].FingerprintMatch || obs[len(obs)-1].FingerprintMatch != (tt.stage == "verified") || obs[0].SNI != d.Apps[tt.app].Host {
					t.Fatalf("missing independent propagation observations: %#v, %v", obs, err)
				}
				rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
				if err != nil {
					t.Fatal(err)
				}
				data, err := json.Marshal(rows)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(data), "binding_read_back") || !strings.Contains(string(data), "SHA-1") || !strings.Contains(string(data), d.Apps[2].ID) {
					t.Fatal("missing read-back or sibling evidence")
				}
				if tt.options.Shared != (d.Thumbprint(d.Apps[0].ID) == d.Thumbprint(d.Apps[2].ID)) {
					t.Fatal("the double did not model the chosen shared behavior")
				}
			}
			if tt.stage == "verified" {
				// Application Proxy obtains the listener from the target.
				// The operator's empty endpoint list is not configuration drift.
				found := false
				for _, item := range objects(w.get(retentionPath)["items"]) {
					if item["consumerId"] == consumer {
						w.expect(item, "state", "current")
						found = true
					}
				}
				if !found {
					t.Fatal("missing verified application in retention")
				}
			}
			if tt.name == "lost answer" {
				scanEntraSecrets(w, d, conn, dep.ID)
			}
		})
	}
}

// Run only submitted jobs; the scheduler's automatic delivery is a separate operation.
func driveEntraJobs(w *world) {
	w.t.Helper()
	for range 200 {
		if err := w.app.Engine.RunDue(w.ctx); err != nil {
			w.t.Fatal(err)
		}
		next, ok, err := w.app.Engine.NextDue(w.ctx)
		if err != nil {
			w.t.Fatal(err)
		}
		if !ok {
			return
		}
		if !next.After(w.clk.Now()) {
			w.t.Fatalf("job did not make progress: %s", w.jobs())
		}
		w.clk.Set(next)
	}
	w.t.Fatalf("jobs did not settle: %s", w.jobs())
}

func (w *world) deploymentFor(consumer string) store.Deployment {
	w.t.Helper()
	all, err := store.ListDeployments(w.ctx, w.app.DB.SQL(), consumer)
	if err != nil || len(all) == 0 {
		w.t.Fatalf("no deployment for consumer: %v", err)
	}
	return all[0]
}

func scanEntraSecrets(w *world, d *graphdouble.Double, conn, dep string) {
	w.t.Helper()
	c := w.admin()
	c.must(200, "GET", "/api/v1/deployments/"+dep, nil)
	c.must(200, "GET", "/api/v1/audit", nil)
	c.must(200, "GET", "/api/v1/alerts", nil)
	p, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), conn)
	if err != nil {
		w.t.Fatal(err)
	}
	sec, err := w.app.Keys.Get(w.ctx, w.app.DB.SQL(), p.AuthSecretID, p.ID, adapters.CertificateAssertion)
	if err != nil {
		w.t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(sec.Reveal())), "\n")
	if len(lines) < 3 || len(d.Canaries()) < 4 {
		w.t.Fatal("missing generated canaries")
	}
	canaries := append(d.Canaries(), lines[1], "PRIVATE KEY")
	rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
	if err != nil {
		w.t.Fatal(err)
	}
	a, err := json.Marshal(rows)
	if err != nil {
		w.t.Fatal(err)
	}
	places := map[string][]byte{"API": []byte(w.answers.String()), "logs": []byte(w.logs.String()), "audit": a}
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(w.cfg.Database + suffix)
		if err != nil {
			w.t.Fatal(err)
		}
		places["database"+suffix] = data
	}
	for where, data := range places {
		if graphdouble.ContainsCanary(data, canaries) {
			w.t.Errorf("a generated credential escaped into %s", where)
		}
	}
}
