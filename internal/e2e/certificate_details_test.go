package e2e_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

// Certificate details travel only on an explicit host inspection: the poll
// response that leases it names certificate-details in
// Vernimp-Worker-Features, an agent that understands it adds display text to
// that one report, and the console shows it with the host's observations.

// seedNamed installs a second leaf, generated now, with more DNS names than
// a report may list.
func seedNamed(t *testing.T, w *workerDelivery) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Details Leaf"},
		DNSNames:  []string{"a.details.lab.test", "b.details.lab.test", "c.details.lab.test", "d.details.lab.test", "e.details.lab.test"},
		NotBefore: w.clk.Now().Add(-time.Hour), NotAfter: w.clk.Now().Add(30 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	w.worker.Seed(adapters.Binding{Kind: "rdgw", Params: map[string]string{"instance": "details"}},
		tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf})
}

// inspect runs one explicit inspection and returns the host as the console
// shows it.
func inspect(t *testing.T, w *workerDelivery) map[string]any {
	t.Helper()
	job := w.user("operator").must(202, "POST", "/api/v1/hosts/"+w.worker.ID+"/inspect", nil)["jobId"].(string)
	w.run(func() bool {
		j, err := w.app.Engine.Job(w.ctx, job)
		backupOK(t, err)
		return j.State == engine.JobSucceeded
	})
	return hostView(t, w.world, w.worker.ID)
}

func inventoryCertificates(t *testing.T, host map[string]any) []map[string]any {
	t.Helper()
	obs, _ := host["observations"].(map[string]any)
	inv, _ := obs["inventory"].(map[string]any)
	result, _ := inv["result"].(map[string]any)
	if result == nil {
		t.Fatalf("no inventory observation: %v", host)
	}
	return objects(result["certificates"])
}

// wantOffers checks that only the explicit inspection's inventory lease was
// offered certificate details.
func wantOffers(t *testing.T, w *workerDelivery, from int) {
	t.Helper()
	inspections := 0
	for _, o := range w.worker.Offers[from:] {
		offered := strings.Contains(o.Features, workerchan.CertificateDetailsFeature)
		if !strings.HasPrefix(o.Features, workerchan.WorkerFeatures) {
			t.Fatalf("%s lease features %q do not start with the common list", o.Kind, o.Features)
		}
		inspection := o.Kind == workerchan.Inventory && !o.Targeted
		if offered != inspection {
			t.Fatalf("%s lease (targeted=%v) offered certificate details=%v", o.Kind, o.Targeted, offered)
		}
		if inspection {
			inspections++
		}
	}
	if inspections == 0 {
		t.Fatal("no inspection inventory lease was offered")
	}
}

func TestCertificateDetailsFromHeaderToConsole(t *testing.T) {
	for name, binding := range map[string]adapters.Binding{
		"windows": {Kind: "rdgw", Params: map[string]string{}},
		"linux":   {Kind: linuxbinding.Nginx, Params: map[string]string{"unit": "nginx.service", "combined_path": "/etc/web-tls/server.pem"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := workerInspectSetup(t, false, binding)
			seedNamed(t, w)
			w.worker.CertificateDetails = true
			before := len(w.worker.Offers)
			host := inspect(t, w)
			wantOffers(t, w, before)

			certs := inventoryCertificates(t, host)
			if len(certs) != 2 {
				t.Fatalf("inventory certificates: %v", certs)
			}
			var named map[string]any
			for _, c := range certs {
				d, ok := c["details"].(map[string]any)
				if !ok {
					t.Fatalf("a certificate without details from an opted-in agent: %v", c)
				}
				if names, _ := d["dns_names"].([]any); len(names) > 0 {
					named = d
				}
				for k := range d {
					switch k {
					case "name", "issuer", "dns_names", "more_dns_names":
					default:
						t.Fatalf("unexpected detail %q", k)
					}
				}
			}
			if named == nil || len(named["dns_names"].([]any)) != workerchan.MaxDetailDNSNames || named["more_dns_names"] != true ||
				named["name"] != "Details Leaf" || named["issuer"] != "Details Leaf" {
				t.Fatalf("details of the named leaf: %v", named)
			}
			// A reader sees the same observation; an anonymous caller none.
			viewer := w.user("viewer")
			seen := inventoryCertificates(t, viewer.must(200, "GET", "/api/v1/hosts/"+w.worker.ID, nil))
			if len(seen) != 2 || seen[0]["details"] == nil {
				t.Fatalf("viewer observation: %v", seen)
			}
			w.newClient().must(401, "GET", "/api/v1/hosts/"+w.worker.ID, nil)
			// Display text is not copied into the audit log.
			if w.count(`SELECT COUNT(*) FROM audit_log WHERE detail LIKE '%details.lab.test%' OR detail LIKE '%dns_names%'`) != 0 {
				t.Fatal("certificate details reached the audit log")
			}
		})
	}
}

// An older agent ignores the feature: the report keeps its shape, the
// console shows it without details, and nothing else changes.
func TestCertificateDetailsOldAgentReport(t *testing.T) {
	w := workerInspectSetup(t, false, adapters.Binding{Kind: "rdgw", Params: map[string]string{}})
	seedNamed(t, w)
	before := len(w.worker.Offers)
	host := inspect(t, w)
	wantOffers(t, w, before)
	certs := inventoryCertificates(t, host)
	if len(certs) != 2 {
		t.Fatalf("inventory certificates: %v", certs)
	}
	for _, c := range certs {
		if _, present := c["details"]; present {
			t.Fatalf("details without an opted-in agent: %v", c)
		}
	}
}

// A delivery's read-back inventory is targeted: it is never offered the
// feature, and a report that carries details anyway is refused and stored
// nowhere.
func TestCertificateDetailsNeverOnDelivery(t *testing.T) {
	w := workerSetup(t, false)
	w.worker.CertificateDetails = true
	w.worker.Faults.DropLease = workerchan.Inventory
	before := len(w.worker.Offers)
	w.issue()
	w.run(func() bool { return w.worker.Last.Operation.Kind == workerchan.Inventory })
	l := w.worker.Last
	if l.Offered(workerchan.CertificateDetailsFeature) || (l.Operation.Fingerprint == "" && len(l.Operation.Bindings) == 0) {
		t.Fatalf("delivery read-back lease offered details: features %q", l.Features)
	}
	for _, o := range w.worker.Offers[before:] {
		if strings.Contains(o.Features, workerchan.CertificateDetailsFeature) {
			t.Fatalf("%s delivery lease offered certificate details", o.Kind)
		}
	}
	w.worker.Faults.UnofferedDetails = true
	result, err := w.worker.Apply(w.ctx, l)
	backupOK(t, err)
	raw, _ := json.Marshal(result)
	if !strings.Contains(string(raw), `"details"`) {
		t.Fatal("the double did not add details to the read-back report")
	}
	status, err := w.worker.Report(w.ctx, l, result, "ok")
	wantWorkerStatus(t, 400, status, err)
	if w.count(`SELECT COUNT(*) FROM worker_observations WHERE result LIKE '%"details"%'`) != 0 {
		t.Fatal("refused details were stored")
	}
}
