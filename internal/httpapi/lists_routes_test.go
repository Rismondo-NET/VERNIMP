package httpapi

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func selfSignedPEM(t *testing.T) string {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic"}, NotBefore: at, NotAfter: at.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return string(pki.EncodeCertificatesPEM(leaf))
}

// The lists of discovery, notifications and ACME enrollment answer a search
// over all their rows, refuse what they cannot answer, stay in their tenant and
// keep the answer of callers that ask for nothing.
func TestSearchedListRoutes(t *testing.T) {
	t.Parallel()
	leaf := selfSignedPEM(t)
	server := func(name string) *Server {
		s := listServer(t, 1)
		// Discovery reads the certificates VERNIMP holds.
		run(t, s, `UPDATE versions SET leaf_pem=?,chain_pem=''`, leaf)
		notifications, err := notify.New(s.Service.DB, s.Service.Clock, s.Audit, nil, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		s.Service.Notifications = notifications
		s.Service.Discovery = &discovery.Service{DB: s.Service.DB, Clock: s.Service.Clock}
		s.Service.Enrollment = acmeserver.New(&issuingca.Authority{DB: s.Service.DB, Clock: s.Service.Clock}, s.Service.Engine, acmeserver.Options{})
		run(t, s, `INSERT INTO discovery_sightings(id,source_id,place,host,port,protocol,fingerprint,spki_fingerprint,facts,chain_pem,first_seen_ms,last_seen_ms)
			VALUES('seen','network_scan','tls://'||?1,?1,443,'tls','f','s',json_object('names',json_array(?1),'serial','01','notBefore','2026-01-01T00:00:00Z','notAfter','2027-01-01T00:00:00Z'),'',1,1)`, name)
		run(t, s, `INSERT INTO notification_channels(id,name,kind,settings) VALUES('ch',?,'syslog','{}')`, name)
		run(t, s, `INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,updated_ms) VALUES('message','ch',?,'test','e','{}','','sent',1,1)`, name)
		run(t, s, `INSERT INTO issuing_ca_profiles(ca_profile_id,policy) VALUES('ca','{}')`)
		run(t, s, `INSERT INTO acmes_profiles(id,name,ca_id,environment,policy,created_by) VALUES('p','Servers','ca','lab','{}','')`)
		run(t, s, `INSERT INTO secrets(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms) VALUES('key','e','test',1,x'00',x'00',0)`)
		run(t, s, `INSERT INTO acmes_eab(id,profile_id,secret_id,label,created_ms) VALUES('e','p','key','',0)`)
		run(t, s, `INSERT INTO acmes_accounts(id,profile_id,eab_id,jwk,thumbprint,contacts,status,created_ms)
			VALUES('account','p','e',CAST('{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}' AS BLOB),'t',json_array('mailto:admin@'||?),'valid',1)`, name)
		run(t, s, `INSERT INTO acmes_orders(id,profile_id,account_id,identifiers,created_ms,expires_ms) VALUES('order','p','account',json_array(json_object('type','dns','value',?)),1,1)`, name)
		return s
	}
	one, two := server("one.example.test"), server("two.example.test")
	for _, list := range []struct {
		name, order string
		handle      func(*Server) func(*call) (int, any, error)
	}{
		{"discovery", "-expires", func(s *Server) func(*call) (int, any, error) { return s.discoverySightings }},
		{"messages", "-state", func(s *Server) func(*call) (int, any, error) { return s.notificationOutbox }},
		{"accounts", "contact", func(s *Server) func(*call) (int, any, error) { return s.acmeAccounts }},
		{"orders", "identifiers", func(s *Server) func(*call) (int, any, error) { return s.acmeOrders }},
	} {
		ask := func(s *Server, role authz.Role, query string) (int, map[string]any) {
			t.Helper()
			r := httptest.NewRequestWithContext(t.Context(), "GET", "/list?"+query, nil)
			r.SetPathValue("id", "p")
			code, body, err := list.handle(s)(&call{r: r, user: store.User{ID: "u", Role: string(role)}})
			if err != nil {
				if errors.Is(err, errBadRequest) {
					return http.StatusBadRequest, nil
				}
				t.Fatalf("%s?%s: %v", list.name, query, err)
			}
			return code, body.(map[string]any)
		}
		for query, want := range map[string]int{
			"q=one.example&sort=" + list.order:          1,
			"q=two.example":                             0,
			"q=" + url.QueryEscape(`' OR 1=1 --`):       0,
			"q=" + url.QueryEscape(`one%' OR '1'='1`):   0,
			"sort=" + list.order + "&limit=1&q=EXAMPLE": 1,
		} {
			code, body := ask(one, authz.Admin, query)
			if code != http.StatusOK || body["total"] != want || body["all"] != 1 {
				t.Errorf("%s?%s: %d, %v", list.name, query, code, body)
			}
		}
		if _, body := ask(two, authz.Admin, "q=one.example"); body["total"] != 0 {
			t.Errorf("%s: the other tenant answers %v", list.name, body)
		}
		for _, query := range []string{"sort=facts", "sort=" + url.QueryEscape("created;DROP TABLE jobs"), "q=x&after=x", "q=" + url.QueryEscape("\xff")} {
			if code, body := ask(one, authz.Admin, query); code != http.StatusBadRequest {
				t.Errorf("%s?%s: %d, %v", list.name, query, code, body)
			}
		}
		if code, body := ask(one, authz.Admin, ""); code != http.StatusOK || body["total"] != nil {
			t.Errorf("%s without a question: %d, %v", list.name, code, body)
		}
		if list.name == "accounts" {
			if _, body := ask(one, authz.Viewer, "q=admin"); body["total"] != 0 {
				t.Errorf("a viewer found an account by its contact: %v", body)
			}
		}
	}
}
