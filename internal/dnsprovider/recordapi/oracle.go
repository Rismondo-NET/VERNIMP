package recordapi

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Oracle adds and removes single records of a set with PATCH operations.
//
// https://docs.oracle.com/iaas/api/#/en/dns/20180115/RRSet/PatchRRSet
// https://docs.oracle.com/en-us/iaas/Content/API/Concepts/signingrequests.htm
func Oracle() dnsprovider.Definition { return oracle().definition() }

var oracleRegion = regexp.MustCompile(`^[a-z]{2}(-[a-z]+){1,3}-[0-9]$`)

func oracle() service {
	return service{
		id: "oracle-cloud-dns", name: "Oracle Cloud DNS", hosts: []string{"dns.*.oci.oraclecloud.com"},
		fields: []dnsprovider.Field{
			{Name: "region", Description: "Region", Required: true, Placeholder: "eu-frankfurt-1", Hint: "The region identifier. Government and sovereign clouds are not supported."},
			{Name: "tenancy", Description: "Tenancy OCID", Required: true},
			{Name: "user", Description: "User OCID", Required: true},
			{Name: "fingerprint", Description: "API key fingerprint", Required: true},
			{Name: "private_key", Description: "API private key (PEM)", Secret: true, Required: true, Multiline: true,
				Hint: "Use a user for VERNIMP only, whose group may read dns-zones and use dns-records in the compartment of the validation zone. Keys with a passphrase are not accepted."},
		},
		help: "VERNIMP adds and removes single values in the TXT record set of the challenge name.",
		connect: func(s *session) (zoneAPI, error) {
			region := s.cred["region"]
			if !oracleRegion.MatchString(region) {
				return nil, errors.New("Enter the region identifier, for example eu-frankfurt-1")
			}
			id := s.cred["tenancy"] + "/" + s.cred["user"] + "/" + s.cred["fingerprint"]
			if strings.ContainsAny(id, `"\,`) {
				return nil, errors.New("Enter the OCIDs and the fingerprint as Oracle shows them")
			}
			private, err := pki.ParsePKCS8(vault.SecretString(s.cred["private_key"]))
			key, ok := private.(*rsa.PrivateKey)
			if err != nil || !ok {
				return nil, errors.New("Enter the private key as downloaded from Oracle, from BEGIN PRIVATE KEY to END PRIVATE KEY")
			}
			c := s.open(strings.Replace(s.service.hosts[0], "*", region, 1), "/20180115")
			c.authorize = func(_ context.Context, req *http.Request, body []byte) error {
				names := []string{"date", "(request-target)", "host"}
				text := map[string]string{"date": c.now().UTC().Format(http.TimeFormat), "host": req.URL.Host,
					"(request-target)": strings.ToLower(req.Method) + " " + req.URL.RequestURI()}
				if len(body) != 0 {
					names = append(names, "content-length", "content-type", "x-content-sha256")
					sum := sha256.Sum256(body)
					text["content-length"] = strconv.Itoa(len(body))
					text["content-type"] = req.Header.Get("Content-Type")
					text["x-content-sha256"] = base64.StdEncoding.EncodeToString(sum[:])
					req.Header.Set("X-Content-Sha256", text["x-content-sha256"])
				}
				req.Header.Set("Date", text["date"])
				lines := make([]string, len(names))
				for i, name := range names {
					lines[i] = name + ": " + text[name]
				}
				sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
				signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
				if err != nil {
					return c.fail(remote.Terminal, cause.DNSProviderAuth, "the private key cannot sign a request")
				}
				req.Header.Set("Authorization", `Signature version="1",keyId="`+id+`",algorithm="rsa-sha256",headers="`+strings.Join(names, " ")+
					`",signature="`+base64.StdEncoding.EncodeToString(signature)+`"`)
				return nil
			}
			return &oracleAPI{c}, nil
		},
	}
}

type oracleAPI struct{ *conn }

type oracleRecord struct {
	Domain    string `json:"domain"`
	Type      string `json:"rtype"`
	Data      string `json:"rdata"`
	TTL       int    `json:"ttl,omitempty"`
	Operation string `json:"operation,omitempty"`
}

func (a *oracleAPI) find(ctx context.Context, candidates []string) (hosted, bool, error) {
	return a.probe(candidates, func(name string) (hosted, int, error) {
		var out struct{ Name string }
		status, err := a.do(ctx, call{path: []string{"zones", name}, query: values("scope", "GLOBAL"), out: &out})
		return hosted{name: out.Name, id: out.Name}, status, err
	})
}

func (a *oracleAPI) set(o owner) []string {
	return []string{"zones", o.zone.id, "records", o.fqdn, "TXT"}
}

func (a *oracleAPI) list(ctx context.Context, o owner) ([]entry, error) {
	var out struct{ Items *[]oracleRecord }
	status, err := a.do(ctx, call{path: a.set(o), query: values("scope", "GLOBAL", "limit", strconv.Itoa(pageSize)), out: &out})
	if status == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if out.Items == nil {
		return nil, a.invalid()
	}
	if len(*out.Items) >= pageSize {
		return nil, a.refused("the challenge name has more TXT records than VERNIMP reads")
	}
	var entries []entry
	for _, r := range *out.Items {
		if r.Type == "TXT" && o.full(r.Domain) {
			entries = append(entries, entry{value: unquote(r.Data), raw: r.Data, ttl: r.TTL})
		}
	}
	return entries, nil
}

func (a *oracleAPI) patch(ctx context.Context, o owner, r oracleRecord) error {
	r.Domain, r.Type = o.fqdn, "TXT"
	_, err := a.do(ctx, call{method: http.MethodPatch, path: a.set(o), query: values("scope", "GLOBAL"), body: map[string]any{"items": []oracleRecord{r}}})
	return err
}

func (a *oracleAPI) add(ctx context.Context, o owner, value string, current []entry) error {
	ttl := 60
	if len(current) != 0 {
		ttl = current[0].ttl // one TTL holds for the whole set
	}
	return a.patch(ctx, o, oracleRecord{Data: quote(value), TTL: ttl, Operation: "ADD"})
}

func (a *oracleAPI) remove(ctx context.Context, o owner, e entry, _ []entry) error {
	return a.patch(ctx, o, oracleRecord{Data: e.raw, Operation: "REMOVE"})
}
