package netscaler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"slices"
	"strings"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

type useRow struct {
	Name     string `json:"certkey"`
	VServers []struct {
		Name string `json:"vservername"`
		CA   bool   `json:"ca"`
	} `json:"sslcertkey_sslvserver_binding"`
	Services []struct {
		Name  string `json:"servicename"`
		Group string `json:"servicegroupname"`
		CA    bool   `json:"ca"`
	} `json:"sslcertkey_service_binding"`
	Profiles []struct {
		Name string `json:"sslprofile"`
	} `json:"sslcertkey_sslprofile_binding"`
	CRLs []struct {
		Name string `json:"issuer"`
	} `json:"sslcertkey_crldistribution_binding"`
	Responders []struct {
		Name string `json:"ocspresponder"`
	} `json:"sslcertkey_sslocspresponder_binding"`
}

type referenceSet struct {
	names   []string
	digest  string
	refusal string
}

func internalService(name string) bool {
	name = strings.ToLower(name)
	return name == "nshttps" || strings.HasPrefix(name, "nshttps-") || strings.HasPrefix(name, "nsrpcs-") ||
		strings.HasPrefix(name, "nskrpcs-") || strings.HasPrefix(name, "nsrnatsip-")
}

func (r referenceSet) checkForward() error {
	if r.refusal != "" {
		return remote.Errorf(remote.Conflict, "%s", r.refusal)
	}
	if len(r.names) == 0 {
		return remote.Errorf(remote.Conflict, "NetScaler certkey has no SSL virtual server or service")
	}
	return nil
}

func (c *client) references(ctx context.Context, name string) (referenceSet, error) {
	var res struct {
		Rows []useRow `json:"sslcertkey_binding"`
	}
	_, err := c.request(ctx, http.MethodGet, "sslcertkey_binding/"+name, "", nil, &res)
	if err != nil {
		return referenceSet{}, err
	}
	if len(res.Rows) > 1 || len(res.Rows) == 1 && res.Rows[0].Name != name {
		return referenceSet{}, remote.Errorf(remote.Retryable, "NetScaler did not report the expected certkey's references")
	}
	refs := referenceSet{names: []string{}}
	var identities []string
	add := func(kind, name string, ca bool) {
		suffix := ""
		if ca {
			suffix = " (CA)"
		}
		identity := name
		if name == "" || len(name) > 512 || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
			sum := sha256.Sum256([]byte(name))
			identity = hex.EncodeToString(sum[:])
			name = "(name unavailable)"
		}
		identities = append(identities, kind+" "+identity+suffix)
		refs.names = append(refs.names, kind+" "+name+suffix)
	}
	if len(res.Rows) == 1 {
		row := res.Rows[0]
		for _, item := range row.VServers {
			if item.CA || !resourceName.MatchString(item.Name) {
				refs.refusal = "NetScaler reported an unsupported virtual server reference"
			}
			add("SSL virtual server", item.Name, item.CA)
		}
		for _, item := range row.Services {
			if item.CA || item.Group != "" || !resourceName.MatchString(item.Name) || internalService(item.Name) {
				refs.refusal = "NetScaler reported an unsupported SSL service reference"
			}
			if item.Group != "" {
				add("SSL service group", item.Group, item.CA)
			} else {
				add("SSL service", item.Name, item.CA)
			}
		}
		if len(row.Profiles)+len(row.CRLs)+len(row.Responders) != 0 {
			refs.refusal = "the NetScaler certkey has references outside virtual servers and services"
		}
		for _, item := range row.Profiles {
			add("SSL profile", item.Name, false)
		}
		for _, item := range row.CRLs {
			add("CRL distribution", item.Name, false)
		}
		for _, item := range row.Responders {
			add("OCSP responder", item.Name, false)
		}
	}
	slices.Sort(identities)
	refs.digest = referenceDigest(slices.Compact(identities))
	slices.Sort(refs.names)
	refs.names = slices.Compact(refs.names)
	return refs, nil
}

func referenceDigest(refs []string) string {
	h := sha256.Sum256([]byte(strings.Join(refs, "\n")))
	return hex.EncodeToString(h[:])
}
