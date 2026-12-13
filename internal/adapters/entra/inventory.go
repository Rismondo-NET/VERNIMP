package entra

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const proxyTag = "WindowsAzureActiveDirectoryOnPremApp"

var thumbprint = regexp.MustCompile(`^[0-9a-f]{40}$`)
var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

type principal struct {
	ID    string    `json:"id"`
	AppID string    `json:"appId"`
	Name  string    `json:"displayName"`
	Tags  *[]string `json:"tags"`
}

type metadata struct {
	Thumbprint string    `json:"thumbprint"`
	Subject    *string   `json:"subjectName"`
	NotAfter   time.Time `json:"expiryDate"`
}

type publication struct {
	ExternalURL string
	Host        string
	Metadata    *metadata
}

func (p publication) endpoint() adapters.Endpoint {
	return adapters.Endpoint{Host: p.Host, Port: 443, SNI: p.Host}
}
func (p publication) selection() []string {
	if p.Metadata == nil {
		return []string{}
	}
	return []string{p.Metadata.Thumbprint}
}

func external(raw string) (*url.URL, string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Port() != "" && u.Port() != "443") {
		return nil, "", shape("externalUrl")
	}
	host := strings.ToLower(u.Hostname())
	labels := strings.Split(host, ".")
	if len(host) > 253 || len(labels) < 2 || net.ParseIP(host) != nil {
		return nil, "", shape("externalUrl hostname")
	}
	for _, label := range labels {
		if !dnsLabel.MatchString(label) {
			return nil, "", shape("externalUrl hostname")
		}
	}
	return u, host, nil
}

func (a *Adapter) publishing(ctx context.Context, t adapters.Target, id string) (publication, error) {
	var wire struct {
		ExternalURL string          `json:"externalUrl"`
		Enabled     *bool           `json:"isOnPremPublishingEnabled"`
		Metadata    json.RawMessage `json:"verifiedCustomDomainCertificatesMetadata"`
	}
	if err := a.graphRead(ctx, t, applications+"/"+id+publishingSuffix, nil, &wire); err != nil {
		return publication{}, err
	}
	if wire.Enabled == nil || len(wire.Metadata) == 0 {
		return publication{}, shape("isOnPremPublishingEnabled or verifiedCustomDomainCertificatesMetadata")
	}
	if !*wire.Enabled {
		return publication{}, problem(remote.Terminal, "application_proxy_disabled", "Application Proxy is not enabled for this application.", nil)
	}
	u, host, err := external(wire.ExternalURL)
	if err != nil {
		return publication{}, err
	}
	p := publication{ExternalURL: u.String(), Host: host}
	if !bytes.Equal(wire.Metadata, []byte("null")) {
		var m metadata
		if json.Unmarshal(wire.Metadata, &m) != nil {
			return publication{}, shape("certificate metadata")
		}
		m.Thumbprint = strings.ToLower(m.Thumbprint)
		if !thumbprint.MatchString(m.Thumbprint) || m.NotAfter.IsZero() || m.Subject == nil {
			return publication{}, shape("certificate thumbprint, subjectName or expiryDate")
		}
		p.Metadata = &m
	}
	return p, nil
}

func listQuery() url.Values {
	return url.Values{"$filter": {"tags/any(t:t eq '" + proxyTag + "')"}, "$select": {"id,appId,displayName,tags"}, "$count": {"true"}}
}

// paging accepts only a continuation of the same collection at the same
// authority, never a redirect or a URL picked by a record in the response.
func paging(t adapters.Target, raw string) (url.Values, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, shape("service principals continuation")
	}
	base, err := endpoint(t, graphHost, servicePrincipals, nil)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" || (u.Host != base.Host && u.Host != graphHost) || u.User != nil || u.EscapedPath() != servicePrincipals || u.Fragment != "" || u.Opaque != "" || len(u.RawQuery) > 16384 {
		return nil, shape("service principals continuation origin or path")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, shape("service principals continuation query")
	}
	next := listQuery()
	for k, v := range q {
		if len(v) != 1 {
			return nil, shape("service principals continuation query")
		}
		if k != "$skiptoken" && k != "$skip" && (next.Get(k) == "" || next.Get(k) != v[0]) {
			return nil, shape("service principals continuation query")
		}
		next.Set(k, v[0])
	}
	if (q.Get("$skiptoken") == "") == (q.Get("$skip") == "") {
		return nil, shape("service principals continuation cursor")
	}
	return next, nil
}

func (a *Adapter) principals(ctx context.Context, t adapters.Target) ([]principal, error) {
	q := listQuery()
	var out []principal
	seen := make(map[string]bool)
	for range 100 {
		var page struct {
			Value *[]principal `json:"value"`
			Next  string       `json:"@odata.nextLink"`
		}
		if err := a.graphRead(ctx, t, servicePrincipals, q, &page); err != nil {
			return out, err
		}
		if page.Value == nil {
			return out, shape("service principals value")
		}
		out = append(out, (*page.Value)...)
		if page.Next == "" {
			return out, nil
		}
		if seen[page.Next] {
			return out, shape("repeated service principals continuation")
		}
		seen[page.Next] = true
		var err error
		q, err = paging(t, page.Next)
		if err != nil {
			return out, err
		}
	}
	return out, shape("service principals page limit")
}

func (a *Adapter) Inventory(ctx context.Context, t adapters.Target) (adapters.Inventory, error) {
	principals, listErr := a.principals(ctx, t)
	out := adapters.Inventory{Bindings: make(map[string][]string)}
	if listErr != nil {
		issue := inventoryIssue(listErr)
		for _, sp := range principals {
			out.Places = append(out.Places, adapters.InventoryPlace{Name: sp.Name, Cause: issue})
		}
		return out, listErr
	}
	seen := make(map[string]bool)
	for i, sp := range principals {
		p := adapters.InventoryPlace{Name: sp.Name}
		unreadable := func(err error) {
			issue := inventoryIssue(err)
			p.Cause = issue
			out.Places = append(out.Places, p)
			for _, pending := range principals[i+1:] {
				out.Places = append(out.Places, adapters.InventoryPlace{Name: pending.Name, Cause: issue})
			}
		}
		err := func() error {
			if !isID(sp.ID) || !isID(sp.AppID) || sp.Tags == nil || strings.TrimSpace(sp.Name) == "" {
				return shape("service principal id, appId, displayName or tags")
			}
			proxy := false
			for _, tag := range *sp.Tags {
				if tag == proxyTag {
					proxy = true
				}
			}
			if !proxy {
				return shape("service principal Application Proxy tag")
			}
			// OwnedBy can list all applications; do not rely on permission to
			// retrieve an individual unowned application by alternate key.
			var result principalLookup
			if err := a.graphRead(ctx, t, applications, appIDQuery(sp.AppID), &result); err != nil {
				return err
			}
			if len(result.Value) != 1 || result.Next != "" {
				return shape("application appId lookup")
			}
			app := result.Value[0]
			if !isID(app.ID) || sp.AppID != app.AppID || seen[app.ID] {
				return shape("application id and appId")
			}
			seen[app.ID] = true
			b := adapters.Binding{Kind: Kind, Params: map[string]string{ParamApplication: app.ID}}
			p.Binding = b.Key()
			pub, err := a.publishing(ctx, t, app.ID)
			if err != nil {
				return err
			}
			p.ExternalURL = pub.ExternalURL
			p.Managed = !defaultDomain(pub.Host)
			out.Bindings[p.Binding] = pub.selection()
			if pub.Metadata != nil {
				p.Thumbprint, p.Subject, p.NotAfter = pub.Metadata.Thumbprint, *pub.Metadata.Subject, pub.Metadata.NotAfter
				out.Objects = append(out.Objects, adapters.Object{Name: pub.Metadata.Thumbprint, NotAfter: pub.Metadata.NotAfter})
			}
			return nil
		}()
		if ctx.Err() != nil {
			err := problem(remote.Retryable, "application_read_unavailable", "The inventory time limit ended before all applications could be read.", nil)
			unreadable(err)
			return out, err
		}
		if err != nil {
			// Do not call this host again after it has asked for a longer pause or
			// rejected the entire credential. Preserve all known unreadable rows.
			if k := remote.KindOf(err); k == remote.RateLimited || k == remote.Unauthorized {
				unreadable(err)
				return out, err
			}
			p.Cause = inventoryIssue(err)
		}
		out.Places = append(out.Places, p)
	}
	return out, nil
}

func inventoryIssue(err error) *adapters.InventoryIssue {
	why := cause.Of(err)
	return &adapters.InventoryIssue{Code: why.Code, Summary: cause.Sentence(why, false), Severity: "warning", Evidence: why.Evidence}
}

// CaptureBindingEvidence makes one pre-write inventory for a delivery. Keep
// only what later publishing samples need, not application names or subjects.
func (a *Adapter) CaptureBindingEvidence(ctx context.Context, t adapters.Target) adapters.BindingEvidenceSnapshot {
	ctx, cancel := clock.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	report, err := a.Inventory(ctx, t)
	out := adapters.BindingEvidenceSnapshot{Cause: cause.Of(err).Code}
	for _, p := range report.Places {
		_, host, _ := external(p.ExternalURL)
		if host != "" {
			p.ExternalURL = "https://" + host
		}
		p.Name, p.Subject, p.NotAfter = "", "", time.Time{}
		out.Places = append(out.Places, p)
	}
	return out
}

// ObserveRelatedBindings reads only the known publishing objects. An unreadable
// sample cannot say whether two applications share a certificate.
func (a *Adapter) ObserveRelatedBindings(ctx context.Context, t adapters.Target, r adapters.Request, written adapters.Binding, before adapters.BindingEvidenceSnapshot) map[string]any {
	ctx, cancel := clock.WithTimeout(ctx, min(90*time.Second, 5*time.Second+5*time.Second*time.Duration(len(before.Places))))
	defer cancel()
	related, unreadable := []map[string]any{}, []map[string]any{}
	paused := ""
	for _, p := range before.Places {
		if p.Binding == written.Key() {
			continue
		}
		_, oldHost, _ := external(p.ExternalURL)
		if oldHost != "" && (r.Bundle.Leaf.VerifyHostname(oldHost) != nil || defaultDomain(oldHost)) {
			continue
		}
		id, ok := strings.CutPrefix(p.Binding, Kind+"?"+ParamApplication+"=")
		if !ok || !isID(id) {
			code := "application_api_shape_changed"
			if p.Cause != nil {
				code = p.Cause.Code
			}
			unreadable = append(unreadable, map[string]any{"binding": p.Binding, "causeCode": code})
			continue
		}
		if paused != "" || ctx.Err() != nil {
			code := paused
			if code == "" {
				code = "application_read_unavailable"
			}
			unreadable = append(unreadable, map[string]any{"binding": p.Binding, "causeCode": code})
			continue
		}
		pub, err := a.publishing(ctx, t, id)
		if err != nil {
			code := cause.Of(err).Code
			unreadable = append(unreadable, map[string]any{"binding": p.Binding, "causeCode": code})
			if k := remote.KindOf(err); k == remote.RateLimited || k == remote.Unauthorized {
				paused = code
			}
			continue
		}
		if r.Bundle.Leaf.VerifyHostname(pub.Host) != nil || defaultDomain(pub.Host) {
			continue
		}
		thumb := ""
		if pub.Metadata != nil {
			thumb = pub.Metadata.Thumbprint
		}
		row := map[string]any{"binding": p.Binding, "externalHost": pub.Host, "thumbprint": thumb, "matchesIntended": thumb == Thumbprint(r.Bundle.Leaf)}
		if p.Cause == nil && oldHost == pub.Host {
			row["beforeThumbprint"] = p.Thumbprint
		}
		related = append(related, row)
	}
	out := map[string]any{"thumbprintAlgorithm": "SHA-1", "relatedBindings": related, "unreadable": len(unreadable), "unreadableBindings": unreadable}
	if before.Cause != "" {
		out["inventoryCause"] = before.Cause
	}
	return out
}

func defaultDomain(host string) bool {
	return host == "msappproxy.net" || strings.HasSuffix(host, ".msappproxy.net")
}

func (a *Adapter) ReadBack(ctx context.Context, t adapters.Target, name string, bindings []adapters.Binding) (adapters.State, error) {
	out := adapters.State{Bindings: make(map[string][]string), Endpoints: make(map[string]adapters.Endpoint), EmptySelections: make(map[string]bool)}
	for _, b := range bindings {
		if err := a.CheckBinding(b); err != nil {
			return out, err
		}
		p, err := a.publishing(ctx, t, b.Params[ParamApplication])
		if err != nil {
			return out, err
		}
		out.Bindings[b.Key()] = p.selection()
		if p.Metadata == nil {
			out.EmptySelections[b.Key()] = true
		}
		out.Endpoints[b.Key()] = p.endpoint()
		out.ObjectExists = out.ObjectExists || (p.Metadata != nil && name == p.Metadata.Thumbprint)
	}
	return out, nil
}
