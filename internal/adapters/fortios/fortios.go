// Package fortios is the FortiGate adapter (FortiOS REST API, no VDOMs, bearer
// token). Target version 8.0.3. What was observed read-only on a device of that
// version is recorded in docs/FORTIOS.md; the request and response shapes marked
// UNVERIFIED have only been exercised against the test double.
package fortios

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// Type is the adapter type stored on consumers.
const Type = "fortios"

const (
	namePrefix = "vernimp-"
	// Observed: lists the local certificate objects. Their "certificate" field
	// comes back empty, so it is never read.
	localPath = "/api/v2/cmdb/vpn.certificate/local"
	// Observed: per certificate name, source, q_ref, valid_to and fingerprint
	// (SHA-256 of the leaf, colon-separated upper-case hex).
	//
	// valid_to and valid_from are integers in Unix seconds (observed). A value
	// that is missing or not such an integer counts as an unknown expiry, which
	// is never treated as "not expired".
	//
	// UNVERIFIED: that imported CA certificates are listed here too. It is not
	// required: an unlisted CA is imported again and the device answers that it
	// is present.
	availablePath = "/api/v2/monitor/system/available-certificates"
	// Observed: currently_using lists the objects referencing a certificate. An
	// entry has path, name, mkey, attribute, table_type, reference_count, static,
	// vdom and range. This call alone is not a complete inventory: it did not
	// list system.global/admin-server-cert.
	//
	// UNVERIFIED: what mkey holds for an entry of a table (it was "" for
	// user/setting), and what the SAML and the inspection entries report there.
	usagePath = "/api/v2/monitor/system/object/usage"
	maxBody   = 4 << 20
	// maxUsageQueries bounds the reference lookups of one inventory.
	maxUsageQueries = 64
)

var objectName = regexp.MustCompile(`^vernimp-[0-9a-f]{12}$`)

// ObjectName derives the certificate object name from the leaf fingerprint,
// never from a date, so a name always means one certificate.
func ObjectName(fingerprint string) string {
	if len(fingerprint) < 12 {
		return ""
	}
	return namePrefix + fingerprint[:12]
}

// Adapter implements adapters.Adapter.
type Adapter struct{}

// New returns the adapter.
func New() *Adapter { return &Adapter{} }

// Manifest implements adapters.Adapter.
func (a *Adapter) Manifest() adapters.Manifest {
	m := adapters.Manifest{
		Type:        Type,
		DisplayName: "FortiGate (FortiOS REST API)",
		Setup: []string{
			"In FortiOS, open System → Administrators and create a REST API administrator. Allow only the address of this VERNIMP server as a trusted host.",
			"Give it a profile that may read and write certificates and the settings that use them, for example administrator settings and SSL/SSH inspection.",
			"Copy the API token. FortiOS shows it once.",
		},
		SignIn: &adapters.SignIn{Port: 443, Credential: "API token"},
		Capabilities: adapters.Capabilities{
			// Identity reports what the device is: claimable for one tenant.
			ClaimNamespace:               Type,
			ReceivesPrivateKey:           true,
			BindingAffectsControlChannel: true,
			BindingScopeShared:           true,
			CanRollback:                  true,
			SupportsDryRun:               true,
		},
		ConfigSchema: []adapters.Field{},
	}
	for _, k := range bindingKinds {
		params := []string{}
		if k.entry {
			params = append(params, ParamEntry)
		}
		m.BindingKinds = append(m.BindingKinds, adapters.BindingKind{Kind: k.kind, Description: k.description,
			AffectsControlChannel: k.controlChannel, Params: params, EndpointOptional: k.endpointOptional, ReadBackOnly: k.readBackOnly})
	}
	return m
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func conflict(name string) error {
	return remote.Errorf(remote.Conflict, "fortios: certificate object %s exists with a different certificate; it is not overwritten", name)
}

// sameCertificate judges an object that already has the wanted name.
func sameCertificate(o adapters.Object, fingerprint string) error {
	switch o.Fingerprint {
	case fingerprint:
		return nil
	case "":
		return remote.Errorf(remote.Retryable, "fortios: certificate object %s exists but the device reports no fingerprint for it", o.Name)
	}
	return conflict(o.Name)
}

// deviceError carries the numeric error of a refused request.
type deviceError struct {
	code int
	err  *remote.Error
}

func (e *deviceError) Error() string {
	return e.err.Error() + " (device error " + strconv.Itoa(e.code) + ")"
}
func (e *deviceError) Unwrap() error { return e.err }

// call performs one API request. Response bodies and request bodies never
// appear in errors: a request may carry a private key.
func call(ctx context.Context, t adapters.Target, method, path string, query url.Values, in, out any, what string) error {
	return exchange(ctx, t, method, path, query, in, out, nil, what)
}

// exchange is call that also reports the serial number of the device, which the
// envelope of every successful response carries, when serial is not nil.
func exchange(ctx context.Context, t adapters.Target, method, path string, query url.Values, in, out any, serial *string, what string) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return remote.New(remote.Terminal, "fortios: encode "+what, err)
		}
		body = bytes.NewReader(b)
	}
	u := t.BaseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return remote.New(remote.Terminal, "fortios: "+what, err)
	}
	// Observed: the API token is accepted as a bearer Authorization header.
	req.Header.Set("Authorization", "Bearer "+string(t.Token.Reveal()))
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	write := method != http.MethodGet
	resp, err := t.HTTP.Do(req)
	if err != nil {
		kind := remote.Retryable
		if write {
			kind = remote.Unknown
		}
		switch {
		case errors.Is(err, netguard.ErrRefused):
			kind = remote.Terminal
		case errors.Is(err, netguard.ErrUntrusted):
			// The handshake failed, so nothing was sent.
			kind = remote.Retryable
		}
		return &remote.Error{Kind: kind, Host: req.URL.Host, Msg: "fortios: " + what, Err: err}
	}
	defer resp.Body.Close()
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	// Observed: responses are JSON with "status": "success" and "results".
	var envelope struct {
		Status  string          `json:"status"`
		Serial  string          `json:"serial"`
		Error   int             `json:"error"`
		Results json.RawMessage `json:"results"`
	}
	parseErr := json.Unmarshal(data, &envelope)
	if resp.StatusCode != http.StatusOK {
		e := remote.FromStatus(resp.StatusCode, resp.Header.Get("Retry-After"), t.Now(), req.URL.Host, "fortios: "+what, write)
		if envelope.Error != 0 && e.Kind != remote.Unauthorized && e.Kind != remote.RateLimited {
			return &deviceError{code: envelope.Error, err: e}
		}
		return e
	}
	if readErr != nil {
		return &remote.Error{Kind: remote.Unknown, Host: req.URL.Host, Msg: "fortios: " + what + ": response lost", Err: readErr}
	}
	if parseErr != nil {
		return &remote.Error{Kind: remote.Unknown, Host: req.URL.Host, Msg: "fortios: " + what + ": response is not JSON"}
	}
	if envelope.Status != "success" {
		e := &remote.Error{Kind: remote.Unknown, Host: req.URL.Host, Msg: "fortios: " + what + ": the device did not report success"}
		if envelope.Error != 0 {
			return &deviceError{code: envelope.Error, err: e}
		}
		return e
	}
	if serial != nil {
		*serial = envelope.Serial
	}
	if out != nil {
		if err := json.Unmarshal(envelope.Results, out); err != nil {
			return &remote.Error{Kind: remote.Terminal, Host: req.URL.Host, Msg: "fortios: " + what + ": unexpected response shape"}
		}
	}
	return nil
}

var serialForm = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// Identity is the serial number in the response envelope. Observed (see
// docs/FORTIOS.md): every response of the REST API carries it. The cheapest
// read there is, the list of certificate names, is what asks.
func (a *Adapter) Identity(ctx context.Context, t adapters.Target) (string, error) {
	var names json.RawMessage
	var serial string
	if err := exchange(ctx, t, http.MethodGet, localPath, url.Values{"format": {"name"}}, nil, &names, &serial, "read the device identity"); err != nil {
		return "", err
	}
	serial = strings.TrimSpace(serial)
	if serial == "" {
		return "", remote.Errorf(remote.Terminal, "fortios: the device did not say what it is: its response carries no serial number")
	}
	// Text from a device is data: it goes into a unique column, the audit log
	// and alerts, so only what a serial number looks like is taken.
	if !serialForm.MatchString(serial) {
		return "", remote.Errorf(remote.Terminal, "fortios: the device reported a serial number that is not one (1 to 64 letters, digits and hyphens are)")
	}
	return serial, nil
}

type availableCertificate struct {
	Name        string          `json:"name"`
	Fingerprint string          `json:"fingerprint"`
	References  int             `json:"q_ref"`
	ValidTo     json.RawMessage `json:"valid_to"`
}

// fingerprint converts "AA:BB:..." to the lower-case hex used everywhere else.
// Anything that is not a SHA-256 gives "".
func fingerprint(s string) string {
	s = strings.ToLower(strings.ReplaceAll(s, ":", ""))
	if b, err := hex.DecodeString(s); err != nil || len(b) != 32 {
		return ""
	}
	return s
}

func (c availableCertificate) notAfter() time.Time {
	seconds, err := strconv.ParseInt(string(c.ValidTo), 10, 64)
	if err != nil || seconds <= 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0).UTC()
}

// available lists the device's certificates. FortiOS 8.0.3 lists imported CA
// certificates only when asked with with_ca=1 (observed 2026-12-10), so the
// chain check asks for them; the local-certificate reading does not, so a CA
// object can never be taken for a local one of the same name.
func (a *Adapter) available(ctx context.Context, t adapters.Target, withCA bool) ([]availableCertificate, error) {
	var out []availableCertificate
	q := url.Values{}
	if withCA {
		q.Set("with_ca", "1")
	}
	err := call(ctx, t, http.MethodGet, availablePath, q, nil, &out, "list available certificates")
	return out, err
}

// localCertificates returns the local certificate objects with what the monitor
// API says about them.
func (a *Adapter) localCertificates(ctx context.Context, t adapters.Target) ([]adapters.Object, map[string]int, error) {
	var names []struct {
		Name string `json:"name"`
	}
	if err := call(ctx, t, http.MethodGet, localPath, url.Values{"format": {"name"}}, nil, &names, "list certificates"); err != nil {
		return nil, nil, err
	}
	all, err := a.available(ctx, t, false)
	if err != nil {
		return nil, nil, err
	}
	out := make([]adapters.Object, 0, len(names))
	references := map[string]int{}
	for _, n := range names {
		o := adapters.Object{Name: n.Name}
		seen := map[string]bool{}
		for _, c := range all {
			if c.Name != n.Name {
				continue
			}
			o.Fingerprint, o.NotAfter = fingerprint(c.Fingerprint), c.notAfter()
			seen[o.Fingerprint] = true
			references[n.Name] += c.References
		}
		// Two different certificates under one name: which one this object holds
		// is not known, so it is never mistaken for ours.
		if len(seen) > 1 {
			o.Fingerprint, o.NotAfter = "", time.Time{}
		}
		out = append(out, o)
	}
	return out, references, nil
}

// object looks a name up in the list, which avoids guessing how the API
// reports a missing single object.
func (a *Adapter) object(ctx context.Context, t adapters.Target, name string) (adapters.Object, bool, error) {
	all, _, err := a.localCertificates(ctx, t)
	if err != nil {
		return adapters.Object{}, false, err
	}
	for _, o := range all {
		if o.Name == name {
			return o, true, nil
		}
	}
	return adapters.Object{}, false, nil
}

// selected reads the object names a field holds.
func selected(k bindingKind, entry map[string]json.RawMessage) ([]string, error) {
	raw, ok := entry[k.field]
	if !ok {
		return nil, remote.Errorf(remote.Terminal, "fortios: %s is missing from the device response", k.field)
	}
	if k.shape == nameList {
		var list []nameRef
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, remote.Errorf(remote.Terminal, "fortios: %s is not a list of names", k.field)
		}
		out := make([]string, len(list))
		for i, r := range list {
			out[i] = r.Name
		}
		return out, nil
	}
	var name string
	if err := json.Unmarshal(raw, &name); err != nil {
		return nil, remote.Errorf(remote.Terminal, "fortios: %s is not a name", k.field)
	}
	return []string{name}, nil
}

// entries reads a CMDB object or the entries of a table, limited to the fields
// that are needed, so that no other setting is ever fetched.
//
// Observed: a singleton (cmdb/user/setting) answers with results as an object,
// and one table entry (<table>/<entry>) with results as a list holding one
// object. UNVERIFIED: the answer for the whole table (<table> without an entry),
// which is read as a list of objects; an object is accepted as one entry.
func (a *Adapter) entries(ctx context.Context, t adapters.Target, k bindingKind, path string, table bool) ([]map[string]json.RawMessage, error) {
	format := k.field
	if table {
		format = "name|" + k.field
	}
	var raw json.RawMessage
	if err := call(ctx, t, http.MethodGet, path, url.Values{"format": {format}}, nil, &raw, "read "+k.field); err != nil {
		return nil, err
	}
	var many []map[string]json.RawMessage
	if json.Unmarshal(raw, &many) == nil {
		return many, nil
	}
	var one map[string]json.RawMessage
	if err := json.Unmarshal(raw, &one); err != nil {
		return nil, remote.Errorf(remote.Terminal, "fortios: read %s: unexpected response shape", k.field)
	}
	return []map[string]json.RawMessage{one}, nil
}

// read returns what one binding selects now.
func (a *Adapter) read(ctx context.Context, t adapters.Target, k bindingKind, entry string) ([]string, error) {
	found, err := a.entries(ctx, t, k, k.path(entry), k.entry)
	if err != nil {
		return nil, err
	}
	if len(found) != 1 {
		return nil, remote.Missing(remote.Terminal, "fortios: %s %q was not found on the device", k.kind, entry)
	}
	return selected(k, found[0])
}

func (a *Adapter) bindingValues(ctx context.Context, t adapters.Target, bindings []adapters.Binding) (map[string][]string, error) {
	out := map[string][]string{}
	for _, b := range bindings {
		k, entry, err := resolve(b)
		if err != nil {
			return nil, err
		}
		if out[b.Key()], err = a.read(ctx, t, k, entry); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Inventory implements adapters.Adapter: certificate objects, every place a
// binding kind covers, and every other reference the device reports.
func (a *Adapter) Inventory(ctx context.Context, t adapters.Target) (adapters.Inventory, error) {
	return a.inventory(ctx, t, false)
}

// Discovery can show a partial list. Retirement must account for every
// returned selector and both singleton settings, including the admin
// listener that is absent from the device's usage report.
func (a *Adapter) inventory(ctx context.Context, t adapters.Target, requireComplete bool) (adapters.Inventory, error) {
	out := adapters.Inventory{Bindings: map[string][]string{}, Unmanaged: []adapters.Reference{}}
	objects, references, err := a.localCertificates(ctx, t)
	if err != nil {
		return out, err
	}
	out.Objects = objects
	review := &adapters.ReferenceReview{
		Limit: maxUsageQueries, Reports: map[string]adapters.ReportStatus{}, UnsupportedKeys: map[string]bool{},
	}
	out.Review = review
	// Each distinct selector can explain at most one usage row per object.
	// Repeated table entries and repeated names in a list add no capacity.
	selecting := map[string]map[string]int{}
	for _, k := range bindingKinds {
		found, err := a.entries(ctx, t, k, k.table, k.entry)
		if err != nil {
			return out, err
		}
		if found == nil || !k.entry && len(found) != 1 {
			review.PartialSelectors = true
			if requireComplete {
				return out, held()
			}
		}
		selecting[k.kind] = map[string]int{}
		type selection struct{ key, object string }
		seen := map[selection]bool{}
		seenKeys := map[string]bool{}
		for _, e := range found {
			b := adapters.Binding{Kind: k.kind}
			if k.entry {
				var name string
				err := json.Unmarshal(e["name"], &name)
				if err != nil || strings.TrimSpace(name) == "" {
					review.PartialSelectors = true
					if requireComplete {
						return out, held()
					}
					if err != nil {
						continue
					}
				}
				b.Params = map[string]string{ParamEntry: name}
			}
			key := b.Key()
			// Even a row with an empty or unreadable selection can make a
			// second row with the same key unsafe to offer in the editor.
			if seenKeys[key] {
				if requireComplete {
					return out, held()
				}
				review.PartialSelectors = true
				review.UnsupportedKeys[key] = true
			}
			seenKeys[key] = true
			names, err := selected(k, e)
			// A table row can explicitly select no certificate. Keep its key
			// for duplicate detection. A missing, null or malformed selector
			// is still incomplete, as is an empty singleton listener.
			if requireComplete && k.entry && k.shape == stringValue && string(e[k.field]) == `""` {
				names = nil
			}
			if err != nil || string(e[k.field]) == "null" || slices.ContainsFunc(names, func(n string) bool {
				return n == "" || n != strings.TrimSpace(n)
			}) {
				if requireComplete {
					return out, held()
				}
				if !k.entry || string(e[k.field]) != `""` {
					review.PartialSelectors = true
					review.UnsupportedKeys[key] = true
				}
			}
			if err != nil {
				if k.entry {
					continue // an entry without the field selects nothing
				}
				return out, err
			}
			if !requireComplete && k.entry && (len(names) == 0 || len(names) == 1 && names[0] == "") {
				continue
			}
			if k.entry && !validEntry(b.Params[ParamEntry]) {
				review.UnsupportedKeys[key] = true
			}
			// Keep observations from both ambiguous rows for manual review.
			out.Bindings[key] = append(out.Bindings[key], names...)
			for _, n := range names {
				s := selection{key, n}
				if !seen[s] {
					seen[s] = true
					selecting[k.kind][n]++
				}
			}
		}
	}
	queries := 0
	for _, o := range objects {
		if references[o.Name] == 0 {
			continue
		}
		if queries == maxUsageQueries {
			review.Reports[o.Name] = adapters.ReportLimited
			continue
		}
		queries++
		unmanaged, status, err := a.unmanaged(ctx, t, o.Name, selecting, references[o.Name])
		if err != nil {
			return out, err
		}
		review.Reports[o.Name] = status
		out.Unmanaged = append(out.Unmanaged, unmanaged...)
	}
	return out, nil
}

// unmanaged lists references that no binding kind explains. A surplus
// within a matched table and attribute leaves the report incomplete. We
// cannot tell which row is extra because the entry key is UNVERIFIED.
func (a *Adapter) unmanaged(ctx context.Context, t adapters.Target, name string, selecting map[string]map[string]int, expected int) ([]adapters.Reference, adapters.ReportStatus, error) {
	var usage struct {
		Using []struct {
			Path      string          `json:"path"`
			Name      string          `json:"name"`
			Attribute string          `json:"attribute"`
			Key       json.RawMessage `json:"mkey"`
		} `json:"currently_using"`
	}
	query := url.Values{"q_path": {"vpn.certificate"}, "q_name": {"local"}, "mkey": {name}}
	if err := call(ctx, t, http.MethodGet, usagePath, query, nil, &usage, "read references"); err != nil {
		return nil, "", err
	}
	status := adapters.ReportRead
	if expected != len(usage.Using) {
		status = adapters.ReportIncomplete
	}
	var out []adapters.Reference
	reported := map[string]int{}
	for _, u := range usage.Using {
		if u.Path == "" || u.Name == "" || u.Attribute == "" {
			status = adapters.ReportIncomplete
		}
		// References are named in the dotted form (user.setting), the URL of the
		// same table is cmdb/user/setting.
		path := strings.Trim(u.Path+"."+u.Name, ".")
		cmdb := "/api/v2/cmdb/" + u.Path + "/" + u.Name
		i := slices.IndexFunc(bindingKinds, func(k bindingKind) bool {
			return k.table == cmdb && k.usage() == u.Attribute
		})
		if i >= 0 {
			kind := bindingKinds[i].kind
			count := selecting[kind][name]
			reported[kind]++
			if reported[kind] > count {
				status = adapters.ReportIncomplete
			}
			if count > 0 {
				continue
			}
		}
		var entry string
		if json.Unmarshal(u.Key, &entry) != nil {
			// A numeric key is also possible. Never echo nested device data.
			if _, err := strconv.ParseInt(string(u.Key), 10, 64); err == nil {
				entry = string(u.Key)
			} else {
				status = adapters.ReportIncomplete
			}
		}
		out = append(out, adapters.Reference{Object: name, Path: path, Entry: entry, Field: u.Attribute})
	}
	slices.SortFunc(out, func(x, y adapters.Reference) int {
		return cmp.Or(cmp.Compare(x.Path, y.Path), cmp.Compare(x.Entry, y.Entry), cmp.Compare(x.Field, y.Field))
	})
	return out, status, nil
}

// ReadBack implements adapters.Adapter.
func (a *Adapter) ReadBack(ctx context.Context, t adapters.Target, name string, bindings []adapters.Binding) (adapters.State, error) {
	var s adapters.State
	var objects []adapters.Object
	if name != "" || len(bindings) > 0 {
		var err error
		if objects, _, err = a.localCertificates(ctx, t); err != nil {
			return s, err
		}
	}
	fingerprints := map[string]string{}
	for _, o := range objects {
		fingerprints[o.Name] = o.Fingerprint
		if name != "" && o.Name == name {
			s.ObjectExists, s.ObjectFingerprint = true, o.Fingerprint
		}
	}
	values, err := a.bindingValues(ctx, t, bindings)
	if err != nil {
		return s, err
	}
	s.Bindings = values
	s.Fingerprints = map[string]string{}
	for key, selected := range values {
		switch {
		case name != "" && slices.Contains(selected, name):
			s.Fingerprints[key] = fingerprints[name]
		case len(selected) == 1 && fingerprints[selected[0]] != "":
			s.Fingerprints[key] = fingerprints[selected[0]]
		}
	}
	return s, nil
}

// intermediates are the certificates the device must hold as CAs to serve the
// chain. A self-signed root is not one of them.
func intermediates(r adapters.Request) []*x509.Certificate {
	var out []*x509.Certificate
	for _, c := range r.Bundle.Chain {
		if c.IsCA && !bytes.Equal(c.RawIssuer, c.RawSubject) {
			out = append(out, c)
		}
	}
	return out
}

func (a *Adapter) missingIntermediates(ctx context.Context, t adapters.Target, r adapters.Request) ([]*x509.Certificate, error) {
	want := intermediates(r)
	if len(want) == 0 {
		return nil, nil
	}
	all, err := a.available(ctx, t, true)
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for _, c := range want {
		fp := pki.Fingerprint(c)
		if !slices.ContainsFunc(all, func(x availableCertificate) bool { return fingerprint(x.Fingerprint) == fp }) {
			out = append(out, c)
		}
	}
	return out, nil
}

// ChainPresent implements adapters.Adapter.
func (a *Adapter) ChainPresent(ctx context.Context, t adapters.Target, r adapters.Request) (bool, error) {
	missing, err := a.missingIntermediates(ctx, t, r)
	return err == nil && len(missing) == 0, err
}

// Stage implements adapters.Adapter. Nothing is written to the device.
func (a *Adapter) Stage(ctx context.Context, t adapters.Target, r adapters.Request) (string, error) {
	name := ObjectName(r.Fingerprint)
	if name == "" {
		return "", remote.Errorf(remote.Terminal, "fortios: certificate has no fingerprint")
	}
	o, found, err := a.object(ctx, t, name)
	if err != nil {
		return "", err
	}
	if found {
		if err := sameCertificate(o, r.Fingerprint); err != nil {
			return "", err
		}
	}
	return name, nil
}

// Plan implements adapters.Adapter.
func (a *Adapter) Plan(ctx context.Context, t adapters.Target, r adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	name := ObjectName(r.Fingerprint)
	p := adapters.Plan{ObjectName: name, Changes: []string{}, Places: []adapters.Place{}}
	objects, _, err := a.localCertificates(ctx, t)
	if err != nil {
		return p, err
	}
	byName := map[string]adapters.Object{}
	for _, o := range objects {
		byName[o.Name] = o
	}
	if o, found := byName[name]; found {
		if err := sameCertificate(o, r.Fingerprint); err != nil {
			return p, err
		}
		p.ObjectExists = true
	}
	if !p.ObjectExists {
		p.Changes = append(p.Changes, "import certificate object "+name)
	}
	missing, err := a.missingIntermediates(ctx, t, r)
	if err != nil {
		return p, err
	}
	for _, c := range missing {
		p.Changes = append(p.Changes, "import CA certificate "+c.Subject.CommonName)
	}
	values, err := a.bindingValues(ctx, t, bindings)
	if err != nil {
		return p, err
	}
	// What this certificate takes the place of: earlier versions of it, and what
	// the single-valued places of the same delivery select now.
	superseded := map[string]bool{}
	for _, o := range objects {
		if o.Fingerprint != "" && slices.Contains(r.Supersedes, o.Fingerprint) {
			superseded[o.Name] = true
		}
	}
	for _, b := range bindings {
		if k, _, err := resolve(b); err == nil && k.shape == stringValue {
			for _, n := range values[b.Key()] {
				if n != "" && n != name {
					superseded[n] = true
				}
			}
		}
	}
	for _, b := range bindings {
		k, _, err := resolve(b)
		if err != nil {
			return p, err
		}
		place := adapters.Place{Key: b.Key(), Current: values[b.Key()]}
		if !slices.Contains(place.Current, name) {
			replaces, err := replaced(k, b, place.Current, superseded)
			if err != nil {
				return p, err
			}
			place.Replaces = replaces
			place.ReplacesFingerprint, place.ReplacesNotAfter = byName[replaces].Fingerprint, byName[replaces].NotAfter
			p.Changes = append(p.Changes, "set "+b.Key()+" from "+strconv.Quote(replaces)+" to "+name)
		}
		p.Places = append(p.Places, place)
	}
	return p, nil
}

// replaced picks the object that gives way at a place that does not select the
// new one yet.
func replaced(k bindingKind, b adapters.Binding, current []string, superseded map[string]bool) (string, error) {
	if len(current) == 1 {
		return current[0], nil
	}
	if k.shape == stringValue || len(current) == 0 {
		return "", remote.Errorf(remote.Terminal, "fortios: %s selects nothing that could be replaced", b.Key())
	}
	var candidates []string
	for _, n := range current {
		if superseded[n] {
			candidates = append(candidates, n)
		}
	}
	if len(candidates) != 1 {
		return "", remote.Errorf(remote.Terminal,
			"fortios: %s lists %d certificates and it is not clear which one this certificate replaces; nothing is changed", b.Key(), len(current))
	}
	return candidates[0], nil
}
