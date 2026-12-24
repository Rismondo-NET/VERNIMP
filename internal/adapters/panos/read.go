package panos

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"reflect"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

type certificate struct {
	certs []*x509.Certificate
}

func certPath(name string) string { return entry(certificatesPath+"/entry", name) }

func readCertificate(ctx context.Context, t adapters.Target, name string, running, keyRequired bool) (*certificate, error) {
	if !namePattern.MatchString(name) {
		return nil, remote.Errorf(remote.Conflict, "PAN-OS gave an unsupported certificate object name")
	}
	path := certPath(name)
	if keyRequired {
		path += "[private-key!='']"
	}
	out, err := config(ctx, t, path+"/public-key", running)
	if missing(out) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var data struct {
		Public []string `xml:"public-key"`
	}
	if err := result(out, &data); err != nil {
		return nil, err
	}
	if len(data.Public) != 1 {
		return nil, remote.Errorf(remote.Conflict, "PAN-OS did not report one public certificate bundle")
	}
	certs, err := pki.ParseCertificatesPEM([]byte(data.Public[0]))
	if err != nil {
		return nil, remote.Errorf(remote.Conflict, "PAN-OS public certificate bundle could not be decoded")
	}
	return &certificate{certs: certs}, nil
}

func missing(out response) bool {
	return out.Status == "error" && out.Code == "7" ||
		out.Status == "success" && out.Result.Count != nil && *out.Result.Count == 0
}

func readSelection(ctx context.Context, t adapters.Target, l location, running bool) ([]string, error) {
	out, err := config(ctx, t, l.entry+l.field, running)
	if missing(out) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var fields struct {
		Profile []string `xml:"certificate"`
		Inbound []struct {
			Members []string `xml:"member"`
		} `xml:"certificates"`
	}
	if err := result(out, &fields); err != nil {
		return nil, err
	}
	var names []string
	switch {
	case l.list && len(fields.Inbound) == 1 && len(fields.Profile) == 0:
		names = fields.Inbound[0].Members
	case !l.list && len(fields.Profile) == 1 && len(fields.Inbound) == 0:
		names = fields.Profile
	default:
		return nil, remote.Errorf(remote.Conflict, "PAN-OS selection response did not contain the requested field")
	}
	seen := map[string]bool{}
	for _, name := range names {
		if !namePattern.MatchString(name) || seen[name] {
			return nil, remote.Errorf(remote.Conflict, "PAN-OS returned an ambiguous certificate selection")
		}
		seen[name] = true
	}
	return names, nil
}

func managementProfile(ctx context.Context, t adapters.Target, running bool) (string, error) {
	out, err := config(ctx, t, managementPath, running)
	if missing(out) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var data struct {
		Names []string `xml:"ssl-tls-service-profile"`
	}
	if err := result(out, &data); err != nil {
		return "", err
	}
	if len(data.Names) != 1 || !namePattern.MatchString(data.Names[0]) {
		return "", remote.Errorf(remote.Conflict, "PAN-OS did not report the management TLS profile")
	}
	return data.Names[0], nil
}

func checkProfileRole(ctx context.Context, t adapters.Target, b adapters.Binding) error {
	if b.Kind == KindInboundInspection {
		return nil
	}
	running, err := managementProfiles(ctx, t, true)
	if err != nil {
		return err
	}
	candidate, err := managementProfiles(ctx, t, false)
	if err != nil {
		return err
	}
	if !slices.Equal(running, candidate) || (b.Kind == KindManagementProfile) != slices.Contains(running, b.Params["name"]) {
		return remote.Errorf(remote.Conflict, "PAN-OS management TLS assignment does not match the binding kind")
	}
	return nil
}

func listNames(ctx context.Context, t adapters.Target, path string) ([]string, error) {
	out, err := form(ctx, t, url.Values{"type": {"config"}, "action": {"complete"}, "xpath": {path}}, false)
	if missing(out) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var data struct {
		Names []struct {
			Name string `xml:"value,attr"`
		} `xml:"completions>completion"`
	}
	if err := result(out, &data); err != nil {
		return nil, err
	}
	var names []string
	for _, item := range data.Names {
		if namePattern.MatchString(item.Name) {
			names = append(names, item.Name)
		}
	}
	return names, nil
}

func (*Adapter) Inventory(ctx context.Context, t adapters.Target) (adapters.Inventory, error) {
	inv := adapters.Inventory{Bindings: map[string][]string{}}
	names, err := listNames(ctx, t, certificatesPath+"/entry")
	if err != nil {
		return inv, err
	}
	for _, name := range names {
		cert, err := readCertificate(ctx, t, name, true, false)
		if err != nil {
			return inv, err
		}
		if cert != nil {
			leaf := cert.certs[0]
			inv.Objects = append(inv.Objects, adapters.Object{Name: name, Fingerprint: pki.Fingerprint(leaf), DNSNames: leaf.DNSNames, NotAfter: leaf.NotAfter})
		}
	}
	profiles, err := listNames(ctx, t, profilesPath+"/entry")
	if err != nil {
		return inv, err
	}
	management, err := managementProfiles(ctx, t, true)
	if err != nil {
		return inv, err
	}
	var bindings []adapters.Binding
	for _, name := range profiles {
		kind := KindTLSProfile
		if slices.Contains(management, name) {
			kind = KindManagementProfile
		}
		bindings = append(bindings, binding(kind, map[string]string{"name": name}))
	}
	systems, err := listNames(ctx, t, virtualSystemsPath+"/entry")
	if err != nil {
		return inv, err
	}
	for _, vsys := range systems {
		if !vsysPattern.MatchString(vsys) {
			continue
		}
		rules, err := listNames(ctx, t, entry(virtualSystemsPath+"/entry", vsys)+"/rulebase/decryption/rules/entry")
		if err != nil {
			return inv, err
		}
		for _, name := range rules {
			bindings = append(bindings, binding(KindInboundInspection, map[string]string{"name": name, "vsys": vsys}))
		}
	}
	for _, b := range bindings {
		l, err := locate(b)
		if err != nil {
			return inv, err
		}
		selected, err := readSelection(ctx, t, l, true)
		if err != nil {
			return inv, err
		}
		if len(selected) != 0 {
			inv.Bindings[b.Key()] = selected
		}
	}
	return inv, nil
}

func checkedObject(ctx context.Context, t adapters.Target, r adapters.Request, name string) (*certificate, error) {
	cert, err := readCertificate(ctx, t, name, false, false)
	if err != nil || cert == nil {
		return cert, err
	}
	if pki.Fingerprint(cert.certs[0]) != r.Fingerprint {
		return nil, remote.Errorf(remote.Conflict, "PAN-OS versioned name already holds a different leaf")
	}
	withKey, err := readCertificate(ctx, t, name, false, true)
	if err != nil {
		return nil, err
	}
	if withKey == nil || pki.Fingerprint(withKey.certs[0]) != r.Fingerprint {
		return nil, remote.Errorf(remote.Conflict, "PAN-OS does not report a private key for the versioned object")
	}
	return cert, nil
}

func keypairName(ctx context.Context, t adapters.Target, r adapters.Request) (string, *certificate, error) {
	name, err := objectName(r)
	if err != nil {
		return "", nil, err
	}
	cert, err := checkedObject(ctx, t, r, name)
	if err != nil || cert != nil {
		return name, cert, err
	}
	names, err := listNames(ctx, t, certificatesPath+"/entry")
	if err != nil {
		return "", nil, err
	}
	slices.Sort(names)
	for _, alias := range names {
		if alias == name || !versionedName.MatchString(alias) || !strings.HasPrefix(r.Fingerprint, strings.TrimPrefix(alias, "vernimp-")) {
			continue
		}
		cert, err := checkedObject(ctx, t, r, alias)
		if err != nil || cert != nil {
			return alias, cert, err
		}
	}
	return name, nil, nil
}

func (*Adapter) Stage(ctx context.Context, t adapters.Target, r adapters.Request) (string, error) {
	name, _, err := keypairName(ctx, t, r)
	return name, err
}

func (*Adapter) Plan(ctx context.Context, t adapters.Target, r adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	if slices.ContainsFunc(bindings, func(b adapters.Binding) bool { return b.Kind == KindManagementProfile }) &&
		slices.ContainsFunc(bindings, func(b adapters.Binding) bool { return b.Kind != KindManagementProfile }) {
		return adapters.Plan{}, cause.With(remote.Errorf(remote.Conflict, "PAN-OS management and service bindings require separate deliveries"), cause.PANOSMixedPhase, nil)
	}
	name, cert, err := keypairName(ctx, t, r)
	if err != nil {
		return adapters.Plan{}, err
	}
	scope, err := commitScope(name, bindings, false)
	if err != nil {
		return adapters.Plan{}, err
	}
	if _, _, err := checkScope(ctx, t, scope); err != nil {
		return adapters.Plan{}, err
	}
	plan := adapters.Plan{ObjectName: name, ObjectExists: cert != nil}
	if cert == nil {
		plan.Changes = append(plan.Changes, "Import a versioned keypair and issuing chain into the PAN-OS candidate configuration")
	}
	for _, b := range bindings {
		l, err := locate(b)
		if err != nil {
			return adapters.Plan{}, err
		}
		if err := checkProfileRole(ctx, t, b); err != nil {
			return adapters.Plan{}, err
		}
		values, err := readSelection(ctx, t, l, false)
		if err != nil {
			return adapters.Plan{}, err
		}
		active, err := readSelection(ctx, t, l, true)
		if err != nil {
			return adapters.Plan{}, err
		}
		if len(values) == 0 && len(active) == 0 {
			return adapters.Plan{}, remote.Missing(remote.Conflict, "PAN-OS binding is missing")
		}
		if !slices.Equal(values, active) {
			return adapters.Plan{}, remote.Errorf(remote.Conflict, "PAN-OS binding is missing or has pending changes")
		}
		p := adapters.Place{Key: b.Key(), Current: values}
		if !slices.Contains(values, name) {
			for _, current := range values {
				previous, err := readCertificate(ctx, t, current, true, false)
				if err != nil {
					return adapters.Plan{}, err
				}
				if previous == nil {
					return adapters.Plan{}, remote.Errorf(remote.Conflict, "PAN-OS binding references a missing or non-shared certificate")
				}
				fp := pki.Fingerprint(previous.certs[0])
				if len(values) == 1 || slices.Contains(r.Supersedes, fp) {
					if p.Replaces != "" {
						return adapters.Plan{}, remote.Errorf(remote.Conflict, "multiple PAN-OS inbound certificates match earlier deliveries")
					}
					p.Replaces, p.ReplacesFingerprint, p.ReplacesNotAfter = current, fp, previous.certs[0].NotAfter
				}
			}
			if p.Replaces == "" {
				return adapters.Plan{}, remote.Errorf(remote.Conflict, "PAN-OS inbound certificate to replace is ambiguous")
			}
			plan.Changes = append(plan.Changes, "Point "+b.Key()+" to the new certificate")
		}
		plan.Places = append(plan.Places, p)
	}
	if len(bindings) > 0 {
		plan.Changes = append(plan.Changes, "Commit only the dedicated administrator's candidate changes")
	}
	return plan, nil
}

func (a *Adapter) ReadBack(ctx context.Context, t adapters.Target, name string, bindings []adapters.Binding) (adapters.State, error) {
	s := adapters.State{Bindings: map[string][]string{}, Fingerprints: map[string]string{}}
	var scope candidateScope
	if name != "" {
		if !versionedName.MatchString(name) {
			return s, remote.Errorf(remote.Terminal, "invalid PAN-OS versioned certificate name")
		}
		// Read the public object without requiring a private key in the response.
		// A public-only object occupies the name but cannot complete import.
		cert, err := readCertificate(ctx, t, name, false, false)
		if err != nil {
			return s, err
		}
		if cert != nil {
			s.ObjectExists = true
			withKey, err := readCertificate(ctx, t, name, false, true)
			if err != nil {
				return s, err
			}
			if withKey != nil && pki.Fingerprint(cert.certs[0]) == pki.Fingerprint(withKey.certs[0]) {
				s.ObjectFingerprint = pki.Fingerprint(cert.certs[0])
			}
		}
		if len(bindings) != 0 {
			var err error
			scope, err = commitScope(name, bindings, true)
			if err != nil {
				return s, err
			}
			if _, _, err := checkScope(ctx, t, scope); err != nil {
				return s, err
			}
		}
	}
	if len(scope.fields) != 0 {
		a.rememberScope(ctx, t, scope)
	}
	for _, b := range bindings {
		l, err := locate(b)
		if err != nil {
			return s, err
		}
		if err := checkProfileRole(ctx, t, b); err != nil {
			return s, err
		}
		values, err := readSelection(ctx, t, l, name == "")
		if err != nil {
			return s, err
		}
		s.Bindings[b.Key()] = values
		if slices.Contains(values, name) {
			s.Fingerprints[b.Key()] = s.ObjectFingerprint
		} else if len(values) == 1 {
			cert, err := readCertificate(ctx, t, values[0], name == "", false)
			if err != nil {
				return s, err
			}
			if cert != nil {
				s.Fingerprints[b.Key()] = pki.Fingerprint(cert.certs[0])
			}
		}
	}
	return s, nil
}

type edit struct {
	Path    string `xml:"xpath"`
	Owner   string `xml:"owner"`
	History string `xml:"admin-history"`
}

func candidateChanges(ctx context.Context, t adapters.Target) ([]edit, error) {
	out, err := operation(ctx, t, "<show><config><list><changes/></list></config></show>")
	if err != nil {
		return nil, cause.With(remote.New(remote.KindOf(err), "PAN-OS candidate change journal could not be read", err), cause.PANOSCandidateScope, nil)
	}
	var data struct {
		Journal *struct {
			Entries []edit     `xml:"entry"`
			Other   []struct{} `xml:",any"`
			Text    string     `xml:",chardata"`
		} `xml:"journal"`
	}
	if err := result(out, &data); err != nil {
		return nil, candidateScopeError("PAN-OS candidate change journal is invalid")
	}
	if data.Journal == nil || len(data.Journal.Other) != 0 || strings.TrimSpace(data.Journal.Text) != "" {
		return nil, candidateScopeError("PAN-OS candidate change journal has an unsupported shape")
	}
	for _, change := range data.Journal.Entries {
		if !strings.HasPrefix(change.Path, "/config/") && change.Path != "/config" ||
			!adminPattern.MatchString(change.Owner) || change.History == "" {
			return nil, candidateScopeError("PAN-OS candidate journal did not identify a change and its ownership")
		}
	}
	return data.Journal.Entries, nil
}

func (e edit) involves(admin string) bool {
	return e.Owner == admin || slices.Contains(strings.Fields(strings.ReplaceAll(e.History, ",", " ")), admin)
}

func ownsCandidate(ctx context.Context, t adapters.Target) (bool, error) {
	creds, err := credential(t)
	if err != nil {
		return false, err
	}
	changes, err := candidateChanges(ctx, t)
	return slices.ContainsFunc(changes, func(e edit) bool { return e.involves(creds.admin) }), err
}

func candidateScopeError(message string) error {
	return cause.With(remote.Errorf(remote.Conflict, "%s", message), cause.PANOSCandidateScope, nil)
}

type candidateScope struct {
	fields, objects, protected []string
}

func commitScope(name string, bindings []adapters.Binding, allowEdits bool) (candidateScope, error) {
	scope := candidateScope{objects: []string{name}, protected: []string{certPath(name)}}
	for _, b := range bindings {
		l, err := locate(b)
		if err != nil {
			return candidateScope{}, err
		}
		scope.protected = append(scope.protected, l.entry)
		if allowEdits {
			scope.fields = append(scope.fields, l.entry+l.field)
		}
	}
	return scope, nil
}

type scopeRead struct {
	ctx    context.Context
	target string
	scope  candidateScope
}

// The core reads the whole cohort in the same step context, then captures one
// binding's evidence. Keep a bounded, single-use copy of that cohort.
func (a *Adapter) rememberScope(ctx context.Context, t adapters.Target, scope candidateScope) {
	if !reflect.ValueOf(ctx).Comparable() {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.scopes = slices.DeleteFunc(a.scopes, func(previous scopeRead) bool {
		return previous.target == t.BaseURL && previous.ctx == ctx
	})
	const maxScopes = 64
	if len(a.scopes) == maxScopes {
		a.scopes = slices.Delete(a.scopes, 0, 1)
	}
	a.scopes = append(a.scopes, scopeRead{ctx, t.BaseURL, scope})
}

func (a *Adapter) takeScope(ctx context.Context, t adapters.Target, b adapters.Binding, c adapters.Change) (candidateScope, error) {
	l, err := locate(b)
	if err != nil {
		return candidateScope{}, err
	}
	var scope candidateScope
	a.mu.Lock()
	if index := slices.IndexFunc(a.scopes, func(s scopeRead) bool {
		return s.target == t.BaseURL && reflect.ValueOf(ctx).Comparable() && s.ctx == ctx && slices.Contains(s.scope.fields, l.entry+l.field) &&
			(s.scope.objects[0] == c.To || s.scope.objects[0] == c.From)
	}); index >= 0 {
		scope = a.scopes[index].scope
		a.scopes = slices.Delete(a.scopes, index, index+1)
	}
	a.mu.Unlock()
	if len(scope.objects) == 0 {
		scope, err = commitScope(c.To, []adapters.Binding{b}, true)
		if err != nil {
			return candidateScope{}, err
		}
	}
	for _, name := range []string{c.From, c.To} {
		if namePattern.MatchString(name) && !slices.Contains(scope.protected, certPath(name)) {
			scope.protected = append(scope.protected, certPath(name))
		}
	}
	return scope, nil
}

func overlapsXPath(a, b string) bool {
	prefix := func(path, parent string) bool {
		tail, ok := strings.CutPrefix(path, parent)
		return ok && (tail == "" || strings.HasPrefix(tail, "/") || strings.HasPrefix(tail, "["))
	}
	return prefix(a, b) || prefix(b, a)
}

func checkScope(ctx context.Context, t adapters.Target, scope candidateScope) (string, bool, error) {
	creds, err := credential(t)
	if err != nil {
		return "", false, err
	}
	changes, err := candidateChanges(ctx, t)
	if err != nil {
		return "", false, err
	}
	chain, err := candidateChain(ctx, t, scope.objects[0], changes, creds.admin)
	if err != nil {
		return "", false, err
	}
	for _, name := range chain {
		scope.objects = append(scope.objects, name)
		scope.protected = append(scope.protected, certPath(name))
	}
	pending := false
	for _, chg := range changes {
		ownField := slices.Contains(scope.fields, chg.Path)
		ownObject := slices.ContainsFunc(scope.objects, func(name string) bool { return certPath(name) == chg.Path })
		intersects := slices.ContainsFunc(scope.protected, func(path string) bool { return overlapsXPath(path, chg.Path) })
		exclusive := chg.Owner == creds.admin && strings.TrimSpace(chg.History) == creds.admin
		if !exclusive && intersects || chg.involves(creds.admin) && (!exclusive || !ownField && !ownObject) {
			return "", false, candidateScopeError("PAN-OS candidate contains changes outside the authorized certificate fields")
		}
		pending = pending || exclusive
	}
	return journalDigest(changes), pending, nil
}

// Only public, versioned CA entries that sign the staged leaf or its issuers
// can accompany the leaf in the dedicated administrator's partial commit.
func candidateChain(ctx context.Context, t adapters.Target, leafName string, changes []edit, admin string) ([]string, error) {
	var names []string
	for _, change := range changes {
		suffix, ok := strings.CutPrefix(change.Path, certificatesPath+"/entry[@name='")
		name, closed := strings.CutSuffix(suffix, "']")
		if ok && closed && change.involves(admin) && name != leafName && versionedName.MatchString(name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	leaf, err := readCertificate(ctx, t, leafName, false, false)
	if err != nil || leaf == nil {
		return nil, err
	}
	certs := make(map[string]*x509.Certificate)
	for _, name := range names {
		cert, err := readCertificate(ctx, t, name, false, false)
		if err != nil {
			return nil, err
		}
		if cert != nil && cert.certs[0].IsCA &&
			strings.HasPrefix(pki.Fingerprint(cert.certs[0]), strings.TrimPrefix(name, "vernimp-")) {
			keypair, err := readCertificate(ctx, t, name, false, true)
			if err != nil {
				return nil, err
			}
			if keypair == nil {
				certs[name] = cert.certs[0]
			}
		}
	}
	var result []string
	for _, child := range leaf.certs {
		for len(certs) > 0 {
			var parent string
			for name, cert := range certs {
				if pki.Fingerprint(child) != pki.Fingerprint(cert) &&
					string(child.RawIssuer) == string(cert.RawSubject) && child.CheckSignatureFrom(cert) == nil {
					if parent != "" {
						return nil, candidateScopeError("PAN-OS candidate contains ambiguous issuing certificates")
					}
					parent = name
				}
			}
			if parent == "" {
				break
			}
			result = append(result, parent)
			child = certs[parent]
			delete(certs, parent)
		}
	}
	return result, nil
}

func journalDigest(changes []edit) string {
	rows := make([]string, 0, len(changes))
	for _, change := range changes {
		row, _ := json.Marshal(change)
		rows = append(rows, string(row))
	}
	slices.Sort(rows)
	sum := sha256.Sum256([]byte(strings.Join(rows, "\n")))
	return hex.EncodeToString(sum[:])
}
