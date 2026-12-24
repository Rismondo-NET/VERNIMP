package workerdouble

import (
	"crypto/tls"
	"crypto/x509"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// LDAPS is what one domain controller shows the first setup of its LDAPS
// binding, as the Windows agent reads it: the NTDS service store, what port
// 636 serves while that store is empty, the certificates in LocalMachine\My
// and the host administrator's local consent. A nil LDAPS on the double keeps
// the older behaviour: the agent knows neither preflight_binding nor
// initialize_binding.
type LDAPS struct {
	// DC is the dc_fqdn of the one LDAPS binding on this host.
	DC string
	// Consent is the local consent to a first setup.
	Consent         bool
	CanSelectServed bool
	// NTDS lists the leaves pinned in the NTDS Personal store.
	NTDS []string
	// Selected is what Windows serves from LocalMachine\My while the NTDS
	// store is empty; "" closes the handshake without a certificate.
	Selected string
	// ProbeUnknown makes the local handshake fail (a timeout).
	ProbeUnknown bool
	// Leaves are the certificates in LocalMachine\My by fingerprint. Imports
	// of the double add theirs.
	Leaves map[string]workerchan.LeafFacts
	// Pending is an initialization the agent recorded and has not finished.
	Pending *workerchan.PendingInitialization
	// FailInitialize: an initialize_binding is refused with this reason,
	// nothing written. FailInitializeDetail goes with it as the report's
	// detail, and AfterFailInitialize, when set, changes the model as the
	// refusal is given (for example what port 636 serves after an undo).
	FailInitialize       string
	FailInitializeDetail string
	AfterFailInitialize  func(*LDAPS)
}

// refusal is an operation the agent refused with a reason and, optionally, a
// detail.
type refusal struct{ reason, detail string }

func (r refusal) Error() string { return "worker operation refused: " + r.reason }

// farm is what the agent answers about an AD FS farm that is not as it should be.
func (d *Double) farm(b workerchan.Binding) error {
	if b.Kind != workerchan.FederationBinding {
		return nil
	}
	if d.FarmUnreadable {
		return refusal{reason: "binding_adfs_farm_unreadable"}
	}
	if d.FarmStale != "" {
		return refusal{reason: "binding_adfs_node_differs", detail: d.FarmStale}
	}
	return nil
}

// EligibleLeaf is a leaf of LocalMachine\My that the agent may pin: a usable
// key, the DC's name, valid now and server authentication.
func EligibleLeaf(fingerprint string, managed bool) workerchan.LeafFacts {
	return workerchan.LeafFacts{Fingerprint: fingerprint, Present: true, HasKey: true, KeyUsable: true, NamesDC: true, ValidNow: true,
		Usage: workerchan.UsageServerAuth, Managed: managed}
}

// SetLDAPS gives the double a domain controller model.
func (d *Double) SetLDAPS(m *LDAPS) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if m != nil && m.Leaves == nil {
		m.Leaves = map[string]workerchan.LeafFacts{}
	}
	d.LDAPS = m
}

// LDAPSState returns a copy of the domain controller model.
func (d *Double) LDAPSState() LDAPS {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.LDAPS == nil {
		return LDAPS{}
	}
	out := *d.LDAPS
	out.NTDS = slices.Clone(d.LDAPS.NTDS)
	return out
}

// UpdateLDAPS changes the model under the double's lock.
func (d *Double) UpdateLDAPS(change func(*LDAPS)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	change(d.LDAPS)
}

// served is what port 636 serves now, and whether the handshake gave an
// answer at all.
func (m *LDAPS) served() (string, bool) {
	if m.ProbeUnknown {
		return "", false
	}
	if len(m.NTDS) > 0 {
		return m.NTDS[0], true
	}
	return m.Selected, true
}

func (m *LDAPS) leaf(fp string) workerchan.LeafFacts {
	if l, ok := m.Leaves[fp]; ok {
		l.Fingerprint = fp
		return l
	}
	return workerchan.LeafFacts{Fingerprint: fp}
}

// candidate is the agent's rule for a leaf Windows could select on its own:
// it names the controller by a SAN or, failing that, by its subject CN alone
// (cn_names_dc). Only the strict name makes a leaf pinnable.
func candidate(l workerchan.LeafFacts) bool {
	return l.Present && l.HasKey && (l.NamesDC || l.CNNamesDC) && l.ValidNow && (l.Usage == workerchan.UsageServerAuth || l.Usage == workerchan.UsageAny)
}

// cnNamesDC: the subject CN alone is the controller's name, compared as the
// agent does (case-insensitive, a trailing dot ignored).
func cnNamesDC(c *x509.Certificate, dc string) bool {
	cn := strings.TrimSuffix(c.Subject.CommonName, ".")
	return cn != "" && strings.EqualFold(cn, strings.TrimSuffix(dc, "."))
}

// preflight reads the binding as the agent does. Called with d.mu held.
func (d *Double) preflight(o workerchan.Operation) (workerchan.PreflightResult, error) {
	m := d.LDAPS
	if m == nil || o.Binding == nil || o.Binding.Params["dc_fqdn"] != m.DC {
		return workerchan.PreflightResult{}, errRefused
	}
	p := workerchan.PreflightResult{Consent: m.Consent, Pending: m.Pending,
		NTDS:    workerchan.NTDSStoreFacts{State: workerchan.StoreRead, Count: len(m.NTDS)},
		Machine: workerchan.MachineStoreFacts{State: workerchan.StoreRead}}
	for _, fp := range m.NTDS {
		if len(p.NTDS.Entries) < workerchan.MaxPreflightNTDSEntries {
			p.NTDS.Entries = append(p.NTDS.Entries, workerchan.NTDSEntry{Fingerprint: fp, HasKey: m.leaf(fp).HasKey})
		}
	}
	for _, fp := range slicesSortedKeys(m.Leaves) {
		if l := m.leaf(fp); candidate(l) {
			p.Machine.Count++
			if len(p.Machine.Candidates) < workerchan.MaxPreflightCandidates {
				p.Machine.Candidates = append(p.Machine.Candidates, l)
			}
		}
	}
	switch served, answered := m.served(); {
	case !answered:
		p.Probe.Outcome = workerchan.ProbeUnknown
	case served == "":
		p.Probe.Outcome = workerchan.ProbeClosedWithoutCertificate
	default:
		p.Probe = workerchan.LDAPSProbe{Outcome: workerchan.ProbeCertificate, Fingerprint: served}
		if m.CanSelectServed {
			allowed := true
			p.CanSelectServed = &allowed
		}
		l := m.leaf(served)
		p.Served = &l
	}
	if o.Fingerprint != "" {
		t := m.leaf(o.Fingerprint)
		p.Target = &t
	}
	return p, nil
}

// initialize writes the NTDS store as the agent does: only with the local
// consent, only when a fresh read still shows the approved intent, and an
// entry it already wrote is answered done. Called with d.mu held.
func (d *Double) initialize(o workerchan.Operation) error {
	m := d.LDAPS
	if m == nil || o.Binding == nil || o.Previous == nil || o.Binding.Params["dc_fqdn"] != m.DC {
		return errRefused
	}
	if !m.Consent && !(m.CanSelectServed && o.Initialize == workerchan.InitializeAdoptServed) {
		return refusal{reason: "worker_initialize_consent_required"}
	}
	if m.FailInitialize != "" {
		if m.AfterFailInitialize != nil {
			m.AfterFailInitialize(m)
		}
		return refusal{m.FailInitialize, m.FailInitializeDetail}
	}
	if served, _ := m.served(); len(m.NTDS) == 1 && m.NTDS[0] == o.Fingerprint && served == o.Fingerprint {
		return nil // done before: the same entry, served
	}
	fresh, err := d.preflight(workerchan.Operation{Kind: workerchan.PreflightBinding, Binding: o.Binding, Fingerprint: o.Fingerprint})
	if err != nil {
		return err
	}
	a := workerchan.Assess(fresh, o.Fingerprint)
	if a.State != o.Initialize || a.Baseline != *o.Previous || (o.Initialize == workerchan.InitializeFirstActivation && a.NeedsImport) {
		return refusal{reason: "binding_initialize_prestate_changed"}
	}
	if d.Faults.Lie == o.Kind {
		return nil
	}
	m.NTDS = []string{o.Fingerprint}
	d.Writes[o.Kind]++
	if _, ok := d.installed[o.Fingerprint]; ok && !d.Faults.StaleTLS {
		d.served = o.Fingerprint
	}
	return nil
}

// importedLeaf records an import in LocalMachine\My. Called with d.mu held.
func (d *Double) importedLeaf(c tls.Certificate) {
	if d.LDAPS == nil || c.Leaf == nil {
		return
	}
	now := d.Clock()
	usage := workerchan.UsageOther
	switch {
	case len(c.Leaf.ExtKeyUsage) == 0 && len(c.Leaf.UnknownExtKeyUsage) == 0:
		usage = workerchan.UsageAny
	case slices.Contains(c.Leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth):
		usage = workerchan.UsageServerAuth
	}
	fp := pki.Fingerprint(c.Leaf)
	names := c.Leaf.VerifyHostname(d.LDAPS.DC) == nil
	d.LDAPS.Leaves[fp] = workerchan.LeafFacts{Fingerprint: fp, Present: true, HasKey: c.PrivateKey != nil, KeyUsable: c.PrivateKey != nil,
		NamesDC: names, CNNamesDC: !names && cnNamesDC(c.Leaf, d.LDAPS.DC),
		ValidNow: !now.Before(c.Leaf.NotBefore) && now.Before(c.Leaf.NotAfter), Usage: usage, Managed: true}
}

// ldapsInventory answers an ordinary inventory of the LDAPS binding as the
// agent does: an empty NTDS store is no selection it could report, and an
// ordinary delivery never sets it up. Called with d.mu held.
func (d *Double) ldapsInventory(o workerchan.Operation) error {
	if d.LDAPS == nil {
		return nil
	}
	for _, b := range o.Bindings {
		if b.Kind == workerchan.LDAPSBinding && b.Params["dc_fqdn"] == d.LDAPS.DC && len(d.LDAPS.NTDS) == 0 {
			return refusal{reason: "binding_ldaps_store_empty"}
		}
	}
	return nil
}

func slicesSortedKeys(m map[string]workerchan.LeafFacts) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
