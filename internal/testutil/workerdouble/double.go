// Package workerdouble is a loopback TLS client and in-memory certificate store.
package workerdouble

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

type Faults struct {
	// Only limits the faults of a bind to one kind of binding.
	Only           string
	NeverPoll      bool
	DropLease      string
	DropReport     string
	Lie            string
	StaleTLS       bool
	RepeatReport   bool
	ReplayArtifact bool
	Refuse         string
	LoseArtifact   bool
	// FailAfterWrite names an operation kind whose write happens and is then
	// reported as failed, as the agent does when a check after the write fails.
	// Reason and Also are the codes it sends with that report.
	FailAfterWrite, Reason, Also string
	// Hold makes such a failed bind hold the binding: later binds of it are
	// refused until ReleaseHolds, as the agent does.
	Hold bool
	// RefuseReason and RefuseDetail go with the report of a Refuse.
	RefuseReason, RefuseDetail string
	// UnofferedDetails sends certificate details with every inventory, even
	// when the lease did not offer the certificate-details feature.
	UnofferedDetails bool
}

type Double struct {
	// ExtraRoles is the second role header of a worker from 1.1.40.
	ExtraRoles string
	// ServiceRoles is the role header of a worker from 1.1.41.
	ServiceRoles string
	// FarmWaits names the other servers of an AD FS farm that do not have the
	// new certificate yet, joined with a plus sign.
	FarmWaits string
	// ExchangeRefuses is why the agent changes no mail service of Exchange, and
	// ExchangeNames the service it names with that. A connector that names another
	// issuer or subject is a reason to import nothing.
	ExchangeRefuses, ExchangeNames string
	// ImportReplaces is what the last import for Exchange said that it replaces.
	ImportReplaces *string
	// SlowBinds is how many changes of a service the agent gives up before the
	// write, because the time of the lease is over. FarmUnreadable: a server of
	// the farm does not answer. FarmStale names servers with another certificate.
	SlowBinds      int
	FarmUnreadable bool
	FarmStale      string
	// Stopped: Network Policy Server does not run. BindEnds is the reason with
	// which its next change ends after the write: the service has stopped
	// (binding_nps_stopped), or the change is held (binding_nps_differs).
	Stopped  bool
	BindEnds string

	URL, Name string
	Source    string
	Clock     func() time.Time
	Roots     *x509.CertPool
	// RootName is the server name of its tenant's agent root, once the agent
	// uses it. RootReport is what it says about that root in a poll, and
	// RootOffer what the last answer brought.
	RootName, RootReport string
	RootOffer            []byte
	// ClockOff is how far its clock is from the right time, as it says it.
	ClockOff     time.Duration
	Key          *ecdsa.PrivateKey
	Receipt      string
	ID           string
	Peer         tls.Certificate
	Faults       Faults
	DNSChallenge bool
	// ADCS is what a current Windows agent says about certificate requests to AD CS
	// (workerchan.ADCSPermissionOn), empty for an agent that makes none. AskAgain is
	// the Retry-After of the last poll answer.
	ADCS, AskAgain         string
	PayloadVersion         string
	RoleReport, RolePolicy string
	RequestDestinations    string
	RequestStatus          string
	Linux                  *linuxbinding.HostScope
	Discovery              *workerchan.Discovery
	// CertificateDetails makes the double a newer agent: it adds display
	// details to an inventory report when, and only when, the lease's
	// response offered the certificate-details feature. False is an older
	// agent that ignores the feature.
	CertificateDetails bool
	// HeldBindings makes the double an agent that can say of one service in an
	// inventory that it holds a change. False is an older one, which refuses all.
	HeldBindings bool
	// LinuxServices is what a Linux agent found in service configurations. It
	// is reported only when the lease's response offered the feature.
	LinuxServices *workerchan.LinuxServices
	// Features is the Vernimp-Worker-Features value of the last poll answer.
	Features string
	// LDAPS models a domain controller for preflight_binding and
	// initialize_binding (ldaps.go); nil is an agent without them.
	LDAPS *LDAPS
	// TrustRoots is what the agent says about changing trusted roots, empty for
	// an older one. HostRoots are the trusted ones; true: this agent added it.
	// RootSource is the file that a Linux agent names for a root of somebody else.
	TrustRoots string
	// LocalKeys: the agent can make keys. MadeKeys has them by job, and
	// AlterRequest changes what it answers.
	LocalKeys    bool
	MadeKeys     map[string]LocalKey
	AlterRequest func(workerchan.KeyRequest, crypto.Signer) ([]byte, error)
	HostRoots    map[string]bool
	RootSource   string
	// Offers records, for every lease received, what it was and which
	// features its response named.
	Offers       []Offer
	Trace        []string
	Writes       map[string]int
	Last         Lease
	ReplayStatus int
	mu           sync.RWMutex
	installed    map[string]tls.Certificate
	owned        map[string]bool
	previous     map[string]string
	bound        map[string]string
	served       string
	held         map[string]bool
	wrote        map[string]string
}

type Lease struct {
	// Features is the Vernimp-Worker-Features value of the response that
	// carried this lease; it is not part of the lease body.
	Features  string `json:"-"`
	ID        string `json:"id"`
	Lease     string `json:"lease"`
	Seconds   int    `json:"lease_seconds"`
	Operation struct {
		workerchan.Operation
		Password         string            `json:"password"`
		Token            string            `json:"artifact_token"`
		Replaces         *string           `json:"replaces"`
		BindingPasswords map[string]string `json:"binding_passwords"`
	} `json:"operation"`
}

// Offer summarises one received lease: its kind, whether it was targeted
// (a fingerprint or selectors) and the features its response named.
type Offer struct {
	Kind     string
	Targeted bool
	Features string
}

// Offered reports whether the response that carried this lease named feature.
func (l Lease) Offered(feature string) bool { return offers(l.Features, feature) }

func (d *Double) record(l Lease) {
	d.Trace = append(d.Trace, l.Operation.Kind)
	d.Last = l
	d.Offers = append(d.Offers, Offer{Kind: l.Operation.Kind, Targeted: l.Operation.Fingerprint != "" || len(l.Operation.Bindings) > 0, Features: l.Features})
}

func New(url, name string, root *x509.Certificate, now func() time.Time) (*Double, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	return &Double{URL: url, Name: name, Clock: now, Roots: pool, Key: key, Receipt: base64.RawURLEncoding.EncodeToString(b[:]),
		Writes: map[string]int{}, installed: map[string]tls.Certificate{}, owned: map[string]bool{}, previous: map[string]string{}, bound: map[string]string{}}, nil
}

func (d *Double) Fingerprint() string {
	return pki.SPKIFingerprint(&x509.Certificate{RawSubjectPublicKeyInfo: mustSPKI(d.Key)})
}

func mustSPKI(k *ecdsa.PrivateKey) []byte {
	b, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		panic(err)
	}
	return b
}

func (d *Double) Request(ctx context.Context, path string, body any, peer *tls.Certificate) (int, []byte, error) {
	status, b, _, err := d.request(ctx, path, body, peer)
	return status, b, err
}

func (d *Double) request(ctx context.Context, path string, body any, peer *tls.Certificate) (int, []byte, http.Header, error) {
	var raw []byte
	if b, ok := body.([]byte); ok {
		raw = b
	} else {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			return 0, nil, nil, err
		}
	}
	t := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: d.Roots, ServerName: d.RootName, Time: d.Clock}, DisableKeepAlives: true}
	defer t.CloseIdleConnections()
	if d.Source != "" {
		t.DialContext = (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(d.Source)}}).DialContext
	}
	if peer != nil {
		t.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return peer, nil }
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, d.URL+path, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, nil, err
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Vernimp-Worker-Version", workerchan.Version)
	if d.RootName != "" {
		r.Host = d.RootName
	}
	if path == prefix+"poll" && d.RootReport != "" {
		r.Header.Set("Vernimp-Agent-Root", d.RootReport)
	}
	if d.RootReport != "" || d.RootName != "" { // an agent that knows both roots also says its time
		r.Header.Set("Vernimp-Agent-Time", d.Clock().Add(d.ClockOff).UTC().Format(time.RFC3339))
	}
	if path == prefix+"poll" && d.DNSChallenge {
		r.Header.Set("Vernimp-Worker-DNS", "1")
	}
	if path == prefix+"poll" && d.ADCS != "" {
		r.Header.Set("Vernimp-Agent-Enrollment", "1")
		r.Header.Set("Vernimp-Agent-Enrollment-Recovery", "1")
		r.Header.Set("Vernimp-Agent-Update", "1")
		r.Header.Set(workerchan.ADCSPermissionHeader, d.ADCS)
	}
	if path == prefix+"poll" && d.TrustRoots != "" {
		header := workerchan.TrustRootsHeader
		if d.Linux != nil {
			header = workerchan.LinuxTrustRootsHeader
		}
		r.Header.Set(header, d.TrustRoots)
	}
	if path == prefix+"poll" && d.LocalKeys {
		value := workerchan.WindowsLocalKeys
		if d.Linux != nil {
			value = "1"
		}
		r.Header.Set(workerchan.LocalKeysHeader, value)
	}
	if path == prefix+"poll" && d.PayloadVersion != "" {
		r.Header.Set("Vernimp-Worker-Payload", d.PayloadVersion)
		if d.RoleReport != "" {
			r.Header.Set("Vernimp-Windows-Roles", d.RoleReport)
		}
		if d.ExtraRoles != "" {
			r.Header.Set(workerchan.ExtraWindowsRolesHeader, d.ExtraRoles)
		}
		if d.ServiceRoles != "" {
			r.Header.Set(workerchan.ServiceWindowsRolesHeader, d.ServiceRoles)
		}
	}
	c := &http.Client{Transport: t, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(r)
	if err != nil {
		return 0, nil, nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, workerchan.MaxArtifact+1))
	if len(b) > workerchan.MaxArtifact {
		return res.StatusCode, nil, res.Header, errors.New("worker response is too large")
	}
	return res.StatusCode, b, res.Header, err
}

const prefix = "/worker/v1/"

func (d *Double) Enrol(ctx context.Context, code string) (int, error) {
	// Deliberately ask for a SAN outside the CA's permitted namespace. A
	// correct signer ignores it and does not certify a server name at all.
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"outside.example"}}, d.Key)
	if err != nil {
		return 0, err
	}
	status, raw, err := d.Request(ctx, prefix+"enrol", map[string]any{"hostname": d.Name, "code": code, "receipt": d.Receipt, "csr": csr}, nil)
	if err != nil || status != 202 {
		return status, err
	}
	var ans workerchan.Certificate
	if err = json.Unmarshal(raw, &ans); err != nil {
		return status, err
	}
	d.ID = ans.ID
	return status, nil
}

func (d *Double) Claim(ctx context.Context) (int, error) {
	status, raw, err := d.Request(ctx, prefix+"claim", map[string]string{"receipt": d.Receipt}, nil)
	if err != nil || status != 200 {
		return status, err
	}
	return status, d.accept(raw)
}

func (d *Double) Renew(ctx context.Context) (int, error) {
	status, raw, err := d.Request(ctx, prefix+"renew", struct{}{}, &d.Peer)
	if err != nil || status != 200 {
		return status, err
	}
	return status, d.accept(raw)
}

// UseRoot changes to the agent root that the server offered: it renews its
// identity over a connection that trusts only that root.
func (d *Double) UseRoot(ctx context.Context, der []byte) (int, error) {
	root, err := x509.ParseCertificate(der)
	if err != nil {
		return 0, err
	}
	pool, name := d.Roots, d.RootName
	d.Roots, d.RootName = x509.NewCertPool(), root.Subject.CommonName
	d.Roots.AddCert(root)
	status, err := d.Renew(ctx)
	if err != nil || status != 200 {
		d.Roots, d.RootName = pool, name
	}
	return status, err
}

func (d *Double) accept(raw []byte) error {
	var ans workerchan.Certificate
	if err := json.Unmarshal(raw, &ans); err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(ans.DER)
	if err != nil {
		return err
	}
	if leaf.Subject.CommonName != d.ID || ans.ID != d.ID || ans.State != "active" || pki.KeyMatchesCertificate(d.Key, leaf) != nil {
		return errors.New("unexpected worker identity")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: d.Roots, CurrentTime: d.Clock(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return err
	}
	d.Peer = tls.Certificate{Certificate: [][]byte{leaf.Raw}, Leaf: leaf, PrivateKey: d.Key}
	return nil
}

func (d *Double) Poll(ctx context.Context) (Lease, int, error) {
	if d.Faults.NeverPoll {
		return Lease{}, 204, nil
	}
	body := map[string]any{"agent_version": "1.0.0-test"}
	if d.Linux != nil {
		body["linux"] = d.Linux
	}
	status, raw, header, err := d.request(ctx, prefix+"poll", body, &d.Peer)
	d.Features, d.AskAgain = header.Get("Vernimp-Worker-Features"), header.Get("Retry-After")
	d.RolePolicy = header.Get("Vernimp-Windows-Roles")
	d.RootOffer, _ = base64.StdEncoding.DecodeString(header.Get("Vernimp-Agent-Root"))
	var l Lease
	if err == nil && status == 200 {
		err = json.Unmarshal(raw, &l)
		l.Features = d.Features
		if err == nil {
			err = l.Operation.Validate()
		}
		if err == nil {
			d.record(l)
		}
	}
	return l, status, err
}

func (d *Double) Fetch(ctx context.Context, l Lease) (int, []byte, error) {
	return d.Request(ctx, prefix+"artifact", map[string]string{"id": l.ID, "lease": l.Lease, "token": l.Operation.Token}, &d.Peer)
}

func (d *Double) Report(ctx context.Context, l Lease, result any, state string) (int, error) {
	status, _, err := d.Request(ctx, prefix+"report", map[string]any{"id": l.ID, "lease": l.Lease, "status": state, "result": result}, &d.Peer)
	return status, err
}

func (d *Double) Once(ctx context.Context) error {
	l, status, err := d.Poll(ctx)
	if err != nil {
		return err
	}
	if status == 204 {
		return nil
	}
	if status != 200 {
		return fmt.Errorf("poll status %d", status)
	}
	if d.Faults.Only != "" && (l.Operation.Binding == nil || l.Operation.Binding.Kind != d.Faults.Only) {
		all := d.Faults
		d.Faults = Faults{}
		defer func() { d.Faults = all }()
	}
	if d.Faults.DropLease == l.Operation.Kind {
		return nil
	}
	result, err := d.Apply(ctx, l)
	reportStatus := "ok"
	if err != nil {
		var refused refusal
		isRefusal := errors.As(err, &refused)
		if !isRefusal && !errors.Is(err, errRefused) && !errors.Is(err, errArtifactLost) && !errors.Is(err, errHeld) {
			return err
		}
		reason := map[string]any{}
		if isRefusal {
			reason["reason"] = refused.reason
			if refused.detail != "" {
				reason["detail"] = refused.detail
			}
		}
		if errors.Is(err, errHeld) {
			reason["reason"], reason["held"] = "binding_iis_write_held", true
			if b := l.Operation.Binding; b == nil || workerchan.ServiceTarget(b.Kind) {
				reason = map[string]any{"reason": "binding_service_changed"}
				if b != nil && b.Kind == workerchan.NPSBinding {
					reason["reason"] = "binding_nps_differs"
				}
			}
		}
		if errors.Is(err, errRefused) && d.Faults.RefuseReason != "" {
			reason["reason"] = d.Faults.RefuseReason
			if d.Faults.RefuseDetail != "" {
				reason["detail"] = d.Faults.RefuseDetail
			}
		}
		result, reportStatus = reason, "failed"
	} else if d.Faults.FailAfterWrite == l.Operation.Kind {
		reason := map[string]any{}
		if d.Faults.Reason != "" {
			reason["reason"] = d.Faults.Reason
		}
		if d.Faults.Also != "" {
			reason["also"] = []string{d.Faults.Also}
		}
		if d.Faults.Hold && l.Operation.Binding != nil {
			reason["held"] = true
			d.Hold(adapters.Binding{Kind: l.Operation.Binding.Kind, Params: l.Operation.Binding.Params})
		}
		result, reportStatus = reason, "failed"
	}
	if d.Faults.DropReport == l.Operation.Kind {
		return nil
	}
	status, err = d.Report(ctx, l, result, reportStatus)
	if err != nil {
		return err
	}
	if status != 204 {
		return fmt.Errorf("report status %d", status)
	}
	if d.Faults.RepeatReport {
		status, err = d.Report(ctx, l, result, reportStatus)
		if err != nil {
			return err
		}
		if status != 204 {
			return fmt.Errorf("repeated report status %d", status)
		}
	}
	return nil
}

var (
	errRefused      = errors.New("worker operation refused")
	errArtifactLost = errors.New("artifact answer lost")
	errHeld         = errors.New("worker holds this binding")
)

// Hold makes the host refuse binds of the binding, as after an earlier write on
// it that failed its check.
func (d *Double) Hold(b adapters.Binding) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.held == nil {
		d.held = map[string]bool{}
	}
	d.held[b.Key()] = true
}

// ReleaseHolds is the host administrator clearing the holds on the host.
func (d *Double) ReleaseHolds() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.held = nil
}

func (d *Double) Apply(ctx context.Context, l Lease) (any, error) {
	o := l.Operation.Operation
	if d.Faults.Refuse == o.Kind {
		return nil, errRefused
	}
	if o.Root != nil {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.HostRoots == nil {
			d.HostRoots = map[string]bool{}
		}
		added, trusted := d.HostRoots[o.Root.Fingerprint]
		if o.Root.Action == workerchan.RootInstall && !trusted {
			d.HostRoots[o.Root.Fingerprint], added, trusted = true, true, true
		} else if o.Root.Action == workerchan.RootRemove && added {
			delete(d.HostRoots, o.Root.Fingerprint)
			added, trusted = false, false
		}
		result := workerchan.RootResult{Trusted: &trusted, Added: &added}
		if trusted && !added {
			result.Source = d.RootSource
		}
		return result, nil
	}
	// As the agent: the first setup's kinds run only when the poll answer
	// offered them, and only on an agent that has them.
	if (o.Kind == workerchan.PreflightBinding || o.Kind == workerchan.InitializeBinding) &&
		(!l.Offered(workerchan.BindingInitializationFeature) || d.LDAPSState().DC == "") {
		return nil, errRefused
	}
	var imported tls.Certificate
	if o.Kind == workerchan.ImportPFX {
		d.mu.Lock()
		present := d.owned[o.Fingerprint] && d.installed[o.Fingerprint].PrivateKey != nil
		d.mu.Unlock()
		if present {
			return struct{}{}, nil
		}
		status, data, err := d.Fetch(ctx, l)
		if err != nil {
			return nil, err
		}
		if status != 200 {
			return nil, fmt.Errorf("artifact status %d", status)
		}
		if d.Faults.LoseArtifact {
			d.Faults.LoseArtifact = false
			clear(data)
			return nil, errArtifactLost
		}
		var key crypto.Signer
		var b pki.Bundle
		if o.LocalKey {
			key, b, err = d.joinLocalKey(data)
		} else {
			password := vault.SecretString(l.Operation.Password)
			key, b, err = pki.DecodePFX(data, password)
			password.Zero()
		}
		if errors.As(err, new(refusal)) {
			return nil, err
		}
		clear(data)
		if err != nil || pki.Fingerprint(b.Leaf) != o.Fingerprint || pki.KeyMatchesCertificate(key, b.Leaf) != nil {
			return nil, errors.New("artifact cannot be imported for this fingerprint")
		}
		imported = tls.Certificate{Certificate: [][]byte{b.Leaf.Raw}, PrivateKey: key, Leaf: b.Leaf}
		for _, x := range b.Chain {
			imported.Certificate = append(imported.Certificate, x.Raw)
		}
		if d.Faults.ReplayArtifact {
			d.ReplayStatus, _, err = d.Fetch(ctx, l)
			if err != nil {
				return nil, err
			}
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	key := func(b workerchan.Binding) string { return adapters.Binding{Kind: b.Kind, Params: b.Params}.Key() }
	switch o.Kind {
	case workerchan.Inventory:
		if err := d.ldapsInventory(o); err != nil {
			return nil, err
		}
		result := workerchan.InventoryResult{Certificates: []workerchan.Installed{}, Bindings: []workerchan.Selection{}}
		if o.Fingerprint == "" && len(o.Bindings) == 0 {
			result.Discovery = d.Discovery
		}
		want := map[string]bool{}
		for _, b := range o.Bindings {
			if err := d.farm(b); err != nil {
				return nil, err
			}
			// As the agent: it does not read a service whose change it holds, which fails the inventory.
			if workerchan.ServiceTarget(b.Kind) && d.held[key(b)] {
				if d.HeldBindings && offers(l.Features, workerchan.HeldBindingsFeature) {
					result.Bindings = append(result.Bindings, workerchan.Selection{Binding: b, Held: &workerchan.FailureReason{Reason: "binding_service_changed"}})
					continue
				}
				return nil, errHeld
			}
			fp := d.bound[key(b)]
			want[fp] = true
			result.Bindings = append(result.Bindings, workerchan.Selection{Binding: b, Fingerprint: fp})
		}
		details := d.Faults.UnofferedDetails || (d.CertificateDetails && offers(l.Features, workerchan.CertificateDetailsFeature))
		for fp, x := range d.installed {
			// A service selection is evidence of use, not ownership. A
			// targeted inventory without selectors requires the managed key.
			if o.Fingerprint == "" || want[fp] || (fp == o.Fingerprint && d.owned[fp] && x.PrivateKey != nil) {
				found := workerchan.Installed{Fingerprint: fp, NotAfter: x.Leaf.NotAfter}
				if details {
					found.Details = displayDetails(x.Leaf)
				}
				result.Certificates = append(result.Certificates, found)
			}
		}
		sort.Slice(result.Certificates, func(i, j int) bool { return result.Certificates[i].Fingerprint < result.Certificates[j].Fingerprint })
		if offers(l.Features, workerchan.LinuxServicesFeature) {
			result.LinuxServices = d.LinuxServices
		}
		return result, nil
	case workerchan.ReadBinding:
		if o.Fingerprint != "" && d.FarmWaits != "" {
			return nil, refusal{reason: "binding_adfs_node_not_ready", detail: d.FarmWaits}
		}
		if err := d.farm(*o.Binding); err != nil {
			return nil, err
		}
		if workerchan.ServiceTarget(o.Binding.Kind) && d.held[key(*o.Binding)] {
			return nil, errHeld
		}
		if o.Binding.Kind == workerchan.NPSBinding && d.Stopped {
			return nil, refusal{reason: "binding_nps_not_running"}
		}
		fp := d.bound[key(*o.Binding)]
		return workerchan.ReadResult{Fingerprint: &fp}, nil
	case workerchan.CreateRequest:
		return d.localKey(*o.Request)
	case workerchan.ImportPFX:
		if l.Operation.Replaces != nil {
			d.ImportReplaces = l.Operation.Replaces
		}
		if l.Operation.Replaces != nil && d.ExchangeRefuses == "binding_exchange_named" {
			return nil, refusal{reason: d.ExchangeRefuses, detail: d.ExchangeNames}
		}
		if d.Faults.Lie != o.Kind {
			d.installed[o.Fingerprint] = imported
			d.owned[o.Fingerprint] = true
			d.importedLeaf(imported)
			d.Writes[o.Kind]++
		}
	case workerchan.Bind:
		k := key(*o.Binding)
		if d.held[k] {
			return nil, errHeld
		}
		if o.Binding.Kind == workerchan.NPSBinding && d.Stopped {
			if d.bound[k] == o.Fingerprint {
				return nil, refusal{reason: cause.NetworkPolicyServerStopped}
			}
			return nil, refusal{reason: "binding_nps_not_running"}
		}
		if o.Binding.Kind == workerchan.ExchangeBinding && d.ExchangeRefuses != "" {
			return nil, refusal{reason: d.ExchangeRefuses, detail: d.ExchangeNames}
		}
		if workerchan.ServiceTarget(o.Binding.Kind) && d.SlowBinds > 0 {
			d.SlowBinds--
			return nil, refusal{reason: "lease_expired"}
		}
		old, recorded := d.previous[k]
		// As the agent: what it last wrote and is still selected is answered ok.
		repeated := d.bound[k] == o.Fingerprint && d.wrote[k] == o.Fingerprint
		if !d.owned[o.Fingerprint] && !repeated && (!recorded || old != o.Fingerprint) {
			return nil, errors.New("certificate is not owned or recorded as the previous selection")
		}
		if d.bound[k] == o.Fingerprint {
			break
		}
		if d.bound[k] != *o.Previous {
			return nil, errors.New("previous selection mismatch")
		}
		if _, exists := d.bound[k]; !exists {
			return nil, errors.New("binding missing")
		}
		if o.Fingerprint != "" && d.installed[o.Fingerprint].PrivateKey == nil {
			return nil, errors.New("certificate missing")
		}
		if d.Faults.Lie != o.Kind {
			d.previous[k] = d.bound[k]
			d.bound[k] = o.Fingerprint
			if d.wrote == nil {
				d.wrote = map[string]string{}
			}
			d.wrote[k] = o.Fingerprint
			d.Writes[o.Kind]++
			if !d.Faults.StaleTLS {
				d.served = o.Fingerprint
			}
		}
		if o.Binding.Kind == workerchan.NPSBinding && d.BindEnds != "" {
			ends := refusal{reason: d.BindEnds}
			if d.BindEnds = ""; ends.reason == cause.NetworkPolicyServerStopped {
				d.Stopped = true
			} else if d.held == nil {
				d.held = map[string]bool{k: true}
			} else {
				d.held[k] = true
			}
			return nil, ends
		}
	case workerchan.PreflightBinding:
		return d.preflight(o)
	case workerchan.InitializeBinding:
		if err := d.initialize(o); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("operation is not supported")
	}
	return struct{}{}, nil
}

func (d *Double) Seed(b adapters.Binding, c tls.Certificate) {
	d.mu.Lock()
	defer d.mu.Unlock()
	fp := pki.Fingerprint(c.Leaf)
	d.installed[fp] = c
	d.bound[b.Key()] = fp
	d.served = fp
}

// Select is somebody who selects an installed certificate by hand. Selected is
// the one that is selected now.
func (d *Double) Select(b adapters.Binding, fingerprint string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.bound[b.Key()] = fingerprint
}

func (d *Double) Selected(b adapters.Binding) string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.bound[b.Key()]
}

// ClearSelection models an existing binding with no certificate selected.
func (d *Double) ClearSelection(b adapters.Binding) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.bound[b.Key()] = ""
	d.served = ""
}

func (d *Double) TLSListener() (*httptest.Server, error) {
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	if d.Source != "" {
		_ = s.Listener.Close()
		l, err := net.Listen("tcp", net.JoinHostPort(d.Source, "0"))
		if err != nil {
			return nil, err
		}
		s.Listener = l
	}
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Time: d.Clock, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		d.mu.RLock()
		defer d.mu.RUnlock()
		crt, ok := d.installed[d.served]
		if !ok {
			return nil, errors.New("no certificate is bound")
		}
		return &crt, nil
	}}
	// A non-empty slice keeps httptest from installing its default cert. Go
	// consults GetCertificate on every handshake when Certificates is nil.
	d.mu.RLock()
	seed, ok := d.installed[d.served]
	d.mu.RUnlock()
	if !ok {
		_ = s.Listener.Close()
		return nil, errors.New("seed a TLS certificate before starting the listener")
	}
	s.TLS.Certificates = []tls.Certificate{seed}
	// The probe sets a DNS SNI, so GetCertificate chooses the live binding.
	s.StartTLS()
	return s, nil
}

// offers reports whether a Vernimp-Worker-Features value names feature.
func offers(features, feature string) bool {
	for _, f := range strings.Split(features, ",") {
		if strings.TrimSpace(f) == feature {
			return true
		}
	}
	return false
}

// displayDetails is what an agent shows of a leaf: the simple subject and
// issuer names and at most four DNS names, never keys or other identities.
func displayDetails(leaf *x509.Certificate) *workerchan.CertificateDetails {
	out := &workerchan.CertificateDetails{Name: leaf.Subject.CommonName, Issuer: leaf.Issuer.CommonName}
	for _, n := range leaf.DNSNames {
		if len(out.DNSNames) == workerchan.MaxDetailDNSNames {
			out.MoreDNSNames = true
			break
		}
		out.DNSNames = append(out.DNSNames, n)
	}
	return out
}
