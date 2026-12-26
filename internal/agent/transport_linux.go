//go:build linux

package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentproof"
	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"golang.org/x/sys/unix"
)

const linuxWireLease = 32 << 10
const linuxJSONLimit = 64 << 10

type linuxIdentity struct {
	ID          string    `json:"id,omitempty"`
	Receipt     string    `json:"receipt,omitempty"`
	Certificate []byte    `json:"certificate,omitempty"`
	Expiry      time.Time `json:"expiry,omitzero"`
	// Root is the root of the host's tenant, once the agent changed to it. It
	// replaces the pinned one, and is one file with the identity so that both
	// change together.
	Root []byte `json:"root,omitempty"`
}

func (id linuxIdentity) pending() bool {
	return id.Receipt != "" && len(id.Certificate) == 0 && id.Expiry.IsZero() && id.ID == ""
}

type linuxTransport struct {
	ctx              context.Context
	clock            clock.Clock
	config           linuxConfig
	state            string
	key              crypto.Signer
	root             *x509.Certificate
	host             string // of a tenant's root, instead of the server's name
	identity         linuxIdentity
	client           *http.Client
	lease            linuxLease
	report           *workerchan.Report
	delivery         linuxDelivery
	afterIdentity    func(action string, reply Reply) error
	clockOff         time.Duration // of this host's clock, 0 while it does not matter
	foreign          bool          // the server's certificate is of another root, not just at another time
	afterPoll        func(Reply) error
	withheld         func() // the server does not know units that the host allows
	receiptCursor    string
	receiptRetention bool
}

func openLinuxTransport(ctx context.Context, c clock.Clock, config linuxConfig, state string, rootPEM []byte, key crypto.Signer, id linuxIdentity) (*linuxTransport, error) {
	roots, err := pki.ParseCertificatesPEM(rootPEM)
	if err != nil || len(roots) != 1 || roots[0].CheckSignatureFrom(roots[0]) != nil {
		return nil, errors.New("invalid pinned installation root")
	}
	if len(id.Root) != 0 {
		if roots[0], err = linuxAgentRoot(id.Root); err != nil {
			return nil, err
		}
	}
	t := &linuxTransport{ctx: ctx, clock: c, config: config, state: state, key: key, root: roots[0], identity: id}
	if err := t.setClient(); err != nil {
		return nil, err
	}
	return t, nil
}

func linuxAgentRoot(der []byte) (*x509.Certificate, error) {
	root, err := x509.ParseCertificate(der)
	if err != nil || root.CheckSignatureFrom(root) != nil || internalca.AgentRootName(root) == "" {
		return nil, errors.New("invalid agent root of the tenant")
	}
	return root, nil
}

// setClient trusts the pinned root alone. When it is a tenant's, its name asks
// the server for it.
func (t *linuxTransport) setClient() error {
	t.host = internalca.AgentRootName(t.root)
	pool := x509.NewCertPool()
	pool.AddCert(t.root)
	tlsConfig := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, ServerName: t.host, Time: t.clock.Now}
	if len(t.identity.Certificate) != 0 {
		leaf, err := x509.ParseCertificate(t.identity.Certificate)
		if err != nil || pki.KeyMatchesCertificate(t.key, leaf) != nil || !leaf.NotAfter.Equal(t.identity.Expiry) {
			return errors.New("invalid stored agent identity")
		}
		tlsConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: t.key, Leaf: leaf}}
	}
	if t.client != nil {
		t.client.CloseIdleConnections()
	}
	t.client = &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return nil
}

var errLinuxServerCertificate = errors.New("worker request failed: the server certificate does not belong to the pinned root")

// linuxClockError: what the server sent is right, but not valid at the time of
// this host, whose clock is off by this much.
type linuxClockError time.Duration

func (e linuxClockError) Error() string {
	return "the clock of this computer is " + clock.Off(time.Duration(e)) + " the server's. Correct the time and try again"
}

// linuxClockOff reports a certificate of root that lacks nothing but the time,
// and the least by which the clock of this host is off then.
func linuxClockOff(leaf, root *x509.Certificate, now time.Time, options x509.VerifyOptions) (time.Duration, bool) {
	from, until := leaf.NotBefore, leaf.NotAfter
	if root.NotBefore.After(from) {
		from = root.NotBefore
	}
	if root.NotAfter.Before(until) {
		until = root.NotAfter
	}
	options.CurrentTime = until
	if now.Before(from) {
		options.CurrentTime = from
	} else if !now.After(until) {
		return 0, false
	}
	options.Roots = x509.NewCertPool()
	options.Roots.AddCert(root)
	if _, err := leaf.Verify(options); err != nil {
		return 0, false
	}
	return now.Sub(options.CurrentTime), true
}

// observeClock compares the clocks with the time that every answer of the server
// carries. Identities allow for a small difference.
func (t *linuxTransport) observeClock(header http.Header) {
	t.clockOff = 0
	if at, err := http.ParseTime(header.Get("Date")); err == nil {
		if off := t.clock.Now().Sub(at); off.Abs() > internalca.WorkerBackdate {
			t.clockOff = off.Round(time.Second)
		}
	}
}

type linuxResponse struct {
	status int
	header http.Header
	data   []byte
}

func (t *linuxTransport) request(ctx context.Context, method, action string, value any, headers http.Header, limit int64) (linuxResponse, error) {
	var result linuxResponse
	var body io.Reader
	if value != nil {
		raw, err := json.Marshal(value)
		if err != nil {
			return result, err
		}
		defer clear(raw)
		body = bytes.NewReader(raw)
	}
	r, err := http.NewRequestWithContext(ctx, method, t.config.Server+"/worker/v1/"+action, body)
	if err != nil {
		return result, err
	}
	for k, v := range headers {
		r.Header[k] = v
	}
	r.Host = t.host // "" stands for that of the address
	r.Header.Set("Vernimp-Worker-Version", workerchan.Version)
	r.Header.Set("Vernimp-Agent-Time", t.clock.Now().UTC().Format(time.RFC3339))
	if value != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	response, err := t.client.Do(r)
	if err != nil {
		var untrusted *tls.CertificateVerificationError
		if errors.As(err, &untrusted) {
			name := t.host
			if name == "" {
				name = r.URL.Hostname()
			}
			// A server certificate that has ended is more likely just that.
			off, ok := linuxClockOff(untrusted.UnverifiedCertificates[0], t.root, t.clock.Now(), x509.VerifyOptions{DNSName: name})
			t.foreign = !ok
			if ok && off < 0 {
				t.clockOff = off
				return result, linuxClockError(off)
			}
			return result, errLinuxServerCertificate
		}
		return result, errors.New("worker request failed")
	}
	defer response.Body.Close()
	t.observeClock(response.Header)
	result.status, result.header = response.StatusCode, response.Header
	if limit == 0 || result.status != http.StatusOK && result.status != http.StatusAccepted {
		return result, nil
	}
	result.data, err = io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || int64(len(result.data)) > limit {
		clear(result.data)
		return linuxResponse{}, errors.New("worker response could not be read")
	}
	return result, nil
}

func (t *linuxTransport) exchange(req Request, timeout time.Duration) (Reply, error) {
	ctx, cancel := clock.WithTimeout(t.ctx, min(time.Duration(req.BudgetMS)*time.Millisecond, timeout))
	defer cancel()
	switch req.Action {
	case "poll":
		return t.poll(ctx, req)
	case "claim", "renew":
		reply, err := t.receiveIdentity(ctx, req.Action)
		if err == nil && t.afterIdentity != nil {
			err = t.afterIdentity(req.Action, reply)
		}
		return reply, err
	case "root":
		return t.changeRoot(ctx, req.AgentRoot)
	case "execute":
		report := t.delivery.execute(ctx, req.Mode, t.lease)
		t.report = &report
		return Reply{HasReport: true, Failed: report.Status == "failed"}, nil
	case "report":
		r, err := t.request(ctx, http.MethodPost, "report", t.report, nil, 0)
		if o := t.lease.Operation.Operation; err == nil && r.status == http.StatusNoContent && o.Kind == workerchan.Bind && o.Binding != nil {
			// The server has the outcome. If the file stays, the next attempt
			// repeats the refusal once and does not touch the service.
			raw, _ := json.Marshal(*o.Binding)
			_ = t.delivery.files.reported(string(raw))
		}
		return linuxReply(r, err), nil
	case "finish":
		t.lease, t.report = linuxLease{}, nil
		return Reply{Status: http.StatusNoContent}, nil
	default:
		return Reply{}, errors.New("unknown agent exchange action")
	}
}

func linuxReply(r linuxResponse, err error) Reply {
	var wrong linuxClockError
	if errors.As(err, &wrong) {
		return Reply{Failure: "clock", RootFailure: "clock"}
	}
	if err != nil {
		return Reply{Failure: "transport"}
	}
	delay, _ := strconv.Atoi(r.header.Get("Retry-After"))
	return Reply{Status: r.status, RetryAfter: max(0, min(delay, 600))}
}

// observeFeatures leaves units without a live check out of the next polls while
// the server does not name them among its features. VERNIMP names its features
// in every response, also when it refuses a poll. A response without the list,
// such as one of a proxy, says nothing about the server.
func (t *linuxTransport) observeFeatures(header http.Header) {
	names := strings.Join(header.Values("Vernimp-Worker-Features"), ",")
	if names == "" {
		return
	}
	offers := func(feature string) bool {
		return slices.ContainsFunc(strings.Split(names, ","), func(name string) bool { return strings.TrimSpace(name) == feature })
	}
	before := t.config.withheld
	t.config.withheld = false
	if len(t.config.advertise(runtime.GOARCH).UncheckedUnits) == 0 {
		return
	}
	t.config.withheld = !offers(workerchan.UncheckedUnitsFeature)
	if t.config.withheld && !before && t.withheld != nil {
		t.withheld()
	}
}

func (t *linuxTransport) poll(ctx context.Context, req Request) (Reply, error) {
	body := struct {
		Version            string             `json:"agent_version"`
		Linux              linuxAdvertisement `json:"linux"`
		ReceiptKeys        []string           `json:"linux_receipt_keys,omitempty"`
		ReceiptQuarantined bool               `json:"linux_receipt_quarantined,omitempty"`
	}{Version: req.Version, Linux: t.config.advertise(runtime.GOARCH), ReceiptQuarantined: t.delivery.files.receiptQuarantined()}
	if t.receiptRetention {
		keys, err := t.delivery.files.receiptKeys()
		if err != nil {
			return Reply{}, err
		}
		index, found := slices.BinarySearch(keys, t.receiptCursor)
		if found {
			index++
		}
		if index == len(keys) {
			index = 0
		}
		body.ReceiptKeys = keys[index:min(index+workerchan.LinuxReceiptBatch, len(keys))]
	}
	headers := make(http.Header)
	headers.Set(workerchan.LinuxTrustRootsHeader, t.delivery.trust.report())
	headers.Set(workerchan.LocalKeysHeader, "1")
	if req.AgentRoot != "" {
		headers.Set("Vernimp-Agent-Root", req.AgentRoot)
	}
	if req.AgentUpdates {
		headers.Set("Vernimp-Agent-Update", "1")
	}
	if req.RollbackRefused {
		headers.Set("Vernimp-Agent-Rollback-Refused", req.UpdateID)
	} else if req.UpdateID != "" {
		headers.Set("Vernimp-Agent-Update-ID", req.UpdateID)
		if req.RolledBack {
			headers.Set("Vernimp-Agent-Update-Result", "rolled_back")
		}
		if req.Committed {
			headers.Set("Vernimp-Agent-Update-Committed", "1")
		}
	}
	t.lease = linuxLease{}
	r, err := t.request(ctx, http.MethodPost, "poll", body, headers, linuxWireLease)
	defer clear(r.data)
	t.observeFeatures(r.header)
	answer := linuxReply(r, err)
	answer.ClockOffset = int64(t.clockOff / time.Second)
	if r.status == http.StatusOK || r.status == http.StatusNoContent {
		if modes := r.header.Values("Vernimp-Worker-Mode"); len(modes) == 1 {
			answer.Mode = consoleMode(modes[0])
		}
		answer.ConsoleURL = r.header.Get("Vernimp-Console-URL")
		answer.UpdatePolicy = updatePolicy(r.header.Get("Vernimp-Agent-Update-Policy"))
		answer.AgentRoot = r.header.Get("Vernimp-Agent-Root")
		answer.UpdateAck = r.header.Get("Vernimp-Agent-Update-Ack")
		answer.RequestCode = requestCodeValue(r.header.Values(requestCodeHeader))
		if r.status == http.StatusOK {
			var lease linuxLease
			if json.Unmarshal(r.data, &lease) != nil || !linuxWireID(lease.ID) || !linuxWireID(lease.Lease) {
				return Reply{Failure: "transport"}, nil
			}
			if lease.Operation.Kind == workerchan.AgentUpdate && lease.Operation.AgentUpdate != nil {
				x := lease.Operation.AgentUpdate
				target := updateTarget{ID: lease.ID, Version: x.Version, SHA256: x.SHA256, RollbackOverrideSHA256: r.header.Get("Vernimp-Agent-Rollback-Override")}
				if !target.valid() {
					return Reply{Failure: "transport"}, nil
				}
				answer.Update = &target
			}
			for _, feature := range strings.Split(r.header.Get("Vernimp-Worker-Features"), ",") {
				switch strings.TrimSpace(feature) {
				case "extended-discovery":
					lease.extendedDiscovery = true
				case workerchan.CertificateDetailsFeature:
					lease.certificateDetails = true
				case workerchan.LinuxServicesFeature:
					lease.linuxServices = true
				}
			}
			answer.LeaseSeconds, t.lease = lease.Seconds, lease
		}
		removed := r.header.Values(workerchan.LinuxRemovedReceiptsHeader)
		t.receiptRetention = len(removed) == 1
		if t.receiptRetention && len(body.ReceiptKeys) > 0 {
			keys := strings.Split(removed[0], ",")
			if len(keys) <= workerchan.LinuxReceiptBatch && !slices.ContainsFunc(keys, func(key string) bool {
				return !slices.Contains(body.ReceiptKeys, key)
			}) {
				if err := t.delivery.files.pruneReceipts(keys); err != nil {
					return Reply{}, err
				}
			}
			t.receiptCursor = body.ReceiptKeys[len(body.ReceiptKeys)-1]
		}
	}
	if t.afterPoll != nil {
		if err := t.afterPoll(answer); err != nil {
			return Reply{}, err
		}
	}
	return answer, nil
}

func (t *linuxTransport) fetch(ctx context.Context, lease linuxLease) ([]byte, error) {
	body := map[string]string{"id": lease.ID, "lease": lease.Lease, "token": lease.Operation.Token}
	r, err := t.request(ctx, http.MethodPost, "artifact", body, nil, workerchan.MaxArtifact)
	if err != nil || r.status != http.StatusOK {
		return nil, errors.New("artifact request refused")
	}
	return r.data, nil
}

func (t *linuxTransport) download(ctx context.Context, target updateTarget) ([]byte, error) {
	if t.lease.ID != target.ID {
		return nil, errors.New("agent update lease changed")
	}
	headers := make(http.Header)
	headers.Set("Vernimp-Agent-Lease", t.lease.Lease)
	r, err := t.request(ctx, http.MethodGet, "agent/"+target.Version, nil, headers, agentrelease.MaxBinary)
	if err != nil || r.status != http.StatusOK || r.header.Get("Vernimp-Agent-SHA256") != target.SHA256 {
		return nil, errors.New("agent update download refused")
	}
	return r.data, nil
}

// proof fetches the publisher proof for the leased update. The bytes are
// verified by the updater with this host's own pins, never trusted here.
func (t *linuxTransport) proof(ctx context.Context, target updateTarget) ([]byte, error) {
	if t.lease.ID != target.ID {
		return nil, errors.New("agent update lease changed")
	}
	headers := make(http.Header)
	headers.Set("Vernimp-Agent-Lease", t.lease.Lease)
	r, err := t.request(ctx, http.MethodGet, "agent-proof/"+target.Version, nil, headers, agentproof.MaxWire)
	if err != nil || r.status != http.StatusOK {
		return nil, errors.New("agent update publisher proof refused")
	}
	return r.data, nil
}

func linuxWireID(s string) bool {
	if len(s) == 0 || len(s) > 80 {
		return false
	}
	for _, r := range s {
		if r != '_' && (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func (t *linuxTransport) receiveIdentity(ctx context.Context, action string) (Reply, error) {
	next, answer, err := t.fetchIdentity(ctx, action)
	if err != nil || answer.Status != http.StatusOK {
		return answer, err
	}
	next.Root = t.identity.Root
	return answer, t.useIdentity(next, t.root)
}

// fetchIdentity changes nothing on this host.
func (t *linuxTransport) fetchIdentity(ctx context.Context, action string) (linuxIdentity, Reply, error) {
	var next linuxIdentity
	body := map[string]string{}
	if action == "claim" {
		body["receipt"] = t.identity.Receipt
	}
	r, err := t.request(ctx, http.MethodPost, action, body, nil, 24<<10)
	answer := linuxReply(r, err)
	answer.ClockOffset = int64(t.clockOff / time.Second)
	if errors.Is(err, errLinuxServerCertificate) {
		answer.RootFailure = "certificate"
	}
	if answer.Status != http.StatusOK {
		return next, answer, nil
	}
	var received workerchan.Certificate
	if json.Unmarshal(r.data, &received) != nil || !linuxWireID(received.ID) || (t.identity.ID != "" && received.ID != t.identity.ID) || received.State != "active" {
		return next, Reply{}, errors.New("worker returned invalid identity")
	}
	leaf, err := x509.ParseCertificate(received.DER)
	if err != nil || len(received.DER) == 0 || !leaf.NotAfter.Equal(received.NotAfter) || pki.KeyMatchesCertificate(t.key, leaf) != nil || leaf.Subject.CommonName != received.ID {
		return next, Reply{}, errors.New("worker certificate did not match agent identity")
	}
	roots := x509.NewCertPool()
	roots.AddCert(t.root)
	options := x509.VerifyOptions{Roots: roots, CurrentTime: t.clock.Now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if off, ok := linuxClockOff(leaf, t.root, t.clock.Now(), options); ok {
		// It would not work here. The host keeps what it has and asks again.
		if t.clockOff == 0 {
			t.clockOff = off
		}
		return next, Reply{Failure: "clock", RootFailure: "clock", ClockOffset: int64(t.clockOff / time.Second)}, nil
	}
	if _, err := leaf.Verify(options); err != nil {
		return next, Reply{}, errors.New("worker certificate is outside the pinned installation")
	}
	answer.Expiry = received.NotAfter
	return linuxIdentity{ID: received.ID, Certificate: received.DER, Expiry: received.NotAfter}, answer, nil
}

// useIdentity commits the identity, and the root it belongs to, with one file.
func (t *linuxTransport) useIdentity(next linuxIdentity, root *x509.Certificate) error {
	if err := linuxWriteJSON(filepath.Join(t.state, "identity.json"), next); err != nil {
		return err
	}
	t.identity, t.root = next, root
	return t.setClient()
}

// changeRoot fetches an identity over a connection that trusts only the offered
// root of the host's tenant. Everything short of storing both leaves the agent
// on the root it has.
func (t *linuxTransport) changeRoot(ctx context.Context, offer string) (Reply, error) {
	refused := Reply{Failure: "transport", RootFailure: "certificate"}
	der, err := base64.StdEncoding.DecodeString(offer)
	if err != nil {
		return refused, nil
	}
	root, err := linuxAgentRoot(der)
	if err != nil {
		return refused, nil
	}
	trial := linuxTransport{clock: t.clock, config: t.config, key: t.key, root: root, identity: t.identity}
	if err := trial.setClient(); err != nil {
		return Reply{}, err
	}
	defer trial.client.CloseIdleConnections()
	next, answer, err := trial.fetchIdentity(ctx, "renew")
	t.clockOff, answer.ClockOffset = trial.clockOff, int64(trial.clockOff/time.Second)
	if err != nil {
		return refused, nil
	}
	if answer.Status != http.StatusOK {
		return answer, nil
	}
	next.Root = der
	return answer, t.useIdentity(next, root)
}

func linuxLoadIdentity(state string) (crypto.Signer, linuxIdentity, error) {
	var id linuxIdentity
	data, err := linuxReadPrivate(filepath.Join(state, "identity.json"), 24<<10)
	if err != nil {
		return nil, id, err
	}
	defer clear(data)
	if json.Unmarshal(data, &id) != nil || (len(id.Certificate) == 0 && id.Receipt == "") {
		return nil, id, errors.New("invalid agent identity state")
	}
	key, err := linuxLoadIdentityKey(state)
	return key, id, err
}

func linuxLoadIdentityKey(state string) (crypto.Signer, error) {
	pem, err := linuxReadPrivate(filepath.Join(state, "identity.pem"), 4096)
	if err != nil {
		return nil, err
	}
	defer clear(pem)
	secret := vault.NewSecret(pem)
	defer secret.Zero()
	return pki.ParsePKCS8(secret)
}

func linuxLoadJSON(path string, value any) error {
	raw, err := linuxReadPrivate(path, linuxJSONLimit)
	if err != nil {
		return err
	}
	defer clear(raw)
	if json.Unmarshal(raw, value) != nil {
		return errors.New("invalid protected agent state")
	}
	return nil
}

func linuxReadPrivate(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > limit || !linuxOwned(info) {
		return nil, errors.New("unprotected agent file")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !os.SameFile(info, st) || st.Mode().Perm() != 0600 || !linuxOwned(st) {
		return nil, errors.New("agent file changed")
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, errors.New("invalid agent file length")
	}
	return raw, nil
}
