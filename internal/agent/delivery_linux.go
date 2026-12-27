//go:build linux

package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/leafnames"
	"github.com/Rismondo-NET/VERNIMP/internal/linuxservices"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

const linuxCachePurpose = "linux-agent-import"

var errLinuxPassword = errors.New("linux_password_unavailable")
var errLinuxChain = errors.New("linux_chain_not_allowed")
var errLinuxCA = errors.New("linux_first_certificate_is_ca")
var errLinuxNoWayBack = errors.New("linux_previous_files_not_restorable")

type linuxLease struct {
	extendedDiscovery  bool
	certificateDetails bool
	linuxServices      bool
	ID                 string `json:"id"`
	Lease              string `json:"lease"`
	Seconds            int    `json:"lease_seconds"`
	Operation          struct {
		workerchan.Operation
		Password         string            `json:"password"`
		Token            string            `json:"artifact_token"`
		BindingPasswords map[string]string `json:"binding_passwords"`
	} `json:"operation"`
}

type linuxDelivery struct {
	clock        clock.Clock
	files        linuxFiles
	units        map[string]linuxUnit
	left         map[string]json.RawMessage // see linuxConfig
	servicesOff  bool
	trust        linuxTrust
	vault        *vault.Vault
	fetch        func(context.Context, linuxLease) ([]byte, error)
	cacheChanged chan struct{}
	// cacheMu keeps the cleanup apart from an import or a request, from the look
	// at what is stored to the last change. It is not held during a download.
	cacheMu *sync.Mutex
}

func (d linuxDelivery) execute(ctx context.Context, mode string, lease linuxLease) workerchan.Report {
	r := workerchan.Report{ID: lease.ID, Lease: lease.Lease, Status: "failed"}
	result, code := d.operation(ctx, mode, lease)
	if code == "" {
		r.Status = "ok"
		if result == nil {
			result = struct{}{}
		}
	} else {
		if _, ok := result.(workerchan.FailureReason); !ok {
			result = workerchan.FailureReason{Reason: code}
		}
	}
	r.Result, _ = json.Marshal(result)
	return r
}

func (d linuxDelivery) operation(ctx context.Context, mode string, lease linuxLease) (any, string) {
	o := lease.Operation.Operation
	if o.Validate() != nil || ctx.Err() != nil {
		return nil, "operation_failed"
	}
	switch o.Kind {
	case workerchan.Inventory:
		inv, err := d.inventory(ctx, lease)
		return inv, linuxFailure(err, "operation_failed")
	case workerchan.ReadBinding:
		leaf, err := d.selected(ctx, *o.Binding, lease.Operation.BindingPasswords)
		fp := linuxFingerprint(leaf)
		return workerchan.ReadResult{Fingerprint: &fp}, linuxFailure(err, "operation_failed")
	case workerchan.ReadRoot:
		return d.trust.look(ctx, o.Root.Fingerprint, consoleMode(mode) == modeDeliver)
	}
	// This check precedes the artifact request and every mutating local path.
	if consoleMode(mode) != modeDeliver {
		return nil, "worker_read_only"
	}
	switch o.Kind {
	case workerchan.ImportPFX:
		return nil, linuxFailure(d.importPFX(ctx, lease), "pfx_failed")
	case workerchan.CreateRequest:
		result, err := d.createRequest(*o.Request)
		return result, linuxFailure(err, "operation_failed")
	case workerchan.TrustRoot:
		return d.trust.change(ctx, *o.Root)
	case workerchan.Bind:
		err := d.bind(ctx, o, lease.Operation.BindingPasswords)
		code := linuxFailure(err, "binding_failed")
		var test linuxConfigFailure
		if errors.As(err, &test) {
			return workerchan.FailureReason{Reason: code, Detail: test.detail}, code
		}
		return nil, code
	default:
		return nil, "operation_failed"
	}
}

func linuxFailure(err error, fallback string) string {
	if err == nil {
		return ""
	}
	for _, known := range []error{errLinuxPath, errLinuxUnit, errLinuxConfigTest, errLinuxUnknown, errLinuxActivation, errLinuxDrift, errLinuxCA, errLinuxNoWayBack, errLinuxPassword, errLinuxOwnership, errLinuxChain, errLinuxContainer, errLinuxKeyMissing, errLinuxKeyUnreadable, errLinuxNotSeen, errDatabasePending, errDatabaseAttention} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return fallback
}

func linuxFingerprint(c *x509.Certificate) string {
	if c == nil {
		return ""
	}
	return pki.Fingerprint(c)
}

func linuxValidLeaf(key crypto.Signer, b pki.Bundle, fp string, t time.Time) bool {
	if b.Leaf == nil || linuxFingerprint(b.Leaf) != fp || b.Leaf.IsCA || t.Before(b.Leaf.NotBefore) || !t.Before(b.Leaf.NotAfter) || pki.KeyMatchesCertificate(key, b.Leaf) != nil {
		return false
	}
	if len(b.Leaf.ExtKeyUsage)+len(b.Leaf.UnknownExtKeyUsage) == 0 {
		return true
	}
	for _, use := range b.Leaf.ExtKeyUsage {
		if use == x509.ExtKeyUsageServerAuth {
			return true
		}
	}
	return false
}

func linuxValidChain(leaf *x509.Certificate, chain []*x509.Certificate) bool {
	// Only the server can strip an uploaded root. A root arriving on
	// the wire or in a locally managed service file remains a refusal.
	service, err := workerchan.LinuxServiceChain(leaf, chain)
	return err == nil && len(service) == len(chain)
}

// Prove that every PEM block belongs to the expected file role. The general
// certificate parser deliberately skips non-certificate PEM blocks.
func linuxMatchesPEM(role string, data []byte, leaf *x509.Certificate) bool {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return role == "chain"
	}
	var certs []*x509.Certificate
	var key []byte
	for len(data) > 0 {
		start := []byte("-----BEGIN ")
		block, rest := pem.Decode(data)
		if block == nil || !bytes.HasPrefix(data, start) || bytes.Count(data[:len(data)-len(rest)], start) != 1 {
			return false
		}
		switch block.Type {
		case "CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return false
			}
			certs = append(certs, cert)
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
			if key != nil {
				return false
			}
			key = data[:len(data)-len(rest)]
		default:
			return false
		}
		data = bytes.TrimSpace(rest)
	}
	if (role == "key" || role == "combined") != (key != nil) {
		return false
	}
	if key != nil {
		if _, err := tls.X509KeyPair(pki.EncodeCertificatesPEM(leaf), key); err != nil {
			return false
		}
	}
	switch role {
	case "key":
		return len(certs) == 0
	case "chain":
		return linuxValidChain(leaf, certs)
	case "certificate":
		return len(certs) == 1 && certs[0].Equal(leaf)
	case "fullchain", "combined":
		return len(certs) > 0 && certs[0].Equal(leaf) && linuxValidChain(leaf, certs[1:])
	}
	return false
}

func linuxOwnsOutput(path, role string, current linuxSnapshot, last linuxTransaction, leaf *x509.Certificate, password vault.Secret) bool {
	if current.Digest == "" || slices.ContainsFunc(last.Changes, func(c linuxChange) bool {
		return c.Path == path && current.matches(c.After)
	}) {
		return true
	}
	if leaf == nil {
		return false
	}
	if role == "pkcs12" {
		key, bundle, err := pki.DecodePFX(current.Data, password)
		return err == nil && bundle.Leaf.Equal(leaf) && pki.KeyMatchesCertificate(key, leaf) == nil && linuxValidChain(leaf, bundle.Chain)
	}
	return linuxMatchesPEM(role, current.Data, leaf)
}

func (d linuxDelivery) cachePath(fp string) string {
	return filepath.Join(d.files.state, "object-"+fp+".json")
}

func (d linuxDelivery) pruneExpiredObjects() (time.Duration, error) {
	d.cacheMu.Lock()
	defer d.cacheMu.Unlock()
	entries, err := os.ReadDir(d.files.state)
	if err != nil {
		return time.Minute, err
	}
	now := d.clock.Now()
	delay := time.Hour
	inUse, unread := map[string]bool{}, false
	for _, entry := range entries {
		fp := strings.TrimSuffix(strings.TrimPrefix(entry.Name(), "object-"), ".json")
		if entry.IsDir() || entry.Name() != "object-"+fp+".json" || !agentrelease.ValidSHA256(fp) {
			continue
		}
		material, err := d.openImported(fp)
		clear(material.Key)
		bundle, invalid := pki.ParseBundle(material.PEM)
		if err != nil || invalid != nil || linuxFingerprint(bundle.Leaf) != fp {
			unread = true
			continue
		}
		if until := bundle.Leaf.NotAfter.Sub(now); until > 0 {
			delay = min(delay, until)
			inUse[material.Job] = true
			continue
		}
		if err := linuxRemove(d.cachePath(fp)); err != nil {
			return min(delay, time.Minute), err
		}
	}
	// A pair that cannot be read can be from any order, so every key stays.
	for _, entry := range entries {
		if job, ok := linuxLocalKeyJob(entry); ok && !unread && !inUse[job] {
			if err := d.pruneLocalKey(entry, job); err != nil {
				return min(delay, time.Minute), err
			}
		}
	}
	return max(0, delay-d.clock.Now().Sub(now)), nil
}

func (d linuxDelivery) reapExpiredObjects(ctx context.Context, log func(string)) {
	for ctx.Err() == nil {
		delay, err := d.pruneExpiredObjects()
		if err != nil {
			log("linux_expired_cache_cleanup_failed")
		}
		select {
		case <-ctx.Done():
		case <-d.cacheChanged:
		case <-d.clock.After(delay):
		}
	}
}

type linuxImported struct {
	PEM []byte `json:"pem"`
	Key []byte `json:"key"`
	// Job is the order that a key was made here for. Its file stays as long as
	// this pair: a server that was restored can ask for the request again.
	Job string `json:"job,omitempty"`
}

// openImported reads a stored pair as it is. The caller clears the key.
func (d linuxDelivery) openImported(fp string) (linuxImported, error) {
	var material linuxImported
	if !agentrelease.ValidSHA256(fp) {
		return material, workerchan.ErrInvalid
	}
	data, err := linuxReadPrivate(d.cachePath(fp), 6<<20)
	if err != nil {
		return material, err
	}
	var sealed vault.Sealed
	if json.Unmarshal(data, &sealed) != nil {
		return material, workerchan.ErrInvalid
	}
	value, err := d.vault.Open(fp, linuxCachePurpose, sealed)
	if err != nil {
		return material, err
	}
	defer value.Zero()
	if json.Unmarshal(value.Reveal(), &material) != nil {
		return material, workerchan.ErrInvalid
	}
	return material, nil
}

func (d linuxDelivery) imported(fp string) (crypto.Signer, pki.Bundle, error) {
	var bundle pki.Bundle
	material, err := d.openImported(fp)
	defer clear(material.Key)
	if err != nil {
		return nil, bundle, err
	}
	bundle, err = pki.ParseBundle(material.PEM)
	if err != nil {
		return nil, bundle, err
	}
	secret := vault.NewSecret(material.Key)
	defer secret.Zero()
	key, err := pki.ParsePKCS8(secret)
	if err != nil || !linuxValidLeaf(key, bundle, fp, d.clock.Now()) {
		return nil, bundle, workerchan.ErrInvalid
	}
	if !linuxValidChain(bundle.Leaf, bundle.Chain) {
		return nil, bundle, errLinuxChain
	}
	return key, bundle, nil
}

func (d linuxDelivery) importPFX(ctx context.Context, lease linuxLease) error {
	fp := lease.Operation.Fingerprint
	if _, _, err := d.imported(fp); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	data, err := d.fetch(ctx, lease)
	if err != nil {
		return err
	}
	defer clear(data)
	d.cacheMu.Lock()
	defer d.cacheMu.Unlock()
	var key crypto.Signer
	var bundle pki.Bundle
	var job string
	if lease.Operation.LocalKey {
		if bundle, err = pki.ParseBundle(data); err == nil {
			job, key, err = d.findLocalKey(func(k crypto.Signer) bool { return pki.KeyMatchesCertificate(k, bundle.Leaf) == nil })
		}
		if errors.Is(err, errLinuxKeyMissing) || errors.Is(err, errLinuxKeyUnreadable) {
			return err
		}
	} else {
		password := vault.SecretString(lease.Operation.Password)
		defer password.Zero()
		key, bundle, err = pki.DecodePFX(data, password)
	}
	if err != nil || !linuxValidLeaf(key, bundle, fp, d.clock.Now()) {
		return workerchan.ErrInvalid
	}
	if !linuxValidChain(bundle.Leaf, bundle.Chain) {
		return errLinuxChain
	}
	secret, err := pki.MarshalPKCS8(key)
	if err != nil {
		return err
	}
	defer secret.Zero()
	material, err := json.Marshal(linuxImported{PEM: bundle.PEM(), Key: secret.Reveal(), Job: job})
	if err != nil {
		return err
	}
	defer clear(material)
	value := vault.NewSecret(material)
	defer value.Zero()
	sealed, err := d.vault.Seal(fp, linuxCachePurpose, value)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// No external effect. The object name, leaf identity and key are checked
	// before the atomic commit and read back again before any subsequent bind.
	if err := linuxWriteJSON(d.cachePath(fp), sealed); err != nil {
		return err
	}
	select {
	case d.cacheChanged <- struct{}{}:
	default:
	}
	return nil
}

func (d linuxDelivery) selector(b workerchan.Binding) (linuxbinding.Selection, linuxUnit, error) {
	s, err := linuxbinding.Parse(b.Kind, b.Params)
	if err != nil {
		return s, linuxUnit{}, err
	}
	unit := d.units[s.Unit]
	if s.Unit != "" && unit.Profile != b.Kind {
		return s, unit, errLinuxUnit
	}
	if unit.UID == 0 && unit.mysql(s.Unit) {
		if d.files.log != nil {
			d.files.log(s.Unit + ": " + errDatabaseReader.Error())
		}
		return s, unit, errLinuxUnit
	}
	// An unattended gateway usually runs as a dedicated service account.
	// Default only a completely unspecified key owner to the locally approved
	// account. Explicit ownership and directory restrictions still take priority.
	if b.Kind == linuxbinding.OpenClaw && b.Params["key_uid"] == "" && b.Params["key_gid"] == "" && b.Params["key_mode"] == "" {
		for i, f := range s.Files {
			if f.Role == "key" {
				s.Files[i].UID, s.Files[i].GID = unit.UID, unit.GID
			}
		}
	}
	return s, unit, nil
}

// linuxCertificateAt is the certificate that is at a place now, or nil if its
// first file is missing. Every reader of a place uses it: inspection, delivery,
// rollback, diagnostics and the sweep of the receipts. The caller says where the
// contents of a file come from.
//
// "openssl req -x509" marks the certificate that a service made for itself as a
// CA. It counts as the one of the service only if it is alone, is not
// marked for signing certificates, and its private key is at the place too.
func linuxCertificateAt(files []linuxbinding.File, snapshot func(string) (linuxSnapshot, error), password vault.Secret) (*x509.Certificate, error) {
	first := files[0]
	current, err := snapshot(first.Path)
	if err != nil || current.Digest == "" {
		return nil, err
	}
	defer clear(current.Data)
	if first.Role == "pkcs12" {
		if len(password.Reveal()) == 0 {
			return nil, errLinuxPassword
		}
		key, bundle, err := pki.DecodePFX(current.Data, password)
		if err != nil {
			return nil, err
		}
		if bundle.Leaf.IsCA && (len(bundle.Chain) != 0 || !linuxservices.SelfSigned(bundle.Leaf) || pki.KeyMatchesCertificate(key, bundle.Leaf) != nil) {
			return nil, errLinuxCA
		}
		return bundle.Leaf, nil
	}
	certs, err := pki.ParseCertificatesPEM(current.Data)
	if err != nil {
		return nil, err
	}
	if !certs[0].IsCA {
		return certs[0], nil
	}
	private := slices.IndexFunc(files, linuxbinding.File.Private)
	if len(certs) != 1 || !linuxservices.SelfSigned(certs[0]) || private < 0 {
		return nil, errLinuxCA
	}
	key, err := snapshot(files[private].Path)
	defer clear(key.Data)
	if err != nil {
		return nil, err
	}
	if _, err := tls.X509KeyPair(pki.EncodeCertificatesPEM(certs[0]), key.Data); err != nil {
		return nil, errLinuxCA
	}
	return certs[0], nil
}

func (d linuxDelivery) read(b workerchan.Binding, passwords map[string]string) (*x509.Certificate, error) {
	s, _, err := d.selector(b)
	if err != nil {
		return nil, err
	}
	tx, err := linuxReadTransaction(d.files.pending())
	defer tx.zero()
	// Until an activation is settled, the files can be new, restored or mixed,
	// and what the service runs with is not known.
	if err == nil && tx.Phase != "applied" {
		for _, output := range s.Files {
			for _, pending := range tx.Changes {
				if output.Path == pending.Path {
					if tx.Phase == linuxDatabasePending || tx.Phase == linuxDatabaseRejected {
						return nil, tx.unconfirmed()
					}
					return nil, errLinuxUnknown
				}
			}
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, errLinuxUnknown
	}
	password := vault.SecretString(passwords[s.PasswordRef])
	defer password.Zero()
	return linuxCertificateAt(s.Files, d.files.snapshot, password)
}

// selected is the certificate that the place selects now. For most services
// that is the one in the file. A database whose certificate the agent can see
// selects it only if it also presents it. Otherwise nothing is selected, and
// the server sends a delivery that loads the files.
func (d linuxDelivery) selected(ctx context.Context, b workerchan.Binding, passwords map[string]string) (*x509.Certificate, error) {
	leaf, err := d.read(b, passwords)
	if err != nil {
		return nil, err
	}
	s, unit, err := d.selector(b)
	if err != nil {
		return nil, err
	}
	if unit.mysql(s.Unit) {
		if leaf == nil {
			return nil, errLinuxNotSeen
		}
		live, err := d.files.databaseSelection(ctx, s, leaf)
		if !d.files.pair(s, leaf) {
			return nil, errLinuxNotSeen
		}
		if err != nil || !live {
			return nil, err
		}
	}
	return leaf, nil
}

func (d linuxDelivery) bind(ctx context.Context, o workerchan.Operation, passwords map[string]string) error {
	b := *o.Binding
	s, unit, err := d.selector(b)
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(b)
	binding := string(raw)
	for _, f := range s.Files {
		if err := d.files.scope.allowOwner(f.Path, f.UID, f.GID, unit); err != nil {
			return err
		}
	}
	if err := d.files.reconcile(); err != nil {
		return err
	}
	if refused, err := d.files.refused(binding, o.Fingerprint); err != nil {
		return err
	} else if refused {
		return errLinuxActivation
	}
	leaf, err := d.read(b, passwords)
	if err != nil {
		return err
	}
	from := linuxFingerprint(leaf)
	mixed := false
	if unit.mysql(s.Unit) {
		if leaf == nil {
			return errLinuxNotSeen
		}
		live, err := d.files.databaseSelection(ctx, s, leaf)
		if err != nil || !d.files.pair(s, leaf) {
			return errLinuxNotSeen
		}
		mixed = !live
	}
	last, lastErr := linuxReadTransaction(d.files.receipt(binding))
	defer last.zero()
	if lastErr != nil && !errors.Is(lastErr, os.ErrNotExist) {
		return lastErr
	}
	again := from == o.Fingerprint && lastErr == nil && last.To == from
	if again {
		if err := d.matches(last); err != nil || !mixed {
			return err
		}
	} else if from == o.Fingerprint && !mixed {
		// An existing file with the same leaf does not prove that the
		// configured file set and its private key belong to this binding.
		return errLinuxDrift
	}
	// See selected: files that the database does not present select nothing.
	if was := map[bool]string{false: from}[mixed]; was != *o.Previous {
		return errLinuxDrift
	}
	if again {
		return d.files.apply(ctx, last.again(), s.Unit, unit)
	}
	if lastErr == nil && last.To == from && last.From == o.Fingerprint && from != o.Fingerprint {
		return d.reverse(ctx, last, s, unit)
	}
	if o.Fingerprint == "" {
		return errLinuxDrift
	}
	key, bundle, err := d.imported(o.Fingerprint)
	if err != nil {
		return err
	}
	secret, err := pki.MarshalPKCS8(key)
	if err != nil {
		return err
	}
	defer secret.Zero()
	password := vault.SecretString(passwords[s.PasswordRef])
	defer password.Zero()
	tx := linuxTransaction{Binding: binding, From: from, To: o.Fingerprint}
	for _, f := range s.Files {
		before, err := d.files.snapshot(f.Path)
		if err != nil {
			return err
		}
		defer clear(before.Data)
		if !linuxOwnsOutput(f.Path, f.Role, before, last, leaf, password) {
			return errLinuxDrift
		}
		var data []byte
		switch f.Role {
		case "certificate":
			data = pki.EncodeCertificatesPEM(bundle.Leaf)
		case "fullchain":
			data = bundle.PEM()
		case "combined":
			data = append(bundle.PEM(), secret.Reveal()...)
		case "chain":
			data = pki.EncodeCertificatesPEM(bundle.Chain...)
		case "key":
			data = secret.Reveal()
		case "pkcs12":
			if len(password.Reveal()) == 0 {
				return errLinuxPassword
			}
			data, err = pki.EncodePFX(key, bundle, password)
			if err != nil {
				return err
			}
		}
		defer clear(data)
		tx.Changes = append(tx.Changes, linuxChange{Path: f.Path, Before: before, After: linuxSnapshot{Digest: linuxDigest(data), Data: data, Mode: f.Mode, UID: f.UID, GID: f.GID}})
	}
	if unit.Profile == linuxbinding.OpenClaw && tx.reverse().checkGateway(unit) != nil {
		return errLinuxNoWayBack
	}
	return d.files.apply(ctx, tx, s.Unit, unit)
}

func (d linuxDelivery) matches(t linuxTransaction) error {
	for _, c := range t.Changes {
		got, err := d.files.snapshot(c.Path)
		clear(got.Data)
		if err != nil {
			return err
		}
		if !got.matches(c.After) {
			return errLinuxDrift
		}
	}
	return nil
}

func (d linuxDelivery) reverse(ctx context.Context, tx linuxTransaction, s linuxbinding.Selection, unit linuxUnit) error {
	if err := d.matches(tx); err != nil {
		return err
	}
	return d.files.apply(ctx, tx.reverse(), s.Unit, unit)
}

// Use the same display allowlist locally and on the wire. Never include a
// distinguished name, email, URI or the contents of a certificate file.
func linuxCertificateDetails(cert *x509.Certificate) workerchan.CertificateDetails {
	var details workerchan.CertificateDetails
	if leafnames.ValidLabel(cert.Issuer.CommonName) {
		details.Issuer = cert.Issuer.CommonName
	}
	if names := leafnames.FromCertificate(cert); names != nil {
		details.Name = names.CommonName
		details.MoreDNSNames = len(names.DNSNames) > workerchan.MaxDetailDNSNames
		details.DNSNames = names.DNSNames[:min(len(names.DNSNames), workerchan.MaxDetailDNSNames)]
	}
	return details
}

// Keep all paths, fingerprints and service observations ahead of optional
// text. The report envelope has two wire IDs of at most 80 ASCII bytes each.
func linuxAddDetails(inv workerchan.InventoryResult, details []workerchan.CertificateDetails) {
	base, err := json.Marshal(inv)
	if err != nil {
		return
	}
	space := workerchan.MaxReport - 256 - len(base)
	budget := workerchan.MaxCertificateDetailsBytes
	for i := range details {
		raw, err := json.Marshal(details[i])
		space -= len(`,"details":`) + len(raw)
		budget -= len(raw)
		if err != nil || space < 0 || budget < 0 {
			break
		}
		inv.Certificates[i].Details = &details[i]
	}
}

func (d linuxDelivery) inventory(ctx context.Context, lease linuxLease) (workerchan.InventoryResult, error) {
	o := lease.Operation.Operation
	inspection := o.Fingerprint == "" && len(o.Bindings) == 0 && o.Enrollment == nil
	var details []workerchan.CertificateDetails
	r := workerchan.InventoryResult{Certificates: []workerchan.Installed{}, Bindings: []workerchan.Selection{}}
	seen := map[string]int{}
	limit := linuxInventoryLeaves
	add := func(cert *x509.Certificate, path string) {
		if cert == nil {
			return
		}
		fp := pki.Fingerprint(cert)
		if idx, ok := seen[fp]; ok {
			if path != "" && len(r.Certificates[idx].Paths) < 4 && !slices.Contains(r.Certificates[idx].Paths, path) {
				r.Certificates[idx].Paths = append(r.Certificates[idx].Paths, path)
			}
		} else if len(r.Certificates) < limit {
			seen[fp] = len(r.Certificates)
			item := workerchan.Installed{Fingerprint: fp, NotAfter: cert.NotAfter}
			if path != "" {
				item.Paths = []string{path}
			}
			r.Certificates = append(r.Certificates, item)
			if inspection && lease.certificateDetails {
				details = append(details, linuxCertificateDetails(cert))
			}
		}
	}
	for _, b := range o.Bindings {
		cert, err := d.selected(ctx, b, lease.Operation.BindingPasswords)
		if err != nil {
			return r, err
		}
		r.Bindings = append(r.Bindings, workerchan.Selection{Binding: b, Fingerprint: linuxFingerprint(cert)})
		add(cert, "")
	}
	if o.Fingerprint != "" {
		if _, bundle, err := d.imported(o.Fingerprint); err == nil {
			add(bundle.Leaf, "")
		}
		return r, nil
	}
	visited := 0
	stop := errors.New("inventory limit")
	for _, prefix := range d.files.scope.paths {
		err := filepath.WalkDir(filepath.Join(d.files.scope.root, prefix), func(path string, entry fs.DirEntry, err error) error {
			visited++
			if visited > 4096 || ctx.Err() != nil {
				return stop
			}
			if err != nil {
				return nil
			}
			rel, err := filepath.Rel(d.files.scope.root, path)
			if err != nil {
				return err
			}
			name := "/" + rel
			if entry.IsDir() {
				if fd, err := d.files.scope.open(filepath.Join(name, ".inventory")); err == nil {
					fd.close()
				} else {
					return fs.SkipDir
				}
				return nil
			}
			switch strings.ToLower(filepath.Ext(name)) {
			case ".pem", ".crt", ".cer", ".cert":
			default:
				return nil
			}
			if !linuxbinding.Path(name) {
				return nil
			}
			// Which key belongs to a file is not known here, so a CA is left out.
			cert, _ := linuxCertificateAt([]linuxbinding.File{{Role: "certificate", Path: name}}, d.files.snapshot, vault.Secret{})
			add(cert, name)
			return nil
		})
		if errors.Is(err, stop) {
			break
		}
		if err != nil {
			return r, err
		}
	}
	if inspection && lease.extendedDiscovery {
		r.Discovery = tomcatSnapshot(d.files.state, d.clock.Now())
	}
	if inspection && lease.linuxServices {
		limit = linuxInspectionLeaves
		d.addServices(ctx, &r, add)
	}
	if len(details) > 0 {
		linuxAddDetails(r, details)
	}
	return r, ctx.Err()
}
