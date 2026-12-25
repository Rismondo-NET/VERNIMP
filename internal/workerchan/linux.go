package workerchan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

const linuxPasswordPurpose = "linux-pkcs12-password"
const LinuxReceiptBatch = 16
const LinuxRemovedReceiptsHeader = "Vernimp-Linux-Removed-Receipts"
const LinuxReceiptQuarantined = "linux_receipt_quarantined"

// LinuxServiceChain checks the supplied links in order and returns just
// the issuers a Linux service should present. An uploaded trust anchor is
// retained in the stored version. A cross-signed issuer stays in the chain.
// This does not establish trust, which is checked separately by live probes.
func LinuxServiceChain(leaf *x509.Certificate, chain []*x509.Certificate) ([]*x509.Certificate, error) {
	child := leaf
	for i, issuer := range chain {
		if !issuer.IsCA || !bytes.Equal(child.RawIssuer, issuer.RawSubject) || child.CheckSignatureFrom(issuer) != nil {
			return nil, ErrInvalid
		}
		if bytes.Equal(issuer.RawSubject, issuer.RawIssuer) && issuer.CheckSignatureFrom(issuer) == nil {
			if i != len(chain)-1 {
				return nil, ErrInvalid
			}
			return chain[:i], nil
		}
		child = issuer
	}
	return chain, nil
}

func (c *Channel) linuxReceiptInstructions(ctx context.Context, tx *sql.Tx, h identity, poll AgentPoll) ([]string, error) {
	if poll.LinuxReceiptQuarantined {
		var open bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM alerts
			WHERE object_type='worker_host' AND object_id=? AND condition=? AND state='open')`, h.ID, LinuxReceiptQuarantined).Scan(&open)
		if err != nil {
			return nil, err
		}
		if !open {
			if err := c.Audit.RaiseAlert(ctx, tx, "worker_host", h.ID, LinuxReceiptQuarantined,
				"The Linux agent quarantined an unreadable rollback receipt. Review the quarantined receipt on the computer."); err != nil {
				return nil, err
			}
		}
	}
	removed, err := linuxRemovedReceipts(ctx, tx, h.ConnectionID, poll.LinuxReceiptKeys)
	if err != nil {
		return nil, err
	}
	slices.Sort(removed)
	removed = slices.Compact(removed)
	for _, key := range removed {
		if err := c.Audit.AppendTx(ctx, tx, audit.Event{Actor: h.ID, Action: "worker.linux_receipt_prune_instructed",
			ObjectType: "worker_host", ObjectID: h.ID, Detail: map[string]any{"receipt_key": key}}); err != nil {
			return nil, err
		}
	}
	return removed, nil
}

func validLinuxReceiptKeys(scope *linuxbinding.HostScope, keys []string) bool {
	return len(keys) == 0 || scope != nil && len(keys) <= LinuxReceiptBatch &&
		!slices.ContainsFunc(keys, func(key string) bool { return !fingerprint(key) })
}

// AgentSelection projects a saved binding onto the unchanged agent protocol.
// Never apply this to agent responses or when comparing two stored grants.
func (b Binding) AgentSelection() Binding {
	if b.Kind == linuxbinding.Generic {
		switch b.Params[linuxbinding.ProbeOption] {
		case linuxbinding.SMTPStartTLS, linuxbinding.PostgreSQLStartTLS, linuxbinding.FTPStartTLS, linuxbinding.ZabbixTLS, "tls":
			b.Params = maps.Clone(b.Params)
			delete(b.Params, linuxbinding.ProbeOption)
		}
	}
	return b
}

func linuxRemovedReceipts(ctx context.Context, tx *sql.Tx, connection string, keys []string) ([]string, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	remaining := slices.Clone(keys)
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT kind, params FROM bindings WHERE connection_profile_id=?`, connection)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for len(remaining) > 0 && rows.Next() {
		var b Binding
		var params string
		if err := rows.Scan(&b.Kind, &params); err != nil {
			return nil, err
		}
		if !linuxbinding.Kind(b.Kind) {
			continue
		}
		if err := json.Unmarshal([]byte(params), &b.Params); err != nil {
			return nil, err
		}
		encoded, err := json.Marshal(b.AgentSelection())
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256(encoded)
		encodedDigest := hex.EncodeToString(digest[:])
		remaining = slices.DeleteFunc(remaining, func(key string) bool { return key == encodedDigest })
	}
	return remaining, rows.Err()
}

func (h identity) acceptsBinding(b Binding) bool {
	return linuxbinding.Kind(b.Kind) == (h.Linux != nil) &&
		h.Linux.Allows(b.Kind, b.Params)
}

func (h identity) acceptsBindings(o Operation) bool {
	if o.Binding != nil && !h.acceptsBinding(*o.Binding) {
		return false
	}
	for _, b := range o.Bindings {
		if !h.acceptsBinding(b) {
			return false
		}
	}
	return true
}

func (c *Channel) linuxBindingPasswords(ctx context.Context, tx *sql.Tx, h identity, o Operation) map[string]vault.Secret {
	if h.Linux == nil || c.Keys == nil {
		return nil
	}
	var passwords map[string]vault.Secret
	add := func(b Binding) {
		if !linuxbinding.PKCS12(b.Kind) {
			return
		}
		id := b.Params["password_secret_id"]
		if _, exists := passwords[id]; exists {
			return
		}
		value, err := c.Keys.Get(ctx, tx, id, h.ID, linuxPasswordPurpose)
		if err == nil {
			if passwords == nil {
				passwords = make(map[string]vault.Secret)
			}
			passwords[id] = value
		}
	}
	if o.Binding != nil {
		add(*o.Binding)
	}
	for _, b := range o.Bindings {
		add(b)
	}
	return passwords
}

// StoreLinuxPassword registers a PKCS#12 password only for this host and this
// purpose. Neither the host API nor the ordinary vault metadata returns it.
func (c *Channel) StoreLinuxPassword(ctx context.Context, actor, id string, value vault.Secret) (string, error) {
	if c.Keys == nil {
		return "", ErrUnavailable
	}
	if b := value.Reveal(); len(b) == 0 || len(b) > 256 || !utf8.Valid(b) {
		return "", ErrInvalid
	}
	var ref string
	err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := ready(ctx, tx); err != nil {
			return err
		}
		h, err := get(ctx, tx, id)
		if err != nil {
			return err
		}
		if h.Linux == nil || !h.active(c.Clock.Now()) {
			return ErrConflict
		}
		ref, err = c.Keys.Put(ctx, tx, h.ID, linuxPasswordPurpose, value)
		if err != nil {
			return err
		}
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.linux_password_stored", ObjectType: "worker_host", ObjectID: h.ID})
	})
	return ref, err
}
