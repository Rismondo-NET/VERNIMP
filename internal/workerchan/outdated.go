package workerchan

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	// IdentityGrace is how long after its end an identity still gets its host a
	// new one without an administrator, and how long a reinstated host may take
	// to fetch it.
	IdentityGrace = 30 * 24 * time.Hour
	// copiedNotice is how long the second computer has to be quiet before its
	// alert closes.
	copiedNotice = 24 * time.Hour
	// rootOfferDelay keeps a server that an update may still roll back from
	// moving agents to roots that the older version does not serve.
	rootOfferDelay = time.Hour
)

// What the agent of a host says about its tenant's root (worker_hosts.agent_root).
const (
	AgentRootOwn   = "own"
	AgentRootReady = "ready"
)

// ValidAgentRoot accepts what an agent on the installation's root can say: that
// it can change, or why the last attempt failed.
func ValidAgentRoot(v string) bool {
	return slices.Contains([]string{"", AgentRootReady, "connection", "certificate", "clock", "refused"}, v)
}

// AgentRootLeft says why the host's agent does not use its tenant's root:
// "version" knows no other, "ready" changes by itself, and the rest is why its
// last attempt failed. "unknown" has not asked for work yet, and "" uses it.
func (h Host) AgentRootLeft() string {
	switch {
	case h.State != "active" && h.State != "suspended", h.AgentRoot == AgentRootOwn:
		return ""
	case h.AgentVersion == "":
		return "unknown"
	case h.AgentRoot == "":
		return "version"
	}
	return h.AgentRoot
}

// AgentRootCounts is how far the agents of a tenant have changed to its root.
type AgentRootCounts struct {
	Own int `json:"own"`
	// Left counts the others by Host.AgentRootLeft.
	Left map[string]int `json:"left"`
}

// AgentRootCounts counts the hosts by the root that their agent uses.
func (c *Channel) AgentRootCounts(ctx context.Context) (AgentRootCounts, error) {
	out := AgentRootCounts{Left: map[string]int{}}
	hosts, err := c.Hosts(ctx)
	if err != nil {
		return out, err
	}
	for _, h := range hosts {
		if left := h.AgentRootLeft(); left != "" {
			out.Left[left]++
		} else if h.AgentRoot == AgentRootOwn && (h.State == "active" || h.State == "suspended") {
			out.Own++
		}
	}
	return out, nil
}

// Trouble is the one thing that stands between a host and its work: the first
// that applies, as each needs another next step and only the first one helps.
// The console, its alerts and Reinstate all take it from here.
//
//   - "copied": two computers use its key. A person has to find the right one.
//   - "restore": a restore paused it. An administrator reinstates it.
//   - "setup", "reinstate", "returns": its identity has ended, see ended.
//   - "clock": the time on the host is wrong.
//   - "silent": it does not ask for work.
func (c *Channel) Trouble(h Host) string {
	now := c.Clock.Now()
	switch ended := h.ended(now); {
	case h.State != "active" && h.State != "suspended":
		return ""
	case h.copiedLately(now):
		return "copied"
	case h.State == "suspended":
		return "restore"
	case ended != "":
		return ended
	case h.ClockOff != 0:
		return "clock"
	case c.silent(h):
		return "silent"
	}
	return ""
}

// ended says how an agent whose identity has ended gets a new one: "returns" by
// itself, "reinstate" after an administrator did that, or "setup" when, as far
// as known, it does not ask for one: a version from before that, or one that
// never said what it is. If it asks after all, Renew notes that it can.
func (h Host) ended(now time.Time) string {
	switch {
	case now.Before(h.NotAfter):
		return ""
	case h.AgentRoot == "":
		return "setup"
	case !now.Before(h.NotAfter.Add(IdentityGrace)) && !now.Before(h.identityOpen):
		return "reinstate"
	}
	return "returns"
}

func (h Host) copiedLately(now time.Time) bool {
	return !h.identityCopied.IsZero() && now.Before(h.identityCopied.Add(copiedNotice))
}

// IdentityEnded reports that the agent of a host cannot connect with its
// identity, whatever else is the matter with it.
func (h Host) IdentityEnded(now time.Time) bool {
	return (h.State == "active" || h.State == "suspended") && !now.Before(h.NotAfter)
}

// CheckHostIdentity is a planning check. While the host of a connection is paused
// or its identity has ended, a delivery to it only stops again. A connection
// without a worker is not affected here.
func CheckHostIdentity(ctx context.Context, q store.Querier, connectionID string, now time.Time) error {
	h, err := scanIdentity(q.QueryRowContext(ctx, `SELECT `+hostCols+` FROM worker_hosts WHERE connection_id=?`, connectionID))
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return h.deliveryStatus(now)
}

// identityEvidence is what an alert or a parked delivery says about an identity
// that ends or has ended.
func (h Host) identityEvidence(now time.Time) map[string]any {
	evidence := map[string]any{"notAfter": h.NotAfter.UTC().Format(time.RFC3339)}
	if h.AgentRoot == "" {
		evidence["recovery"] = "setup"
	} else if h.ended(now) == "reinstate" {
		evidence["recovery"] = "reinstate"
	}
	return evidence
}

// clockOffMS is how far a host's clock is from ours, as it is stored.
func clockOffMS(at, now time.Time) int64 {
	if at.IsZero() {
		return 0
	}
	return at.Sub(now).Milliseconds()
}

// ClockWords says how wrong the clock of the host is, or "".
func (h Host) ClockWords() string {
	if h.ClockOff == 0 {
		return ""
	}
	return "The clock of the computer is " + clock.Off(h.ClockOff) + " this server's. Correct the time on the computer."
}

// verifyWorker checks the identity of an agent. root is the tenant's agent root
// when the connection was opened with its name, and nil for the installation's.
//
// With outdated, only the signature counts, of either root: such an identity
// proves which key belongs to which host, and is good for renewal alone.
func verifyWorker(ctx context.Context, ca *internalca.Authority, root *internalca.AgentRoot, cert *x509.Certificate, now time.Time, outdated bool) error {
	if cert == nil || !cert.BasicConstraintsValid || cert.IsCA || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		return ErrAuth
	}
	var signers []*x509.Certificate
	if root != nil {
		signers = append(signers, root.Certificate())
	}
	if root == nil || outdated {
		// Issuer identity is public; no CA private key need be loaded on poll.
		row, err := store.GetInternalCA(ctx, ca.DB.SQL())
		if err != nil {
			return ErrUnavailable
		}
		block, _ := pem.Decode([]byte(row.CertPEM))
		if block == nil {
			return ErrUnavailable
		}
		installation, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return ErrUnavailable
		}
		signers = append(signers, installation)
	}
	if outdated {
		if !slices.ContainsFunc(signers, func(signer *x509.Certificate) bool { return cert.CheckSignatureFrom(signer) == nil }) {
			return ErrAuth
		}
		return nil
	}
	roots := x509.NewCertPool()
	roots.AddCert(signers[0])
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return ErrAuth
	}
	return nil
}

// issuer signs the identities of a connection: the tenant's agent root when it
// was opened with its name, else the installation's CA.
func (c *Channel) issuer(ctx context.Context, own bool) (*internalca.CA, error) {
	if own {
		if root := c.agentRoot(); root != nil {
			return root.CA, nil
		}
		return nil, ErrUnavailable
	}
	ca, err := c.CA.Load(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}
	return ca, nil
}

// RootCertificate is the public part of a root.
type RootCertificate interface {
	CertificatePEM() []byte
	Fingerprint() string
}

// RootCA is the root that this tenant's agents trust, or nil. The console gets
// its public part only: nothing outside the channel signs with it.
func (c *Channel) RootCA() RootCertificate {
	if root := c.agentRoot(); root != nil {
		return root.CA
	}
	return nil
}

func (c *Channel) agentRoot() *internalca.AgentRoot {
	if c.routes == nil {
		return nil
	}
	return c.routes.index.Roots.root(c.routes.id)
}

// issue answers with the stored identity while it is good, and signs a new one
// otherwise. The one that p shows stays valid until the new one is used, so a
// lost answer costs nothing.
func (c *Channel) issue(ctx context.Context, tx *sql.Tx, ca *internalca.CA, h *identity, p Peer) error {
	now, presented := c.Clock.Now(), p.serial
	known := presented == h.serial || presented == h.previousSerial
	if left := h.NotAfter.Sub(now); known && (left >= RenewWindow || left > 0 && !ca.Certificate().NotAfter.After(h.NotAfter)) {
		if stored, err := x509.ParseCertificate(h.certificate); err == nil && stored.CheckSignatureFrom(ca.Certificate()) == nil {
			if !p.cameBack(h, now) || !h.LastRenewed.Before(p.expires) {
				return nil
			}
			// The answer that it did not get in time brings it back now. The new
			// date keeps its next attempts from telling that again.
			if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET last_renewed_ms=? WHERE id=?`, store.Ms(now), h.ID); err != nil {
				return err
			}
			return c.renewed(ctx, tx, ca, h, p, stored, true)
		}
	}
	leaf, err := ca.IssueWorker(h.ID, h.csr, now)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET certificate=?,previous_serial=?,serial=?,expires_ms=?,last_renewed_ms=?,identity_open_ms=0 WHERE id=?`,
		leaf.Raw, presented, leaf.SerialNumber.Text(16), store.Ms(leaf.NotAfter), store.Ms(now), h.ID); err != nil {
		return err
	}
	for _, condition := range []string{cause.HostIdentityExpiring, cause.HostIdentityExpired} {
		if err := c.Audit.CloseAlert(ctx, tx, "worker_host", h.ID, condition); err != nil {
			return err
		}
	}
	outdated := !known || !now.Before(h.NotAfter)
	h.certificate, h.NotAfter = leaf.Raw, leaf.NotAfter
	return c.renewed(ctx, tx, ca, h, p, leaf, outdated)
}

// cameBack reports a host that shows an identity that has ended, and nobody
// decided that it gets a new one.
func (p Peer) cameBack(h *identity, now time.Time) bool {
	return !now.Before(p.expires) && !now.Before(h.identityOpen)
}

// renewed records that p gets leaf, and tells if it came back with that.
func (c *Channel) renewed(ctx context.Context, tx *sql.Tx, ca *internalca.CA, h *identity, p Peer, leaf *x509.Certificate, outdated bool) error {
	if now := c.Clock.Now(); p.cameBack(h, now) {
		if err := c.returned(ctx, tx, h.Host, now.Sub(p.expires)); err != nil {
			return err
		}
	}
	return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: h.ID, Action: "worker.renewed", ObjectType: "worker_host", ObjectID: h.ID,
		Detail: map[string]any{"outdated": outdated, "issuer": ca.Fingerprint(), "shown_serial": p.serial, "serial": leaf.SerialNumber.Text(16)}})
}

// returned reports a host that got a new identity with one that had ended, and
// nobody decided that. Work goes on. Nothing closes this but a person: a stolen
// image comes back in the same way as a computer that was switched off.
func (c *Channel) returned(ctx context.Context, tx *sql.Tx, h Host, ended time.Duration) error {
	why := cause.Cause{Code: cause.HostIdentityReturned, Evidence: map[string]any{"address": h.Address, "ended": clock.About(ended)}}
	return c.Audit.RaiseAlertWithEvidence(ctx, tx, "worker_host", h.ID, why.Code, cause.Sentence(why, false), why.Evidence)
}

// copied records that a computer showed an identity from before one that was
// already used: a copy of the host, or the host itself while a copy renewed
// first. The one that holds the current identity goes on.
func (c *Channel) copied(ctx context.Context, tx *sql.Tx, h Host) error {
	if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET identity_copied_ms=? WHERE id=?`, store.Ms(c.Clock.Now()), h.ID); err != nil {
		return err
	}
	why := copiedCause(h)
	return c.Audit.RaiseAlertWithEvidence(ctx, tx, "worker_host", h.ID, why.Code, cause.Sentence(why, false), why.Evidence)
}

func copiedCause(h Host) cause.Cause {
	return cause.Cause{Code: cause.HostIdentityCopied, Evidence: map[string]any{"address": h.Address}}
}

// offerRoot is the root of the host's tenant for an agent that says it can
// change to it and still uses the installation's.
func (c *Channel) offerRoot(p Peer, said string) []byte {
	if p.own || said == "" || c.Clock.Now().Before(c.Started.Add(rootOfferDelay)) {
		return nil
	}
	if root := c.agentRoot(); root != nil {
		return root.Certificate().Raw
	}
	return nil
}
