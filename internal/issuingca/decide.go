package issuingca

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/templates"
)

// Order is a certificate that the CA is asked to sign, now or later.
type Order struct {
	fields   x509.CertificateRequest
	rsa      bool
	template *templates.Policy // of a named template
	csr      *CSRLeaf          // of a client
	managed  *store.Certificate
	action   string
	at       time.Time
}

// At sets the action and the planned moment of a managed order for Planned.
func (o Order) At(action string, at time.Time) Order {
	o.action, o.at = action, at
	return o
}

// OrderOf is the order for a managed certificate, or with csr the one of a
// client whose names the caller has checked.
func OrderOf(ctx context.Context, q store.Querier, c store.Certificate, csr *CSRLeaf) (Order, error) {
	policy, err := store.CheckCertificateTemplate(ctx, q, c)
	if err != nil {
		var refusal *templates.Refusal
		if errors.As(err, &refusal) {
			return Order{}, remote.New(remote.Terminal, "certificate template refused issuance", err)
		}
		return Order{}, err
	}
	fields, err := leafIdentity(c, csr)
	if err != nil {
		return Order{}, remote.New(remote.Terminal, "invalid certificate identity", err)
	}
	o := Order{fields: fields, rsa: strings.HasPrefix(c.KeyPolicy, "rsa-"), csr: csr}
	if csr == nil {
		o.managed = &c
	}
	if c.TemplateID != "" {
		o.template = &policy
	}
	return o, nil
}

// TemplateOrder stands for the next certificate from a template.
func TemplateOrder(t templates.Policy) Order { return Order{rsa: true, template: &t} }

// Leaf is what the CA makes of an order: a certificate without its key, its
// number and the addresses of the CA.
type Leaf struct {
	*x509.Certificate
	limit    Policy        // what the CA and the approval both allow
	validity time.Duration // before the end of the chain shortens it
}

// ValidFor is the requested leaf validity before the end of the chain clamps it.
func (l Leaf) ValidFor() time.Duration { return l.validity }

// ReplacementWait says why a managed replacement waits for the CA chain.
type ReplacementWait int

const (
	WaitNone ReplacementWait = iota
	WaitShort
	WaitSameEnd
)

// Refusal is why the CA does not sign an order. Say is the same for a person.
// Approval says that the CA would sign it under another approval.
type Refusal struct {
	Approval bool
	Say      string
	err      error
}

func (r *Refusal) Error() string { return r.err.Error() }
func (r *Refusal) Unwrap() error { return r.err }

var errChainEnded = errors.New("the chain has no remaining validity")

// decide is the one place that says what a CA issues. A signature asks it, and
// so does everything that says beforehand what a signature would do: the check
// of an approval and the review of another policy. approved is the policy that
// the approval was given under, nil without one. What the CA refuses by itself
// is said first, because no other approval helps there.
func (p Policy) decide(approved *Policy, chain []*x509.Certificate, now time.Time, o Order) (Leaf, error) {
	leaf, err := p.leaf(chain, now, o)
	if err != nil || approved == nil {
		return leaf, err
	}
	granted, err := p.within(approved)
	if err == nil {
		err = allowedLeafNames(*approved, nil, o.fields.DNSNames, o.fields.IPAddresses)
	}
	if err == nil {
		if o.csr != nil && o.csr.ValidityDays > granted.LeafValidityDays {
			shorter := *o.csr
			shorter.ValidityDays = granted.LeafValidityDays
			o.csr = &shorter
		}
		leaf, err = granted.leaf(chain, now, o)
	}
	if err != nil {
		return Leaf{}, &Refusal{Approval: true, Say: approvalSay, err: refuseApproval(o.csr, err)}
	}
	return leaf, nil
}

const (
	approvalSay   = "Its approval does not cover it."
	otherNamesSay = "The CA would allow only DNS names."
)

// leaf applies one policy and the chain.
func (p Policy) leaf(chain []*x509.Certificate, now time.Time, o Order) (Leaf, error) {
	refused := func(say string, err error) (Leaf, error) { return Leaf{}, &Refusal{Say: say, err: err} }
	names, ips := o.fields.DNSNames, o.fields.IPAddresses
	if err := allowedLeafNames(p, chain, names, ips); err != nil {
		return refused(p.namesSay(chain, names), remote.New(remote.Terminal, "issuing CA refused certificate names", err))
	}
	days := p.LeafValidityDays
	if o.template != nil && o.template.ValidityDays > 0 {
		days = min(days, o.template.ValidityDays)
	}
	out := Leaf{limit: p, validity: time.Duration(days) * day}
	chainEnd := chainExpiry(chain)
	if !now.Before(chainEnd) {
		return refused("The certificate of the CA has expired.", errChainEnded)
	}
	notBefore, notAfter := now.Add(-backdating), now.Add(out.validity)
	if o.template != nil {
		// Count backdating against the configured validity of a named template.
		notAfter = notBefore.Add(out.validity)
	}
	if chainEnd.Before(notAfter) {
		notAfter = chainEnd
	}
	if csr := o.csr; csr != nil {
		start, end, err := csr.window(now, chainEnd, p.LeafValidityDays)
		if err != nil {
			say := "The CA can't cover the time that it asks for."
			if csr.ValidityDays > p.LeafValidityDays {
				say = fmt.Sprintf("It asks for %d days. The CA would allow %d.", csr.ValidityDays, p.LeafValidityDays)
			}
			return refused(say, err)
		}
		notAfter = end
		// Otherwise it stays backdated like every other certificate, because the
		// clock of a device is often a little slow. That counts against the
		// validity: some clients refuse a certificate that is longer by a second.
		length := time.Duration(csr.ValidityDays) * day
		if csr.NotBefore != nil {
			notBefore = start
		} else if csr.NotAfter != nil {
			// The requested end stays, so the start moves instead.
			if earliest := notAfter.Add(-length); notBefore.Before(earliest) {
				notBefore = earliest
			}
		} else if end := notBefore.Add(length); end.Before(notAfter) {
			notAfter = end
		}
	}
	for _, parent := range chain {
		if now.Before(parent.NotBefore) || !now.Before(parent.NotAfter) {
			return refused("The certificate of the CA is not valid yet.", remote.Errorf(remote.Terminal, "the issuing CA chain is outside its validity period"))
		}
		if parent.NotBefore.After(notBefore) {
			notBefore = parent.NotBefore
		}
	}
	var usages x509.KeyUsage
	for _, u := range p.KeyUsages {
		switch u {
		case "digital_signature":
			usages |= x509.KeyUsageDigitalSignature
		case "key_encipherment":
			if o.rsa {
				usages |= x509.KeyUsageKeyEncipherment
			}
		}
	}
	out.Certificate = &x509.Certificate{Subject: o.fields.Subject, DNSNames: names, IPAddresses: ips, NotBefore: notBefore, NotAfter: notAfter,
		BasicConstraintsValid: true, KeyUsage: usages, ExtKeyUsage: p.extendedKeyUsages()}
	if o.template != nil {
		if err := applyTemplateUsageBounds(out.Certificate, p, chain, *o.template); err != nil {
			return refused(p.usesSay(*o.template), remote.New(remote.Terminal, "certificate template exceeds CA policy", err))
		}
	}
	if o.csr != nil && o.csr.Enrolled != nil {
		e := o.csr.Enrolled
		if err := e.apply(out.Certificate, p, chain); err != nil {
			say := p.usesSay(e.Usage)
			if e.OtherNames && len(p.AllowedNamePatterns) > 0 {
				say = otherNamesSay
			}
			return refused(say, err)
		}
	}
	return out, nil
}

func (p Policy) namesSay(chain []*x509.Certificate, names []string) string {
	bad := slices.DeleteFunc(slices.Clone(names), func(name string) bool { return allowedNames(p, chain, []string{name}) == nil })
	if len(bad) == 0 {
		return otherNamesSay
	}
	return fmt.Sprintf("The CA would not allow %s.", strings.Join(bad, ", "))
}

type useWord struct{ use, words string }

func useWords() []useWord {
	return []useWord{{"server_auth", "server authentication"}, {"client_auth", "client authentication"}, {"rdp", "Remote Desktop"},
		{"kdc_auth", "Kerberos KDC authentication"}, {"smartcard_logon", "smart card logon"}, {"digital_signature", "digital signature"}, {"key_encipherment", "key encipherment"}}
}

func (p Policy) usesSay(t templates.Policy) string {
	limit := p.templateLimit()
	var missing []string
	for _, u := range useWords() {
		if slices.Contains(slices.Concat(t.ExtendedKeyUsages, t.KeyUsages), u.use) && !slices.Contains(slices.Concat(limit.ExtendedKeyUsages, limit.KeyUsages), u.use) {
			missing = append(missing, u.words)
		}
	}
	if len(missing) == 0 {
		return "It needs a use that the certificate of the CA does not allow."
	}
	return fmt.Sprintf("It needs %s.", strings.Join(missing, " and "))
}

// Uses are the extended key usages and the key usages in words.
func (l Leaf) Uses() (extended, keys []string) {
	for _, u := range useWords() {
		key, usage, extra := templates.Policy{ExtendedKeyUsages: []string{u.use}, KeyUsages: []string{u.use}}.Usages()
		if key != 0 && l.KeyUsage&key != 0 {
			keys = append(keys, u.words)
		} else if len(usage) > 0 && slices.Contains(l.ExtKeyUsage, usage[0]) || len(extra) > 0 && slices.ContainsFunc(l.UnknownExtKeyUsage, extra[0].Equal) {
			extended = append(extended, u.words)
		}
	}
	return extended, keys
}

// Outlook is an active CA as of now, for asking what it would sign.
type Outlook struct {
	caID  string
	chain []*x509.Certificate
	now   time.Time
}

func (a *Authority) Outlook(ctx context.Context, q store.Querier, caID string) (Outlook, error) {
	chain, err := a.Chain(ctx, q, caID)
	return Outlook{caID, chain, a.now()}, err
}

func (a *Authority) now() time.Time { return a.Clock.Now().UTC().Truncate(time.Second) }

// Sign says what p makes of the order today and signs nothing. version is the
// policy that the approval was given under, empty without an approval. Only a
// *Refusal is an answer, any other error is a failure to find out.
func (l Outlook) Sign(ctx context.Context, q store.Querier, p Policy, version string, o Order) (Leaf, error) {
	return l.signAt(ctx, q, p, version, o, l.now)
}

// Planned says what p makes of a managed order at its planned moment, and
// whether that order would then wait for the CA chain. Waiting is no refusal:
// a renewal by hand does not wait, and a new CA certificate ends it.
func (l Outlook) Planned(ctx context.Context, q store.Querier, p Policy, version string, o Order) (Leaf, ReplacementWait, error) {
	if o.managed == nil || o.action == "" {
		leaf, err := l.Sign(ctx, q, p, version, o)
		return leaf, WaitNone, err
	}
	leaf, err := l.signAt(ctx, q, p, version, o, o.at)
	if err != nil {
		return leaf, WaitNone, err
	}
	wait, _, err := replacementWait(ctx, q, o.action, *o.managed, o.fields, leaf, chainExpiry(l.chain), o.at)
	return leaf, wait, err
}

func (l Outlook) signAt(ctx context.Context, q store.Querier, p Policy, version string, o Order, at time.Time) (Leaf, error) {
	var approved *Policy
	if version != "" {
		var err error
		if approved, err = policyOfVersion(ctx, q, l.caID, version); errors.Is(err, errNotApproved) {
			return Leaf{}, &Refusal{Approval: true, Say: approvalSay, err: refuseApproval(o.csr, err)}
		} else if err != nil {
			return Leaf{}, err
		}
	}
	return p.decide(approved, l.chain, at, o)
}

// ApprovalAllows is the PolicyAllows of the approvals: whether one that was
// given under version covers what the CA signs for c today. What the CA refuses
// by itself is not the fault of the approval; signing says it.
func (a *Authority) ApprovalAllows(ctx context.Context, q store.Querier, version string, c store.Certificate) (bool, error) {
	now, err := store.CurrentIssuingCAPolicy(ctx, q, c.CAProfileID)
	if err != nil || now.ID == version {
		return err == nil, err // both empty for a CA that is not VERNIMP's
	}
	if version == "" {
		return false, nil // it was given for another CA
	}
	outlook, err := a.Outlook(ctx, q, c.CAProfileID)
	if errors.Is(err, store.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	p, err := loadPolicy(ctx, q, c.CAProfileID)
	if err != nil {
		return false, err
	}
	order, err := OrderOf(ctx, q, c, nil)
	if err == nil {
		_, err = outlook.Sign(ctx, q, p, version, order)
	}
	var refusal *Refusal
	var answered *remote.Error
	var parked *engine.Parked
	switch {
	case errors.As(err, &refusal):
		return !refusal.Approval, nil
	case errors.As(err, &answered), errors.As(err, &parked):
		return true, nil
	}
	return err == nil, err
}
