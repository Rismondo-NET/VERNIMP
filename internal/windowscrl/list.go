// Package windowscrl verifies a direct, full-scope Windows CA revocation list
// and its optional cumulative delta. Addresses come from issued
// certificates, the signed full list or an administrator.
package windowscrl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// MaxBytes is the per-response limit, checked before the standard library parser.
const MaxBytes = 16 << 20

// Publication identifies signed content. Two signatures on the same TBS are equivalent.
type Publication struct {
	Number string
	Digest string
}

// Checkpoint belongs to a single reviewed signer. Retain it across read failures.
type Checkpoint struct {
	Signer      string
	Base, Delta Publication
}

type Entry struct {
	Since  time.Time
	Reason int
	Number string
}

type Snapshot struct {
	Checkpoint                 Checkpoint
	BaseEntries                map[string]Entry
	BaseUnknown                map[string]bool // removeFromCRL without a preceding hold
	BasePublished, BaseExpires time.Time
	Freshest                   []string
	HasDelta                   bool
	ThisUpdate, NextUpdate     time.Time
	Entries                    map[string]Entry // positive serial in lowercase hexadecimal
}

var errDeltaAsFull = errors.New("the full list address returned a delta list")

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

type publication struct {
	*x509.RevocationList
	deltaBase *big.Int
	freshest  []string
}

func (p publication) identity() Publication {
	return Publication{Number: p.Number.String(), Digest: digest(p.RawTBSRevocationList)}
}

// LowerNumber is returned only for an otherwise verified publication. An
// administrator can approve this specific signed content, never a blank reset.
type LowerNumber struct {
	Kind string
	Publication
}

func listName(kind string) string {
	if kind == "base" {
		return "full"
	}
	return kind
}

func (e *LowerNumber) Error() string {
	return "the " + listName(e.Kind) + " list number went backwards"
}

func advance(kind string, prev, next Publication) error {
	if prev == (Publication{}) {
		return nil
	}
	a, ok := new(big.Int).SetString(prev.Number, 10)
	if !ok || a.Sign() < 0 || prev.Digest == "" {
		return errors.New("invalid saved list number")
	}
	b, _ := new(big.Int).SetString(next.Number, 10)
	if b.Cmp(a) < 0 {
		return &LowerNumber{kind, next}
	}
	if b.Cmp(a) == 0 && prev.Digest != next.Digest {
		return errors.New("the " + listName(kind) + " list number was reused for different content")
	}
	return nil
}

// KeyID identifies a direct issuer across same-key certificate renewals.
func KeyID(ca *x509.Certificate) string {
	return digest(append(bytes.Clone(ca.RawSubject), ca.RawSubjectPublicKeyInfo...))
}

func canSign(ca *x509.Certificate) bool {
	if ca == nil || !ca.BasicConstraintsValid || !ca.IsCA || len(ca.SubjectKeyId) == 0 {
		return false
	}
	if ca.KeyUsage&x509.KeyUsageCRLSign != 0 {
		return true
	}
	if ca.KeyUsage != 0 {
		return false
	}
	for _, ext := range ca.Extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15}) {
			return false
		}
	}
	return true // No Key Usage extension.
}

// Verify checks all supplied DER. Network reads check the base first and
// can retain it separately if the optional delta fails.
func Verify(ctx context.Context, ca *x509.Certificate, now time.Time, baseDER, deltaDER []byte, previous Checkpoint) (*Snapshot, error) {
	ctx, cancel := clock.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	snap, err := verifyBase(ctx, ca, now, baseDER, previous)
	if err != nil || len(deltaDER) == 0 {
		return snap, err
	}
	return snap.withDelta(ctx, ca, now, deltaDER)
}

func verifyBase(ctx context.Context, ca *x509.Certificate, now time.Time, der []byte, prev Checkpoint, scope ...string) (*Snapshot, error) {
	if !canSign(ca) || len(ca.Raw) == 0 || now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) || len(ca.UnhandledCriticalExtensions) > 0 {
		return nil, errors.New("the saved CA certificate cannot sign a current list")
	}
	signer := KeyID(ca)
	if prev != (Checkpoint{}) && prev.Signer != signer {
		return nil, errors.New("the saved CA key changed")
	}
	base, err := parse(ctx, ca, now, der, scope)
	if err != nil {
		return nil, err
	}
	if base.deltaBase != nil {
		return nil, errDeltaAsFull
	}
	b := base.identity()
	out := &Snapshot{Checkpoint: Checkpoint{Signer: signer, Base: b, Delta: prev.Delta}, ThisUpdate: base.ThisUpdate, NextUpdate: base.NextUpdate, Freshest: base.freshest, Entries: map[string]Entry{}}
	if ca.NotAfter.Before(out.NextUpdate) {
		out.NextUpdate = ca.NotAfter
	}
	if err = apply(ctx, out, base); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if err = advance("base", prev.Base, b); err != nil {
		return nil, err
	}
	out.BasePublished, out.BaseExpires, out.BaseEntries = out.ThisUpdate, out.NextUpdate, out.Entries
	return out, nil
}

func (base *Snapshot) withDelta(ctx context.Context, ca *x509.Certificate, now time.Time, der []byte, scope ...string) (*Snapshot, error) {
	delta, err := parse(ctx, ca, now, der, scope)
	if err != nil {
		return nil, err
	}
	n, _ := new(big.Int).SetString(base.Checkpoint.Base.Number, 10)
	// Only the full publication supplies a delta location. Ignore any
	// noncritical Freshest CRL in the delta, even if it names another host.
	if delta.deltaBase == nil || delta.deltaBase.Cmp(n) > 0 || delta.Number.Cmp(n) < 0 || delta.ThisUpdate.Before(base.ThisUpdate) {
		return nil, errors.New("the delta is for another publication. Copy the matching full and delta files from the CA")
	}
	out := *base
	out.Entries = maps.Clone(base.Entries)
	if err = apply(ctx, &out, delta); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	d := delta.identity()
	if err = advance("delta", base.Checkpoint.Delta, d); err != nil {
		return nil, err
	}
	out.HasDelta = true
	out.Checkpoint.Delta = d
	out.ThisUpdate = delta.ThisUpdate
	if delta.NextUpdate.Before(out.NextUpdate) {
		out.NextUpdate = delta.NextUpdate
	}
	return &out, nil
}

func parse(ctx context.Context, ca *x509.Certificate, now time.Time, der []byte, scope []string) (publication, error) {
	var p publication
	if err := ctx.Err(); err != nil {
		return p, err
	}
	if len(der) == 0 || len(der) > MaxBytes {
		return p, errors.New("empty or oversized revocation list")
	}
	l, err := x509.ParseRevocationList(der)
	if err != nil || len(l.Raw) != len(der) {
		return p, errors.New("invalid DER revocation list")
	}
	if !bytes.Equal(ca.RawSubject, l.RawIssuer) || !bytes.Equal(ca.SubjectKeyId, l.AuthorityKeyId) {
		return p, errors.New("the list does not name the reviewed CA and key")
	}
	switch l.SignatureAlgorithm {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
		x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512, x509.PureEd25519:
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		return p, errors.New("SHA-1 is unsupported. Publish a list signed with SHA-256 or stronger")
	default:
		return p, errors.New("unsupported list signature algorithm")
	}
	if err := l.CheckSignatureFrom(ca); err != nil {
		return p, errors.New("the list signature does not match the reviewed CA")
	}
	// A still-current list can predate a same-subject, same-key renewal.
	// verifyBase checks the signing certificate's own validity separately.
	if l.ThisUpdate.After(now) {
		return p, errors.New("the list starts in the future. Compare the clocks of the CA and this server")
	}
	if !now.Before(l.NextUpdate) {
		return p, fmt.Errorf("the list expired on %s. Publish a new one at the CA", l.NextUpdate.UTC().Format("2006-01-02 15:04 UTC"))
	}
	if l.Number == nil || l.Number.Sign() < 0 || l.Number.BitLen() > 159 {
		return p, errors.New("missing or invalid list number")
	}
	p.RevocationList = l
	if duplicates(l.Extensions) {
		return p, errors.New("duplicate list extension")
	}
	for _, e := range l.Extensions {
		switch {
		case e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 27}):
			rest, err := asn1.Unmarshal(e.Value, &p.deltaBase)
			if !e.Critical || err != nil || len(rest) != 0 || p.deltaBase.Sign() < 0 {
				return p, errors.New("invalid full list number in the delta")
			}
		case e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 28}):
			if !matchesScope(e.Value, scope) {
				return p, errors.New("scoped, indirect or differently addressed lists are not supported")
			}
		case e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 46}):
			if e.Critical {
				return p, errors.New("invalid critical freshest list extension")
			}
			if p.freshest, err = distributionURLs(e.Value); err != nil {
				// This optional location cannot restrict the signed base.
				// Keep it visible as unread, without following any part of it.
				p.freshest = []string{"Unsupported delta address (hidden)"}
			}
		case e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 20}):
			encoded, err := asn1.Marshal(l.Number)
			if e.Critical || err != nil || !bytes.Equal(encoded, e.Value) {
				return p, errors.New("invalid list number extension")
			}
		case e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 35}):
			// A second identifier (issuer/serial) can designate another
			// certificate with the same key. Require the key-only form.
			encoded, err := asn1.Marshal(struct {
				ID []byte `asn1:"tag:0"`
			}{ca.SubjectKeyId})
			if e.Critical || err != nil || !bytes.Equal(encoded, e.Value) {
				return p, errors.New("unsupported list authority identifier")
			}
		case e.Critical:
			return p, errors.New("unsupported critical list extension")
		}
	}
	return p, nil
}

func duplicates(exts []pkix.Extension) bool {
	if len(exts) < 2 {
		return false
	}
	seen := make(map[string]bool, len(exts))
	for _, e := range exts {
		id := e.Id.String()
		if seen[id] {
			return true
		}
		seen[id] = true
	}
	return false
}

func apply(ctx context.Context, snap *Snapshot, p publication) error {
	number := p.Number.String()
	seen := make(map[string]bool, len(p.RevokedCertificateEntries))
	for _, e := range p.RevokedCertificateEntries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.SerialNumber.Sign() <= 0 || e.SerialNumber.BitLen() > 160 {
			return errors.New("invalid entry serial. Publish a list with positive certificate serial numbers")
		}
		serial := e.SerialNumber.Text(16)
		if seen[serial] || duplicates(e.Extensions) {
			return errors.New("duplicate revocation entry or extension")
		}
		seen[serial] = true
		for _, ext := range e.Extensions {
			if ext.Critical || ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 29}) {
				return errors.New("unsupported critical or indirect revocation entry")
			}
			if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 21}) {
				value, err := asn1.Marshal(asn1.Enumerated(e.ReasonCode))
				if err != nil || !bytes.Equal(value, ext.Value) {
					return errors.New("invalid revocation reason extension")
				}
			}
		}
		switch e.ReasonCode {
		case 8: // A cumulative delta can remove a hold or drop an expired entry.
			if p.deltaBase == nil {
				// AD CS can write this reason in a full list. We cannot
				// infer a release or an absence for just this serial.
				if snap.BaseUnknown == nil {
					snap.BaseUnknown = make(map[string]bool)
				}
				snap.BaseUnknown[serial] = true
				continue
			}
			// A permanent revocation remains proof even after expiry.
			if snap.Entries[serial].Reason == 6 {
				delete(snap.Entries, serial)
			}
		case 0, 1, 2, 3, 4, 5, 6, 9, 10:
			if prior, ok := snap.Entries[serial]; ok && prior.Reason != 6 && e.ReasonCode == 6 {
				return errors.New("delta replaces permanent revocation with a hold")
			}
			snap.Entries[serial] = Entry{Since: e.RevocationTime, Reason: e.ReasonCode, Number: number}
		default:
			return errors.New("unsupported revocation reason")
		}
	}
	return nil
}
