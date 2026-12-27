package scep

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"strings"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// KindDeviceIdentity is a SCEP profile for devices that Intune manages. Its
// certificate names the Entra device ID and nothing else, and is good for
// client sign-in only. The kind is chosen when the profile is created and
// stays. The server enforces the shape when the profile is saved, before it
// signs and on the certificate it signed, so that no setting can widen it.
//
// Which IDs a request may carry is decided by allowsDeviceID alone.
const KindDeviceIdentity = "device_identity"

// causeDeviceID is followed by the reason, see deviceIDText.
const (
	causeDeviceID  = "device_id"
	withheldDevice = causeDeviceID + ":certificate:"
)

const zeroID = "00000000-0000-0000-0000-000000000000"

// The only uses of a device identity certificate.
func signingOnly() []string  { return []string{"digital_signature"} }
func clientSignIn() []string { return []string{"client_auth"} }

func notClientAuth(u asn1.ObjectIdentifier) bool { return !u.Equal(usageOIDs["client_auth"]) }

func (s Settings) deviceIdentity() bool { return s.Kind == KindDeviceIdentity }

// isDeviceID is an Entra device ID as Entra writes it: lower case, with hyphens.
func isDeviceID(v string) bool { return uuid.MatchString(v) && v != zeroID }

// allowsDeviceID decides whether this request may carry this device ID. Until
// VERNIMP can check the SCEP profiles of the tenant, only an ID that the
// profile lists exactly is allowed.
func (p Profile) allowsDeviceID(id string) bool {
	return slices.Contains(p.Names.CommonNames, id)
}

// fillDeviceIdentity sets what the kind fixes, where the input left it empty.
func (s *Settings) fillDeviceIdentity() {
	if len(s.ExtendedUsage) == 0 {
		s.ExtendedUsage = clientSignIn()
	}
	if len(s.KeyUsages) == 0 {
		s.KeyUsages = signingOnly()
	}
	for i, id := range s.Names.CommonNames {
		s.Names.CommonNames[i] = strings.ToLower(strings.TrimSpace(id))
	}
}

// checkKind checks the settings that the kind fixes.
func (s Settings) checkKind() error {
	n := s.Names
	switch {
	case s.Kind == "":
		return nil
	case s.Kind != KindDeviceIdentity:
		return errors.New("kind must be device_identity, or left out")
	case s.Protocol != ProtocolSCEP:
		return errors.New("a device identity profile uses SCEP, as Intune does for device certificates. Leave kind out for an EST profile")
	case s.Authorization != AuthIntune:
		return errors.New("a device identity profile authorizes devices with Microsoft Intune. Set authorization to intune")
	case !slices.Equal(s.ExtendedUsage, clientSignIn()):
		return errors.New("a device identity certificate is for client sign-in only. Set extendedKeyUsages to client_auth alone")
	case !slices.Equal(s.KeyUsages, signingOnly()):
		return errors.New("a device identity certificate only signs. Set keyUsages to digital_signature alone")
	case len(n.DNS)+len(n.IPRanges)+len(n.EmailDomains)+len(n.UPNSuffixes)+len(n.URIPrefixes)+len(n.Subject)+len(n.Intune) != 0:
		return errors.New("a device identity certificate carries only the Entra device ID. Remove every other kind of name")
	case len(n.CommonNames) == 0:
		return errors.New("list the Entra device IDs that may enroll, one per line")
	}
	for _, id := range n.CommonNames {
		if !isDeviceID(id) {
			return fmt.Errorf("%q is not an Entra device ID. Copy the Device ID from the device in Entra ID, for example 0dc7b83d-1f2e-4a5b-9c8d-7e6f5a4b3c2d", id)
		}
	}
	return nil
}

// deviceCAError says why the CA cannot issue a device identity certificate.
type deviceCAError string

func (e deviceCAError) Error() string { return string(e) }

// deviceIssuer checks that the VERNIMP CA issues the certificate as the
// profile asks: no name or use of its own, and no name limit that a device ID
// breaks. A verifier that checks the common name against a DNS limit refuses
// the certificate, so any permitted name limit counts.
func (s *Server) deviceIssuer(ctx context.Context, q store.Querier, caID string) error {
	policy, err := s.ca.LeafPolicy(ctx, q, caID)
	if err != nil {
		return err
	}
	switch {
	case len(policy.AllowedNamePatterns) != 0:
		return deviceCAError("this CA only issues its configured DNS names, and a device ID is not one of them. Choose a VERNIMP CA without a list of allowed names")
	case policy.EKUTemplate != "tls_client" && policy.EKUTemplate != "tls_both":
		return deviceCAError("this CA issues server certificates only. Choose a VERNIMP CA that issues client certificates")
	}
	chain, err := s.ca.Chain(ctx, q, caID)
	if err != nil {
		return err
	}
	for _, c := range chain {
		if len(c.PermittedDNSDomains)+len(c.PermittedIPRanges)+len(c.PermittedEmailAddresses)+len(c.PermittedURIDomains) != 0 {
			return deviceCAError(fmt.Sprintf("the CA certificate %q limits the names it may sign, and a device ID is outside that limit. Choose a VERNIMP CA without name limits", c.Subject.CommonName))
		}
	}
	return nil
}

// allowDeviceID checks a request of a device identity profile. Every
// alternative name is refused, the tag with the SID that Intune adds for a
// device joined to Active Directory too as well: the certificate names the
// device ID alone, so it gives no SID-based mapping to an account.
func (p Profile) allowDeviceID(r *request) error {
	no := func(reason string) error { return refuse(wire.BadRequest, causeDeviceID+":"+reason) }
	if !slices.Contains(p.KeyTypes, r.keyType) {
		return refuse(wire.BadAlg, causeKeyType)
	}
	subject := r.identity.Subject
	if len(subject) != 1 || subject[0].Type != "CN" {
		return no("subject")
	}
	id := subject[0].Value
	if !isDeviceID(id) {
		return no("not_id")
	}
	if len(r.identity.SANs) != 0 || r.csr != nil && slices.ContainsFunc(r.csr.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidSAN) }) {
		if slices.ContainsFunc(r.identity.SANs, namesAccount) {
			return no("sid")
		}
		return no("alternative_name")
	}
	if r.csr != nil {
		if reason := deviceIDUsage(r.csr); reason != "" {
			return no(reason)
		}
	}
	// Whether the ID may enroll is decided before signing, see checkDeviceIssue.
	return nil
}

// deviceIDUsage refuses a request that asks for another use than client
// sign-in. A request for key encipherment besides the signature is common in
// Intune profiles. The certificate only signs.
func deviceIDUsage(csr *x509.CertificateRequest) string {
	for _, e := range csr.Extensions {
		switch {
		case e.Id.Equal(oidAccountSID):
			return "account"
		case e.Id.Equal(oidKeyUsage):
			var bits asn1.BitString
			if rest, err := asn1.Unmarshal(e.Value, &bits); err != nil || len(rest) != 0 || bits.BitLength > 9 {
				return "usage"
			}
			var usage x509.KeyUsage
			for i := range bits.BitLength {
				usage |= x509.KeyUsage(bits.At(i) << i)
			}
			if usage&x509.KeyUsageDigitalSignature == 0 || usage&^(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment) != 0 {
				return "usage"
			}
		case e.Id.Equal(oidExtendedUsage):
			var usages []asn1.ObjectIdentifier
			if rest, err := asn1.Unmarshal(e.Value, &usages); err != nil || len(rest) != 0 || slices.ContainsFunc(usages, notClientAuth) {
				return "usage"
			}
		case e.Id.Equal(oidApplications):
			if slices.ContainsFunc(applicationUsages(e.Value), notClientAuth) {
				return "usage"
			}
		}
	}
	return ""
}

// checkDeviceIssue runs before the CA signs. The CA may have been changed
// since the profile was saved, and the list of IDs since the request arrived.
// It returns the subject of the certificate, built new from the device ID, so
// that nothing of the device's own encoding reaches the certificate.
func (s *Server) checkDeviceIssue(ctx context.Context, q store.Querier, p Profile, row record, stored material) ([]byte, error) {
	no := func(reason string) ([]byte, error) { return nil, refuse(wire.BadRequest, causeDeviceID+":"+reason) }
	if p.ordered() {
		return no("ca")
	}
	if err := s.deviceIssuer(ctx, q, p.CAID); errors.As(err, new(deviceCAError)) {
		return no("ca")
	} else if err != nil {
		return nil, err
	}
	subject, _, err := parseSubject(stored.Subject)
	if err != nil || len(subject) != 1 || subject[0].Type != "CN" || !isDeviceID(subject[0].Value) || !slices.Equal(row.identity.Subject, subject) {
		return no("subject")
	}
	if stored.SAN != nil || len(row.identity.SANs) != 0 {
		return no("alternative_name")
	}
	if !p.allowsDeviceID(subject[0].Value) {
		return no("not_listed")
	}
	return deviceSubject(subject[0].Value)
}

// deviceSubject is the subject of a device identity certificate: one CN, the device ID.
func deviceSubject(id string) ([]byte, error) {
	return asn1.Marshal(pkix.Name{CommonName: id}.ToRDNSequence())
}

// deviceLeafCheck is checkDeviceLeaf. A test of this package sets
// Server.leafCheck to see what happens with a certificate that a VERNIMP CA
// does not sign.
func (s *Server) deviceLeafCheck(leaf *x509.Certificate, key string, subject []byte) string {
	if s.leafCheck != nil {
		return s.leafCheck(leaf, key, subject)
	}
	return checkDeviceLeaf(leaf, key, subject)
}

// checkDeviceLeaf checks the signed certificate before the device gets it. It
// returns the reason it is refused, or an empty text.
func checkDeviceLeaf(leaf *x509.Certificate, key string, subject []byte) string {
	switch {
	case digestOf(leaf.RawSubjectPublicKeyInfo) != key:
		return "key"
	case leaf.IsCA:
		return "ca"
	case !bytes.Equal(leaf.RawSubject, subject):
		return "names"
	case len(leaf.DNSNames)+len(leaf.EmailAddresses)+len(leaf.IPAddresses)+len(leaf.URIs) != 0:
		return "names"
	case !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) || len(leaf.UnknownExtKeyUsage) != 0:
		return "usage"
	case leaf.KeyUsage != x509.KeyUsageDigitalSignature:
		return "key_usage"
	}
	// Extensions a VERNIMP CA puts into a device identity certificate. Any other
	// one could name or allow something the profile does not.
	known := []asn1.ObjectIdentifier{
		{2, 5, 29, 14}, {2, 5, 29, 35}, oidKeyUsage, oidExtendedUsage, oidBasicConstraints, {2, 5, 29, 31}, {1, 3, 6, 1, 5, 5, 7, 1, 1},
	}
	for _, e := range leaf.Extensions {
		if !slices.ContainsFunc(known, e.Id.Equal) {
			return "extension"
		}
	}
	return ""
}

// deviceIDText is the sentence an operator reads for a refusal of a device
// identity profile.
func deviceIDText(reason string) string {
	switch reason {
	case "subject":
		return "The subject of the request has to be the Entra device ID alone, as CN={{AAD_Device_ID}}. This one has further fields or names. Set the subject name format of the SCEP profile in Intune to CN={{AAD_Device_ID}}."
	case "not_id":
		return "The common name of the request is not an Entra device ID. Set the subject name format of the SCEP profile in Intune to CN={{AAD_Device_ID}}."
	case "alternative_name":
		return "The request contains an alternative name. A device identity certificate names only the device ID, so remove the subject alternative names from the SCEP profile in Intune."
	case "sid":
		return "The request contains the account identifier (SID) that Intune adds when the SCEP profile in Intune sets the URI to {{OnPremisesSecurityIdentifier}}. A device identity certificate names only the device ID and gives no sign-in to an account, so remove that URI from the profile in Intune."
	case "stopped":
		return "This profile issues nothing, because its CA signed a certificate with more than the device ID. The profile page says what to do. The device asks again with its next Intune challenge."
	case "changed":
		return "The profile, its connection to Intune or its production grant changed while Intune validated this request. The device asks again by itself."
	case "account":
		return "The request asks for the extension with an account identifier (SID). A device identity certificate names only the device ID. Remove the extension on the device."
	case "usage":
		return "The request asks for another use than client sign-in. In the SCEP profile in Intune, choose Client Authentication alone and the key usage Digital signature."
	case "not_listed":
		return "This device ID is not on the list of the profile. Add it to the profile if this device may enroll."
	case "ca":
		return "The issuing CA was changed, and it would now add a name or a use, or it limits names, so it cannot issue a certificate that names only the device ID. Edit and save the profile to see the reason, or create the profile again with another CA."
	}
	if part, ok := strings.CutPrefix(reason, "certificate:"); ok {
		return "The CA signed a certificate that carries more than the device ID or another use (" + part + "). VERNIMP revoked it, kept it from the device and stopped the profile. Check the settings of the issuing CA, then let the profile go on."
	}
	return "The request does not fit a device identity profile."
}

// withholdDeviceLeaf keeps a signed certificate that is not what the profile
// allows from the device. It stays stored and is revoked at once, the request
// is refused with the reason, Intune hears of the failure, and the profile
// issues nothing more until an administrator lets it go on. A repeated request
// or a poll gets this same refusal, never a new certificate.
func (s *Server) withholdDeviceLeaf(ctx context.Context, tx *sql.Tx, p Profile, row *record, c store.Certificate, v store.Version, csr []byte, reason string) error {
	target, err := store.GetIssuingRevocationTarget(ctx, tx, v.ID)
	if err != nil {
		return err
	}
	now := s.now()
	if err := store.RecordIssuingRevocation(ctx, tx, store.IssuingRevocation{IssuingRevocationTarget: target, Revoked: now}); err != nil {
		return err
	}
	// A refused request names no version. The certificate entry keeps the revoked one.
	row.state, row.info, row.cause, row.certificate = stateRefused, string(wire.BadRequest), withheldDevice+reason, c.ID
	var stored []byte
	if row.report == reportPending {
		stored = []byte(store.JSONString(material{CSR: csr}))
	}
	if _, err := tx.ExecContext(ctx, `UPDATE scep_requests SET state='refused',fail_info=?,cause=?,certificate_id=?,report_state=?,material=?,updated_ms=? WHERE id=?`,
		row.info, row.cause, c.ID, row.report, stored, store.Ms(now), row.id); err != nil {
		return err
	}
	if err := s.ca.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "version.revocation_recorded", ObjectType: "certificate", ObjectID: c.ID,
		Detail: map[string]any{"version": v.ID, "ca_profile": p.CAID, "generation": target.Generation, "reason_code": 0, "withheld": reason}}); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, "UPDATE scep_profiles SET stopped_ms=? WHERE id=? AND stopped_ms IS NULL", store.Ms(now), p.ID)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return err
	}
	if err := s.event(ctx, tx, "system", p.Protocol+".profile_stopped", p.ID, map[string]any{"request": row.id, "certificate": c.ID, "reason": reason}); err != nil {
		return err
	}
	return s.ca.Audit.RaiseAlert(ctx, tx, "scep_profile", p.ID, stopCondition, fmt.Sprintf(
		"%s issues no more certificates, because its CA signed a certificate with more than the device ID or another use (%s). VERNIMP revoked it and kept it from the device. Check the issuing CA, then let the profile go on.", p.Name, reason))
}

// unchangedSince says whether the profile that Intune validated a request for
// still has the same app registration and settings. The grant is checked in
// the transaction that signs, see admit.
func (p Profile) unchangedSince(seen Profile) bool {
	return seen.approved() == p.approved()
}
