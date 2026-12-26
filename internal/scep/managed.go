package scep

import (
	"encoding/asn1"
	"encoding/json"
	"slices"
	"strings"
	"unicode"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
)

// The kinds of names that a profile can leave to Intune. A kind that Intune
// manages needs no list. With a list, a value has to be on it as well.
//
// What Intune proves: the challenge in the request is encrypted and signed by
// Intune, belongs to one device and one SCEP profile of the tenant, expires, and
// holds the subject and the alternative names that Intune expects.
// validateRequest compares the request with them.
//
// What it does not prove:
//   - For which VERNIMP profile the challenge was made. Intune is not told where
//     the request arrived. So the subject has to carry the mark of the profile,
//     see checkMark: Intune compares the subject, and only a certificate profile
//     that was made for this VERNIMP profile writes the mark into it.
//   - Alternative names. How Intune treats added ones is not documented, so they
//     always need their lists.
//   - Anything else in the request. One with the right names and an added account
//     identifier (SID) passed Intune ("ESC1 over Intune").
//   - What a name means. The device name, serial number, IMEI and FQDN are what
//     the device says about itself, so its holder can forge them. The answer names
//     no device and no variable, so VERNIMP only knows that Intune confirmed a
//     name, never that the name is the ID of a device.
//
// Therefore Intune only ever replaces the list of the common name or of the other
// subject fields. Everything else about a request is checked here.
//
// No release creates such a profile yet, see Options.IntuneNames. Microsoft
// documents that Intune compares the subject and the alternative names. It does
// not document that Intune refuses a subject with an added or changed field, and
// the mark depends on that. It has to be shown against the real service first.
const (
	managedCommonName = "common_name"
	managedSubject    = "subject"
)

var managedKinds = []string{managedCommonName, managedSubject}

// managed are the kinds that Intune manages. A stored value means nothing in a
// profile that does not ask Intune about each request.
func (s Settings) managed() []string {
	if s.Authorization != AuthIntune || s.Protocol == ProtocolEST {
		return nil
	}
	return s.Names.Intune
}

func (s Settings) manages(kind string) bool { return slices.Contains(s.managed(), kind) }

func (s Settings) forServers() bool { return slices.Contains(s.ExtendedUsage, "server_auth") }

// checkManaged checks the setting itself.
func (s Settings) checkManaged() error {
	n := s.Names
	switch {
	case len(n.Intune) == 0:
		return nil
	case s.Authorization != AuthIntune || s.Protocol == ProtocolEST:
		return errIntuneNames("only a profile that authorizes devices with Intune can leave names to Intune. Remove names.intune, or set authorization to intune")
	case slices.ContainsFunc(n.Intune, func(k string) bool { return !slices.Contains(managedKinds, k) }):
		return errIntuneNames("names.intune may contain " + strings.Join(managedKinds, ", "))
	}
	return nil
}

type errIntuneNames string

func (e errIntuneNames) Error() string { return string(e) }

// isMark finds the subject field that binds a request to this profile. It is not
// a name, so no list has to contain it.
func (p Profile) isMark(a attribute) bool {
	return len(p.managed()) != 0 && a.Type == "OU" && a.Value == p.ID
}

// checkMark requires the mark exactly once. Without it a challenge that Intune
// made for another profile, or for another SCEP server, would be good here.
func (p Profile) checkMark(who identity) error {
	marks := 0
	for _, a := range who.Subject {
		if p.isMark(a) {
			marks++
		}
	}
	if len(p.managed()) != 0 && marks != 1 {
		return refuse(wire.BadRequest, causeMark)
	}
	return nil
}

// checkShape refuses subjects that two programs could read differently, and known
// parts of a request that ask for something else than names. It only applies when
// Intune manages a kind of name, because a list has already limited what a
// subject can say. An unknown extension or attribute passes, see checkContent.
func (s Settings) checkShape(r *request) error {
	if len(s.managed()) == 0 {
		return nil
	}
	for _, a := range r.identity.Subject {
		// An asterisk is a pattern for the Windows agent.
		if !plainText(a.Value) || strings.Contains(a.Value, "*") || a.Type == fieldEmail && !plainAddress(a.Value) {
			return refuse(wire.BadRequest, causeForm)
		}
	}
	if r.csr == nil { // a certificate, compared with its request
		return nil
	}
	if !plainSubject(r.csr.RawSubject) {
		return refuse(wire.BadRequest, causeForm)
	}
	return s.checkContent(r.csr)
}

// plainText refuses line and paragraph separators. cleanText has refused every
// other invisible character.
func plainText(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return unicode.In(r, unicode.Zl, unicode.Zp) })
}

func plainAddress(s string) bool {
	_, domain, _ := strings.Cut(s, "@")
	return namepolicy.ValidDNSName(domain) && atDomain([]string{strings.ToLower(domain)}, s)
}

// plainSubject accepts one value for each field, except for organizational units
// and domain components, in a string type that every program reads alike.
func plainSubject(raw []byte) bool {
	var sets []asn1.RawValue
	if rest, err := asn1.Unmarshal(raw, &sets); err != nil || len(rest) != 0 {
		return false
	}
	seen := map[string]bool{}
	for _, set := range sets {
		var fields []struct {
			Type  asn1.ObjectIdentifier
			Value asn1.RawValue
		}
		if rest, err := asn1.UnmarshalWithParams(set.FullBytes, &fields, "set"); err != nil || len(rest) != 0 || len(fields) != 1 {
			return false
		}
		value, kind := fields[0].Value, subjectTypes[fields[0].Type.String()]
		if seen[kind] && kind != "OU" && kind != fieldDomain || value.Class != asn1.ClassUniversal {
			return false
		}
		seen[kind] = true
		switch value.Tag {
		case asn1.TagPrintableString, asn1.TagUTF8String, asn1.TagIA5String:
		case asn1.TagBMPString:
			// encoding/asn1 drops a NUL at the end and combines surrogates.
			for i := 0; i+1 < len(value.Bytes); i += 2 {
				if high := value.Bytes[i]; high == 0 && value.Bytes[i+1] == 0 || high >= 0xd8 && high <= 0xdf {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

// checkConfirmed refuses to go on with a stored request whose names Intune
// manages, unless the tenant of the profile has confirmed this very request. It
// stands before each way to a certificate: signing, an order at the AD CS CA,
// each submission of that order and the certificate that comes back. A request
// from before the setting, or from another kind of authorization, has no answer.
func (p Profile) checkConfirmed(stored []byte) error {
	if len(p.managed()) == 0 {
		return nil
	}
	var m material
	if p.Intune == nil || len(stored) == 0 || json.Unmarshal(stored, &m) != nil || m.Intune == "" || m.Intune != p.Intune.TenantID {
		return refuse(wire.BadRequest, causeUnconfirmed)
	}
	return nil
}
