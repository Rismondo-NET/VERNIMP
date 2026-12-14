package hostagent

import (
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

var _ adapters.PlaceNameCheck = (*Adapter)(nil)

// CheckPlaceNames keeps an LDAPS binding to the domain controller it runs on.
// The worker can only renew the local NTDS selection, and Windows picks the
// LDAPS certificate by the controller's exact DNS name: a DNS subject
// alternative name equal to it, or the common name of a leaf without DNS
// names. A wildcard does not count. Every other kind is left as it is.
func (*Adapter) CheckPlaceNames(b adapters.Binding, target string, names []string) error {
	if b.Kind != workerchan.LDAPSBinding {
		return nil
	}
	dc := b.Params["dc_fqdn"]
	if target != "" {
		evidence := map[string]any{"dcFqdn": dc, "enrolledHost": target}
		if !strings.Contains(target, ".") {
			return refused(cause.LDAPSHostNameUnknown, evidence)
		}
		if !strings.EqualFold(strings.TrimSuffix(target, "."), dc) {
			return refused(cause.LDAPSHostMismatch, evidence)
		}
	}
	if names == nil || slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, dc) }) {
		return nil
	}
	wildcard := slices.ContainsFunc(names, func(n string) bool { return wildcardCovers(n, dc) })
	return refused(cause.LDAPSCertificateName, map[string]any{"dcFqdn": dc, "certificateNames": slices.Clone(names), "wildcardOnly": wildcard})
}

// wildcardCovers says whether a one-label wildcard would match name in a
// browser. Windows does not accept it for LDAPS; the refusal says so.
func wildcardCovers(pattern, name string) bool {
	suffix, ok := strings.CutPrefix(pattern, "*.")
	if !ok {
		return false
	}
	_, rest, found := strings.Cut(name, ".")
	return found && strings.EqualFold(rest, suffix)
}

// refused parks the work with the cause: an operator has to change the
// pairing or the certificate, and nothing reached the host.
func refused(code string, evidence map[string]any) error {
	why := cause.Cause{Code: code, Evidence: evidence}
	return &engine.Parked{Code: code, Evidence: evidence, Reason: cause.Sentence(why, false)}
}
