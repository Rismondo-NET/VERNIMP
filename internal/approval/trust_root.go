package approval

import (
	"context"
	"slices"
	"strings"
)

const (
	ActionTrustRoot   = "trust_root"
	ActionUntrustRoot = "untrust_root"
	// TrustRootType names a root certificate by its SHA-256.
	TrustRootType = "trust_root"

	caProfileType = "ca_profile"
)

// How many computers, and CAs under the root, one approval can name.
const (
	MaxTrustHosts = 500
	maxTrustCAs   = 500
)

func trustAction(action string) bool { return action == ActionTrustRoot || action == ActionUntrustRoot }

func requiresConsole(ctx context.Context, sc Scope) bool {
	return IsMCP(ctx) || sc.MCPPreview || ctx.Value(portalGrantKey{}) != nil
}

func checkTrustObjects(ctx context.Context, objects []Ref) error {
	if IsMCP(ctx) {
		return invalid("approve a trusted root in the console")
	}
	roots, hosts, cas := 0, 0, 0
	for _, o := range objects {
		switch o.Type {
		case TrustRootType:
			roots++
			if !deviceDigest.MatchString(o.ID) {
				return invalid("name the root certificate by its SHA-256")
			}
		case workerHostType:
			hosts++
		case caProfileType:
			cas++
		}
	}
	if roots != 1 || hosts == 0 || hosts > MaxTrustHosts || cas == 0 || cas > maxTrustCAs || roots+hosts+cas != len(objects) {
		return invalid("this approval names one root certificate, the certificate authorities under it (at most %d) and between 1 and %d computers", maxTrustCAs, MaxTrustHosts)
	}
	return nil
}

// RootCAs are the CAs whose certificates a trusted root covers: the one that it
// is recorded for and all others under it.
func (s Scope) RootCAs() string {
	return strings.Join(slices.Sorted(slices.Values(append([]string{s.CAProfile}, s.TrustCAs...))), " ")
}

// spentOnRoot says whether the approval was given for this root with exactly
// these CAs on this computer. It covers a job for each computer it names.
func (a Approval) spentOnRoot(sc Scope) bool {
	if a.Action != sc.Action || sc.TrustRoot == "" || sc.WorkerHost == "" {
		return false
	}
	others := slices.DeleteFunc(slices.Clone(a.Objects), func(o Ref) bool { return o.Type == workerHostType && o.ID != sc.WorkerHost })
	want := sc.Named()
	return len(others) == len(want) && !slices.ContainsFunc(want, func(o Ref) bool { return !slices.Contains(others, o) })
}
