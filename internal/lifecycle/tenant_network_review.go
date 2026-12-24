package lifecycle

import (
	"context"
	"errors"
	"net/netip"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// TenantNetworkReview is the effect of an assignment before anyone confirms
// it. It counts and never names the objects of a tenant: a platform
// administrator need not have access to them.
type TenantNetworkReview struct {
	Revision string `json:"revision"`
	// Stops work now and lose their address. Narrows are saved lists of
	// addresses that lose a part.
	Stops   string `json:"stops"`
	Narrows string `json:"narrows"`
	// Unresolved objects use a DNS name that gave no answer.
	Unresolved int `json:"unresolved"`
	// Unchecked: the tenant is not open, so its objects could not be read.
	Unchecked bool `json:"unchecked"`
	// The same for the other tenants: what loses a part, and what could not
	// be compared. A definite conflict refuses the assignment instead.
	OthersNarrow     string `json:"othersNarrow"`
	OthersUnresolved int    `json:"othersUnresolved"`
	// Installation counts the channels for installation alerts that may lead
	// into the networks. One that certainly does refuses the assignment.
	Installation int `json:"installation"`
	// Removed is what the saved assignment has and the next one lacks. A
	// network with another environment or use counts.
	Removed store.TenantAssignment `json:"-"`
}

// ErrTenantNetworksStale refuses a review of entries that started from an
// assignment that is no longer the saved one.
var ErrTenantNetworksStale = errors.New("the networks of this tenant changed after they were opened")

// SavedTenantNetworks is what a platform administrator starts an edit from.
// Damaged rows are no assignment: a new one replaces them. The editor sends
// Revision back with the review.
type SavedTenantNetworks struct {
	store.TenantAssignment
	Damaged  bool
	Revision string
}

func ReadTenantNetworks(ctx context.Context, platform store.Querier, id string) (SavedTenantNetworks, error) {
	a, err := store.GetTenantAssignment(ctx, platform, id)
	if errors.Is(err, store.ErrDamagedNetworks) {
		return SavedTenantNetworks{Damaged: true, Revision: deviceDigest([]any{id, "damaged"})}, nil
	}
	return SavedTenantNetworks{TenantAssignment: a, Revision: deviceDigest([]any{id, a})}, err
}

func removedFrom(current, next store.TenantAssignment) (out store.TenantAssignment) {
	for _, n := range current.Networks {
		if !slices.Contains(next.Networks, n) {
			out.Networks = append(out.Networks, n)
		}
	}
	for _, r := range current.Resolvers {
		if !slices.Contains(next.Resolvers, r) {
			out.Resolvers = append(out.Resolvers, r)
		}
	}
	return out
}

// tenantNetworkTaken refuses networks in which this server already connects
// for somebody else. It names neither the tenant nor the object.
func tenantNetworkTaken(p netip.Prefix) error {
	return conflictf("another tenant already connects to addresses in %s. This server has one route to each address, so two tenants cannot connect to the same network. Assign it for computers with an agent only, or enter a different range", netguard.FormatEntry(p))
}

// TenantNetworkError puts a refusal of the store into words.
func TenantNetworkError(err error) error {
	var taken *store.TenantNetworkTakenError
	if errors.As(err, &taken) {
		return tenantNetworkTaken(taken.Prefix)
	}
	if errors.Is(err, store.ErrDamagedNetworks) {
		return conflictf("the saved networks of another tenant are damaged, so VERNIMP cannot tell which addresses are free. Assign the networks of that tenant again first, or assign these for computers with an agent only")
	}
	return err
}

// ReviewTenantNetworks compares an assignment for tenant id, or for a new
// tenant when id is empty, with what is saved. target and first are the
// running services of that tenant and of the default tenant, or nil.
// installation sends the alerts of the installation. base is
// the revision of the saved networks the entries started from. Only a save leaves it
// empty: the revision of its review covers the saved assignment.
func ReviewTenantNetworks(ctx context.Context, platform store.Querier, id, base string, next store.TenantAssignment, installation *notify.Service, target, first *Service) (TenantNetworkReview, error) {
	var out TenantNetworkReview
	if err := next.Validate(); err != nil {
		return out, invalid("%v", err)
	}
	var current SavedTenantNetworks
	if id != "" {
		row, err := store.GetTenant(ctx, platform, id)
		if err != nil {
			return out, err
		}
		if row.Default {
			return out, conflictf("this tenant uses the addresses of the installation. Networks are assigned to added tenants only")
		}
		if row.State != "active" && row.State != "suspended" {
			return out, conflictf("this tenant is being deleted")
		}
		if current, err = ReadTenantNetworks(ctx, platform, id); err != nil {
			return out, err
		}
		if base != "" && base != current.Revision {
			return out, ErrTenantNetworksStale
		}
		out.Removed = removedFrom(current.TenantAssignment, next)
	}
	if err := store.CheckTenantAssignmentFree(ctx, platform, id, next); err != nil {
		return out, TenantNetworkError(err)
	}
	if err := out.others(ctx, platform, current.TenantAssignment, next, installation, first); err != nil {
		return out, err
	}
	switch {
	case id == "" || (len(current.Networks) == 0 && !current.Damaged): // Nothing works yet that could stop.
	case target == nil:
		out.Unchecked = true
	default:
		before, err := current.Limits()
		if err != nil {
			return out, err
		}
		if current.Damaged { // What still works is only known from memory.
			before = target.Environments.TenantNetworks.Networks()
		}
		after, err := next.Limits()
		if err != nil {
			return out, err
		}
		uses, err := target.NetworkUses(ctx)
		if err != nil {
			return out, err
		}
		stops, narrows, unresolved := effect(uses, before, after)
		out.Stops, out.Narrows, out.Unresolved = CountUses(stops), CountUses(narrows), unresolved
	}
	out.Revision = deviceDigest([]any{id, current.Revision, next, out})
	return out, nil
}

func effect(uses []NetworkUse, before, after netguard.TenantNetworks) (stops, narrows map[string]int, unresolved int) {
	stops, narrows = map[string]int{}, map[string]int{}
	for _, u := range uses {
		switch {
		case u.Unresolved:
			unresolved++
		case u.StopsUnder(before, after):
			stops[u.Kind]++
		case u.NarrowsUnder(before, after):
			narrows[u.Kind]++
		}
	}
	return stops, narrows, unresolved
}

func installationUses(p netip.Prefix) error {
	return conflictf("the installation itself uses a server in %s, for DNS, for installation alerts or as a private certificate authority. Enter a range without this server, or assign the network for computers with an agent only", netguard.FormatEntry(p))
}

// installationTargets compares the networks with the channels that the
// platform itself sends to. No tenant sees them.
func (out *TenantNetworkReview) installationTargets(ctx context.Context, installation *notify.Service, first *Service, added []netip.Prefix) error {
	uses, err := channelUses(ctx, installation)
	if err != nil {
		return err
	}
	if err := first.resolveUses(ctx, uses); err != nil {
		return err
	}
	for _, u := range uses {
		unclear := u.Unresolved
		for _, p := range added {
			if slices.ContainsFunc(u.Addresses, p.Contains) || slices.ContainsFunc(u.Lists, func(l netip.Prefix) bool { return netguard.CoversNetwork(p, l) }) {
				return installationUses(p)
			}
			unclear = unclear || slices.ContainsFunc(u.Lists, p.Overlaps)
		}
		if unclear {
			out.Installation++
		}
	}
	return nil
}

// others checks the default tenant and the installation. They have no assigned
// networks: only what they have saved says which private addresses they use.
func (out *TenantNetworkReview) others(ctx context.Context, platform store.Querier, current, next store.TenantAssignment, installation *notify.Service, first *Service) error {
	had := current.ConnectionPrefixes()
	added := slices.DeleteFunc(next.ConnectionPrefixes(), func(p netip.Prefix) bool {
		return slices.ContainsFunc(had, func(h netip.Prefix) bool { return netguard.CoversNetwork(h, p) })
	})
	if len(added) == 0 {
		return nil
	}
	if first == nil {
		return conflictf("VERNIMP cannot compare these networks with those of the other tenants, because one of them is closed. Open it first, or assign the networks for computers with an agent only")
	}
	uses, err := first.NetworkUses(ctx)
	if err != nil {
		return err
	}
	before := first.Environments.TenantNetworks.Networks()
	for _, p := range added {
		stops, _, _ := effect(uses, before, netguard.UnrestrictedExcept([]netip.Prefix{p}))
		if stops[UseInstallation] > 0 {
			return installationUses(p)
		}
		if len(stops) > 0 {
			return tenantNetworkTaken(p)
		}
	}
	_, narrows, unresolved := effect(uses, before, netguard.UnrestrictedExcept(added))
	out.OthersNarrow, out.OthersUnresolved = CountUses(narrows), unresolved
	return out.installationTargets(ctx, installation, first, added)
}
