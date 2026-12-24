package lifecycle

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

// DeviceAddressReview answers what a change would do before anyone confirms
// it. It reads saved settings and looks saved DNS names up. No device is
// contacted. Addresses is the exact list to confirm, or empty while a line still
// needs a decision.
type DeviceAddressReview struct {
	DeviceAddressView
	Addresses []string            `json:"addresses"`
	Lines     []DeviceAddressLine `json:"lines"`
	// Wide lists the networks larger than one site usually needs.
	Wide []string `json:"wide"`
	// Replaces lists entries of the same environment inside a new network.
	Replaces []DeviceAddressReplaced `json:"replaces"`
	// Remaining lists what still allows a part of a removed network.
	Remaining []string `json:"remaining"`
	// Affected use an address inside an allowed network, also through a DNS name,
	// or can no longer be reached once it is removed or moved. Names have no
	// address now, so nobody knows whether they are inside it.
	Affected []DeviceAddressUse `json:"affected"`
	Names    []DeviceAddressUse `json:"names"`
}

type DeviceAddressReplaced struct {
	Address string `json:"address"`
	State   string `json:"state"`
}

// DeviceAddressLine is the answer for one submitted entry. It carries the
// position, never the text: a pasted URL or token may contain a credential.
type DeviceAddressLine struct {
	Line      int                   `json:"line"`
	Status    string                `json:"status"` // ready, choose or blocked
	Addresses []string              `json:"addresses"`
	Reason    string                `json:"reason,omitempty"`
	Choices   []DeviceAddressChoice `json:"choices"`
}

// DeviceAddressChoice is one correction the administrator can pick: the network
// or the address of an entry with host bits, a network without what overlaps it,
// or a move from the environment that holds the entry.
type DeviceAddressChoice struct {
	Kind            string   `json:"kind"` // network, address, without or move
	Addresses       []string `json:"addresses"`
	FromEnvironment string   `json:"fromEnvironment,omitempty"`
}

type DeviceAddressReviewQuery struct {
	Environment     string   `json:"environment"`
	FromEnvironment string   `json:"fromEnvironment,omitempty"`
	Action          string   `json:"action"`
	Addresses       []string `json:"addresses"`
}

// netguardReason is the parser's sentence. It never contains the entry.
func netguardReason(err error) string {
	if errors.Is(err, netguard.ErrTooManyNetworks) {
		return "This range needs too many networks. Enter a network such as 10.20.0.0/24, or split the range."
	}
	text := err.Error()
	return strings.ToUpper(text[:1]) + text[1:] + "."
}

func formatNetworks(networks []netip.Prefix) []string {
	out := make([]string, 0, len(networks))
	for _, p := range networks {
		out = append(out, netguard.FormatEntry(p))
	}
	return out
}

// ReviewDeviceAddresses reads each entry as written, offers a correction where
// the text is ambiguous and shows the effect of the change. It changes nothing.
func (a Acting) ReviewDeviceAddresses(ctx context.Context, in DeviceAddressReviewQuery) (DeviceAddressReview, error) {
	out := DeviceAddressReview{Addresses: []string{}, Lines: []DeviceAddressLine{}, Wide: []string{}, Replaces: []DeviceAddressReplaced{},
		Remaining: []string{}, Affected: []DeviceAddressUse{}, Names: []DeviceAddressUse{}}
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return out, err
	}
	if err := checkEnvironment(in.Environment); err != nil {
		return out, err
	}
	if err := (DeviceAddressChange{Environment: in.Environment, FromEnvironment: in.FromEnvironment, Action: in.Action}).checkAction(); err != nil {
		return out, err
	}
	if len(in.Addresses) == 0 || len(in.Addresses) > deviceChangeLimit {
		return out, invalid("enter 1 to %d addresses, networks or ranges", deviceChangeLimit)
	}
	state, err := a.reviewDeviceAddresses(ctx)
	if err == nil {
		err = a.s.lookUpNames(ctx, &state)
	}
	if err != nil {
		return out, err
	}
	out.DeviceAddressView = state.view
	var networks []netip.Prefix
	ready := true
	for i, value := range in.Addresses {
		line, found := a.s.reviewDeviceLine(state, in, value, networks)
		line.Line = i + 1
		out.Lines = append(out.Lines, line)
		networks = append(networks, found...)
		ready = ready && line.Status == "ready"
	}
	if !ready {
		return out, nil
	}
	if len(networks) > deviceChangeLimit {
		return out, invalid("these ranges need %d networks, and one change can hold %d. Enter fewer ranges", len(networks), deviceChangeLimit)
	}
	if err := state.roomFor(in.Action, in.Environment, networks); err != nil {
		return out, err
	}
	out.Addresses = formatNetworks(networks)
	a.s.deviceImpact(state, in, networks, &out)
	return out, nil
}

func (s *Service) reviewDeviceLine(state deviceState, in DeviceAddressReviewQuery, value string, earlier []netip.Prefix) (DeviceAddressLine, []netip.Prefix) {
	line := DeviceAddressLine{Status: "blocked", Addresses: []string{}, Choices: []DeviceAddressChoice{}}
	entry, err := netguard.ReadPrivateEntry(value, deviceChangeLimit)
	if err != nil {
		line.Reason = netguardReason(err)
		return line, nil
	}
	if len(entry.Networks) == 0 {
		line.Status = "choose"
		line.Reason = "This is an address inside a network, not the network itself. Choose which one you mean."
		line.Choices = append(line.Choices, DeviceAddressChoice{Kind: "network", Addresses: []string{netguard.FormatEntry(entry.Network)}})
		if entry.Address.IsValid() {
			line.Choices = append(line.Choices, DeviceAddressChoice{Kind: "address", Addresses: []string{netguard.FormatEntry(entry.Address)}})
		}
		return line, nil
	}
	line.Addresses = formatNetworks(entry.Networks)
	var overlaps []netip.Prefix
	split := true // every refusal names what overlaps
	for _, network := range entry.Networks {
		if slices.ContainsFunc(earlier, network.Overlaps) {
			line.Reason = "This repeats or overlaps an earlier line."
			return line, nil
		}
		value := netguard.FormatEntry(network)
		var reason string
		switch in.Action {
		case "allow":
			f := s.deviceRestriction(state, in.Environment, network)
			reason = f.reason
			overlaps = append(overlaps, f.overlaps...)
			split = split && (reason == "" || len(f.overlaps) > 0)
			if f.moveFrom != "" && len(entry.Networks) == 1 {
				line.Choices = append(line.Choices, DeviceAddressChoice{Kind: "move", Addresses: []string{value}, FromEnvironment: f.moveFrom})
			}
		case "move":
			reason = s.moveRestriction(state, in.FromEnvironment, in.Environment, network)
		case "remove":
			if e, ok := state.entries[value]; !ok || e.env != in.Environment || e.state == "removed" {
				reason = "Only addresses added in this environment from the console can be removed."
			}
		case "release":
			reason = s.releaseRestriction(state, in.Environment, network)
		}
		if line.Reason == "" {
			line.Reason = reason
		}
	}
	if line.Reason == "" {
		line.Status = "ready"
		return line, entry.Networks
	}
	if !split || len(overlaps) == 0 {
		return line, nil
	}
	var rest []netip.Prefix
	for _, network := range entry.Networks {
		left, err := netguard.WithoutNetworks(network, overlaps, deviceChangeLimit-len(rest))
		if err != nil {
			return line, nil
		}
		rest = append(rest, left...)
	}
	// Offer only what the next review accepts: a part can be an address that is
	// never listed, or an entry that this environment has already.
	rest = slices.DeleteFunc(rest, func(part netip.Prefix) bool {
		_, err := netguard.ParsePrivateNetwork(netguard.FormatEntry(part))
		return err != nil || s.deviceRestriction(state, in.Environment, part).reason != ""
	})
	if len(rest) > 0 {
		line.Choices = append(line.Choices, DeviceAddressChoice{Kind: "without", Addresses: formatNetworks(rest)})
	}
	return line, nil
}

// losing returns the uses that are reachable in env with networks and not
// without them, each once. A paused network counts as if it were allowed, a
// removed one gives no access that could be lost.
func (s *Service) losing(state deviceState, env string, networks []netip.Prefix) []DeviceAddressUse {
	without := *state.lists.Addresses[env]
	without.Direct = slices.DeleteFunc(slices.Clone(without.Direct), func(p netip.Prefix) bool { return slices.Contains(networks, p) })
	with := without
	with.Direct = slices.Concat(without.Direct, slices.DeleteFunc(slices.Clone(networks), func(p netip.Prefix) bool {
		return state.entries[netguard.FormatEntry(p)].state == "removed"
	}))
	out := []DeviceAddressUse{}
	for _, use := range state.view.Environments[env].Uses {
		if at, _ := state.addresses(use.Host); len(at) == 0 {
			continue
		}
		_, before := s.refused(&state, env, use, &with)
		_, after := s.refused(&state, env, use, &without)
		if before == nil && after != nil {
			out = append(out, use)
		}
	}
	return out
}

func (s *Service) deviceImpact(state deviceState, in DeviceAddressReviewQuery, networks []netip.Prefix, out *DeviceAddressReview) {
	uses := state.view.Environments[in.Environment].Uses
	for _, network := range networks {
		value := netguard.FormatEntry(network)
		if (in.Action == "allow" || in.Action == "move") && netguard.WideNetwork(network) {
			out.Wide = append(out.Wide, value)
		}
		switch in.Action {
		case "allow":
			for _, inside := range state.replacedBy(in.Environment, network) {
				shown := state.entries[inside].state
				if shown == "restore" || shown == "defaults" {
					shown = "held"
				}
				out.Replaces = append(out.Replaces, DeviceAddressReplaced{Address: inside, State: shown})
			}
		case "remove":
			for _, other := range s.Environments.InstalledDevices(in.Environment).Networks() {
				if other.Overlaps(network) {
					out.Remaining = append(out.Remaining, netguard.FormatEntry(other))
				}
			}
			for _, value := range state.order {
				if e := state.entries[value]; e.env == in.Environment && e.state == "allowed" && !slices.Contains(networks, e.network) && e.network.Overlaps(network) {
					out.Remaining = append(out.Remaining, value)
				}
			}
		}
	}
	switch in.Action {
	case "release":
		return
	case "allow":
		out.Affected = state.usesReaching(uses, netguard.AddressList{Direct: networks})
	case "remove":
		out.Affected = s.losing(state, in.Environment, networks)
	case "move":
		out.Affected = s.losing(state, in.FromEnvironment, networks)
	}
	for _, env := range deviceOrder {
		if env != in.Environment && env != in.FromEnvironment {
			continue
		}
		for _, use := range state.view.Environments[env].Uses {
			if at, _ := state.addresses(use.Host); len(at) == 0 {
				out.Names = append(out.Names, use)
			}
		}
	}
}
