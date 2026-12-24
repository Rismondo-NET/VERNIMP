package notify

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A broken link, a firewall rule or the agent port of this server silences many
// computers within minutes. Each keeps its own alert, so that teams,
// environments and tenants see theirs and no others. The overview shows one row
// for all of them.
//
// This starts at groupFrom, as for joint messages, however large the installation
// is: a share would call 5 of 2,000 single cases. Its size only decides what is
// said about the cause.
const (
	conditionSilent = "host_silent"

	// crowdGap is the longest pause between two alerts of one crowd. Old
	// alerts of computers that nobody uses any more stay apart from it.
	crowdGap = 10 * time.Minute
	// lateAfter is more than two polls. Such a computer is about to go silent.
	lateAfter = 90 * time.Second
)

// SilentTogether finds the crowds in alerts of silent computers, given when
// each one opened. It returns their indexes, the earliest first. What is in no
// crowd stands for itself.
func SilentTogether(opened []time.Time) (crowds [][]int) {
	order := make([]int, len(opened))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return opened[a].Compare(opened[b]) })
	for k, i := range order {
		if k == 0 || opened[i].Sub(opened[order[k-1]]) > crowdGap {
			crowds = append(crowds, nil)
		}
		crowds[len(crowds)-1] = append(crowds[len(crowds)-1], i)
	}
	return slices.DeleteFunc(crowds, func(c []int) bool { return len(c) < groupFrom })
}

// Silence is what is known about computers that went silent together.
type Silence struct {
	Title, Summary, NextStep string
	Page, PageName           string
	Since                    time.Time // the earliest last contact, zero if there was none
}

const (
	agentPort      = "settings/server/listeners?setting=worker_listen"
	agentNetworks  = "settings/server/devices"
	silentHostList = "systems?show=agents&state=Silent"
)

// Silence compares these computers with the others of this installation or
// tenant. A reader with a limited view gets no comparison, only what is true
// for the given ones. Only an admin is told to open the settings of the server.
func (s *Service) Silence(ctx context.Context, q store.Querier, hosts []string, admin, limited bool) (Silence, error) {
	rows, err := q.QueryContext(ctx, `SELECT h.id,h.address,COALESCE(h.last_seen_ms,0),a.id IS NOT NULL,COALESCE(json_extract(a.renewal_evidence,'$.address'),'')<>''
 FROM worker_hosts h LEFT JOIN alerts a ON a.object_type='worker_host' AND a.object_id=h.id AND a.condition=? AND a.state='open'
 WHERE h.deleted_ms IS NULL AND h.state='active'`, conditionSilent)
	if err != nil {
		return Silence{}, err
	}
	type host struct {
		id, address     string
		seen            int64
		silent, refused bool
	}
	list, err := listRows(rows, func(r rowScanner) (h host, err error) {
		err = r.Scan(&h.id, &h.address, &h.seen, &h.silent, &h.refused)
		return
	})
	if err != nil {
		return Silence{}, err
	}
	given := make(map[string]bool, len(hosts))
	for _, id := range hosts {
		given[id] = true
	}
	var first, last int64
	refused, answering, recent := 0, false, store.Ms(s.clk.Now().Add(-lateAfter))
	alive, silent := map[string]bool{}, map[string]int{} // by network
	for _, h := range list {
		network := networkOf(h.address)
		if !given[h.id] {
			// One that is late is on its way to an alert of its own.
			if !limited && !h.silent && h.seen >= recent {
				answering, alive[network] = true, true
			}
			continue
		}
		silent[network]++
		if h.refused {
			refused++
		}
		if h.seen != 0 {
			if first == 0 || h.seen < first {
				first = h.seen
			}
			last = max(last, h.seen)
		}
	}
	n := len(hosts)
	// The networks that are silent as a whole, the largest first.
	var dead []string
	for network := range silent {
		if network != "" && !alive[network] {
			dead = append(dead, network)
		}
	}
	slices.SortFunc(dead, func(a, b string) int { return cmp.Or(silent[b]-silent[a], strings.Compare(a, b)) })
	inside := 0
	dead = dead[:min(len(dead), placesNamed)]
	for _, network := range dead {
		inside += silent[network]
	}

	out := Silence{Page: silentHostList, PageName: "silent computers"}
	if first != 0 {
		out.Since = store.T(first)
	}
	together := "They stopped at about the same time."
	if time.Duration(last-first)*time.Millisecond > crowdGap {
		together = "They stopped one after another."
	}
	none := "No other computer has contact either, so the cause is probably at this server or in front of it."
	if s.inTenant() {
		none = "No other computer of this tenant has contact either."
	}
	why := "several"
	switch most := func(k int) bool { return 4*k >= 3*n }; {
	case most(refused):
		why, out.Page = "refused", agentNetworks
		out.Summary = partOf(refused, n, "ask from an address", "asks from an address") + " in no network that is allowed for agents, and VERNIMP refuses that."
	case limited:
		if out.Summary = together; inside > 0 {
			out.Summary += " " + partOf(inside, n, "are", "is") + " in " + joined(dead) + "."
		}
	case !answering:
		why, out.Page = "everybody", agentPort
		out.Summary = together + " " + none
	case most(inside):
		why = "network"
		out.Summary = together + " " + partOf(inside, n, "are", "is") + " in " + joined(dead) + ", where no other computer has contact."
	case len(silent) == 1:
		out.Summary = together + " Other computers in the same network still have contact."
	default:
		out.Summary = fmt.Sprintf("%s They are in %d networks. Other computers still have contact.", together, len(silent))
	}
	entry, _ := explain(conditionSilent, why, nil)
	out.Title, out.NextStep = fmt.Sprintf("%d %s", n, entry.title), written(entry.next, s.inTenant())
	if next := tenantNext[conditionSilent+" "+why]; (s.inTenant() || !admin) && next != "" {
		out.NextStep, out.Page = next, silentHostList
	}
	if out.Page != silentHostList {
		out.PageName = buttonName(out.Page, "worker_host", false)
	}
	return out, nil
}

func partOf(k, n int, many, one string) string {
	switch {
	case k == n:
		return "All " + many
	case k == 1:
		return "1 of them " + one
	}
	return fmt.Sprintf("%d of them %s", k, many)
}

func joined(names []string) string {
	if n := len(names); n > 1 {
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
	return strings.Join(names, "")
}

// networkOf is the usual size of one network segment around an address.
func networkOf(address string) string {
	a, err := netip.ParseAddr(address)
	if err != nil {
		return ""
	}
	a = a.Unmap().WithZone("")
	bits := 24
	if a.Is6() {
		bits = 64
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}
