package notify

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A broken link, a firewall rule or the agent port of this server silences many
// computers within minutes. Each keeps its own alert, so that teams,
// environments and tenants see theirs and no others. What a person gets about
// them is joined: one message, one row on the overview, one reminder.
//
// This starts at groupFrom, as for any alerts, however large the installation
// is: a share would call 5 of 2,000 single cases. Its size only decides what is
// said about the cause.
const (
	conditionSilent = "host_silent"

	// crowdLimit is above every fleet one server can have.
	crowdLimit = 5000
	// crowdGap is the longest pause between two alerts of one crowd. Old
	// alerts of computers that nobody uses any more stay apart from it.
	crowdGap = 10 * time.Minute
	// lateAfter is more than two polls. Such a computer is about to go silent.
	lateAfter = 90 * time.Second
	// A message waits this long for others of its kind, see silenceWait.
	silenceHeld = 2 * time.Minute
	returnHeld  = 5 * time.Minute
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

func aboutSilence(m Message) bool {
	return m.Object != nil && m.Object.Type == "worker_host" && m.Cause != nil && m.Cause.Code == conditionSilent
}

// silenceWait is how long a message about a silent computer, or about its
// return, stays in the outbox, so that others can go with it. The first one that
// is due takes all along, see group.
func silenceWait(m Message) time.Duration {
	switch {
	case !aboutSilence(m) || strings.HasPrefix(m.EventID, "reminder:"):
		return 0
	case m.Event == Resolved:
		return returnHeld
	}
	return silenceHeld
}

// endAlone says whether the rule wants the end of a silence without a failure
// told before.
func (r Rule) endAlone() bool {
	return slices.Contains(r.Events, Resolved) && !slices.Contains(r.Events, Failure)
}

// holdSilence sets when a message about a silent computer is due. A failure also
// waits until an hour after the channel was last told of one of this computer,
// and an end without a failure told until an hour after the last end.
func holdSilence(ctx context.Context, tx *sql.Tx, channel, id string, m Message) error {
	_, err := tx.ExecContext(ctx, `UPDATE notification_outbox SET next_ms=max(next_ms+?,coalesce(
 (SELECT CASE WHEN ?=? THEN told_ms WHEN open=0 THEN ended_ms END+? FROM notification_silence WHERE channel_id=? AND host_id=?),0)) WHERE id=?`,
		silenceWait(m).Milliseconds(), m.Event, Failure, alertInterval.Milliseconds(), channel, m.Object.ID, id)
	return err
}

// silenceStands says whether a queued message about a silent computer is still
// true. A failure must be about the silence that lasts. An end must be the
// latest one, and the channel must wait for it, unless the rule wants the end
// alone or this one may have arrived already and is repeated.
func silenceStands(ctx context.Context, tx *sql.Tx, channel string, rule Rule, m Message, repeat bool) (ok bool, err error) {
	const alert = `EXISTS(SELECT 1 FROM alerts WHERE object_type='worker_host' AND object_id=? AND condition=? AND `
	at := store.Ms(m.OccurredAt)
	if m.Event != Resolved {
		err = tx.QueryRowContext(ctx, `SELECT `+alert+`state='open' AND opened_ms<=?)`, m.Object.ID, conditionSilent, at).Scan(&ok)
		return ok, err
	}
	err = tx.QueryRowContext(ctx, `SELECT NOT `+alert+`(state='open' OR closed_ms>?))
 AND (? OR EXISTS(SELECT 1 FROM notification_silence WHERE channel_id=? AND host_id=? AND open=1))`,
		m.Object.ID, conditionSilent, at, repeat || rule.endAlone(), channel, m.Object.ID).Scan(&ok)
	return ok, err
}

// recordSilence keeps what a channel was told, or may have been told, by a
// message about one or many silent computers. A record without an open silence
// is of use only for the hourly limits.
func recordSilence(ctx context.Context, tx *sql.Tx, a attempt, now time.Time) error {
	told, ended := store.Ms(now), int64(0)
	if a.m.Event == Resolved {
		told, ended = 0, told
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO notification_silence(channel_id,host_id,told_ms,ended_ms,open)
 SELECT channel_id,json_extract(payload,'$.object.id'),?2,?3,?2>0 FROM notification_outbox WHERE json_extract(payload,'$.object.type')='worker_host'
  AND id IN (SELECT ?1 UNION ALL SELECT j.value FROM notification_outbox g,json_each(g.route_rule,'$.members') j WHERE g.id=?1)
 ON CONFLICT(channel_id,host_id) DO UPDATE SET told_ms=max(told_ms,excluded.told_ms),ended_ms=max(ended_ms,excluded.ended_ms),open=excluded.open`, a.id, told, ended); err != nil {
		return err
	}
	if told > 0 {
		// A computer can be back before this was known. Its end was queued as one
		// without a failure told, and waits no longer for the hour of the last end.
		if _, err := tx.ExecContext(ctx, `UPDATE notification_outbox SET next_ms=min(next_ms,created_ms+?) WHERE next_ms>? AND state='pending' AND channel_id=? AND event=?
 AND json_extract(payload,'$.cause.code')=? AND json_extract(payload,'$.object.id') IN (SELECT host_id FROM notification_silence WHERE channel_id=? AND open=1)`,
			returnHeld.Milliseconds(), told, a.channel, Resolved, conditionSilent, a.channel); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM notification_silence WHERE open=0 AND max(told_ms,ended_ms)<=?`, store.Ms(now.Add(-alertInterval)))
	return err
}

// presentHosts are the computers that were neither revoked nor removed.
func presentHosts(ctx context.Context, q store.Querier) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT id FROM worker_hosts WHERE deleted_ms IS NULL AND state<>'revoked'`)
	if err != nil {
		return nil, err
	}
	present := map[string]bool{}
	_, err = listRows(rows, func(r rowScanner) (id string, err error) {
		err = r.Scan(&id)
		present[id] = true
		return
	})
	return present, err
}

// sayTogether puts what the computers have in common in front of their list.
func (s *Service) sayTogether(ctx context.Context, tx *sql.Tx, m *Message, hosts []string, limited bool) error {
	verb, _, _ := strings.Cut(m.Subject, ": ")
	if m.Event != Resolved {
		what, err := s.Silence(ctx, tx, hosts, true, limited)
		if err != nil {
			return err
		}
		m.Subject, m.Title, m.NextAction, m.URL = verb+": "+what.Title, what.Title, what.NextStep, s.consoleLink(what.Page)
		m.Cause.Summary = what.Summary
		if !what.Since.IsZero() {
			m.Cause.Summary += " No contact since " + date(what.Since) + "."
		}
		return nil
	}
	present, err := presentHosts(ctx, tx)
	if err != nil {
		return err
	}
	back := 0
	for _, id := range hosts {
		if present[id] {
			back++
		}
	}
	if back == 0 {
		return nil // no return: the alerts ended because a person took the computers out
	}
	m.Title, m.URL = returned(back), s.consoleLink(silentHostList)
	m.Subject, m.Cause.Summary = verb+": "+m.Title, "Their alerts are no longer open."
	if gone := len(hosts) - back; gone > 0 {
		m.Cause.Summary = fmt.Sprintf("These alerts are no longer open. Computers that were revoked or removed: %d.", gone)
	}
	m.NextAction = "Open the list of silent computers to see whether others are still without contact."
	return nil
}

func returned(n int) string {
	if n == 1 {
		return "1 computer contacts VERNIMP again"
	}
	return fmt.Sprintf("%d computers contact VERNIMP again", n)
}

// joinSilence makes one entry of every crowd in the open alerts of a summary.
func (s *Service) joinSilence(ctx context.Context, q store.Querier, items []DigestItem, limited bool) ([]DigestItem, error) {
	return foldSilence(items, false, nil, func(hosts []string, first *DigestItem) error {
		what, err := s.Silence(ctx, q, hosts, true, limited)
		first.Detail, first.URL = what.Title, s.consoleLink(what.Page)
		first.Cause.Summary = what.Summary + " " + what.NextStep
		return err
	})
}

// joinSilenceEvents does the same for what happened since the last summary.
// That is over, so it says nothing about the cause. The end of a computer that
// was revoked or removed is no return and stays as it is.
func (s *Service) joinSilenceEvents(ctx context.Context, q store.Querier, items []DigestItem) ([]DigestItem, error) {
	present, err := presentHosts(ctx, q)
	if err != nil {
		return nil, err
	}
	for _, resolved := range []bool{false, true} {
		items, err = foldSilence(items, resolved, present, func(hosts []string, first *DigestItem) error {
			first.Detail = fmt.Sprintf("Failure: %d computers lost contact", len(hosts))
			if resolved {
				first.Detail = "Resolved: " + returned(len(hosts))
			}
			first.URL, first.Cause.Summary = s.consoleLink(silentHostList), first.Detail+"."
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return items, nil
}

// foldSilence replaces every crowd of failures, or of returns, by one item.
func foldSilence(items []DigestItem, resolved bool, present map[string]bool, join func([]string, *DigestItem) error) ([]DigestItem, error) {
	var at []int
	var opened []time.Time
	for i, item := range items {
		if aboutSilence(Message{Object: &item.Object, Cause: item.Cause}) && (item.Cause.Severity == "info") == resolved && (!resolved || present[item.Object.ID]) {
			at, opened = append(at, i), append(opened, item.At)
		}
	}
	drop := map[int]bool{}
	out := slices.Clone(items)
	for _, crowd := range SilentTogether(opened) {
		var hosts []string
		for _, k := range crowd {
			hosts = append(hosts, items[at[k]].Object.ID)
		}
		slices.Sort(hosts)
		if hosts = slices.Compact(hosts); len(hosts) < groupFrom {
			continue
		}
		for _, k := range crowd[1:] {
			drop[at[k]] = true
		}
		first := &out[at[crowd[0]]]
		first.Object = Object{Type: "system", ID: "computers", Name: "Computers"}
		first.Cause = &MessageCause{Code: conditionSilent, Severity: first.Cause.Severity}
		if err := join(hosts, first); err != nil {
			return nil, err
		}
	}
	i := -1
	return slices.DeleteFunc(out, func(DigestItem) bool { i++; return drop[i] }), nil
}
