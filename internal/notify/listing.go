package notify

import (
	"context"
	"maps"
	"net/url"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/listing"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// eventTitles and stateTitles are the console's words in views-notifications.js:
// the list is searched and sorted by what a reader sees.
func eventTitles() map[string]string {
	return map[string]string{
		Failure: "Failures", Warning: "Warnings", ApprovalDue: "Approvals needed", Resolved: "Resolved alerts", Success: "Successes", Summary: "Summary",
		RequestSubmitted: "New certificate requests", RequestUpdated: "Certificate request updates", Test: "Test", ExpiryDigest: "Expiry digest", CustomerReport: "Customer report",
	}
}

func stateTitles() []struct{ state, word string } {
	return []struct{ state, word string }{
		{"sent", "Accepted"}, {"cancelled", "Cancelled"}, {"pending", "Queued"}, {"sending", "Sending"},
		{"retrying", "Will retry"}, {"unknown", "Outcome unknown"}, {"parked", "Stopped"},
	}
}

// outboxList reads the outcomes of messages. The text of a message is never searched.
func outboxList() listing.Table {
	event := `CASE WHEN substr(event_id,1,9)='reminder:' THEN 'Open error reminder' ELSE CASE event`
	titles := eventTitles()
	for _, name := range slices.Sorted(maps.Keys(titles)) {
		event += ` WHEN '` + name + `' THEN '` + titles[name] + `'`
	}
	event += ` ELSE event END END`
	word, rank := `CASE state`, `CASE state`
	for i, s := range stateTitles() {
		word += ` WHEN '` + s.state + `' THEN '` + s.word + `'`
		rank += ` WHEN '` + s.state + `' THEN ` + string(rune('0'+i))
	}
	return listing.Table{From: "notification_outbox", Key: "notification_outbox.rowid",
		Columns: map[string]listing.Column{
			"created": {Expr: "created_ms"}, "updated": {Expr: "updated_ms"}, "attempts": {Expr: "attempts"}, "state": {Expr: rank + ` END`},
			"channel": {Expr: "channel_name", Text: true}, "event": {Expr: event, Text: true},
		},
		Search: []string{"channel_name", event, word + ` END`, `json_extract(result,'$.cause.summary')`},
		IDs:    []string{"id", "event_id"},
	}
}

// ParseOutbox reads the search, the order and the page of a request.
func ParseOutbox(values url.Values) (listing.Query, error) {
	return outboxList().Parse(values, "-created")
}

// OutboxPage is one page of a search over every recorded message.
type OutboxPage struct {
	Messages []OutboxEntry
	// Total counts what matches, All every message.
	Total, All int
	Next       string
}

// OutboxPage searches and sorts every recorded message. State and channel may be empty.
func (s *Service) OutboxPage(ctx context.Context, state, channel string, ask listing.Query) (OutboxPage, error) {
	var filters []listing.Condition
	if state != "" {
		filters = append(filters, listing.Condition{SQL: "state=?", Args: []any{state}})
	}
	if channel != "" {
		filters = append(filters, listing.Condition{SQL: "channel_id=?", Args: []any{channel}})
	}
	if !ask.Since.IsZero() {
		filters = append(filters, listing.Condition{SQL: "created_ms>=?", Args: []any{store.Ms(ask.Since)}})
	}
	page, err := outboxList().Read(ctx, s.db.SQL(), ask, listing.Condition{}, filters...)
	if err != nil {
		return OutboxPage{}, err
	}
	found, err := s.outbox(ctx, `JOIN json_each(?) wanted ON wanted.value=notification_outbox.rowid ORDER BY wanted.key`, store.JSONString(page.Keys))
	return OutboxPage{Messages: found, Total: page.Total, All: page.All, Next: page.Next}, err
}
