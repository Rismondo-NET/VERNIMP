package notify

import (
	"errors"
	"net/url"
	"os"
	"regexp"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/listing"
)

func TestOutboxPageCoversEveryMessage(t *testing.T) {
	t.Parallel()
	s, _, _ := routingFixture(t)
	const count = 620
	_, err := s.db.SQL().ExecContext(t.Context(), `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
		INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,updated_ms,result)
		SELECT printf('nmsg_%05d',i),'relay','Relay '||i,iif(i%2,'failure','approval_due'),'event-'||i,'{"text":"private words"}','',
			iif(i=5,'parked','sent'),i*1000,i*1000,iif(i=5,'{"state":"parked","cause":{"summary":"The receiver refused the message."}}','{}') FROM n`, count)
	checkRouting(t, err)
	page := func(query, state, channel string) OutboxPage {
		t.Helper()
		values, _ := url.ParseQuery(query)
		ask, err := ParseOutbox(values)
		checkRouting(t, err)
		got, err := s.OutboxPage(t.Context(), state, channel, ask)
		checkRouting(t, err)
		if got.All != count {
			t.Errorf("%s: %d messages in all", query, got.All)
		}
		return got
	}
	if got := page("sort=-state&limit=2", "", ""); got.Total != count || got.Messages[0].ID != "nmsg_00005" || got.Messages[1].ID != "nmsg_00620" {
		t.Errorf("failures first: %+v", got.Messages)
	}
	if got := page("q=receiver+refused", "parked", "relay"); got.Total != 1 || got.Messages[0].Result == nil {
		t.Errorf("by cause: %+v", got)
	}
	if got := page("q=approvals+needed&sort=channel&limit=2", "", ""); got.Total != count/2 || got.Messages[1].ChannelName != "Relay 4" {
		t.Errorf("by event: %+v", got)
	}
	if got := page("since=1970-01-01T00:10:00Z", "", ""); got.Total != 21 {
		t.Errorf("since: %d", got.Total)
	}
	// Message bodies are not read back, not even by a search.
	if got := page("q=private", "", ""); got.Total != 0 {
		t.Errorf("a message body was searched: %d", got.Total)
	}
	if got := page("q="+url.QueryEscape(`' OR 1=1 --`), "sent' OR '1'='1", ""); got.Total != 0 {
		t.Errorf("SQL in the request found %d messages", got.Total)
	}
	if _, err := ParseOutbox(url.Values{"sort": {"payload"}}); !errors.Is(err, listing.ErrQuery) {
		t.Errorf("sort by payload: %v", err)
	}
}

// The server searches and sorts by the words the console shows.
func TestOutboxWordsAreThoseOfTheConsole(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile("../../web/static/views-notifications.js")
	checkRouting(t, err)
	shown := map[string]string{}
	for _, name := range []string{"events", "messageEvents"} {
		line := regexp.MustCompile(`const ` + name + ` = \{([^}]*)\}`).FindSubmatch(source)
		if line == nil {
			t.Fatalf("%s is gone from views-notifications.js", name)
		}
		for _, m := range regexp.MustCompile(`(\w+): '([^']*)'`).FindAllStringSubmatch(string(line[1]), -1) {
			shown[m[1]] = m[2]
		}
	}
	if titles := eventTitles(); len(shown) != len(titles) {
		t.Errorf("the console names %d events and the server %d", len(shown), len(titles))
	} else {
		for event, word := range titles {
			if shown[event] != word {
				t.Errorf("%s: %q in the console, %q here", event, shown[event], word)
			}
		}
	}
	for _, s := range stateTitles() {
		if !regexp.MustCompile(s.state + `: \['\w+', '` + s.word + `'\]`).Match(source) {
			t.Errorf("the console has no state %s called %s", s.state, s.word)
		}
	}
}
