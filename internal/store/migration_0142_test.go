package store

import (
	"slices"
	"testing"
)

// A channel that was told of a silence that lasts gets its end after the
// upgrade. One that is over counts only for the hourly limit. What was refused or
// belongs to a deleted channel is left out.
func TestSilenceMigrationKeepsWhatChannelsWereTold(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := openReferenceAt(t, ctx, 141)
	defer db.Close()
	migrationFixtures(t, db, `INSERT INTO notification_channels(id,name,kind,settings,deleted) VALUES('mail','Mail','smtp','{}',0),('chat','Chat','webhook','{}',0),('old','Old','smtp','{}',1)`)
	migrationFixtures(t, db, `INSERT INTO alerts(id,object_type,object_id,condition,message,state,opened_ms,updated_ms,closed_ms) VALUES
		('a1','worker_host','silent','host_silent','','open',1000,1000,NULL),
		('a2','worker_host','back','host_silent','','closed',1000,2000,2000),
		('a3','worker_host','again','host_silent','','open',5000,5000,NULL),
		('a4','worker_host','refused','host_silent','','open',1000,1000,NULL),
		('a5','worker_host','maybe','host_silent','','open',1000,1000,NULL),
		('a6','worker_host','g1','host_silent','','open',1000,1000,NULL),
		('a7','worker_host','g2','host_silent','','open',1000,1000,NULL),
		('a8','worker_host','g3','host_silent','','open',1000,1000,NULL)`)
	for i, m := range []struct {
		channel, host, event, code, state string
		repeats, at                       int
	}{
		{"mail", "silent", "failure", "host_silent", "sent", 0, 1000},
		{"mail", "silent", "failure", "host_silent", "sent", 0, 3000}, // its reminder
		{"mail", "silent", "failure", "host_silent", "parked", 0, 4000},
		{"chat", "silent", "failure", "host_silent", "unknown", 0, 1000},
		{"old", "silent", "failure", "host_silent", "sent", 0, 1000},
		{"mail", "back", "failure", "host_silent", "sent", 0, 1000},
		{"mail", "again", "failure", "host_silent", "sent", 0, 1000}, // the silence before
		{"mail", "refused", "failure", "host_silent", "parked", 0, 1000},
		{"mail", "refused", "failure", "worker_lease_unknown", "sent", 0, 1000},
		{"mail", "refused", "resolved", "host_silent", "sent", 0, 1000},
		{"mail", "maybe", "failure", "host_silent", "parked", 1, 1000}, // a refused repeat
	} {
		migrationFixtures(t, db, `INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,unknown_repeats,created_ms,updated_ms)
			VALUES(?1,?2,'',?3,?1,json_object('object',json_object('type','worker_host','id',?4),'cause',json_object('code',?5)),'system',?6,?7,?8,?8+5)`,
			i, m.channel, m.event, m.host, m.code, m.state, m.repeats, m.at)
	}
	// Only the shared message knows what became of its members.
	for i, g := range []struct {
		host, state string
		repeats     int
	}{{"g1", "unknown", 0}, {"g2", "parked", 1}, {"g3", "parked", 0}} {
		migrationFixtures(t, db, `INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,updated_ms)
			VALUES(?1,'chat','','failure',?1,json_object('object',json_object('type','worker_host','id',?2),'cause',json_object('code','host_silent')),'system','pending',1000,1000)`, "m"+g.host, g.host)
		migrationFixtures(t, db, `INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,unknown_repeats,created_ms,updated_ms,route_rule)
			VALUES(?1,'chat','','failure','group:'||?1,'{"cause":{"code":"host_silent"}}','system',?2,?3,2000,2000+?4,json_object('members',json_array('m'||?1)))`, g.host, g.state, g.repeats, i)
	}
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := db.SQL().QueryContext(ctx, `SELECT channel_id||' '||host_id||' '||told_ms||' '||open FROM notification_silence ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var row string
		if err := rows.Scan(&row); err != nil {
			t.Fatal(err)
		}
		got = append(got, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"chat g1 2000 1", "chat g2 2001 1", "chat silent 1005 1", "mail again 1005 0", "mail back 1005 0", "mail maybe 1005 1", "mail silent 3005 1"}; !slices.Equal(got, want) {
		t.Errorf("recorded %q, want %q", got, want)
	}
}
