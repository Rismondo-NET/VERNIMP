package store

import "testing"

func TestChannelsNoLongerWaitForAnAddressList(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := openReferenceAt(t, ctx, 140)
	defer db.Close()
	migrationFixtures(t, db, `
		INSERT INTO notification_channels(id,name,kind,settings,private_addresses_pending,private_addresses_unusable,private_addresses_held_since_ms) VALUES
			('one','One','smtp','{"host":"relay.example.test","port":25,"private_addresses":["10.20.0.0/16"]}',0,0,NULL),
			('two','Two','syslog','{"host":"log.example.test","port":6514}',1,1,5);
		INSERT INTO notification_channels(id,name,kind,settings,private_addresses_pending,private_addresses_unusable,deleted) VALUES
			('damaged','Damaged','smtp','{"private_addresses":[',1,1,1);
		UPDATE heartbeat_settings SET private_addresses='["10.20.0.9"]', private_addresses_pending=1,
			result='not_sent', cause='heartbeat_policy_refused', last_attempt_ms=7, next_attempt_ms=99;
		INSERT INTO alerts(id,object_type,object_id,condition,state,message,opened_ms,updated_ms) VALUES
			('a','system','destinations','destination_addresses_pending','open','',1,2), ('b','system','storage','disk_space','open','',1,2);`)
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]string{
		`SELECT settings FROM notification_channels WHERE id='one'`: `{"host":"relay.example.test","port":25}`,
		`SELECT settings FROM notification_channels WHERE id='two'`: `{"host":"log.example.test","port":6514}`,
		`SELECT count(*) FROM notification_channels WHERE private_addresses_pending OR private_addresses_unusable OR private_addresses_held_since_ms IS NOT NULL`: "0",
		`SELECT private_addresses||private_addresses_pending FROM heartbeat_settings`:                                                                             "[]0",
		`SELECT settings FROM notification_channels WHERE id='damaged'`:                                                                                           `{"private_addresses":[`,
		`SELECT result||cause||next_attempt_ms||last_attempt_ms FROM heartbeat_settings`:                                                                          "07",
		`SELECT group_concat(id) FROM alerts WHERE state='open'`:                                                                                                  "b",
	} {
		var got string
		if err := db.SQL().QueryRowContext(ctx, query).Scan(&got); err != nil || got != want {
			t.Errorf("%s: %s, want %s (%v)", query, got, want, err)
		}
	}
}
