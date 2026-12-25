package store

import "testing"

// Consumers from before have no period, and the period of one consumer is never
// that of all.
func TestMigration0150Blackouts(t *testing.T) {
	t.Parallel()
	db := openReferenceAt(t, t.Context(), 146)
	defer db.Close()
	migrationFixtures(t, db, `INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) VALUES('conn','c','a','192.0.2.1',443,'lab',0)`)
	migrationFixtures(t, db, `INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,created_ms) VALUES('one','One','a','conn','lab',0),('two','Two','a','conn','lab',0)`)
	platformOK(t, db.migrate(t.Context()))
	read := func(id string) []*Blackout {
		t.Helper()
		c, err := GetConsumer(t.Context(), db.SQL(), id)
		platformOK(t, err)
		return c.Blackouts
	}
	if len(read("one")) != 0 {
		t.Fatal("a period from nowhere")
	}
	platformOK(t, SaveBlackout(t.Context(), db.SQL(), Blackout{ID: "p", Name: "Freeze", Reason: "r", Starts: T(10), Ends: T(20), Revision: 1, ConsumerIDs: []string{"one"}}))
	if one := read("one"); len(one) != 1 || !one[0].Starts.Equal(T(10)) || !one[0].Ends.Equal(T(20)) || len(read("two")) != 0 {
		t.Fatalf("one consumer: %+v, the other: %+v", one, read("two"))
	}
	platformOK(t, SaveBlackout(t.Context(), db.SQL(), Blackout{ID: "p", Name: "Freeze", Reason: "r", Starts: T(10), Ends: T(20), Revision: 2, AllSystems: true}))
	if len(read("two")) != 1 {
		t.Fatal("all consumers")
	}
	every, err := ListConsumers(t.Context(), db.SQL())
	platformOK(t, err)
	if len(every) != 2 || every[0].Blackouts[0] != every[1].Blackouts[0] {
		t.Fatal("one period of all consumers is copied for each of them")
	}
	for _, refused := range []string{`('q','','r',1,2,'',1,1)`, `('q','n','',1,2,'',1,1)`, `('q','n','r',2,2,'',1,1)`, `('q','n','r',1,2,'',7,1)`} {
		if _, err := db.SQL().ExecContext(t.Context(), `INSERT INTO delivery_blackouts VALUES`+refused); err == nil {
			t.Errorf("%s was accepted", refused)
		}
	}
	migrationFixtures(t, db, `INSERT INTO delivery_blackout_consumers VALUES('p','two')`)
	migrationFixtures(t, db, `DELETE FROM consumers WHERE id='two'`)
	all, err := ListBlackouts(t.Context(), db.SQL())
	if err != nil || len(all) != 1 || len(all[0].ConsumerIDs) != 0 {
		t.Fatalf("after the removal: %+v %v", all, err)
	}
	platformOK(t, DeleteBlackout(t.Context(), db.SQL(), "p"))
	if len(read("one")) != 0 {
		t.Fatal("the deleted period is still there")
	}
}

// Whether a period counts depends on the time that is asked about alone, also
// when that is earlier than before.
func TestABlackoutCountsByItsTimes(t *testing.T) {
	t.Parallel()
	db := openReferenceAt(t, t.Context(), 146)
	defer db.Close()
	platformOK(t, db.migrate(t.Context()))
	migrationFixtures(t, db, `INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) VALUES('conn','c','a','192.0.2.1',443,'lab',0)`)
	migrationFixtures(t, db, `INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,created_ms) VALUES('one','One','a','conn','lab',0),('two','Two','a','conn','lab',0),('three','Three','a','conn','lab',0)`)
	platformOK(t, SaveBlackout(t.Context(), db.SQL(), Blackout{ID: "chosen", Name: "Chosen", Reason: "r", Starts: T(10), Ends: T(20), Revision: 1, ConsumerIDs: []string{"one", "three"}}))
	platformOK(t, SaveBlackout(t.Context(), db.SQL(), Blackout{ID: "every", Name: "Every", Reason: "r", Starts: T(5), Ends: T(15), Revision: 1, AllSystems: true}))
	consumers, err := ListConsumers(t.Context(), db.SQL())
	platformOK(t, err)
	for _, tc := range []struct {
		at   int64
		want map[string]string
	}{
		{4, nil},
		{16, map[string]string{"one": "chosen", "three": "chosen"}},
		{20, nil},
		{7, map[string]string{"one": "every", "two": "every", "three": "every"}},
		{12, map[string]string{"one": "chosen", "two": "every", "three": "chosen"}},
	} {
		for _, c := range consumers {
			single, err := GetConsumer(t.Context(), db.SQL(), c.ID)
			platformOK(t, err)
			for how, of := range map[string]Consumer{"list": c, "one": single} {
				got := ""
				if p := of.BlackoutAt(T(tc.at), 0); p != nil {
					got = p.ID
				}
				if got != tc.want[c.ID] {
					t.Errorf("at %d, %s, %s: %q, want %q", tc.at, how, c.ID, got, tc.want[c.ID])
				}
			}
		}
	}
}
