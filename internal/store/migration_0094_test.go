package store

import (
	"reflect"
	"testing"
)

const destinationAudit = `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash) VALUES`

func TestWindowsSuggestionsStartOn(t *testing.T) {
	t.Parallel()
	p, err := GetAccessPolicy(t.Context(), open(t).SQL())
	if err != nil || p.WindowsDestinationsDisabled || p.RequestsDisabled || p.GrantsDisabled || p.AdoptionDisabled || p.UnassignedDisabled || p.Revision != 1 {
		t.Fatalf("new installation starts with %+v, %v", p, err)
	}
}

func TestWindowsSuggestionsUpgrade(t *testing.T) {
	t.Parallel()
	const group = `INSERT INTO windows_destination_groups(id,name,choice) VALUES('g','Allowed','host');`
	for name, tc := range map[string]struct {
		before        string
		disabled      bool
		revision      int64
		scopedAllowed bool
	}{
		"never changed": {"", false, 2, true},
		// Changes next to the setting say nothing about the setting itself.
		"other settings changed": {`UPDATE access_policy SET revision=4,adoption_disabled=1;` + destinationAudit +
			`(1,'u','access.configure','access_policy','adoption','ok','{}','','a'),
 (2,'u','access.configure','worker_host','windowsDestinations','ok','{}','a','b'),
 (3,'u','access.configure','windows_destination_group','g','ok','{}','b','c')`, false, 5, true},
		"turned on, then off": {`UPDATE access_policy SET revision=3;` + destinationAudit +
			`(1,'u','access.configure','access_policy','windowsDestinations','ok','{"enabled":true,"revision":2}','','a'),
 (2,'u','access.configure','access_policy','windowsDestinations','ok','{"enabled":false,"revision":3}','a','b')`, true, 3, false},
		"turned on": {`UPDATE access_policy SET revision=2,windows_destinations_disabled=0;` + destinationAudit +
			`(1,'u','access.configure','access_policy','windowsDestinations','ok','{"enabled":true,"revision":2}','','a')`, false, 2, true},
		// Each form of scoping alone protects the old default, even without an audit event.
		"host allows":         {`UPDATE worker_hosts SET request_destination_choice='host' WHERE id='scoped'`, true, 1, true},
		"host refuses":        {`UPDATE worker_hosts SET request_destination_choice='admin' WHERE id='scoped'`, true, 1, false},
		"host in group":       {group + `UPDATE worker_hosts SET destination_group_id='g' WHERE id='scoped'`, true, 1, true},
		"group without hosts": {group, true, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			db := openReferenceAt(t, ctx, 93)
			defer db.Close()
			migrationFixtures(t, db, `INSERT INTO users(id,username,password_hash,role,created_ms) VALUES('u','u','x','admin',0);
 INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,mode)
 VALUES('plain','plain.example.test','192.0.2.1','lab','fp1','active',1,X'01','inspect'),
 ('scoped','scoped.example.test','192.0.2.2','lab','fp2','active',1,X'02','deliver');
 INSERT INTO device_requests(id,host_id,destination,created_ms) VALUES('waiting','plain','auto',1);`+tc.before)

			before := make(map[string]migrationRows)
			for _, table := range []string{"worker_hosts", "windows_destination_groups", "device_requests", "audit_log"} {
				before[table] = readMigrationRows(t, db, "SELECT * FROM "+table+" ORDER BY rowid")
			}
			if err := db.migrateThrough(ctx, 94, nil); err != nil {
				t.Fatal(err)
			}
			q := db.SQL()
			p, err := GetAccessPolicy(ctx, q)
			if err != nil || p.WindowsDestinationsDisabled != tc.disabled || p.Revision != tc.revision {
				t.Fatalf("policy after the upgrade: disabled=%v revision=%d, want disabled=%v revision=%d: %v", p.WindowsDestinationsDisabled, p.Revision, tc.disabled, tc.revision, err)
			}
			for id, want := range map[string]bool{"plain": !tc.disabled, "scoped": tc.scopedAllowed} {
				got, err := GetWindowsDestinationPolicy(ctx, q, id)
				if err != nil || got.AllowsSuggestion() != want {
					t.Errorf("%s after the upgrade: %+v, %v; want suggestions allowed=%v", id, got, err, want)
				}
			}
			// In particular, preserve the host choices, memberships, delivery modes,
			// empty groups and the still-undecided request exactly as they were.
			for table, want := range before {
				if got := readMigrationRows(t, db, "SELECT * FROM "+table+" ORDER BY rowid"); !reflect.DeepEqual(got, want) {
					t.Errorf("%s rows changed during the upgrade", table)
				}
			}
		})
	}
}
