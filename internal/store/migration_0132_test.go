package store

import "testing"

// What was sent stays known and is not sent again. What still waited is
// written anew, and a remark becomes the message of the next report.
func TestReportCopiesMigrationKeepsWhatWasSent(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := openReferenceAt(t, ctx, 131)
	defer db.Close()
	const jan, feb = int64(1799139600000), int64(1801472400000) // 5 January and 1 February 2027
	migrationFixtures(t, db, `INSERT INTO customer_reports(id,revision,customer,spec,next_ms,created_ms) VALUES
		('crp_month',3,'Monthly',json_object('language','de','remarks',' Hallo ','delivery',json_object('frequency','monthly')),?1,1),
		('crp_quarter',1,'Quarterly',json_object('language','en','remarks','Hello','delivery',json_object('frequency','quarterly')),?1,1),
		('crp_tokyo',1,'Tokyo',json_object('language','en','timeZone','Asia/Tokyo','remarks','East','delivery',json_object('frequency','monthly')),?1-9*3600000,1),
		('crp_plain',1,'Plain',json_object('language','en','remarks',' '),NULL,1)`, feb)
	migrationFixtures(t, db, `INSERT INTO notification_channels(id,name,kind,settings) VALUES('nch_1','Mail','smtp','{}')`)
	for _, state := range []string{"sent", "parked", "pending", "retrying", "unknown", "sending", "cancelled"} {
		migrationFixtures(t, db, `INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,next_ms,updated_ms)
			VALUES(?1,'nch_1','Mail','customer_report',?1,'{"customer_report":{"id":"crp_month","period":"2026-12"}}','system',?1,?2,?2,?2)`, state, jan)
	}
	migrationFixtures(t, db, `INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,next_ms,updated_ms)
		VALUES('other','nch_1','Mail','alert.opened','other','{}','system','pending',?1,?1,?1)`, jan)
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	rows := func(query string) map[string]string {
		t.Helper()
		found, err := db.SQL().QueryContext(ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		defer found.Close()
		out := map[string]string{}
		for found.Next() {
			var k, v string
			if err := found.Scan(&k, &v); err != nil {
				t.Fatal(err)
			}
			out[k] = v
		}
		if err := found.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	same := func(name string, got, want map[string]string) {
		t.Helper()
		if len(got) != len(want) {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: %s is %q, want %q", name, k, got[k], v)
			}
		}
	}
	// Only what certainly waited is due again.
	same("sends", rows(`SELECT id,state||(CASE WHEN next_ms IS NULL THEN '' ELSE ' again' END) FROM customer_report_sends WHERE report_id='crp_month' AND period='2026-12'`), map[string]string{
		"crs_sent": "sent", "crs_parked": "failed", "crs_pending": "due again", "crs_retrying": "due again", "crs_unknown": "unknown", "crs_sending": "unknown"})
	same("outbox", rows(`SELECT id,state||(CASE WHEN next_ms IS NULL THEN '' ELSE ' next' END) FROM notification_outbox`), map[string]string{
		"sent": "sent", "parked": "parked", "pending": "cancelled", "retrying": "cancelled", "unknown": "unknown", "sending": "sending", "cancelled": "cancelled", "other": "pending next"})
	same("messages", rows(`SELECT report_id||' '||period||' '||language,message FROM customer_report_notes`), map[string]string{
		"crp_month 2027-01 de": "Hallo", "crp_quarter 2027-Q1 en": "Hello", "crp_tokyo 2027-01 en": "East"})
	same("remarks left", rows(`SELECT id,spec FROM customer_reports WHERE json_type(spec,'$.remarks') IS NOT NULL`), nil)
}
