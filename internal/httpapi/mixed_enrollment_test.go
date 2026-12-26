package httpapi

import (
	"crypto/x509"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/reports/customer"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	mixedServer       = "0"
	mixedEST          = "mixed-est"
	mixedIntune       = "mixed-intune"
	mixedRegistration = "racrt_mixed"
)

// mixedEnrollmentServer has one certificate of each kind beside the seven of
// servedServer: a TLS server that was seen live, a client through EST, a client
// through SCEP with Intune, and the registration certificate of that SCEP
// profile. Everything is invented. leaves adds the two clients and registration
// the last one, so that a test can count between the steps. The registration
// certificate has the same purpose as the clients and the name of a device: only
// how it was issued tells them apart.
func mixedEnrollmentServer(t testing.TB) (s *Server, leaves, registration func()) {
	t.Helper()
	s = servedServer(t)
	s.Clock = s.Service.Clock
	now := s.Service.Clock.Now()
	client := leafFor(t, nil, x509.ExtKeyUsageClientAuth)
	run(t, s, `UPDATE certificates SET name='shop.example.test' WHERE id=?`, mixedServer)
	run(t, s, `UPDATE versions SET purpose=NULL,leaf_pem=? WHERE certificate_id=?`, leafFor(t, nil, x509.ExtKeyUsageServerAuth), mixedServer)
	observe(t, s, "mixed-live", "0", "0-1", "", 0)
	run(t, s, `INSERT INTO scep_profiles(id,name,ca_id,environment,policy,created_by,created_ms,updated_ms) VALUES
		('mixed-phones','Example phones','ca','lab','{"protocol":"scep","authorization":"intune"}','',0,0),
		('mixed-switches','Example switches','ca','lab','{"protocol":"est","authorization":"static","allowRenewal":true,"renewalDays":20}','',0,0)`)
	add := func(id, name string, paused int) {
		run(t, s, `INSERT INTO certificates(id,name,names,ca_profile_id,environment,key_policy,renew_before_days,paused,created_ms) VALUES(?1,?2,json_array(?2),'ca','lab','ecdsa-p256',0,?3,0)`, id, name, paused)
		run(t, s, `INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
			VALUES('v-'||?1,?1,'o-'||?1,?2,'','','f-'||?1,?3,?4,'1',?3)`, id, client, store.Ms(now.Add(-day)), store.Ms(now.Add(300*day)))
	}
	leaves = func() {
		for _, of := range [][3]string{{mixedEST, "device-1.example.test", "mixed-switches"}, {mixedIntune, "device-2.example.test", "mixed-phones"}} {
			add(of[0], of[1], 1)
			run(t, s, `INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,identity,key_type,state,certificate_id,version_id,created_ms,updated_ms)
				VALUES('r-'||?1,?2,?1,'19',?1,?1,'{}','ecdsa-p256','issued',?1,'v-'||?1,0,0)`, of[0], of[2])
		}
	}
	registration = func() {
		add(mixedRegistration, "device-3.example.test", 0)
		run(t, s, `UPDATE scep_profiles SET policy=json_set(policy,'$.registrationCertificateId',?) WHERE id='mixed-phones'`, mixedRegistration)
	}
	return s, leaves, registration
}

func TestMixedEnrollmentKeepsEveryCertificate(t *testing.T) {
	t.Parallel()
	s, leaves, registration := mixedEnrollmentServer(t)
	admin := store.User{ID: "admin", Role: string(authz.Admin)}
	// read asks for both lists and the complete one, and checks that they agree
	// with each other, with the counts and with what is stored.
	read := func(step string) (map[string]certificateView, map[string]deviceRow, listCounts) {
		t.Helper()
		services, devices, all := listed(t, s, t.Context(), admin, "category=services"), listed(t, s, t.Context(), admin, "category=devices"), listed(t, s, t.Context(), admin, "")
		var stored int
		if err := s.db().QueryRowContext(t.Context(), `SELECT count(*) FROM certificates WHERE archived=0`).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		counts := all.Counts
		if counts.Services+counts.Devices != stored || counts.Total != stored || len(all.Certificates) != stored ||
			len(services.Certificates) != counts.Services || len(devices.Devices) != counts.Devices || sum(counts.DeviceStates) != counts.Devices {
			t.Fatalf("%s: %d stored, %d listed, %d and %d in the two lists, counts %+v", step, stored, len(all.Certificates), len(services.Certificates), len(devices.Devices), counts)
		}
		views, rows := map[string]certificateView{}, map[string]deviceRow{}
		for _, v := range all.Certificates {
			views[v.ID] = v
		}
		for _, v := range devices.Devices {
			rows[v.ID] = v
		}
		for _, v := range services.Certificates {
			if _, both := rows[v.ID]; both || views[v.ID].Category != store.Services {
				t.Fatalf("%s: %s is not only in its own list", step, v.ID)
			}
		}
		exported, err := reports.Inventory(t.Context(), s.db(), s.Service.Clock.Now(), s.reportRenewal, s.Service.Adapters)
		if err != nil {
			t.Fatal(err)
		}
		if len(exported) != stored {
			t.Fatalf("%s: %d of %d certificates in the export", step, len(exported), stored)
		}
		for _, v := range exported {
			if v.Category != views[v.ID].Category {
				t.Errorf("%s: %s is %q in the export and %q in the list", step, v.ID, v.Category, views[v.ID].Category)
			}
		}
		// The report for a customer has the same two parts.
		of := customerReport(t, s, customer.Spec{Scope: customer.ScopeAll, Annex: true})
		if of.Total != counts.Services || of.Devices.Total != counts.Devices || len(of.Certificates) != counts.Services ||
			of.Total+of.Devices.Total != stored || sum(of.Devices.States) != counts.Devices || sum(of.Devices.Reports) != counts.Devices {
			t.Fatalf("%s: %d stored, the customer report has %d servers and devices %+v", step, stored, of.Total, of.Devices)
		}
		for state, n := range counts.DeviceStates {
			if of.Devices.States[state] != n {
				t.Errorf("%s: %d devices are %s in the customer report and %d in the list", step, of.Devices.States[state], state, n)
			}
		}
		if got := of.kinds["Certificate"]; got != counts.Services || of.kinds["Client or device"] != counts.Devices {
			t.Errorf("%s: the CSV file of the customer has %v", step, of.kinds)
		}
		if has := strings.Contains(of.page, "<h2>Clients and devices</h2>"); has != (counts.Devices > 0) {
			t.Errorf("%s: the section of the customer report: %t", step, has)
		}
		for _, hidden := range []string{"Example phones", "Example switches", "mixed-phones", "mixed-switches"} {
			if strings.Contains(of.page+of.table+of.mail, hidden) {
				t.Errorf("%s: the customer reads %q", step, hidden)
			}
		}
		if strings.Contains(of.page+of.mail, "device-1.example.test") && views[mixedEST].Category == store.Devices || strings.Contains(of.page+of.mail, "device-2.example.test") {
			t.Errorf("%s: the document has a line for a device", step)
		}
		return views, rows, counts
	}

	_, _, before := read("servers only")
	leaves()
	views, rows, counts := read("with the clients")
	if counts.Services != before.Services || counts.Devices != 2 || before.Devices != 0 {
		t.Fatalf("two clients changed the counts from %+v to %+v", before, counts)
	}
	if v := views[mixedServer]; v.Category != store.Services || v.CategoryReason != "" || v.EnrollmentProtocol != "" {
		t.Errorf("the server is %q, %q, %q", v.Category, v.CategoryReason, v.EnrollmentProtocol)
	}
	for id, want := range map[string][2]string{mixedEST: {"est", "Example switches"}, mixedIntune: {"scep", "Example phones"}} {
		if v := rows[id]; v.Protocol != want[0] || v.Profile == nil || v.Profile.Name != want[1] || v.State != deviceInOrder {
			t.Errorf("%s is %+v", id, v)
		}
	}

	registration()
	views, rows, counts = read("with the registration certificate")
	if counts.Services != before.Services+1 || counts.Devices != 2 {
		t.Errorf("the registration certificate made the counts %+v", counts)
	}
	if v := views[mixedRegistration]; rows[v.ID].ID != "" || v.Category != store.Services || !v.RegistrationOnly ||
		len(v.RegistrationFor) != 1 || v.RegistrationFor[0].Name != "Example phones" || v.RegistrationFor[0].Protocol != "scep" {
		t.Errorf("the registration certificate is not labelled: %q, only %t, for %+v", v.Category, v.RegistrationOnly, v.RegistrationFor)
	}

	// Issued, reported to Intune and proven stay three facts (#174). Whatever
	// Intune answers, the counts are the same and nothing claims an installation.
	for _, report := range []string{"", "pending", "sent", "failed"} {
		run(t, s, `UPDATE scep_requests SET report_state=? WHERE certificate_id=?`, report, mixedIntune)
		views, rows, now := read("report " + report)
		if rows[mixedIntune].Intune != report || rows[mixedEST].Intune != "" {
			t.Errorf("reported %q: Intune %q, EST %q", report, rows[mixedIntune].Intune, rows[mixedEST].Intune)
		}
		if now.DevicesIssued != 2 || now.DeviceStates[deviceInOrder] != 2 || now.Services != counts.Services || now.Devices != counts.Devices {
			t.Errorf("reported %q: the counts are %+v", report, now)
		}
		for _, id := range []string{mixedEST, mixedIntune} {
			if v := views[id]; v.IssuedAt == nil || v.VerifiedBindings != 0 || v.Seen != "" || v.LastCheckedAt != nil {
				t.Errorf("reported %q: %s claims to be installed: %d, %q", report, id, v.VerifiedBindings, v.Seen)
			}
		}
		of := customerReport(t, s, customer.Spec{Scope: customer.ScopeAll})
		want, said := map[string]int{"": 1}, map[string]string{"pending": "0 accepted, 1 still to be sent, 0 failed", "sent": "1 accepted, 0 still to be sent, 0 failed", "failed": "0 accepted, 0 still to be sent, 1 failed"}[report]
		want[report]++
		if !maps.Equal(of.Devices.Reports, want) || strings.Contains(of.page, "Reports to Intune") != (report != "") || !strings.Contains(of.page, said) ||
			!strings.Contains(of.page, "not whether the device installed it") || strings.Count(of.table, "Installation not visible to us") != 2 {
			t.Errorf("reported %q: the customer reads %+v", report, of.Devices)
		}
		if words := map[string]string{"pending": "Report to Intune still to be sent", "sent": "Report accepted by Intune", "failed": "Report to Intune failed"}; strings.Count(of.table, " Intune") != min(1, len(report)) || !strings.Contains(of.table, words[report]) {
			t.Errorf("reported %q: the CSV file of the customer says something else", report)
		}
		if v := views[mixedServer]; v.Seen != seenRight || v.LastCheckedAt == nil {
			t.Errorf("the server that was seen live is %q", v.Seen)
		}
	}
	got := s.Overview(t.Context(), mailWindow(s))
	if d := got.Devices; d == nil || d.Total != 2 || d.InOrder != 2 {
		t.Errorf("the mail counts %+v", d)
	}

	// The purpose counts too: the same device with a certificate for servers
	// changes the list, not the total, and says why.
	run(t, s, `UPDATE versions SET purpose=NULL,leaf_pem=? WHERE certificate_id=?`, leafFor(t, nil, x509.ExtKeyUsageServerAuth), mixedEST)
	run(t, s, `INSERT INTO notification_renewals(version_id,certificate_id,completed_ms) VALUES('v-'||?1,?1,?2)`, mixedEST, store.Ms(s.Service.Clock.Now().Add(-day)))
	views, _, moved := read("a server certificate through EST")
	if v := views[mixedEST]; v.Category != store.Services || v.CategoryReason != "server" || v.EnrollmentProtocol != "est" || moved.Total != counts.Total || moved.Devices != 1 {
		t.Errorf("it is %q because of %q, counts %+v", v.Category, v.CategoryReason, moved)
	}
	if done := titles(s.Overview(t.Context(), mailWindow(s)).Done); !slices.Contains(done, "device-1.example.test was issued through EST. Installation is unconfirmed") {
		t.Errorf("the mail says %s", fmt.Sprintf("%q", done))
	}
}
