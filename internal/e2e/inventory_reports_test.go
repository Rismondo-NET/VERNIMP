package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

// exerciseReportMail leaves behind a sent report with its copy, an explanation
// and a readable name, and one that is held.
func exerciseReportMail(t *testing.T) *world {
	w := newReportMails(t, notifydouble.SMTPOptions{})
	certificate := m14AddCertificate(w.world, "Portal", "portal.customer.example.test")
	w.expiredPortal()
	w.exec(`UPDATE monitored_endpoints SET certificate_id=? WHERE id='mon_portal'`, certificate)
	delivery := map[string]any{"frequency": "monthly", "day": 1, "channelId": w.channel, "recipients": []string{"it@customer.example.test"}}
	var paths []string
	var next any
	for _, name := range []string{"Customer Ltd", "Held Ltd"} {
		report := w.admin().must(201, "POST", reportList, map[string]any{"customer": name, "scope": "all", "language": "en", "timeZone": "UTC", "delivery": delivery})
		paths, next = append(paths, reportList+"/"+report["id"].(string)), report["nextAt"]
	}
	month := w.clk.Now().UTC().Format("2006-01")
	w.at(next)
	notifyTick(w.world)
	down := objects(w.admin().must(200, "GET", paths[0]+"/report?period="+month, nil)["interruptions"])
	key := down[0]["key"].(string)
	w.admin().must(204, "POST", paths[0]+"/note", map[string]any{"revision": 1, "period": month, "cause": "The agent had stopped.", "covers": []string{key}, "labels": map[string]string{key: "the portal"}})
	w.clk.Advance(time.Minute)
	notifyTick(w.world)
	var sent, held, names int
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT (SELECT COUNT(*) FROM customer_report_sends WHERE state='sent'),(SELECT COUNT(*) FROM customer_report_sends WHERE state='held'),
		(SELECT COUNT(*) FROM customer_report_labels)`).Scan(&sent, &held, &names); err != nil || sent != 1 || held != 1 || names != 1 {
		t.Fatalf("%d sent, %d held, %d names, %v", sent, held, names, err)
	}
	return w.world
}

func init() {
	registerEndpointChecks(beforeSignOut, "reports", func(w *world, c *client) {
		c.must(200, "GET", "/api/v1/reports/certificates?format=json", nil)
		c.must(200, "GET", "/api/v1/reports/expiry.ics", nil)
		c.must(200, "GET", "/api/v1/reports/audit?format=jsonl", nil)
		c.must(200, "PUT", "/api/v1/customer-reports/provider", map[string]any{"revision": 0, "name": "Example Services"})
		body := map[string]any{"customer": "Example Customer", "scope": "all", "language": "en", "timeZone": "UTC"}
		report := c.must(201, "POST", "/api/v1/customer-reports", body)
		path := "/api/v1/customer-reports/" + report["id"].(string)
		body["revision"] = 1
		c.must(200, "PUT", path, body)
		c.must(200, "GET", "/api/v1/customer-reports", nil)
		period := w.clk.Now().UTC().Format("2006-01")
		c.must(200, "GET", path+"/document?format=csv&period="+period, nil)
		c.must(200, "GET", path+"/report?period="+period, nil)
		c.must(204, "POST", path+"/note", map[string]any{"revision": 2, "period": period, "message": "Hello"})
		c.must(200, "PUT", "/api/v1/customer-reports/retention", map[string]any{"days": nil})
		// The address is refused before a connection. The route still answers with the steps.
		channel := id(w, c.must(201, "POST", channelPath, map[string]any{"name": "Report mail", "kind": "smtp",
			"settings": map[string]any{"host": "127.0.0.1", "port": 1, "tls_mode": "starttls", "from": "reports@example.test", "to": []string{"ops@example.test"}}}))
		c.must(200, "GET", overviewPath, nil)
		c.must(200, "POST", overviewPath+"/send", map[string]any{"channel_id": channel, "to": "me@example.test"})
		c.must(200, "POST", path+"/send", map[string]any{"revision": 2, "period": period, "channelId": channel, "recipients": []string{"me@example.test"}, "test": true})
		c.must(204, "DELETE", path, map[string]any{"revision": 2})
	})
}
