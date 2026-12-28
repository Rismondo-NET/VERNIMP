package notify

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/reports/customer"
)

// Message is the versioned HTTPS payload. SMTP renders the same facts as prose.
type Message struct {
	Version        int           `json:"version"`
	ID             string        `json:"id"`
	Event          string        `json:"event"`
	EventID        string        `json:"event_id"`
	OccurredAt     time.Time     `json:"occurred_at"`
	Subject        string        `json:"subject"`
	Title          string        `json:"title,omitempty"` // of an alert, as in the console
	Object         *Object       `json:"object,omitempty"`
	CertificateIDs []string      `json:"certificate_ids,omitempty"`
	Cause          *MessageCause `json:"cause,omitempty"`
	NextAction     string        `json:"next_action,omitempty"`
	URL            string        `json:"url"`
	Summary        *Digest       `json:"summary,omitempty"`
	ExpiryWindow   *ExpiryWindow `json:"expiry_window,omitempty"`
	Group          *AlertGroup   `json:"group,omitempty"`
	Report         *ReportRef    `json:"customer_report,omitempty"`
	// Overview is what a summary of everything says. Its mail has nothing else.
	Overview *Overview `json:"overview,omitempty"`
	// Recipient replaces those of the mail channel for one single mail.
	Recipient string `json:"recipient,omitempty"`
	mail      *customer.Copy
	removed   bool // the object of the alert is gone
	server    bool // the channel is one of the installation, not of a tenant
}

// AlertGroup lists the alerts of one kind that share a message.
type AlertGroup struct {
	Count     int          `json:"count"`
	Alerts    []DigestItem `json:"alerts"`
	Truncated bool         `json:"truncated"`
}

type Object struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Name string `json:"name"`
}

// MessageCause uses the stable code convention and the sentence from internal/cause.
// Evidence only contains selected, validated fields, not the underlying error.
type MessageCause struct {
	Code     string            `json:"code"`
	Severity string            `json:"severity"`
	Summary  string            `json:"summary"`
	Evidence map[string]string `json:"evidence,omitempty"`
}

type Digest struct {
	From              time.Time    `json:"from"`
	Through           time.Time    `json:"through"`
	Next              time.Time    `json:"next"`
	Renewals          []DigestItem `json:"renewals"`
	Deliveries        []DigestItem `json:"deliveries"`
	OpenAlerts        []DigestItem `json:"open_alerts"`
	UpcomingApprovals []DigestItem `json:"upcoming_approvals"`
	UpcomingExpiries  []DigestItem `json:"upcoming_expiries"`
	CollectedEvents   []DigestItem `json:"collected_events"`
	AuditHead         AuditHead    `json:"audit_head"`
	Truncated         bool         `json:"truncated"`
}

type AuditHead struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
}

type DigestItem struct {
	Object Object        `json:"object"`
	Detail string        `json:"detail"`
	At     time.Time     `json:"at"`
	URL    string        `json:"url"`
	Cause  *MessageCause `json:"cause,omitempty"`
	event  string        // that was collected
}

const ConditionFailed = "notification_failed"

func (m Message) plainText() string {
	if m.Overview != nil {
		return m.mail.Text
	}
	var b strings.Builder
	if m.Object != nil {
		fmt.Fprintf(&b, "%s: %s\n", objectWord(m.Object.Type), m.Object.Name)
	}
	if m.Title != "" {
		fmt.Fprintln(&b, m.Title)
	}
	if m.Cause != nil {
		writeCause(&b, m.Cause)
	}
	if m.NextAction != "" {
		fmt.Fprintln(&b, m.NextAction)
	}
	if m.Group != nil {
		b.WriteString("\n" + m.Group.text(m.Cause))
	}
	if m.Summary != nil {
		b.WriteString(m.summaryText())
	}
	if m.ExpiryWindow != nil {
		b.WriteString(m.ExpiryWindow.text())
	}
	return fmt.Sprintf("%s\nConsole: %s\n", readable(b.String()), m.URL)
}

// readable writes the times in a text for a reader. The sentences of a cause
// and its evidence carry them as the API does.
func readable(text string) string {
	return isoTime.ReplaceAllStringFunc(text, func(v string) string {
		at, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return v
		}
		return date(at)
	})
}

func (g AlertGroup) text(shared *MessageCause) string {
	var b strings.Builder
	for _, i := range g.Alerts {
		fmt.Fprintf(&b, "- %s\n", i.Object.Name)
		if shared == nil || i.Detail != shared.Summary {
			fmt.Fprintf(&b, "  %s\n", i.Detail)
		}
		if i.Cause != nil {
			writeEvidence(&b, i.Cause, true)
		}
		fmt.Fprintf(&b, "  %s\n", i.URL)
	}
	if g.Truncated {
		fmt.Fprintf(&b, "And %d more. Open the alerts in the console for the full list.\n", g.Count-len(g.Alerts))
	}
	return b.String()
}

func (m Message) summaryText() string {
	var b strings.Builder
	d := m.Summary
	fmt.Fprintf(&b, "Activity since %s through %s. Next summary: %s.\n", date(d.From), date(d.Through), date(d.Next))
	for _, section := range d.sections() {
		fmt.Fprintf(&b, "\n%s\n", section.heading)
		if len(section.items) == 0 {
			fmt.Fprintln(&b, "None.")
		}
		for _, i := range section.items {
			fmt.Fprintf(&b, "- %s: %s (%s)\n  %s\n", i.Object.Name, i.Detail, date(i.At), i.URL)
			if i.Cause != nil {
				writeCause(&b, i.Cause)
			}
		}
	}
	if d.Truncated {
		fmt.Fprintln(&b, "\nSome entries were omitted; see the console for the full list.")
	}
	fmt.Fprintf(&b, "\nAudit head: sequence %d, SHA-256 %s\n", d.AuditHead.Seq, d.AuditHead.Hash)
	return b.String()
}

type digestSection struct {
	heading string
	items   []DigestItem
}

func (d Digest) sections() []digestSection {
	return []digestSection{
		{"Renewals completed", d.Renewals}, {"Deliveries verified", d.Deliveries}, {"Open alerts", d.OpenAlerts},
		{"Approvals ending before the next summary", d.UpcomingApprovals}, {"Certificates expiring before the next summary", d.UpcomingExpiries}, {"Collected events", d.CollectedEvents},
	}
}

func writeCause(b *strings.Builder, c *MessageCause) {
	fmt.Fprintf(b, "%s\n", c.Summary)
	writeEvidence(b, c, false)
}

func writeEvidence(b *strings.Builder, c *MessageCause, grouped bool) {
	for _, fact := range c.facts(grouped) {
		fmt.Fprintf(b, "  %s: %s\n", fact[0], fact[1])
	}
}

// facts of a mail are the names and dates. The webhook also carries the
// identifiers and structured codes. A group shares its headline, never an
// item's deadline.
func (c *MessageCause) facts(grouped bool) (out [][2]string) {
	if kind := map[string]string{"single_use": "Single-use", "standing": "Standing", "standing_or_single_use": "Standing or single-use"}[c.Evidence["approvalKind"]]; kind != "" {
		out = append(out, [2]string{"Approval", kind})
	}
	for _, field := range []struct{ key, label string }{
		{"certificateName", "Certificate"}, {"due_at", "Approval needed by"}, {"expires_at", "Expires"},
		{"previous_expires_at", "Previous expiry"}, {"renewal_starts_at", "Renewal starts"},
		{"issued_at", "Issued"}, {"next_attempt_at", "Attempt planned for"}, {"served_until", "Served until"},
		{"dnsProfile", "DNS provider"}, {"host", "Computer"}, {"service", "Service"}, {"endpoint", "Endpoint"},
		{"expectedFingerprint", "Expected fingerprint"}, {"servedFingerprint", "Served fingerprint"},
	} {
		value := c.Evidence[field.key]
		if value == "" || (field.key == "renewal_starts_at" && value == c.Evidence["due_at"]) {
			continue
		}
		if grouped && (field.key == "expectedFingerprint" || field.key == "servedFingerprint") {
			continue
		}
		out = append(out, [2]string{field.label, value})
	}
	return out
}

var isoTime = regexp.MustCompile(`\b\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z\b`)

// date is how a message writes a time. Its reader has no console that shows it
// in local time.
func date(t time.Time) string { return t.UTC().Format("2 January 2006, 15:04 UTC") }
