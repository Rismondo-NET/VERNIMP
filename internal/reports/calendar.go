package reports

import (
	"bufio"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var calendarText = strings.NewReplacer("\\", "\\\\", "\r\n", "\\n", "\r", "\\n", "\n", "\\n", ",", "\\,", ";", "\\;")

const calendarTime = "20060102T150405Z"

// WriteCalendar emits events for the next 90 UTC days. UIDs are stable when a
// certificate is renewed so calendar clients can update an existing event.
// Certificates of devices that one profile issued and that end on the same day
// are one event.
func WriteCalendar(w io.Writer, certs []Certificate, now time.Time) error {
	out := bufio.NewWriter(w)
	write := func(lines ...string) error {
		for _, line := range lines {
			if err := calendarLine(out, line); err != nil {
				return err
			}
		}
		return nil
	}
	if err := write("BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//VERNIMP//Certificate lifecycle//EN", "CALSCALE:GREGORIAN"); err != nil {
		return err
	}
	now = now.UTC()
	until := now.AddDate(0, 0, 90)
	event := func(uid, title, state, text string, at time.Time) error {
		return write("BEGIN:VEVENT", "UID:"+calendarText.Replace(uid+"@vernimp"), "DTSTAMP:"+now.Format(calendarTime),
			"DTSTART:"+at.UTC().Format(calendarTime), "SUMMARY:"+calendarText.Replace(title),
			"X-VERNIMP-CERTIFICATE-STATE:"+calendarText.Replace(state), "DESCRIPTION:"+calendarText.Replace(text), "END:VEVENT")
	}
	devices := map[string][]Certificate{}
	for _, c := range certs {
		if c.Category == store.Devices {
			if c.NotAfter != nil && !c.NotAfter.Before(now) && c.NotAfter.Before(until) {
				of := c.Source
				if c.profile != "" { // a reader who may not see profiles gets one event for each protocol
					of = c.SCEPProfileID
				}
				key := fmt.Sprintf("devices-%s-%s", of, c.NotAfter.UTC().Format("20060102"))
				devices[key] = append(devices[key], c)
			}
			continue
		}
		renewal := c.RenewalStart
		if c.State == StatePaused || c.State == StateExpired || c.State == StateClientRenewed {
			renewal = nil
		}
		renewalTitle := "Renewal starts"
		if c.RenewalSource == store.CASourceManual {
			renewalTitle = "CSR preparation"
		}
		for _, e := range []struct {
			date        *time.Time
			kind, title string
		}{{c.NotAfter, "expiry", "Expiry"}, {renewal, "renewal", renewalTitle}} {
			if e.date == nil || e.date.Before(now) || !e.date.Before(until) {
				continue
			}
			if err := event(c.ID+"-"+e.kind, e.title+": "+c.Name, c.State, strings.Join(c.Names, ", "), *e.date); err != nil {
				return err
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(devices)) {
		same := devices[key]
		first := slices.MinFunc(same, func(a, b Certificate) int { return a.NotAfter.Compare(*b.NotAfter) })
		title := fmt.Sprintf("Expiry: %d device certificates", len(same))
		if len(same) == 1 {
			title = "Expiry: 1 device certificate"
		}
		if first.profile != "" {
			title += " of " + first.profile
		}
		if err := event(key, title, first.State, "A device renews its certificate itself. Certificates > Clients and devices has the names.", *first.NotAfter); err != nil {
			return err
		}
	}
	if err := write("END:VCALENDAR"); err != nil {
		return err
	}
	return out.Flush()
}

func calendarLine(w io.StringWriter, line string) error {
	line = strings.ToValidUTF8(line, "�")
	for len(line) > 75 {
		i := 75
		for i > 1 && !utf8.RuneStart(line[i]) {
			i--
		}
		if _, err := w.WriteString(line[:i] + "\r\n"); err != nil {
			return err
		}
		line = " " + line[i:]
	}
	_, err := w.WriteString(line + "\r\n")
	return err
}
