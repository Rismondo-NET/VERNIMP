package reports

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var calendarText = strings.NewReplacer("\\", "\\\\", "\r\n", "\\n", "\r", "\\n", "\n", "\\n", ",", "\\,", ";", "\\;")

const calendarTime = "20060102T150405Z"

// WriteCalendar emits events for the next 90 UTC days. UIDs are stable when a
// certificate is renewed so calendar clients can update an existing event.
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
	for _, c := range certs {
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
			uid := fmt.Sprintf("%s-%s@vernimp", c.ID, e.kind)
			if err := write("BEGIN:VEVENT", "UID:"+calendarText.Replace(uid), "DTSTAMP:"+now.UTC().Format(calendarTime),
				"DTSTART:"+e.date.UTC().Format(calendarTime), "SUMMARY:"+calendarText.Replace(e.title+": "+c.Name),
				"X-VERNIMP-CERTIFICATE-STATE:"+calendarText.Replace(c.State),
				"DESCRIPTION:"+calendarText.Replace(strings.Join(c.Names, ", ")), "END:VEVENT"); err != nil {
				return err
			}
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
