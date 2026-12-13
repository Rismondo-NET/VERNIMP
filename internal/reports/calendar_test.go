package reports

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

type limitedCalendarWriter struct {
	strings.Builder
	lines int
}

func (w *limitedCalendarWriter) WriteString(p string) (int, error) {
	w.lines++
	if w.lines > 4 {
		return 0, errors.New("calendar folding failed to make progress")
	}
	return w.Builder.WriteString(p)
}

func TestCalendarFoldsInvalidUTF8(t *testing.T) {
	var out limitedCalendarWriter
	line := "SUMMARY:" + strings.Repeat("\x80", 100) + strings.Repeat("É", 35)
	if err := calendarLine(&out, line); err != nil {
		t.Fatal(err)
	}
	folded := out.String()
	for _, line := range strings.Split(folded, "\r\n") {
		if !utf8.ValidString(line) || len(line) > 75 {
			t.Fatalf("invalid calendar line of %d octets", len(line))
		}
	}
	if got := strings.ReplaceAll(folded, "\r\n ", ""); got != "SUMMARY:�"+strings.Repeat("É", 35)+"\r\n" {
		t.Fatal("calendar text did not round-trip after Unicode repair")
	}
}
