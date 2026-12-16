package reports

import (
	"database/sql"
	"testing"
	"time"
)

func TestHistoryEvidence(t *testing.T) {
	yes, no, absent := sql.NullBool{Bool: true, Valid: true}, sql.NullBool{Valid: true}, sql.NullBool{}
	for _, tc := range []struct {
		match, name                     sql.NullBool
		chain                           string
		failed                          bool
		result, fingerprint, trust, dns string
	}{
		{yes, yes, "trusted", false, "Passed", "Match", "trusted", "Match"},
		{yes, yes, "expired", false, "Failed", "Match", "expired", "Match"},
		{yes, no, "trusted", false, "Failed", "Match", "trusted", "Mismatch"},
		{no, absent, "", false, "Failed", "Mismatch", "Unknown", "Unknown"},
		{absent, yes, "trusted", false, "Passed", "No target", "trusted", "Match"},
		{absent, absent, "trusted", false, "Unknown", "No target", "trusted", "Unknown"},
		{yes, yes, "not-a-trust-result", false, "Unknown", "Match", "Unknown", "Match"},
		{yes, yes, "trusted", true, "Probe failed", "Unknown", "Unknown", "Unknown"},
		{yes, yes, "unreachable", false, "No leaf", "Unknown", "Unknown", "Unknown"},
	} {
		c := liveCheck(time.Time{}, false, tc.failed, tc.match, tc.name, tc.chain)
		if c.Result != tc.result || c.Fingerprint != tc.fingerprint || c.Chain != tc.trust || c.Name != tc.dns {
			t.Errorf("%+v: %+v", tc, c)
		}
	}
}

func TestHistoryGapsAndRates(t *testing.T) {
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := from.Add(24 * time.Hour)
	for _, tc := range []struct {
		hours        []int
		begin, until int
	}{
		{nil, 0, 24}, {[]int{20}, 0, 20}, {[]int{1, 1, 22}, 1, 22}, {[]int{1, 2}, 2, 24},
	} {
		var s ServiceHistory
		at := func(hour int) time.Time { return from.Add(time.Duration(hour) * time.Hour) }
		for _, hour := range tc.hours {
			s.add(LiveCheck{At: at(hour), Result: "Unknown"}, from)
		}
		s.gapUntil(from, end)
		if s.Gap.From != at(tc.begin) || s.Gap.To != at(tc.until) || s.Percent() != "" || s.Unknown != len(tc.hours) {
			t.Fatalf("%v: %+v", tc, s)
		}
	}
	if (ServiceHistory{Passed: 49999, Failed: 1}).Percent() != "99.998" || (ServiceHistory{Passed: 1, Failed: 49999}).Percent() != "0.002" {
		t.Fatal("rounding hid an outcome")
	}
}

func TestHistoryInterruptedCSV(t *testing.T) {
	report := HistoryReport{Services: []ServiceHistory{{Checks: []LiveCheck{{Result: "Unknown"}}}}}
	if err := report.WriteCSV(&interruptedCSV{}); err == nil {
		t.Fatal("interrupted history reported success")
	}
}
