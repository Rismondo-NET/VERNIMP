package lifecycle

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
)

func init() {
	registerActionRoles(map[string]authz.Action{
		"EraseExpiredKeys":           authz.Manage,
		"ExpiredCertificates":        authz.Manage,
		"CheckRetention":             authz.Manage,
		"HistoryRetention":           authz.Manage,
		"RetentionNeedsConfirmation": authz.Manage,
		"ReviewRetention":            authz.Manage,
		"SetHistoryRetention":        authz.Manage,
		"SetRetention":               authz.Manage,
	})
}

func TestGoesAfter(t *testing.T) {
	t.Parallel()
	expired := time.Date(2026, 3, 1, 8, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name  string
		days  int
		since time.Time
		want  time.Time
	}{
		{"period after expiry", 90, expired.AddDate(-1, 0, 0), expired.AddDate(0, 0, 90)},
		{"archived long after it expired", 90, expired.AddDate(1, 0, 0), expired.AddDate(1, 0, 14)},
		{"short period, just replaced", 1, expired, expired.AddDate(0, 0, 14)},
	} {
		if got := goesAfter(expired, &c.days, c.since); !got.Equal(c.want) {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestLongestRetentionWins(t *testing.T) {
	t.Parallel()
	p := RetentionPolicy{Lab: RetentionPeriods{new(10), new(20)}, Staging: RetentionPeriods{new(30), nil}}
	for _, c := range []struct {
		name        string
		in          environments
		production  RetentionPeriods
		want        string
		key, record string
	}{
		{"one environment", inLab, RetentionPeriods{}, "private keys 10 days, certificates 20 days", "lab", "lab"},
		{"unlimited beats any period", inLab | inStaging, RetentionPeriods{}, "private keys 30 days, certificates unlimited", "staging", "staging"},
		{"production without limit", inLab | inProduction, RetentionPeriods{}, "private keys unlimited, certificates unlimited", "production", "production"},
		{"production with shorter periods", inLab | inProduction, RetentionPeriods{new(1), new(2)}, "private keys 10 days, certificates 20 days", "lab", "lab"},
		{"each value on its own", inLab | inProduction, RetentionPeriods{new(1), new(50)}, "private keys 10 days, certificates 50 days", "lab", "production"},
		{"all three", inLab | inStaging | inProduction, RetentionPeriods{new(30), new(40)}, "private keys 30 days, certificates unlimited", "production", "staging"},
	} {
		p.Production = c.production
		if got := p.longest(c.in).String(); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
		force := retentionInForce{p, "grant"}
		key := force.decides(c.in, func(p RetentionPeriods) *int { return p.KeyDays })
		record := force.decides(c.in, func(p RetentionPeriods) *int { return p.RecordDays })
		if key != c.key || record != c.record {
			t.Errorf("%s: decided by %s and %s, want %s and %s", c.name, key, record, c.key, c.record)
		}
	}
	if environmentOf("") != inProduction || environmentOf("test") != inProduction {
		t.Error("an unknown environment must count as production")
	}
}

func TestRetentionPeriodsRefuseContradictions(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		periods RetentionPeriods
		valid   bool
	}{
		{RetentionPeriods{}, true},
		{RetentionPeriods{new(1), nil}, true},
		{RetentionPeriods{new(36500), new(36500)}, true},
		{RetentionPeriods{new(30), new(30)}, true},
		{RetentionPeriods{new(30), new(29)}, false},
		{RetentionPeriods{nil, new(30)}, false},
		{RetentionPeriods{new(0), nil}, false},
		{RetentionPeriods{new(-1), nil}, false},
		{RetentionPeriods{new(36501), nil}, false},
		{RetentionPeriods{new(1), new(36501)}, false},
	} {
		if c.periods.valid() != c.valid {
			t.Errorf("%s: valid is %v", c.periods, !c.valid)
		}
	}
}
