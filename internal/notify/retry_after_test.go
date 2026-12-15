package notify

import (
	"net/http"
	"testing"
	"time"
)

func TestNotificationRetryAfterCap(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		header string
		want   time.Time
	}{
		{"3601", now.Add(time.Hour)},
		{"18446744073709551615", now.Add(time.Hour)},
		{now.Add(8 * time.Hour).Format(http.TimeFormat), now.Add(time.Hour)},
		{"90", now.Add(90 * time.Second)},
		{now.Add(15 * time.Minute).Format(http.TimeFormat), now.Add(15 * time.Minute)},
	} {
		if got := retryAfter(tc.header, now); !got.Equal(tc.want) {
			t.Errorf("Retry-After %q scheduled %v, want %v", tc.header, got, tc.want)
		}
	}
}
