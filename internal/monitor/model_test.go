package monitor

import (
	"errors"
	"slices"
	"testing"
)

func TestEndpointDefaultsAndThresholds(t *testing.T) {
	t.Parallel()
	in := EndpointInput{Address: "[::1]:5432", Protocol: "postgresql_starttls"}
	got, err := normalizeEndpoint(in)
	if err != nil {
		t.Fatal(err)
	}
	if got.Host != "::1" || got.Port != 5432 || got.IntervalSeconds != 21600 {
		t.Fatalf("unexpected endpoint: %#v", got)
	}
	days, err := normalizeThresholds([]int{7, 30, 14})
	if err != nil || !slices.Equal(days, []int{30, 14, 7}) {
		t.Fatalf("unexpected thresholds: %v, %v", days, err)
	}
	if _, err := normalizeThresholds([]int{7, 7}); !errors.Is(err, ErrInvalid) {
		t.Fatal("duplicate thresholds were accepted")
	}
}
