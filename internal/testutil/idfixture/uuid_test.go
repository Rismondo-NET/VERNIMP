package idfixture

import (
	"regexp"
	"strings"
	"testing"
)

func TestUUID(t *testing.T) {
	shape := regexp.MustCompile("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
	previous := UUID(0)
	if !shape.MatchString(previous) || strings.Count(previous, "0") != 32 {
		t.Fatal("index zero must be the nil UUID")
	}
	for _, n := range []uint32{1, 2, 15, 16, 255, 256, 65535, 65536, 1<<32 - 1} {
		got := UUID(n)
		if !shape.MatchString(got) || got == strings.ToUpper(got) || got != UUID(n) || got <= previous {
			t.Fatalf("expected a stable, ordered lowercase UUID at index %d", n)
		}
		previous = got
	}
}
