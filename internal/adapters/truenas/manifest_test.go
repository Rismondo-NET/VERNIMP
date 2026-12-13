package truenas

import (
	"strings"
	"testing"
)

func TestManifestNamesTheReleaseLineForEachProtocol(t *testing.T) {
	scale, core := New().Manifest(), NewCore().Manifest()
	if scale.Type != Type || core.Type != TypeCore {
		t.Fatalf("types changed: %q, %q", scale.Type, core.Type)
	}
	if got, want := scale.DisplayName, "TrueNAS Community Edition / SCALE 25.04+ (JSON-RPC)"; got != want {
		t.Fatalf("SCALE display name = %q, want %q", got, want)
	}
	if got, want := core.DisplayName, "TrueNAS CORE (REST v2)"; got != want {
		t.Fatalf("CORE display name = %q, want %q", got, want)
	}
	if s := scale.Setup[0]; !strings.Contains(s, "Community Edition") || !strings.Contains(s, "25.04 and later") || !strings.Contains(s, "/api/current") {
		t.Fatalf("SCALE setup hint does not say when to choose it: %q", s)
	}
	if s := core.Setup[0]; !strings.Contains(s, "CORE 13") || !strings.Contains(s, "before 25.04") || !strings.Contains(s, "/api/v2.0") || strings.Contains(s, "Community Edition") {
		t.Fatalf("CORE setup hint is ambiguous: %q", s)
	}
}
