package vernimp

import (
	"strings"
	"testing"
)

func TestCopiesNameTheirSource(t *testing.T) {
	t.Parallel()
	for version, want := range map[string]string{
		"0.1.43":                 "Source code of version 0.1.43, free of charge:\n" + SourceURL + "/tree/v0.1.43\n",
		"0.0.0-dev.0123456789ab": "Ask whoever gave you this copy",
		"0.1.43-dev.ab":          "Ask whoever gave you this copy",
	} {
		var out strings.Builder
		if err := WriteLicenses(&out, version); err != nil {
			t.Fatal(err)
		}
		for _, part := range []string{want, Notice, License, ThirdPartyNotices} {
			if !strings.Contains(out.String(), part) {
				t.Errorf("version %s: %.60q is missing", version, part)
			}
		}
	}
}

func TestABuildCanNameItsExactSource(t *testing.T) {
	t.Parallel()
	const own = "https://example.org/changed-vernimp.tar.gz"
	if got, exact := sourceOf("0.1.43-dev.x+dirty", own); got != own || !exact {
		t.Errorf("%s, %v", got, exact)
	}
	for _, bad := range []string{"", "https://", "http://example.org/x", "javascript:alert(1)"} {
		if got, exact := sourceOf("dev", bad); got != SourceURL || exact {
			t.Errorf("%q: %s, %v", bad, got, exact)
		}
	}
}
