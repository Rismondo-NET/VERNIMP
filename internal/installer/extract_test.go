package installer

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func TestExtractReleaseReusesInstallerVerifier(t *testing.T) {
	t.Parallel()
	dir, _ := testRelease(t, "amd64")
	b, err := VerifyRelease(dir, "amd64")
	require(t, err)
	defer b.Close()
	var buf bytes.Buffer
	require(t, b.Archive(&buf))
	extracted, err := ExtractRelease(&buf, t.TempDir(), "amd64")
	require(t, err)
	defer extracted.Close()
	if b.Digest() != extracted.Digest() {
		t.Fatal("extracted manifest differs")
	}
}

func TestExtractReleaseRefusesLinkedAndEscapingEntries(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		kind byte
		want string
	}{
		{"vernimp-release/web", tar.TypeSymlink, "invalid release archive entry"},
		{"vernimp-release/web", tar.TypeLink, "invalid release archive entry"},
		{"vernimp-release/../elsewhere", tar.TypeReg, "unsafe or repeated"},
		{"/elsewhere", tar.TypeReg, "unsafe or repeated"},
	} {
		t.Run(tc.name+string(tc.kind), func(t *testing.T) {
			var buf bytes.Buffer
			z := gzip.NewWriter(&buf)
			r := tar.NewWriter(z)
			require(t, r.WriteHeader(&tar.Header{Name: "vernimp-release/", Mode: 0755, Typeflag: tar.TypeDir, Format: tar.FormatUSTAR}))
			h := &tar.Header{Name: tc.name, Typeflag: tc.kind, Mode: 0644, Format: tar.FormatUSTAR}
			if tc.kind != tar.TypeReg {
				h.Linkname = "../../elsewhere"
			}
			require(t, r.WriteHeader(h))
			require(t, r.Close())
			require(t, z.Close())
			if b, err := ExtractRelease(&buf, t.TempDir(), "amd64"); err == nil || !strings.Contains(err.Error(), tc.want) {
				if b != nil {
					_ = b.Close()
				}
				t.Fatalf("wanted %q, got %v", tc.want, err)
			}
		})
	}
}
