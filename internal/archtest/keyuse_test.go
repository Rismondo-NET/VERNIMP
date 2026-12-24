package archtest

import (
	"io/fs"
	"maps"
	"os"
	"strings"
	"testing"
)

// keyuse.Here opens the key of the console without asking for whom. These are
// all places that say it, and why the key stays in the process there. Any other
// way to a key says who gets it or is refused.
var keysThatStay = map[string]string{
	"internal/acme/issuer.go":     "signs the request for the next version",
	"internal/adcs/issuer.go":     "signs the request for the next version",
	"internal/app/consolehost.go": "serves the console with it",
	"internal/deploy/atomic.go":   "checks that it belongs to its certificate",
}

func TestOnlyReviewedPlacesOpenAKeyWithoutAsking(t *testing.T) {
	root, missing := os.DirFS("../.."), maps.Clone(keysThatStay)
	for _, dir := range []string{"internal", "cmd"} {
		err := fs.WalkDir(root, dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := fs.ReadFile(root, path)
			if n := strings.Count(string(src), "keyuse.Here("); n > 0 {
				if keysThatStay[path] == "" || n > 1 {
					t.Errorf("%s opens keys with keyuse.Here in %d places; the key must not leave the process there, review it here", path, n)
				}
				delete(missing, path)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for path := range missing {
		t.Errorf("%s no longer opens a key and leaves this list", path)
	}
}
