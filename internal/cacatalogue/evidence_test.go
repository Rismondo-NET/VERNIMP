package cacatalogue

import (
	"strings"
	"testing"
)

func TestDirectoryEvidenceNamesTheOperation(t *testing.T) {
	wanted := map[string]string{
		"letsencrypt":         "DNS-01",
		"letsencrypt-staging": "forced renewal",
		"step-ca":             "step-ca 0.30.2",
		"openbao-pki":         "OpenBao 2.7.3",
		"caddy":               "Caddy 2.11.9",
	}
	for _, entry := range Default() {
		if needle, ok := wanted[entry.ID]; ok {
			if !strings.Contains(entry.Notes, needle) {
				t.Errorf("missing test scope for %s", entry.ID)
			}
			delete(wanted, entry.ID)
		}
	}
	if len(wanted) != 0 {
		t.Errorf("missing profiles: %v", wanted)
	}
}
