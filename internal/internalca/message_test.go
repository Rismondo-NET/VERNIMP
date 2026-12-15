package internalca_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
)

// The refusal of a name outside the CA's limits says what the CA may sign, also
// when that is no host name at all.
func TestTheRefusalNamesWhatTheCAMaySign(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		hosts []string
		want  string
	}{
		"addresses only": {[]string{"192.168.218.24"}, "may sign only local addresses (no host name), and other.example.org is outside that"},
		"with a name":    {[]string{"console.lab.test", "192.168.218.24"}, "may sign only for console.lab.test and local addresses, and other.example.org is outside that"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.auth.Hosts = tc.hosts
			ca, _, err := r.auth.Ensure(t.Context(), "inst_ffffffffffffffffffffffff")
			if err != nil {
				t.Fatal(err)
			}
			_, err = ca.IssueServer([]string{"other.example.org"}, r.clk.Now(), 30*24*time.Hour)
			if !errors.Is(err, internalca.ErrRequest) || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "  ") {
				t.Fatalf("%v", err)
			}
		})
	}
}
