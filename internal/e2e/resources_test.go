package e2e_test

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Each Linux shard is a separate process. Its high-water mark includes the
// race detector, unlike the Go heap size. The peaks need not coincide.
func TestMain(m *testing.M) {
	store.CheckWriterOrder()
	code := m.Run()
	if runtime.GOOS == "linux" {
		status, _ := os.ReadFile("/proc/self/status")
		for line := range strings.SplitSeq(string(status), "\n") {
			if fields := strings.Fields(line); len(fields) == 3 && fields[0] == "VmHWM:" && fields[2] == "kB" {
				fmt.Printf("E2E peak RSS: %s KiB\n", fields[1])
			}
		}
	}
	os.Exit(code)
}
