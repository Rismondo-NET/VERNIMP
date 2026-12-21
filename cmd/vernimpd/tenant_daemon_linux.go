package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

func supervisedProcess() tenantProcess { return runServiceProcess }

// Re-exec only this binary. The child owns one listener generation. A stop
// asks it to drain and checkpoint; a forced exit never releases a receipt.
func runServiceProcess(ctx context.Context, config string, request []byte, response io.Writer) error {
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "tenant-service", "-config", config)
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.Stdin = bytes.NewReader(request)
	cmd.Stdout = response
	cmd.Stderr = os.Stderr
	cmd.Cancel = func() error {
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			return err
		}
		// Preserve the real exit status when graceful shutdown succeeds.
		return os.ErrProcessDone
	}
	cmd.WaitDelay = 150 * time.Second
	return cmd.Run()
}
