//go:build windows

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"time"
	"unsafe"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"golang.org/x/sys/windows"
)

const (
	statusPipeName = `\\.\pipe\vernimp-agent-status`
	statusPipeSDDL = "O:SYD:P(A;;GA;;;SY)(A;;GR;;;IU)"
	statusLimit    = 2048
)

func newStatusPipe(name *uint16, sd *windows.SECURITY_DESCRIPTOR) (windows.Handle, error) {
	return createStatusInstance(name, sd, true)
}

func createStatusInstance(name *uint16, sd *windows.SECURITY_DESCRIPTOR, first bool) (windows.Handle, error) {
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	flags := uint32(windows.PIPE_ACCESS_OUTBOUND | windows.FILE_FLAG_OVERLAPPED)
	if first {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	return windows.CreateNamedPipe(name, flags, windows.PIPE_TYPE_MESSAGE|windows.PIPE_REJECT_REMOTE_CLIENTS,
		windows.PIPE_UNLIMITED_INSTANCES, statusLimit, 0, 0, &sa)
}

func startStatusPipe() (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(statusPipeName)
	if err != nil {
		return windows.InvalidHandle, err
	}
	sd, err := windows.SecurityDescriptorFromString(statusPipeSDDL)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return newStatusPipe(name, sd)
}

// Status publication is optional. A reserved name or a broken client cannot
// interrupt the worker or prevent a replacement service from polling.
func withStatusPublisher(ctx context.Context, c clock.Clock, start func() (windows.Handle, error), snapshot func(windows.Handle) Status, work func(context.Context) error) error {
	return withPipePublisher(ctx, c, start, func(ctx context.Context, h windows.Handle) error {
		return runStatusPipe(ctx, c, h, snapshot)
	}, work)
}

func withPipePublisher(ctx context.Context, c clock.Clock, start func() (windows.Handle, error), run func(context.Context, windows.Handle) error, work func(context.Context) error) error {
	ctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		delay := 250 * time.Millisecond
		for ctx.Err() == nil {
			if pipe, err := start(); err == nil {
				delay = 250 * time.Millisecond
				_ = run(ctx, pipe)
			}
			if c.Sleep(ctx, delay) != nil {
				return
			}
			delay = min(5*time.Second, delay*2)
		}
	}()
	defer func() {
		stop()
		<-done
	}()
	return work(ctx)
}

func pipeIO(ctx context.Context, h windows.Handle, start func(*windows.Overlapped, *uint32) error) (uint32, error) {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(event)
	op := windows.Overlapped{HEvent: event}
	var n uint32
	if err := start(&op, &n); !errors.Is(err, windows.ERROR_IO_PENDING) {
		return n, err
	}
	done := make(chan error, 1)
	go func() { done <- windows.GetOverlappedResult(h, &op, &n, true) }()
	select {
	case err = <-done:
		return n, err
	case <-ctx.Done():
		_ = windows.CancelIoEx(h, &op)
		<-done
		return 0, ctx.Err()
	}
}

func connectStatus(ctx context.Context, h windows.Handle) error {
	_, err := pipeIO(ctx, h, func(op *windows.Overlapped, _ *uint32) error {
		return windows.ConnectNamedPipe(h, op)
	})
	if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		return nil
	}
	return err
}

func serveStatus(ctx context.Context, h windows.Handle, body []byte) error {
	if len(body) > statusLimit {
		return errors.New("agent status exceeds pipe limit")
	}
	n, err := pipeIO(ctx, h, func(op *windows.Overlapped, n *uint32) error {
		return windows.WriteFile(h, body, n, op)
	})
	runtime.KeepAlive(body) // The kernel may keep using the buffer until I/O completes.
	if err == nil && int(n) != len(body) {
		return errors.New("incomplete agent status write")
	}
	return err
}

// Each instance sends exactly one message. Close the server handle without
// DisconnectNamedPipe, which would discard data the client has yet to read.
func runStatusPipe(ctx context.Context, c clock.Clock, h windows.Handle, snapshot func(windows.Handle) Status) error {
	return runPipeInstances(ctx, c, h, statusPipeName, statusPipeSDDL, func(ctx context.Context, h windows.Handle) error {
		return serveStatus(ctx, h, snapshot(h).JSON())
	})
}

func runPipeInstances(ctx context.Context, c clock.Clock, h windows.Handle, pipeName, sddl string, serve func(context.Context, windows.Handle) error) error {
	return runLocalPipe(ctx, c, h, pipeName, sddl, createStatusInstance, 2*time.Second, serve)
}

func runLocalPipe(ctx context.Context, c clock.Clock, h windows.Handle, pipeName, sddl string,
	create func(*uint16, *windows.SECURITY_DESCRIPTOR, bool) (windows.Handle, error), timeout time.Duration,
	serve func(context.Context, windows.Handle) error) error {
	defer func() { _ = windows.CloseHandle(h) }()
	name, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	for ctx.Err() == nil {
		err := connectStatus(ctx, h)
		if err == nil {
			clientCtx, cancel := clock.WithTimeout(ctx, timeout)
			err = serve(clientCtx, h)
			cancel()
		}
		if err != nil && ctx.Err() == nil && !errors.Is(err, windows.ERROR_BROKEN_PIPE) &&
			!errors.Is(err, windows.ERROR_NO_DATA) && !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		for ctx.Err() == nil {
			// Reserve the next instance before releasing this one. The name
			// remains under the service DACL even during rapid reconnects.
			next, err := create(name, sd, false)
			if err == nil {
				_ = windows.CloseHandle(h)
				h = next
				break
			}
			if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
				return err
			}
			_ = c.Sleep(ctx, 50*time.Millisecond)
		}
	}
	return nil
}

func ReadStatus(ctx context.Context, c clock.Clock) (Status, error) {
	name, err := windows.UTF16PtrFromString(statusPipeName)
	if err != nil {
		return Status{}, err
	}
	ctx, cancel := clock.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for {
		status, err := readStatus(ctx, name, "S-1-5-18")
		if err == nil {
			return status, nil
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return Status{}, err
		}
		if c.Sleep(ctx, 50*time.Millisecond) != nil {
			return Status{}, errors.New("VERNIMP agent status is unavailable")
		}
	}
}

func readStatus(ctx context.Context, name *uint16, ownerSID string) (Status, error) {
	raw, err := readPipeMessage(ctx, name, ownerSID, statusLimit)
	if errors.Is(err, errPipeOwner) {
		return Status{}, errors.New("VERNIMP agent status pipe has an unexpected owner")
	}
	if err != nil {
		return Status{}, err
	}
	var status Status
	if err := json.Unmarshal(raw, &status); err != nil {
		return Status{}, errors.New("invalid VERNIMP agent status")
	}
	return status, nil
}

var errPipeOwner = errors.New("VERNIMP agent pipe has an unexpected owner")

// readPipeMessage reads the one message of an outbound service pipe after
// checking that the expected account created it. The caller clears the bytes.
func readPipeMessage(ctx context.Context, name *uint16, ownerSID string, limit int) ([]byte, error) {
	h, err := openServicePipe(name, ownerSID, windows.GENERIC_READ)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	buf := make([]byte, limit)
	n, err := pipeIO(ctx, h, func(op *windows.Overlapped, n *uint32) error {
		return windows.ReadFile(h, buf, n, op)
	})
	if err != nil {
		clear(buf)
		return nil, err
	}
	return buf[:n], nil
}

func openServicePipe(name *uint16, ownerSID string, access uint32) (windows.Handle, error) {
	h, err := windows.CreateFile(name, access, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return windows.InvalidHandle, err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err == nil {
		owner, _, e := sd.Owner()
		if e == nil && owner != nil && owner.String() == ownerSID {
			return h, nil
		}
		err = errPipeOwner
	}
	_ = windows.CloseHandle(h)
	return windows.InvalidHandle, err
}
