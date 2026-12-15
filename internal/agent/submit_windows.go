package agent

import (
	"context"
	"errors"
	"net/http"
	"runtime"
	"time"
	"unsafe"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"golang.org/x/sys/windows"
)

// Only this dedicated pipe accepts data. Interactive users get read access
// and FILE_WRITE_DATA, never GENERIC_WRITE (which includes creating another
// pipe instance). The status and request-code pipes remain outbound only.
const (
	submitPipeName = `\\.\pipe\vernimp-agent-send-request`
	submitPipeSDDL = "O:SYD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;0x80000002;;;IU)"
	submitCommand  = "send"
	submitTimeout  = requestBudget + 8*time.Second
)

type sendResult byte

const (
	sendReady sendResult = iota
	sendPending
	sendAccepted
	sendBusy
	sendUnavailable
	sendIdentity
	sendRefused
	sendUnsupported
	sendConflict
	sendLimited
	sendUnknown
	// Local display states only.
	sendOffline
	sendOlder
)

func sendOutcome(reply Reply) sendResult {
	if reply.Failure == "local_maintenance" {
		return sendUnavailable
	}
	if reply.Failure != "" {
		return sendUnknown
	}
	switch reply.Status {
	case http.StatusAccepted:
		return sendAccepted
	case http.StatusUnauthorized:
		return sendIdentity
	case http.StatusBadRequest, http.StatusForbidden:
		return sendRefused
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return sendUnsupported
	case http.StatusConflict:
		return sendConflict
	case http.StatusTooManyRequests:
		return sendLimited
	default:
		return sendUnknown
	}
}

// An unbuffered handoff, never a queue. Only the polling goroutine touches
// the bridge, at most once per idle interval. Keep the next poll's deadline,
// including the five seconds of bridge overhead allowed by Loop.command.
type traySubmissions chan chan sendResult

func (q traySubmissions) idleWait(l *Loop) func(context.Context, time.Duration) (time.Duration, error) {
	return func(ctx context.Context, delay time.Duration) (time.Duration, error) {
		next := l.clock.Now().Add(delay)
		select {
		case <-ctx.Done():
			return 0, nil
		case <-l.clock.After(delay):
			return 0, nil
		case result := <-q:
			now := l.clock.Now()
			budget := min(requestBudget, next.Sub(now)-5*time.Second)
			if ctx.Err() != nil || budget < time.Second || !now.Before(l.expiry) {
				result <- sendBusy
			} else {
				reply, err := l.call("request_certificate", budget)
				if err != nil {
					result <- sendUnknown
					// The bridge may have stopped. Use normal service recovery,
					// without replaying the request on the replacement worker.
					return 0, err
				}
				result <- sendOutcome(reply)
			}
			return max(0, next.Sub(l.clock.Now())), nil
		}
	}
}

func createSubmitInstance(name *uint16, sd *windows.SECURITY_DESCRIPTOR, first bool) (windows.Handle, error) {
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	flags := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	return windows.CreateNamedPipe(name, flags, windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_REJECT_REMOTE_CLIENTS,
		windows.PIPE_UNLIMITED_INSTANCES, 1, uint32(len(submitCommand)), 0, &sa)
}

func (q traySubmissions) serve(ctx context.Context, c clock.Clock, allow func(windows.Handle) error, work func(context.Context) error) error {
	start := func() (windows.Handle, error) {
		sd, err := windows.SecurityDescriptorFromString(submitPipeSDDL)
		if err != nil {
			return windows.InvalidHandle, err
		}
		return createSubmitInstance(windows.StringToUTF16Ptr(submitPipeName), sd, true)
	}
	return withPipePublisher(ctx, c, start, func(ctx context.Context, h windows.Handle) error {
		return runLocalPipe(ctx, c, h, submitPipeName, submitPipeSDDL, createSubmitInstance, submitTimeout, func(ctx context.Context, h windows.Handle) error {
			return q.serveOne(ctx, h, allow)
		})
	}, work)
}

func (q traySubmissions) serveOne(ctx context.Context, h windows.Handle, allow func(windows.Handle) error) error {
	if allow(h) != nil {
		return nil
	}
	// Connecting is inert. Reject short messages and ERROR_MORE_DATA too.
	read, cancel := clock.WithTimeout(ctx, 2*time.Second)
	var command [len(submitCommand)]byte
	n, err := pipeIO(read, h, func(op *windows.Overlapped, n *uint32) error {
		return windows.ReadFile(h, command[:], n, op)
	})
	cancel()
	if err != nil || int(n) != len(command) || string(command[:]) != submitCommand || ctx.Err() != nil {
		return nil
	}
	answer := make(chan sendResult, 1)
	result := sendBusy
	select {
	case q <- answer:
		select {
		case result = <-answer:
		case <-ctx.Done():
			return ctx.Err()
		}
	default:
	}
	return serveStatus(ctx, h, []byte{byte(result)})
}

// No retries. Once the write begins, loss of a reply is an unknown result.
func sendFromTray(ctx context.Context, name *uint16, ownerSID string) sendResult {
	h, err := openServicePipe(name, ownerSID, windows.GENERIC_READ|windows.FILE_WRITE_DATA)
	if errors.Is(err, windows.ERROR_PIPE_BUSY) {
		return sendBusy
	}
	if err != nil {
		return sendUnavailable
	}
	defer windows.CloseHandle(h)
	ctx, cancel := clock.WithTimeout(ctx, submitTimeout+time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return sendUnavailable
	}
	cmd := []byte(submitCommand)
	n, err := pipeIO(ctx, h, func(op *windows.Overlapped, n *uint32) error {
		return windows.WriteFile(h, cmd, n, op)
	})
	runtime.KeepAlive(cmd)
	if err != nil || int(n) != len(cmd) {
		return sendUnknown
	}
	var reply [2]byte
	n, err = pipeIO(ctx, h, func(op *windows.Overlapped, n *uint32) error {
		return windows.ReadFile(h, reply[:], n, op)
	})
	if err != nil || n != 1 || sendResult(reply[0]) < sendAccepted || sendResult(reply[0]) > sendUnknown {
		return sendUnknown
	}
	return sendResult(reply[0])
}
