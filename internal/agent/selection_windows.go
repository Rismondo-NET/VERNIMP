package agent

import (
	"context"
	"time"
	"unsafe"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
	"golang.org/x/sys/windows"
)

// A single return channel per launch. The suffix is public routing data,
// never proof of identity. The tray pins the client to the ShellExecuteEx
// process handle and still checks its exit status before enabling review.
const selectionPipe = `\\.\pipe\vernimp-inventory-`

func createSelectionPipe(id string) (windows.Handle, error) {
	sd, err := windows.SecurityDescriptorFromString("D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;0x80000002;;;IU)")
	if err != nil {
		return windows.InvalidHandle, err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	return windows.CreateNamedPipe(windows.StringToUTF16Ptr(selectionPipe+id),
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 1, 64, 0, &sa)
}

func receiveSelection(ctx context.Context, h, process windows.Handle) string {
	defer windows.CloseHandle(h)
	pid, err := windows.GetProcessId(process)
	if err != nil || pid == 0 || connectStatus(ctx, h) != nil {
		return ""
	}
	var client uint32
	if ok, _, _ := pipeClientProcess.Call(uintptr(h), uintptr(unsafe.Pointer(&client))); ok == 0 || client != pid {
		return ""
	}
	var b [64]byte
	n, err := pipeIO(ctx, h, func(op *windows.Overlapped, n *uint32) error { return windows.ReadFile(h, b[:], n, op) })
	if err != nil || n != 64 || !requesttrack.Digest(string(b[:])) || serveStatus(ctx, h, []byte{1}) != nil {
		return ""
	}
	return string(b[:])
}

// Never lend the elevated token to the pipe owner. Write only the scoped
// digest. An acknowledgement keeps the child alive until the PID check.
func returnSelection(id, selection string) bool {
	if !requesttrack.Valid(id) || !requesttrack.Digest(selection) {
		return false
	}
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(selectionPipe+id), windows.GENERIC_READ|windows.FILE_WRITE_DATA,
		0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_ANONYMOUS, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	ctx, cancel := clock.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if serveStatus(ctx, h, []byte(selection)) != nil {
		return false
	}
	var ack [1]byte
	n, err := pipeIO(ctx, h, func(op *windows.Overlapped, n *uint32) error { return windows.ReadFile(h, ack[:], n, op) })
	return err == nil && n == 1 && ack[0] == 1
}
