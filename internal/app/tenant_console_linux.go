package app

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"golang.org/x/sys/unix"
)

func conversionHostReady(version string) string {
	if _, err := os.Stat("/etc/systemd/system/multi-user.target.wants/vernimp-updater.path"); err != nil {
		return "managed_service_required"
	}
	if _, err := os.Lstat(filepath.Join(updates.Directory, updates.Inbox, updates.RequestFile)); !errors.Is(err, os.ErrNotExist) {
		return "maintenance_pending"
	}
	status, err := updates.ReadStatus(updates.Directory)
	if err != nil && !errors.Is(err, os.ErrNotExist) || status.State == updates.Recovery {
		return "recovery_required"
	}
	if err == nil && !status.CanConvert(version) {
		return "maintenance_pending"
	}
	return ""
}

// Only the unprivileged random correlation ID crosses the persistent inbox.
// Receipt of the packet alone never authorizes stopping the daemon.
func sendConsoleOrder(ctx context.Context, clk clock.Clock, request updates.Request, packet []byte) string {
	if ctx.Err() != nil || !updates.ValidConversionID(request.ID) || len(packet) == 0 || len(packet) > 16384 || updates.EnsureRuntime(updates.Runtime) != nil {
		return "storage_unavailable"
	}
	socket := filepath.Join(updates.Runtime, request.ID+".sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return "storage_unavailable"
	}
	defer listener.Close()
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	end := clk.Now().Add(35 * time.Second)
	if listener.SetDeadline(end) != nil || updates.Queue(filepath.Join(updates.Directory, updates.Inbox), "", request) != nil {
		return "maintenance_pending"
	}
	conn, err := listener.AcceptUnix()
	if err != nil {
		return "storage_unavailable"
	}
	defer conn.Close()
	cancel := context.AfterFunc(ctx, func() { conn.Close() })
	defer cancel()
	raw, err := conn.SyscallConn()
	root := false
	if err != nil || raw.Control(func(fd uintptr) {
		u, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		root = e == nil && u.Uid == 0
	}) != nil || !root || conn.SetDeadline(end) != nil {
		return "storage_unavailable"
	}
	var message [4]byte
	binary.BigEndian.PutUint32(message[:], uint32(len(packet)))
	if _, err = conn.Write(message[:]); err != nil {
		return "busy"
	}
	if _, err = conn.Write(packet); err != nil {
		return "busy"
	}
	if _, err = io.ReadFull(conn, message[:1]); err != nil || message[0] != 'Y' || ctx.Err() != nil {
		return "storage_unavailable"
	}
	if _, err = conn.Write([]byte{'G'}); err != nil {
		return "unknown"
	}
	return "accepted"
}
