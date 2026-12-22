package installer

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"net"
	"path"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"golang.org/x/sys/unix"
)

var _ tenantConsoleHost = linuxHost{}

var errTenantPeer = errors.New("the conversion request channel could not be verified")

func (h linuxHost) launchTenantConsole(ctx context.Context, id string) error {
	args := tenantConsoleLaunchArgs(id)
	if args == nil {
		return errTenantLayout
	}
	_, err := nativeCommand(ctx, "/usr/bin/systemd-run", args...)
	return err
}

// serviceMainPID is the main process of the running combined service.
func serviceMainPID(ctx context.Context) (int, error) {
	raw, err := nativeCommand(ctx, "/usr/bin/systemctl", "show", "--property=MainPID", "--value", "--", "vernimpd.service")
	if err != nil {
		return 0, errTenantPeer
	}
	pid, err := strconv.Atoi(raw)
	if err != nil || pid <= 1 {
		return 0, errTenantPeer
	}
	return pid, nil
}

// retainDeclined renames within tenantBackupRoot, which only root writes,
// and never replaces an existing entry.
func (h linuxHost) retainDeclined(from, to string) error {
	if path.Dir(from) != tenantBackupRoot || path.Dir(to) != tenantBackupRoot {
		return errTenantLayout
	}
	return h.renameNoReplace(from, to)
}

func (h linuxHost) consoleOrder(ctx context.Context, id string, service owner, ready func([]byte) error) error {
	if !consoleID(id) {
		return errTenantLayout
	}
	name := updates.Runtime + "/" + id + ".sock"
	if st, err := h.inspect(name); err != nil || st.mode&fs.ModeSocket == 0 || st.owner.uid != service.uid {
		return errTenantPeer
	}
	pid, err := serviceMainPID(ctx)
	if err != nil {
		return err
	}
	dial, cancel := clock.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var d net.Dialer
	raw, err := d.DialContext(dial, "unix", name)
	if err != nil {
		return errTenantPeer
	}
	conn, ok := raw.(*net.UnixConn)
	if !ok {
		_ = raw.Close()
		return errTenantPeer
	}
	defer conn.Close()
	// The peer is proven before anything is sent or acted on: the service
	// account, and the main process of the running combined service.
	sc, err := conn.SyscallConn()
	if err != nil {
		return errTenantPeer
	}
	var cred *unix.Ucred
	var credErr error
	if err := sc.Control(func(fd uintptr) { cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil || credErr != nil || cred == nil {
		return errTenantPeer
	}
	if int(cred.Uid) != service.uid || int(cred.Pid) != pid {
		return errTenantPeer
	}
	if again, err := serviceMainPID(ctx); err != nil || again != pid {
		return errTenantPeer
	}
	if conn.SetDeadline(clock.Real().Now().Add(tenantOrderWait)) != nil {
		return errTenantPeer
	}
	var size [4]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return errTenantPeer
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > tenantOrderLimit {
		_, _ = conn.Write([]byte{'N'})
		return errTenantPeer
	}
	order := make([]byte, n)
	if _, err := io.ReadFull(conn, order); err != nil {
		clear(order)
		return errTenantPeer
	}
	if err := ready(order); err != nil {
		_, _ = conn.Write([]byte{'N'})
		return err
	}
	if conn.SetDeadline(clock.Real().Now().Add(tenantOrderWait)) != nil {
		return errTenantPeer
	}
	if _, err := conn.Write([]byte{'Y'}); err != nil {
		return errTenantPeer
	}
	var answer [1]byte
	if _, err := io.ReadFull(conn, answer[:]); err != nil || answer[0] != 'G' {
		return errTenantPeer
	}
	return nil
}

// boundedOutput keeps at most limit bytes and records whether more came.
type boundedOutput struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	n := len(p)
	if room := b.limit - b.buf.Len(); len(p) > room {
		b.overflow = true
		p = p[:max(room, 0)]
	}
	b.buf.Write(p)
	return n, nil
}

// tenantConvert passes the order on standard input until EOF. Standard error
// is discarded: it may name tenant details. Only the exit status and the
// bounded standard output decide.
func (h linuxHost) tenantConvert(ctx context.Context, id string, order []byte) (string, error) {
	args := tenantPrepareArgs(id)
	if args == nil {
		return "", errTenantLayout
	}
	run, cancel := clock.WithTimeout(ctx, tenantPrepareLimit+time.Minute)
	defer cancel()
	cmd, err := hostCommand(run, "/usr/bin/systemd-run", args...)
	if err != nil {
		return "", err
	}
	out := &boundedOutput{limit: 64}
	cmd.Stdin = bytes.NewReader(order)
	cmd.Stdout = out
	if err := cmd.Run(); err != nil || out.overflow {
		return "", errTenantUnknown
	}
	return out.buf.String(), nil
}
