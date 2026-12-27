package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/linuxservices"
	"github.com/Rismondo-NET/VERNIMP/internal/mysqlwire"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
	"golang.org/x/sys/unix"
)

// linuxMySQLSockets returns the sockets of the packages of Debian, Ubuntu, RHEL and
// its rebuilds, SUSE and the upstream projects. A socket that the configuration
// names comes first.
func linuxMySQLSockets() []string {
	return []string{"/run/mysqld/mysqld.sock", "/var/run/mysqld/mysqld.sock", "/var/lib/mysql/mysql.sock", "/tmp/mysql.sock"}
}

// linuxMySQLBudget bounds one test or activation. The unit that runs it stops
// after 30 seconds.
const linuxMySQLBudget = 25 * time.Second

// mysql reports a grant whose files the agent loads itself through the socket
// of MySQL or MariaDB.
func (u linuxUnit) mysql(name string) bool {
	if u.Service == "" || u.Profile != linuxbinding.Unchecked || u.Action != "reload" || !slices.Contains(mysqlwire.Accounts(), u.Account) ||
		u.HAProxyConfig != "" || u.Container != nil {
		return false
	}
	row := linuxservices.Lookup(u.Service)
	return row != nil && row.Delivery != nil && row.Delivery.Local == linuxservices.LocalMySQL && row.Matches(name) && row.Refusal(name) == ""
}

// linuxMySQL reaches the server of one unit. The fields are seams for tests.
type linuxMySQL struct {
	root   string // "/" on a host
	show   func(context.Context, []string) ([]byte, error)
	peer   func(net.Conn) (int, error)
	parent func(pid int) int
}

// linuxSystemMySQL reaches the servers of this computer.
func linuxSystemMySQL() linuxMySQL {
	return linuxMySQL{root: "/", show: linuxUnitShow, peer: linuxPeerPID, parent: linuxParentPID}
}

// dialer connects to the socket of the unit's own process. A socket of another
// server, of a container or of another instance is never used: the peer of the
// connection must be the main process of the unit or one of its children.
func (m linuxMySQL) dialer(name string, paths []string) func(context.Context) (net.Conn, error) {
	var found string
	return func(ctx context.Context) (net.Conn, error) {
		units, err := linuxServiceUnits(ctx, m.show)
		if err != nil {
			return nil, errors.New("systemd did not list its services")
		}
		i := slices.IndexFunc(units, func(u linuxservices.Unit) bool { return u.Name == name })
		if i < 0 || !units[i].Running || units[i].PID <= 0 {
			return nil, fmt.Errorf("%s is not running. Start it, then retry the delivery", name)
		}
		main := units[i].PID
		candidates := []string{found}
		if found == "" {
			candidates = m.sockets(ctx, units, paths)
		}
		var d net.Dialer
		for _, socket := range candidates {
			conn, err := d.DialContext(ctx, "unix", m.place(main, socket))
			if err != nil {
				continue
			}
			pid, err := m.peer(conn)
			if err == nil && (pid == main || m.parent(pid) == main) {
				found = socket
				return conn, nil
			}
			_ = conn.Close()
		}
		return nil, fmt.Errorf("no socket of %s answered. The agent tried %s. Set socket in the [mysqld] group if the server uses another one", name, strings.Join(candidates, ", "))
	}
}

// place is where this process reaches a socket of the server. The root service
// of the agent has its own /tmp and /var/tmp (PrivateTmp), and a database unit
// can have one too, so there the path goes through the root of the server.
func (m linuxMySQL) place(pid int, socket string) string {
	if linuxWithin(socket, "/tmp") || linuxWithin(socket, "/var/tmp") {
		return filepath.Join(m.root, "proc", strconv.Itoa(pid), "root", socket)
	}
	return filepath.Join(m.root, socket)
}

// sockets lists the socket that the configuration names for the delivered
// certificate, or for any certificate before a delivery, then the defaults.
func (m linuxMySQL) sockets(ctx context.Context, units []linuxservices.Unit, paths []string) []string {
	var out []string
	row := linuxservices.Lookup("mysql")
	reader := &linuxservices.Reader{Root: m.root, Open: linuxOpenService(m.root)}
	for _, u := range linuxservices.Inspect(ctx, reader, row, units).Uses {
		if u.Socket != "" && (paths == nil || slices.Contains(paths, u.Cert)) && !slices.Contains(out, u.Socket) {
			out = append(out, u.Socket)
		}
	}
	for _, socket := range linuxMySQLSockets() {
		if !slices.Contains(out, socket) {
			out = append(out, socket)
		}
	}
	return out
}

// account is the check of "allow --service mysql": it names the account that
// signs in through the socket, or says what is missing.
func (m linuxMySQL) account(ctx context.Context, name string) (string, error) {
	ctx, cancel := clock.WithTimeout(ctx, linuxMySQLBudget)
	defer cancel()
	user, err := mysqlwire.Account(ctx, m.dialer(name, nil))
	if err != nil {
		return "", fmt.Errorf("the agent cannot load certificate files into %s: %w", name, err)
	}
	return user, nil
}

// step is the configuration test or the activation of one delivery. It runs in
// the root service of the agent, which may reach the socket. The text goes to
// the journal; it holds no password, because none is used.
func (m linuxMySQL) step(ctx context.Context, name, account string, paths []string, activate bool, out io.Writer) error {
	target := mysqlwire.Target{User: account, Paths: paths, Dial: m.dialer(name, paths),
		Read: func(file string) ([]byte, error) { return linuxReadLimited(filepath.Join(m.root, file), 1<<20) }}
	ctx, cancel := clock.WithTimeout(ctx, linuxMySQLBudget)
	defer cancel()
	run, failure, done, failed := mysqlwire.Check, "Configuration test failed", "Configuration test passed.", errLinuxConfigTest
	if activate {
		run, failure, done, failed = mysqlwire.Load, "Activation failed", "Activation finished. The server presents the certificate in its file.", errLinuxActivation
	}
	if err := run(ctx, target); err != nil {
		_, _ = fmt.Fprintln(out, err.Error())
		_, _ = fmt.Fprintf(out, "%s (exit %d).\n", failure, mysqlwire.CodeOf(err))
		return failed
	}
	_, _ = fmt.Fprintln(out, done)
	return nil
}

// delivery finds the files of the delivery that is in progress for the unit.
// Only they may be what the server uses.
func (m linuxMySQL) delivery(ctx context.Context, state, name string, unit linuxUnit, activate bool, out io.Writer) error {
	tx, err := linuxReadTransaction(filepath.Join(state, "files-pending.json"))
	if err != nil || tx.Unit != name {
		_, _ = fmt.Fprintln(out, "No delivery to this unit is in progress.")
		return errLinuxUnit
	}
	var paths []string
	for _, c := range tx.Changes {
		paths = append(paths, c.Path)
	}
	tx.zero()
	return m.step(ctx, name, unit.Account, paths, activate, out)
}

// mysqlStep finds the grant whose test or activation has this instance name.
func (c linuxConfig) mysqlStep(instance string) (name string, unit linuxUnit, activate, ok bool) {
	for name, unit := range c.Units {
		if unit.mysql(name) && (linuxConfigTestInstance(name) == instance || linuxActivationInstance(name) == instance) {
			return name, unit, linuxActivationInstance(name) == instance, true
		}
	}
	return "", linuxUnit{}, false, false
}

func linuxPeerPID(conn net.Conn) (int, error) {
	u, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a local socket")
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) { cred, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return 0, err
	}
	if peerErr != nil {
		return 0, peerErr
	}
	return int(cred.Pid), nil
}

// linuxParentPID reads the parent of a process, or 0. mysqld_safe starts the
// server as its child.
func linuxParentPID(pid int) int {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0
	}
	// The name in brackets can contain spaces; the fields after it cannot.
	end := strings.LastIndexByte(string(raw), ')')
	if end < 0 {
		return 0
	}
	fields := strings.Fields(string(raw[end+1:]))
	if len(fields) < 2 {
		return 0
	}
	parent, _ := strconv.Atoi(fields[1])
	return parent
}
