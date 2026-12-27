package agent

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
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
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
	"golang.org/x/sys/unix"
)

// linuxMySQLSockets returns the sockets of the packages of Debian, Ubuntu, RHEL
// and its rebuilds, and SUSE. A socket that the configuration names comes first.
func linuxMySQLSockets() []string {
	return []string{"/run/mysqld/mysqld.sock", "/var/lib/mysql/mysql.sock", "/run/mysql/mysql.sock"}
}

// linuxMySQLBudget bounds one test or activation. The unit that runs it stops
// after 30 seconds.
const linuxMySQLBudget = 25 * time.Second

// errLinuxNotSeen says that the agent could not ask a database which
// certificate it presents, so it does not know what the place selects.
var errLinuxNotSeen = errors.New("linux_certificate_not_seen")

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
func (m linuxMySQL) dialer(name string) func(context.Context) (net.Conn, error) {
	var found string
	return func(ctx context.Context) (net.Conn, error) {
		units, err := linuxServiceUnits(ctx, m.show)
		if err != nil {
			return nil, errors.New("systemd did not list its services")
		}
		i := slices.IndexFunc(units, func(u linuxservices.Unit) bool { return u.Name == name })
		if i < 0 || !units[i].Running || units[i].PID <= 0 {
			return nil, fmt.Errorf("%s is not running. Start it, then try again", name)
		}
		main := units[i].PID
		candidates := []string{found}
		if found == "" {
			if candidates, err = m.sockets(ctx, units); err != nil {
				return nil, err
			}
		}
		var d net.Dialer
		for _, socket := range candidates {
			conn, err := d.DialContext(ctx, "unix", filepath.Join(m.root, socket))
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
		return nil, fmt.Errorf("no socket of %s answered. The agent tried %s. If the server uses another one, set socket in the [mysqld] group", name, strings.Join(candidates, ", "))
	}
}

// sockets lists the socket that the configuration names, then the defaults. The
// services of the agent have a /tmp of their own, so a socket there is refused
// with a clear answer instead of a search that cannot find it.
func (m linuxMySQL) sockets(ctx context.Context, units []linuxservices.Unit) ([]string, error) {
	reader := &linuxservices.Reader{Root: m.root, Open: linuxOpenService(m.root)}
	named := linuxservices.Inspect(ctx, reader, linuxservices.Lookup("mysql"), units).Socket
	if linuxWithin(named, "/tmp") || linuxWithin(named, "/var/tmp") {
		return nil, fmt.Errorf("the socket %s is in a directory for temporary files, which the agent cannot reach. Set socket in the [mysqld] group to a path in /run and restart the server at a time you choose", named)
	}
	out := linuxMySQLSockets()
	if named != "" {
		out = append([]string{named}, slices.DeleteFunc(out, func(socket string) bool { return socket == named })...)
	}
	return out, nil
}

// account is the check of "allow --service mysql": the account the
// administrator chose signs in over TLS, or the error says what is missing.
func (m linuxMySQL) account(ctx context.Context, name, user string) error {
	ctx, cancel := clock.WithTimeout(ctx, linuxMySQLBudget)
	defer cancel()
	if err := mysqlwire.Account(ctx, m.dialer(name), user); err != nil {
		return fmt.Errorf("the agent cannot load certificate files into %s: %w", name, err)
	}
	return nil
}

// presents reports whether the server presents this certificate now. An error
// means that it could not be seen.
func (m linuxMySQL) presents(ctx context.Context, name, user string, leaf *x509.Certificate) (bool, error) {
	ctx, cancel := clock.WithTimeout(ctx, linuxMySQLBudget)
	defer cancel()
	i, err := mysqlwire.Look(ctx, mysqlwire.Target{User: user, Dial: m.dialer(name)}, 0, leaf)
	if err != nil {
		return false, errLinuxNotSeen
	}
	return i == 0, nil
}

// leaf is the certificate that the files of this transaction hold after it,
// from its own record. A file on the disk can change at any time and never
// says what a delivery has to prove. The certificate is nil if there is none.
func (t linuxTransaction) leaf() (*x509.Certificate, linuxbinding.Selection, error) {
	var b workerchan.Binding
	if json.Unmarshal([]byte(t.Binding), &b) != nil {
		return nil, linuxbinding.Selection{}, errLinuxUnknown
	}
	selected, err := linuxbinding.Parse(b.Kind, b.Params)
	if err != nil {
		return nil, selected, errLinuxUnknown
	}
	leaf, err := linuxCertificateAt(selected.Files, func(path string) (linuxSnapshot, error) {
		i := slices.IndexFunc(t.Changes, func(c linuxChange) bool { return c.Path == path })
		if i < 0 {
			return linuxSnapshot{}, errLinuxUnknown
		}
		file := t.Changes[i].After
		file.Data = bytes.Clone(file.Data) // the reader clears what it got
		return file, nil
	}, vault.Secret{})
	return leaf, selected, err
}

// placed reports whether every file is still what this transaction wrote.
func (s linuxFiles) placed(tx linuxTransaction) bool {
	return !slices.ContainsFunc(tx.Changes, func(c linuxChange) bool {
		got, err := s.snapshot(c.Path)
		clear(got.Data)
		return err != nil || !got.matches(c.After)
	})
}

// linuxSent is the record that the root service is about to send the statement.
// While the server still has this connection, the statement can still take effect.
type linuxSent struct {
	Binding    string `json:"binding_sha256"`
	From       string `json:"from"`
	To         string `json:"to"`
	Connection uint64 `json:"connection"`
}

func (s linuxFiles) sent() string { return filepath.Join(s.state, "database-sent.json") }

// step is the configuration test or the activation of the delivery that waits
// for it. It runs in the root service of the agent. The text goes to the
// journal; it is our own and holds nothing that the server said.
func (m linuxMySQL) step(ctx context.Context, files linuxFiles, name string, unit linuxUnit, activate bool, out io.Writer) error {
	run, failure, done, failed := mysqlwire.Check, "Configuration test failed", "Configuration test passed.", errLinuxConfigTest
	if activate {
		run, failure, done, failed = mysqlwire.Load, "Activation failed", "Activation finished. The server presents the certificate of this delivery.", errLinuxActivation
	}
	refuse := func(code int, text string) error {
		_, _ = fmt.Fprintf(out, "%s\n%s (exit %d).\n", text, failure, code)
		return failed
	}
	tx, err := linuxReadTransaction(files.pending())
	defer tx.zero()
	if err != nil || tx.Unit != name || tx.Phase != map[bool]string{false: "writing", true: "activating"}[activate] {
		_, _ = fmt.Fprintln(out, "No delivery to this unit waits for this step.")
		return errLinuxUnit
	}
	leaf, selected, err := tx.leaf()
	if err != nil || leaf == nil {
		return refuse(mysqlwire.CodeFiles, "The record of this delivery holds no certificate for the server.")
	}
	const changed = "Another program changed the files of this delivery while it ran."
	if !files.placed(tx) {
		return refuse(mysqlwire.CodeFiles, changed)
	}
	target := mysqlwire.Target{User: unit.Account, Want: leaf, Dial: m.dialer(name), Real: m.real, Sending: func(connection uint64) error {
		return linuxWriteJSON(files.sent(), linuxSent{linuxDigest([]byte(tx.Binding)), tx.From, tx.To, connection})
	}}
	for _, f := range selected.Files {
		target.Files = append(target.Files, f.Path)
		switch f.Role {
		case "certificate", "fullchain":
			target.Cert = f.Path
		case "key":
			target.Key = f.Path
		case "combined":
			target.Cert, target.Key = f.Path, f.Path
		}
	}
	ctx, cancel := clock.WithTimeout(ctx, linuxMySQLBudget)
	defer cancel()
	if err := run(ctx, target); err != nil {
		return refuse(mysqlwire.CodeOf(err), err.Error())
	}
	if !files.placed(tx) {
		return refuse(mysqlwire.CodeFiles, changed)
	}
	_, _ = fmt.Fprintln(out, done)
	return nil
}

// real follows the links in a path that the server names.
func (m linuxMySQL) real(name string) string {
	real, err := filepath.EvalSymlinks(filepath.Join(m.root, name))
	if err != nil {
		return name
	}
	if rel, err := filepath.Rel(m.root, real); err == nil {
		return filepath.Join("/", rel)
	}
	return name
}

// settleDatabase decides how an activation ended that did not report success.
// The statement can have run without an answer, so it looks at the server
// first and never sends another one:
//   - the server presents the new certificate: the delivery is done;
//   - it still presents what it did before: nothing was loaded, so the
//     previous files come back and match it again;
//   - anything else, a statement that has not ended, or no answer: the outcome
//     is unknown. The files stay, further writes wait and the next poll looks again.
func (s linuxFiles) settleDatabase(ctx context.Context, tx linuxTransaction, unit linuxUnit) error {
	// The lease can end meanwhile. What the server did still counts.
	ctx, cancel := clock.WithTimeout(context.WithoutCancel(ctx), linuxMySQLBudget)
	defer cancel()
	after, _, err := tx.leaf()
	if err != nil || after == nil || s.show == nil || !s.rootStepEnded(ctx, tx.Unit) {
		return errLinuxUnknown
	}
	certs := []*x509.Certificate{after}
	if !tx.Mixed {
		if before, _, err := tx.reverse().leaf(); err != nil {
			return errLinuxUnknown
		} else if before != nil {
			certs = append(certs, before)
		}
	}
	var sent linuxSent
	if err := linuxLoadJSON(s.sent(), &sent); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errLinuxUnknown
	}
	if sent.Binding != linuxDigest([]byte(tx.Binding)) || sent.From != tx.From || sent.To != tx.To {
		sent = linuxSent{} // of an earlier delivery: this one sent nothing
	}
	presented, err := mysqlwire.Look(ctx, mysqlwire.Target{User: unit.Account, Dial: s.reach().dialer(tx.Unit)}, sent.Connection, certs...)
	switch {
	case err != nil:
		return errLinuxUnknown
	case presented == 0:
		if !s.placed(tx) {
			return errLinuxUnknown
		}
		tx.Phase = "applied"
		if linuxWriteJSON(s.pending(), tx) != nil || s.commit(tx) != nil {
			return errLinuxUnknown
		}
		return nil
	case presented < 0 && len(certs) == 2:
		return errLinuxUnknown // neither the previous nor the new one
	}
	if s.restoreFiles(tx) != nil || linuxWriteJSON(s.refusal(tx.Binding), linuxRefusal{tx.To}) != nil || linuxRemove(s.pending()) != nil {
		return errLinuxUnknown
	}
	return errLinuxActivation
}

// rootStepEnded reports that the root service neither runs nor waits to start,
// so it cannot send the statement any more.
func (s linuxFiles) rootStepEnded(ctx context.Context, name string) bool {
	raw, err := s.show(ctx, []string{linuxSystemctl, "--no-ask-password", "show", "--property=ActiveState,Job", "--", linuxConfigTestPrefix + linuxActivationInstance(name) + ".service"})
	if err != nil {
		return false
	}
	values := map[string]string{}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if field, value, ok := strings.Cut(line, "="); ok {
			values[field] = strings.TrimSpace(value)
		}
	}
	return (values["ActiveState"] == "inactive" || values["ActiveState"] == "failed") && (values["Job"] == "" || values["Job"] == "0")
}

// reach is the way to the databases of this computer, or that of a test.
func (s linuxFiles) reach() linuxMySQL {
	if s.mysql.show != nil {
		return s.mysql
	}
	return linuxSystemMySQL()
}

// settled is reconcile for a delivery that can still be decided by a look at
// the server. An activation that failed is settled too: the refusal is stored.
func (s linuxFiles) settled(ctx context.Context) error {
	err := s.reconcile()
	if !errors.Is(err, errLinuxUnknown) {
		return err
	}
	tx, failed := linuxReadTransaction(s.pending())
	defer tx.zero()
	if unit := s.units[tx.Unit]; failed == nil && tx.Phase == "activating" && unit.mysql(tx.Unit) {
		if err = s.settleDatabase(ctx, tx, unit); errors.Is(err, errLinuxActivation) {
			return nil
		}
	}
	return err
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

// databaseAccounts names the account of every permission that signs in to a
// server. It is not a secret.
func (c linuxConfig) databaseAccounts() map[string]string {
	out := map[string]string{}
	for name, unit := range c.Units {
		if unit.Account != "" {
			out[name] = unit.Account
		}
	}
	return out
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
