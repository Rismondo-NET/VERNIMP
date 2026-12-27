package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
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

// linuxMySQLSockets returns the sockets of the packages of Debian, Ubuntu, RHEL
// and its rebuilds, and SUSE. A socket that the configuration names comes first.
func linuxMySQLSockets() []string {
	return []string{"/run/mysqld/mysqld.sock", "/var/lib/mysql/mysql.sock", "/run/mysql/mysql.sock"}
}

// linuxMySQLBudget bounds one observation or reload.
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
	dial := m.dialer(name)
	if err := mysqlwire.Account(ctx, dial, user); err != nil {
		return fmt.Errorf("the agent cannot load certificate files into %s: %w", name, err)
	}
	return nil
}

// linuxDatabaseTarget names the files of a delivery and their roles.
func linuxDatabaseTarget(selected linuxbinding.Selection) (t mysqlwire.Target) {
	for _, f := range selected.Files {
		t.Files = append(t.Files, f.Path)
		switch f.Role {
		case "certificate", "fullchain":
			t.Cert = f.Path
		case "key":
			t.Key = f.Path
		case "combined":
			t.Cert, t.Key = f.Path, f.Path
		}
	}
	return t
}

// The phases on disk are intentionally unknown to older agents. In particular
// they must never treat an unfinished database delivery as generic "writing".
const (
	linuxDatabasePending  = "database-pending"
	linuxDatabaseRejected = "database-rejected"
)

var errDatabasePending = errors.New("linux_database_unconfirmed")
var errDatabaseAttention = errors.New("linux_database_needs_attention")

func (s linuxFiles) target(selected linuxbinding.Selection) mysqlwire.Target {
	m := s.reach()
	t := linuxDatabaseTarget(selected)
	t.Dial, t.Real, t.User = m.dialer(selected.Unit), m.real, s.units[selected.Unit].Account
	return t
}

// The delivery loop is serial. A long outage should leave one explanation
// per change of cause, plus a final one when automatic retries end.
func linuxDatabaseLogger(write func(string)) func(string) {
	var last string
	return func(message string) {
		if message != "" && message != last {
			write(message)
		}
		last = message
	}
}

func (s linuxFiles) databaseFailure(unit string, err error, exhausted bool) {
	if s.log == nil {
		return
	}
	var cause *mysqlwire.Refusal
	if !errors.As(err, &cause) {
		return // Only the protocol's own sanitized explanations are local log data.
	}
	message := fmt.Sprintf("%s (code %d). %s", unit, cause.Code, cause)
	if exhausted {
		message += " Automatic retries ended."
	}
	s.log(message)
}

// databaseLive checks the running paths as well as the leaf, even for
// read-back and receipt replay. A different leaf selects nothing.
func (s linuxFiles) databaseLive(ctx context.Context, selected linuxbinding.Selection, leaf *x509.Certificate) (bool, error) {
	ctx, cancel := clock.WithTimeout(ctx, linuxMySQLBudget)
	defer cancel()
	live, uses, err := mysqlwire.Look(ctx, s.target(selected), leaf)
	return uses && live.Equal(leaf), err
}

func (s linuxFiles) databaseSelection(ctx context.Context, selected linuxbinding.Selection, leaf *x509.Certificate) (bool, error) {
	live, err := s.databaseLive(ctx, selected, leaf)
	if err != nil {
		s.databaseFailure(selected.Unit, err, false)
		return false, errLinuxNotSeen
	}
	if s.log != nil {
		s.log("")
	}
	return live, nil
}

// databasePair checks the exact bytes that will be written or restored. The
// certificate and key can be in one combined file.
func databasePair(t mysqlwire.Target, cert, key linuxSnapshot, fp string) *x509.Certificate {
	if t.Cert == "" || t.Key == "" || fp == "" {
		return nil
	}
	pair, err := tls.X509KeyPair(cert.Data, key.Data)
	if err != nil {
		return nil
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || linuxFingerprint(leaf) != fp {
		return nil
	}
	return leaf
}

func (s linuxFiles) pair(selected linuxbinding.Selection, leaf *x509.Certificate) bool {
	t := linuxDatabaseTarget(selected)
	cert, err := s.snapshot(t.Cert)
	defer clear(cert.Data)
	if err != nil {
		return false
	}
	key, err := s.snapshot(t.Key)
	defer clear(key.Data)
	return err == nil && databasePair(t, cert, key, linuxFingerprint(leaf)) != nil
}

func (tx linuxTransaction) databaseLeaf(t mysqlwire.Target) *x509.Certificate {
	var cert, key linuxChange
	for _, c := range tx.Changes {
		if c.Path == t.Cert {
			cert = c
		}
		if c.Path == t.Key {
			key = c
		}
	}
	if databasePair(t, cert.Before, key.Before, tx.From) == nil {
		return nil
	}
	return databasePair(t, cert.After, key.After, tx.To)
}

func (t linuxTransaction) again() linuxTransaction {
	t.From, t.Again = t.To, true
	t.Changes = slices.Clone(t.Changes)
	for i := range t.Changes {
		t.Changes[i].Before = t.Changes[i].After
	}
	return t
}

// startDatabase follows the normal scope and owner checks in apply. The
// agent already signs in on this socket. Sending the fixed statement here
// keeps its answer with its caller, even if systemd stops the agent.
func (s linuxFiles) startDatabase(ctx context.Context, tx linuxTransaction) error {
	tx.Phase, tx.Attempts, tx.Next, tx.Sent = linuxDatabasePending, 0, 0, false
	return s.database(ctx, tx, true)
}

func (s linuxFiles) pollFiles(ctx context.Context) error {
	tx, err := linuxReadTransaction(s.pending())
	defer tx.zero()
	if err == nil {
		switch tx.Phase {
		case linuxDatabasePending, linuxDatabaseRejected:
			return s.database(ctx, tx, false)
		}
	}
	return s.reconcile()
}

func (s linuxFiles) database(ctx context.Context, tx linuxTransaction, first bool) error {
	d := linuxDelivery{files: s, units: s.units}
	selected, ok := d.recordSelection(tx)
	unit := s.units[tx.Unit]
	if !ok || !unit.mysql(tx.Unit) {
		return errDatabaseAttention
	}
	target := s.target(selected)
	target.Want = tx.databaseLeaf(target)
	if target.Want == nil {
		return errLinuxNotSeen
	}
	// A restart can pick up these files before the agent sends anything.
	// Check the proposed metadata, including a reverse delivery's saved
	// owners and modes, before publishing intent or completing a partial pair.
	// After a rejection the pair to keep is known only from the live server.
	if tx.Phase != linuxDatabaseRejected && !s.databaseReadable(tx, target) {
		if first {
			return errLinuxOwnership
		}
		return errDatabaseAttention
	}
	if first {
		if err := linuxWriteJSON(s.pending(), tx); err != nil {
			return errLinuxUnknown
		}
	}
	if tx.Phase == linuxDatabaseRejected {
		return s.rejectedDatabase(ctx, tx, selected, target.Want)
	}
	if tx.Attempts == 0 {
		// After a crash between renames complete only our own partial write.
		// Once a reload is possible, never rewrite a changed file on a poll.
		for _, c := range tx.Changes {
			if s.change(c, !first) != nil {
				return errDatabaseAttention
			}
		}
	}
	if d.matches(tx) != nil {
		return errDatabaseAttention
	}
	var observation error
	if !first {
		live, err := s.databaseLive(ctx, selected, target.Want)
		observation = err
		if d.matches(tx) != nil {
			return errDatabaseAttention
		}
		if live {
			return s.confirmDatabase(tx)
		}
	}

	// Record intent before the send, including the wait across restarts.
	// A repeated reload just rereads the same checked files for new TLS
	// connections. It neither issues a certificate nor restarts the server.
	if err := s.databaseAttempt(&tx, observation); err != nil {
		return err
	}
	repeat := tx.Sent
	target.BeforeReload = func() error {
		if d.matches(tx) != nil {
			return errDatabaseAttention
		}
		if !repeat {
			tx.Sent = true
			if linuxWriteJSON(s.pending(), tx) != nil {
				return errDatabasePending
			}
		}
		return nil
	}
	loadCtx, cancel := clock.WithTimeout(ctx, linuxMySQLBudget)
	err := mysqlwire.Load(loadCtx, target)
	cancel()
	if err != nil {
		if errors.Is(err, errDatabaseAttention) || errors.Is(err, errDatabasePending) {
			return err
		}
		s.databaseFailure(tx.Unit, err, tx.Attempts >= longRetries)
		// A rejection of a repeat says nothing about an earlier unanswered
		// reload. It might still load the pair, so keep going forward.
		if !repeat && mysqlwire.CodeOf(err) == mysqlwire.CodeReload {
			tx.Phase = linuxDatabaseRejected
			if linuxWriteJSON(s.pending(), tx) != nil {
				return errDatabasePending
			}
			return s.rejectedDatabase(ctx, tx, selected, target.Want)
		}
		return tx.unconfirmed()
	}
	if d.matches(tx) != nil {
		return errDatabaseAttention
	}
	return s.confirmDatabase(tx)
}

// databaseReadable says whether the approved reader can open the pair that tx
// leaves on disk, and names the file if not.
func (s linuxFiles) databaseReadable(tx linuxTransaction, target mysqlwire.Target) bool {
	unit := s.units[tx.Unit]
	for _, c := range tx.Changes {
		if (c.Path == target.Cert || c.Path == target.Key) && !unit.canRead(c.After) {
			if s.log != nil {
				s.log(fmt.Sprintf("%s cannot read %q with the proposed owner and mode. Check UID %d and GID %d.", tx.Unit, c.Path, unit.UID, unit.GID))
			}
			return false
		}
	}
	return true
}

// A failed observation uses the same durable wait and limit as a reload.
// Polls can still prove the result during the wait and after the limit.
func (s linuxFiles) databaseAttempt(tx *linuxTransaction, observation error) error {
	if tx.Attempts < longRetries && s.clock.Now().UnixNano() >= tx.Next {
		tx.Attempts++
		tx.Next = s.clock.Now().Add(retryDelay(tx.Attempts, 0)).UnixNano()
		if linuxWriteJSON(s.pending(), tx) != nil {
			return errDatabasePending
		}
		if observation == nil {
			return nil
		}
	}
	s.databaseFailure(tx.Unit, observation, tx.Attempts >= longRetries)
	return tx.unconfirmed()
}

func (tx linuxTransaction) unconfirmed() error {
	if tx.Attempts >= longRetries {
		return errDatabaseAttention
	}
	return errDatabasePending
}

// Only an observation after the last write, followed by a disk check, can
// close a rejection. A restart can pick up the new pair while we restore
// the old one. We can then put the new pair back, but never switch again
// in this poll. After the last attempt one poll writes at most once. No path
// here sends another statement.
func (s linuxFiles) rejectedDatabase(ctx context.Context, tx linuxTransaction, selected linuxbinding.Selection, leaf *x509.Certificate) error {
	d := linuxDelivery{files: s, units: s.units}
	old := tx.reverse()
	var written *linuxTransaction
	for {
		live, err := s.databaseLive(ctx, selected, leaf)
		if written != nil && d.matches(*written) != nil {
			return errDatabaseAttention
		}
		if err != nil {
			// Complete only an interrupted pair that could prevent startup.
			if written == nil && d.matches(tx) != nil && d.matches(old) != nil && s.restoreFiles(tx) != nil {
				return errDatabaseAttention
			}
			return s.databaseAttempt(&tx, err)
		}
		want, undo := &old, &tx
		if live {
			want, undo = &tx, &old
		}
		done := written == want || written == nil && d.matches(*want) == nil
		// The former pair can stay as it was. Nothing else is written or
		// confirmed that the server could not read at its next start.
		if (live || !done) && !s.databaseReadable(*want, s.target(selected)) {
			return errDatabaseAttention
		}
		if done {
			if live {
				return s.confirmDatabase(tx)
			}
			if linuxWriteJSON(s.refusal(tx.Binding), linuxRefusal{tx.To}) != nil || linuxRemove(s.pending()) != nil {
				return errDatabaseAttention
			}
			return errLinuxActivation
		}
		if written == &tx || written != nil && tx.Attempts >= longRetries {
			return s.databaseAttempt(&tx, &mysqlwire.Refusal{Code: mysqlwire.CodePresented,
				Text: "The server changed its certificate while the agent checked the files. Check what else reloads or restarts it."})
		}
		if s.restoreFiles(*undo) != nil {
			return errDatabaseAttention
		}
		written = want
	}
}

func (s linuxFiles) confirmDatabase(tx linuxTransaction) error {
	// Receipt replacement can itself be interrupted. From here on even
	// a rejection must never undo a delivery we have already observed.
	if tx.Phase == linuxDatabaseRejected || !tx.Sent {
		tx.Phase, tx.Attempts, tx.Sent = linuxDatabasePending, max(tx.Attempts, 1), true
		if linuxWriteJSON(s.pending(), tx) != nil {
			return errDatabasePending
		}
	}
	if tx.Again {
		if s.reported(tx.Binding) != nil || linuxRemove(s.pending()) != nil {
			return errDatabasePending
		}
		return nil
	}
	tx.Phase, tx.Attempts, tx.Next, tx.Sent = "applied", 0, 0, false
	if s.commit(tx) != nil {
		return errDatabasePending
	}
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

// reach is the way to the databases of this computer, or that of a test.
func (s linuxFiles) reach() linuxMySQL {
	if s.mysql.show != nil {
		return s.mysql
	}
	return linuxSystemMySQL()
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

// linuxProcessStat returns the fields of /proc/PID/stat after the name, which
// can contain spaces. The first one is the state.
func linuxProcessStat(pid int) []string {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	end := strings.LastIndexByte(string(raw), ')')
	if err != nil || end < 0 {
		return nil
	}
	return strings.Fields(string(raw[end+1:]))
}

// linuxParentPID reads the parent of a process, or 0. mysqld_safe starts the
// server as its child.
func linuxParentPID(pid int) int {
	fields := linuxProcessStat(pid)
	if len(fields) < 2 {
		return 0
	}
	parent, _ := strconv.Atoi(fields[1])
	return parent
}
