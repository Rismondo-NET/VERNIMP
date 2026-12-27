package agent

import (
	"bytes"
	"context"
	"crypto/tls"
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
	// start tells one process from every other one, also after a restart of the
	// computer. It is "" if that cannot be said.
	start func(pid int) string
}

// linuxSystemMySQL reaches the servers of this computer.
func linuxSystemMySQL() linuxMySQL {
	return linuxMySQL{root: "/", show: linuxUnitShow, peer: linuxPeerPID, parent: linuxParentPID, start: linuxProcessStart}
}

// dialer connects to the socket of the unit's own process. A socket of another
// server, of a container or of another instance is never used: the peer of the
// connection must be the main process of the unit or one of its children. server
// names the process of the last connection, see start.
func (m linuxMySQL) dialer(name string) (dial func(context.Context) (net.Conn, error), server func() string) {
	var found, process string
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
				found, process = socket, m.start(pid)
				return conn, nil
			}
			_ = conn.Close()
		}
		return nil, fmt.Errorf("no socket of %s answered. The agent tried %s. If the server uses another one, set socket in the [mysqld] group", name, strings.Join(candidates, ", "))
	}, func() string { return process }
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
	dial, _ := m.dialer(name)
	if err := mysqlwire.Account(ctx, dial, user); err != nil {
		return fmt.Errorf("the agent cannot load certificate files into %s: %w", name, err)
	}
	return nil
}

// live is the certificate that the server presents now. known is the one that
// it probably is.
func (m linuxMySQL) live(ctx context.Context, name, user string, known *x509.Certificate) (*x509.Certificate, error) {
	ctx, cancel := clock.WithTimeout(ctx, linuxMySQLBudget)
	defer cancel()
	dial, _ := m.dialer(name)
	leaf, _, err := mysqlwire.Look(ctx, mysqlwire.Target{User: user, Dial: dial}, known)
	if err != nil {
		return nil, errLinuxNotSeen
	}
	return leaf, nil
}

// stopped proves that no process serves this unit: systemd says so and nothing
// answers on a socket. A server that systemd gave up on can still run.
func (s linuxFiles) stopped(ctx context.Context, name string) bool {
	m := s.reach()
	units, err := linuxServiceUnits(ctx, m.show)
	if err != nil || !s.ended(ctx, name) {
		return false
	}
	sockets, err := m.sockets(ctx, units)
	if err != nil {
		return false
	}
	return !slices.ContainsFunc(sockets, func(socket string) bool {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "unix", filepath.Join(m.root, socket))
		if err == nil {
			_ = conn.Close()
		}
		return err == nil
	})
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

// pair reports whether the files hold a certificate with its key now. Without
// that there is nothing to go back to.
func (s linuxFiles) pair(selected linuxbinding.Selection) bool {
	t := linuxDatabaseTarget(selected)
	cert, certErr := s.snapshot(t.Cert)
	defer clear(cert.Data)
	key, keyErr := s.snapshot(t.Key)
	defer clear(key.Data)
	_, err := tls.X509KeyPair(cert.Data, key.Data)
	return certErr == nil && keyErr == nil && err == nil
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

// The states of a transaction with a database. They are not those of other
// services, so an agent from before this keeps such a record and changes
// nothing, instead of restoring files behind the server or replacing a receipt.
const (
	linuxDatabaseWriting    = "database-writing"
	linuxDatabaseActivating = "database-activating"
)

func (t linuxTransaction) database() bool {
	return t.Phase == linuxDatabaseWriting || t.Phase == linuxDatabaseActivating
}

// linuxStep is what the root service did for one attempt.
type linuxStep struct {
	Attempt string `json:"attempt"`
	State   string `json:"state"`
	// While the server still has this connection of this account, a statement
	// without an answer can still take effect. It ends with the process.
	Account    string `json:"account,omitempty"`
	Connection uint64 `json:"connection,omitempty"`
	Server     string `json:"server,omitempty"`
}

const (
	linuxStepRefused  = "refused"  // it ended before it sent the statement
	linuxStepSent     = "sent"     // there may be no answer
	linuxStepAnswered = "answered" // the server accepted the statement
	linuxStepRejected = "rejected" // the server answered with an error
)

func (s linuxFiles) stepRecord() string { return filepath.Join(s.state, "database-step.json") }

// databaseStep is the root service for a database. The permission counts only
// as it is under the lock that "allow" takes for a change.
func (h linuxHost) databaseStep(ctx context.Context, instance string, out io.Writer) error {
	config, unlock, err := h.rootStep(out, "Database not changed", errLinuxUnit)
	if err != nil {
		return err
	}
	defer unlock()
	name, unit, activate, ok := config.mysqlStep(instance)
	if !ok {
		return errLinuxUnit
	}
	return linuxSystemMySQL().step(ctx, linuxFiles{scope: config.scope(), state: h.paths.state, units: config.Units}, name, unit, activate, out)
}

// step is the configuration test or the activation of the delivery that waits
// for it. It runs in the root service of the agent. The text goes to the
// journal; it is our own and holds nothing that the server said.
func (m linuxMySQL) step(ctx context.Context, files linuxFiles, name string, unit linuxUnit, activate bool, out io.Writer) error {
	run, failure, done, failed, phase := mysqlwire.Check, "Configuration test failed", "Configuration test passed.", errLinuxConfigTest, linuxDatabaseWriting
	if activate {
		run, failure, done, failed, phase = mysqlwire.Load, "Activation failed", "Activation finished. The server presents the certificate of this delivery.", errLinuxActivation, linuxDatabaseActivating
	}
	tx, err := linuxReadTransaction(files.pending())
	defer tx.zero()
	if err != nil || tx.Unit != name || tx.Phase != phase {
		_, _ = fmt.Fprintln(out, "No delivery to this unit waits for this step.")
		return errLinuxUnit
	}
	step := linuxStep{Attempt: tx.Attempt, Account: unit.Account}
	record := func(state string) error {
		step.State = state
		return linuxWriteJSON(files.stepRecord(), step)
	}
	refuse := func(code int, text string) error {
		_, _ = fmt.Fprintf(out, "%s\n%s (exit %d).\n", text, failure, code)
		switch {
		case step.State == "":
			_ = record(linuxStepRefused)
		case step.State == linuxStepSent && code == mysqlwire.CodeReload:
			_ = record(linuxStepRejected)
		case step.State == linuxStepSent && code == mysqlwire.CodePresented:
			_ = record(linuxStepAnswered)
		}
		return failed // without a record, the agent asks the server
	}
	leaf, selected, err := tx.leaf()
	if err != nil || leaf == nil {
		return refuse(mysqlwire.CodeFiles, "The record of this delivery holds no certificate for the server.")
	}
	const changed = "Another program changed the files of this delivery while it ran."
	if !files.placed(tx) {
		return refuse(mysqlwire.CodeFiles, changed)
	}
	target := linuxDatabaseTarget(selected)
	dial, server := m.dialer(name)
	target.User, target.Want, target.Dial, target.Real = unit.Account, leaf, dial, m.real
	target.Sending = func(connection uint64) error {
		step.Connection, step.Server = connection, server()
		err := record(linuxStepSent)
		if err != nil {
			step.State = "" // then nothing is sent
		}
		return err
	}
	ctx, cancel := clock.WithTimeout(ctx, linuxMySQLBudget)
	defer cancel()
	if err := run(ctx, target); err != nil {
		return refuse(mysqlwire.CodeOf(err), err.Error())
	}
	if activate {
		_ = record(linuxStepAnswered)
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

// linuxDatabaseFacts is all that decides about a pending delivery to a
// database. Certificates are fingerprints.
type linuxDatabaseFacts struct {
	Busy     bool   // the root service or its statement can still act, or that is not known
	Step     string // what the root service recorded for this attempt
	Stopped  bool   // no server runs, and a person asked for the previous files
	Live     string // what the server presents, "" if that was not seen
	Original string // what it presented before this delivery
	Intended string // what this delivery is about
	Placed   bool   // the files on the disk are those of this delivery
	Uses     bool   // the running server uses exactly these files, each in its role
}

const (
	linuxDatabaseHold = "hold" // no file changes, further deliveries wait
	linuxDatabaseDone = "done"
	linuxDatabaseBack = "back" // the files as they were before, and a failure
)

func (f linuxDatabaseFacts) outcome() string {
	switch {
	case f.Busy:
		return linuxDatabaseHold
	case f.Step == linuxStepRefused || f.Stopped:
		return linuxDatabaseBack
	case f.Live == "":
		return linuxDatabaseHold
	case f.Live == f.Intended && f.Placed && f.Uses && f.Step != linuxStepRejected:
		return linuxDatabaseDone
	case f.Live == f.Original:
		return linuxDatabaseBack
	}
	return linuxDatabaseHold
}

// linuxHold is errLinuxUnknown with its reason in words.
type linuxHold struct{ why string }

func (h linuxHold) Error() string { return errLinuxUnknown.Error() + ": " + h.why }
func (h linuxHold) Unwrap() error { return errLinuxUnknown }

// databaseFacts observes the root service, then the statement, then the server
// and last the files, so that nothing before can still change what comes after.
// why is what a hold waits for.
func (s linuxFiles) databaseFacts(ctx context.Context, tx linuxTransaction, byHand bool) (f linuxDatabaseFacts, why string) {
	f = linuxDatabaseFacts{Busy: true, Original: tx.Live, Intended: tx.To}
	for _, instance := range []string{linuxConfigTestInstance(tx.Unit), linuxActivationInstance(tx.Unit)} {
		if !s.ended(ctx, linuxConfigTestPrefix+instance+".service") {
			return f, "the root service of the agent still works on this delivery. It ends within 30 seconds"
		}
	}
	var step linuxStep
	if err := linuxLoadJSON(s.stepRecord(), &step); err != nil && !errors.Is(err, os.ErrNotExist) {
		return f, s.stepRecord() + " cannot be read"
	}
	if step.Attempt != tx.Attempt {
		step = linuxStep{} // of an earlier delivery
	}
	f.Step = step.State
	if f.Step == linuxStepRefused {
		f.Busy = false
		return f, ""
	}
	if f.Stopped = byHand && s.stopped(ctx, tx.Unit); f.Stopped {
		f.Busy = false
		return f, ""
	}
	unit := s.units[tx.Unit]
	allow := "sudo vernimp-agent allow --service mysql --unit " + tx.Unit + " --replace"
	if step.Account != "" {
		allow += " --database-account " + step.Account
	}
	if !unit.mysql(tx.Unit) {
		return f, "the agent has no permission for " + tx.Unit + " any more, so it cannot look at the server. Give it again: " + allow
	}
	dial, server := s.reach().dialer(tx.Unit)
	target := mysqlwire.Target{User: unit.Account, Dial: dial}
	if step.State == linuxStepSent {
		conn, err := dial(ctx)
		if err != nil {
			return f, err.Error()
		}
		_ = conn.Close()
		if now := server(); now == "" || step.Server == "" || now == step.Server { // else the server started again
			if unit.Account != step.Account {
				return f, fmt.Sprintf("the statement went out as the account %s, and only that account can see whether it ended. The permission now names %s. Allow the unit with the earlier account until this delivery is settled: %s", step.Account, unit.Account, allow)
			}
			if err := mysqlwire.Ended(ctx, target, step.Connection); errors.Is(err, mysqlwire.ErrRunning) {
				return f, fmt.Sprintf("the server still works on the statement that loads the files. It ended when a database administrator gets no row from SELECT * FROM information_schema.PROCESSLIST WHERE ID = %d AND USER = '%s'. A restart of the server also ends it", step.Connection, step.Account)
			} else if err != nil {
				return f, err.Error()
			}
		}
	}
	f.Busy = false
	leaf, selected, err := tx.leaf()
	if err != nil || leaf == nil {
		return f, "the record of the delivery holds no certificate"
	}
	files := linuxDatabaseTarget(selected)
	target.Cert, target.Key, target.Files, target.Real = files.Cert, files.Key, files.Files, s.reach().real
	live, uses, err := mysqlwire.Look(ctx, target, leaf)
	if err != nil {
		return f, err.Error()
	}
	f.Live, f.Uses, f.Placed = linuxFingerprint(live), uses, s.placed(tx)
	return f, "the server presents a certificate that does not fit to this delivery, or it uses other files now. Find out which program loaded it. Load the files of the delivery as a database administrator, or stop the server and run sudo vernimp-agent recover-files"
}

// settleDatabase is the only way out of a pending delivery to a database: at
// its end, at the next poll, and by hand. nil means done. It returns cause, or
// errLinuxActivation after the activation began, if the previous files are back.
func (s linuxFiles) settleDatabase(ctx context.Context, tx linuxTransaction, cause error, byHand bool) error {
	// The lease can end meanwhile. What the server did still counts.
	ctx, cancel := clock.WithTimeout(context.WithoutCancel(ctx), 2*linuxMySQLBudget)
	defer cancel()
	hold := func(why string) error {
		why = strings.TrimSuffix(why, ".") // a sentence of the server client ends with one
		s.say("Deliveries to this computer wait: " + why + ".")
		return linuxHold{why}
	}
	facts, why := s.databaseFacts(ctx, tx, byHand)
	switch facts.outcome() {
	case linuxDatabaseHold:
		return hold(why)
	case linuxDatabaseDone:
		// If this is interrupted, the next look comes to the same result.
		tx.Phase = "applied"
		if s.commit(tx) != nil {
			return hold("the agent could not write its record in " + s.state)
		}
		return nil
	}
	if s.restoreFiles(tx) != nil {
		return hold("the previous files could not be put back, because the files or their permission changed meanwhile")
	}
	if facts.Step != linuxStepRefused {
		// A start of the server in this moment read the files that are gone.
		if again, _ := s.databaseFacts(ctx, tx, byHand); again.Busy || again.Live != facts.Live || again.Stopped != facts.Stopped {
			return hold("the server started or loaded files while the previous ones came back. Load them as a database administrator")
		}
	}
	if tx.Phase == linuxDatabaseActivating {
		cause = errLinuxActivation
		if linuxWriteJSON(s.refusal(tx.Binding), linuxRefusal{tx.To}) != nil {
			return hold("the agent could not write its record in " + s.state)
		}
	}
	if linuxRemove(s.pending()) != nil {
		return hold("the agent could not write its record in " + s.state)
	}
	if tx.From != tx.Live {
		s.say("The files are as they were before the delivery. The server presented another certificate than the one in them already then.")
	}
	return cause
}

func (s linuxFiles) say(text string) {
	if s.log != nil {
		s.log(text)
	}
}

// ended reports that a unit neither runs nor waits to start.
func (s linuxFiles) ended(ctx context.Context, name string) bool {
	if s.show == nil {
		return false
	}
	raw, err := s.show(ctx, []string{linuxSystemctl, "--no-ask-password", "show", "--property=ActiveState,Job", "--", name})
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

// settled is reconcile, also for a delivery to a database. A failure is settled
// too: its record waits for the report.
func (s linuxFiles) settled(ctx context.Context) error {
	tx, err := linuxReadTransaction(s.pending())
	defer tx.zero()
	if err != nil || !tx.database() {
		return s.reconcile()
	}
	if err = s.settleDatabase(ctx, tx, errLinuxActivation, false); errors.Is(err, errLinuxActivation) {
		return nil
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

// linuxProcessStart is the boot, the number and the start time of a process.
func linuxProcessStart(pid int) string {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	fields := linuxProcessStat(pid)
	if err != nil || len(fields) < 20 {
		return ""
	}
	return strings.TrimSpace(string(boot)) + " " + strconv.Itoa(pid) + " " + fields[19]
}
