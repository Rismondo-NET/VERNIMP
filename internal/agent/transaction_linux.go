//go:build linux

package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/linuxservices"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
	"golang.org/x/sys/unix"
)

const linuxSystemctl = "/usr/bin/systemctl"
const linuxJournalctl = "/usr/bin/journalctl"
const linuxConfigTestPrefix = "vernimp-config-test@"
const linuxReceiptQuarantineSuffix = ".quarantined"

const (
	// linuxUnitSettle is how long a restarted unit without a live check has to
	// keep running. OpenVPN tells systemd that it is ready before it
	// loads the certificate, and FreeRADIUS and OpenVPN start again 5 seconds
	// after a failure. The wait covers the failure and that second start.
	linuxUnitSettle = 8 * time.Second
	// linuxUnitRead bounds one question to systemd about a unit.
	linuxUnitRead = 5 * time.Second
)

var (
	errLinuxUnit       = errors.New("unit_not_allowed")
	errLinuxConfigTest = errors.New("linux_config_test_failed")
	errLinuxUnknown    = errors.New("linux_activation_unknown")
	errLinuxActivation = errors.New("linux_activation_failed")
	errLinuxDrift      = errors.New("linux_file_set_changed")
	errLinuxContainer  = errors.New("linux_container_not_ready")
	// errLinuxEnded is a restart that succeeded for a unit that did not last.
	errLinuxEnded = errors.New("the unit did not keep running")
)

type linuxUnit struct {
	Profile       string   `json:"profile"`
	Action        string   `json:"action"`
	HAProxyConfig string   `json:"haproxy_config,omitempty"`
	Test          []string `json:"test,omitempty"`
	UID           int      `json:"uid,omitempty"`
	GID           int      `json:"gid,omitempty"`
	// Service is a catalogue row with a command of its own for loading new
	// files. The command is looked up there and never stored.
	Service string `json:"service,omitempty"`
	// Container is the one container that a delivery restarts.
	Container *linuxContainer `json:"container,omitempty"`
	// Account signs in through the socket of MySQL or MariaDB without a
	// password, see mysqlwire.Accounts. It is not a secret.
	Account string `json:"account,omitempty"`
}

// own reports whether loading new files needs a command of this grant. An
// agent that does not know the command must not act on the unit instead.
func (u linuxUnit) own() bool { return u.Service != "" || u.Container != nil }

// apart reports a grant that an agent without its meaning must not see: it
// would refuse the whole configuration, or act on the unit in another way.
func (u linuxUnit) apart() bool { return u.own() || u.Profile == linuxbinding.Unchecked }

// activateArgs returns the fixed command of the catalogue for a unit that a
// systemctl action does not fit, or nil.
func (u linuxUnit) activateArgs(name string) []string {
	if u.Service == "" || u.Profile != linuxbinding.Generic || u.Action != "reload" {
		return nil
	}
	row := linuxservices.Lookup(u.Service)
	if row == nil || row.Delivery == nil || !row.Matches(name) || row.Refusal(name) != "" {
		return nil
	}
	return row.Delivery.Activate
}

func (u linuxUnit) testArgs() []string {
	switch u.Profile {
	case linuxbinding.Nginx:
		return []string{"/usr/sbin/nginx", "-t"}
	case linuxbinding.Apache:
		return []string{"/usr/sbin/apachectl", "configtest"}
	case linuxbinding.HAProxy:
		return []string{"/usr/sbin/haproxy", "-c", "-f", u.HAProxyConfig}
	default:
		return u.Test
	}
}

func linuxConfigTestInstance(name string) string { return linuxDigest([]byte(name)) }

// linuxActivationInstance names the other command of a unit that the same
// root service runs. A unit name cannot contain the separator.
func linuxActivationInstance(name string) string { return linuxDigest([]byte("activate\x00" + name)) }

func linuxConfigTestCommand(name string) ([]string, error) {
	if !linuxbinding.Unit(name) || strings.HasPrefix(name, linuxConfigTestPrefix) {
		return nil, errLinuxUnit
	}
	instance := linuxConfigTestPrefix + linuxConfigTestInstance(name) + ".service"
	return []string{linuxSystemctl, "--no-ask-password", "start", "--", instance}, nil
}

func (c linuxConfig) configTestArgs(instance string) ([]string, error) {
	if !agentrelease.ValidSHA256(instance) {
		return nil, errLinuxUnit
	}
	for name, unit := range c.Units {
		if unit.Profile != linuxbinding.OpenClaw && unit.Container == nil && linuxConfigTestInstance(name) == instance && linuxbinding.Unit(name) && !strings.HasPrefix(name, linuxConfigTestPrefix) {
			return unit.testArgs(), nil
		}
	}
	return nil, errLinuxUnit
}

// activationArgs finds the unit whose activation has this instance name.
func (c linuxConfig) activationArgs(instance string) []string {
	for name, unit := range c.Units {
		if linuxActivationInstance(name) == instance {
			return unit.activateArgs(name)
		}
	}
	return nil
}

func linuxRunConfigTest(ctx context.Context, config linuxConfig, instance string, out io.Writer) error {
	if _, _, _, ok := config.mysqlStep(instance); ok {
		return linuxSystemHost.databaseStep(ctx, instance, out)
	}
	if args := config.activationArgs(instance); len(args) > 0 {
		if err := linuxCommand(ctx, args); err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				_, _ = fmt.Fprintf(out, "Activation failed (exit %d).\n", exit.ExitCode())
			}
			return errLinuxActivation
		}
		_, _ = fmt.Fprintln(out, "Activation finished.")
		return nil
	}
	args, err := config.configTestArgs(instance)
	if err != nil {
		return err
	}
	if err := linuxCommand(ctx, args); err != nil {
		// Tool output can contain local configuration or credentials. Journal
		// only the exit status and let the operator run the tool directly.
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			_, _ = fmt.Fprintf(out, "Configuration test failed (exit %d).\n", exit.ExitCode())
		}
		return errLinuxConfigTest
	}
	_, _ = fmt.Fprintln(out, "Configuration test passed.")
	return nil
}

type linuxConfigFailure struct{ detail string }

func (f linuxConfigFailure) Error() string { return errLinuxConfigTest.Error() }
func (f linuxConfigFailure) Unwrap() error { return errLinuxConfigTest }

func (s linuxFiles) testConfig(ctx context.Context, name string) error {
	args, err := linuxConfigTestCommand(name)
	if err != nil {
		return err
	}
	// A start job for a oneshot completes after ExecStart exits. Keep waiting
	// for that result if the delivery lease expires while the test runs.
	ctx, cancel := clock.WithTimeout(context.WithoutCancel(ctx), 40*time.Second)
	defer cancel()
	if err := s.run(ctx, args); err == nil {
		return nil
	}
	if s.show != nil {
		status, err := s.show(ctx, []string{linuxSystemctl, "--no-ask-password", "show", "--property=InvocationID,ExecMainStatus", "--", args[len(args)-1]})
		if err == nil {
			main, invocation := "", ""
			for line := range strings.SplitSeq(string(status), "\n") {
				if value, ok := strings.CutPrefix(line, "ExecMainStatus="); ok {
					main = linuxExitStatus(value)
				}
				if value, ok := strings.CutPrefix(line, "InvocationID="); ok {
					invocation = value
				}
			}
			if len(invocation) == 32 && agentrelease.ValidSHA256(invocation+invocation) {
				out, err := s.show(ctx, []string{linuxJournalctl, "--boot", "--no-pager", "--output=cat", "--lines=16", "_SYSTEMD_INVOCATION_ID=" + invocation})
				if err == nil {
					for line := range strings.SplitSeq(string(out), "\n") {
						if value, ok := strings.CutPrefix(line, "Configuration test failed (exit "); ok {
							if code, ok := strings.CutSuffix(value, ")."); ok && linuxExitStatus(code) != "" {
								main = linuxExitStatus(code)
							}
						}
					}
				}
			}
			if main != "" {
				return linuxConfigFailure{detail: "exit status " + main}
			}
		}
	}
	return errLinuxConfigTest
}

func linuxExitStatus(text string) string {
	code, err := strconv.ParseUint(text, 10, 8)
	if err != nil || code == 0 || strconv.FormatUint(code, 10) != text {
		return ""
	}
	return text
}

func linuxCommand(ctx context.Context, args []string) error {
	return linuxExec(ctx, args).Run()
}

func linuxExec(ctx context.Context, args []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "SYSTEMD_PAGER=cat", "SYSTEMD_ASK_PASSWORD_AGENT=0"}
	// Utility diagnostics may contain file content. Keep only the exit status.
	return cmd
}

type linuxChange struct {
	Path   string        `json:"path"`
	Before linuxSnapshot `json:"before"`
	After  linuxSnapshot `json:"after"`
}

type linuxTransaction struct {
	Binding string        `json:"binding"`
	From    string        `json:"from"`
	To      string        `json:"to"`
	Phase   string        `json:"phase"`
	Unit    string        `json:"unit,omitempty"`
	Changes []linuxChange `json:"changes"`
	// Live is what a database presented when this began. From is what its file
	// held, which can be another one.
	Live string `json:"live,omitempty"`
	// Attempt ties the record of the root service to this delivery alone.
	Attempt string `json:"attempt,omitempty"`
	// Again loads the files of the last delivery once more. Its receipt stays,
	// because the way back is still the one from that delivery.
	Again bool `json:"again,omitempty"`
}

func (t linuxTransaction) again() linuxTransaction {
	t.From, t.Again = t.To, true
	t.Changes = slices.Clone(t.Changes)
	for i := range t.Changes {
		t.Changes[i].Before = t.Changes[i].After
	}
	return t
}

func (t linuxTransaction) reverse() linuxTransaction {
	t.From, t.To = t.To, t.From
	changes := make([]linuxChange, len(t.Changes))
	for i, c := range t.Changes {
		changes[i] = linuxChange{Path: c.Path, Before: c.After, After: c.Before}
	}
	t.Changes = changes
	return t
}

func (t linuxTransaction) valid() bool {
	if t.Binding == "" || len(t.Changes) == 0 || len(t.Changes) > 5 {
		return false
	}
	switch t.Phase {
	case "writing", "activating", "applied":
	case linuxDatabaseWriting, linuxDatabaseActivating:
		if t.Unit == "" || t.Live == "" || t.Attempt == "" {
			return false
		}
	default:
		return false
	}
	for _, c := range t.Changes {
		if !linuxbinding.Path(c.Path) || !c.Before.valid() || !c.After.valid() {
			return false
		}
	}
	return true
}

func (t linuxTransaction) zero() {
	for _, c := range t.Changes {
		clear(c.Before.Data)
		clear(c.After.Data)
	}
}

type linuxFiles struct {
	clock clock.Clock
	scope linuxScope
	state string
	run   func(context.Context, []string) error
	show  func(context.Context, []string) ([]byte, error)
	units map[string]linuxUnit
	mysql linuxMySQL // the zero value is this computer, see reach
	log   func(text string)
}

func linuxAtomic(path string, data []byte, mode os.FileMode) error {
	parentPath := filepath.Dir(path)
	dir, err := os.Open(parentPath)
	if err != nil {
		return err
	}
	defer dir.Close()
	parent := int(dir.Fd())
	if parentPath == linuxState {
		unlock, err := linuxLockStateTemps(parent)
		if err != nil {
			return err
		}
		defer unlock()
	}
	tmp, err := linuxTemp(parent, 0600)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(parent, tmp.Name(), 0)
	_, writeErr := tmp.Write(data)
	if err := errors.Join(writeErr, tmp.Chmod(mode), tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err := unix.Renameat(parent, tmp.Name(), parent, filepath.Base(path)); err != nil {
		return err
	}
	return dir.Sync()
}

func linuxWriteJSON(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	defer clear(data)
	return linuxAtomic(path, data, 0600)
}

func linuxRemove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return linuxSyncParent(path)
}

func linuxSyncParent(path string) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (s linuxFiles) pending() string { return filepath.Join(s.state, "files-pending.json") }

// refusal is where a failed activation waits until the server has its report.
// It holds the fingerprint of the refused certificate and no file contents.
func (s linuxFiles) refusal(binding string) string {
	return filepath.Join(s.state, "refused-"+linuxDigest([]byte(binding))+".json")
}

type linuxRefusal struct {
	To string `json:"to"`
}

// refused reports an activation that failed and whose report the server did
// not confirm. Repeating it would restart the service again for nothing.
func (s linuxFiles) refused(binding, to string) (bool, error) {
	data, err := linuxReadPrivate(s.refusal(binding), 1<<10)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	var known linuxRefusal
	if err != nil || json.Unmarshal(data, &known) != nil {
		return false, errLinuxUnknown
	}
	return known.To == to, nil
}

// reported ends the wait of refused. The next attempt is a new decision.
func (s linuxFiles) reported(binding string) error { return linuxRemove(s.refusal(binding)) }

func (s linuxFiles) receipt(binding string) string {
	return s.receiptPath(linuxDigest([]byte(binding)))
}

func (s linuxFiles) receiptPath(key string) string {
	return filepath.Join(s.state, "files-"+key+".json")
}

func (s linuxFiles) receiptKeys() ([]string, error) {
	entries, err := os.ReadDir(s.state)
	if err != nil {
		return nil, err
	}
	var keys []string
	for _, entry := range entries {
		key := strings.TrimSuffix(strings.TrimPrefix(entry.Name(), "files-"), ".json")
		if entry.Name() == "files-"+key+".json" && agentrelease.ValidSHA256(key) {
			keys = append(keys, key)
		}
	}
	return keys, nil
}

func (s linuxFiles) pruneReceipts(keys []string) error {
	if _, err := os.Lstat(s.pending()); !errors.Is(err, os.ErrNotExist) {
		return nil
	}
	for _, key := range keys {
		if !agentrelease.ValidSHA256(key) {
			continue
		}
		path := s.receiptPath(key)
		tx, err := linuxReadTransaction(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			s.quarantineReceipt(path)
			continue
		}
		active := s.receiptMayBeActive(tx)
		tx.zero()
		if !active {
			err = linuxRemove(path)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s linuxFiles) receiptMayBeActive(tx linuxTransaction) bool {
	var binding workerchan.Binding
	if json.Unmarshal([]byte(tx.Binding), &binding) != nil {
		return true
	}
	selected, err := linuxbinding.Parse(binding.Kind, binding.Params)
	if err != nil {
		return true
	}
	// The receipt sweep has no binding password, so a PKCS#12 file is an error.
	cert, err := linuxCertificateAt(selected.Files, s.snapshot, vault.Secret{})
	return err != nil || cert != nil && linuxFingerprint(cert) == tx.To
}

func (s linuxFiles) quarantineReceipt(path string) {
	if os.Rename(path, path+linuxReceiptQuarantineSuffix) != nil {
		return
	}
	if dir, err := os.Open(s.state); err == nil {
		defer dir.Close()
		_ = dir.Sync()
	}
}

func (s linuxFiles) receiptQuarantined() bool {
	entries, err := os.ReadDir(s.state)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(entries, func(entry os.DirEntry) bool {
		name := entry.Name()
		key := strings.TrimSuffix(strings.TrimPrefix(name, "files-"), ".json"+linuxReceiptQuarantineSuffix)
		return agentrelease.ValidSHA256(key) && name == "files-"+key+".json"+linuxReceiptQuarantineSuffix
	})
}

func linuxReadTransaction(path string) (linuxTransaction, error) {
	var tx linuxTransaction
	const limit = 28 << 20 // five before and after snapshots, base64 encoded
	b, err := linuxReadPrivate(path, limit)
	if err != nil {
		return tx, err
	}
	defer clear(b)
	if json.Unmarshal(b, &tx) != nil || !tx.valid() {
		tx.zero()
		return linuxTransaction{}, errLinuxUnknown
	}
	return tx, nil
}

func (s linuxFiles) snapshot(path string) (linuxSnapshot, error) {
	f, err := s.scope.open(path)
	if err != nil {
		return linuxSnapshot{}, err
	}
	defer f.close()
	return f.read()
}

func (s linuxFiles) change(c linuxChange, permitApplied bool) error {
	f, err := s.scope.open(c.Path)
	if err != nil {
		return err
	}
	defer f.close()
	current, err := f.read()
	if err != nil {
		return err
	}
	defer clear(current.Data)
	if permitApplied && current.matches(c.After) {
		return nil
	}
	if !current.matches(c.Before) {
		return errLinuxDrift
	}
	return f.replace(c.After)
}

func (s linuxFiles) restore(tx linuxTransaction) error {
	if err := s.restoreFiles(tx); err != nil {
		return err
	}
	return linuxRemove(s.pending())
}

func (s linuxFiles) restoreFiles(tx linuxTransaction) error {
	changes := tx.reverse().Changes
	for _, c := range changes {
		if c.After.Digest != "" && s.scope.allowOwner(c.Path, c.After.UID, c.After.GID, s.units[tx.Unit]) != nil {
			return errLinuxUnknown
		}
		snapshot, err := s.snapshot(c.Path)
		clear(snapshot.Data)
		if err != nil || !snapshot.matches(c.Before) && !snapshot.matches(c.After) {
			return errLinuxUnknown
		}
	}
	for _, c := range changes {
		if err := s.change(c, true); err != nil {
			return errLinuxUnknown
		}
	}
	return nil
}

func (s linuxFiles) commit(tx linuxTransaction) error {
	current := s.receipt(tx.Binding)
	if !tx.Again {
		if err := linuxWriteJSON(current, tx); err != nil {
			return err
		}
	}
	keys, err := s.receiptKeys()
	if err != nil {
		return err
	}
	for _, key := range keys {
		path := s.receiptPath(key)
		if path == current {
			continue
		}
		old, err := linuxReadTransaction(path)
		if err != nil {
			s.quarantineReceipt(path)
			continue
		}
		overlaps := slices.ContainsFunc(old.Changes, func(previous linuxChange) bool {
			return slices.ContainsFunc(tx.Changes, func(active linuxChange) bool { return active.Path == previous.Path })
		})
		old.zero()
		if overlaps {
			if err := linuxRemove(path); err != nil {
				return err
			}
		}
	}
	if err := s.reported(tx.Binding); err != nil {
		return err
	}
	return linuxRemove(s.pending())
}

// Reconcile only states with known effects. An interrupted or failed reload
// may have reached systemd. The agent holds writes for local recovery.
func (s linuxFiles) reconcile() error {
	tx, err := linuxReadTransaction(s.pending())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errLinuxUnknown
	}
	defer tx.zero()
	switch tx.Phase {
	case "writing":
		return s.restore(tx)
	case "applied":
		return s.commit(tx)
	default:
		return errLinuxUnknown
	}
}

// A watching gateway can adopt a new pair as soon as the second file is
// published. Check both files, their expected identity and read permissions
// before changing either one. The same check applies to a retained pair.
// A pair from before the first delivery can have a key without write access.
func (tx linuxTransaction) checkGateway(unit linuxUnit) error {
	if len(tx.Changes) != 2 || (unit.Action != "watch" && unit.Action != "restart") || len(unit.Test) != 0 {
		return errLinuxUnit
	}
	chain, key := tx.Changes[0].After, tx.Changes[1].After
	if tx.To == "" && chain.Digest == "" && key.Digest == "" {
		return nil
	}
	for _, file := range []linuxSnapshot{chain, key} {
		if unit.UID != 0 && !((file.UID == unit.UID && file.Mode&0400 != 0) ||
			(file.GID == unit.GID && file.Mode&0040 != 0) || file.Mode&0004 != 0) {
			return errLinuxOwnership
		}
	}
	// The files that a rollback restores can hold what the service started with.
	leaf, err := linuxCertificateAt([]linuxbinding.File{{Role: "fullchain", Path: tx.Changes[0].Path}, {Role: "key", Path: tx.Changes[1].Path}},
		func(path string) (linuxSnapshot, error) {
			file := chain
			if path == tx.Changes[1].Path {
				file = key
			}
			file.Data = bytes.Clone(file.Data) // the reader clears what it got
			return file, nil
		}, vault.Secret{})
	if err != nil || linuxFingerprint(leaf) != tx.To || !linuxMatchesPEM("fullchain", chain.Data, leaf) ||
		!linuxMatchesPEM("key", key.Data, leaf) || !slices.Contains([]uint32{0600, 0640, 0400, 0440}, key.Mode) {
		return errLinuxConfigTest
	}
	return nil
}

func (s linuxFiles) apply(ctx context.Context, tx linuxTransaction, name string, unit linuxUnit) error {
	tx.Phase, tx.Unit = "writing", name
	abort := func(cause error) error { return s.abort(tx, cause) }
	if unit.mysql(name) {
		tx.Phase, tx.Attempt = linuxDatabaseWriting, rand.Text()
		abort = func(cause error) error { return s.settleDatabase(ctx, tx, cause, false) }
	}
	if !tx.valid() {
		return errors.New("invalid Linux file transaction")
	}
	gateway := unit.Profile == linuxbinding.OpenClaw
	if gateway {
		if err := tx.checkGateway(unit); err != nil {
			return err
		}
	}
	if _, err := os.Lstat(s.pending()); !errors.Is(err, os.ErrNotExist) {
		return errLinuxUnknown
	}
	cleaned := make(map[string]bool)
	for _, c := range tx.Changes {
		for _, file := range []linuxSnapshot{c.Before, c.After} {
			if file.Digest != "" {
				if err := s.scope.allowOwner(c.Path, file.UID, file.GID, unit); err != nil {
					return err
				}
			}
		}
		parent := filepath.Dir(c.Path)
		if !cleaned[parent] {
			if err := s.scope.cleanDirectory(parent); err != nil {
				return err
			}
			cleaned[parent] = true
		}
	}
	if err := linuxWriteJSON(s.pending(), tx); err != nil {
		return errLinuxUnknown
	}
	for _, c := range tx.Changes {
		if err := ctx.Err(); err != nil {
			return abort(err)
		}
		if err := s.change(c, false); err != nil {
			return abort(err)
		}
	}
	if name != "" && !(gateway && unit.Action == "watch") {
		if !gateway {
			if err := s.testConfig(ctx, name); err != nil {
				if unit.Container != nil {
					err = errLinuxContainer // the journal of the root service has the cause
				}
				return abort(err)
			}
		}
		if err := ctx.Err(); err != nil {
			return abort(err)
		}
		tx.Phase = "activating"
		if unit.mysql(name) {
			tx.Phase = linuxDatabaseActivating
		}
		if err := linuxWriteJSON(s.pending(), tx); err != nil {
			return errLinuxUnknown
		}
		before := s.before(ctx, name, unit)
		err := s.run(ctx, linuxActivate(unit, name))
		if err == nil {
			// The restart happened. Its result counts, also if the delivery
			// lease expires in the meantime.
			err = s.settle(context.WithoutCancel(ctx), name, unit, before)
		}
		if tx.database() {
			return abort(errLinuxActivation) // success is decided there too
		}
		if err != nil {
			return s.undoActivation(ctx, tx, name, unit, before.runs() || before.kind == "", err)
		}
	}
	tx.Phase = "applied"
	if err := linuxWriteJSON(s.pending(), tx); err != nil {
		return errLinuxUnknown
	}
	if err := s.commit(tx); err != nil {
		return errLinuxUnknown
	}
	return nil
}

func linuxActivate(unit linuxUnit, name string) []string {
	if unit.own() {
		// The command needs more of the host than the agent may reach, so it
		// runs in the same root service as the configuration test. The start
		// job ends with its exit status.
		return []string{linuxSystemctl, "--no-ask-password", "start", "--", linuxConfigTestPrefix + linuxActivationInstance(name) + ".service"}
	}
	return []string{linuxSystemctl, "--no-ask-password", unit.Action, "--", name}
}

// watched reports a unit whose restart has to be followed. No live check sees
// its certificate later, and a successful restart only says that the unit was
// ready once. A reload keeps the process, so there is nothing to follow.
func (u linuxUnit) watched() bool {
	return u.Profile == linuxbinding.Unchecked && u.Action == "restart"
}

type linuxUnitState struct {
	kind, active, sub string
	// restarts counts the starts that systemd made on its own, and every start
	// has an invocation of its own. systemd before version 235 has no count.
	restarts, invocation string
}

func (s linuxFiles) unitState(ctx context.Context, name string) (linuxUnitState, error) {
	var out linuxUnitState
	if s.show == nil {
		return out, errLinuxUnknown
	}
	ctx, cancel := clock.WithTimeout(ctx, linuxUnitRead)
	defer cancel()
	raw, err := s.show(ctx, []string{linuxSystemctl, "--no-ask-password", "show", "--property=Type,ActiveState,SubState,NRestarts,InvocationID", "--", name})
	if err != nil {
		return out, errLinuxUnknown
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		switch field, value, _ := strings.Cut(line, "="); field {
		case "Type":
			out.kind = value
		case "ActiveState":
			out.active = value
		case "SubState":
			out.sub = value
		case "NRestarts":
			out.restarts = value
		case "InvocationID":
			out.invocation = value
		}
	}
	if out.kind == "" || out.active == "" || out.sub == "" {
		return out, errLinuxUnknown
	}
	return out, nil
}

// runs reports whether the unit has a running process. A unit that remains
// active after its processes ended has the state "exited". The command of a
// oneshot ends by design, and its exit status is the result of the restart.
func (u linuxUnitState) runs() bool {
	if u.kind == "oneshot" {
		return u.active == "active" || u.active == "inactive"
	}
	return u.active == "active" && u.sub == "running" || u.active == "reloading" || u.active == "refreshing"
}

// ended reports a clear answer of systemd that the start has ended. After a
// restart that succeeded, a unit that is starting is in its next start. A state
// that is neither this nor running proves nothing.
func (u linuxUnitState) ended() bool {
	switch u.active {
	case "failed", "activating", "deactivating":
		return true
	case "inactive":
		return u.kind != "oneshot"
	}
	return u.kind != "oneshot" && u.active == "active" && u.sub == "exited"
}

// identified reports whether two answers can show that the unit started again
// between them.
func (u linuxUnitState) identified() bool {
	return u.kind == "oneshot" || u.restarts != "" && u.invocation != ""
}

// before reads a watched unit before its restart. The state stays empty if the
// unit is not watched or systemd does not answer. A restart sets the count of a
// running unit to 0. For one that was down, some versions of systemd keep it,
// and a start that systemd makes on its own could then go unnoticed. That count
// is therefore reset first.
func (s linuxFiles) before(ctx context.Context, name string, unit linuxUnit) linuxUnitState {
	if !unit.watched() {
		return linuxUnitState{}
	}
	state, err := s.unitState(ctx, name)
	if err != nil {
		return linuxUnitState{}
	}
	if !state.runs() && state.restarts != "" && state.restarts != "0" {
		// If this fails, settle cannot tell the starts apart and says so.
		_ = s.run(ctx, []string{linuxSystemctl, "--no-ask-password", "reset-failed", "--", name})
	}
	return state
}

// settle waits after the restart of a watched unit and proves that it still
// runs in the same start. errLinuxEnded says that it does not. Without a clear
// answer the result is errLinuxUnknown, never one of the two.
func (s linuxFiles) settle(ctx context.Context, name string, unit linuxUnit, before linuxUnitState) error {
	if !unit.watched() {
		return nil
	}
	started, err := s.unitState(ctx, name)
	if err != nil {
		return err
	}
	if started.ended() {
		return errLinuxEnded
	}
	if !started.runs() || !started.identified() {
		return errLinuxUnknown
	}
	if started.kind != "oneshot" && started.restarts != "0" {
		if before.kind == "" || !before.runs() && started.restarts == before.restarts {
			return errLinuxUnknown // the count can be from before the restart
		}
		return errLinuxEnded
	}
	if s.clock == nil || s.clock.Sleep(ctx, linuxUnitSettle) != nil {
		return errLinuxUnknown
	}
	now, err := s.unitState(ctx, name)
	if err != nil {
		return err
	}
	switch {
	case now.ended():
		return errLinuxEnded
	case started.kind == "oneshot" && now.runs():
		return nil
	case !now.runs() || !now.identified():
		return errLinuxUnknown
	case now.restarts != started.restarts || now.invocation != started.invocation:
		return errLinuxEnded
	}
	return nil
}

// undoActivation puts the previous files back and activates them again when
// systemd reported the failure itself, or the unit did not last. Only that
// second activation settles what the service runs with. Without it, or after an
// interruption, the pending file stays and the agent holds further writes. The refusal is stored
// before the hold ends, because the lease can end before the report arrives and
// the server would then offer the same change again.
//
// A unit that did not run before the change can fail with the previous files
// as well. Files and unit are then as they were, so no hold is needed.
func (s linuxFiles) undoActivation(ctx context.Context, tx linuxTransaction, name string, unit linuxUnit, ran bool, cause error) error {
	refused := func(err error) bool {
		var exit *exec.ExitError
		return errors.Is(err, errLinuxEnded) || errors.As(err, &exit) && exit.ExitCode() > 0
	}
	if !errors.Is(cause, errLinuxEnded) && ctx.Err() != nil || !refused(cause) || s.restoreFiles(tx) != nil {
		return errLinuxUnknown
	}
	// The lease can end while the service comes back up.
	ctx, cancel := clock.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer cancel()
	before := s.before(ctx, name, unit)
	err := s.run(ctx, linuxActivate(unit, name))
	if err == nil {
		err = s.settle(ctx, name, unit, before)
	}
	if err != nil && (ran || ctx.Err() != nil || !refused(err)) {
		return errLinuxUnknown
	}
	if linuxWriteJSON(s.refusal(tx.Binding), linuxRefusal{tx.To}) != nil || linuxRemove(s.pending()) != nil {
		return errLinuxUnknown
	}
	return errLinuxActivation
}

func (s linuxFiles) abort(tx linuxTransaction, cause error) error {
	if s.restore(tx) != nil {
		return errLinuxUnknown
	}
	return cause
}
