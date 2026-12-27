package updater

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/installer"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// Observation is what `recover` finds on the host. Every field is a fact read
// now, not taken from the journal, except Journal itself.
type Observation struct {
	Journal State
	// Link is the target of /opt/vernimp/current; Inventory is the release the
	// installer records as installed.
	Link              string
	Inventory         string
	InventoryManifest string
	Hold, Stopped     bool
	Daemon            string
	Helpers           map[string]string
	IdentityErr       string
	CandidateErr      string
	PreviousErr       string
	// Facts come from the offline helper, the only process that opens the database
	// files. FactsErr says why there are none.
	Facts    *Facts
	FactsErr string
}

func (h managedHost) observe(ctx context.Context, s State) Observation {
	o := Observation{Journal: s, Helpers: map[string]string{}}
	o.Inventory, o.InventoryManifest = h.inst.Version(), h.inst.CurrentManifest()
	if target, err := os.Readlink(h.paths.current); err == nil {
		o.Link = filepath.Base(target)
	} else {
		o.Link = "unreadable"
	}
	_, e := os.Lstat(filepath.Join(h.paths.update, updates.HoldFile))
	o.Hold = e == nil
	_, e = os.Lstat(filepath.Join(h.paths.update, "stopped"))
	o.Stopped = e == nil
	if err := h.inst.CheckUpdateLayout(); err != nil {
		o.IdentityErr = "the recorded data directory cannot be identified"
	}
	state := func(unit string) string {
		st, err := h.sys.UnitStatus(ctx, unit)
		if err != nil {
			return "unknown"
		}
		return st.Active
	}
	o.Daemon = state(daemon)
	o.Helpers[installer.UpdateBackup] = state(installer.UpdateBackup)
	o.Helpers[installer.UpdateRestore] = state(installer.UpdateRestore)
	if s.Candidate != nil {
		o.CandidateErr = h.verifyTree(s.Candidate.Version, s.Manifest)
	}
	if s.Previous != "" {
		o.PreviousErr = h.verifyTree(s.Previous, s.PreviousManifest)
	}
	// A unit that ended in failure stays "failed" until reset-failed; nothing
	// is running then, so it does not stop the inspection.
	if o.Hold && stopped(o.Daemon) && stopped(o.Helpers[installer.UpdateRestore]) && stopped(o.Helpers[installer.UpdateBackup]) && recordedArchive(s.Archive) && s.Previous != "" {
		t := transaction{ID: s.RequestID, Instance: h.inst.Instance(), Version: s.Previous, Action: actionInspect, Archive: setArchive(s.Archive)}
		res, err := h.runHelper(ctx, installer.UpdateRestore, t, h.timing.Restore)
		switch {
		case err != nil:
			o.FactsErr = err.Error()
		case res.Facts == nil:
			o.FactsErr = "the helper returned no facts"
		default:
			o.Facts = res.Facts
		}
	} else {
		o.FactsErr = "not inspected: the daemon and helpers must be stopped (inactive or failed), the hold in place and a pre-update archive recorded"
	}
	return o
}

// stopped says that systemd has nothing running for the unit: inactive, or
// failed (which stays so until reset-failed).
func stopped(active string) bool { return active == "inactive" || active == "failed" }

func (h managedHost) verifyTree(version, manifest string) string {
	if !validVersionName(version) {
		return "invalid version"
	}
	b, err := installer.VerifyRelease(filepath.Join(h.paths.releases, version), h.arch)
	if err != nil {
		return "the release tree does not verify"
	}
	defer b.Close()
	if b.Version != version || b.Digest() != manifest {
		return "the release tree does not match the recorded manifest"
	}
	return ""
}

// decide lists why a recovery choice must be refused on this observation. An
// empty list is the only way to a choice: every condition below is one the
// choice relies on, so a host that does not match is not touched.
func decide(o Observation, choice string) []string {
	s := o.Journal
	var no []string
	refuse := func(format string, args ...any) { no = append(no, fmt.Sprintf(format, args...)) }
	if choice != ChoiceForward && choice != ChoiceRollback && choice != ChoiceAbort {
		return []string{"unknown choice"}
	}
	if s.Phase != PhaseRecovery {
		refuse("the journal is not in Recovery required (phase %q)", s.Phase)
	}
	if choice == ChoiceAbort {
		return decideAbort(o, no)
	}
	if !o.Hold || !o.Stopped {
		refuse("the hold and stopped markers must both be in place")
	}
	if o.Daemon != "inactive" && o.Daemon != "failed" {
		refuse("the daemon must be stopped (it is %s)", o.Daemon)
	}
	for unit, active := range o.Helpers {
		if active != "inactive" && active != "failed" {
			refuse("%s must not be running (it is %s)", unit, active)
		}
	}
	if o.IdentityErr != "" {
		refuse("%s", o.IdentityErr)
	}
	if o.Inventory != s.Installed || o.InventoryManifest != s.InstalledManifest {
		refuse("the installer inventory (%s) is not the release the journal says is installed (%s): the update may have committed", o.Inventory, s.Installed)
	}
	if !recordedArchive(s.Archive) {
		refuse("the journal records no pre-update archive; if the update never reached the new release (the failed step is an abort step), use abort")
	}
	if o.Facts == nil {
		refuse("the database files were not inspected: %s", o.FactsErr)
	} else if !o.Facts.ArchiveOK {
		refuse("the pre-update archive cannot be used: %s", o.Facts.Detail)
	}
	switch choice {
	case ChoiceForward:
		if s.unfinishedSetRestore() {
			refuse(unfinishedSetReason)
		}
		if s.Candidate == nil || o.CandidateErr != "" {
			refuse("the new release tree is not intact: %s", o.CandidateErr)
		}
		if o.Facts != nil && o.Facts.ArchiveOK && o.Facts.Class != "backup" && o.Facts.Class != "new" {
			refuse("the database files are %s; they match neither the pre-update backup nor the new version", o.Facts.Class)
		}
	case ChoiceRollback:
		if o.PreviousErr != "" {
			refuse("the previous release tree is not intact: %s", o.PreviousErr)
		}
		// "mixed" is a set whose rollback stopped half way: every file descends
		// from its archive, and only finishing the rollback makes it one set again.
		if o.Facts != nil && o.Facts.ArchiveOK && o.Facts.Class != "backup" && o.Facts.Class != "new" && o.Facts.Class != "missing" && o.Facts.Class != "mixed" {
			refuse("the database files are %s; restoring over them would discard files that do not descend from the backup", o.Facts.Class)
		}
	}
	return no
}

// decideAbort lists why `abort` must be refused. Abort starts the previous
// release again on the database as it is; it restores nothing, so it needs no
// archive and no inspection. It is possible only when the journal proves that
// the new release never ran, and the installer still records the previous
// release as the installed one.
func decideAbort(o Observation, no []string) []string {
	s := o.Journal
	refuse := func(format string, args ...any) { no = append(no, fmt.Sprintf(format, args...)) }
	if !abortPhase(s.Failed) {
		refuse("the step that failed (%q) is not part of the abort chain, so the journal does not prove that the new release never ran", s.Failed)
	}
	if s.Opened {
		refuse("the journal records that the new release was started in this update; the database may have been opened and migrated")
	}
	if !o.Hold {
		refuse("the hold marker must be in place")
	}
	if !stopped(o.Helpers[installer.UpdateRestore]) {
		refuse("%s must not be running (it is %s)", installer.UpdateRestore, o.Helpers[installer.UpdateRestore])
	}
	if o.IdentityErr != "" {
		refuse("%s", o.IdentityErr)
	}
	if s.Previous == "" || s.Installed != s.Previous || o.Inventory != s.Previous || o.InventoryManifest != s.PreviousManifest {
		refuse("the installer inventory (%s) is not the previous release (%s) that the journal says is installed: the update may have committed", o.Inventory, s.Previous)
	}
	if o.PreviousErr != "" {
		refuse("the previous release tree is not intact: %s", o.PreviousErr)
	}
	if s.Candidate != nil && o.Link != s.Previous && o.Link != s.Candidate.Version {
		refuse("the current link points to %s, which is neither the previous nor the new release", o.Link)
	}
	return no
}

func describe(out io.Writer, o Observation) {
	s := o.Journal
	p := func(format string, args ...any) { fmt.Fprintf(out, format+"\n", args...) }
	cand := "-"
	if s.Candidate != nil {
		cand = s.Candidate.Version
	}
	p("Journal")
	p("  state:            %s (cause %s)", s.State, s.Cause)
	p("  phase:            %s (the step that failed: %s)", s.Phase, orDash(s.Failed))
	p("  installed:        %s", s.Installed)
	p("  previous:         %s", orDash(s.Previous))
	p("  new release:      %s", cand)
	p("  pre-update backup: %s", orDash(s.Archive))
	p("  new release started in this update: %s", map[bool]string{true: "yes", false: "no"}[s.Opened])
	p("Host")
	p("  current link:     %s", o.Link)
	p("  installer record: %s", o.Inventory)
	p("  hold / stopped:   %t / %t", o.Hold, o.Stopped)
	p("  daemon:           %s", o.Daemon)
	for _, unit := range []string{installer.UpdateBackup, installer.UpdateRestore} {
		p("  %s: %s", unit, o.Helpers[unit])
	}
	if cmds := resetFailed(o); len(cmds) > 0 {
		p("A unit is left failed; systemd keeps it so until you clear it. As root:")
		for _, c := range cmds {
			p("  %s", c)
		}
	}
	p("  data directory:   %s", orDefault(o.IdentityErr, "identified"))
	p("  new tree:         %s", orDefault(o.CandidateErr, "intact"))
	p("  previous tree:    %s", orDefault(o.PreviousErr, "intact"))
	if o.Facts == nil {
		p("  database files:   not inspected (%s)", o.FactsErr)
		return
	}
	f := o.Facts
	p("  backup archive:   %s", map[bool]string{true: "authenticated for this instance and the previous version", false: "unusable: " + f.Detail}[f.ArchiveOK])
	p("  database files:   %s (schema %d, audit head %d; the backup has schema %d, head %d)", f.Class, f.Schema, f.HeadSeq, f.ArchiveSchema, f.ArchiveHeadSeq)
	if f.Detail != "" && f.ArchiveOK {
		p("                    %s", f.Detail)
	}
	if len(f.Members) > 0 {
		// A set: the numbers above are the platform's.
		classes := make([]string, 0, len(f.Members))
		for class := range f.Members {
			classes = append(classes, class)
		}
		slices.Sort(classes)
		for _, class := range classes {
			p("  set members:      %d %s", f.Members[class], class)
		}
	}
}

// resetFailed lists the commands that clear units that are left failed.
func resetFailed(o Observation) []string {
	var out []string
	for _, u := range []struct{ unit, state string }{{daemon, o.Daemon}, {installer.UpdateBackup, o.Helpers[installer.UpdateBackup]}, {installer.UpdateRestore, o.Helpers[installer.UpdateRestore]}} {
		if u.state == "failed" {
			out = append(out, "systemctl reset-failed "+u.unit)
		}
	}
	return out
}

func orDash(s string) string { return orDefault(s, "-") }
func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// RunRecover is `vernimp-updater recover [status|forward|rollback|abort] [-confirm TEXT]`.
func RunRecover(ctx context.Context, clk clock.Clock, in io.Reader, out io.Writer, args []string) error {
	choice := "status"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		choice, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("recover", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	confirm := fs.String("confirm", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || choice != "status" && choice != ChoiceForward && choice != ChoiceRollback && choice != ChoiceAbort {
		return errors.New("usage: vernimp-updater recover [status|forward|rollback|abort] [-confirm \"<choice> <version>\"]")
	}
	hostAPI, err := installer.OpenUpdateHost(ctx, clk)
	if err != nil {
		return err
	}
	defer hostAPI.Close()
	sys, ok := any(hostAPI).(unitSystem)
	if !ok {
		return ErrNoUnitControl
	}
	t, err := loadTiming(defaultPaths().update)
	if err != nil {
		return err
	}
	return recoverWith(ctx, newManagedHost(hostAPI, sys, clk, t), in, out, choice, *confirm)
}

func recoverWith(ctx context.Context, h managedHost, in io.Reader, out io.Writer, choice, confirm string) error {
	state, have, err := h.journal()
	if err != nil {
		return err
	}
	if !have || state.Phase != PhaseRecovery {
		fmt.Fprintln(out, "The update journal is not in Recovery required. Nothing to recover; an update in progress resumes by itself.")
		return errors.New("nothing to recover")
	}
	if state.Instance != "" && state.Instance != h.inst.Instance() {
		return errors.New("the update journal belongs to another instance. Keep the hold in place and check the installation and its backup before recovery")
	}
	o := h.observe(ctx, state)
	describe(out, o)
	if choice == "status" {
		fmt.Fprintln(out, "\nChoices:")
		for _, c := range []string{ChoiceForward, ChoiceRollback, ChoiceAbort} {
			if no := decide(o, c); len(no) == 0 {
				fmt.Fprintf(out, "  %s: possible\n", c)
			} else {
				fmt.Fprintf(out, "  %s: refused\n", c)
				for _, r := range no {
					fmt.Fprintf(out, "    - %s\n", r)
				}
			}
		}
		return nil
	}
	if no := decide(o, choice); len(no) > 0 {
		fmt.Fprintf(out, "\nRefused: %s\n", choice)
		for _, r := range no {
			fmt.Fprintf(out, "  - %s\n", r)
		}
		return errors.New("recovery choice refused: the host does not match what it expects")
	}
	target := state.Previous
	what := "restore the pre-update backup and start release " + state.Previous
	switch choice {
	case ChoiceForward:
		target, what = state.Candidate.Version, "switch to release "+state.Candidate.Version+", start it, and commit it once it is ready"
	case ChoiceAbort:
		what = "start release " + state.Previous + " again on the database as it is (the new release never ran; nothing is restored) and release the hold"
	}
	want := choice + " " + target
	if confirm == "" {
		fmt.Fprintf(out, "\nThis will %s.\nType exactly %q to continue: ", what, want)
		line, _ := bufio.NewReader(in).ReadString('\n')
		confirm = strings.TrimSpace(line)
	}
	if confirm != want {
		return errors.New("not confirmed; nothing was changed")
	}
	if err := (Machine{Host: h, Clock: h.clk}).Recover(ctx, state, choice); err != nil {
		fmt.Fprintln(out, "\nThe chosen steps did not complete. The journal is back in Recovery required (or still resumable); nothing was undone.")
		fmt.Fprintln(out, failureHint)
		return err
	}
	fmt.Fprintln(out, "Recovery finished; the journal is no longer in Recovery required.")
	return nil
}

// failureHint is printed when a recovery choice itself fails. The usual causes
// are the same few, and the updater cannot tell them apart from here.
const failureHint = `What to check, as root:
  systemctl status vernimpd.service; journalctl -u vernimpd.service -u vernimp-updater.service -n 100
  df -h /var/lib/vernimp /opt/vernimp /etc/systemd/system /dev/shm; df -i /var/lib/vernimp /opt/vernimp
A full disk is the usual cause (the database, the pre-update backup and the journal all need room to write).
What may be freed, only these: older transaction directories update_* below the data directory
other than the one named in the journal (request id), older archives in the data directory's backups
directory that a newer verified one replaces, the journal (journalctl --vacuum-size=200M), and
/opt/vernimp/.update-staging. Do not delete the database, its -wal and -shm files, the audit anchor,
the key, any release tree under /opt/vernimp/releases, or the transaction directory named in the journal.
A unit left failed is cleared with systemctl reset-failed <unit>. Then run vernimp-updater recover status again.`
