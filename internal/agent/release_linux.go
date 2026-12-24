package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

var errLinuxReleaseUsage = errors.New("usage: vernimp-agent release [--key SHA256]")

// linuxAsideName is where a release and a setup keep an agent, and all below it.
var linuxAsideName = regexp.MustCompile(`^/(var/lib|etc)/vernimp-agent(-roots)?\.(released|before)-[0-9]{8}T[0-9]{6}Z(/|$)`)

// linuxSelf is this program, also when it is not installed.
func linuxSelf() string {
	path, _ := os.Executable()
	return path
}

// linuxRunRelease names the program to release with, or the way to one: a
// release removes the installed program, also when it then fails.
func linuxRunRelease(path string) string {
	if linuxMissing(path) {
		return "download \"Agent with the settings of this server\" in the console under Agents > Install an agent > Other ways, extract it and run in its folder\n" +
			"  sudo ./vernimp-agent-linux-" + runtime.GOARCH + " release"
	}
	return "run\n  sudo " + linuxQuote(path) + " release"
}

func linuxQuote(path string) string { return "'" + strings.ReplaceAll(path, "'", `'\''`) + "'" }

// halfReleased reports what an interrupted release leaves: the state without
// the settings and the root that it belongs to.
func (h linuxHost) halfReleased() error {
	if entries, _ := os.ReadDir(h.paths.state); len(entries) == 0 || !linuxMissing(h.paths.config) || !linuxMissing(h.paths.root) {
		return nil
	}
	return errors.New("a release of this computer did not come to its end. Nothing was changed. To finish it, " + linuxRunRelease(linuxSelf()))
}

func linuxYes(input io.Reader, out io.Writer, question string) bool {
	_, _ = fmt.Fprint(out, question)
	line, err := bufio.NewReaderSize(input, 64).ReadSlice('\n')
	_, _ = fmt.Fprintln(out)
	return (err == nil || errors.Is(err, io.EOF)) && string(bytes.TrimSpace(line)) == "yes"
}

// keyDigest names the agent of this host as the console does.
func (h linuxHost) keyDigest() string {
	if digest, err := linuxKeyDigest(h.paths.state); err == nil {
		return digest
	}
	return "unknown, it is missing or cannot be read"
}

func linuxKeyDigest(state string) (string, error) {
	key, err := linuxLoadIdentityKey(state)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	return linuxDigest(der), err
}

// openRecords names what the server of the agent may not know yet.
func (h linuxHost) openRecords() (open string) {
	for _, name := range append([]string{"update-refusal-id", "refused-*"}, linuxInFlight...) {
		paths, _ := filepath.Glob(filepath.Join(h.paths.state, name))
		for _, path := range paths {
			open += "  with a record that its server may not know yet: " + filepath.Base(path) + "\n"
		}
	}
	return open
}

// shown is what a release tells of the agent besides its key: the directories
// that are here, the settings, the root and the receipts of trusted roots.
func (h linuxHost) shown() (dirs []string, all string) {
	for _, dir := range []string{h.paths.configDir, h.paths.roots, h.paths.state} {
		if !linuxMissing(dir) {
			dirs = append(dirs, dir)
		}
	}
	config, _ := linuxReadPrivate(h.paths.config, linuxJSONLimit)
	root, _ := linuxReadPrivate(h.paths.root, linuxJSONLimit)
	return dirs, fmt.Sprintf("%q %q %q %q", dirs, config, root, h.trustedRoots())
}

// releasable refuses another agent or another key than somebody has seen,
// what one rename cannot set aside, and delivered files that are neither finished
// nor taken back. Every other record is only a report and moves along.
func (h linuxHost) releasable(seen, ending, key string) error {
	mounts, err := h.mounts()
	if err != nil {
		return fmt.Errorf("could not read the mounts of this computer: %w. Nothing was removed", err)
	}
	dirs, now := h.shown()
	if now != seen {
		return errors.New("the agent on this computer changed meanwhile. Run release again to see it. Nothing was removed")
	}
	for _, dir := range dirs {
		if err := h.directory(dir, true, false); err != nil {
			return fmt.Errorf("%s: %w. Nothing was removed", dir, err)
		}
		if !linuxMissing(dir + ending) {
			return fmt.Errorf("%s exists already. Run release again. Nothing was removed", dir+ending)
		}
		for line := range strings.Lines(string(mounts)) { // a bind mount has the device number of its parent
			if at := strings.Fields(line); len(at) > 4 && (at[4] == dir || linuxWithin(at[4], dir)) {
				return fmt.Errorf("%s is a mount point, so %s cannot be set aside. Move its files into a normal directory of the same name, then run release again. Nothing was removed", at[4], dir)
			}
		}
	}
	if h.keyDigest() != key {
		return errors.New("the agent on this computer is not the one with this key. Run release without options to see it. Nothing was removed")
	}
	tx, err := linuxReadTransaction(filepath.Join(h.paths.state, "files-pending.json"))
	defer tx.zero()
	if errors.Is(err, os.ErrNotExist) || err == nil && tx.Phase == "applied" {
		return nil
	}
	return fmt.Errorf(linuxUnfinished, "files-pending.json", "release")
}

// release detaches the agent as uninstall does and then sets its directories
// aside, so that this computer can join another server. It deletes no data. The
// settings go first: they hold what the agent may do here and whom it trusts.
// The state goes last, see halfReleased.
func (h linuxHost) release(ctx context.Context, c clock.Clock, args []string, input io.Reader, out io.Writer) error {
	flags := linuxFlags("release")
	given := flags.String("key", "", "SHA-256 of the key of the agent, for scripts: nothing asks then")
	if flags.Parse(args) != nil || flags.NArg() != 0 || linuxFlagSet(flags, "key") && !agentrelease.ValidSHA256(strings.ToLower(*given)) {
		return errLinuxReleaseUsage
	}
	p, ending := h.paths, ".released-"+c.Now().UTC().Format("20060102T150405Z")
	dirs, seen := h.shown() // before anything is printed
	if len(dirs) == 0 && !slices.ContainsFunc(p.installed(), func(path string) bool { return !linuxMissing(path) }) {
		_, err := fmt.Fprintln(out, "There is no agent on this computer. Nothing was changed.")
		return err
	}
	key := h.keyDigest()
	_, config, err := h.existing()
	if err != nil {
		return err
	}
	if config == nil {
		config = &linuxConfig{Hostname: "unknown", Server: "unknown, the settings are missing or cannot be read"}
	}
	_, _ = fmt.Fprintf(out, "The agent on this computer\n  Computer: %s\n  Server:   %s\n  SHA-256 of its key: %s\n"+
		"A release stops it, removes its service and its program, and sets its data aside:\n", config.Hostname, config.Server, key)
	for _, dir := range dirs {
		_, _ = fmt.Fprintf(out, "  %s\n    -> %s\n", dir, dir+ending)
	}
	roots := h.trustedRoots()
	if roots != "" {
		roots += "A later agent does not remove them either. The agent guide says how to do it by hand.\n"
	}
	_, _ = fmt.Fprintln(out, h.openRecords()+roots+"The certificates that it delivered stay, and so do the services that use them. The agent guide says how to undo a release.")
	if *given != "" {
		key = strings.ToLower(*given)
	}
	check := func() error { return h.releasable(seen, ending, key) }
	if err := check(); err != nil {
		return err
	}
	if *given == "" && !linuxYes(input, out, "Type yes to release this computer: ") {
		return errors.New("release cancelled. Nothing was changed")
	}
	if !linuxMissing(p.configDir) {
		unlock, err := linuxAdminLock(ctx, c, filepath.Join(p.configDir, "admin.lock"))
		if err != nil {
			return err
		}
		defer unlock()
	}
	open := ""
	err = h.detach(ctx, c, "", check, func(err error) error {
		open = h.openRecords() // the stop can leave more
		for _, dir := range dirs {
			if err == nil { // synced each, so that a power failure cannot turn the order round
				err = errors.Join(os.Rename(dir, dir+ending), linuxSyncParent(dir))
			}
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("this computer is not released: %w. To go on, %s", err, linuxRunRelease(linuxSelf()))
	}
	_, err = fmt.Fprintln(out, open+"Released this computer. The setup of a server now connects it as a new one.")
	return err
}
