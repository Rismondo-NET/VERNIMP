package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// existing reports what a previous installation left on this host. config is nil
// if its configuration cannot be used.
func (h linuxHost) existing() (found bool, config *linuxConfig, err error) {
	entries, err := os.ReadDir(h.paths.state)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, nil, err
	}
	if len(entries) == 0 && linuxMissing(h.paths.config) && linuxMissing(h.paths.root) {
		return false, nil, nil
	}
	if stored, err := h.config(); err == nil {
		config = &stored
	}
	return true, config, nil
}

// linuxByHand is the way that asks before it starts again with a new key. The
// line of the console never does.
const linuxByHand = "download \"Agent with the settings of this server\" in the console under Agents > Install an agent > Other ways, " +
	"and run its install --setup without --silent. It asks first, keeps the previous state and makes a new key"

// linuxOtherRoot is all that a different root proves. It can be the root of
// another server or customer, or the new one of the agent's own.
const linuxOtherRoot = "The agent on this computer trusts another root certificate than this setup."

// linuxReleaseStep names what to run next. The line of the console deletes its
// program at the end, so it cannot name that one.
func linuxReleaseStep(silent bool) string {
	path := ""
	if !silent {
		path = linuxSelf()
	}
	return "To release this computer from the agent that is here, " + linuxRunRelease(path) + "\nIt shows what is here and asks first. It sets the agent aside and deletes none of its data. Then run this setup again."
}

// advice says what to do about another root. Only an agent that runs can take a
// new one, so there is nothing to wait for without its program.
func (h linuxHost) advice(silent bool) string {
	if linuxMissing(h.paths.cli) {
		return "The program of the agent is not installed any more, so the agent cannot take a new root. " + linuxReleaseStep(silent)
	}
	return "If the agent belongs to the server or customer of this setup, it takes the new root by itself while it runs and has contact. " +
		"Check with systemctl status " + linuxServiceName + " that it runs, and under Agents in the console that this computer has contact. Run the setup again later.\n" +
		"To use the server of this setup instead, this computer first has to be released from the other server. " + linuxReleaseStep(silent)
}

// seen is what the questions of a setup are about: the identity of the agent, its
// root and its configuration.
func (h linuxHost) seen() string {
	var all strings.Builder
	for _, path := range []string{filepath.Join(h.paths.state, "identity.json"), h.paths.root, h.paths.config} {
		data, err := linuxReadPrivate(path, linuxJSONLimit)
		_, _ = fmt.Fprintln(&all, linuxDigest(data), err)
	}
	return all.String()
}

// otherServer compares the setup with the root that the agent of this host
// trusts, before anything is stopped or written. No server is asked about
// another root: an agent that runs takes a new root of its own by itself, never
// from a setup. other says what differs and otherRoot that it is the root, not
// a file that cannot be read. old is nil if the configuration cannot be used:
// the root still says whose agent it is. An error means that the server of this
// agent is not at its new address, or that a file cannot be read and nothing
// else proves that the agent belongs to the server of this setup.
func (h linuxHost) otherServer(ctx context.Context, c clock.Clock, config linuxConfig, old *linuxConfig, sha256 string, silent bool) (other string, otherRoot bool, err error) {
	path := filepath.Join(h.paths.state, "identity.json")
	joined := !linuxMissing(path)
	var id linuxIdentity
	unread := ""
	if joined && linuxLoadJSON(path, &id) != nil {
		id, unread = linuxIdentity{}, "its identity "+path+" cannot be read"
	}
	pem, err := linuxReadPrivate(h.paths.root, 16<<10)
	var t *linuxTransport
	if err == nil {
		t, err = openLinuxTransport(ctx, c, config, h.paths.state, pem, nil, linuxIdentity{Root: id.Root})
	}
	if err != nil {
		if !joined {
			return "", false, nil // an installation that did not come to its end
		}
		return "", false, fmt.Errorf("the root of the agent on this computer %s cannot be read, so the setup cannot tell which server the agent belongs to. Nothing was changed. "+
			"Restore the file from a backup and run the setup again. %s", h.paths.root, linuxReleaseStep(silent))
	}
	defer t.client.CloseIdleConnections()
	root := pki.Fingerprint(t.root)
	if root != sha256 && (unread != "" || old == nil) {
		if unread == "" {
			unread = "its configuration " + h.paths.config + " is missing or cannot be read"
		}
		return "", false, fmt.Errorf("the agent on this computer trusts another root certificate than this setup, and %s. Nothing was changed. "+
			"Restore the file from a backup if the agent has to stay with its server. %s", unread, linuxReleaseStep(silent))
	}
	if unread != "" {
		return unread, false, nil
	}
	if root != sha256 {
		return fmt.Sprintf("  The agent:  %s, root SHA-256 %s\n  This setup: %s, root SHA-256 %s\n", old.Server, root, config.Server, sha256), true, nil
	}
	if !joined || old == nil || old.Server == config.Server {
		return "", false, nil
	}
	// The address changed. Any answer over a connection that the root proves will do.
	ctx, cancel := clock.WithTimeout(ctx, requestBudget)
	defer cancel()
	if _, err = t.request(ctx, http.MethodGet, "setup/"+sha256, nil, nil, 0); err != nil {
		return "", false, fmt.Errorf("this computer already has an agent of the server at %s. %s does not answer as the server of this agent: %w. "+
			"Nothing was changed. Check the address and that this computer reaches it, then run the setup again", old.Server, config.Server, err)
	}
	return "", false, nil
}

// replace updates the agent of this host where it is. Its key, its identity and
// its local grants stay, so that the server knows it afterwards. Only an agent
// whose identity is of no more use starts again with a new key, after a yes.
// enrolled reports that it has an identity.
func (h linuxHost) replace(ctx context.Context, c clock.Clock, config linuxConfig, old *linuxConfig, again string, rootPEM, image []byte, silent bool, in *bufio.Reader, out io.Writer) (enrolled bool, err error) {
	registered := h.registered()
	// Neither a cancelled prompt nor a cancelled silent setup may leave the previous service stopped.
	restart := func(cause error) error {
		if !registered {
			return cause
		}
		recovery := context.WithoutCancel(ctx)
		if !silent { // somebody waits for the answer
			var cancel context.CancelFunc
			recovery, cancel = clock.WithTimeout(recovery, requestBudget)
			defer cancel()
		}
		if err := h.control(recovery, "start", linuxWatchdogPath, linuxServiceName); err != nil {
			if silent { // scripts can depend on the text
				return errors.Join(cause, err)
			}
			return errors.Join(cause, fmt.Errorf("could not restart the agent. Run sudo systemctl status %s: %w", linuxServiceName, err))
		}
		if errors.Is(cause, ErrInstallCancelled) {
			return fmt.Errorf("%w. Nothing was changed. The previous service was restarted", ErrInstallCancelled)
		}
		return cause
	}
	if registered {
		if h.control(ctx, "stop", linuxWatchdogPath, linuxWatchdogName, linuxServiceName) != nil {
			stopped := errors.New("could not stop the agent. Nothing was changed")
			switch {
			case ctx.Err() == nil:
				return false, stopped
			case silent:
				return false, restart(stopped)
			}
			return false, restart(ErrInstallCancelled)
		}
	}
	free, err := h.holdRoots(ctx, c)
	if err != nil {
		if silent {
			return false, fmt.Errorf("%w. Nothing was changed", restart(err))
		}
		return false, restart(fmt.Errorf("%w. Nothing was changed", err))
	}
	defer free()
	enrolled, aside, err := h.settle(ctx, c, config, old, again, silent, in, out)
	if err != nil {
		free()
		return false, restart(err)
	}
	if !silent && ctx.Err() != nil {
		free()
		return false, restart(ErrInstallCancelled)
	}
	linuxInstallProgress(silent, out)
	if aside != "" {
		// The pins of the publisher stay, and so does the newest key they led to.
		rotation := filepath.Join(h.paths.state, publisherRotationFile)
		accepted, unread := linuxReadPrivate(rotation, updates.SignatureLimit)
		if unread == nil {
			err = linuxAtomic(filepath.Join(h.paths.configDir, publisherRotationFile), accepted, 0600)
		} else if !errors.Is(unread, os.ErrNotExist) {
			err = fmt.Errorf("%s cannot be read: %w. Nothing was changed", rotation, unread)
		}
		// The receipts of trusted roots go first, so that they never lie beside another
		// identity. Then the state: without it, the setup can run again at any point.
		moves := []string{h.paths.roots, h.paths.state, h.paths.root}
		if old == nil {
			moves = append(moves, h.paths.config)
		}
		for _, path := range moves {
			if err == nil && !linuxMissing(path) {
				err = os.Rename(path, path+aside)
			}
		}
		if err == nil {
			err = h.directory(h.paths.state, true, true)
		}
	}
	if err == nil {
		err = h.write(ctx, config, rootPEM, image)
	}
	free()
	if err != nil {
		return enrolled, restart(err)
	}
	if !linuxMissing(filepath.Join(h.paths.state, "identity.json")) {
		err = h.manage(ctx, "start", linuxServiceName)
	}
	return enrolled, err
}

// settle decides whether the agent goes on with what it has. If not, aside is
// the ending under which that is kept. again says why not if that is known.
func (h linuxHost) settle(ctx context.Context, c clock.Clock, config linuxConfig, old *linuxConfig, again string, silent bool, in *bufio.Reader, out io.Writer) (enrolled bool, aside string, err error) {
	p := h.paths
	unlock, err := linuxTryLock(filepath.Join(p.state, "service.lock"))
	if err != nil {
		return false, "", errors.New("the agent service is still running. Nothing was changed")
	}
	defer unlock()
	why := "its configuration is missing or cannot be read"
	if old != nil {
		// After a release was undone, nothing is left that could run it.
		if h.registered() && !linuxMissing(filepath.Join(p.state, "update-ready")) {
			return false, "", errors.New("an update of this agent is running. Wait a few minutes and run the setup again. Nothing was changed")
		}
		if why = again; why != "" {
		} else if why = "its name is " + old.Hostname + ", not " + config.Hostname; old.Hostname == config.Hostname {
			enrolled, why = h.checkIdentity(ctx, c, config, out)
		}
	}
	if why == "" {
		// The setup replaces an update that did not come to its end.
		u := linuxUpdater{state: p.state}
		plan, _ := u.load()
		return enrolled, "", errors.Join(linuxRemove(u.path("update-ready")), u.clean(plan))
	}
	if old != nil {
		tx, err := linuxReadTransaction(filepath.Join(p.state, "files-pending.json"))
		phase := tx.Phase
		tx.zero()
		if !errors.Is(err, os.ErrNotExist) && phase != "applied" {
			return false, "", errors.New("a file change of this agent was interrupted. Run sudo vernimp-agent recover-files, then the setup again. Nothing was changed")
		}
	}
	if again == "" {
		again = "This agent cannot go on with its identity: " + why + "."
	}
	again += " To start again it needs a new key, and an administrator has to confirm this computer again under Agents."
	if silent {
		return false, "", errors.New(again + " To do that, " + linuxByHand + ". Nothing was changed")
	}
	aside = ".before-" + c.Now().UTC().Format("20060102T150405Z")
	if roots := h.trustedRoots(); roots != "" {
		again += "\n" + roots + "The agent does not remove them after it starts again either. The agent guide says how to do it by hand."
	}
	_, _ = fmt.Fprintf(out, "%s\nThe setup keeps the previous state in %s. Certificate files stay where they are.\nType yes to start again with a new key: ", again, p.state+aside)
	line, err := in.ReadSlice('\n')
	_, _ = fmt.Fprintln(out)
	if err != nil && !errors.Is(err, io.EOF) || string(bytes.TrimSpace(line)) != "yes" {
		return false, "", fmt.Errorf("%w. No files were replaced", ErrInstallCancelled)
	}
	return false, aside, nil
}

// checkIdentity asks the server once for an identity, as the agent itself does.
// why says that the one of this host will never do again. Everything else
// passes, or the console says what to do, and the agent goes on asking.
func (h linuxHost) checkIdentity(ctx context.Context, c clock.Clock, config linuxConfig, out io.Writer) (enrolled bool, why string) {
	state := h.paths.state
	if linuxMissing(filepath.Join(state, "identity.json")) {
		return false, ""
	}
	key, id, err := linuxLoadIdentity(state)
	if err == nil && id.pending() {
		return false, ""
	}
	root, rootErr := linuxReadPrivate(h.paths.root, 16<<10)
	if err = errors.Join(err, rootErr); err != nil {
		return false, "its key or its identity cannot be read"
	}
	ctx, cancel := clock.WithTimeout(ctx, requestBudget)
	defer cancel()
	t, err := openLinuxTransport(ctx, c, config, state, root, key, id)
	if err != nil {
		return false, "its key or its identity cannot be read"
	}
	defer func() { t.client.CloseIdleConnections() }()
	answer, err := t.receiveIdentity(ctx, "renew")
	said := "The server did not give a usable answer. The agent goes on asking."
	switch {
	case err != nil:
	case answer.Failure == "clock":
		said = "The clock of this computer is " + clock.Off(time.Duration(answer.ClockOffset)*time.Second) + " the server's. Correct the time. The agent then goes on by itself."
	case t.foreign:
		return false, "it trusts another server than the one at " + config.Server
	case answer.Status == http.StatusUnauthorized:
		return false, "the server refuses its key. Check in the console that this computer was removed there. If only its tenant is suspended, stop here: the agent goes on when the tenant is active again"
	case answer.Status == http.StatusConflict:
		said = "An administrator has to compare and resume this computer. Open " + config.Hostname + " under Agents in the console. The agent then gets a new identity by itself."
	case answer.Status == http.StatusForbidden:
		said = "The server refuses requests from the address of this computer. Allow the address in the console. The agent goes on asking."
	case answer.Status == http.StatusOK:
		said = "The agent has an identity until " + answer.Expiry.UTC().Format(time.RFC3339) + "."
	}
	_, _ = fmt.Fprintln(out, said)
	return true, ""
}
