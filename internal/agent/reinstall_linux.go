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
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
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

// replace updates the agent of this host where it is. Its key, its identity and
// its local grants stay, so that the server knows it afterwards. Only an agent
// whose identity is of no more use starts again with a new key, after a yes.
// enrolled reports that it has an identity.
func (h linuxHost) replace(ctx context.Context, c clock.Clock, config linuxConfig, old *linuxConfig, rootPEM, image []byte, silent bool, in *bufio.Reader, out io.Writer) (enrolled bool, err error) {
	unlock, err := h.lock(ctx, c)
	if err != nil {
		return false, err
	}
	defer unlock()
	registered := h.registered()
	if registered {
		if h.manage(ctx, "stop", linuxWatchdogPath, linuxWatchdogName, linuxServiceName) != nil {
			return false, errors.New("could not stop the agent. Nothing was changed")
		}
	}
	enrolled, aside, err := h.settle(ctx, c, config, old, silent, in, out)
	if err == nil && aside != "" {
		// The state goes first: without it, the setup can run again at any point.
		moves := []string{h.paths.state, h.paths.root}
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
	switch {
	case err != nil && registered:
		err = errors.Join(err, h.manage(ctx, "start", linuxWatchdogPath, linuxServiceName))
	case err == nil && !linuxMissing(filepath.Join(h.paths.state, "identity.json")):
		err = h.manage(ctx, "start", linuxServiceName)
	}
	return enrolled, err
}

// settle decides whether the agent goes on with what it has. If not, aside is
// the ending under which that is kept.
func (h linuxHost) settle(ctx context.Context, c clock.Clock, config linuxConfig, old *linuxConfig, silent bool, in *bufio.Reader, out io.Writer) (enrolled bool, aside string, err error) {
	p := h.paths
	unlock, err := linuxTryLock(filepath.Join(p.state, "service.lock"))
	if err != nil {
		return false, "", errors.New("the agent service is still running. Nothing was changed")
	}
	defer unlock()
	why := "its configuration is missing or cannot be read"
	if old != nil {
		if !linuxMissing(filepath.Join(p.state, "update-ready")) {
			return false, "", errors.New("an update of this agent is running. Wait a few minutes and run the setup again. Nothing was changed")
		}
		if why = "its name is " + old.Hostname + ", not " + config.Hostname; old.Hostname == config.Hostname {
			enrolled, why = h.checkIdentity(ctx, c, config, out)
		}
	}
	if why == "" {
		// The setup replaces an update that did not come to its end.
		u := linuxUpdater{state: p.state}
		plan, _ := u.load()
		return enrolled, "", u.clean(plan)
	}
	if old != nil {
		tx, err := linuxReadTransaction(filepath.Join(p.state, "files-pending.json"))
		phase := tx.Phase
		tx.zero()
		if !errors.Is(err, os.ErrNotExist) && phase != "applied" {
			return false, "", errors.New("a file change of this agent was interrupted. Run sudo vernimp-agent recover-files, then the setup again. Nothing was changed")
		}
	}
	again := "This agent cannot go on with its identity: " + why + ". To start again it needs a new key, and an administrator has to confirm this host again under Agents."
	if silent {
		return false, "", errors.New(again + " Run the setup without --silent to do that. Nothing was changed")
	}
	aside = ".before-" + c.Now().UTC().Format("20060102T150405Z")
	_, _ = fmt.Fprintf(out, "%s\nThe setup keeps the previous state in %s. Certificate files stay where they are.\nType yes to start again with a new key: ", again, p.state+aside)
	line, err := in.ReadSlice('\n')
	_, _ = fmt.Fprintln(out)
	if err != nil && !errors.Is(err, io.EOF) || string(bytes.TrimSpace(line)) != "yes" {
		return false, "", errors.New("installation cancelled. Nothing was changed")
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
		said = "The clock of this host is " + clock.Off(time.Duration(answer.ClockOffset)*time.Second) + " the server's. Correct the time. The agent then goes on by itself."
	case t.foreign:
		return false, "it trusts another server than the one at " + config.Server
	case answer.Status == http.StatusUnauthorized:
		return false, "the server refuses its key. Check in the console that this host was removed there. If only its tenant is suspended, stop here: the agent goes on when the tenant is active again"
	case answer.Status == http.StatusConflict:
		said = "An administrator has to compare and resume this computer. Open " + config.Hostname + " under Agents in the console. The agent then gets a new identity by itself."
	case answer.Status == http.StatusForbidden:
		said = "The server refuses requests from the address of this host. Allow the address in the console. The agent goes on asking."
	case answer.Status == http.StatusOK:
		said = "The agent has an identity until " + answer.Expiry.UTC().Format(time.RFC3339) + "."
	}
	_, _ = fmt.Fprintln(out, said)
	return true, ""
}
