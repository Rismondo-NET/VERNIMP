package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/linuxservices"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

const (
	linuxDocker = "/usr/bin/docker"
	// The address is always given, so that neither a context of the root
	// account nor a variable sends the command to another host.
	linuxDockerHost = "unix:///run/docker.sock"
	// The unit that runs these steps ends after 30 seconds. A container has at
	// most half of that to stop.
	linuxContainerSettle = 3 * time.Second
	// linuxContainerDown is how soon after its restart a container has to end
	// for the way back to start it again.
	linuxContainerDown = time.Minute
	linuxInspectLimit  = 1 << 20
	linuxQuadletLimit  = 64 << 10
)

var linuxContainerID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// linuxContainer is what a root administrator allowed. Compose replaces a
// container under the same name on every change, so there the project and the
// service count. Any other container counts by its ID.
type linuxContainer struct {
	ID      string `json:"id,omitempty"`
	Project string `json:"compose_project,omitempty"`
	Service string `json:"compose_service,omitempty"`
	Quadlet string `json:"quadlet,omitempty"` // Podman, restarted through its unit
}

// containerGrant reports whether the grant fits this unit name.
func (u linuxUnit) containerGrant(name string) bool {
	c := u.Container
	if c == nil || u.Profile != linuxbinding.Generic || u.Action != "restart" || u.Service != "" || u.HAProxyConfig != "" || len(u.Test) != 0 {
		return false
	}
	if c.Quadlet != "" {
		return c.ID == "" && c.Project == "" && c.Service == "" && linuxservices.QuadletUnit(name) && linuxQuadletPath(c.Quadlet)
	}
	return linuxservices.ContainerName(name) != "" && linuxContainerID.MatchString(c.ID) && (c.Project == "") == (c.Service == "")
}

func linuxQuadletPath(name string) bool {
	return linuxClean(name) && path.Dir(name) == linuxservices.QuadletDir && path.Ext(name) == ".container"
}

// same reports whether this is the container that was allowed.
func (c linuxContainer) same(now linuxContainer) bool {
	if c.Quadlet != "" || c.Project != "" {
		c.ID, now.ID = "", ""
	}
	return c == now
}

// containerStep finds the grant of a container behind an instance of the root
// service, and whether the instance is the restart or the check before it.
func (c linuxConfig) containerStep(instance string) (name string, activate bool) {
	for name, unit := range c.Units {
		if unit.Container == nil {
			continue
		}
		if activate = linuxActivationInstance(name) == instance; activate || linuxConfigTestInstance(name) == instance {
			return name, activate
		}
	}
	return "", false
}

// linuxContainers runs only as root, from the command line or from the root
// service. The agent process never talks to a container engine.
type linuxContainers struct {
	clock clock.Clock
	state string
	root  string // of the host, for tests
	show  func(context.Context, []string) ([]byte, error)
	run   func(context.Context, []string) error
}

type linuxContainerStatus struct {
	linuxContainer
	up     bool // runs, or its engine restarts it again and again
	steady bool // runs and is not restarted
	ended  time.Time
	failed bool // systemd saw the unit fail, which no administrator orders
	mounts []linuxservices.Mount
}

func (l linuxContainers) docker(name string, args ...string) []string {
	return append(append([]string{linuxDocker, "--host", linuxDockerHost, "container"}, args...), "--", name)
}

func (l linuxContainers) status(ctx context.Context, unit string, quadlet bool) (linuxContainerStatus, error) {
	if quadlet {
		return l.quadlet(ctx, unit)
	}
	return l.inspect(ctx, linuxservices.ContainerName(unit))
}

// inspect asks Docker for one container. Docker also accepts the start of an
// ID in place of a name, so the name in the answer has to be the one asked for.
func (l linuxContainers) inspect(ctx context.Context, name string) (linuxContainerStatus, error) {
	var out linuxContainerStatus
	raw, err := l.show(ctx, l.docker(name, "inspect"))
	defer clear(raw) // it also holds the environment of the container
	if err != nil {
		return out, errors.New("Docker does not know a container with this name, or does not answer")
	}
	var found []struct {
		ID, Name string
		State    struct {
			Running, Paused, Restarting, Dead bool
			FinishedAt                        time.Time
		}
		Config linuxservices.DockerConfig
		Mounts []struct{ Type, Source, Destination string }
	}
	if len(raw) > linuxInspectLimit || json.Unmarshal(raw, &found) != nil || len(found) != 1 || !linuxContainerID.MatchString(found[0].ID) {
		return out, errors.New("the answer of Docker is not understood")
	}
	c := found[0]
	if c.Name != "/"+name {
		return out, errors.New("Docker does not know a container with this name")
	}
	if blocker := c.Config.Blocker(); blocker != "" {
		return out, errors.New(linuxBlockerText(blocker))
	}
	labels := c.Config.Labels
	if strings.EqualFold(labels.OneOff, "true") {
		return out, errors.New("the container is a single run of docker compose")
	}
	out.linuxContainer = linuxContainer{ID: c.ID, Project: labels.Project, Service: labels.Service}
	out.up = (c.State.Running || c.State.Restarting) && !c.State.Paused && !c.State.Dead
	out.steady = out.up && !c.State.Restarting
	out.ended = c.State.FinishedAt
	for _, m := range c.Mounts {
		if m.Type != "bind" {
			m.Source = ""
		}
		out.mounts = append(out.mounts, linuxservices.Mount{Source: m.Source, Destination: m.Destination})
	}
	return out, nil
}

// quadlet asks systemd for the unit that Podman made from a .container file.
func (l linuxContainers) quadlet(ctx context.Context, unit string) (linuxContainerStatus, error) {
	var out linuxContainerStatus
	raw, err := l.show(ctx, []string{linuxSystemctl, "--no-ask-password", "show", "--property=LoadState,ActiveState,SubState,SourcePath", "--", unit})
	if err != nil {
		return out, errors.New("systemd did not answer")
	}
	values := make(map[string]string)
	for line := range strings.SplitSeq(string(raw), "\n") {
		if field, value, ok := strings.Cut(line, "="); ok {
			values[field] = value
		}
	}
	out.Quadlet = values["SourcePath"]
	if values["LoadState"] != "loaded" || !linuxQuadletPath(out.Quadlet) {
		return out, fmt.Errorf("the unit does not come from a .container file in %s", linuxservices.QuadletDir)
	}
	data, err := l.definition(out.Quadlet)
	if err != nil {
		return out, errors.New("the .container file cannot be read")
	}
	q := linuxservices.ParseQuadlet(out.Quadlet, data)
	if q.Unit != unit {
		return out, errors.New("the .container file belongs to another unit")
	}
	out.mounts = q.Mounts
	out.steady = values["ActiveState"] == "active"
	out.up = out.steady || values["SubState"] == "auto-restart"
	out.failed = values["ActiveState"] == "failed"
	return out, nil
}

func (l linuxContainers) definition(name string) ([]byte, error) {
	f, err := os.Open(filepath.Join(l.root, name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, linuxQuadletLimit+1))
	if err == nil && len(data) > linuxQuadletLimit {
		err = errors.New("the file is too large")
	}
	return data, err
}

// allow describes the container for a new grant. The name and the kind come
// from the root administrator, everything else from the host.
func (l linuxContainers) allow(ctx context.Context, unit string, quadlet bool) (linuxUnit, error) {
	ctx, cancel := clock.WithTimeout(ctx, requestBudget)
	defer cancel()
	now, err := l.status(ctx, unit, quadlet)
	if err != nil {
		return linuxUnit{}, err
	}
	out := linuxUnit{Profile: linuxbinding.Generic, Action: "restart", Container: &now.linuxContainer}
	if !out.containerGrant(unit) {
		return linuxUnit{}, errLinuxUnit
	}
	return out, nil
}

// linuxRestarted records that a delivery restarted a container. If the
// container did not survive that, the way back may start it once more.
type linuxRestarted struct {
	Unit    string    `json:"unit"`
	ID      string    `json:"id,omitempty"`
	Binding string    `json:"binding_sha256"`
	From    string    `json:"from"`
	To      string    `json:"to"`
	At      time.Time `json:"at"`
}

func (l linuxContainers) record() string {
	return filepath.Join(l.state, "container-restarted.json")
}

// ours reports whether a container is down because a delivery restarted it
// and this step takes that delivery back.
func (l linuxContainers) ours(now linuxContainerStatus, unit string, tx linuxTransaction, activate bool) bool {
	var last linuxRestarted
	if linuxLoadJSON(l.record(), &last) != nil || last.Unit != unit || last.ID != now.ID || last.Binding != linuxDigest([]byte(tx.Binding)) {
		return false
	}
	back := last.From == tx.To && last.To == tx.From
	// The agent repeats the restart with the previous files after a failed one.
	// There is no check before that, so only the restart can be the same.
	if again := last.From == tx.From && last.To == tx.To; !back && !(again && activate) {
		return false
	}
	return now.failed || !now.ended.Before(last.At) && now.ended.Sub(last.At) <= linuxContainerDown
}

// step is the check before the restart, or the restart. It works only for the
// delivery that waits for it, so starting the root service by hand does nothing.
func (l linuxContainers) step(ctx context.Context, unit string, allowed linuxContainer, activate bool, out io.Writer) error {
	what, failed := "check", errLinuxContainer
	if activate {
		what, failed = "restart", errLinuxActivation
	}
	refuse := func(cause string) error {
		// The cause holds no text from the container engine.
		_, _ = fmt.Fprintf(out, "Container %s refused for %s: %s.\n", what, unit, cause)
		return failed
	}
	tx, err := linuxReadTransaction(filepath.Join(l.state, "files-pending.json"))
	defer tx.zero()
	if err != nil || tx.Unit != unit || tx.Phase != map[bool]string{false: "writing", true: "activating"}[activate] {
		return refuse("no delivery waits for it")
	}
	now, err := l.status(ctx, unit, allowed.Quadlet != "")
	if err != nil {
		return refuse(err.Error())
	}
	if !allowed.same(now.linuxContainer) {
		return refuse("it is not the container that was allowed. Check it and allow it again")
	}
	for _, change := range tx.Changes {
		if !linuxservices.Mounted(change.Path, now.mounts) {
			return refuse("it does not read every file of this delivery from a bind mount")
		}
	}
	if !now.up && !l.ours(now, unit, tx, activate) {
		return refuse("it does not run, and a delivery does not start it")
	}
	if !activate {
		_, _ = fmt.Fprintln(out, "Container check passed.")
		return nil
	}
	if err := linuxWriteJSON(l.record(), linuxRestarted{unit, now.ID, linuxDigest([]byte(tx.Binding)), tx.From, tx.To, l.clock.Now().UTC()}); err != nil {
		return refuse("the restart cannot be recorded")
	}
	// Docker gets the ID, so a container that takes the name now is left alone.
	restart := []string{linuxSystemctl, "--no-ask-password", "restart", "--", unit}
	if allowed.Quadlet == "" {
		restart = l.docker(now.ID, "restart")
	}
	if l.run(ctx, restart) != nil {
		return refuse("the restart failed")
	}
	// Docker reports success as soon as the process exists.
	if err := l.clock.Sleep(ctx, linuxContainerSettle); err != nil {
		return refuse("the time was up")
	}
	after, err := l.status(ctx, unit, allowed.Quadlet != "")
	if err != nil || after.ID != now.ID || !after.steady {
		return refuse("it does not run after the restart")
	}
	_, _ = fmt.Fprintln(out, "Container restarted.")
	return nil
}
