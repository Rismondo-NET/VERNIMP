package installer

import (
	"errors"
	"fmt"
	"os/user"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func hostCommandEnvironment(program string, args []string) ([]string, error) {
	switch program {
	case "/usr/bin/systemd-run":
		if !slices.Equal(args, credentialProbeArgs()) && !slices.Equal(args, tenantProbeArgs()) && !approvedTenantUpgrade(args) && !approvedTenantConsole(args) {
			return nil, errors.New("unapproved transient service command")
		}
	case "/usr/bin/systemctl", "/usr/bin/timedatectl", "/usr/bin/systemd-detect-virt", "/usr/bin/getent", "/usr/sbin/useradd":
	case "/usr/bin/journalctl":
		if !slices.Equal(args, []string{"--unit=" + units[0], "--lines=10", "--output=cat", "--no-pager", "--quiet"}) {
			return nil, errors.New("unapproved journal command")
		}
	case "/usr/sbin/ufw", "/usr/bin/firewall-cmd":
		if !approvedFirewall(program, args) {
			return nil, errors.New("unapproved firewall command")
		}
	default:
		return nil, errors.New("unapproved installer host command")
	}
	if len(args) == 0 {
		return nil, errors.New("missing installer host command arguments")
	}
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "SYSTEMD_PAGER=cat", "SYSTEMD_COLORS=0"}, nil
}

func parseAccount(u *user.User, g *user.Group, line string) (owner, error) {
	uid, ue := strconv.Atoi(u.Uid)
	gid, ge := strconv.Atoi(u.Gid)
	if ue != nil || ge != nil || uid <= 0 || gid <= 0 || g.Gid != u.Gid || g.Name != account {
		return owner{}, errors.New("the service name does not have a matching non-root user and primary group")
	}
	fields := strings.Split(line, ":")
	if strings.ContainsAny(line, "\r\n") || len(fields) != 7 || fields[0] != account || fields[2] != u.Uid || fields[3] != u.Gid || path.Base(fields[6]) != "nologin" || !path.IsAbs(fields[6]) {
		return owner{}, errors.New("the service account must be a dedicated nologin account")
	}
	return owner{uid, gid}, nil
}

func parseUnit(output string, err error) (unitState, error) {
	var u unitState
	for _, line := range strings.Split(output, "\n") {
		key, val, _ := strings.Cut(line, "=")
		switch key {
		case "LoadState":
			u.load = val
		case "ActiveState":
			u.active = val
		case "UnitFileState":
			u.enabled = val
		case "FragmentPath":
			u.fragment = val
		}
	}
	if err != nil && !(u.load == "not-found" && u.active == "inactive") {
		return unitState{}, err
	}
	if u.load == "" || u.active == "" {
		return unitState{}, errors.New("systemd did not report an observable unit state")
	}
	return u, nil
}

func initFailure(err error) error {
	// As in the server logger, reject structured errors carrying vault.Secret.
	// Quoting the remaining public diagnostic keeps control characters inert.
	if vault.ContainsSecret(err) {
		return errors.New("first initialization failed; diagnostic contained a secret and was withheld")
	}
	quoted := strconv.QuoteToGraphic(err.Error())
	return fmt.Errorf("first initialization failed: %s", quoted[1:len(quoted)-1])
}

// UnitStatus is what the updater needs to know about one managed systemd unit
// to tell "the helper is still running" from "the helper failed" from "systemd
// did not run it at all": a unit whose condition does not hold starts nothing
// and exits cleanly.
type UnitStatus struct {
	Load, Active, Result, Fragment string
	// Condition is ConditionResult of the last start: "yes" or "no".
	Condition string
	// Invocation changes on every activation that actually began.
	Invocation string
	// ExecStatus is ExecMainStatus of the last run.
	ExecStatus int
}

const unitStatusProperties = "LoadState,ActiveState,Result,FragmentPath,ConditionResult,InvocationID,ExecMainStatus"

// parseUnitStatus reads `systemctl show` output for unitStatusProperties. Every
// property must be present once: a missing one is an error, not a default.
func parseUnitStatus(output string) (UnitStatus, error) {
	var u UnitStatus
	seen := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		key, val, ok := strings.Cut(line, "=")
		if !ok || seen[key] {
			continue
		}
		seen[key] = true
		switch key {
		case "LoadState":
			u.Load = val
		case "ActiveState":
			u.Active = val
		case "Result":
			u.Result = val
		case "FragmentPath":
			u.Fragment = val
		case "ConditionResult":
			u.Condition = val
		case "InvocationID":
			u.Invocation = val
		case "ExecMainStatus":
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 || n > 255 {
				return UnitStatus{}, errors.New("unusable unit exit status")
			}
			u.ExecStatus = n
		}
	}
	for _, k := range strings.Split(unitStatusProperties, ",") {
		if !seen[k] {
			return UnitStatus{}, errors.New("incomplete unit status")
		}
	}
	return u, nil
}
