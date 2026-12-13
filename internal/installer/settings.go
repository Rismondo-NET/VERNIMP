package installer

// The repository and device policy share a record. The inventory policy
// has its own record (scan_settings.go).

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// settingsPath is the installer's record of these settings. It is a separate
// file so that an updater built before it existed still decodes the install
// state and the names record. Absent means neither setting was ever recorded.
const settingsPath = configDir + "/server-settings.json"

type serverSettings struct {
	UpdateRepository string   `json:"update_repository"`
	DeviceAllowCIDRs []string `json:"device_allow_cidrs"`
}

func (a serverSettings) equal(b serverSettings) bool {
	return a.UpdateRepository == b.UpdateRepository && slices.Equal(a.DeviceAllowCIDRs, b.DeviceAllowCIDRs)
}

func (a serverSettings) empty() bool { return a.equal(serverSettings{}) }

func settingsOf(cfg app.Config) serverSettings {
	return serverSettings{UpdateRepository: cfg.UpdateRepository, DeviceAllowCIDRs: cfg.DeviceAllowCIDRs}
}

func (a serverSettings) applyTo(cfg *app.Config) {
	cfg.UpdateRepository, cfg.DeviceAllowCIDRs = a.UpdateRepository, a.DeviceAllowCIDRs
}

// settingsAnswers are the keys of an answers file that name these settings. A
// key that is absent keeps what is there; an empty value clears it.
type settingsAnswers struct {
	UpdateRepository *string   `json:"update_repository"`
	DeviceAllowCIDRs *[]string `json:"device_allow_cidrs"`
	scanSettings
}

func (a settingsAnswers) given() bool {
	return a.UpdateRepository != nil || a.DeviceAllowCIDRs != nil || a.ScanAllowCIDRs != nil
}

func (a settingsAnswers) apply(s serverSettings) serverSettings {
	if a.UpdateRepository != nil {
		s.UpdateRepository = strings.TrimSpace(*a.UpdateRepository)
	}
	if a.DeviceAllowCIDRs != nil {
		list := make([]string, 0, len(*a.DeviceAllowCIDRs))
		for _, entry := range *a.DeviceAllowCIDRs {
			list = append(list, strings.TrimSpace(entry))
		}
		s.DeviceAllowCIDRs = list
	}
	return s
}

// validateSettings applies the server's own rules to the settings, against the
// other address lists of cfg, so that nothing is written that stops the server
// from starting.
func validateSettings(cfg app.Config, s serverSettings) error {
	if s.UpdateRepository != "" && !updates.ValidRepository(s.UpdateRepository) {
		return errors.New("update_repository must be empty or the owner/name of a GitHub repository")
	}
	var envs authz.Environments
	for _, l := range []struct {
		name    string
		entries []string
		into    *netguard.AddressList
	}{
		{"lab_networks", cfg.LabNetworks, &envs.LabDevices},
		{"staging_device_networks", cfg.StagingDeviceNetworks, &envs.StagingDevices},
		{"device_allow_cidrs", s.DeviceAllowCIDRs, &envs.ProductionDevices},
	} {
		list, err := netguard.ParseAddressList(l.entries)
		if err != nil {
			return fmt.Errorf("%s: %w", l.name, err)
		}
		*l.into = list
	}
	_, err := envs.Validated()
	return err
}

func (c *command) readSettings() (serverSettings, error) {
	var s serverSettings
	raw, err := c.host.readTrusted(settingsPath, maxManifest, rootPrivate("the server settings record is not a root-owned private file; inspect it before continuing"))
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if decode(raw, &s) != nil {
		return s, errors.New("the server settings record is invalid; inspect it before continuing")
	}
	return s, nil
}

func (c *command) writeSettings(s serverSettings) error {
	data := jsonFile(s)
	if len(data) > maxManifest {
		return errors.New("the server settings record exceeds its size limit")
	}
	return c.host.write(settingsPath, data, 0o600, rootOwner)
}

// freshSet is what a new installation records. update_repository defaults to
// the public release repository when the answers leave it out or there are no
// answers; an explicit empty value turns updates off and another owner/name is
// kept. Only a new installation gets the default: resume, upgrade and
// reconfigure keep the recorded value, and an absent record stays off.
func freshSet(named settingsAnswers) serverSettings {
	return named.apply(serverSettings{UpdateRepository: updates.PublicRepository})
}

// freshSettings is the record a new installation starts with: nil when there is
// nothing to record and nothing stale to replace.
func (c *command) freshSettings(named settingsAnswers) (*serverSettings, error) {
	set := freshSet(named)
	if set.empty() {
		if _, err := c.host.inspect(settingsPath); errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		} else if err != nil {
			return nil, err
		}
	}
	return &set, nil
}

func showRepository(repository string) string {
	if repository == "" {
		return `"" (updates off)`
	}
	if !updates.ValidRepository(repository) {
		return "(a value that is not shown: it is not owner/name)"
	}
	return fmt.Sprintf("%q", repository)
}

func (c *command) showSettings(label string, s serverSettings) {
	c.say("  %s: update_repository %s, device_allow_cidrs %q\n", label, showRepository(s.UpdateRepository), s.DeviceAllowCIDRs)
}

func (c *command) explainSettings(before, after serverSettings) {
	// The public repository is read without a token.
	if before.UpdateRepository != after.UpdateRepository && after.UpdateRepository != "" && !updates.IsPublicRepository(after.UpdateRepository) {
		c.say("Note: a stored release read token belongs to the repository it was stored for; store it again in the console.\n")
	}
	if !slices.Equal(before.DeviceAllowCIDRs, after.DeviceAllowCIDRs) {
		c.say("Note: device_allow_cidrs is the list of addresses production devices and probed endpoints may have; an address that is not listed is refused.\n")
	}
}

// addUpdateSource adds the preflight line that shows the update source an
// installation will use.
func addUpdateSource(add func(sev, what, action string), set serverSettings, recorded bool) {
	what := "New installation: update_repository " + showRepository(set.UpdateRepository) + "."
	if recorded {
		what = "Recorded installation: update_repository " + showRepository(set.UpdateRepository) + "."
	}
	switch {
	case set.UpdateRepository == "":
		add("INFO", what, "Release discovery stays off; reconfigure can set a repository later.")
	case updates.IsPublicRepository(set.UpdateRepository):
		add("INFO", what, `Public releases need no token. Answer update_repository "" to install with updates off; reconfigure changes it later.`)
	default:
		add("INFO", what, "For a private repository, store a release read token in the console after installation.")
	}
}
