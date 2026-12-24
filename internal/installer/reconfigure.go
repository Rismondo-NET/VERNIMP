package installer

// Changing the console's names after install. Only allowed_hosts, public_url,
// update_repository, device_allow_cidrs and scan_allow_cidrs can change here:
// the listener, the data paths, the key and the TLS files are the identity of
// the installation and are compared, never written.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
)

// namesPath is the installer's record of public_url and the journal of a change
// of names. allowed_hosts is recorded in the install state; this record is a
// separate file so that an updater built before it existed still decodes the
// state. Absent means public_url was never changed: install writes it empty.
const namesPath = configDir + "/console-names.json"

type consoleNames struct {
	AllowedHosts []string `json:"allowed_hosts"`
	PublicURL    string   `json:"public_url"`
}

func (n consoleNames) equal(o consoleNames) bool {
	return slices.Equal(n.AllowedHosts, o.AllowedHosts) && n.PublicURL == o.PublicURL
}

func namesOf(cfg app.Config) consoleNames {
	return consoleNames{AllowedHosts: cfg.AllowedHosts, PublicURL: cfg.PublicURL}
}

// namesChange is a confirmed change that has not been finished. From is what the
// configuration held, To what it will hold.
type namesChange struct {
	Started string       `json:"started"`
	From    consoleNames `json:"from"`
	To      consoleNames `json:"to"`
	// Settings is present only when the change touches update_repository or
	// device_allow_cidrs, so that a change of names alone is journalled in the
	// form earlier releases read.
	Settings *settingsChange `json:"settings,omitempty"`
	Scan     *scanChange     `json:"scan,omitempty"`
}

func (change namesChange) scanOnly() bool {
	return change.Scan != nil && change.Scan.Only
}

type settingsChange struct {
	From serverSettings `json:"from"`
	To   serverSettings `json:"to"`
}

type namesRecord struct {
	PublicURL string       `json:"public_url"`
	Pending   *namesChange `json:"pending,omitempty"`
}

func (c *command) readNames() (namesRecord, error) {
	var rec namesRecord
	raw, err := c.host.readTrusted(namesPath, maxManifest, rootPrivate("the console names record is not a root-owned private file; inspect it before continuing"))
	if errors.Is(err, fs.ErrNotExist) {
		return rec, nil
	}
	if err != nil {
		return rec, err
	}
	if decode(raw, &rec) != nil {
		return rec, errors.New("the console names record is invalid; inspect it before continuing")
	}
	return rec, nil
}

func (c *command) writeNames(rec namesRecord) error {
	data := jsonFile(rec)
	if len(data) > maxManifest {
		return errors.New("the console names record exceeds its size limit")
	}
	return c.host.write(namesPath, data, 0o600, rootOwner)
}

type serverConfig struct {
	app.Config
	raw []byte
	st  fileState
}

// retainedConfig reads the managed configuration: a regular file that only root
// can write, holding keys the server knows.
func (c *command) retainedConfig() (serverConfig, error) {
	var cfg serverConfig
	if err := c.host.trustedParent(configPath); err != nil {
		return cfg, err
	}
	unsafe := errors.New("retained configuration is missing or unsafe; inspect it before resuming")
	var st fileState
	raw, err := c.host.readTrusted(configPath, 1<<20, func(opened fileState) error {
		st = opened
		if !st.mode.IsRegular() || st.owner.uid != 0 || st.mode.Perm()&0o022 != 0 || st.links != 1 {
			return unsafe
		}
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return cfg, unsafe
	}
	if err != nil {
		return cfg, err
	}
	if decode(raw, &cfg.Config) != nil {
		return cfg, errors.New("retained configuration is not a server configuration; inspect it before resuming")
	}
	cfg.raw, cfg.st = raw, st
	return cfg, nil
}

// checkIdentity compares everything that identifies the installation and names
// each line that differs with the value it needs. The console's names are
// deliberately not part of it.
func checkIdentity(cfg app.Config, a Answers) error {
	want := a.config()
	var lines []string
	for _, v := range []struct{ key, is, want string }{
		{"listen", cfg.Listen, want.Listen},
		{"database", cfg.Database, want.Database},
		{"kek_source_file", cfg.KEKSourceFile, keyPath},
		{"kek_file", cfg.KEKFile, want.KEKFile},
		{"tls_cert", cfg.TLSCert, ""},
		{"tls_key", cfg.TLSKey, ""},
	} {
		if v.is != v.want {
			lines = append(lines, fmt.Sprintf("%q: %q", v.key, v.want))
		}
	}
	if lines == nil {
		return nil
	}
	advice := ""
	if cfg.TLSCert != "" || cfg.TLSKey != "" {
		advice = ". From its next start, the server uses a certificate of VERNIMP for the console. You can choose another one in the console's settings"
	}
	return fmt.Errorf("%s was edited by hand and no longer fits this installation. Put back %s and run the command again%s", configPath, strings.Join(lines, ", "), advice)
}

// validateNames applies the rules of install to allowed_hosts and the server's
// own rule to public_url, and returns both as they are to be written.
func validateNames(base Answers, n consoleNames) (consoleNames, error) {
	if len(n.AllowedHosts) == 0 {
		return n, errors.New("allowed_hosts must name at least one console host name or address")
	}
	base.AllowedHosts = slices.Clone(n.AllowedHosts)
	if err := base.validate(); err != nil {
		return n, err
	}
	public, err := notify.PublicURL(n.PublicURL)
	if err != nil {
		return n, errors.New("public_url must be empty or an HTTPS origin such as https://console.example.net:8443, without credentials, path, query or fragment")
	}
	if public != "" {
		u, err := url.Parse(public)
		if err != nil {
			return n, errors.New("public_url cannot be read")
		}
		host := strings.ToLower(u.Hostname())
		if ip, err := netip.ParseAddr(host); err == nil {
			host = ip.Unmap().String()
		}
		if !slices.Contains(base.AllowedHosts, host) {
			return n, fmt.Errorf("the host of public_url (%q) is not in allowed_hosts; add it, or change or clear public_url", host)
		}
	}
	return consoleNames{AllowedHosts: base.AllowedHosts, PublicURL: public}, nil
}

// encodeName writes a new value in place of an old one: a list stays on one
// line, or on several, as it was.
func encodeName(value any, old []byte, indent string) ([]byte, error) {
	list, ok := value.([]string)
	if !ok {
		return json.Marshal(value)
	}
	if bytes.ContainsRune(old, '\n') {
		return json.MarshalIndent(list, indent, "  ")
	}
	parts := make([]string, len(list))
	for i, h := range list {
		b, err := json.Marshal(h)
		if err != nil {
			return nil, err
		}
		parts[i] = string(b)
	}
	return []byte("[" + strings.Join(parts, ", ") + "]"), nil
}

// setNames returns the configuration with other values of allowed_hosts and
// public_url. Only the bytes of those two values change; a missing key is added
// at the end. The result is decoded again and must differ from the original in
// these two settings alone.
func setNames(raw []byte, n consoleNames) ([]byte, error) {
	return spliceNames(raw, n, nil, nil, encodeName)
}

// spliceNames is setNames with the encoder of the new values, which a test
// replaces to show that a wrong edit is not written.
// A nil settings or scan change leaves those values byte-for-byte intact.
func spliceNames(raw []byte, n consoleNames, st *serverSettings, scan *scanChange, encode func(any, []byte, string) ([]byte, error)) ([]byte, error) {
	var want app.Config
	if err := decode(raw, &want); err != nil {
		return nil, errors.New("the configuration cannot be read")
	}
	type span struct{ start, end int }
	found := map[string]span{}
	d := json.NewDecoder(bytes.NewReader(raw))
	if _, err := d.Token(); err != nil {
		return nil, errors.New("the configuration cannot be read")
	}
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		var value json.RawMessage
		if err != nil || !ok || d.Decode(&value) != nil {
			return nil, errors.New("the configuration cannot be read")
		}
		end := int(d.InputOffset())
		// The decoder matches keys without regard to case, so this does too.
		for _, name := range []string{"allowed_hosts", "public_url", "update_repository", "device_allow_cidrs", "scan_allow_cidrs"} {
			if !strings.EqualFold(key, name) {
				continue
			}
			if _, twice := found[name]; twice {
				return nil, fmt.Errorf("the configuration has the key %s twice; remove one before changing it", name)
			}
			found[name] = span{end - len(value), end}
		}
	}

	values := map[string]any{}
	if !slices.Equal(want.AllowedHosts, n.AllowedHosts) {
		values["allowed_hosts"] = n.AllowedHosts
	}
	if want.PublicURL != n.PublicURL {
		values["public_url"] = n.PublicURL
	}
	if scan != nil && !slices.Equal(want.ScanAllowCIDRs, scan.To) {
		want.ScanAllowCIDRs = append([]string{}, scan.To...)
		values["scan_allow_cidrs"] = want.ScanAllowCIDRs
	}
	if st != nil {
		if want.UpdateRepository != st.UpdateRepository {
			values["update_repository"] = st.UpdateRepository
			want.UpdateRepository = st.UpdateRepository
		}
		if !slices.Equal(want.DeviceAllowCIDRs, st.DeviceAllowCIDRs) {
			// An empty list is written as [], not null.
			list := append([]string{}, st.DeviceAllowCIDRs...)
			values["device_allow_cidrs"] = list
			want.DeviceAllowCIDRs = list
		}
	}

	out := slices.Clone(raw)
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	// Replace from the end so that earlier positions stay valid.
	slices.SortFunc(names, func(a, b string) int { return found[b].start - found[a].start })
	var missing []string
	for _, name := range names {
		at, ok := found[name]
		if !ok {
			missing = append(missing, name)
			continue
		}
		line := out[bytes.LastIndexByte(out[:at.start], '\n')+1 : at.start]
		indent := string(line[:len(line)-len(bytes.TrimLeft(line, " \t"))])
		value, err := encode(values[name], out[at.start:at.end], indent)
		if err != nil {
			return nil, err
		}
		out = slices.Concat(out[:at.start], value, out[at.end:])
	}
	slices.Sort(missing)
	for _, name := range missing {
		value, err := encode(values[name], nil, "  ")
		if err != nil {
			return nil, err
		}
		closing := bytes.LastIndexByte(out, '}')
		head := bytes.TrimRight(out[:closing], " \t\r\n")
		separator := ","
		if bytes.HasSuffix(head, []byte("{")) {
			separator = ""
		}
		out = slices.Concat(head, []byte(separator+"\n  \""+name+"\": "), value, []byte("\n"), out[closing:])
	}

	var got app.Config
	want.AllowedHosts, want.PublicURL = n.AllowedHosts, n.PublicURL
	if err := decode(out, &got); err != nil || !reflect.DeepEqual(got, want) {
		return nil, errors.New("the configuration could not be changed without altering other settings; nothing was written")
	}
	return out, nil
}

// showURL never prints a public_url that could carry credentials: the value may
// come from a file somebody edited by hand.
func showURL(raw string) string {
	if raw == "" {
		return `"" (not set)`
	}
	if u, err := url.Parse(raw); err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Contains(raw, "@") {
		return "(a value that is not shown: it is not a plain HTTPS origin)"
	}
	return fmt.Sprintf("%q", raw)
}

func (c *command) showNames(label string, n consoleNames) {
	c.say("  %s: allowed_hosts %q, public_url %s\n", label, n.AllowedHosts, showURL(n.PublicURL))
}

// namesDrift reports changes to recorded names or settings and unfinished work.
func (c *command) namesDrift(s *installState) error {
	drift := errors.New("console names or server settings drift found; review the findings. repair does not change them: use reconfigure")
	rec, err := c.readNames()
	if err != nil {
		c.say("Drift: %s: %v\n", namesPath, err)
		return drift
	}
	if rec.Pending != nil {
		c.say("Drift: %s: a reconfigure started %s is unfinished; run `vernimp-installer reconfigure` to finish it\n", namesPath, rec.Pending.Started)
		return drift
	}
	cfg, err := c.retainedConfig()
	if err != nil {
		c.say("Drift: %s: the console names cannot be compared with the record: %v\n", configPath, err)
		return drift
	}
	differs := false
	if !slices.Equal(cfg.AllowedHosts, s.Answers.AllowedHosts) {
		c.say("Drift: %s: allowed_hosts is %q, recorded %q\n", configPath, cfg.AllowedHosts, s.Answers.AllowedHosts)
		differs = true
	}
	if cfg.PublicURL != rec.PublicURL {
		c.say("Drift: %s: public_url is %s, recorded %s\n", configPath, showURL(cfg.PublicURL), showURL(rec.PublicURL))
		differs = true
	}
	recorded, err := c.readSettings()
	if err != nil {
		c.say("Drift: %s: %v\n", settingsPath, err)
		return drift
	}
	if cfg.UpdateRepository != recorded.UpdateRepository {
		c.say("Drift: %s: update_repository is %s, recorded %s\n", configPath, showRepository(cfg.UpdateRepository), showRepository(recorded.UpdateRepository))
		differs = true
	}
	if !slices.Equal(cfg.DeviceAllowCIDRs, recorded.DeviceAllowCIDRs) {
		c.say("Drift: %s: device_allow_cidrs is %q, recorded %q\n", configPath, cfg.DeviceAllowCIDRs, recorded.DeviceAllowCIDRs)
		differs = true
	}
	if c.scanDrift(cfg.ScanAllowCIDRs) {
		differs = true
	}
	if !differs {
		return nil
	}
	c.say("To record what is in the file: vernimp-installer reconfigure --adopt. To change the values: vernimp-installer reconfigure.\n")
	return drift
}

type reconfigureRequest struct {
	answers        string
	adopt          bool
	terminal       bool // standard input is a terminal: ask before changing anything
	allowNameFirst bool // --allow-name-first
}

// consoleNameRule refuses an allowed_hosts that can leave the console with no
// name that passes readiness. The internal CA may always sign the listen
// address, and may be unable to sign any other name: its limits are fixed when
// it is made. The address must be listed; it must also be first unless the
// operator says otherwise, because updaters of earlier releases ask by the
// first name only. hosts are validated names, as written to the configuration.
func consoleNameRule(listen string, hosts []string, allowNameFirst bool) error {
	address, err := netip.ParseAddrPort(listen)
	if err != nil {
		return errors.New("invalid listen address")
	}
	ip := address.Addr().String()
	if !slices.Contains(hosts, ip) {
		return fmt.Errorf("allowed_hosts %q does not contain the listen address %q. The internal CA can always sign that address, but may not be able to sign any other name here, so the console could be left with no name that passes the readiness check, and every update would roll back. Put %q first in allowed_hosts", hosts, ip, ip)
	}
	if hosts[0] != ip && !allowNameFirst {
		return fmt.Errorf("the first entry of allowed_hosts is %q, not the listen address %q. The internal CA can always sign the address, while a name may be outside its limits or be answered by a managed certificate; updaters of earlier releases check readiness by the first entry only, and every update would then roll back. Put %q first, or pass --allow-name-first", hosts[0], ip, ip)
	}
	return nil
}

// namesAnswers is the answers file of reconfigure. A key that is absent keeps
// the value in the configuration; an empty public_url clears it.
type namesAnswers struct {
	AllowedHosts *[]string `json:"allowed_hosts"`
	PublicURL    *string   `json:"public_url"`
	settingsAnswers
}

// readAnswersFile reads an --answers file. As root, the file that is read must
// be root's and writable by nobody else: its values are applied as given.
func (c *command) readAnswersFile(name string, asRoot bool) ([]byte, error) {
	refused := errors.New("the answers file must be a regular root-owned file that others cannot write (not a link)")
	if !asRoot {
		refused = errors.New("the answers file must be a regular file (not a link)")
	}
	data, err := c.host.readTrusted(name, 1<<16, func(st fileState) error {
		if !st.mode.IsRegular() || asRoot && (st.links != 1 || st.owner.uid != 0 || st.mode.Perm()&0o022 != 0) {
			return refused
		}
		return nil
	})
	switch {
	case errors.Is(err, refused), errors.Is(err, fs.ErrNotExist):
		return nil, refused
	case err != nil:
		return nil, errors.New("could not read the answers file")
	}
	return data, nil
}

func (c *command) readNamesAnswers(name string) (*namesAnswers, error) {
	data, err := c.readAnswersFile(name, true)
	if err != nil {
		return nil, err
	}
	var a namesAnswers
	if decode(data, &a) != nil || a.AllowedHosts == nil && a.PublicURL == nil && !a.given() {
		return nil, errors.New("answers for reconfigure must be a JSON object with one or more of allowed_hosts, public_url, update_repository, device_allow_cidrs and scan_allow_cidrs, and nothing else")
	}
	if a.ScanAllowCIDRs != nil {
		if a.ScanAllowCIDRs, err = normalizedScan(a.ScanAllowCIDRs); err != nil {
			return nil, err
		}
	}
	return &a, nil
}

func (c *command) confirm(r reconfigureRequest, question string) error {
	if !r.terminal {
		return nil
	}
	if typed, err := c.input(question + " Type yes: "); err != nil || typed != "yes" {
		return errors.New("not confirmed; nothing was changed")
	}
	return nil
}

func (c *command) reconfigure(ctx context.Context, r reconfigureRequest) error {
	if r.adopt && r.answers != "" {
		return errors.New("--adopt records what is in the configuration; it does not take --answers")
	}
	if !r.adopt && r.answers == "" && !r.terminal {
		return errors.New("reconfigure needs a terminal or --answers FILE")
	}
	var wanted *namesAnswers
	if r.answers != "" {
		var err error
		if wanted, err = c.readNamesAnswers(r.answers); err != nil {
			return err
		}
	}
	lock, err := c.host.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := c.noInterruptedUpdate(); err != nil {
		return err
	}
	s, err := c.state()
	if err != nil {
		return err
	}
	if s == nil || s.Instance == "" || s.Phase != installed && s.Phase != removed {
		return errors.New("there is no completed installation to reconfigure; finish install or uninstall first")
	}
	if err := c.managedUnits(ctx); err != nil {
		return err
	}
	rec, err := c.readNames()
	if err != nil {
		return err
	}
	cfg, err := c.retainedConfig()
	if err != nil {
		return err
	}
	if err := checkIdentity(cfg.Config, s.Answers); err != nil {
		return err
	}
	if r.adopt {
		return c.adopt(r, s, rec, cfg)
	}
	if rec.Pending != nil {
		finished, err := c.finishUnfinished(ctx, r, s, rec, cfg, wanted)
		if err != nil {
			return err
		}
		if finished {
			// Noninteractive answers already matched the entire change.
			// Do not process them again as a new request to adopt drift.
			if !r.terminal {
				return nil
			}
			if rec, err = c.readNames(); err != nil {
				return err
			}
			if cfg, err = c.retainedConfig(); err != nil {
				return err
			}
		}
	}

	c.consoleValues(s.Answers.DataDir, s.Version)
	current := namesOf(cfg.Config)
	recorded := consoleNames{AllowedHosts: s.Answers.AllowedHosts, PublicURL: rec.PublicURL}
	next := current
	currentSet := settingsOf(cfg.Config)
	recordedSet, err := c.readSettings()
	if err != nil {
		return err
	}
	recordedScan, err := c.readScanSettings()
	if err != nil {
		return err
	}
	var namedScan []string
	nextSet := currentSet
	if wanted != nil {
		next = wanted.apply(current)
		nextSet = wanted.settingsAnswers.apply(currentSet)
		namedScan = wanted.ScanAllowCIDRs
	} else {
		typed, err := c.input(fmt.Sprintf("Console host names, comma separated. Enter keeps %q: ", current.AllowedHosts))
		if err != nil {
			return err
		}
		if typed != "" {
			next.AllowedHosts = strings.Split(typed, ",")
		}
		typed, err = c.input(fmt.Sprintf("Public URL. Enter keeps %s, - clears it: ", showURL(current.PublicURL)))
		if err != nil {
			return err
		}
		switch typed {
		case "":
		case "-":
			next.PublicURL = ""
		default:
			next.PublicURL = typed
		}
		if nextSet, err = c.promptSettings(currentSet); err != nil {
			return err
		}
	}
	next, err = validateNames(s.Answers, next)
	if err != nil {
		return err
	}
	if err := validateSettings(cfg.Config, nextSet); err != nil {
		return fmt.Errorf("%w. Nothing was changed", err)
	}
	if namedScan == nil {
		if _, err := normalizedScan(cfg.ScanAllowCIDRs); err != nil {
			return fmt.Errorf("%w. Nothing was changed", err)
		}
	}
	// An inventory-only answer must not normalize names or adopt unrelated
	// hand edits to device permissions and the update repository.
	scanOnly := namedScan != nil && wanted.AllowedHosts == nil && wanted.PublicURL == nil &&
		wanted.UpdateRepository == nil && wanted.DeviceAllowCIDRs == nil
	if scanOnly {
		next = current
	}
	namesChanged := !scanOnly && (!next.equal(current) || !next.equal(recorded))
	settingsChanged := !scanOnly && (!nextSet.equal(currentSet) || !nextSet.equal(recordedSet))
	var scan *scanChange
	if namedScan != nil && (!slices.Equal(namedScan, cfg.ScanAllowCIDRs) || !slices.Equal(namedScan, recordedScan)) {
		scan = &scanChange{Only: scanOnly, From: append([]string{}, cfg.ScanAllowCIDRs...), To: namedScan}
	}
	if !namesChanged && !settingsChanged && scan == nil && rec.Pending == nil {
		c.say("Nothing to change. The configuration already has these values.\n")
		return nil
	}
	// A change of the settings alone does not judge the names again: they were
	// accepted when they were recorded.
	if namesChanged || rec.Pending != nil {
		if err := consoleNameRule(s.Answers.Listen, next.AllowedHosts, r.allowNameFirst); err != nil {
			return fmt.Errorf("%w. Nothing was changed", err)
		}
	}

	c.say("Change of the console's names and settings:\n")
	if !current.equal(recorded) || !currentSet.equal(recordedSet) {
		c.say("The configuration was edited after the installer last recorded it.\n")
		c.showNames("recorded", recorded)
		if !currentSet.equal(recordedSet) {
			c.showSettings("recorded", recordedSet)
		}
	}
	c.showNames("before", current)
	c.showNames("after", next)
	if !nextSet.equal(currentSet) {
		c.showSettings("before", currentSet)
		c.showSettings("after", nextSet)
	}
	if namesChanged {
		c.explainNames(s, current, next)
	}
	c.explainSettings(currentSet, nextSet)
	if scan != nil {
		c.showScanChange(scan.From, scan.To)
	}
	running, err := c.serverRunning(ctx, s)
	if err != nil {
		return err
	}
	if running {
		c.say("vernimpd is running and will be restarted.\n")
	} else {
		c.say("vernimpd is not running and will not be started; the change takes effect at its next start.\n")
	}
	if err := c.confirm(r, "Apply this change?"); err != nil {
		return err
	}
	var settings *settingsChange
	var splice *serverSettings
	if settingsChanged {
		settings, splice = &settingsChange{From: currentSet, To: nextSet}, &nextSet
	}
	// Refuse a file that cannot be edited before recording an intent.
	if _, err := spliceNames(cfg.raw, next, splice, scan, encodeName); err != nil {
		return err
	}
	rec.Pending = &namesChange{Started: c.clk.Now().UTC().Format(time.RFC3339), From: current, To: next, Settings: settings, Scan: scan}
	if err := c.writeNames(rec); err != nil {
		return err
	}
	return c.applyNames(ctx, s, rec)
}

func (a *namesAnswers) apply(n consoleNames) consoleNames {
	if a.AllowedHosts != nil {
		n.AllowedHosts = *a.AllowedHosts
	}
	if a.PublicURL != nil {
		n.PublicURL = *a.PublicURL
	}
	return n
}

// promptSettings asks on the terminal for the settings besides the names.
func (c *command) promptSettings(current serverSettings) (serverSettings, error) {
	var typed settingsAnswers
	repository, err := c.input(fmt.Sprintf("Update repository (owner/name). Enter keeps %s, - clears it: ", showRepository(current.UpdateRepository)))
	if err != nil {
		return current, err
	}
	switch repository {
	case "":
	case "-":
		typed.UpdateRepository = new(string)
	default:
		typed.UpdateRepository = &repository
	}
	devices, err := c.input(fmt.Sprintf("Production device addresses (networks or addresses, comma separated). Enter keeps %q, - clears them: ", current.DeviceAllowCIDRs))
	if err != nil {
		return current, err
	}
	switch devices {
	case "":
	case "-":
		typed.DeviceAllowCIDRs = &[]string{}
	default:
		list := strings.Split(devices, ",")
		typed.DeviceAllowCIDRs = &list
	}
	return typed.apply(current), nil
}

var errInvalidJournal = errors.New("the unfinished change in the console names record is invalid; run reconfigure --adopt to record what is in the configuration")

// validChange is the target of a journalled change. The journal is root's own,
// but nothing reaches the configuration unvalidated.
func validChange(s *installState, change namesChange) (consoleNames, error) {
	valid, err := validateNames(s.Answers, change.To)
	if err != nil || !change.scanOnly() && !valid.equal(change.To) {
		return valid, errInvalidJournal
	}
	if scan := change.Scan; scan != nil {
		if scan.Only && (change.Settings != nil || !change.From.equal(change.To)) {
			return valid, errInvalidJournal
		}
		target, err := normalizedScan(scan.To)
		if err != nil || scan.From == nil || scan.To == nil || !slices.Equal(target, scan.To) {
			return valid, errInvalidJournal
		}
	}
	return valid, nil
}

// finishUnfinished shows an unfinished change and finishes it: on a terminal
// after asking, without one only when the answers name the same target. It
// reports false, and does nothing, when the target is one the name rule refuses
// and a terminal is there to choose the change that replaces it.
func (c *command) finishUnfinished(ctx context.Context, r reconfigureRequest, s *installState, rec namesRecord, cfg serverConfig, wanted *namesAnswers) (bool, error) {
	change := *rec.Pending
	target, err := validChange(s, change)
	if err != nil {
		return false, err
	}
	if change.Settings != nil && validateSettings(cfg.Config, change.Settings.To) != nil {
		return false, errInvalidJournal
	}
	c.say("A change of the console's names or settings, started %s, is unfinished:\n", change.Started)
	c.showNames("from", change.From)
	c.showNames("to", change.To)
	if change.Settings != nil {
		c.showSettings("from", change.Settings.From)
		c.showSettings("to", change.Settings.To)
	}
	if scan := change.Scan; scan != nil {
		c.showScanChange(scan.From, scan.To)
	}
	if refused := consoleNameRule(s.Answers.Listen, target.AllowedHosts, r.allowNameFirst); refused != nil && !change.scanOnly() {
		if !r.terminal {
			return false, fmt.Errorf("the unfinished change cannot be finished: %w. Nothing was changed. Run reconfigure on a terminal to replace it, or reconfigure --adopt to abandon it", refused)
		}
		c.say("It cannot be finished as it is: %v.\nThe change you confirm now replaces it.\n", refused)
		return false, nil
	}
	if !r.terminal {
		// Replay the answers against the original values. The file may
		// already hold the target after a crash. Reading omitted fields
		// from it would silently approve a different request's changes.
		named, err := validateNames(s.Answers, wanted.apply(change.From))
		beforeSet := settingsOf(cfg.Config)
		targetSet := beforeSet
		if change.Settings != nil {
			beforeSet, targetSet = change.Settings.From, change.Settings.To
		}
		namedSet := wanted.settingsAnswers.apply(beforeSet)
		scanMatches := wanted.ScanAllowCIDRs == nil || slices.Equal(wanted.ScanAllowCIDRs, cfg.ScanAllowCIDRs)
		if scan := change.Scan; scan != nil {
			// A different unattended request must never finish a pending grant.
			only := wanted.AllowedHosts == nil && wanted.PublicURL == nil && wanted.UpdateRepository == nil && wanted.DeviceAllowCIDRs == nil
			scanMatches = only == scan.Only && wanted.ScanAllowCIDRs != nil && slices.Equal(wanted.ScanAllowCIDRs, scan.To)
		}
		if err != nil || !named.equal(target) || !namedSet.equal(targetSet) || !scanMatches {
			return false, errors.New("the answers do not name the target of the unfinished change, and there is no terminal to ask on. Nothing was changed. Use the answers of that change, run reconfigure on a terminal, or reconfigure --adopt to abandon it")
		}
	}
	c.explainNames(s, change.From, target)
	if change.Settings != nil {
		c.explainSettings(change.Settings.From, change.Settings.To)
	}
	if err := c.confirm(r, "Finish this unfinished change?"); err != nil {
		return false, err
	}
	return true, c.applyNames(ctx, s, rec)
}

func (c *command) explainNames(s *installState, before, after consoleNames) {
	for _, name := range after.AllowedHosts {
		if !slices.Contains(before.AllowedHosts, name) {
			c.say("  added %q: whether the internal CA may sign it is checked at the next start.\n", name)
		}
	}
	for _, name := range before.AllowedHosts {
		if !slices.Contains(after.AllowedHosts, name) {
			c.say("  removed %q: the console will refuse requests for it.\n", name)
		}
	}
	c.say("A name the internal CA may not sign needs a managed certificate paired with the console (runbook, \"Reaching the console by name\"). The CA's limits are not changed.\n")
	listen, port, err := net.SplitHostPort(s.Answers.Listen)
	if err != nil {
		return
	}
	if after.AllowedHosts[0] != listen {
		c.say("WARNING: the first name is %q, not the listen address %q (--allow-name-first). Updaters installed by earlier releases check readiness by the first name only, and fail once a managed certificate answers for it.\n", after.AllowedHosts[0], listen)
	}
	if after.PublicURL != "" {
		u, err := url.Parse(after.PublicURL)
		if err == nil {
			public := u.Port()
			if public == "" {
				public = "443"
			}
			if public != port {
				c.say("Note: public_url uses port %s and the console listens on %s; keep it only if something in front forwards the port.\n", public, port)
			}
		}
	}
	if before.PublicURL != after.PublicURL {
		c.say("Note: where sign-in with Entra is configured, its redirect URI must match the new public_url exactly.\n")
	}
}

func (c *command) serverRunning(ctx context.Context, s *installState) (bool, error) {
	if s.Phase != installed {
		return false, nil
	}
	u, err := c.host.unit(ctx, units[0])
	if err != nil {
		return false, err
	}
	return !u.stopped(), nil
}

// applyNames carries out the journalled change. Every step can be repeated, and
// the journal is cleared only after the restart was asked for, so a crash at any
// point is finished by running reconfigure again.
func (c *command) applyNames(ctx context.Context, s *installState, rec namesRecord) error {
	change := *rec.Pending
	if _, err := validChange(s, change); err != nil {
		return err
	}
	cfg, err := c.retainedConfig()
	if err != nil {
		return err
	}
	if err := checkIdentity(cfg.Config, s.Answers); err != nil {
		return err
	}
	// Both parts are written together, so each is either still the old value or
	// already the new one; anything else is a later edit.
	edited := errors.New("the configuration was edited after the unfinished change; run reconfigure --adopt to record what is in the file and abandon the change")
	current, write := namesOf(cfg.Config), false
	switch {
	case current.equal(change.To):
	case current.equal(change.From):
		write = true
	default:
		return edited
	}
	var splice *serverSettings
	if change.Settings != nil {
		if err := validateSettings(cfg.Config, change.Settings.To); err != nil {
			return errInvalidJournal
		}
		splice = &change.Settings.To
		switch set := settingsOf(cfg.Config); {
		case set.equal(change.Settings.To):
		case set.equal(change.Settings.From):
			write = true
		default:
			return edited
		}
	}
	if scan := change.Scan; scan != nil {
		if _, err := c.readScanSettings(); err != nil {
			return err
		}
		switch {
		case slices.Equal(cfg.ScanAllowCIDRs, scan.To):
		case slices.Equal(cfg.ScanAllowCIDRs, scan.From):
			write = true
		default:
			return edited
		}
	}
	if write {
		data, err := spliceNames(cfg.raw, change.To, splice, change.Scan, encodeName)
		if err != nil {
			return err
		}
		if err := c.host.write(configPath, data, cfg.st.mode.Perm(), cfg.st.owner); err != nil {
			return err
		}
	}
	if !change.scanOnly() && !slices.Equal(s.Answers.AllowedHosts, change.To.AllowedHosts) {
		s.Answers.AllowedHosts = slices.Clone(change.To.AllowedHosts)
		if err := c.save(s); err != nil {
			return err
		}
	}
	if change.Settings != nil {
		if err := c.writeSettings(change.Settings.To); err != nil {
			return err
		}
	}
	if change.Scan != nil {
		if err := c.writeScanSettings(change.Scan.To); err != nil {
			return err
		}
	}
	running, err := c.serverRunning(ctx, s)
	if err != nil {
		return err
	}
	var restartErr error
	if running {
		c.say("Restarting vernimpd.\n")
		restartErr = c.host.control(ctx, "restart", units[0])
	}
	// A server that does not start must not trap the journal: the operator has
	// to be able to change the names back.
	if !change.scanOnly() {
		rec.PublicURL = change.To.PublicURL
	}
	rec.Pending = nil
	if err := c.writeNames(rec); err != nil {
		return errors.Join(restartErr, err)
	}
	c.say("The configuration and the installer record have the new values.\n")
	if restartErr != nil {
		return fmt.Errorf("the configuration changed but vernimpd could not be restarted: %w. Inspect journalctl -u vernimpd and run reconfigure again to restore the previous settings", restartErr)
	}
	if !running {
		c.say("vernimpd was not running and was not started.\n")
		return nil
	}
	return c.verifyNames(ctx, s)
}

// verifyNames waits for the restarted server and repeats what it says about the
// names it has no certificate for: its own rule, not a copy of it.
func (c *command) verifyNames(ctx context.Context, s *installState) error {
	ca, err := c.host.read(caPath, 1<<16)
	if err != nil {
		return err
	}
	if _, err := c.waitReady(ctx, s.Answers, ca, s.Version); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("the configuration changed and vernimpd was restarted, but HTTPS readiness could not be verified against the internal CA. Inspect journalctl -u vernimpd and run reconfigure again to restore the previous settings")
	}
	missing, err := c.host.uncovered(ctx, c.clk, s.Answers, ca, s.Version)
	switch {
	case err != nil:
		c.say("vernimpd is ready. Which names have a certificate could not be read; see the console_names alert.\n")
	case len(missing) != 0:
		c.say("vernimpd is ready. It has no certificate for %q: pair a managed certificate that covers them (the console_names alert names them).\n", missing)
	default:
		c.say("vernimpd is ready and reports a certificate for every name.\n")
	}
	return nil
}

// adopt records the names that are in the configuration, after the same
// validation, without writing the configuration. It also abandons an unfinished
// change.
func (c *command) adopt(r reconfigureRequest, s *installState, rec namesRecord, cfg serverConfig) error {
	current := namesOf(cfg.Config)
	valid, err := validateNames(s.Answers, current)
	if err != nil {
		return fmt.Errorf("the values in %s do not pass validation: %w. Nothing was recorded", configPath, err)
	}
	// The server and the updater compare the names as written.
	if !slices.Equal(valid.AllowedHosts, current.AllowedHosts) {
		return fmt.Errorf("allowed_hosts in %s must be written as %q (lower case, no spaces or brackets) to be recorded; correct it, or use reconfigure. Nothing was recorded", configPath, valid.AllowedHosts)
	}
	recorded := consoleNames{AllowedHosts: s.Answers.AllowedHosts, PublicURL: rec.PublicURL}
	currentSet := settingsOf(cfg.Config)
	if err := validateSettings(cfg.Config, currentSet); err != nil {
		return fmt.Errorf("the values in %s do not pass validation: %w. Nothing was recorded", configPath, err)
	}
	recordedSet, err := c.readSettings()
	if err != nil {
		return err
	}
	settingsDiffer := !currentSet.equal(recordedSet)
	if _, err := normalizedScan(cfg.ScanAllowCIDRs); err != nil {
		return fmt.Errorf("%w. Nothing was recorded", err)
	}
	recordedScan, err := c.readScanSettings()
	if err != nil {
		return err
	}
	scanDiffers := !slices.Equal(cfg.ScanAllowCIDRs, recordedScan)
	if current.equal(recorded) && !settingsDiffer && !scanDiffers && rec.Pending == nil {
		c.say("Nothing to adopt: the installer record already has the values of the configuration.\n")
		return nil
	}
	if !current.equal(recorded) || rec.Pending != nil {
		if err := consoleNameRule(s.Answers.Listen, current.AllowedHosts, r.allowNameFirst); err != nil {
			return fmt.Errorf("%w. Nothing was recorded", err)
		}
	}
	c.say("Recording the values of %s:\n", configPath)
	c.showNames("recorded", recorded)
	c.showNames("in the file", current)
	if settingsDiffer {
		c.showSettings("recorded", recordedSet)
		c.showSettings("in the file", currentSet)
	}
	if scanDiffers {
		if recordedScan != nil {
			c.say("  recorded: scan_allow_cidrs %s\n", showScan(recordedScan))
		}
		c.say("  in the file: scan_allow_cidrs %s (read-only certificate inventory)\n", showScan(cfg.ScanAllowCIDRs))
	}
	if rec.Pending != nil {
		c.say("The unfinished change of %s is abandoned.\n", rec.Pending.Started)
	}
	c.explainNames(s, recorded, current)
	if err := c.confirm(r, "Record these values?"); err != nil {
		return err
	}
	s.Answers.AllowedHosts = slices.Clone(current.AllowedHosts)
	if err := c.save(s); err != nil {
		return err
	}
	if settingsDiffer {
		if err := c.writeSettings(currentSet); err != nil {
			return err
		}
	}
	if scanDiffers {
		if err := c.writeScanSettings(cfg.ScanAllowCIDRs); err != nil {
			return err
		}
	}
	if err := c.writeNames(namesRecord{PublicURL: current.PublicURL}); err != nil {
		return err
	}
	c.say("Recorded. The configuration was not changed and vernimpd was not restarted; if it has not restarted since the file was edited, it still uses the earlier values.\n")
	return nil
}
