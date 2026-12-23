package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cacatalogue"
	"github.com/Rismondo-NET/VERNIMP/internal/dnscheck"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/serversettings"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// configField is the field of cfg that the configuration file calls key.
func configField(cfg *Config, key string) (reflect.Value, bool) {
	v := reflect.ValueOf(cfg).Elem()
	for i := range v.NumField() {
		if name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ","); name == key {
			return v.Field(i), true
		}
	}
	return reflect.Value{}, false
}

// storedValue is one field in the form in which two values are compared: an
// empty list is no list. Only staging_directories tells the two apart, because
// no list there means the built-in one.
func storedValue(cfg Config, key string) json.RawMessage {
	field, ok := configField(&cfg, key)
	if !ok {
		return nil
	}
	value := field.Interface()
	switch v := value.(type) {
	case []string:
		list := tidyList(key, v)
		if len(list) == 0 && (key != "staging_directories" || v == nil) {
			return json.RawMessage("null")
		}
		value = list
	case map[string]string:
		if len(v) == 0 {
			return json.RawMessage("null")
		}
	case map[string][]string:
		if len(v) == 0 {
			return json.RawMessage("null")
		}
		servers := map[string][]string{}
		for zone, list := range v {
			servers[strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))] = tidyList(key, list)
		}
		if len(servers) == len(v) { // two spellings of one zone are refused later
			value = servers
		}
	case authz.IssuingCAAnchors:
		v.Lab, v.Staging, v.Production = tidyList(key, v.Lab), tidyList(key, v.Staging), tidyList(key, v.Production)
		value = v
	case string:
		value = strings.TrimSpace(v)
	default:
		if key == "request_policy" && len(cfg.RequestPolicy.Preauthorized) == 0 {
			cfg.RequestPolicy.Preauthorized = nil
			value = cfg.RequestPolicy
		}
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil // the types above always marshal
	}
	return raw
}

func tidyList(key string, list []string) []string {
	out := make([]string, 0, len(list))
	for _, entry := range list {
		entry = strings.TrimSpace(entry)
		switch key {
		case "allowed_hosts", "staging_zones", "issuing_ca_trust_anchors":
			entry = strings.ToLower(entry)
		}
		if entry != "" && !slices.Contains(out, entry) {
			out = append(out, entry)
		}
	}
	return out
}

func configValues(cfg Config) serversettings.Values {
	out := serversettings.Values{}
	for _, d := range serversettings.Definitions {
		out[d.Key] = storedValue(cfg, d.Key)
	}
	return out
}

// withValues replaces the named fields. It never merges a list or a map.
func withValues(cfg Config, values serversettings.Values) (Config, error) {
	for key, raw := range values {
		field, ok := configField(&cfg, key)
		if !ok {
			return cfg, refused(key, "This version does not know the setting.")
		}
		field.SetZero()
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if err := d.Decode(field.Addr().Interface()); err != nil {
			return cfg, refused(key, "The value has the wrong form.")
		}
	}
	return cfg, nil
}

func normalSetting(key string, raw json.RawMessage) (json.RawMessage, error) {
	cfg, err := withValues(Config{}, serversettings.Values{key: raw})
	if err != nil {
		return nil, err
	}
	if key == "public_url" {
		if cfg.PublicURL, err = notify.PublicURL(strings.TrimSpace(cfg.PublicURL)); err != nil {
			return nil, refused(key, "Enter an HTTPS address without a path, for example https://vernimp.example.com:8443.")
		}
	}
	return storedValue(cfg, key), nil
}

func refused(key, format string, args ...any) error {
	return serversettings.Refuse(key, format, args...)
}

// derived is what a start computes from the settings before it opens anything
// for them.
type derived struct {
	envs       authz.Environments
	scan       netguard.AddressList
	defaultURL string
}

func derive(cfg Config, opt Options) (Config, derived, error) {
	var d derived
	if err := cfg.RequestPolicy.Validate(); err != nil {
		return cfg, d, err
	}
	pins, err := dnscheck.CanonicalZoneServers(cfg.DNSZoneServers)
	if err != nil {
		return cfg, d, fmt.Errorf("config: dns_zone_servers: %w", err)
	}
	for zone, servers := range pins {
		pins[zone] = distinctResolvers(servers)
	}
	cfg.DNSZoneServers = pins
	cfg.DNSResolvers = distinctResolvers(cfg.DNSResolvers)
	cfg.ACMEValidationResolvers = distinctResolvers(cfg.ACMEValidationResolvers)
	if d.defaultURL, err = notify.PublicURL(cfg.PublicURL); err != nil {
		return cfg, d, err
	}
	if d.scan, err = netguard.ParseAddressList(cfg.ScanAllowCIDRs); err != nil {
		return cfg, d, fmt.Errorf("config: scan_allow_cidrs: %w", err)
	}
	if cfg.StagingDirectories == nil {
		cfg.StagingDirectories = serversettings.BuiltInDirectories()
	}
	d.envs = authz.Environments{IssuingCAAnchors: cfg.IssuingCAAnchors, StagingDirectories: cfg.StagingDirectories, PrivateACMEDirectories: cfg.PrivateACMEDirectories}
	for _, l := range []struct {
		name    string
		entries []string
		into    *netguard.AddressList
	}{
		{"lab_networks", cfg.LabNetworks, &d.envs.LabDevices},
		{"staging_device_networks", cfg.StagingDeviceNetworks, &d.envs.StagingDevices},
		{"device_allow_cidrs", cfg.DeviceAllowCIDRs, &d.envs.ProductionDevices},
	} {
		list, err := netguard.ParseAddressList(l.entries)
		if err != nil {
			return cfg, d, fmt.Errorf("config: %s: %w", l.name, err)
		}
		*l.into = list
	}
	if d.envs, err = d.envs.Validated(); err != nil {
		return cfg, d, fmt.Errorf("config: %w", err)
	}
	for _, z := range cfg.StagingZones {
		z = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), "."))
		if !validZone.MatchString(z) {
			return cfg, d, fmt.Errorf("config: staging_zones: %q is not a DNS zone (a name such as lab.example.org)", z)
		}
		d.envs.StagingZones = append(d.envs.StagingZones, z)
	}
	d.envs.LoopbackForTests = opt.LoopbackForTests
	if cfg.KEKVersion == 0 {
		cfg.KEKVersion = 1
	}
	return cfg, d, checkValidationListeners(cfg)
}

// listenerNames are the listeners as the console calls them.
var listenerNames = map[string]string{
	"listen": "Console", "worker_listen": "Agents", "est_listen": "EST",
	"http_validation_listen": "HTTP-01 check", "tls_validation_listen": "TLS-ALPN-01 check",
}

func listenAddresses(cfg Config) map[string]string {
	return map[string]string{"listen": cfg.Listen, "worker_listen": cfg.WorkerListen, "est_listen": cfg.ESTListen,
		"http_validation_listen": cfg.HTTPValidationListen, "tls_validation_listen": cfg.TLSValidationListen}
}

// sameSocket reports whether two addresses cannot be open at the same time.
func sameSocket(a, b string) bool {
	x, errX := netip.ParseAddrPort(a)
	y, errY := netip.ParseAddrPort(b)
	if errX != nil || errY != nil {
		return a != "" && a == b
	}
	return x.Port() != 0 && x.Port() == y.Port() && (x.Addr().Unmap() == y.Addr().Unmap() || x.Addr().IsUnspecified() || y.Addr().IsUnspecified())
}

// checkSetting refuses a value the server could start with only to serve
// nobody, and says in plain words what is wrong with one it could not use.
func checkSetting(key string, cfg, file Config) error {
	switch key {
	case "listen", "worker_listen", "est_listen", "http_validation_listen", "tls_validation_listen":
		address := listenAddresses(cfg)[key]
		if address == "" {
			if key == "listen" {
				return refused(key, "The console needs an address.")
			}
			return nil
		}
		ap, err := netip.ParseAddrPort(address)
		if err != nil || ap.Port() == 0 || ap.String() != address {
			return refused(key, "Enter an IP address of this server and a port, for example 10.0.0.5:8443.")
		}
		public := key == "http_validation_listen" || key == "tls_validation_listen" || key != "worker_listen" && cfg.AllowPublicListen
		if CheckListenAddress(address, public) != nil {
			if key == "worker_listen" {
				return refused(key, "Agents connect inside your own network. Enter a private address of this server.")
			}
			return refused(key, "%s is not a private address. Allow public addresses for the console first, or enter a private address of this server.", address)
		}
		for other, taken := range listenAddresses(cfg) {
			if other != key && sameSocket(address, taken) {
				return refused(key, "%s already uses %s. Choose another port.", listenerNames[other], taken)
			}
		}
	case "allow_public_listen":
		if CheckListenAddress(cfg.Listen, cfg.AllowPublicListen) != nil {
			return refused(key, "The console listens on %s, which is not a private address. Change that address first.", cfg.Listen)
		}
		if cfg.ESTListen != "" && CheckListenAddress(cfg.ESTListen, cfg.AllowPublicListen) != nil {
			return refused(key, "EST listens on %s, which is not a private address. Change that address first.", cfg.ESTListen)
		}
	case "allowed_hosts", "public_url":
		if len(cfg.AllowedHosts) == 0 {
			return refused("allowed_hosts", "Enter at least one name or address.")
		}
		for _, host := range cfg.AllowedHosts {
			if _, _, err := internalca.SplitHosts([]string{host}); err != nil {
				return refused("allowed_hosts", "%q is not a DNS name or IP address.", host)
			}
		}
		if cfg.PublicURL != "" {
			u, err := url.Parse(cfg.PublicURL)
			if err != nil || u.Hostname() == "" {
				return refused("public_url", "Enter an HTTPS address without a path, for example https://vernimp.example.com:8443.")
			}
			if name := unlistedName(cfg); name != "" {
				return refused(key, "The console answers only to its allowed names. Add %s to them, or choose one of them for the address.", name)
			}
		}
	case "device_allow_cidrs", "staging_device_networks", "lab_networks", "scan_allow_cidrs":
		field, _ := configField(&cfg, key)
		for _, entry := range field.Interface().([]string) {
			if _, err := netguard.ParseAddressList([]string{entry}); err != nil {
				return refused(key, "%q is not a network or address, for example 10.0.0.0/24.", entry)
			}
		}
	case "staging_directories":
		for _, raw := range cfg.StagingDirectories {
			u, err := url.Parse(raw)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				return refused(key, "%q is not an HTTPS directory address.", raw)
			}
			if known, ok := cacatalogue.Default().ByDirectory(raw); ok && known.Environment == store.EnvProduction {
				return refused(key, "%s belongs to a public CA whose certificates are trusted everywhere. It cannot be a test directory.", raw)
			}
		}
	case "dns_resolvers":
		return checkServers(key, cfg.DNSResolvers)
	case "acme_validation_resolvers":
		return checkServers(key, cfg.ACMEValidationResolvers)
	case "dns_zone_servers":
		for zone, servers := range cfg.DNSZoneServers {
			if !validZone.MatchString(zone) {
				return refused(key, "%q is not a DNS zone, for example lab.example.org.", zone)
			}
			if len(servers) == 0 {
				return refused(key, "Enter at least one name server for %s.", zone)
			}
			if err := checkServers(key, servers); err != nil {
				return err
			}
		}
	case "staging_zones":
		for _, zone := range cfg.StagingZones {
			if !validZone.MatchString(strings.TrimSuffix(zone, ".")) {
				return refused(key, "%q is not a DNS zone, for example lab.example.org.", zone)
			}
		}
	case "issuing_ca_trust_anchors":
		if _, err := (authz.Environments{IssuingCAAnchors: cfg.IssuingCAAnchors}).Validated(); err != nil {
			return refused(key, "Enter SHA-256 fingerprints of public keys with 64 hexadecimal digits, each in one environment only.")
		}
	case "request_policy":
		if cfg.RequestPolicy.Validate() != nil {
			return refused(key, "A rule needs one exact DNS name, a team, a target, a CA, a template version, and two different people as requester and reviewer.")
		}
	case "update_repository":
		if r := cfg.UpdateRepository; r != "" && r != updates.PublicRepository && r != file.UpdateRepository {
			return refused(key, "Updates run with full rights on this server, so another source can only be entered on the server with the installer.")
		}
	case "tick_seconds":
		if cfg.TickSeconds < 0 || cfg.TickSeconds > 60 {
			return refused(key, "Enter 1 to 60 seconds.")
		}
	}
	return nil
}

func checkServers(key string, servers []string) error {
	for _, server := range servers {
		host, port, err := net.SplitHostPort(server)
		n, perr := strconv.ParseUint(port, 10, 16)
		ip, ierr := netip.ParseAddr(host)
		if err != nil || perr != nil || n == 0 || ierr != nil && !internalca.ValidDNSName(host) {
			return refused(key, "%q is not a DNS server with a port, for example 10.0.0.53:53.", server)
		}
		if key == "acme_validation_resolvers" && (ierr != nil || !ip.IsPrivate() || ip.Zone() != "" || ip.Is4In6()) {
			return refused(key, "%s is not a private IP address. Names of your own network are checked only with your own DNS servers.", server)
		}
	}
	return nil
}

// settingsPlan is a set of values the server can use.
func settingsPlan(file Config, opt Options, values serversettings.Values) (Config, derived, error) {
	cfg, err := withValues(file, values)
	if err != nil {
		return cfg, derived{}, err
	}
	for _, key := range slices.Sorted(maps.Keys(values)) {
		if err := checkSetting(key, cfg, file); err != nil {
			return cfg, derived{}, err
		}
	}
	return derive(cfg, opt)
}

// applySettings replaces the values of the configuration file with those saved
// in the console.
func (a *App) applySettings(ctx context.Context, opt Options, start derived) (derived, error) {
	db, now := a.Platform.DB, opt.Clock.Now()
	row, err := store.GetServerSettings(ctx, db.SQL())
	if err != nil {
		return start, fmt.Errorf("read server settings: %w", err)
	}
	// Recorded once the audit log is checked, see settleSettings.
	a.settingsResets = a.settingsOrders(opt.Clock)
	for _, order := range a.settingsResets {
		row = serversettings.WithOrder(row, order)
	}
	chooser := chooser{file: a.fileConfig, opt: opt, unavailable: unavailableSettings(opt.Split)}
	if !opt.Offline {
		chooser.open = tryListen
	}
	chosen, err := chooser.choose(ctx, row, now)
	if err != nil {
		return start, err
	}
	cfg, d, plan := chosen.cfg, chosen.derived, chosen.plan
	a.closedListeners, a.settingsOptions, a.settingsSaved = chosen.closed, opt, wantedSettings(row)
	if len(chosen.closed) != 0 {
		if record, err := readConsoleRecord(a.Config); err == nil && record.Listener != nil {
			a.listenerTries = record.Listener.current(now)
		}
		for key, reason := range chosen.closed {
			after := " The server tries it again by itself."
			if a.listenerTries.Restarts >= listenerRestarts {
				after = " The server restarted for it several times today without success. Correct the cause, then save the value again or restart the service."
			}
			if _, held := plan.Held[key]; held {
				plan.Held[key] = reason + after
			}
		}
	}
	if plan.Trial && !opt.Offline {
		if err := serversettings.Starting(ctx, db); err != nil {
			return start, fmt.Errorf("record the tried server settings: %w", err)
		}
		a.triesSettings = true
	}
	cfg.Database = a.Config.Database
	a.Config, a.settingsPlan = cfg, plan
	if a.validation, err = validationIndex(cfg, opt); err != nil {
		return start, err
	}
	// The value before a reviewed change, so that addresses added in the
	// console are compared with it instead of being held altogether.
	before := maps.Clone(plan.Values)
	for key, saved := range row.Saved {
		if _, applies := plan.Values[key]; applies && len(saved.From) != 0 {
			before[key] = saved.From
		}
	}
	if old, err := withValues(a.fileConfig, before); err == nil {
		if _, previous, err := derive(old, opt); err == nil {
			a.previousEnvs = &previous.envs
		}
	}
	return d, nil
}

func heldReason(err error) string {
	var field *serversettings.FieldError
	if errors.As(err, &field) {
		return field.Message
	}
	return serversettings.Hidden("It does not fit the other settings of this server: " + strings.TrimPrefix(err.Error(), "config: "))
}

// unavailableSettings are the settings without an effect in this kind of
// installation, with the reason the console gives.
func unavailableSettings(tenants bool) map[string]string {
	if !tenants {
		return nil
	}
	return map[string]string{"update_repository": "An installation with tenants is updated on the server with the installer, not from the console."}
}

// wireSettings makes the settings available to the console. The combined
// server and the platform of a tenant installation have them, a tenant does
// not.
func (a *App) wireSettings(opt Options, publicURL string) {
	s := &serversettings.Service{
		DB: a.Platform.DB, Audit: a.Platform.Audit, Clock: opt.Clock,
		Start: configValues(a.fileConfig), Running: configValues(a.Config), Plan: a.settingsPlan, PublicURL: publicURL,
		Normal: normalSetting, Show: shownSetting, Reload: a.requestReload,
		Working: a.workingJobs, Reloading: a.restarting.Load, Addresses: privateAddresses,
		Orders: func() []serversettings.Order { return a.settingsOrders(opt.Clock) }, OrderDone: a.settingsOrderDone,
		Unavailable: unavailableSettings(opt.Split),
	}
	s.Running["staging_directories"] = s.Start["staging_directories"]
	if saved, ok := a.settingsPlan.Values["staging_directories"]; ok {
		s.Running["staging_directories"] = saved
	}
	s.Check = func(ctx context.Context, changed []string, next serversettings.Values) ([]string, error) {
		return a.checkSettings(ctx, opt, changed, next)
	}
	a.settings = s
	a.API.Settings = s
}

// privateAddresses are the addresses of this server in private networks.
func privateAddresses() []string {
	out := []string{}
	local, _ := net.InterfaceAddrs() // without them the administrator types one
	for _, item := range local {
		if n, ok := item.(*net.IPNet); ok {
			if a, ok := netip.AddrFromSlice(n.IP); ok && a.Unmap().IsPrivate() {
				out = append(out, a.Unmap().String())
			}
		}
	}
	return out
}

// settleSettings runs after the audit log was checked and before the server
// answers.
func (a *App) settleSettings(ctx context.Context, opt Options) error {
	if opt.Offline {
		return nil
	}
	for _, order := range a.settingsResets {
		if _, err := serversettings.ApplyOrder(ctx, a.Platform.DB, a.Platform.Audit, opt.Clock.Now(), order); err != nil {
			return fmt.Errorf("reset a server setting: %w", err)
		}
		a.settingsOrderDone(order)
	}
	a.settingsResets = nil
	return a.settings.Settle(ctx)
}

// shownSetting fills in what an empty value stands for.
func shownSetting(key string, value json.RawMessage) json.RawMessage {
	switch {
	case key == "staging_directories" && string(value) == "null":
		value, _ = json.Marshal(serversettings.BuiltInDirectories())
	case key == "tick_seconds" && string(value) == "0":
		value = json.RawMessage("2")
	}
	return value
}

// checkSettings is the check before a change is saved, against the running
// server: it opens a new listener once and looks at what the change affects.
func (a *App) checkSettings(ctx context.Context, opt Options, changed []string, next serversettings.Values) ([]string, error) {
	if a.cells() == nil {
		if held, err := a.Service.UpdatePending(); err != nil {
			return nil, err
		} else if held {
			return nil, fmt.Errorf("%w: an update of this server is running. Try again when it has finished", lifecycle.ErrConflict)
		}
	}
	values := serversettings.Values{}
	for key, value := range next {
		if d, _ := serversettings.Find(key); d.Editable() && !bytes.Equal(value, configValues(a.fileConfig)[key]) {
			values[key] = value
		}
	}
	// The server already started with the values of the file, so those are not
	// judged again, only what depends on them.
	cfg, d, err := settingsPlan(a.fileConfig, opt, values)
	if err != nil {
		var field *serversettings.FieldError
		if errors.As(err, &field) {
			return nil, err
		}
		return nil, refused(changed[0], "%s", plainConfigError(err))
	}
	open := listenAddresses(a.Config)
	for _, key := range changed {
		address, listens := listenAddresses(cfg)[key]
		if !listens || address == "" || address == open[key] {
			continue
		}
		if err := a.openBeside(ctx, address); err != nil {
			return nil, refused(key, "%s", listenProblem(address, err))
		}
	}
	if cfg.WorkerListen != "" && a.Config.WorkerListen == "" {
		if ad, err := opt.Adapters.Get(opt.WorkerAdapter); err != nil || !ad.Manifest().Capabilities.AsyncExternalActor {
			return nil, refused("worker_listen", "This server was built without support for agents.")
		}
	}
	return a.settingEffects(ctx, changed, cfg, d)
}

// plainConfigError drops the name of the key from errors that were written for
// the reader of the configuration file.
func plainConfigError(err error) string {
	text := strings.TrimPrefix(err.Error(), "config: ")
	for _, d := range serversettings.Definitions {
		text = strings.TrimPrefix(text, d.Key+": ")
	}
	text = strings.ReplaceAll(text, "private_acme_directories", "a private ACME directory")
	if text == "" {
		return "The server cannot start with this value."
	}
	return strings.ToUpper(text[:1]) + strings.TrimSuffix(text[1:], ".") + "."
}

// settingEffects says what else a change does, per tenant where there are any.
func (a *App) settingEffects(ctx context.Context, changed []string, cfg Config, next derived) ([]string, error) {
	var effects []string
	reviewed := func(key string) bool { return slices.Contains(changed, key) }
	if reviewed("allowed_hosts") && a.Config.TLSCert != "" {
		effects = append(effects, "The certificate file of the console is not changed. It must already cover every new name.")
	}
	added := func(key string) (entries []string) {
		now, _ := configField(&a.Config, key)
		then, _ := configField(&cfg, key)
		for _, entry := range then.Interface().([]string) {
			if reviewed(key) && !slices.Contains(now.Interface().([]string), entry) {
				entries = append(entries, entry)
			}
		}
		return entries
	}
	for key, meaning := range map[string]string{"device_allow_cidrs": "Every computer in it counts as a production device.",
		"staging_device_networks": "Every computer in it counts as a staging device.", "lab_networks": "Every computer in it counts as a lab device.",
		"scan_allow_cidrs": "A scan may connect to every computer in it."} {
		for _, entry := range added(key) {
			list, err := netguard.ParseAddressList([]string{entry})
			if err != nil {
				continue // refused before
			}
			network := list.Networks()[0]
			if ip := network.Addr(); !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				effects = append(effects, fmt.Sprintf("%s contains public addresses. VERNIMP may then connect to computers on the internet.", entry))
			}
			if netguard.WideNetwork(network) {
				effects = append(effects, fmt.Sprintf("%s is a large network. %s List only the networks you need.", entry, meaning))
			}
		}
	}
	// What no longer needs an approval for production.
	for _, looser := range []struct{ key, format string }{
		{"staging_device_networks", "Deliveries to devices in %s need no approval for production."},
		{"lab_networks", "Deliveries to devices in %s need no approval for production."},
		{"staging_zones", "Changes in the DNS zone %s and every name below it need no approval for production."},
		{"staging_directories", "Certificates from %q need no approval for production."},
	} {
		for _, entry := range added(looser.key) {
			effects = append(effects, fmt.Sprintf(looser.format, entry))
		}
	}
	if old, now := a.Config.IssuingCAAnchors, cfg.IssuingCAAnchors; reviewed("issuing_ca_trust_anchors") {
		for _, root := range slices.Concat(now.Lab, now.Staging) {
			if !slices.Contains(slices.Concat(old.Lab, old.Staging), root) {
				effects = append(effects, fmt.Sprintf("Certificates from the internal CA with the root %s… need no approval for production.", root[:16]))
			}
		}
	}
	slices.Sort(effects)
	classes := false
	for _, key := range []string{"device_allow_cidrs", "staging_device_networks", "lab_networks", "private_acme_directories", "staging_directories", "staging_zones", "issuing_ca_trust_anchors"} {
		classes = classes || reviewed(key)
	}
	if !classes {
		return effects, nil
	}
	cells := []*App{a}
	if a.cells() != nil {
		cells = a.cells()
	}
	for _, cell := range cells {
		envs := next.envs
		name := ""
		if a.cells() != nil {
			envs = envs.ForTenant(cell.Default, cell.Service.Environments.TenantNetworks)
			row, err := store.GetTenant(ctx, a.Platform.DB.SQL(), string(cell.ID))
			if err != nil {
				return nil, err
			}
			name = row.Name
		}
		lines, err := cell.Service.SettingEffects(ctx, envs, name)
		if err != nil {
			return nil, err
		}
		effects = append(effects, lines...)
	}
	return effects, nil
}

func tryListen(ctx context.Context, address string) error {
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", address)
	if err != nil {
		return err
	}
	return l.Close()
}

// listenProblem says why a listener cannot open. The numbers are those of
// Windows, whose sockets report their own.
func listenProblem(address string, err error) string {
	_, port, _ := net.SplitHostPort(address)
	var code syscall.Errno
	if errors.As(err, &code) {
		switch {
		case code == syscall.EADDRINUSE || code == 10048:
			return "Another program on this server already uses port " + port + ". Choose another port or stop that program."
		case code == syscall.EACCES || code == 10013:
			return "The service may not open port " + port + ". Choose a port from 1024 upwards, or allow the service to use lower ports as described in the runbook."
		case code == syscall.EADDRNOTAVAIL || code == 10049:
			return strings.TrimSuffix(strings.TrimSuffix(address, port), ":") + " is not an address of this server."
		}
	}
	return "The server cannot open " + address + "."
}

// workGate keeps new passes of the schedule out while the server waits to
// restart.
type workGate struct {
	mu     sync.Mutex
	active sync.WaitGroup
	closed bool
}

func (g *workGate) enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.active.Add(1)
	return true
}

func (g *workGate) leave() { g.active.Done() }

// drain waits for the passes that are inside.
func (g *workGate) drain() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
	g.active.Wait()
}

// requestReload asks the running server to start again with the saved
// settings. The request that saved them is answered first.
func (a *App) requestReload() {
	a.restarting.Store(true)
	select {
	case a.reloads <- struct{}{}:
	default:
	}
}

func (a *App) acceptReloads() {
	reloads := make(chan struct{}, 1)
	a.reloads, a.consoleAddressReload = reloads, reloads
}

func (a *App) engines() []*App {
	if cells := a.cells(); cells != nil {
		return cells
	}
	return []*App{a}
}

func (a *App) workingJobs() int {
	n := 0
	for _, cell := range a.engines() {
		n += cell.Engine.Running()
	}
	return n
}

// finishSteps lets every job finish the step it is in and starts none. An order
// or a delivery is therefore never cut off between a change and its record.
func (a *App) finishSteps() {
	for _, cell := range a.engines() {
		cell.work.drain()
		cell.Engine.Wait()
	}
}
