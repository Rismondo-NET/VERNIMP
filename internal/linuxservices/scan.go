// Package linuxservices finds the certificates that services on a Linux host
// are configured with. It reads configuration files and public certificates
// only: it changes nothing, starts nothing and never returns key material.
//
// Services are data (catalogue.go). Adding one normally needs a row there and
// a fixture, not code.
package linuxservices

import (
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Reasons why a service was not read completely. They are a closed list on the
// wire, so a report can never carry text from a configuration file.
const (
	ReasonVariable     = "variable"         // a value uses a variable this reader does not resolve
	ReasonInclude      = "include_missing"  // a required include has no file
	ReasonUnreadable   = "file_unreadable"  // a configuration file cannot be read
	ReasonSyntax       = "syntax"           // a file does not follow the expected syntax
	ReasonLimit        = "limit"            // size, count or time limit
	ReasonRelative     = "relative_path"    // a relative path has no documented base here
	ReasonCommand      = "included_command" // configuration produced by a command
	ReasonOtherFormat  = "other_format"     // settings also live in a format that is not read
	ReasonNoConfig     = "config_not_found" // the service runs, its configuration was not found
	ReasonKeyUnmatched = "key_unmatched"    // no unambiguous key for a certificate
	ReasonHome         = "home_directory"   // the agent has no access to home directories
	ReasonSource       = "external_source"  // certificates come from another provider
	ReasonCharacters   = "path_characters"  // a path cannot be shown or delivered to
)

// Reasons lists every reason a report can carry.
func Reasons() []string {
	return []string{ReasonVariable, ReasonInclude, ReasonUnreadable, ReasonSyntax, ReasonLimit, ReasonRelative, ReasonCommand,
		ReasonOtherFormat, ReasonNoConfig, ReasonKeyUnmatched, ReasonHome, ReasonSource, ReasonCharacters}
}

const (
	maxUses  = 64
	maxValue = 4096 // a path with its variables resolved
)

// Unit is a loaded systemd service.
type Unit struct {
	Name    string
	Running bool
	PID     int
}

// Use is one place where a service is configured with a certificate.
type Use struct {
	Config   string // configuration file; empty for the command line
	Line     int
	Layout   string
	State    string
	Cert     string // certificate, combined PEM or keystore
	Key      string
	Chain    string
	Leaf     *x509.Certificate
	CertFile FileInfo
	KeyFile  *FileInfo
	KeyFirst bool
	// KeyUnknown says that the configuration names a key which is not a file,
	// or a path that is not resolved.
	KeyUnknown bool
	// NoCheck says that the usual port does not present this certificate.
	NoCheck   bool
	Names     []string
	Port      int
	Container string     // name to show
	Origin    *Container // set if a container reads the files
	Unit      string     // the unit of this configuration file, if each file has its own
}

// Found is what the inspection learned about one service.
type Found struct {
	Service *Service
	Unit    string
	Running bool
	Loaded  bool // systemd knows a unit for it
	Reasons []string
	Uses    []Use
	// Socket is the local socket that the server settings name, also if they
	// name no certificate: the server can have that from elsewhere.
	Socket string
}

type scan struct {
	ctx     context.Context
	files   *Reader
	service *Service
	format  format
	doc     document
	defined map[string]string
	reasons []string
	// definedBytes is the size of the names and values in defined.
	definedBytes int
	seen         map[string]bool
	base         string // directory of the main configuration file
	uses         []Use
	socket       string
}

func (s *scan) note(reason string) {
	if !slices.Contains(s.reasons, reason) {
		s.reasons = append(s.reasons, reason)
	}
}

// stopped ends the work of a scan whose time is up.
func (s *scan) stopped() bool {
	if s.ctx.Err() == nil {
		return false
	}
	s.note(ReasonLimit)
	return true
}

func (s *scan) failed(err error) {
	switch {
	case errors.Is(err, errLimit), s.ctx.Err() != nil:
		s.note(ReasonLimit)
	default:
		s.note(ReasonUnreadable)
	}
}

// Discover inspects every service of the catalogue. Units are the loaded
// services of this host, or nil when systemd did not answer.
func Discover(ctx context.Context, files *Reader, units []Unit) (found []Found, complete bool) {
	complete = true
	rows := Catalogue()
	for i := range rows {
		if ctx.Err() != nil {
			return found, false
		}
		f, ok := inspect(ctx, files, &rows[i], units)
		if ok {
			found = append(found, f)
		}
	}
	return found, complete && ctx.Err() == nil
}

func inspect(ctx context.Context, files *Reader, service *Service, units []Unit) (Found, bool) {
	files.ctx = ctx
	s := &scan{ctx: ctx, files: files, service: service, format: service.Format, defined: map[string]string{}, seen: map[string]bool{},
		doc: document{groups: []group{{parent: -1}}}}
	unit, running, loaded := selectUnits(service, units)
	out := Found{Service: service, Unit: unit, Running: len(running) > 0, Loaded: len(loaded) > 0}
	roots := s.roots(running)
	present := len(roots) > 0
	for _, name := range roots {
		if service.Relative == "" || s.base == "" {
			s.base = path.Dir(name)
		}
		g := 0
		if service.Each {
			if g = s.newGroup(0, "", nil); g < 0 {
				break
			}
		}
		s.load(name, g, 0)
	}
	s.follow()
	if service.Extract != nil {
		service.Extract(s)
	}
	for _, rule := range service.Rules {
		s.apply(rule)
	}
	if s.fixed(running) {
		present = true
	}
	for _, name := range service.Unread {
		if matches, _, err := files.glob(ctx, name); err == nil && len(matches) > 0 {
			s.note(ReasonOtherFormat)
			present = true
		}
	}
	if !present && len(s.uses) == 0 {
		if !out.Running {
			return out, false
		}
		if len(service.Configs) > 0 && len(service.Fixed) == 0 {
			s.note(ReasonNoConfig)
		}
	}
	out.Reasons, out.Uses, out.Socket = s.reasons, s.uses, s.socket
	return out, true
}

// Inspect reads the configuration of one service, as Discover does.
func Inspect(ctx context.Context, files *Reader, service *Service, units []Unit) Found {
	found, _ := inspect(ctx, files, service, units)
	return found
}

// selectUnits prefers units with a main process: Debian starts postgresql and
// postfix through an empty unit next to one unit per instance. Several units
// of the same rank name none, because each one needs its own decision.
func selectUnits(service *Service, units []Unit) (name string, running []Unit, loaded []string) {
	var processes []Unit
	for _, u := range units {
		if !service.matches(u.Name) {
			continue
		}
		loaded = append(loaded, u.Name)
		if u.Running {
			running = append(running, u)
			if u.PID > 0 {
				processes = append(processes, u)
			}
		}
	}
	if len(processes) > 0 {
		running = processes
	}
	switch {
	case len(running) == 1:
		name = running[0].Name
	case len(running) == 0 && len(loaded) == 1:
		name = loaded[0]
	}
	return name, running, loaded
}

// SelectUnit returns the unit that activates a service, or no name and the
// candidates when that is not clear.
func SelectUnit(service *Service, units []Unit) (string, []string) {
	name, running, loaded := selectUnits(service, units)
	if len(running) > 0 {
		loaded = nil
		for _, u := range running {
			loaded = append(loaded, u.Name)
		}
	}
	return name, loaded
}

// roots returns the main configuration files: the one the running process
// names, otherwise the documented default locations that exist.
func (s *scan) roots(running []Unit) []string {
	var named []string
	for _, u := range running {
		args := s.arguments(u)
		for _, value := range flagValues(args, s.service.Flags) {
			if path.IsAbs(value) && !slices.Contains(named, value) {
				named = append(named, path.Clean(value))
			}
		}
		if s.service.Args {
			for i, arg := range args {
				if !strings.HasPrefix(arg, "-") {
					continue
				}
				name, value, ok := strings.Cut(arg, "=")
				if !ok && i+1 < len(args) {
					value = args[i+1]
				}
				// Command lines can hold passwords. Keep only what a rule asks for.
				if s.service.asksFor(name) {
					s.add(name, []string{value}, 0, "", 0)
				}
			}
		}
	}
	if len(named) > 0 {
		return named
	}
	var roots []string
	resolved := map[string]bool{}
	for _, pattern := range s.service.Configs {
		matches, more, err := s.files.glob(s.ctx, pattern)
		if more {
			s.note(ReasonLimit)
		}
		if err != nil && !missing(err) {
			s.failed(err)
		}
		for _, name := range matches {
			info, err := s.files.resolve(name)
			if err != nil || info.Dir || resolved[info.Path] {
				continue
			}
			resolved[info.Path] = true
			roots = append(roots, name)
		}
	}
	return roots
}

func (s *scan) arguments(u Unit) []string {
	if u.PID <= 0 {
		return nil
	}
	raw, err := s.files.commandLine(u.PID)
	defer clear(raw)
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
}

func flagValues(args, flags []string) (values []string) {
	for i, arg := range args {
		for _, flag := range flags {
			if arg == flag && i+1 < len(args) {
				values = append(values, args[i+1])
			} else if value, ok := strings.CutPrefix(arg, flag+"="); ok {
				values = append(values, value)
			}
		}
	}
	return values
}

func (s *scan) load(name string, g, depth int) {
	if s.stopped() || depth > maxDepth {
		s.note(ReasonLimit)
		return
	}
	data, info, err := s.files.read(name, maxConfigBytes)
	defer clear(data)
	if err != nil {
		s.failed(err)
		return
	}
	// The same file can be included from several places, but never from itself.
	if s.seen[info.Path] {
		return
	}
	s.seen[info.Path] = true
	s.parse(data, name, g, depth)
	delete(s.seen, info.Path)
}

func (s *scan) include(inc include, value, from string, g, depth int) {
	if value == "" || s.stopped() {
		return
	}
	if inc.command {
		s.note(ReasonCommand)
		return
	}
	expanded, ok := s.expand(value)
	if !ok {
		s.note(ReasonVariable)
		return
	}
	name := expanded
	if !path.IsAbs(name) {
		dir := s.base
		if s.format.relative {
			dir = path.Dir(from)
		} else if b := s.setting(s.service.Base); b != "" {
			dir = b
		}
		name = path.Join(dir, name)
	} else if strings.HasSuffix(name, "/") {
		name = path.Clean(name)
	}
	matches, more, err := s.files.glob(s.ctx, name)
	if more {
		s.note(ReasonLimit)
	}
	if err != nil {
		if missing(err) {
			if !inc.optional && !s.snippet(value) {
				s.note(ReasonInclude)
			}
		} else {
			s.failed(err)
		}
		return
	}
	for _, match := range matches {
		info, err := s.files.resolve(match)
		if err != nil {
			s.failed(err)
			continue
		}
		if !info.Dir {
			s.load(match, g, depth+1)
			continue
		}
		names, cut, err := s.files.list(match)
		if err != nil {
			s.failed(err)
			continue
		}
		if cut {
			s.note(ReasonLimit)
		}
		for _, entry := range names {
			if entry[0] == '.' || strings.HasSuffix(entry, "~") || !strings.HasSuffix(entry, inc.suffix) {
				continue
			}
			if info, err := s.files.resolve(path.Join(match, entry)); err == nil && !info.Dir {
				s.load(path.Join(match, entry), g, depth+1)
			}
		}
	}
}

// snippet reports whether a Caddy import names a block of the same file.
func (s *scan) snippet(name string) bool {
	return slices.ContainsFunc(s.doc.groups, func(g group) bool { return g.name == "("+name+")" })
}

// follow loads files that a setting names, such as a dynamic configuration.
func (s *scan) follow() {
	for _, name := range s.service.Follow {
		for _, x := range s.doc.settings {
			if x.matches(name) && len(x.values) > 0 {
				s.include(include{}, x.values[0], x.file, 0, 1)
			}
		}
	}
}

func (x setting) matches(name string) bool {
	if suffix, ok := strings.CutPrefix(name, "*"); ok {
		return len(x.path) >= len(suffix) && strings.EqualFold(x.path[len(x.path)-len(suffix):], suffix)
	}
	return strings.EqualFold(x.name, name) || strings.EqualFold(x.path, name)
}

// setting returns the last value of a name anywhere in the configuration.
func (s *scan) setting(name string) string {
	if name == "" {
		return ""
	}
	for i := len(s.doc.settings) - 1; i >= 0; i-- {
		if x := s.doc.settings[i]; x.matches(name) && len(x.values) > 0 {
			value, ok := s.expand(x.values[0])
			if !ok {
				return ""
			}
			return value
		}
	}
	return ""
}

// written returns the last value of a name as the configuration has it, with
// any variable in it.
func (s *scan) written(name string) string {
	for i := len(s.doc.settings) - 1; i >= 0; i-- {
		if x := s.doc.settings[i]; x.matches(name) && len(x.values) > 0 {
			return x.values[0]
		}
	}
	return ""
}

// expand resolves the documented variables of the service's own syntax. It
// reports false when anything variable is left. The result can leave the host
// as a path, so only pathVariable values are filled in.
func (s *scan) expand(value string) (string, bool) {
	if len(value) > maxValue {
		return "", false
	}
	for range 8 {
		if !strings.ContainsAny(value, "$") {
			break
		}
		at := strings.IndexByte(value, '$')
		rest := value[at+1:]
		name, length := "", 0
		if rest != "" && (rest[0] == '{' || rest[0] == '(') {
			closing := byte('}')
			if rest[0] == '(' {
				closing = ')'
			}
			if end := strings.IndexByte(rest, closing); end > 0 {
				name, length = rest[1:end], end+1
			}
		} else {
			for length < len(rest) && (rest[length] == '_' || rest[length] >= '0' && rest[length] <= '9' || rest[length]|0x20 >= 'a' && rest[length]|0x20 <= 'z') {
				length++
			}
			name = rest[:length]
		}
		replacement, ok := s.variable(name)
		if name == "" || !ok {
			return value, false
		}
		value = value[:at] + replacement + rest[length:]
		if len(value) > maxValue {
			return "", false
		}
	}
	if s.format.expand == expandMacros {
		// Longer names first, as one macro name can be part of another.
		macros := s.macros()
		names := slices.SortedFunc(maps.Keys(macros), func(a, b string) int {
			return cmp.Or(len(b)-len(a), strings.Compare(a, b))
		})
		for _, name := range names {
			if !strings.Contains(value, name) {
				continue
			}
			if !pathVariable(name, macros[name]) {
				return "", false
			}
			if value = strings.ReplaceAll(value, name, macros[name]); len(value) > maxValue {
				return "", false
			}
		}
	}
	return value, !strings.ContainsAny(value, "$%{}")
}

// pathVariable reports whether a variable can be part of a path: its value
// starts a path, itself or through another variable, and its name does not say
// that it is a secret. Any other variable leaves the reference unresolved.
func pathVariable(name, value string) bool {
	name = strings.ToLower(name)
	secret := slices.ContainsFunc([]string{"pass", "pwd", "secret", "token", "credential", "apikey", "api_key"}, func(word string) bool { return strings.Contains(name, word) }) ||
		slices.Contains(strings.FieldsFunc(name, func(c rune) bool { return c < 'a' || c > 'z' }), "pin")
	return !secret && len(value) <= maxValue && (strings.HasPrefix(value, "/") || strings.HasPrefix(value, "$"))
}

func (s *scan) variable(name string) (string, bool) {
	switch s.format.expand {
	case expandDefine:
		value, ok := s.defined[name]
		return value, ok && pathVariable(name, value)
	case expandSettings:
		if s.service.Defaults != nil {
			if value, ok := s.service.Defaults[name]; ok && !slices.ContainsFunc(s.doc.settings, func(x setting) bool { return x.name == name }) {
				return value, true
			}
		}
		for i := len(s.doc.settings) - 1; i >= 0; i-- {
			if x := s.doc.settings[i]; x.name == name && len(x.values) == 1 {
				return x.values[0], pathVariable(name, x.values[0])
			}
		}
	}
	return "", false
}

func (s *scan) macros() map[string]string {
	out := map[string]string{}
	for _, x := range s.doc.settings {
		if len(x.values) == 1 && len(x.name) > 2 && x.name[0] >= 'A' && x.name[0] <= 'Z' && strings.ToUpper(x.name) == x.name {
			out[x.name] = x.values[0]
		}
	}
	return out
}

// location turns a configured value into an absolute path. Every certificate,
// key and chain of every service goes through here or through file.
func (s *scan) location(value, from string) (string, bool) {
	return s.file(value, func() string {
		base := s.setting(s.service.Base)
		switch {
		case path.IsAbs(base):
			return base
		case path.IsAbs(s.service.Relative):
			return s.service.Relative
		case s.service.Relative == relativeToFile && from != "":
			return path.Dir(from)
		case s.service.Relative == relativeToConfig:
			return s.base
		}
		return ""
	})
}

// file is the one place that decides what a report can show as a path. A
// PKCS#11 URI can hold a PIN and an inline PEM block is the secret itself, so
// a value that is not plainly a file is dropped and never joined to a path.
func (s *scan) file(value string, base func() string) (string, bool) {
	value = fileScheme(value)
	if s.service.Trim != "" {
		value = strings.TrimSpace(strings.TrimLeft(value, s.service.Trim))
	}
	if value == "" {
		return "", false
	}
	if notFile(value) {
		s.note(ReasonSource)
		return "", false
	}
	value, ok := s.expand(value)
	if !ok {
		s.note(ReasonVariable)
		return "", false
	}
	if notFile(value) {
		s.note(ReasonSource)
		return "", false
	}
	if !path.IsAbs(value) {
		if !plainName(value) {
			s.note(ReasonSource)
			return "", false
		}
		dir := base()
		if !path.IsAbs(dir) {
			s.note(ReasonRelative)
			return "", false
		}
		value = path.Join(dir, value)
	}
	return path.Clean(value), true
}

// items splits a list of files, given as all words of its value. A URI or
// contents in place can hold the separators too, so the list ends at the first
// item that is not plainly a file. What follows can be the rest of a secret.
func (s *scan) items(values ...string) []string {
	names := strings.FieldsFunc(strings.Join(values, " "), func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	if at := slices.IndexFunc(names, func(name string) bool {
		if notFile(name) { // before the trim, which removes a line break
			return true
		}
		name = fileScheme(name)
		return name == "" || notFile(name) || name[0] != '/' && name[0] != '$' && !plainName(name)
	}); at >= 0 {
		s.note(ReasonSource)
		names = names[:at]
	}
	return names
}

// fileScheme removes the one scheme that names a local file.
func fileScheme(value string) string {
	value = strings.TrimSpace(value)
	if scheme := "file://"; len(value) > len(scheme) && strings.EqualFold(value[:len(scheme)], scheme) && value[len(scheme)] == '/' {
		return value[len(scheme):]
	}
	return value
}

// notFile recognizes certificates and keys that come from somewhere else: any
// scheme such as pkcs11:, engine:, store: or data:, and contents in place.
func notFile(value string) bool {
	if strings.ContainsAny(value, "\r\n\x00") || strings.Contains(value, "-----BEGIN") || strings.EqualFold(value, "[inline]") {
		return true
	}
	if value = strings.ToLower(value); strings.Contains(value, "pkcs11:") || strings.Contains(value, "pin-value=") {
		return true // also behind a path, as in a list where one file is expected
	}
	scheme, _, found := strings.Cut(value, ":")
	return found && scheme != "" && strings.Trim(scheme, "abcdefghijklmnopqrstuvwxyz0123456789+.-") == ""
}

// plainName holds for a relative path in the characters of ordinary file
// names. Anything else could be contents or a reference of another kind.
func plainName(value string) bool {
	return len(value) <= 255 && strings.Trim(value, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/@+~-") == ""
}

// members marks the groups that a rule applies to. A parent always comes
// before its children.
func (s *scan) members(names []string) []bool {
	in := make([]bool, len(s.doc.groups))
	for g := range in {
		in[g] = len(names) == 0
		if g > 0 && !in[g] {
			name := strings.ToLower(s.doc.groups[g].name)
			in[g] = in[s.doc.groups[g].parent] || slices.ContainsFunc(names, func(pattern string) bool {
				ok, _ := path.Match(pattern, name)
				return ok
			})
		}
	}
	return in
}

// inherited looks up the settings of one group or, when it has none, those of
// the closest enclosing group. It searches every group once.
func (s *scan) inherited(byGroup map[int][]setting, names []string) func(int) []setting {
	known := map[int][]setting{}
	var find func(g int) []setting
	find = func(g int) []setting {
		if g < 0 || len(names) == 0 {
			return nil
		}
		out, ok := known[g]
		if ok {
			return out
		}
		for _, x := range byGroup[g] {
			if len(x.values) > 0 && slices.ContainsFunc(names, x.matches) {
				out = append(out, x)
			}
		}
		if len(out) == 0 {
			out = find(s.doc.groups[g].parent)
		}
		known[g] = out
		return out
	}
	return find
}

func isOff(value string) bool {
	return slices.Contains([]string{"off", "no", "false", "0", "none", "disabled"}, strings.ToLower(value))
}

func (s *scan) apply(rule Rule) {
	if rule.Switch != "" {
		value := s.setting(rule.Switch)
		if isOff(value) || value == "" && !rule.DefaultOn {
			return
		}
	}
	byGroup := map[int][]setting{}
	var order []int
	in := s.members(rule.In)
	for _, x := range s.doc.settings {
		if !in[x.group] {
			continue
		}
		if len(byGroup[x.group]) == 0 {
			order = append(order, x.group)
		}
		byGroup[x.group] = append(byGroup[x.group], x)
	}
	for _, x := range s.doc.settings {
		if in[x.group] && len(x.values) > 0 && x.values[0] != "" && slices.ContainsFunc(rule.Socket, x.matches) {
			s.socket, _ = s.location(x.values[0], x.file)
		}
	}
	keysOf, chainsOf, skipOf := s.inherited(byGroup, rule.Key), s.inherited(byGroup, rule.Chain), s.inherited(byGroup, rule.Skip)
	namesOf, portsOf := s.inherited(byGroup, rule.Names), s.inherited(byGroup, rule.Port)
	any := false
	for _, g := range order {
		if s.stopped() {
			return
		}
		var certs []setting
		for _, x := range byGroup[g] {
			if len(x.values) > 0 && x.values[0] != "" && slices.ContainsFunc(rule.Cert, x.matches) {
				certs = append(certs, x)
			}
		}
		if len(certs) == 0 {
			continue
		}
		if rule.Last {
			certs = certs[len(certs)-1:]
		}
		keys := keysOf(g)
		if rule.Last && len(keys) > 1 {
			keys = keys[len(keys)-1:]
		}
		chains := chainsOf(g)
		if skip := skipOf(g); len(skip) > 0 && !isOff(skip[0].values[0]) {
			continue
		}
		if rule.Serves != nil && !rule.Serves(func(name string) (string, bool) {
			i := slices.IndexFunc(byGroup[g], func(x setting) bool { return x.matches(name) })
			if i < 0 || len(byGroup[g][i].values) == 0 {
				return "", i >= 0
			}
			return byGroup[g][i].values[0], true
		}) {
			continue
		}
		names, port := s.context(namesOf(g), portsOf(g), g, rule)
		for i, c := range certs {
			any = true
			u := Use{Config: c.file, Line: c.line, Names: names, Port: port, NoCheck: rule.NoCheck || rule.Presents != nil && !rule.Presents(s.written)}
			if notFile(fileScheme(c.values[0])) {
				s.note(ReasonSource)
				continue
			}
			var ok bool
			if u.Cert, ok = s.location(c.values[0], c.file); !ok {
				u.State, u.Layout = StateUnresolved, LayoutUnknown
				s.append(u)
				continue
			}
			var key setting
			switch {
			case len(keys) == len(certs):
				key = keys[i]
			case len(keys) == 1:
				key = keys[0]
			}
			if len(key.values) > 0 && key.values[0] != "" {
				u.Key, ok = s.location(key.values[0], key.file)
				u.KeyUnknown = !ok
			}
			if len(chains) > 0 && chains[0].values[0] != "" {
				u.Chain, _ = s.location(chains[0].values[0], chains[0].file)
			}
			s.finish(u)
		}
	}
	if !any && rule.DefaultCert != "" {
		if cert, ok := s.location(rule.DefaultCert, s.base+"/x"); ok {
			key, _ := s.location(rule.DefaultKey, s.base+"/x")
			s.finish(Use{Cert: cert, Key: key})
		}
	}
}

// context collects the DNS names and the port next to a certificate. They only
// prefill a form in the console.
func (s *scan) context(named, ports []setting, g int, rule Rule) (names []string, port int) {
	for _, x := range first(named) {
		for _, value := range first(x.values) {
			value = strings.ToLower(strings.Trim(value, "[]"))
			if len(names) < 4 && validName(value) && !slices.Contains(names, value) {
				names = append(names, value)
			}
		}
	}
	for _, x := range first(ports) {
		if port = lastPort(x.values[0]); port != 0 {
			return names, port
		}
	}
	for at := g; at > 0 && rule.PortArg; at = s.doc.groups[at].parent {
		for _, arg := range first(s.doc.groups[at].args) {
			if port = lastPort(arg); port != 0 {
				return names, port
			}
		}
	}
	return names, 0
}

// first bounds the work for values that only prefill a form.
func first[T any](values []T) []T { return values[:min(len(values), 64)] }

func lastPort(value string) int {
	if at := strings.LastIndexByte(value, ':'); at >= 0 {
		value = value[at+1:]
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}

func validName(name string) bool {
	if len(name) == 0 || len(name) > 253 || !strings.Contains(name, ".") || strings.Trim(name, "0123456789.") == "" {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if c != '-' && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
				return false
			}
		}
	}
	return true
}

func (s *scan) append(u Use) {
	if s.service.UnitOf != nil && u.Config != "" {
		u.Unit = s.service.UnitOf(u.Config)
	}
	for i, old := range s.uses {
		if old.Cert == u.Cert && old.Key == u.Key && old.Chain == u.Chain && old.State == u.State && old.Unit == u.Unit && old.Container == u.Container && (old.Origin == nil || *old.Origin == *u.Origin) {
			// The same files in several server blocks are one place.
			for _, name := range u.Names {
				if len(old.Names) < 4 && !slices.Contains(old.Names, name) {
					old.Names = append(old.Names, name)
				}
			}
			s.uses[i].Names = old.Names
			s.uses[i].NoCheck = old.NoCheck && u.NoCheck
			s.uses[i].KeyUnknown = old.KeyUnknown || u.KeyUnknown
			return
		}
	}
	if len(s.uses) >= maxUses {
		s.note(ReasonLimit)
		return
	}
	s.uses = append(s.uses, u)
}

// finish reads the public certificate of a reference and settles its layout.
func (s *scan) finish(u Use) {
	if s.stopped() {
		return
	}
	m, info := s.files.readMaterial(u.Cert)
	if m.limited {
		s.note(ReasonLimit)
	}
	u.Layout, u.Leaf, u.CertFile, u.KeyFirst = m.layout, m.leaf, info, m.keyFirst
	if m.state == StateUnreadable && homePath(u.Cert) {
		s.note(ReasonHome)
	}
	if u.Layout == LayoutPEM || u.Layout == LayoutCombined || u.Layout == LayoutUnknown {
		if u.Key == u.Cert {
			u.Key = ""
		}
		switch {
		case u.Key != "":
			// A separate key file wins over a key that is also in the PEM.
			if u.Layout == LayoutCombined {
				u.Layout = LayoutPEM
			}
			if info, err := s.files.resolve(u.Key); err == nil {
				u.KeyFile = &info
			}
		case u.Layout == LayoutPEM && m.state != StateEmpty:
			s.note(ReasonKeyUnmatched)
		}
	}
	m.keyed(u)
	u.State = m.state
	if m.entries > 1 {
		s.note(ReasonKeyUnmatched) // which alias is served is not decided by the file
	}
	s.append(u)
}

func homePath(name string) bool {
	return strings.HasPrefix(name, "/home/") || strings.HasPrefix(name, "/root/") || strings.HasPrefix(name, "/run/user/")
}

// fixed reads documented locations that need no configuration entry.
func (s *scan) fixed(running []Unit) bool {
	present := false
	for _, f := range s.service.Fixed {
		pattern := f.Cert
		if !path.IsAbs(pattern) {
			dir := s.service.Dir
			for _, u := range running {
				if values := flagValues(s.arguments(u), s.service.DirFlags); len(values) > 0 && path.IsAbs(values[len(values)-1]) {
					dir = path.Clean(values[len(values)-1])
				}
			}
			pattern = path.Join(dir, pattern)
		}
		matches, more, err := s.files.glob(s.ctx, pattern)
		if more {
			s.note(ReasonLimit)
		}
		if err != nil {
			if homePath(pattern) && len(running) > 0 {
				s.note(ReasonHome)
			}
			continue
		}
		if f.LastOnly && len(matches) > 1 {
			matches = matches[len(matches)-1:]
		}
		for _, cert := range matches {
			present = true
			if f.Layout != "" {
				info, _ := s.files.resolve(cert)
				s.append(Use{Cert: cert, Layout: f.Layout, State: StateUnsupported, CertFile: info})
				continue
			}
			key := f.Key
			if stem, ok := strings.CutPrefix(key, "*"); ok {
				key = strings.TrimSuffix(cert, path.Ext(cert)) + stem
			} else if key != "" && !path.IsAbs(key) {
				key = path.Join(path.Dir(cert), key)
			}
			if key != "" {
				if _, err := s.files.resolve(key); err != nil {
					key = ""
				}
			}
			s.finish(Use{Cert: cert, Key: key})
		}
	}
	return present
}
