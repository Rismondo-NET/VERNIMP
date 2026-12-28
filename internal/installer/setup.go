package installer

// The guided first installation: what it finds out by itself, what it asks,
// what it shows before anything is written, and the last screen, which hands
// the person over to the console.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	// installerCommand is how the installed installer is called.
	installerCommand = current + "/vernimp-installer"
	// removalTool stays behind an ordinary uninstall so that what was kept can
	// still be removed, or looked at, without the release archive.
	removalTool = optDir + "/vernimp-installer"
	// removalRecord holds the SHA-256 of the removal tool. It is written before
	// the tool and deleted after it: only a file that matches it is replaced or
	// deleted.
	removalRecord = optDir + "/.removal-tool"
	// setupLinkPath receives the one-time link of an installation without a
	// terminal. Only root can read it.
	setupLinkPath = configDir + "/setup-link"
)

// setupHost is what the guided installation asks the operating system.
type setupHost interface {
	// addresses lists every address of this server.
	addresses() ([]localAddress, error)
	// hostName is the complete name of this server, or "" when it has none.
	hostName(context.Context) string
	// lookupName asks the DNS servers of this host, not its hosts file.
	lookupName(context.Context, string) nameAnswer
	firewall(context.Context, netip.AddrPort) (firewallState, error)
	firewallPort(ctx context.Context, r firewallRule, open bool) error
	// consoleLeaf is the SHA-256 of the certificate the console serves for its
	// first name, read over the same verified connection as health.
	consoleLeaf(context.Context, clock.Clock, Answers, []byte, string) (string, error)
	// serviceLog returns the last log lines of the service.
	serviceLog(context.Context) []string
	// setupToken issues another first-administrator token on the stopped
	// installation. app.ErrAdministratorExists says there is nothing to issue.
	setupToken(context.Context, app.Config, clock.Clock, string) (vault.Secret, error)
	// runsFrom says whether the running program is a file of that directory.
	runsFrom(string) bool
}

// initRun is what a first initialization needs beside the configuration.
type initRun struct {
	out     io.Writer // for what a person must know
	details io.Writer
	clk     clock.Clock
	version string
}

// setupFlags are the answers given on the command line.
type setupFlags struct {
	listen, names, dataDir string
	unattended, firewall   bool
}

func (f setupFlags) given() bool { return f.listen != "" || f.names != "" || f.dataDir != "" }

var (
	errStopped = errors.New("stopped")
	// errNoTerminal is the refusal to ask questions nobody can see or answer.
	errNoTerminal = errors.New("the questions and the one-time link are shown on a terminal only, and this is not one. To install without questions add --unattended, which uses the proposed values (--listen, --names and --data-dir change them), or --answers FILE. The one-time link then goes to /etc/vernimp/setup-link, which only root can read")
)

// detail prints what is of interest only with --verbose.
func (c *command) detail(format string, args ...any) {
	if c.verbose {
		c.say(format, args...)
	}
}

func (c *command) detailWriter() io.Writer {
	if c.verbose {
		return plainWriter{c.out}
	}
	return io.Discard
}

// plainWriter hides that a writer is a file, for output that carries no token.
type plainWriter struct{ io.Writer }

// outTerminal says whether what is printed can be seen by a person. A writer
// that is not a file is the caller's own terminal, for example in a test.
func (c *command) outTerminal() bool { return app.CheckInitTerminal(c.out) == nil }

func (c *command) attended() bool {
	return c.outTerminal() && (c.stdin == nil || purgeTerminal(c.stdin))
}

// ask repeats a question until check accepts the answer. An empty answer is
// the proposal. check returns the sentence that says how to correct it.
func (c *command) ask(question, proposal string, check func(string) string) error {
	for {
		typed, err := c.input(question)
		if err != nil {
			return err
		}
		if typed == "" {
			typed = proposal
		}
		problem := check(typed)
		if problem == "" {
			return nil
		}
		c.say("   %s\n", problem)
	}
}

// proposeListen is the first free port of the likeliest address.
func (c *command) proposeListen(ctx context.Context, ip netip.Addr) netip.AddrPort {
	for _, p := range consolePorts() {
		if ap := netip.AddrPortFrom(ip, p); c.host.port(ctx, ap.String()) == nil {
			return ap
		}
	}
	return netip.AddrPortFrom(ip, consolePorts()[0])
}

// usedPortNote says why another port than the usual one is proposed.
func usedPortNote(proposal netip.AddrPort) string {
	if usual := consolePorts()[0]; proposal.Port() != usual {
		return fmt.Sprintf("   Port %d is used by another program, so port %d is proposed.\n", usual, proposal.Port())
	}
	return ""
}

// listenProblem says why the console cannot listen there.
func (c *command) listenProblem(ctx context.Context, ap netip.AddrPort, own []localAddress) string {
	a := Answers{Listen: ap.String(), DataDir: defaultData}
	if ap.Port() < 1024 {
		return "The service runs without administrator rights and cannot use port " + fmt.Sprint(ap.Port()) + ". Choose a port from 1024 to 65535, for example 8443."
	}
	if err := a.validate(); err != nil {
		return ap.Addr().String() + " is not a private address. The console must not be open to the internet: choose a private address of this server, or 127.0.0.1 and an SSH tunnel."
	}
	if !ap.Addr().IsLoopback() && len(own) > 0 && !slices.ContainsFunc(own, func(l localAddress) bool { return l.ip.WithZone("").Unmap() == ap.Addr() }) {
		return "This server does not have the address " + ap.Addr().String() + ". Choose one of its own addresses."
	}
	if c.host.port(ctx, ap.String()) != nil {
		return fmt.Sprintf("Port %d on %s is used by another program. Choose another port, for example %d.", ap.Port(), ap.Addr(), c.otherPort(ctx, ap))
	}
	return ""
}

func (c *command) otherPort(ctx context.Context, used netip.AddrPort) uint16 {
	for _, p := range append(consolePorts(), used.Port()+1) {
		if p > 1023 && p != used.Port() && c.host.port(ctx, netip.AddrPortFrom(used.Addr(), p).String()) == nil {
			return p
		}
	}
	return used.Port() + 1
}

// parseNames reads typed console names. The listen address is always one, and
// always the first: the internal CA can sign it whatever the names are.
func parseNames(typed, listen string) ([]string, string) {
	ap, err := netip.ParseAddrPort(listen)
	if err != nil {
		return nil, "The address is not valid."
	}
	names := []string{ap.Addr().String()}
	if t := strings.ToLower(strings.TrimSpace(typed)); t == "" || t == "none" || t == "-" {
		return names, ""
	}
	for _, n := range strings.FieldsFunc(strings.ToLower(typed), func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		if strings.Contains(n, "/") || strings.Contains(n, ":") && net.ParseIP(strings.Trim(n, "[]")) == nil {
			return nil, "Type only the name, without https:// and without a port, for example console.example.test."
		}
		n = strings.TrimSuffix(n, ".")
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	probe := Answers{Listen: listen, AllowedHosts: slices.Clone(names), DataDir: defaultData}
	if probe.validate() != nil {
		return nil, "Use letters, digits, hyphens and dots, for example console.example.test. Separate several names with commas."
	}
	return probe.AllowedHosts, ""
}

func (c *command) dataProblem(dir string) string {
	a := defaults()
	a.DataDir = dir
	if a.validate() != nil {
		return "Use a folder of its own below /var/lib, /srv, /mnt or /opt, without spaces, for example " + defaultData + "."
	}
	if _, err := c.host.inspect(dir); err == nil {
		return dir + " already exists. Choose a folder that does not exist yet; the installer creates it."
	} else if !errors.Is(err, fs.ErrNotExist) {
		return dir + " cannot be looked at. Choose another folder."
	}
	if err := c.host.trustedParent(dir); err != nil {
		return "The folder " + path.Dir(dir) + " does not exist or other accounts can write to it. Create it as root first, or choose another one."
	}
	if free, err := c.host.space(dir); err != nil || free < neededSpace {
		return fmt.Sprintf("Only %s are free there and at least %s are needed. Choose a folder on a larger disk.", size(free), size(neededSpace))
	}
	return ""
}

// neededSpace is what the program and a first database need on a filesystem.
const neededSpace = 512 << 20

func size(n uint64) string {
	if n >= 10<<30 {
		return fmt.Sprintf("%d GB", n>>30)
	}
	return fmt.Sprintf("%d MB", n>>20)
}

// proposals fills what was not given on the command line with what this server
// says about itself.
func (c *command) proposals(ctx context.Context, f setupFlags) (Answers, []localAddress, []localAddress, error) {
	a := defaults()
	own, err := c.host.addresses()
	if err != nil {
		own = nil
	}
	choices := consoleAddresses(own)
	ip := netip.MustParseAddr("127.0.0.1")
	if len(choices) > 0 {
		ip = choices[0].ip
	}
	proposal := c.proposeListen(ctx, ip)
	if f.listen != "" {
		ap, problem := parseListen(f.listen, proposal, nil)
		if problem == "" {
			problem = c.listenProblem(ctx, ap, own)
		}
		if problem != "" {
			return a, nil, nil, fmt.Errorf("--listen: %s", problem)
		}
		proposal = ap
	}
	a.Listen = proposal.String()
	names := f.names
	if names == "" && !proposal.Addr().IsLoopback() {
		names = c.host.hostName(ctx)
	}
	list, problem := parseNames(names, a.Listen)
	if problem != "" && f.names != "" {
		return a, nil, nil, fmt.Errorf("--names: %s", problem)
	} else if problem != "" {
		list, _ = parseNames("", a.Listen) // an unusable host name is no reason to stop
	}
	a.AllowedHosts = list
	if f.dataDir != "" {
		if problem := c.dataProblem(f.dataDir); problem != "" {
			return a, nil, nil, fmt.Errorf("--data-dir: %s", problem)
		}
		a.DataDir = f.dataDir
	}
	return a, own, choices, nil
}

// questions asks at most three things. Enter accepts each proposal.
func (c *command) questions(ctx context.Context, f setupFlags, version string) (Answers, error) {
	a, own, choices, err := c.proposals(ctx, f)
	if err != nil {
		return a, err
	}
	c.say("\nVERNIMP %s: installation\n\nEnter accepts each proposed value. Ctrl+C cancels.\nNo installation changes until you type y at review.\nBrowsers use this address. Set up the separate agent\nport later in the console.\n", version)
	return c.askFields(ctx, a, f, own, choices, false)
}

// askFields also edits a single field at review. The other fields come
// from the previous answers, even when a proposal has since changed.
func (c *command) askFields(ctx context.Context, a Answers, f setupFlags, own, choices []localAddress, edit bool) (Answers, error) {
	n, total := 0, 0
	for _, given := range []string{f.listen, f.names, f.dataDir} {
		if given == "" {
			total++
		}
	}
	title := func(text string) {
		n++
		c.say("\n%d of %d  %s\n", n, total, text)
	}
	proposal := netip.MustParseAddrPort(a.Listen)
	if f.listen == "" {
		title("Address of the console")
		c.say("   Choose a private IP your browser can reach.\n   For SSH access only, enter 127.0.0.1:8443.\n")
		if !edit {
			c.say("%s", usedPortNote(proposal))
		}
		question := "   Address and port [" + proposal.String() + "]: "
		var ips []netip.Addr
		switch {
		case len(choices) > 1:
			for i, l := range choices {
				ips = append(ips, l.ip)
				note := l.link
				if l.main {
					note += ", main network connection"
				} else if l.virtual() {
					note += ", containers or virtual machines"
				}
				c.say("   %d) %-16s %s\n", i+1, l.ip, note)
			}
			question = "   Number, or address and port [" + proposal.String() + "]: "
		case len(choices) == 0:
			c.say("   This server has no private address. Use SSH.\n   The last screen shows the tunnel command.\n")
		}
		if err := c.ask(question, proposal.String(), func(typed string) string {
			ap, problem := parseListen(typed, proposal, ips)
			if problem == "" {
				problem = c.listenProblem(ctx, ap, own)
			}
			if problem == "" {
				a.Listen = ap.String()
			}
			return problem
		}); err != nil {
			return a, err
		}
	}
	ip := netip.MustParseAddrPort(a.Listen).Addr()
	if f.names == "" {
		title("Name of the console")
		proposed := strings.Join(a.AllowedHosts[1:], ", ")
		if ip.IsLoopback() && !edit {
			proposed = ""
		}
		c.say("   Optional browser name, e.g. console.example.test.\n   Use %s without public DNS.\n", ip)
		question := "   Name [" + proposed + "]: "
		if proposed == "" {
			question = "   Name (e.g. console.example.test), Enter for none: "
		} else {
			c.say("   Type none for IP only, or names separated by commas.\n")
		}
		if err := c.ask(question, proposed, func(typed string) string {
			names, problem := parseNames(typed, a.Listen)
			if problem == "" {
				a.AllowedHosts = names
			}
			return problem
		}); err != nil {
			return a, err
		}
	} else {
		a.AllowedHosts, _ = parseNames(f.names, a.Listen)
	}
	if f.names == "" || edit && f.listen == "" {
		for _, name := range a.AllowedHosts[1:] {
			if _, err := netip.ParseAddr(name); err != nil && !ip.IsLoopback() {
				note, _ := c.host.lookupName(ctx, name).about(name, ip)
				c.say("   %s\n", note)
			}
		}
	}
	if f.dataDir == "" {
		title("Folder for the database and its backups")
		c.say("   Choose a new folder. This choice is permanent.\n   Leave space for future backups.\n")
		free := ""
		if n, err := c.host.space(a.DataDir); err == nil {
			free = " (" + size(n) + " free)"
		}
		if err := c.ask("   Folder ["+a.DataDir+"]"+free+": ", a.DataDir, func(typed string) string {
			problem := c.dataProblem(typed)
			if problem == "" {
				a.DataDir = typed
			}
			return problem
		}); err != nil {
			return a, err
		}
	}
	c.say("\n")
	return a, nil
}

// planFirewall finds out whether a firewall keeps other computers out, and
// asks. want is an answer given before: on the command line, or in a run that
// was interrupted. It is then either done, or the last lines say why not.
func (c *command) planFirewall(ctx context.Context, a Answers, ask, want bool) (*firewallRule, error) {
	listen, err := netip.ParseAddrPort(a.Listen)
	if err != nil {
		return nil, err
	}
	s, note := firewallState{}, "The console listens only on this server, so no port was opened."
	if !listen.Addr().IsLoopback() {
		switch s, err = c.host.firewall(ctx, listen); {
		case err != nil:
			s, note = firewallState{}, fmt.Sprintf("The firewall could not be read, so port %d was not opened: %v", listen.Port(), err)
		case s.open:
			note = fmt.Sprintf("Port %d is already open in %s.", s.Port, s.Tool)
		default:
			note = "Neither ufw nor firewalld is active, so no port was opened."
		}
	}
	if s.Tool == "" || s.open {
		if want {
			c.firewallNote = note
		}
		return nil, nil
	}
	if !s.valid() {
		// The installer opens no port below 1024. A console can be moved to one
		// in its settings, and then a person opens it.
		c.firewallNote = s.closedNote()
		return nil, nil
	}
	if ask && !want {
		if want, err = c.yesNo(firewallQuestion(s), false); err != nil {
			return nil, err
		}
		c.say("\n")
	}
	if !want {
		c.firewallNote = s.closedNote()
		return nil, nil
	}
	return &s.firewallRule, nil
}

// reviewPlan is for a fresh interactive installation only. A change to the
// listener invalidates any firewall consent for the previous address.
func (c *command) reviewPlan(ctx context.Context, i systemInfo, b *Bundle, a Answers, named settingsAnswers, force, open bool) (Answers, bool, *firewallRule, error) {
	var rule *firewallRule
	checkFirewall := true
	for {
		forced, err := c.preflight(ctx, i, b, a, named, nil, force)
		if err != nil && !errors.Is(err, errPreflightBlocked) {
			return a, false, nil, err
		}
		blocked := err != nil
		if blocked {
			c.say("Fix the problem and type r to check again.\n")
		} else {
			c.say("Passed: service checks, disk space and HTTPS port.\n")
			if checkFirewall {
				c.firewallNote = ""
				rule, err = c.planFirewall(ctx, a, true, open)
				if err != nil {
					return a, false, nil, err
				}
				checkFirewall = false
			}
			c.showPlan(b, a, freshSet(named), rule)
		}
		c.say("Type 1 to change address, 2 names or 3 folder.\n")
		if !blocked && (rule != nil || c.firewallNote != "") {
			c.say("Type 4 to reconsider the firewall rule.\n")
		}
		prompt := "Install now? [y/N]: "
		if blocked {
			prompt = "Check again, change or cancel [r/1-3/N]: "
		}
	askAgain:
		typed, readErr := c.input(prompt)
		if readErr != nil {
			return a, false, nil, readErr
		}
		switch strings.ToLower(typed) {
		case "y", "yes":
			if !blocked {
				return a, forced, rule, nil
			}
		case "", "n", "no":
			return a, false, nil, errStopped
		case "r":
			i = c.host.info(ctx)
			continue
		case "4":
			if !blocked && (rule != nil || c.firewallNote != "") {
				checkFirewall, open = true, false
				continue
			}
		case "1", "2", "3":
			f := setupFlags{listen: a.Listen, names: strings.Join(a.AllowedHosts[1:], ","), dataDir: a.DataDir}
			if f.names == "" {
				f.names = "none"
			}
			switch typed {
			case "1":
				f.listen = ""
			case "2":
				f.names = ""
			case "3":
				f.dataDir = ""
			}
			own, _ := c.host.addresses()
			next, e := c.askFields(ctx, a, f, own, consoleAddresses(own), true)
			if e != nil {
				return a, false, nil, e
			}
			if e = next.validate(); e != nil {
				return a, false, nil, e
			}
			if e = validateSettings(next.config(), freshSet(named)); e != nil {
				return a, false, nil, e
			}
			if next.Listen != a.Listen {
				checkFirewall, open = true, false
			}
			a = next
			continue
		}
		if blocked {
			c.say("Type r to check again, 1, 2, 3 or n to cancel.\n")
		} else {
			c.say("Type y for yes or n for no, or a setting number.\n")
		}
		goto askAgain
	}
}

func (c *command) showPlan(b *Bundle, a Answers, set serverSettings, rule *firewallRule) {
	c.say("VERNIMP %s will be installed like this:\n\n", b.Version)
	row := func(name, value string) { c.say(" %-12s%s\n", name, value) }
	row("1 Address", a.Listen)
	row("2 Names", strings.Join(a.AllowedHosts, ", "))
	row("3 Data", a.DataDir)
	if rule != nil {
		row("4 Firewall", fmt.Sprintf("%s opens port %d %s", rule.Tool, rule.Port, rule.scope()))
	} else {
		row("Firewall", "no rule added")
	}
	if netip.MustParseAddrPort(a.Listen).Addr().IsLoopback() {
		row("Access", "this server or an SSH tunnel only")
	} else {
		row("Access", "anyone who can reach this port")
	}
	row("Program", optDir)
	row("Settings", configDir+" and the database key")
	row("Services", "systemd starts vernimpd and enables")
	row("", "daily backups and the updater")
	row("Account", account+" (no login)")
	row("Downloads", "none needed to finish installation")
	row("Network", "HTTPS on the address above")
	if set.UpdateRepository == "" {
		row("Updates", "off")
	} else {
		row("Updates", "checks github.com/"+set.UpdateRepository)
	}
	c.say("\nIf interrupted after y, repeat the same command.\nRecorded steps and data are kept. Finish setup first,\nthen remove the program if needed:\n  sudo /opt/vernimp/current/vernimp-installer uninstall\n")
}

// yesNo asks until the answer is one of those it names. Enter is the proposal.
func (c *command) yesNo(question string, proposal bool) (yes bool, err error) {
	err = c.ask(question, "", func(typed string) string {
		switch strings.ToLower(typed) {
		case "":
			yes = proposal
		case "y", "yes":
			yes = true
		case "n", "no":
			yes = false
		default:
			return "Type y for yes or n for no."
		}
		return ""
	})
	return yes, err
}

// consoleHost is the name for the link: one that DNS sends to this server,
// else the address, which always works.
func (c *command) consoleHost(ctx context.Context, a Answers) string {
	listen, err := netip.ParseAddrPort(a.Listen)
	if err != nil {
		return a.AllowedHosts[0]
	}
	for _, name := range a.AllowedHosts {
		if _, err := netip.ParseAddr(name); err == nil || listen.Addr().IsLoopback() {
			continue
		}
		if c.host.lookupName(ctx, name).reaches(listen.Addr()) {
			return name
		}
	}
	return listen.Addr().String()
}

// origin is the console's address for a browser.
func (c *command) origin(ctx context.Context, a Answers) string {
	a = c.inUse(a)
	_, port, _ := net.SplitHostPort(a.Listen)
	return "https://" + net.JoinHostPort(c.consoleHost(ctx, a), port)
}

// spelledFingerprint writes a digest the way Firefox and Safari show it.
func spelledFingerprint(digest string) string {
	digest = strings.ToUpper(digest)
	var b strings.Builder
	for i := 0; i+1 < len(digest); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(digest[i : i+2])
	}
	return b.String()
}

// handOver is the last screen: the link with the one-time token, and how to
// know that the page is really this server. Without a terminal the link goes
// to a file of root and only its path is printed.
func (c *command) handOver(ctx context.Context, a Answers, ca []byte, version string) error {
	a = c.inUse(a)
	link := app.SetupLink(c.origin(ctx, a), string(c.token.Reveal()))
	c.say("\nInstalled. HTTPS answered on this server.\nSetup is waiting for the first administrator.\n\n1. Open the private link in your browser. Do not share it.\n")
	until := c.tokenUntil.Local().Format("15:04 MST")
	if c.linkToFile || !c.outTerminal() {
		if err := c.host.write(setupLinkPath, []byte(link+"\n"), 0o600, rootOwner); err != nil {
			return fmt.Errorf("the one-time link could not be written: %w", err)
		}
		c.say("\nThe link for the first administrator is in %s, which only root can read.\nIt works once, until %s. Open it in your browser.\nShow it with: sudo cat %s\n", setupLinkPath, until, setupLinkPath)
	} else {
		if err := c.dropSetupLink(); err != nil {
			return err
		}
		c.say("\n   %s\n\nIt works once, until %s.\n", link, until)
	}
	listen, _ := netip.ParseAddrPort(a.Listen)
	if listen.Addr().IsLoopback() {
		c.say("\nFrom your computer, open an SSH tunnel first.\nUse your SSH login and server. Leave it open.\n   ssh -L %d:%s your-name@this-server\n", listen.Port(), a.Listen)
	}
	c.say("\n2. Check the certificate before continuing.\n")
	c.sayFingerprint(ctx, a, ca, version)
	c.say("\n3. Only after a match, create the administrator.\n")
	cfg, err := c.retainedConfig()
	if err != nil {
		c.say("Cannot confirm whether this server is prepared for tenants.\nCheck the configuration before signing in.\n")
	} else if cfg.PreparingTenants {
		c.say("Stop before signing in for tenant conversion.\n")
	} else {
		c.say("4. Sign in. Follow the setup guide to back up and\n   request a test certificate from a staging issuer.\n")
	}
	c.say("\nCannot connect? Check the address and firewall for\nTCP port %d from your computer. Keep it private.\n", listen.Port())
	if !listen.Addr().IsLoopback() {
		c.say("If SSH works, use this tunnel on your computer.\nReplace your-name@this-server with your SSH login.\n   ssh -D 127.0.0.1:1080 your-name@this-server\nIn a separate Firefox profile, use Network Settings,\nManual proxy, SOCKS5, host 127.0.0.1, port 1080.\nAll browsing in that profile goes through this server.\nOpen the original link. Close the profile when done.\n")
	}
	c.say("\nLink expired or lost? Make a new one:\n   sudo %s setup-link\nStatus and service log:\n   sudo %s status\n   sudo journalctl -u vernimpd.service -b\n", installerCommand, installerCommand)
	return nil
}

func (c *command) sayFingerprint(ctx context.Context, a Answers, ca []byte, version string) {
	leaf, err := c.host.consoleLeaf(ctx, c.clk, a, ca, version)
	if err != nil || !hashPattern.MatchString(leaf) {
		c.say("\nIts fingerprint could not be read now. Stop here.\nCheck the service and request a new link.\nThe CA certificate to trust is %s.\n", caPath)
		return
	}
	c.say("\nIn the browser warning, view the server certificate.\nCompare every digit of its SHA-256 fingerprint.\nChrome and Edge show\n\n   %s\n\nFirefox and Safari show\n\n   %s\n\nIf it differs, close the page. Do not sign in.\n", leaf, spelledFingerprint(leaf))
}

func (c *command) dropSetupLink() error {
	if _, err := c.host.inspect(setupLinkPath); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return c.host.remove(setupLinkPath, false)
}

// renewToken issues a token for an installation that runs without an
// administrator. The database has one writer, so the service is stopped for
// it, and started again whatever happens.
func (c *command) renewToken(ctx context.Context, a Answers, ca []byte, version string) error {
	cfg, err := c.retainedConfig()
	if err != nil {
		return err
	}
	var token vault.Secret
	if err = c.host.control(ctx, "stop", units[0]); err == nil {
		token, err = c.host.setupToken(ctx, cfg.Config, c.clk, version)
	}
	issued := c.clk.Now()
	// Neither Ctrl+C, a lost connection nor a failed stop leaves the console down.
	if startErr := c.enableStart(context.WithoutCancel(ctx), units[0]); startErr != nil {
		return errors.Join(err, startErr)
	}
	if err != nil {
		return err
	}
	if _, err := c.waitReady(ctx, a, ca, version); err != nil {
		return err
	}
	c.token, c.tokenUntil = token, issued.Add(app.InitTokenLifetime)
	return nil
}

// setupLink is the command that replaces an expired or lost link.
func (c *command) setupLink(ctx context.Context) error {
	lock, err := c.host.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	s, err := c.state()
	if err != nil {
		return err
	}
	if s == nil || s.Phase != installed {
		return errors.New("there is no finished installation on this server. Run the installation again; it continues where it stopped")
	}
	if err := c.requireCombinedService(); err != nil {
		return errors.New("this installation serves several tenants and already has its administrators. For a lost password see “Recover administrator access” in the runbook")
	}
	if err := c.noInterruptedUpdate(); err != nil {
		return err
	}
	// The program that opens the database must be the version that wrote it.
	if !c.host.runsFrom(path.Join(releases, s.Version)) {
		return fmt.Errorf("use the installed program: sudo %s setup-link", installerCommand)
	}
	ca, err := c.caCertificate()
	if err != nil {
		return err
	}
	if err := c.enableStart(ctx, units[0]); err != nil {
		return err
	}
	bootstrap, err := c.waitReady(ctx, s.Answers, ca, s.Version)
	if err != nil {
		return err
	}
	if !bootstrap {
		return c.haveAdministrator(ctx, s.Answers)
	}
	c.say("Making a new link. The console restarts, which takes a few seconds.\n")
	if err := c.renewToken(ctx, s.Answers, ca, s.Version); errors.Is(err, app.ErrAdministratorExists) {
		return c.haveAdministrator(ctx, s.Answers)
	} else if err != nil {
		return err
	}
	if err := c.handOver(ctx, s.Answers, ca, s.Version); err != nil || !s.owes(giveLink) {
		return err
	}
	s.settle(giveLink)
	return c.save(s)
}

func (c *command) haveAdministrator(ctx context.Context, a Answers) error {
	if err := c.dropSetupLink(); err != nil {
		return err
	}
	c.say("The administrator exists already, so there is no link to make.\nSign in at %s\nPassword lost? sudo %s/vernimpd admin recover -config %s\n", c.origin(ctx, a), current, configPath)
	return nil
}

// explain completes the message of an installation that did not finish: what
// was changed, and what to do next.
func (c *command) explain(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil && !errors.Is(err, errStopped) {
		err = fmt.Errorf("%w (%w)", errStopped, err)
	}
	if c.running {
		return err // the message says what is left to do
	}
	if c.changed {
		return fmt.Errorf("%w\n\nThe installation is not finished. What is done so far is kept.\nRun the same command again: it continues where it stopped", err)
	}
	if strings.Contains(strings.ToLower(err.Error()), "nothing was changed") {
		return err
	}
	return fmt.Errorf("%w\n\nNothing was changed", err)
}

// Report only fixed diagnoses. Raw journal entries can contain secrets.
func (c *command) logTail(ctx context.Context) {
	log := strings.ToLower(strings.Join(c.host.serviceLog(context.WithoutCancel(ctx)), "\n"))
	for _, test := range []struct{ match, need string }{
		{"failed at step namespace", "mount namespaces"},
		{"failed to set up mount namespacing", "mount namespaces"},
		{"failed at step credentials", "systemd service credentials"},
		{"failed to set up credentials", "systemd service credentials"},
		{"failed at step seccomp", "seccomp system call filters"},
		{"failed to apply syscall filters", "seccomp system call filters"},
	} {
		if strings.Contains(log, test.match) {
			c.say("Service startup failed while setting up %s.\nUse a supported guest that allows this capability.\n", test.need)
			return
		}
	}
	for _, cause := range []string{"address already in use", "cannot listen", "permission denied", "no space left on device"} {
		if strings.Contains(log, cause) {
			c.say("Service log reports: %s.\n", cause)
			return
		}
	}
}

// quietControls keeps a log line from controlling the terminal.
func quietControls(line string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f && r < 0xa0 || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return ' '
		}
		return r
	}, line)
}

// ownRemovalTool says whether there is a file in the place of the removal tool,
// and whether the record of this installer names it.
func (c *command) ownRemovalTool() (own, there bool, err error) {
	data, err := c.host.read(removalTool, maxFile)
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, true, fmt.Errorf("%s cannot be read: %w", removalTool, err)
	}
	record, err := c.host.readTrusted(removalRecord, 1<<10, rootPrivate("the record of the removal tool is not a root-owned private file; inspect it before continuing"))
	if errors.Is(err, fs.ErrNotExist) {
		return false, true, nil
	}
	return err == nil && string(record) == digest(data)+"\n", true, err
}

// checkRemovalPlace refuses a removal while another file is where the removal
// tool goes. It is asked before anything is stopped or removed.
func (c *command) checkRemovalPlace() error {
	own, there, err := c.ownRemovalTool()
	if err != nil {
		return err
	}
	if there && !own {
		return fmt.Errorf("%s was not put there by this installer, and the removal needs that place. Move the file elsewhere and run the command again; nothing was removed", removalTool)
	}
	return nil
}

func installerExecutable(st fileState) error {
	if !st.mode.IsRegular() || st.owner != rootOwner || st.links != 1 || chmodBits(st.mode) != 0o755 {
		return errors.New("unexpected installer file")
	}
	return nil
}

// A digest alone identifies what we may replace. Recommending that root run
// the saved program also requires a trusted path, owner and mode.
func (c *command) usableRemovalTool() string {
	if c.host.trustedParent(removalTool) != nil {
		return ""
	}
	data, err := c.host.readTrusted(removalTool, maxFile, installerExecutable)
	if err != nil {
		return ""
	}
	sum := digest(data)
	record, err := c.host.readTrusted(removalRecord, 1<<10, rootPrivate("unsafe removal record"))
	if err != nil || string(record) != sum+"\n" {
		return ""
	}
	return sum
}

// Verify the installer itself even if another file in the bundle changed.
// Such a release stays, but an interrupted purge still needs its own tool.
func (c *command) keepRemovalTool(s *installState) error {
	saved := c.usableRemovalTool()
	dir := path.Join(releases, s.Version)
	name := path.Join(dir, "vernimp-installer")
	unverified := func() {
		if saved != "" {
			c.say("Cannot verify %q. The removal keeps the removal tool of an earlier installation, %s. If it cannot read this version, use the installer from this release’s verified archive.\n", name, removalTool)
			return
		}
		c.say("Cannot verify %q. If interrupted, use the installer from the original verified archive.\n", name)
	}
	if err := c.host.trustedParent(name); err != nil {
		if s.Phase == installed || !errors.Is(err, fs.ErrNotExist) {
			unverified()
		}
		return nil
	}
	data, err := c.host.readTrusted(name, maxFile, installerExecutable)
	if s.Phase != installed && errors.Is(err, fs.ErrNotExist) {
		return nil // an earlier, interrupted uninstall has already placed it
	}
	raw, readErr := c.host.read(path.Join(dir, manifestName), maxManifest)
	var m manifest
	if err != nil || readErr != nil || digest(raw) != s.Manifest || decodeManifest(raw, &m) != nil ||
		m.Version != s.Version || digest(data) != m.Files["vernimp-installer"] {
		unverified()
		return nil
	}
	if err := c.checkRemovalPlace(); err != nil {
		return err
	}
	// A repeated removal leaves an identical saved tool alone: replacing it would leave a moment without one.
	// Only a root-owned executable is that tool. A changed owner or mode is written anew.
	if saved == digest(data) {
		return nil
	}
	if err := c.dropRemovalTool(); err != nil {
		return err
	}
	if err := c.host.write(removalRecord, []byte(digest(data)+"\n"), 0o600, rootOwner); err != nil {
		return err
	}
	return c.host.write(removalTool, data, 0o755, rootOwner)
}

// dropRemovalTool deletes the tool that the record names, then the record.
// Any other file in its place stays.
func (c *command) dropRemovalTool() error {
	if _, err := c.host.inspect(removalRecord); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	own, _, err := c.ownRemovalTool()
	if err != nil {
		return err
	}
	if own {
		if err := c.host.remove(removalTool, false); err != nil {
			return err
		}
	}
	return c.host.remove(removalRecord, false)
}

// recentLog bounds what journalctl printed.
func recentLog(text string) []string {
	var lines []string
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); line != "" {
			if len(line) > 400 {
				line = strings.ToValidUTF8(line[:400], "") + " …"
			}
			lines = append(lines, line)
		}
	}
	return lines[max(0, len(lines)-10):]
}

func sameFile(a, b string) bool {
	x, err := os.Stat(a)
	if err != nil {
		return false
	}
	y, err := os.Stat(b)
	return err == nil && os.SameFile(x, y)
}
