package installer

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

const (
	serverAddress = "10.20.0.5"
	serverName    = "console.example.test"
)

// office is a server as people have them: one network, containers beside it, a
// complete name that DNS knows.
func office(t *testing.T) *fakeHost {
	h := fresh(t)
	h.own = []localAddress{
		{ip: netip.MustParseAddr("127.0.0.1"), link: "lo"},
		{ip: netip.MustParseAddr("172.17.0.1"), link: "docker0"},
		{ip: netip.MustParseAddr("10.99.0.5"), link: "ens19"},
		{ip: netip.MustParseAddr(serverAddress), link: "ens18", main: true},
		{ip: netip.MustParseAddr("192.0.2.7"), link: "ens18", main: true},
	}
	h.name = serverName
	h.dns = map[string]nameAnswer{serverName: {dns: []netip.Addr{netip.MustParseAddr(serverAddress)}, asked: true}}
	return h
}

// guided runs a command as a person sees it: without --verbose.
func guided(t *testing.T, h *fakeHost, in, dir string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	c := command{host: h, in: bufio.NewScanner(strings.NewReader(in)), out: &out, clk: fakeClock(),
		loadTrust: func() (updates.Trust, error) { return updates.Trust{}, nil }}
	if args[0] == "install" {
		a, sum := testArchive(t, dir, "amd64")
		args = append(args, "--release", dir, "--archive", a, "--expect-sha256", sum)
	}
	err := c.run(context.Background(), args)
	return out.String(), err
}

func wantAll(t *testing.T, out string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(out, p) {
			t.Errorf("missing %q in:\n%s", p, out)
		}
	}
}

func link(origin string, n int) string {
	return origin + "/#setup=" + string(fakeToken(n).Reveal())
}

func TestGuidedInstallationRequiresExplicitConsent(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := office(t)
	out, err := guided(t, h, "\n\n\ny\n", d, "install")
	require(t, err)
	want := Answers{Listen: serverAddress + ":8443", AllowedHosts: []string{serverAddress, serverName}, DataDir: defaultData}
	if got := recordedState(t, h).Answers; got.Listen != want.Listen || got.DataDir != want.DataDir || !slices.Equal(got.AllowedHosts, want.AllowedHosts) {
		t.Fatalf("recorded %+v", got)
	}
	wantAll(t, out, "1 of 3  Address", "1) "+serverAddress, "2) 10.99.0.5", "3) 172.17.0.1", "2 of 3  Name", "["+serverName+"]", serverName+" points to this server", "3 of 3  Folder",
		"will be installed like this", "Install now? [y/N]", link("https://"+serverName+":8443", 0), fakeClock().Now().Add(app.InitTokenLifetime).Local().Format("15:04 MST"), strings.Repeat("0a1b", 16), "0A:1B:0A:1B", installerCommand+" setup-link")
	// A person is shown what needs attention, not every check that passed.
	for _, noise := range []string{"INFO", "WARNING", "192.0.2.7", "Recording", "4 of"} {
		if strings.Contains(out, noise) {
			t.Errorf("the guided installation shows %q:\n%s", noise, out)
		}
	}
	for name, f := range h.files {
		if bytes.Contains(f.data, fakeToken(0).Reveal()) {
			t.Error("the one-time token was written to", name)
		}
	}
}

func TestEveryAnswerIsCheckedAtOnceAndNothingIsWrittenBeforeTheSummary(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := office(t)
	h.usedPorts = []string{serverAddress + ":8443"}
	h.dns["second.example.test"] = nameAnswer{asked: true}
	h.files["/srv/taken"] = fakeEntry{fileState: fileState{mode: fs.ModeDir | 0o755}}
	in := strings.Join([]string{
		"443", "192.0.2.7", "10.20.0.99", "8443", "console", "7", "2", // address
		"https://console.example.test:8443", "bad_name!", "second.example.test, " + serverName, // names
		"/etc/vernimp-data", "/srv/taken", "/srv/console-data", // folder
	}, "\n") + "\n"
	out, err := guided(t, h, in, d, "install") // the summary meets the end of the input
	if err == nil || !strings.Contains(err.Error(), "Nothing was changed") || len(h.writes) != 0 {
		t.Fatal("something was written before the summary was accepted", err, h.writes)
	}
	wantAll(t, out, "Port 8443 is used by another program, so port 9443 is proposed", "["+serverAddress+":9443]", "cannot use port 443", "192.0.2.7 is not a private address", "This server does not have the address 10.20.0.99",
		"Port 8443 on "+serverAddress+" is used by another program", "for example 9443", "That is not an address", "There is no number 7 in the list", "without https:// and without a port", "Use letters, digits, hyphens and dots",
		"second.example.test is not in DNS yet", "Use a folder of its own", "/srv/taken already exists",
		"10.99.0.5:9443", "10.99.0.5, second.example.test, "+serverName, "/srv/console-data")
}

func TestStoppingAtAnyQuestionChangesNothing(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	for lines := range 5 {
		t.Run(fmt.Sprintf("after %d answers", lines), func(t *testing.T) {
			h := office(t)
			h.wall = firewallState{firewallRule: firewallRule{Tool: ufw}}
			archive, sum := testArchive(t, d, "amd64")
			reader, writer := io.Pipe()
			defer writer.Close()
			ctx, interrupt := context.WithCancel(context.Background())
			defer interrupt()
			done := make(chan error, 1)
			c := command{host: h, in: bufio.NewScanner(reader), out: io.Discard, clk: fakeClock(), loadTrust: func() (updates.Trust, error) { return updates.Trust{}, nil }}
			go func() {
				done <- c.run(ctx, []string{"install", "--release", d, "--archive", archive, "--expect-sha256", sum})
			}()
			for range lines {
				_, err := io.WriteString(writer, "\n")
				require(t, err)
			}
			interrupt() // Ctrl+C while the installer waits for the next line
			if err := <-done; !errors.Is(err, errStopped) || !strings.Contains(err.Error(), "Nothing was changed") || len(h.writes) != 0 {
				t.Fatal(err, h.writes)
			}
		})
	}
}

func TestAServerThatCannotBeUsedIsRefusedBeforeTheFirstQuestion(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	for name, tc := range map[string]struct {
		alter func(*fakeHost)
		want  string
	}{
		"no space":     {func(h *fakeHost) { h.free = 1 << 20 }, "512 MiB free"},
		"distribution": {func(h *fakeHost) { h.facts.distro = "elsewhere" }, "outside the supported set"},
		"no systemd":   {func(h *fakeHost) { h.facts.managerVersion = 0 }, "running systemd manager"},
		"leftovers":    {func(h *fakeHost) { h.files[optDir] = fakeEntry{} }, optDir + " already exists"},
	} {
		t.Run(name, func(t *testing.T) {
			h := office(t)
			tc.alter(h)
			out, err := guided(t, h, "\n\n\ny\n", d, "install")
			if err == nil || !strings.Contains(err.Error(), "Nothing was changed") || !strings.Contains(out, "STOP: ") || !strings.Contains(out, tc.want) || strings.Contains(out, "1 of 3") || len(h.writes) != 0 {
				t.Fatalf("%v\n%s\n%v", err, out, h.writes)
			}
		})
	}
}

func TestTheLinkUsesTheNameOnlyWhenDNSLeadsHere(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	here, elsewhere := netip.MustParseAddr(serverAddress), netip.MustParseAddr("10.20.0.77")
	for name, tc := range map[string]struct {
		answer nameAnswer
		note   string
		origin string
	}{
		"here":           {nameAnswer{dns: []netip.Addr{here}, asked: true}, "points to this server", serverName},
		"elsewhere":      {nameAnswer{dns: []netip.Addr{elsewhere}, asked: true}, "points to 10.20.0.77 in DNS, not to " + serverAddress, serverAddress},
		"unknown":        {nameAnswer{asked: true}, "is not in DNS yet. Add a record that points to " + serverAddress, serverAddress},
		"hosts file":     {nameAnswer{asked: true, hosts: []netip.Addr{netip.MustParseAddr("127.0.1.1")}}, "maps to 127.0.1.1 in /etc/hosts", serverAddress},
		"no DNS answers": {nameAnswer{}, "No DNS server answered", serverAddress},
	} {
		t.Run(name, func(t *testing.T) {
			h := office(t)
			h.dns = map[string]nameAnswer{serverName: tc.answer}
			out, err := guided(t, h, "\n\n\ny\n", d, "install")
			require(t, err)
			wantAll(t, out, tc.note, link("https://"+tc.origin+":8443", 0))
		})
	}
}

func TestWithoutAPrivateAddressTheConsoleStaysLocalAndTheTunnelIsShown(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := office(t)
	h.own = []localAddress{{ip: netip.MustParseAddr("192.0.2.7"), link: "ens18", main: true}}
	h.wall = firewallState{firewallRule: firewallRule{Tool: ufw}}
	out, err := guided(t, h, "\n\n\ny\n", d, "install")
	require(t, err)
	wantAll(t, out, "no private address", link("https://127.0.0.1:8443", 0), "ssh -L 8443:127.0.0.1:8443")
	if strings.Contains(out, "Open port") {
		t.Error("a console that listens only locally asked about the firewall:\n" + out)
	}
}

func TestUnattendedInstallationHandsTheLinkOverInAPrivateFile(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := office(t)
	out, err := guided(t, h, "", d, "install", "--unattended", "--names", "certs.example.test", "--data-dir", "/srv/console-data", "--listen", "9443")
	require(t, err)
	f := h.files[setupLinkPath]
	if string(f.data) != link("https://"+serverAddress+":9443", 0)+"\n" || f.mode != 0o600 || f.owner != rootOwner {
		t.Fatalf("link file %q %v %v", f.data, f.mode, f.owner)
	}
	if strings.Contains(out, string(fakeToken(0).Reveal())) || !strings.Contains(out, setupLinkPath) || strings.Contains(out, "1 of") {
		t.Fatal("the output shows the token, or not where it is", out)
	}
	if a := recordedState(t, h).Answers; a.DataDir != "/srv/console-data" || !slices.Equal(a.AllowedHosts, []string{serverAddress, "certs.example.test"}) {
		t.Fatalf("%+v", a)
	}
	// The same command again changes nothing; other values are refused.
	before := len(h.writes)
	if out, err = guided(t, h, "", d, "install", "--unattended", "--names", "certs.example.test"); err != nil || len(h.writes) != before || !strings.Contains(out, "setup-link") {
		t.Fatal(err, out, h.writes[before:])
	}
	if _, err = guided(t, h, "", d, "install", "--unattended", "--names", "other.example.test"); err == nil || !strings.Contains(err.Error(), "differ") || len(h.writes) != before {
		t.Fatal(err)
	}
	for _, bad := range [][]string{{"--listen", "192.0.2.7"}, {"--names", "https://x"}, {"--data-dir", "/etc/x"}} {
		h := office(t)
		if _, err := guided(t, h, "", d, append([]string{"install", "--unattended"}, bad...)...); err == nil || !strings.Contains(err.Error(), bad[0]+": ") || len(h.writes) != 0 {
			t.Error(bad, err, h.writes)
		}
	}
}

func TestWithoutATerminalNothingIsAskedAndTheWayIsNamed(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	archive, sum := testArchive(t, d, "amd64")
	out, err := os.Create(filepath.Join(t.TempDir(), "out"))
	require(t, err)
	defer out.Close()
	args := []string{"install", "--release", d, "--archive", archive, "--expect-sha256", sum}
	run := func(h *fakeHost, extra ...string) error {
		c := command{host: h, in: bufio.NewScanner(strings.NewReader("")), out: out, clk: fakeClock(), loadTrust: func() (updates.Trust, error) { return updates.Trust{}, nil }}
		return c.run(context.Background(), append(slices.Clone(args), extra...))
	}
	h := office(t)
	if err := run(h); !errors.Is(err, errNoTerminal) || !strings.Contains(err.Error(), "--unattended") || len(h.writes) != 0 {
		t.Fatal(err)
	}
	// An answers file needs no terminal either. The link must not reach a log.
	giveAnswers(h, `{"listen":"10.20.0.5:8443","allowed_hosts":["10.20.0.5"]}`)
	require(t, run(h, "--answers", answersPath))
	printed, err := os.ReadFile(out.Name())
	require(t, err)
	if bytes.Contains(printed, fakeToken(0).Reveal()) || !bytes.Contains(h.files[setupLinkPath].data, fakeToken(0).Reveal()) {
		t.Fatal("the one-time link was printed to a file, or not handed over")
	}
}

func TestTheFirewallIsOpenedOnlyAfterAYesAndClosedOnRemoval(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	const opened = "firewall ufw 10.20.0.5 8443 open=true"
	walled := func() *fakeHost {
		h := office(t)
		h.wall = firewallState{firewallRule: firewallRule{Tool: ufw}}
		return h
	}
	h := walled()
	out, err := guided(t, h, "\n\n\n\ny\n", d, "install")
	require(t, err)
	if slices.Contains(h.writes, opened) || recordedState(t, h).Firewall != nil {
		t.Fatal("Enter opened the firewall")
	}
	wantAll(t, out, "[y/N]", "Port 8443 is closed in ufw", "sudo ufw allow proto tcp to 10.20.0.5 port 8443")

	h = walled()
	out, err = guided(t, h, "\n\n\ny\ny\n", d, "install")
	require(t, err)
	wantAll(t, out, "ufw opens port 8443 for 10.20.0.5")
	ready, open := slices.Index(h.writes, "start "+units[0]), slices.Index(h.writes, opened)
	if open < 0 || open < ready {
		t.Fatal("not opened, or before the console was ready", h.writes)
	}
	out, err = guided(t, h, "", d, "uninstall")
	require(t, err)
	if !slices.Contains(h.writes, "firewall ufw 10.20.0.5 8443 open=false") || recordedState(t, h).Firewall != nil || !strings.Contains(out, "Closed port 8443") {
		t.Fatal("the opened port was not closed again", out)
	}

	h = walled()
	_, err = guided(t, h, "", d, "install", "--unattended", "--open-firewall")
	require(t, err)
	if !slices.Contains(h.writes, opened) {
		t.Fatal("--open-firewall did not open the port")
	}

	h = walled()
	h.wall.open = true
	if out, err = guided(t, h, "\n\n\ny\n", d, "install"); err != nil || strings.Contains(out, "Open port") {
		t.Fatal("asked although the port is open", err, out)
	}
}

func TestYesAndNoAreTakenAtTheirWord(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	const opened = "firewall ufw 10.20.0.5 8443 open=true"
	for answer, want := range map[string]struct{ opens, installs bool }{
		"\n\n": {}, "n\ny\n": {false, true}, "NO\nYes\n": {false, true}, "y\n\n": {}, "YES\ny\n": {true, true},
		"ja\n8443\ny\nsure\ny\n": {true, true}, "y\nn\n": {}, "\nno\n": {}, "n\nx\nNO\n": {},
	} {
		h := office(t)
		h.wall = firewallState{firewallRule: firewallRule{Tool: ufw}}
		out, err := guided(t, h, "\n\n\n"+answer, d, "install")
		if want.installs && (err != nil || slices.Contains(h.writes, opened) != want.opens) {
			t.Errorf("%q: %v, %v", answer, err, h.writes)
		}
		if !want.installs && (!errors.Is(err, errStopped) || !strings.Contains(err.Error(), "Nothing was changed") || len(h.writes) != 0) {
			t.Errorf("%q: %v, %v", answer, err, h.writes)
		}
		if strings.ContainsAny(answer, "x8") != strings.Contains(out, "Type y for yes or n for no") {
			t.Errorf("%q: %s", answer, out)
		}
	}
}

func TestAFirewallThatRefusesIsReportedAndTriedAgain(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := office(t)
	h.wall = firewallState{firewallRule: firewallRule{Tool: firewalld, Zone: "public"}}
	h.after, h.fail = false, 0
	_, err := guided(t, h, "\n\n\ny\ny\n", d, "install")
	require(t, err)
	n := slices.IndexFunc(h.writes, func(w string) bool { return strings.HasPrefix(w, "firewall ") })
	h = office(t)
	h.wall = firewallState{firewallRule: firewallRule{Tool: firewalld, Zone: "public"}}
	h.fail = n + 1
	out, err := guided(t, h, "\n\n\ny\ny\n", d, "install")
	if err == nil || strings.Contains(err.Error(), "Nothing was changed") {
		t.Fatal(err)
	}
	wantAll(t, err.Error(), "VERNIMP is running", "firewalld did not open port 8443", "sudo firewall-cmd --permanent --zone=public --add-port=8443/tcp")
	wantAll(t, out, "Open port 8443 in zone public?", "firewalld opens port 8443 in zone public", link("https://"+serverName+":8443", 0))
	if h.wall.open || !slices.Contains(recordedState(t, h).Unfinished, openPort) {
		t.Fatal("what is left to do is not recorded")
	}
	h.fail = 0
	_, err = guided(t, h, "", d, "install")
	require(t, err)
	if s := recordedState(t, h); !h.wall.open || len(s.Unfinished) != 0 {
		t.Fatal("the same command did not complete it", s.Unfinished)
	}
}

func TestAFirewallRuleThatCannotBeClosedStaysOnRecord(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := office(t)
	h.wall = firewallState{firewallRule: firewallRule{Tool: ufw}}
	_, err := guided(t, h, "\n\n\ny\ny\n", d, "install")
	require(t, err)
	h.wallError = errors.New("ufw is locked")
	const command = "sudo ufw delete allow proto tcp to 10.20.0.5 port 8443"
	out, err := runHost(h, "", "uninstall")
	require(t, err)
	wantAll(t, out, "The rule for port 8443", command)
	if recordedState(t, h).Firewall == nil {
		t.Fatal("the open port was forgotten")
	}
	h.wallError = nil
	out, err = runHost(h, fakeID+"\n", "uninstall", "--purge")
	require(t, err)
	nothingLeft(t, h, out)
	if h.wall.open {
		t.Fatal("the port is still open")
	}
}

func TestARuleThatIsStillOpenIsNotReplacedInTheRecord(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := office(t)
	h.wall = firewallState{firewallRule: firewallRule{Tool: ufw}}
	_, err := guided(t, h, "\n\n\ny\ny\n", d, "install")
	require(t, err)
	h.portError = errors.New("ufw is locked")
	_, err = runHost(h, "", "uninstall")
	require(t, err)
	h.wall.open = false // for the new address
	h.usedPorts = []string{serverAddress + ":8443"}
	h.own = []localAddress{{ip: netip.MustParseAddr("10.30.0.9"), link: "ens18", main: true}}
	out, err := guided(t, h, "", d, "install", "--listen", "10.30.0.9:8443", "--open-firewall")
	require(t, err)
	wantAll(t, out, "sudo ufw delete allow proto tcp to 10.20.0.5 port 8443", "sudo ufw allow proto tcp to 10.30.0.9 port 8443")
	if s := recordedState(t, h); s.Firewall == nil || s.Firewall.Address != serverAddress || len(s.Unfinished) != 0 {
		t.Fatal("the rule that is still open was forgotten", s.Firewall, s.Unfinished)
	}
	h.portError = nil
	before := len(h.writes)
	_, err = guided(t, h, "", d, "install", "--open-firewall")
	require(t, err)
	closed, opened := slices.Index(h.writes[before:], "firewall ufw 10.20.0.5 8443 open=false"), slices.Index(h.writes[before:], "firewall ufw 10.30.0.9 8443 open=true")
	if s := recordedState(t, h); closed < 0 || opened < closed || s.Firewall == nil || s.Firewall.Address != "10.30.0.9" {
		t.Fatal(h.writes[before:], s.Firewall)
	}
}

// A rule that is closed is not owed any more either.
func TestARemovalStoppedAfterTheAgreedPortCanGoOn(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := office(t)
	h.wall, h.portError = firewallState{firewallRule: firewallRule{Tool: ufw}}, errors.New("ufw is locked")
	if _, err := guided(t, h, "\n\n\ny\ny\n", d, "install"); err == nil {
		t.Fatal("the refusal was not reported")
	}
	h.portError = nil
	done := *h
	done.files, done.states = maps.Clone(h.files), maps.Clone(h.states)
	_, err := runHost(&done, "", "uninstall")
	require(t, err)
	for stop := len(h.writes) + 1; stop <= len(done.writes); stop++ {
		again := *h
		again.files, again.states = maps.Clone(h.files), maps.Clone(h.states)
		again.fail, again.after, again.dies = stop, true, true
		_, _ = runHost(&again, "", "uninstall")
		again.fail, again.dies = 0, false
		if _, err := runHost(&again, "", "uninstall"); err != nil {
			t.Error(done.writes[stop-1], err)
		}
	}
}

func TestAPurgeEndsAlthoughTheFirewallRuleCannotBeRemoved(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	for _, uninstalled := range []bool{false, true} {
		h := office(t)
		h.wall = firewallState{firewallRule: firewallRule{Tool: firewalld, Zone: "public"}}
		_, err := guided(t, h, "\n\n\ny\ny\n", d, "install")
		require(t, err)
		// firewalld is stopped now: it reports nothing and changes nothing.
		h.wall, h.portError = firewallState{}, errors.New("FirewallD is not running")
		if uninstalled {
			_, err = runHost(h, "", "uninstall")
			require(t, err)
		}
		out, err := runHost(h, fakeID+"\n", "uninstall", "--purge")
		require(t, err)
		nothingLeft(t, h, out)
		wantAll(t, out, "The rule for port 8443", "sudo firewall-cmd --permanent --zone=public --remove-port=8443/tcp")
		_, err = guided(t, h, "\n\n\ny\n", d, "install")
		require(t, err)
	}
}

func TestAnAgreedPortIsStruckOffWhenNoFirewallNeedsIt(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	for name, wall := range map[string]firewallState{"stopped": {}, "opened by hand": {firewallRule: firewallRule{Tool: firewalld, Zone: "public"}, open: true}} {
		h := office(t)
		h.wall, h.portError = firewallState{firewallRule: firewallRule{Tool: firewalld, Zone: "public"}}, errors.New("refused")
		if _, err := guided(t, h, "\n\n\ny\ny\n", d, "install"); err == nil {
			t.Fatal("the refusal was not reported")
		}
		h.wall = wall
		_, err := guided(t, h, "", d, "install")
		if s := recordedState(t, h); err != nil || len(s.Unfinished) != 0 {
			t.Fatal(name, err, s.Unfinished)
		}
	}
}

func TestOpenFirewallOpensThePortOrSaysWhyNot(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	closed := firewallState{firewallRule: firewallRule{Tool: ufw}}
	open := firewallState{firewallRule: firewallRule{Tool: ufw}, open: true}
	stopAtStart := func(t *testing.T, h *fakeHost) {
		baseline := office(t)
		_, err := guided(t, baseline, "\n\n\ny\n", d, "install")
		require(t, err)
		h.fail, h.dies = slices.Index(baseline.writes, "start "+units[0]), true
		_, err = guided(t, h, "", d, "install", "--unattended")
		if !errors.Is(err, errInterrupt) {
			t.Fatal(err)
		}
		h.fail, h.dies = 0, false
	}
	finished := func(t *testing.T, h *fakeHost) {
		_, err := guided(t, h, "", d, "install", "--unattended")
		require(t, err)
	}
	for name, before := range map[string]func(*testing.T, *fakeHost){"new": func(*testing.T, *fakeHost) {}, "interrupted": stopAtStart, "installed": finished} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for want, wall := range map[string]firewallState{"ufw opened port 8443": closed, "Port 8443 is already open in ufw": open, "Neither ufw nor firewalld is active": {}} {
				h := office(t)
				h.wall = wall
				before(t, h)
				out, err := guided(t, h, "", d, "install", "--unattended", "--open-firewall")
				require(t, err)
				wantAll(t, out, want)
				if s := recordedState(t, h); h.wall.open != (wall.Tool == ufw) || (s.Firewall != nil) != (wall == closed) || len(s.Unfinished) != 0 {
					t.Error(want, h.wall.open, s.Firewall, s.Unfinished)
				}
			}
			h := office(t)
			before(t, h)
			h.wallError = errors.New("ufw is locked")
			out, err := guided(t, h, "", d, "install", "--unattended", "--open-firewall")
			require(t, err)
			wantAll(t, out, "could not be read", "port 8443 was not opened")
		})
	}
	// The removal closed the port, and a new installation keeps the data.
	h := office(t)
	h.wall, h.hasAdmin = closed, true
	_, err := guided(t, h, "\n\n\ny\ny\n", d, "install")
	require(t, err)
	_, err = guided(t, h, "", d, "uninstall")
	require(t, err)
	out, err := guided(t, h, "", d, "install")
	require(t, err)
	wantAll(t, out, "sign in with that account", "Port 8443 is closed in ufw", "sudo ufw allow proto tcp to 10.20.0.5 port 8443")
}

func TestAnUnfinishedInstallationTakesAnotherAddress(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	const answers = "\n\n\ny\ny\n"
	server := func(t *testing.T) *fakeHost {
		h := office(t)
		h.wall = firewallState{firewallRule: firewallRule{Tool: ufw}}
		return h
	}
	// The server comes back with another address after the interruption.
	move := func(t *testing.T, h *fakeHost) {
		t.Helper()
		h.usedPorts = []string{serverAddress + ":8443"}
		h.own = []localAddress{{ip: netip.MustParseAddr("10.30.0.9"), link: "ens18", main: true}}
		out, err := guided(t, h, "", d, "install")
		if err == nil || !strings.Contains(out+err.Error(), "--listen 10.30.0.9:8443") {
			t.Fatal("the way on is not named", err, out)
		}
		// Neither the first nor a second interruption leads back.
		saved := *h
		saved.files, saved.states = maps.Clone(h.files), maps.Clone(h.states)
		for stop := 1; stop <= 6; stop++ {
			again := saved
			again.files, again.states = maps.Clone(saved.files), maps.Clone(saved.states)
			again.fail, again.after, again.dies = len(again.writes)+stop, true, true
			_, err := guided(t, &again, "", d, "install", "--listen", "10.30.0.9:8443")
			if !errors.Is(err, errInterrupt) {
				t.Fatal(stop, err)
			}
			again.fail, again.dies = 0, false
			_, err = guided(t, &again, "", d, "install", "--listen", "10.30.0.9:8443")
			require(t, err)
		}
		out, err = guided(t, h, "", d, "install", "--listen", "10.30.0.9:8443")
		require(t, err)
		s := recordedState(t, h)
		cfg := struct {
			Listen string   `json:"listen"`
			Hosts  []string `json:"allowed_hosts"`
		}{}
		require(t, json.Unmarshal(h.files[configPath].data, &cfg))
		want := []string{"10.30.0.9", serverName}
		if s.Phase != installed || len(s.Unfinished) != 0 || s.Answers.Listen != "10.30.0.9:8443" || cfg.Listen != "10.30.0.9:8443" || !slices.Equal(s.Answers.AllowedHosts, want) || !slices.Equal(cfg.Hosts, want) {
			t.Fatalf("%+v %+v\n%s", s, cfg, out)
		}
		if s.Firewall != nil && s.Firewall.Address != "10.30.0.9" || h.states[units[0]].active != "active" {
			t.Fatal("the firewall rule or the service stayed with the old address", s.Firewall)
		}
	}
	baseline := server(t)
	_, err := guided(t, baseline, answers, d, "install")
	require(t, err)
	last := slices.Index(baseline.writes, "start "+units[0]) + 1
	for idx, action := range baseline.writes[:last] {
		t.Run(fmt.Sprintf("%02d %s", idx+1, action), func(t *testing.T) {
			t.Parallel()
			h := server(t)
			h.fail, h.after, h.dies = idx+1, true, true
			if _, err := guided(t, h, answers, d, "install"); !errors.Is(err, errInterrupt) {
				t.Fatal(err)
			}
			h.fail, h.dies = 0, false
			if h.files[statePath].data == nil {
				return // nothing is recorded yet; the next installation asks
			}
			move(t, h)
			if f := recordedState(t, h).Firewall; f == nil || !h.wall.open {
				t.Fatal("the agreed port was not opened for the new address", f)
			}
		})
	}
	t.Run("a new installation with the kept data", func(t *testing.T) {
		t.Parallel()
		h := server(t)
		h.hasAdmin = true
		_, err := guided(t, h, answers, d, "install")
		require(t, err)
		_, err = guided(t, h, "", d, "uninstall")
		require(t, err)
		database := h.files[path.Join(defaultData, dbName)].data
		move(t, h)
		if !bytes.Equal(database, h.files[path.Join(defaultData, dbName)].data) || h.initCount != 1 {
			t.Fatal("the kept data was not used")
		}
	})
	// The configuration names the new address, the record still the old one.
	for name, back := range map[string]bool{"removed between the configuration and the record": false, "and the old address is back": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := server(t)
			h.fail, h.after, h.dies = last, true, true
			_, _ = guided(t, h, answers, d, "install")
			h.fail = 0
			moved := *h
			moved.files, moved.states = maps.Clone(h.files), maps.Clone(h.states)
			_, err := guided(t, &moved, "", d, "install", "--listen", "10.30.0.9:8443")
			require(t, err)
			h.fail = len(h.writes) + slices.Index(moved.writes[len(h.writes):], "write "+configPath) + 1
			if _, err := guided(t, h, "", d, "install", "--listen", "10.30.0.9:8443"); !errors.Is(err, errInterrupt) {
				t.Fatal(err)
			}
			h.fail, h.dies = 0, false
			if s := recordedState(t, h); s.Answers.Listen != serverAddress+":8443" || !strings.Contains(configText(h), "10.30.0.9:8443") {
				t.Fatal("not stopped between the two files", s.Answers)
			}
			_, err = guided(t, h, "", d, "uninstall")
			require(t, err)
			if !back {
				move(t, h)
				return
			}
			out, err := guided(t, h, "", d, "install")
			if s := recordedState(t, h); err != nil || s.Phase != installed || s.Answers.Listen != serverAddress+":8443" || strings.Contains(configText(h), "10.30.0.9") {
				t.Fatal(err, s.Answers, out)
			}
		})
	}
	t.Run("the new address was a name before", func(t *testing.T) {
		t.Parallel()
		h := server(t)
		h.fail, h.after, h.dies = last, true, true
		_, _ = guided(t, h, "", d, "install", "--unattended", "--names", serverName+",10.30.0.9")
		h.fail, h.dies = 0, false
		move(t, h)
	})
	t.Run("the folder stays", func(t *testing.T) {
		t.Parallel()
		h := server(t)
		h.fail, h.after, h.dies = last, true, true
		_, _ = guided(t, h, answers, d, "install")
		h.fail, h.dies = 0, false
		_, err := guided(t, h, "", d, "install", "--data-dir", "/srv/other")
		if err == nil || !strings.Contains(err.Error(), "--data-dir") || strings.Contains(err.Error(), "reconfigure") {
			t.Fatal(err)
		}
	})
}

func TestAnInterruptedPurgeIsNamedWithTheCommandThatFinishesIt(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := office(t)
	_, err := guided(t, h, "\n\n\ny\n", d, "install")
	require(t, err)
	before := len(h.writes)
	h.dies = true
	finished := *h
	finished.files, finished.states = maps.Clone(h.files), maps.Clone(h.states)
	_, err = runHost(&finished, fakeID+"\n", "uninstall", "--purge")
	require(t, err)
	h.fail, h.after = before+slices.Index(finished.writes[before:], "remove "+statePath)+1, true
	if _, err = runHost(h, fakeID+"\n", "uninstall", "--purge"); !errors.Is(err, errInterrupt) {
		t.Fatal(err)
	}
	h.fail, h.dies = 0, false
	out, err := guided(t, h, "\n\n\ny\n", d, "install")
	if err == nil || !strings.Contains(out, "sudo "+removalTool+" uninstall --purge") {
		t.Fatal(err, out)
	}
	out, err = runHost(h, "", "uninstall", "--purge")
	require(t, err)
	nothingLeft(t, h, out)
	_, err = guided(t, h, "\n\n\ny\n", d, "install")
	require(t, err)
}

func TestInstalledIsASuccessOnlyWhenItRunsAndMatches(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	prepare := func() *fakeHost {
		h := office(t)
		_, err := guided(t, h, "\n\n\ny\n", d, "install")
		require(t, err)
		h.writes = nil
		return h
	}
	// The way of the script: the installed program, without an archive.
	again := func(h *fakeHost, args ...string) (string, error) {
		return runHost(h, "", append([]string{"install"}, args...)...)
	}
	h := prepare()
	out, err := again(h, "--listen", serverAddress+":8443", "--names", serverName, "--data-dir", defaultData)
	require(t, err)
	wantAll(t, out, "is already installed and runs", "setup-link", "Settings, Updates")
	h.hasAdmin = true
	if out, err = again(h); err != nil || strings.Contains(out, "setup-link") || !strings.Contains(out, "Sign in at https://"+serverName+":8443") {
		t.Fatal(err, out)
	}
	for option, value := range map[string]string{"--listen": serverAddress + ":9443", "--names": "other.example.test", "--data-dir": "/srv/other"} {
		if _, err := again(h, option, value); err == nil || !strings.Contains(err.Error(), option) || !strings.Contains(err.Error(), value) || !strings.Contains(err.Error(), "is recorded") {
			t.Errorf("%s: %v", option, err)
		}
	}
	h.probeError = errors.New("connection refused")
	if out, err := again(h); err == nil || !strings.Contains(err.Error(), "does not answer") || strings.Contains(out, "already installed and runs") {
		t.Error("a console that does not answer was called installed", err)
	}
	if len(h.writes) != 0 {
		t.Error("something was changed", h.writes)
	}
	h = prepare()
	stopped := h.states[units[0]]
	stopped.active = "inactive"
	h.states[units[0]] = stopped
	if _, err := again(h); err == nil || !strings.Contains(err.Error(), "sudo systemctl start "+units[0]) || len(h.writes) != 0 {
		t.Error("a stopped service was called installed", err)
	}
	h = prepare()
	program := path.Join(releases, testVersion, "vernimp-installer")
	changed := h.files[program]
	changed.data = []byte("changed")
	h.files[program] = changed
	if _, err := again(h); err == nil || !strings.Contains(err.Error(), "repair") {
		t.Error("a damaged program was called installed", err)
	}
}

func TestALinkThatCannotBeWrittenIsMadeByTheNextRun(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	baseline := office(t)
	_, err := guided(t, baseline, "", d, "install", "--unattended")
	require(t, err)
	h := office(t)
	h.fail = slices.Index(baseline.writes, "write "+setupLinkPath) + 1
	_, err = guided(t, h, "", d, "install", "--unattended")
	if err == nil || strings.Contains(err.Error(), "Nothing was changed") {
		t.Fatal(err)
	}
	wantAll(t, err.Error(), "VERNIMP is running", "link could not be written", "Run the same command again", installerCommand+" setup-link")
	h.fail = 0
	_, err = guided(t, h, "", d, "install", "--unattended")
	require(t, err)
	if !bytes.Contains(h.files[setupLinkPath].data, fakeToken(h.tokens).Reveal()) || h.tokens != 1 || len(recordedState(t, h).Unfinished) != 0 {
		t.Fatal("no usable link after the second run", h.tokens)
	}
}

func TestAForeignFileInThePlaceOfTheRemovalToolIsNeverTouched(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	foreign := fakeEntry{fileState: fileState{mode: 0o755, owner: rootOwner, links: 1}, data: []byte("somebody's own program")}
	for name, args := range map[string][]string{"uninstall": {"uninstall"}, "purge": {"uninstall", "--purge"}} {
		h := office(t)
		_, err := guided(t, h, "\n\n\ny\n", d, "install")
		require(t, err)
		h.files[removalTool] = foreign
		before := len(h.writes)
		if _, err := runHost(h, fakeID+"\n", args...); err == nil || !strings.Contains(err.Error(), removalTool+" was not put there by this installer") || !strings.Contains(err.Error(), "nothing was removed") || len(h.writes) != before {
			t.Fatal(name, err, h.writes[before:])
		}
		// Neither a repeated installation nor the end of a removal deletes it.
		_, err = guided(t, h, "", d, "install")
		require(t, err)
		if string(h.files[removalTool].data) != string(foreign.data) {
			t.Fatal(name, "it was changed")
		}
	}
	// Without a record of an installation there is nothing to remove.
	h := office(t)
	h.files[optDir] = fakeEntry{fileState: fileState{mode: fs.ModeDir | 0o755, owner: rootOwner}}
	h.files[removalTool] = foreign
	out, err := runHost(h, "remove\n", "uninstall", "--purge")
	require(t, err)
	if len(h.writes) != 0 || !strings.Contains(out, "nothing was removed") {
		t.Fatal(out, h.writes)
	}
}

// linkIn is the one-time token on the last screen.
var linkIn = regexp.MustCompile(`#setup=([0-9A-Za-z_-]{43})`)

func TestAnInterruptedInstallationAlwaysEndsWithAWorkingLink(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	// With a firewall, which has one more thing to finish.
	server := func(t *testing.T) *fakeHost {
		h := office(t)
		h.wall = firewallState{firewallRule: firewallRule{Tool: ufw}}
		return h
	}
	const answers = "\n\n\ny\ny\n"
	baseline := server(t)
	_, err := guided(t, baseline, answers, d, "install")
	require(t, err)
	for idx, action := range baseline.writes {
		t.Run(fmt.Sprintf("%02d %s", idx+1, action), func(t *testing.T) {
			t.Parallel()
			h := server(t)
			h.fail, h.after, h.dies = idx+1, true, true
			first, err := guided(t, h, answers, d, "install")
			if !errors.Is(err, errInterrupt) || strings.Contains(err.Error(), "Nothing was changed") {
				t.Fatal(err)
			}
			h.fail, h.dies = 0, false
			out, err := guided(t, h, answers, d, "install")
			require(t, err)
			token := linkIn.FindStringSubmatch(out)
			if token == nil {
				// The last step was the record that the link had been shown.
				token = linkIn.FindStringSubmatch(first)
				wantAll(t, out, "already installed")
			}
			if want := string(fakeToken(h.tokens).Reveal()); token == nil || token[1] != want {
				t.Fatalf("the link carries %v, but the server accepts %s", token, want)
			}
			if s := recordedState(t, h); h.states[units[0]].active != "active" || s.Phase != installed || len(s.Unfinished) != 0 || s.Firewall == nil || !h.wall.open {
				t.Fatal("not finished", s)
			}
		})
	}
}

func TestSetupLinkReplacesALostLink(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	installedHost := func(t *testing.T) *fakeHost {
		h := office(t)
		_, err := guided(t, h, "\n\n\ny\n", d, "install")
		require(t, err)
		return h
	}
	t.Run("new link", func(t *testing.T) {
		h := installedHost(t)
		out, err := guided(t, h, "", d, "setup-link")
		require(t, err)
		wantAll(t, out, link("https://"+serverName+":8443", 1), strings.Repeat("0a1b", 16))
		if h.states[units[0]].active != "active" {
			t.Fatal("the service was left stopped")
		}
	})
	t.Run("into a file", func(t *testing.T) {
		h := installedHost(t)
		out, err := guided(t, h, "", d, "setup-link", "--unattended")
		require(t, err)
		if linkIn.MatchString(out) || !linkIn.Match(h.files[setupLinkPath].data) {
			t.Fatal(out)
		}
		// The next link on a terminal withdraws the stale file.
		_, err = guided(t, h, "", d, "setup-link")
		require(t, err)
		if h.files[setupLinkPath].data != nil {
			t.Fatal("a file with an outdated link was kept")
		}
	})
	t.Run("administrator exists", func(t *testing.T) {
		h := installedHost(t)
		h.hasAdmin = true
		before := len(h.writes)
		out, err := guided(t, h, "", d, "setup-link")
		require(t, err)
		wantAll(t, out, "administrator exists already", "https://"+serverName+":8443", "admin recover")
		if len(h.writes) != before {
			t.Fatal("the service was touched", h.writes[before:])
		}
	})
	t.Run("failure starts the service again", func(t *testing.T) {
		h := installedHost(t)
		h.tokenError = errors.New("disk is read-only")
		if _, err := guided(t, h, "", d, "setup-link"); err == nil || !strings.Contains(err.Error(), "read-only") || h.states[units[0]].active != "active" {
			t.Fatal(err, h.states[units[0]])
		}
	})
	t.Run("an interruption during the restart starts the service again", func(t *testing.T) {
		h := installedHost(t)
		for _, after := range []bool{false, true} {
			h.fail, h.after = len(h.writes)+1, after // the stop itself
			_, err := guided(t, h, "", d, "setup-link")
			if !errors.Is(err, errInterrupt) || h.writes[h.fail-1] != "stop "+units[0] || h.states[units[0]].active != "active" {
				t.Fatal(after, err, h.writes[h.fail-1:], h.states[units[0]])
			}
			h.fail = 0
		}
	})
	t.Run("another program version", func(t *testing.T) {
		h := installedHost(t)
		h.foreignTool = true
		before := len(h.writes)
		if _, err := guided(t, h, "", d, "setup-link"); err == nil || !strings.Contains(err.Error(), "sudo "+installerCommand+" setup-link") || len(h.writes) != before {
			t.Fatal(err)
		}
	})
	t.Run("nothing installed", func(t *testing.T) {
		if _, err := guided(t, office(t), "", d, "setup-link"); err == nil || !strings.Contains(err.Error(), "no finished installation") {
			t.Fatal(err)
		}
	})
}

func TestTheServerKnowsThatItIsPreparedForTenants(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := office(t)
	for _, name := range []string{units[2], UpdaterService, UpdaterPath} {
		h.states[name] = unitState{active: "inactive", enabled: "disabled"}
	}
	giveAnswers(h, `{"listen":"10.20.0.5:8443","allowed_hosts":["10.20.0.5"],"prepare_tenant_service":true,"update_repository":""}`)
	out, err := guided(t, h, "", d, "install", "--answers", answersPath)
	require(t, err)
	wantAll(t, out, link("https://10.20.0.5:8443", 0)+"\n")
	var cfg app.Config
	if require(t, decode(h.files[configPath].data, &cfg)); !cfg.PreparingTenants {
		t.Fatal("the server is not told")
	}
	h = office(t)
	_, err = guided(t, h, "\n\n\ny\n", d, "install")
	require(t, err)
	if strings.Contains(string(h.files[configPath].data), "preparing_tenants") {
		t.Fatal("an ordinary installation is told to prepare for tenants")
	}
}

func TestAServiceThatDoesNotBecomeReadyShowsItsLog(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := office(t)
	h.probeError = errors.New("not ready")
	h.log = []string{"listen tcp 10.20.0.5:8443: address already in use", "\x1b[2Jcleared", "password=PRIVATE #setup=PRIVATE address already in use"}
	out, err := guided(t, h, "\n\n\ny\n", d, "install")
	if err == nil || !strings.Contains(err.Error(), "journalctl -u vernimpd.service") || !strings.Contains(err.Error(), "continues where it stopped") {
		t.Fatal(err)
	}
	wantAll(t, out, "address already in use")
	if strings.Contains(out, "\x1b") || strings.Contains(out, "PRIVATE") {
		t.Fatal("a log line can control the terminal")
	}
}

// nothingLeft fails when a purge left anything that it did not name.
func nothingLeft(t *testing.T, h *fakeHost, out string) {
	t.Helper()
	for name := range h.files {
		if strings.HasPrefix(name, updates.Runtime) || name == path.Dir(tmpfilesPath) || name == answersPath {
			continue
		}
		if !strings.Contains(out, name) {
			t.Errorf("purge left %s without naming it:\n%s", name, out)
		}
	}
	for name, u := range h.states {
		if u.active == "active" || u.enabled == "enabled" {
			t.Errorf("%s is still %+v", name, u)
		}
	}
}

func TestPurgeRemovesARunningInstallationInOneRun(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	prepare := func() *fakeHost {
		h := office(t)
		_, err := guided(t, h, "\n\n\ny\n", d, "install")
		require(t, err)
		return h
	}
	run := func(h *fakeHost) (string, error) { return runHost(h, fakeID+"\n", "uninstall", "--purge") }
	baseline := prepare()
	offset := len(baseline.writes)
	out, err := run(baseline)
	require(t, err)
	nothingLeft(t, baseline, out)
	wantAll(t, out, "sudo userdel vernimp")
	if last := baseline.writes[len(baseline.writes)-1]; slices.Index(baseline.writes, "remove "+removalTool) < slices.Index(baseline.writes, "remove "+statePath) {
		t.Fatal("the program was removed before the record it needs to finish", last)
	}
	for idx, action := range baseline.writes[offset:] {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%02d %s after=%t", idx+1, action, after), func(t *testing.T) {
				h := prepare()
				h.fail, h.after, h.dies = offset+idx+1, after, true
				if _, err := run(h); !errors.Is(err, errInterrupt) {
					t.Fatal(err)
				}
				h.fail, h.dies = 0, false
				_, state := h.files[statePath]
				_, tool := h.files[removalTool]
				_, program := h.files[path.Join(releases, testVersion, "vernimp-installer")]
				if state && !tool && !program {
					t.Fatal("no installer is left to finish the removal")
				}
				out, err := run(h)
				require(t, err)
				nothingLeft(t, h, out)
			})
		}
	}
}

func TestAnUnfinishedInstallationCanBeRemovedCompletely(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	baseline := office(t)
	_, err := guided(t, baseline, "\n\n\ny\n", d, "install")
	require(t, err)
	for idx, action := range baseline.writes {
		t.Run(fmt.Sprintf("%02d %s", idx+1, action), func(t *testing.T) {
			t.Parallel()
			h := office(t)
			h.fail, h.after, h.dies = idx+1, true, true
			_, err := guided(t, h, "\n\n\ny\n", d, "install")
			if !errors.Is(err, errInterrupt) {
				t.Fatal(err)
			}
			h.fail, h.dies = 0, false
			word := "remove\n"
			if h.files[statePath].data == nil {
				return // nothing is recorded yet; the next installation continues
			}
			if recordedState(t, h).Instance != "" {
				word = fakeID + "\n"
			}
			if _, err := runHost(h, "no\n", "uninstall", "--purge"); err == nil || !strings.Contains(err.Error(), "nothing was removed") {
				t.Fatal("removed without confirmation", err)
			}
			out, err := runHost(h, word, "uninstall", "--purge")
			require(t, err)
			nothingLeft(t, h, out)
			_, err = guided(t, h, "\n\n\ny\n", d, "install")
			require(t, err)
		})
	}
}

func TestPurgeThatCannotGoOnSaysHowToStartAgain(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := office(t)
	_, err := guided(t, h, "\n\n\ny\n", d, "install")
	require(t, err)
	h.dbBusy = true
	_, err = runHost(h, fakeID+"\n", "uninstall", "--purge")
	if err == nil || !strings.Contains(err.Error(), "nothing was removed") || !strings.Contains(err.Error(), "systemctl enable --now "+units[0]) || h.files[path.Join(defaultData, dbName)].data == nil {
		t.Fatal(err)
	}
}

func TestPurgeNamesTheKeysItLeaves(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := office(t)
	_, err := guided(t, h, "\n\n\ny\n", d, "install")
	require(t, err)
	orphan := keyPath + ".orphan-20261209T000000Z"
	h.files[orphan] = fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner, links: 1}, data: []byte("public fixture")}
	out, err := runHost(h, fakeID+"\n", "uninstall", "--purge")
	require(t, err)
	nothingLeft(t, h, out)
	wantAll(t, out, orphan, "It is a key")
	if h.files[orphan].data == nil {
		t.Fatal("a key of unknown history was deleted")
	}
}

func TestReviewEditsPreserveAnswersAndRenewFirewallConsent(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := office(t)
	h.wall = firewallState{firewallRule: firewallRule{Tool: ufw}}
	// Decline the new port after agreeing to the original one.
	in := "\n\n\ny\n3\n/srv/chosen\n1\n9443\nn\n2\nchanged.example.test\ny\n"
	out, err := guided(t, h, in, d, "install")
	require(t, err)
	s := recordedState(t, h)
	if s.Firewall != nil || s.Answers.Listen != serverAddress+":9443" || s.Answers.DataDir != "/srv/chosen" || !slices.Equal(s.Answers.AllowedHosts, []string{serverAddress, "changed.example.test"}) {
		t.Fatalf("wrong reviewed settings: %+v", s.Answers)
	}
	wantAll(t, out, "Passed:", "1 Address", "2 Names", "3 Data", "4 Firewall", "Setup is waiting", "staging issuer", "SOCKS5")
	if strings.Count(out, "Install now?") != 4 {
		t.Fatal("missing review")
	}
}

func TestRedactedStatusOmitsPrivateValues(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := office(t)
	_, err := guided(t, h, "", d, "install", "--unattended")
	require(t, err)
	s := recordedState(t, h)
	out, err := guided(t, h, "", d, "status", "--redacted")
	require(t, err)
	wantAll(t, out, s.Version, "(installed)", "vernimpd.service:", "active=true")
	for _, value := range []string{s.Instance, serverName, serverAddress, keyPath, defaultData, string(fakeToken(0).Reveal())} {
		if strings.Contains(out, value) {
			t.Fatal("private value in redacted status")
		}
	}
}

type retryHost struct {
	*fakeHost
	checks, failAt int
}

func (h *retryHost) space(dir string) (uint64, error) {
	if dir == optDir {
		h.checks++
		if h.checks == h.failAt {
			return 1, nil
		}
	}
	return h.fakeHost.space(dir)
}

func TestCheckAgainKeepsAnswers(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	archive, sum := testArchive(t, d, "amd64")
	h := &retryHost{fakeHost: office(t), failAt: 2}
	var out bytes.Buffer
	c := command{host: h, clk: fakeClock(), out: &out, in: bufio.NewScanner(strings.NewReader("9443\nnone\n/srv/chosen\nr\ny\n")), loadTrust: func() (updates.Trust, error) { return updates.Trust{}, nil }}
	require(t, c.run(context.Background(), []string{"install", "--release", d, "--archive", archive, "--expect-sha256", sum}))
	wantAll(t, out.String(), "STOP:", "Check again", "1 Address", "9443", "/srv/chosen")
	a := recordedState(t, h.fakeHost).Answers
	if a.Listen != serverAddress+":9443" || a.DataDir != "/srv/chosen" || len(a.AllowedHosts) != 1 {
		t.Fatal(a)
	}
}

func TestReviewKeptDataBeforeWriting(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := office(t)
	installHost(t, h, d)
	_, err := runHost(h, "", "uninstall")
	require(t, err)
	b, err := VerifyRelease(d, "amd64")
	require(t, err)
	defer b.Close()
	s := recordedState(t, h)
	before := len(h.writes)
	var out bytes.Buffer
	c := command{host: h, clk: fakeClock(), out: &out, in: bufio.NewScanner(strings.NewReader("\n"))}
	err = c.install(t.Context(), h.facts, b, s.Answers, settingsAnswers{}, false, false, &s, false, installPlan{reviewKept: true})
	if !errors.Is(err, errStopped) || len(h.writes) != before {
		t.Fatal(err, h.writes[before:])
	}
	wantAll(t, out.String(), "Continue with kept data?", s.Answers.Listen, s.Answers.DataDir, "No new firewall rule")
}

func TestFirstCheckAgain(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	archive, sum := testArchive(t, d, "amd64")
	h := &retryHost{fakeHost: office(t), failAt: 1}
	var out bytes.Buffer
	c := command{host: h, clk: fakeClock(), out: &out, in: bufio.NewScanner(strings.NewReader("y\n\n\n\ny\n")), loadTrust: func() (updates.Trust, error) { return updates.Trust{}, nil }}
	require(t, c.run(t.Context(), []string{"install", "--release", d, "--archive", archive, "--expect-sha256", sum}))
	wantAll(t, out.String(), "STOP:", "Fix the STOP items. Check again?", "1 of 3", "is running.")
}

func TestRedactedStatusFailsClosed(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	for name, breakIt := range map[string]func(*fakeHost){
		"missing record":  func(h *fakeHost) { delete(h.files, statePath) },
		"bad record":      func(h *fakeHost) { f := h.files[statePath]; f.data = []byte("PRIVATE"); h.files[statePath] = f },
		"missing current": func(h *fakeHost) { delete(h.files, current) },
		"broken program":  func(h *fakeHost) { delete(h.files, releases+"/"+testVersion+"/vernimpd") },
		"service failed":  func(h *fakeHost) { u := h.states[units[0]]; u.active = "failed"; h.states[units[0]] = u },
		"unknown state":   func(h *fakeHost) { u := h.states[units[0]]; u.active = "PRIVATE /opt/x"; h.states[units[0]] = u },
	} {
		t.Run(name, func(t *testing.T) {
			h := office(t)
			installHost(t, h, d)
			breakIt(h)
			out, err := runHost(h, "", "status", "--redacted")
			if err == nil || strings.Contains(out, "installer state is invalid") || strings.Contains(out, "PRIVATE") || strings.Contains(out, "/opt/") {
				t.Fatal(out, err)
			}
			if name == "service failed" {
				wantAll(t, out, "state=failed")
			}
			if name == "unknown state" {
				wantAll(t, out, "state=unknown")
			}
			if name == "bad record" {
				wantAll(t, out, "Installation state unavailable.")
			}
		})
	}
}

func TestGuestStartupDiagnosis(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	for raw, need := range map[string]string{"Failed at step NAMESPACE": "mount namespaces", "Failed to set up mount namespacing": "mount namespaces", "Failed at step CREDENTIALS": "service credentials", "Failed at step SECCOMP": "seccomp"} {
		h := office(t)
		h.log = []string{"permission denied", raw + " PRIVATE"}
		h.refuses = func(op string) bool { return op == "start "+units[0] }
		out, err := guided(t, h, "", d, "install", "--unattended")
		if err == nil || strings.Contains(out, "PRIVATE") {
			t.Fatal(err, out)
		}
		wantAll(t, out, need, "Use a supported guest")
	}
}

func TestExistingSystemdOverride(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := office(t)
	installHost(t, h, d)
	h.facts.managerVersion = 246
	u, err := openUpdateHost(t.Context(), fakeClock(), h)
	require(t, err)
	require(t, u.CheckUpdateLayout())
	require(t, u.Close())
	for _, op := range []string{"install", "preflight"} {
		out, err := runHost(h, "", op, "--release", d, "--unattended", "--force-unsupported")
		require(t, err)
		wantAll(t, out, "does not support LoadCredential", "WARNING")
	}
	_, err = runHost(h, "", "uninstall")
	require(t, err)
	newer := releaseVersion(t, "1.2.4", "")
	_, err = runHost(h, "", "install", "--release", newer, "--unattended", "--force-unsupported")
	require(t, err)
	_, err = runHost(h, "", "install", "--release", newer, "--unattended")
	require(t, err)
}

func TestFingerprintAndMixedLoopback(t *testing.T) {
	t.Parallel()
	h := office(t)
	h.leafAt = "wrong"
	var out bytes.Buffer
	c := command{host: h, out: &out, clk: fakeClock()}
	c.sayFingerprint(t.Context(), defaults(), nil, testVersion)
	wantAll(t, out.String(), "fingerprint could not be read now. Stop here.")
	ip := netip.MustParseAddr(serverAddress)
	if (nameAnswer{dns: []netip.Addr{ip, netip.MustParseAddr("127.0.1.1")}}).reaches(ip) {
		t.Fatal("mixed loopback used for setup link")
	}
}
