package installer

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
)

func giveConsoleRecord(t *testing.T, h *fakeHost, dataDir string, r app.ConsoleRecord, state fileState) {
	t.Helper()
	raw, err := json.Marshal(r)
	require(t, err)
	h.files[path.Join(dataDir, app.ConsoleRecordFile)] = fakeEntry{fileState: state, data: raw}
}

// Status, updates and reconfigure find a console whose address was changed in
// the console, and ask at the recorded address first.
func TestTheConsoleIsFoundAtTheAddressSavedInIt(t *testing.T) {
	t.Parallel()
	h := fresh(t)
	a := Answers{Listen: "127.0.0.1:8443", AllowedHosts: []string{"127.0.0.1"}, DataDir: "/srv/console-data"}
	service := fileState{mode: 0o640, owner: owner{991, 991}, links: 1}
	giveConsoleRecord(t, h, a.DataDir, app.ConsoleRecord{Listen: "0.0.0.0:9443", AllowedHosts: []string{"console.example.test"}}, service)

	var asked []string
	at := func(good string) func(Answers) (string, error) {
		return func(a Answers) (string, error) {
			asked = append(asked, a.Listen+" "+strings.Join(a.AllowedHosts, ","))
			if a.Listen != good {
				return "", errors.New("nobody at " + a.Listen)
			}
			return a.Listen, nil
		}
	}
	for _, good := range []string{"127.0.0.1:8443", "127.0.0.1:9443"} {
		if got, err := askConsole(h, a, at(good)); err != nil || got != good {
			t.Fatalf("%s: %q %v", good, got, err)
		}
	}
	if strings.Join(asked, "; ") != "127.0.0.1:8443 127.0.0.1; 127.0.0.1:8443 127.0.0.1; 127.0.0.1:9443 console.example.test" {
		t.Fatal(asked)
	}
	if _, err := askConsole(h, a, at("")); err == nil || !strings.Contains(err.Error(), "127.0.0.1:8443") {
		t.Fatalf("the error is not the one of the installer's own record: %v", err)
	}
}

// The service account writes the record, so a changed one must not lead root
// anywhere else.
func TestAnUnusableConsoleRecordIsIgnored(t *testing.T) {
	t.Parallel()
	a := Answers{Listen: "127.0.0.1:8443", AllowedHosts: []string{"127.0.0.1"}, DataDir: "/srv/console-data"}
	file := fileState{mode: 0o640, links: 1}
	good := app.ConsoleRecord{Listen: "127.0.0.1:9443", AllowedHosts: []string{"console.example.test"}}
	with := func(listen string, hosts ...string) app.ConsoleRecord {
		return app.ConsoleRecord{Listen: listen, AllowedHosts: hosts}
	}
	for label, c := range map[string]struct {
		record app.ConsoleRecord
		state  fileState
	}{
		"another machine": {with("192.0.2.77:9443", "console.example.test"), file},
		"a name":          {with("console.example.test:9443", "console.example.test"), file},
		"no port":         {with("127.0.0.1:0", "console.example.test"), file},
		"no names":        {with("127.0.0.1:9443"), file},
		"a bad name":      {with("127.0.0.1:9443", "console.example.test/path"), file},
		"a link":          {good, fileState{mode: fs.ModeSymlink | 0o777, links: 1}},
		"a hard link":     {good, fileState{mode: 0o640, links: 2}},
		"unchanged":       {with(a.Listen, a.AllowedHosts...), file},
	} {
		h := fresh(t)
		giveConsoleRecord(t, h, a.DataDir, c.record, c.state)
		if got := consoleAnswers(h, a); len(got) != 1 || got[0].Listen != a.Listen {
			t.Errorf("%s: %+v", label, got)
		}
	}
	h := fresh(t)
	h.files[path.Join(a.DataDir, app.ConsoleRecordFile)] = fakeEntry{fileState: file, data: []byte("{")}
	if got := consoleAnswers(h, a); len(got) != 1 {
		t.Errorf("a damaged record: %+v", got)
	}
	if got := consoleAnswers(fresh(t), a); len(got) != 1 {
		t.Errorf("no record: %+v", got)
	}
}

func TestLocalListener(t *testing.T) {
	t.Parallel()
	own := func() ([]localAddress, error) {
		return []localAddress{{ip: netip.MustParseAddr("10.0.0.5")}}, nil
	}
	for in, want := range map[string]string{
		"10.0.0.5:8443": "10.0.0.5:8443", "0.0.0.0:8443": "127.0.0.1:8443", "[::]:8443": "[::1]:8443", "[::ffff:10.0.0.5]:8443": "10.0.0.5:8443",
		"10.0.0.6:8443": "", "[fe80::1%eth0]:8443": "", "": "",
	} {
		if got, err := localListener(in, own); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	if _, err := localListener("10.0.0.5:8443", func() ([]localAddress, error) { return nil, errors.New("unknown") }); err == nil {
		t.Error("accepted without knowing the addresses of this machine")
	}
}

// Whoever changes the file learns that the console holds values of its own.
func TestStatusAndReconfigureNameTheValuesOfTheConsole(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	quiet, err := runHost(h, "", "status")
	require(t, err)
	if strings.Contains(quiet, "Saved in the console") {
		t.Fatal(quiet)
	}
	giveConsoleRecord(t, h, readState(t, h).Answers.DataDir, app.ConsoleRecord{Version: readState(t, h).Version, Listen: "127.0.0.1:9443", AllowedHosts: []string{"console.example.test"},
		Settings: []string{"allowed_hosts", "public_url", "database", "\x1b[31mnot a setting"}}, fileState{mode: 0o640, links: 1})
	status, err := runHost(h, "", "status")
	require(t, err)
	changed, err := applyAnswers(h, newAnswers)
	require(t, err)
	for label, out := range map[string]string{"status": status, "reconfigure": changed} {
		if !strings.Contains(out, "Saved in the console: allowed_hosts, public_url. The server uses those values") || strings.Contains(out, "not a setting") {
			t.Errorf("%s:\n%s", label, out)
		}
	}
	// After a way back to an older version its record says nothing any more.
	giveConsoleRecord(t, h, readState(t, h).Answers.DataDir, app.ConsoleRecord{Version: "9.9.9", Settings: []string{"allowed_hosts"}}, fileState{mode: 0o640, links: 1})
	old, err := runHost(h, "", "status")
	require(t, err)
	if strings.Contains(old, "Saved in the console") {
		t.Errorf("the record of another version counts:\n%s", old)
	}
}

// The names the installer knows are asked for first.
func TestKnownConsoleNamesComeFirst(t *testing.T) {
	t.Parallel()
	h := fresh(t)
	a := Answers{Listen: "127.0.0.1:8443", AllowedHosts: []string{"known.example.test", "127.0.0.1"}, DataDir: "/srv/console-data"}
	giveConsoleRecord(t, h, a.DataDir, app.ConsoleRecord{Listen: "127.0.0.1:9443", AllowedHosts: []string{"a.example.test", "b.example.test", "127.0.0.1", "known.example.test"}}, fileState{mode: 0o640, links: 1})
	places := consoleAnswers(h, a)
	if got := strings.Join(places[len(places)-1].AllowedHosts, " "); len(places) != 2 || !strings.HasPrefix(got, "127.0.0.1 known.example.test a.example.test") && !strings.HasPrefix(got, "known.example.test 127.0.0.1 a.example.test") {
		t.Fatal(got)
	}
}

// An address saved in the console lies in the database. A removal that keeps the
// data and a new installation leave it in use, and everything the installer
// checks, opens and says is about that address.
func TestTheAddressSavedInTheConsoleSurvivesANewInstallation(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	const saved, start = serverAddress + ":9443", serverAddress + ":8443"
	removedHost := func(t *testing.T, listen, startListen string) (*fakeHost, []byte) {
		t.Helper()
		h := office(t)
		h.hasAdmin = true
		h.wall = firewallState{firewallRule: firewallRule{Tool: ufw}}
		_, err := guided(t, h, "\n\n\ny\ny\n", d, "install")
		require(t, err)
		giveConsoleRecord(t, h, defaultData, app.ConsoleRecord{Listen: listen, StartListen: startListen, AllowedHosts: []string{serverAddress, serverName}},
			fileState{mode: 0o640, links: 1})
		_, err = guided(t, h, "", d, "uninstall")
		require(t, err)
		return h, h.files[configPath].data
	}
	ports := func(h *fakeHost) (open []string) {
		for _, w := range h.writes {
			if strings.HasPrefix(w, "firewall ") && strings.HasSuffix(w, "open=true") {
				open = append(open, w)
			}
		}
		return open
	}
	for name, listen := range map[string]string{"one address": saved, "every address": "0.0.0.0:9443"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, config := removedHost(t, listen, start)
			// Somebody else may use the start address by now.
			h.usedPorts = []string{start}
			before := len(h.writes)
			out, err := guided(t, h, "", d, "install", "--open-firewall")
			require(t, err)
			wantAll(t, out, "sign in with that account at https://"+serverName+":9443", "ufw opened port 9443")
			if got := ports(&fakeHost{writes: h.writes[before:]}); !slices.Equal(got, []string{"firewall ufw 10.20.0.5 9443 open=true"}) {
				t.Error("opened", got)
			}
			if s := recordedState(t, h); s.Answers.Listen != start || string(h.files[configPath].data) != string(config) {
				t.Error("the start address in the file changed", s.Answers.Listen)
			}
			// Repeated on the running server, nothing is opened twice.
			if out, err = guided(t, h, "", d, "install"); err != nil || !strings.Contains(out, "Sign in at https://"+serverName+":9443") {
				t.Error(err, out)
			}
		})
	}
	t.Run("taken by another program", func(t *testing.T) {
		t.Parallel()
		h, _ := removedHost(t, saved, start)
		h.usedPorts = []string{saved}
		out, err := guided(t, h, "", d, "install")
		if err == nil || !strings.Contains(out+err.Error(), "cannot bind "+saved) {
			t.Fatal(err, out)
		}
	})
	t.Run("a port the installer does not open", func(t *testing.T) {
		t.Parallel()
		h, _ := removedHost(t, serverAddress+":443", start)
		out, err := guided(t, h, "", d, "install", "--open-firewall")
		require(t, err)
		wantAll(t, out, "sudo ufw allow proto tcp to 10.20.0.5 port 443")
		if s := recordedState(t, h); s.Firewall != nil {
			t.Error("recorded", s.Firewall)
		}
	})
	// The server holds the saved value once the file names another address.
	t.Run("another start address", func(t *testing.T) {
		t.Parallel()
		h, _ := removedHost(t, saved, start)
		out, err := guided(t, h, "", d, "install", "--listen", serverAddress+":8500", "--open-firewall")
		require(t, err)
		wantAll(t, out, "at https://"+serverName+":8500", "ufw opened port 8500")
	})
	// The service writes the record. On a running server a port is opened only
	// where the console answers.
	t.Run("a record that is not true", func(t *testing.T) {
		t.Parallel()
		h := office(t)
		h.wall = firewallState{firewallRule: firewallRule{Tool: ufw}}
		_, err := guided(t, h, "\n\n\n\ny\n", d, "install")
		require(t, err)
		giveConsoleRecord(t, h, defaultData, app.ConsoleRecord{Listen: serverAddress + ":5432", StartListen: start, AllowedHosts: []string{serverAddress}}, fileState{mode: 0o640, links: 1})
		h.leafAt = start
		_, err = guided(t, h, "", d, "install", "--open-firewall")
		require(t, err)
		if got := ports(h); !slices.Equal(got, []string{"firewall ufw 10.20.0.5 8443 open=true"}) {
			t.Error("opened", got)
		}
	})
}
