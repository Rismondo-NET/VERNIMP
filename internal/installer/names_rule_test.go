package installer

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
)

const (
	nameFirst = `{"allowed_hosts":["console.example.net","127.0.0.1"]}`
	noAddress = `{"allowed_hosts":["console.example.net"]}`
)

func scanner(in string) *bufio.Scanner { return bufio.NewScanner(strings.NewReader(in)) }

func configText(h *fakeHost) string { return string(h.files[configPath].data) }

func TestReconfigureKeepsTheListenAddressFirst(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		answers string
		flag    bool
		want    string // empty: applied
	}{
		"address dropped":                 {noAddress, false, "does not contain the listen address"},
		"address dropped, with the flag":  {noAddress, true, "does not contain the listen address"},
		"name first":                      {nameFirst, false, "--allow-name-first"},
		"another address first":           {`{"allowed_hosts":["10.9.9.9","127.0.0.1"]}`, false, "--allow-name-first"},
		"name first, with the flag":       {nameFirst, true, ""},
		"address first needs no flag":     {newAnswers, false, ""},
		"address first, with a spare one": {newAnswers, true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			h := namedHost(t)
			giveAnswers(h, test.answers)
			args := []string{"reconfigure", "--answers", answersPath}
			if test.flag {
				args = append(args, "--allow-name-first")
			}
			writes := len(h.writes)
			out, err := runHost(h, "", args...)
			if test.want == "" {
				require(t, err)
				if len(h.writes) == writes {
					t.Fatal("not applied", out)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.want) || !strings.Contains(err.Error(), "roll back") || len(h.writes) != writes {
				t.Fatalf("want %q, got %v, wrote %v", test.want, err, h.writes[writes:])
			}
		})
	}
}

func TestReconfigureOnATerminalNeedsTheFlagAndTheConfirmation(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	typed := "console.example.net,127.0.0.1\n\n\n\n"
	writes := len(h.writes)
	if _, err := reconfigureHost(h, typed+"yes\n", reconfigureRequest{terminal: true}); err == nil || !strings.Contains(err.Error(), "--allow-name-first") {
		t.Fatal("a name first was applied without the flag", err)
	}
	flagged := reconfigureRequest{terminal: true, allowNameFirst: true}
	out, err := reconfigureHost(h, typed+"no\n", flagged)
	if err == nil || !strings.Contains(err.Error(), "not confirmed") || !strings.Contains(out, "WARNING: the first name") {
		t.Fatal("the flag alone applied it, or no warning before the question", err, out)
	}
	if len(h.writes) != writes {
		t.Fatal("wrote", h.writes[writes:])
	}
	_, err = reconfigureHost(h, typed+"yes\n", flagged)
	require(t, err)
	// Any later change of such an installation says again what it keeps.
	writes = len(h.writes)
	if _, err := applyAnswers(h, `{"public_url":"https://console.example.net"}`); err == nil || !strings.Contains(err.Error(), "--allow-name-first") || len(h.writes) != writes {
		t.Fatal(err)
	}
	// Putting the address first again needs no flag.
	_, err = applyAnswers(h, newAnswers)
	require(t, err)
}

func TestAdoptKeepsTheListenAddressFirst(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		hosts string
		flag  bool
		want  string
	}{
		"address dropped, with the flag": {`["console.example.net"]`, true, "does not contain the listen address"},
		"name first":                     {`["console.example.net", "127.0.0.1"]`, false, "--allow-name-first"},
		"name first, with the flag":      {`["console.example.net", "127.0.0.1"]`, true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			h := namedHost(t)
			editConfig(t, h, installedHosts, `"allowed_hosts": `+test.hosts)
			args := []string{"reconfigure", "--adopt"}
			if test.flag {
				args = append(args, "--allow-name-first")
			}
			writes := len(h.writes)
			_, err := runHost(h, "", args...)
			if test.want == "" {
				require(t, err)
				if !slices.Equal(readState(t, h).Answers.AllowedHosts, []string{newName, "127.0.0.1"}) {
					t.Fatal("not recorded")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.want) || !strings.Contains(err.Error(), "Nothing was recorded") || len(h.writes) != writes {
				t.Fatal(err, h.writes[writes:])
			}
		})
	}
	h := namedHost(t)
	editConfig(t, h, installedHosts, `"allowed_hosts": ["console.example.net", "127.0.0.1"]`)
	writes := len(h.writes)
	if _, err := reconfigureHost(h, "no\n", reconfigureRequest{adopt: true, terminal: true, allowNameFirst: true}); err == nil || len(h.writes) != writes {
		t.Fatal("recorded without confirmation", err)
	}
}

func TestInstallAppliesTheNameRuleToItsAnswers(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	for name, answers := range map[string]string{"address dropped": noAddress, "name first": nameFirst} {
		for _, command := range []string{"install", "preflight"} {
			t.Run(command+" "+name, func(t *testing.T) {
				h := fresh(t)
				giveAnswers(h, answers)
				_, err := runHost(h, "", command, "--release", d, "--answers", answersPath)
				if err == nil || !strings.Contains(err.Error(), "STOP: ") || !strings.Contains(err.Error(), "listen address") || len(h.writes) != 0 {
					t.Fatal(err, h.writes)
				}
			})
		}
	}
	// At the question a person types only the name; the address is added, first.
	h := fresh(t)
	if _, err := runHost(h, "\nconsole.example.net\n\ny\n", "install", "--release", d); err != nil || !slices.Equal(readState(t, h).Answers.AllowedHosts, []string{"127.0.0.1", "console.example.net"}) {
		t.Fatal("the listen address was not recorded first", err)
	}
	h = fresh(t)
	giveAnswers(h, noAddress)
	if _, err := runHost(h, "", "install", "--release", d, "--answers", answersPath, "--allow-name-first"); err == nil || len(h.writes) != 0 {
		t.Fatal("the flag allowed a list without the address", err)
	}
	giveAnswers(h, nameFirst)
	_, err := runHost(h, "", "preflight", "--release", d, "--answers", answersPath, "--allow-name-first")
	require(t, err)
	_, err = runHost(h, "", "install", "--release", d, "--answers", answersPath, "--allow-name-first")
	require(t, err)
	// What was recorded is not judged again: neither a rerun with the same
	// answers nor a reinstall on the retained data needs the flag.
	_, err = runHost(h, "", "install", "--release", d, "--answers", answersPath)
	require(t, err)
	_, err = runHost(h, "", "uninstall")
	require(t, err)
	_, err = runHost(h, "", "install", "--release", releaseVersion(t, "1.2.4", ""))
	require(t, err)
}

func TestInstallOnATerminalAsksAboutANameFirst(t *testing.T) {
	t.Parallel()
	a := Answers{Listen: "127.0.0.1:8443", AllowedHosts: []string{newName, "127.0.0.1"}}
	judge := func(in string, answers Answers, ask bool) (string, error) {
		var buf bytes.Buffer
		c := command{in: scanner(in), out: &buf}
		err := c.judgeInstallNames(answers, true, ask)
		return buf.String(), err
	}
	for _, typed := range []string{"no\n", "\n", ""} {
		if _, err := judge(typed, a, true); err == nil || !strings.Contains(err.Error(), "not confirmed") {
			t.Fatalf("%q confirmed: %v", typed, err)
		}
	}
	out, err := judge("yes\n", a, true)
	require(t, err)
	if !strings.Contains(out, "Type yes") {
		t.Fatal(out)
	}
	_, err = judge("", a, false)
	require(t, err)
	a.AllowedHosts = []string{"127.0.0.1", newName}
	out, err = judge("", a, true)
	require(t, err)
	if out != "" {
		t.Fatal("asked about the address", out)
	}
}

// reconfigure refuses beside an update already begun, so the refusal has to name
// the way that works in both cases.
func TestUpdaterNamesTheRecordedHosts(t *testing.T) {
	t.Parallel()
	for name, journal := range map[string]string{"idle": `{"phase":""}`, "begun": `{"phase":"commit"}`} {
		t.Run(name, func(t *testing.T) {
			h := namedHost(t)
			h.files[UpdaterJournal] = fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner, links: 1}, data: []byte(journal)}
			editConfig(t, h, installedHosts, `"allowed_hosts": ["127.0.0.1", "console.example.net"]`)
			writes := len(h.writes)
			_, err := openUpdateHost(t.Context(), fakeClock(), h)
			if err == nil || !strings.Contains(err.Error(), `Put back "allowed_hosts": ["127.0.0.1"] and`) || len(h.writes) != writes {
				t.Fatal(err)
			}
			editConfig(t, h, `"allowed_hosts": ["127.0.0.1", "console.example.net"]`, `"allowed_hosts": ["127.0.0.1"]`)
			u, err := openUpdateHost(t.Context(), fakeClock(), h)
			require(t, err)
			require(t, u.Close())
		})
	}
}

func TestUpdaterDoesNotStartBesideAnUnfinishedReconfigure(t *testing.T) {
	t.Parallel()
	open := func(h *fakeHost) error {
		u, err := openUpdateHost(t.Context(), fakeClock(), h)
		if err == nil {
			require(t, u.Close())
		}
		return err
	}
	h := namedHost(t)
	require(t, open(h))
	interrupted(t, h)
	writes := len(h.writes)
	if err := open(h); !errors.Is(err, ErrNamesUnfinished) || !strings.Contains(err.Error(), "reconfigure --adopt") || len(h.writes) != writes {
		t.Fatal(err)
	}
	// An update that has already begun is resumed: reconfigure refuses beside
	// it, so refusing here too would leave nothing able to move.
	h.files[UpdaterJournal] = fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner, links: 1}, data: []byte(`{"phase":"commit"}`)}
	require(t, open(h))
	h.files[UpdaterJournal] = fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner, links: 1}, data: []byte(`{"phase":""}`)}
	if err := open(h); !errors.Is(err, ErrNamesUnfinished) {
		t.Fatal("an idle journal let it pass", err)
	}
	delete(h.files, UpdaterJournal)
	_, err := applyAnswers(h, newAnswers)
	require(t, err)
	require(t, open(h))
	// A crash after the configuration was written is the same cause.
	h = namedHost(t)
	h.fail, h.after, h.dies = len(h.writes)+2, true, true
	if _, err := applyAnswers(h, newAnswers); err == nil {
		t.Fatal("not interrupted")
	}
	h.fail, h.dies = 0, false
	if err := open(h); !errors.Is(err, ErrNamesUnfinished) {
		t.Fatal(err)
	}
	f := h.files[namesPath]
	f.mode = 0o644
	h.files[namesPath] = f
	if err := open(h); err == nil || !strings.Contains(err.Error(), "root-owned private file") {
		t.Fatal("an unsafe record was passed over", err)
	}
}

func TestUnfinishedReconfigureIsFinishedOnlyWhenAsked(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	interrupted(t, h)
	writes := len(h.writes)
	for _, other := range []string{
		`{"allowed_hosts":["127.0.0.1","third.example.net"]}`,
		`{"public_url":""}`,
		`{"allowed_hosts":["127.0.0.1","console.example.net"]}`,
	} {
		out, err := applyAnswers(h, other)
		if err == nil || !strings.Contains(err.Error(), "do not name the target") || !strings.Contains(err.Error(), "--adopt") || !strings.Contains(out, "is unfinished") || len(h.writes) != writes {
			t.Fatal(other, err, out, h.writes[writes:])
		}
	}
	terminal := reconfigureRequest{terminal: true}
	for _, typed := range []string{"no\n", "\n", ""} {
		out, err := reconfigureHost(h, typed, terminal)
		if err == nil || !strings.Contains(err.Error(), "not confirmed") || !strings.Contains(out, `to: allowed_hosts ["127.0.0.1" "console.example.net"]`) || !strings.Contains(out, "Finish this unfinished change?") || len(h.writes) != writes {
			t.Fatalf("%q: %v %s %v", typed, err, out, h.writes[writes:])
		}
	}
	out, err := reconfigureHost(h, "yes\n\n\n\n\n", terminal)
	require(t, err)
	if recordedNames(t, h).Pending != nil || recordedNames(t, h).PublicURL != newURL || !strings.Contains(out, "Nothing to change") {
		t.Fatal(out)
	}
}

// journal leaves a change recorded as an earlier release could have: nothing of
// it done.
func journal(t *testing.T, h *fakeHost, to consoleNames) {
	t.Helper()
	c := &command{host: h}
	rec, err := c.readNames()
	require(t, err)
	cfg, err := c.retainedConfig()
	require(t, err)
	rec.Pending = &namesChange{Started: "2026-01-01T00:00:00Z", From: namesOf(cfg.Config), To: to}
	require(t, c.writeNames(rec))
}

func TestUnfinishedReconfigureFollowsTheNameRule(t *testing.T) {
	t.Parallel()
	t.Run("name first needs the flag again", func(t *testing.T) {
		h := namedHost(t)
		journal(t, h, consoleNames{AllowedHosts: []string{newName, "127.0.0.1"}})
		giveAnswers(h, nameFirst)
		writes := len(h.writes)
		if _, err := runHost(h, "", "reconfigure", "--answers", answersPath); err == nil || !strings.Contains(err.Error(), "cannot be finished") || !strings.Contains(err.Error(), "--allow-name-first") || len(h.writes) != writes {
			t.Fatal(err)
		}
		_, err := runHost(h, "", "reconfigure", "--answers", answersPath, "--allow-name-first")
		require(t, err)
		if recordedNames(t, h).Pending != nil {
			t.Fatal("not finished")
		}
	})
	// A target without the address can be neither finished nor, once it is in
	// the configuration, adopted: a terminal replaces it.
	for name, written := range map[string]bool{"not yet written": false, "already written": true} {
		t.Run("address dropped, "+name, func(t *testing.T) {
			h := namedHost(t)
			journal(t, h, consoleNames{AllowedHosts: []string{newName}})
			if written {
				editConfig(t, h, installedHosts, `"allowed_hosts": ["console.example.net"]`)
			}
			writes := len(h.writes)
			giveAnswers(h, noAddress)
			if _, err := runHost(h, "", "reconfigure", "--answers", answersPath); err == nil || !strings.Contains(err.Error(), "does not contain the listen address") || len(h.writes) != writes {
				t.Fatal(err)
			}
			out, err := reconfigureHost(h, "127.0.0.1\n\n\n\nyes\n", reconfigureRequest{terminal: true})
			require(t, err)
			if !strings.Contains(out, "replaces it") || recordedNames(t, h).Pending != nil || !slices.Equal(readState(t, h).Answers.AllowedHosts, []string{"127.0.0.1"}) || !strings.Contains(configText(h), `"127.0.0.1"`) {
				t.Fatal(out, configText(h))
			}
			_, err = runHost(h, "", "status")
			require(t, err)
		})
	}
}

// Every file root reads on the strength of its owner and mode is judged as it
// was opened: here a file that looks right from its path is another one when
// opened.
func TestRootJudgesTheFileItOpened(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	swap := func(h *fakeHost, name string, change func(*fakeEntry)) {
		f := h.files[name]
		change(&f)
		h.opened = map[string]fakeEntry{name: f}
	}
	service := func(f *fakeEntry) { f.owner = serviceOwner }
	linked := func(f *fakeEntry) { f.mode = fs.ModeSymlink }
	for name, change := range map[string]func(*fakeEntry){
		"another owner": service,
		"writable":      func(f *fakeEntry) { f.mode = 0o606 },
		"two names":     func(f *fakeEntry) { f.links = 2 },
		"a link":        linked,
	} {
		for _, command := range []string{"reconfigure", "install"} {
			t.Run(command+" answers, "+name, func(t *testing.T) {
				h := fresh(t)
				if command == "reconfigure" {
					installHost(t, h, d)
				}
				giveAnswers(h, newAnswers)
				args := []string{"reconfigure", "--answers", answersPath}
				if command == "install" {
					giveAnswers(h, `{}`)
					args = []string{"install", "--release", d, "--answers", answersPath}
				}
				swap(h, answersPath, change)
				writes := len(h.writes)
				if _, err := runHost(h, "", args...); err == nil || !strings.Contains(err.Error(), "root-owned file") || len(h.writes) != writes {
					t.Fatal(err, h.writes[writes:])
				}
			})
		}
	}
	for name, test := range map[string]struct{ file, want string }{
		"names record":  {namesPath, "console names record is not a root-owned private file"},
		"state":         {statePath, "installer state is not a root-owned private file"},
		"configuration": {configPath, "missing or unsafe"},
		"journal":       {UpdaterJournal, "unsafe root update journal"},
	} {
		t.Run(name, func(t *testing.T) {
			h := namedHost(t)
			_, err := applyAnswers(h, newAnswers)
			require(t, err)
			h.files[UpdaterJournal] = fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner, links: 1}, data: []byte(`{"phase":""}`)}
			giveAnswers(h, `{"public_url":""}`)
			swap(h, test.file, service)
			writes := len(h.writes)
			if _, err := runHost(h, "", "reconfigure", "--answers", answersPath); err == nil || !strings.Contains(err.Error(), test.want) || len(h.writes) != writes {
				t.Fatal(err, h.writes[writes:])
			}
		})
	}
	h := namedHost(t)
	c := &command{host: h}
	swap(h, caPath, service)
	if _, err := c.caCertificate(); err == nil {
		t.Fatal("accepted a CA file the service owns")
	}
	require(t, c.writeRebind(rebindRecord{}))
	swap(h, rebindPath, service)
	if _, err := c.readRebind(); err == nil {
		t.Fatal("accepted a rebind record the service owns")
	}
}

// No input is known to make the splice wrong; the check behind it is shown with
// an encoder that does.
func TestSetNamesDoesNotWriteAWrongEdit(t *testing.T) {
	t.Parallel()
	raw := []byte(`{"allowed_hosts":["x"],"public_url":"","listen":"l"}`)
	two := consoleNames{AllowedHosts: []string{"a.example.net"}, PublicURL: ""}
	for name, wrong := range map[string]string{
		"another list":    `["other.example.net"]`,
		"another setting": `["a.example.net"],"tick_seconds":7`,
		"not JSON":        `["a.example.net"`,
	} {
		out, err := spliceNames(raw, two, nil, nil, func(any, []byte, string) ([]byte, error) { return []byte(wrong), nil })
		if err == nil || out != nil || !strings.Contains(err.Error(), "nothing was written") {
			t.Errorf("%s: %s %v", name, out, err)
		}
	}
}

// Repair mends units, modes, owners and the current link, not the console's
// names: neither status nor reconfigure sends the operator to it for them.
func TestNamesDriftDoesNotPointAtRepair(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	handEdit(t, h)
	_, err := runHost(h, "", "status")
	if err == nil || strings.Contains(err.Error(), "running repair") || !strings.Contains(err.Error(), "use reconfigure") {
		t.Fatal(err)
	}
	f := h.files[unitDir+units[0]]
	f.mode = 0o666
	h.files[unitDir+units[0]] = f
	if _, err := runHost(h, "", "status"); err == nil || !strings.Contains(err.Error(), "before running repair") {
		t.Fatal("unit drift lost its advice", err)
	}
	for _, args := range [][]string{{"reconfigure", "--adopt"}, {"reconfigure", "--answers", answersPath}} {
		h := namedHost(t)
		handEdit(t, h)
		giveAnswers(h, newAnswers)
		out, err := runHost(h, "", args...)
		require(t, err)
		if strings.Contains(out, "repair") || strings.Contains(out, "drift") {
			t.Fatal(args, out)
		}
	}
}
