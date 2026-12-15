package installer

import (
	"bufio"
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

const (
	repository      = "Example-Org/Product"
	deviceAddress   = "10.20.0.1/32"
	settingsAnswer  = `{"update_repository":"Example-Org/Product","device_allow_cidrs":["10.20.0.1/32"]}`
	installSettings = `{"listen":"127.0.0.1:8443","allowed_hosts":["127.0.0.1"],"update_repository":"Example-Org/Product","device_allow_cidrs":[" 10.20.0.1/32 "]}`
)

func configured(t *testing.T, h *fakeHost) serverSettings {
	t.Helper()
	cfg, err := (&command{host: h}).retainedConfig()
	require(t, err)
	return settingsOf(cfg.Config)
}

func recordedSettings(t *testing.T, h *fakeHost) serverSettings {
	t.Helper()
	s, err := (&command{host: h}).readSettings()
	require(t, err)
	return s
}

func wantSettings(t *testing.T, h *fakeHost, want serverSettings) {
	t.Helper()
	if got := configured(t, h); !got.equal(want) {
		t.Fatalf("configuration has %+v, want %+v", got, want)
	}
	if got := recordedSettings(t, h); !got.equal(want) {
		t.Fatalf("record has %+v, want %+v", got, want)
	}
}

var bothSettings = serverSettings{UpdateRepository: repository, DeviceAllowCIDRs: []string{deviceAddress}}

func TestInstallAnswersSetTheServerSettings(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	giveAnswers(h, installSettings)
	_, err := runHost(h, "", "install", "--release", d, "--answers", answersPath)
	require(t, err)
	wantSettings(t, h, bothSettings)
	// The install state keeps the shape earlier updaters decode strictly.
	state := string(h.files[statePath].data)
	if strings.Contains(state, "update_repository") || strings.Contains(state, "device_allow_cidrs") {
		t.Fatal("the install state gained a key", state)
	}
	out, err := runHost(h, "", "status")
	require(t, err)
	if strings.Contains(out, "Drift") {
		t.Fatal(out)
	}
	// The same answers again change nothing; other values are refused.
	writes := len(h.writes)
	_, err = runHost(h, "", "install", "--release", d, "--answers", answersPath)
	require(t, err)
	wantSettings(t, h, bothSettings)
	writes = len(h.writes)
	giveAnswers(h, strings.Replace(installSettings, "10.20.0.1/32", "10.30.0.0/16", 1))
	if _, err := runHost(h, "", "install", "--release", d, "--answers", answersPath); err == nil || !strings.Contains(err.Error(), "answers differ") || len(h.writes) != writes {
		t.Fatal(err, h.writes[writes:])
	}
	// Purge takes the record with the rest.
	_, err = runHost(h, "", "uninstall")
	require(t, err)
	purgeFake(t, h)
	if _, ok := h.files[settingsPath]; ok {
		t.Fatal("purge kept the settings record")
	}
}

// purgeFake runs the purge past its terminal gate, which a test has none of.
func purgeFake(t *testing.T, h *fakeHost) {
	t.Helper()
	id := readState(t, h).Instance
	var buf bytes.Buffer
	c := command{host: h, in: newLines(id + "\n"), out: &buf, clk: fakeClock()}
	require(t, c.uninstall(t.Context(), true))
}

func TestInstallRefusesSettingsTheServerWouldRefuse(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	for name, test := range map[string]struct{ answers, want string }{
		"host name":  {`{"device_allow_cidrs":["firewall.example.net"]}`, "host name"},
		"nonsense":   {`{"device_allow_cidrs":["hunter2/99"]}`, "not a network or an address"},
		"repository": {`{"update_repository":"https://github.com/a/b"}`, "owner/name"},
	} {
		for _, command := range []string{"install", "preflight"} {
			t.Run(command+" "+name, func(t *testing.T) {
				h := fresh(t)
				giveAnswers(h, test.answers)
				_, err := runHost(h, "", command, "--release", d, "--answers", answersPath)
				if err == nil || !strings.Contains(err.Error(), test.want) || !strings.Contains(err.Error(), "STOP: ") || len(h.writes) != 0 {
					t.Fatal(err, h.writes)
				}
			})
		}
	}
}

// An install stopped after any write is finished without --answers and still
// has the settings.
func TestInterruptedInstallKeepsTheSettings(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	done := fresh(t)
	giveAnswers(done, installSettings)
	_, err := runHost(done, "", "install", "--release", d, "--answers", answersPath)
	require(t, err)
	first := slices.Index(done.writes, "write "+settingsPath)
	if first < 0 || done.writes[first+1] != "write "+statePath {
		t.Fatal("the settings are not recorded before the intent", done.writes)
	}
	// Before the intent is recorded: the leftover record does not block a
	// repeat with the same answers.
	h := fresh(t)
	giveAnswers(h, installSettings)
	h.fail, h.after, h.dies = first+1, true, true
	if _, err := runHost(h, "", "install", "--release", d, "--answers", answersPath); err == nil {
		t.Fatal("not interrupted")
	}
	h.fail, h.dies = 0, false
	_, err = runHost(h, "", "install", "--release", d, "--answers", answersPath)
	require(t, err)
	wantSettings(t, h, bothSettings)
	// After it: a resume without answers keeps them.
	h = fresh(t)
	giveAnswers(h, installSettings)
	h.fail, h.after, h.dies = first+2, true, true
	if _, err := runHost(h, "", "install", "--release", d, "--answers", answersPath); err == nil {
		t.Fatal("not interrupted")
	}
	h.fail, h.dies = 0, false
	_, err = runHost(h, "", "install", "--release", d)
	require(t, err)
	wantSettings(t, h, bothSettings)
}

func TestReconfigureSetsAndClearsTheServerSettings(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	out, err := applyAnswers(h, settingsAnswer)
	require(t, err)
	wantSettings(t, h, bothSettings)
	if !bytes.Equal(h.restartedWith, h.files[configPath].data) {
		t.Fatal("the server was not restarted on the new configuration")
	}
	for _, text := range []string{`after: update_repository "Example-Org/Product", device_allow_cidrs ["10.20.0.1/32"]`, "read token", "an address that is not listed is refused"} {
		if !strings.Contains(out, text) {
			t.Errorf("output lacks %q:\n%s", text, out)
		}
	}
	if recordedNames(t, h).Pending != nil || !slices.Equal(readState(t, h).Answers.AllowedHosts, []string{"127.0.0.1"}) {
		t.Fatal("names changed")
	}
	_, err = runHost(h, "", "status")
	require(t, err)
	// One key leaves the other.
	_, err = applyAnswers(h, `{"update_repository":""}`)
	require(t, err)
	wantSettings(t, h, serverSettings{DeviceAllowCIDRs: []string{deviceAddress}})
	_, err = applyAnswers(h, `{"device_allow_cidrs":[]}`)
	require(t, err)
	wantSettings(t, h, serverSettings{})
	writes := len(h.writes)
	out, err = applyAnswers(h, `{"device_allow_cidrs":[]}`)
	require(t, err)
	if len(h.writes) != writes || !strings.Contains(out, "Nothing to change") {
		t.Fatal(h.writes[writes:], out)
	}
}

func TestReconfigureOnATerminalAsksForTheServerSettings(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	terminal := reconfigureRequest{terminal: true}
	_, err := reconfigureHost(h, "\n\n"+repository+"\n10.20.0.1/32, 10.30.0.0/16\nyes\n", terminal)
	require(t, err)
	wantSettings(t, h, serverSettings{repository, []string{deviceAddress, "10.30.0.0/16"}})
	_, err = reconfigureHost(h, "\n\n-\n-\nyes\n", terminal)
	require(t, err)
	wantSettings(t, h, serverSettings{})
}

// A change of the settings alone does not ask a first name that was accepted at
// install to be accepted again.
func TestSettingsChangeDoesNotJudgeRecordedNames(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	giveAnswers(h, nameFirst)
	_, err := runHost(h, "", "install", "--release", d, "--answers", answersPath, "--allow-name-first")
	require(t, err)
	_, err = applyAnswers(h, settingsAnswer)
	require(t, err)
	wantSettings(t, h, bothSettings)
}

func TestReconfigureRefusesServerSettingsWithoutWriting(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		answers string
		prepare func(*testing.T, *fakeHost)
		want    string
	}{
		"host name":  {`{"device_allow_cidrs":["firewall.example.net"]}`, nil, "host name"},
		"repository": {`{"update_repository":"a/b/c"}`, nil, "owner/name"},
		"overlap": {`{"device_allow_cidrs":["10.20.0.0/16"]}`, func(t *testing.T, h *fakeHost) {
			editConfig(t, h, `"lab_networks": null`, `"lab_networks": ["10.20.5.1"]`)
		}, "overlap"},
		"unsafe record": {settingsAnswer, func(t *testing.T, h *fakeHost) {
			h.files[settingsPath] = fakeEntry{fileState: fileState{mode: 0o640, owner: rootOwner, links: 1}, data: []byte(`{}`)}
		}, "root-owned private file"},
		"unknown record key": {settingsAnswer, func(t *testing.T, h *fakeHost) {
			h.files[settingsPath] = fakeEntry{fileState: fileState{mode: 0o600, owner: rootOwner, links: 1}, data: []byte(`{"surprise":1}`)}
		}, "record is invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			h := namedHost(t)
			if test.prepare != nil {
				test.prepare(t, h)
			}
			giveAnswers(h, test.answers)
			writes := len(h.writes)
			_, err := runHost(h, "", "reconfigure", "--answers", answersPath)
			if err == nil || !strings.Contains(err.Error(), test.want) || len(h.writes) != writes {
				t.Fatal(err, h.writes[writes:])
			}
		})
	}
}

func TestStatusReportsServerSettingsDriftAndAdoptRecordsIt(t *testing.T) {
	t.Parallel()
	// Drift is judged against an installation without an update repository.
	h := updatesOffHost(t)
	editConfig(t, h, noDevices, `"device_allow_cidrs": ["10.20.0.1/32"], "update_repository": "Example-Org/Product"`)
	writes := len(h.writes)
	out, err := runHost(h, "", "status")
	if err == nil || len(h.writes) != writes {
		t.Fatal("no drift, or status wrote", err)
	}
	for _, text := range []string{
		`device_allow_cidrs is ["10.20.0.1/32"], recorded []`,
		`update_repository is "Example-Org/Product", recorded "" (updates off)`,
		"reconfigure --adopt",
	} {
		if !strings.Contains(out, text) {
			t.Errorf("status lacks %q:\n%s", text, out)
		}
	}
	edited := h.files[configPath].data
	_, err = runHost(h, "", "reconfigure", "--adopt")
	require(t, err)
	if !bytes.Equal(h.files[configPath].data, edited) {
		t.Fatal("adopt touched the configuration")
	}
	wantSettings(t, h, bothSettings)
	_, err = runHost(h, "", "status")
	require(t, err)
	// The device list alone is drift too.
	editConfig(t, h, `["10.20.0.1/32"]`, `["10.20.0.2/32"]`)
	if out, err := runHost(h, "", "status"); err == nil || !strings.Contains(out, "device_allow_cidrs is") || strings.Contains(out, "update_repository is") {
		t.Fatal("a changed device list is not drift", err, out)
	}
	editConfig(t, h, `["10.20.0.2/32"]`, `["10.20.0.1/32"]`)
	// A removed value is drift too.
	editConfig(t, h, `"update_repository": "Example-Org/Product"`, `"update_repository": ""`)
	if _, err := runHost(h, "", "status"); err == nil {
		t.Fatal("a removed repository is not drift")
	}
	// A value the server would refuse is not recorded.
	editConfig(t, h, `["10.20.0.1/32"]`, `["firewall.example.net"]`)
	writes = len(h.writes)
	if _, err := runHost(h, "", "reconfigure", "--adopt"); err == nil || !strings.Contains(err.Error(), "Nothing was recorded") || len(h.writes) != writes {
		t.Fatal(err)
	}
}

// Every write of a change of both kinds is interrupted before and after it.
// Running the same command again finishes it.
func TestSettingsChangeCrashAtEveryWriteIsFinishedByRunningAgain(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	const both = `{"allowed_hosts":["127.0.0.1","console.example.net"],"update_repository":"Example-Org/Product","device_allow_cidrs":["10.20.0.1/32"]}`
	prepare := func() *fakeHost {
		h := fresh(t)
		installHost(t, h, d)
		giveAnswers(h, both)
		return h
	}
	done := prepare()
	offset := len(done.writes)
	_, err := applyAnswers(done, both)
	require(t, err)
	steps := done.writes[offset:]
	if !slices.Equal(steps, []string{"write " + namesPath, "write " + configPath, "write " + statePath, "write " + settingsPath, "restart " + units[0], "write " + namesPath}) {
		t.Fatalf("unexpected steps %v", steps)
	}
	for i, step := range steps {
		for _, after := range []bool{false, true} {
			h := prepare()
			h.fail, h.after, h.dies = len(h.writes)+i+1, after, true
			if _, err := applyAnswers(h, both); err == nil {
				t.Fatalf("%d %s after=%t: not interrupted", i, step, after)
			}
			h.fail, h.dies = 0, false
			_, err = applyAnswers(h, both)
			require(t, err)
			if !bytes.Equal(h.files[configPath].data, done.files[configPath].data) || !bytes.Equal(h.restartedWith, h.files[configPath].data) {
				t.Fatalf("%d %s after=%t: configuration or restart not finished", i, step, after)
			}
			if recordedNames(t, h).Pending != nil {
				t.Fatalf("%d %s after=%t: journal left", i, step, after)
			}
			wantSettings(t, h, bothSettings)
		}
	}
}

func TestUnfinishedSettingsChangeIsReportedAndNotGuessed(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	h.fail, h.after, h.dies = len(h.writes)+1, true, true
	if _, err := applyAnswers(h, settingsAnswer); err == nil {
		t.Fatal("not interrupted")
	}
	h.fail, h.dies = 0, false
	out, err := runHost(h, "", "status")
	if err == nil || !strings.Contains(out, "is unfinished") {
		t.Fatal(err, out)
	}
	writes := len(h.writes)
	if _, err := applyAnswers(h, `{"device_allow_cidrs":["10.99.0.1"]}`); err == nil || !strings.Contains(err.Error(), "do not name the target") || len(h.writes) != writes {
		t.Fatal(err, h.writes[writes:])
	}
	// A later hand edit is not overwritten.
	editConfig(t, h, noDevices, `"device_allow_cidrs": ["10.40.0.1"]`)
	writes = len(h.writes)
	if _, err := applyAnswers(h, settingsAnswer); err == nil || !strings.Contains(err.Error(), "--adopt") || len(h.writes) != writes {
		t.Fatal(err, h.writes[writes:])
	}
	_, err = runHost(h, "", "reconfigure", "--adopt")
	require(t, err)
	// The interrupted change never reached the file, which keeps the default
	// repository of a new installation.
	wantSettings(t, h, serverSettings{UpdateRepository: updates.PublicRepository, DeviceAllowCIDRs: []string{"10.40.0.1"}})
	if recordedNames(t, h).Pending != nil {
		t.Fatal("journal left")
	}
}

// A change of names alone is journalled as earlier releases read it.
func TestNamesOnlyJournalKeepsItsShape(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	interrupted(t, h)
	if strings.Contains(string(h.files[namesPath].data), "settings") {
		t.Fatal(string(h.files[namesPath].data))
	}
}

func newLines(in string) *bufio.Scanner { return bufio.NewScanner(strings.NewReader(in)) }
