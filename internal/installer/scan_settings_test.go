package installer

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

const (
	inventoryAnswer = `{"scan_allow_cidrs":[" 192.0.2.1/32 ","2001:db8:1::1/64"]}`
	clearInventory  = `{"scan_allow_cidrs":[]}`
)

func checkScan(t *testing.T, h *fakeHost, want ...string) {
	t.Helper()
	c := command{host: h}
	cfg, err := c.retainedConfig()
	require(t, err)
	recorded, err := c.readScanSettings()
	require(t, err)
	file := h.files[scanSettingsPath]
	if recorded == nil || !slices.Equal(cfg.ScanAllowCIDRs, want) || !slices.Equal(recorded, want) ||
		file.mode != 0o600 || file.owner != rootOwner || file.links != 1 {
		t.Fatalf("configuration %q, record %q, expected %q, file %+v", cfg.ScanAllowCIDRs, recorded, want, file.fileState)
	}
}

func TestInventoryInstallAndResume(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	giveAnswers(h, inventoryAnswer)
	out, err := runHost(h, "", "preflight", "--release", d, "--answers", answersPath)
	require(t, err)
	if !strings.Contains(out, `scan_allow_cidrs ["192.0.2.1" "2001:db8:1::/64"]`) || len(h.writes) != 0 {
		t.Fatal(out, h.writes)
	}
	_, err = runHost(h, "", "install", "--release", d, "--answers", answersPath)
	require(t, err)
	checkScan(t, h, "192.0.2.1", "2001:db8:1::/64")
	// Answers that leave update_repository out get the public default.
	wantSettings(t, h, serverSettings{UpdateRepository: updates.PublicRepository})
	for _, path := range []string{statePath, namesPath, settingsPath} {
		if bytes.Contains(h.files[path].data, []byte("scan_allow_cidrs")) {
			t.Fatal("added a field to a historical record", path)
		}
	}
	// The settings record of the default repository is written between them.
	first := slices.Index(h.writes, "write "+scanSettingsPath)
	intent := slices.Index(h.writes, "write "+statePath)
	if first < 0 || intent <= first {
		t.Fatal("scan policy must be durable before intent", h.writes)
	}
	for step := first; step <= intent; step++ {
		interrupted := fresh(t)
		interrupted.fail, interrupted.after, interrupted.dies = step+1, true, true
		giveAnswers(interrupted, inventoryAnswer)
		if _, err := runHost(interrupted, "", "install", "--release", d, "--answers", answersPath); !errors.Is(err, errInterrupt) {
			t.Fatal("expected interruption", err)
		}
		interrupted.fail, interrupted.dies = 0, false
		args := []string{"install", "--release", d}
		if step < intent {
			args = append(args, "--answers", answersPath)
		}
		_, err := runHost(interrupted, "", args...)
		require(t, err)
		checkScan(t, interrupted, "192.0.2.1", "2001:db8:1::/64")
	}
	writes := len(h.writes)
	giveAnswers(h, clearInventory)
	if _, err := runHost(h, "", "install", "--release", d, "--answers", answersPath); err == nil || !strings.Contains(err.Error(), "answers differ") || len(h.writes) != writes {
		t.Fatal(err, h.writes[writes:])
	}
	_, err = runHost(h, "", "uninstall")
	require(t, err)
	checkScan(t, h, "192.0.2.1", "2001:db8:1::/64")
	purgeFake(t, h)
	if _, exists := h.files[scanSettingsPath]; exists {
		t.Fatal("purge left the inventory policy")
	}
}

func TestInventoryConfigurationPreservesDeviceAccessAndOtherBytes(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	_, err := applyAnswers(h, settingsAnswer)
	require(t, err)
	editConfig(t, h, noPublicURL, noPublicURL+`, "scan_allow_cidrs":   [ "10.1.1.1" ]`)
	before := h.files[configPath]
	want := strings.Replace(string(before.data), `[ "10.1.1.1" ]`, `["192.0.2.1", "2001:db8:1::/64"]`, 1)
	out, err := applyAnswers(h, inventoryAnswer)
	require(t, err)
	got := h.files[configPath]
	if string(got.data) != want || got.mode != before.mode || got.owner != before.owner || !bytes.Equal(h.restartedWith, got.data) {
		t.Fatal("changed unrelated configuration or failed to restart")
	}
	if !strings.Contains(out, `before: scan_allow_cidrs ["10.1.1.1"]`) || !strings.Contains(out, "grants no device access") {
		t.Fatal(out)
	}
	wantSettings(t, h, bothSettings)
	_, err = applyAnswers(h, `{"update_repository":""}`)
	require(t, err)
	checkScan(t, h, "192.0.2.1", "2001:db8:1::/64")
	_, err = applyAnswers(h, clearInventory)
	require(t, err)
	checkScan(t, h)
	wantSettings(t, h, serverSettings{DeviceAllowCIDRs: []string{deviceAddress}})
	if !strings.Contains(configText(h), `"scan_allow_cidrs":   []`) {
		t.Fatal("explicit clear did not write []")
	}
	writes := len(h.writes)
	_, err = applyAnswers(h, clearInventory)
	require(t, err)
	if len(h.writes) != writes {
		t.Fatal("repeated clear wrote again", h.writes[writes:])
	}
	// A scan address can be inside an allowed device range without granting
	// any further device privilege. The two policies are independent.
	_, err = applyAnswers(h, `{"scan_allow_cidrs":["10.20.0.0/16","192.0.2.2"]}`)
	require(t, err)
	checkScan(t, h, "10.20.0.0/16", "192.0.2.2")
	wantSettings(t, h, serverSettings{DeviceAllowCIDRs: []string{deviceAddress}})
}

func TestLegacyInventoryStaysUnchangedUntilRecorded(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	h := fresh(t)
	installHost(t, h, d)
	if _, exists := h.files[scanSettingsPath]; exists {
		t.Fatal("install without scan settings wrote a record")
	}
	editConfig(t, h, noPublicURL, noPublicURL+`, "scan_allow_cidrs": [ "192.0.2.7/32" ]`)
	before := h.files[configPath].data
	out, err := runHost(h, "", "status")
	require(t, err)
	if !strings.Contains(out, "is unrecorded") || strings.Contains(out, "Drift:") {
		t.Fatal(out)
	}
	_, err = runHost(h, "", "uninstall")
	require(t, err)
	giveAnswers(h, `{"scan_allow_cidrs":["192.0.2.7"]}`)
	_, err = runHost(h, "", "install", "--release", d, "--answers", answersPath)
	require(t, err)
	if !bytes.Equal(before, h.files[configPath].data) {
		t.Fatal("reinstall changed legacy configuration")
	}
	_, err = applyAnswers(h, settingsAnswer)
	require(t, err)
	if _, exists := h.files[scanSettingsPath]; exists || !strings.Contains(configText(h), `[ "192.0.2.7/32" ]`) {
		t.Fatal("unrelated change adopted or rewrote the inventory policy")
	}
	before = h.files[configPath].data
	writes := len(h.writes)
	_, err = runHost(h, "", "reconfigure", "--adopt")
	require(t, err)
	checkScan(t, h, "192.0.2.7/32")
	if !bytes.Equal(before, h.files[configPath].data) || slices.Contains(h.writes[writes:], "restart "+units[0]) {
		t.Fatal("adopt changed the file or restarted the server")
	}
	editConfig(t, h, "192.0.2.7/32", "192.0.2.8")
	if out, err := runHost(h, "", "status"); err == nil || !strings.Contains(out, `scan_allow_cidrs is ["192.0.2.8"], recorded ["192.0.2.7/32"]`) {
		t.Fatal(err, out)
	}
}

func TestInventoryRejectsInvalidOrUnsafeSettingsBeforeWrites(t *testing.T) {
	t.Parallel()
	d, _ := testRelease(t, "amd64")
	for _, answer := range []string{
		`{"scan_allow_cidrs":["example.org"]}`, `{"scan_allow_cidrs":["https://invalid:DO_NOT_ECHO"]}`,
		`{"scan_allow_cidrs":["::ffff:192.0.2.1/128"]}`,
		`{"scan_allow_cidrs":["192.0.2.1/36"]}`, `{"scan_allow_cidrs":null,"update_repository":"owner/name"}`,
		`{"scan_allow_cidrs":[null]}`, `{"scan_allow_cidrs":[],"SCAN_ALLOW_CIDRS":["192.0.2.2"]}`,
	} {
		for _, command := range []string{"install", "preflight", "reconfigure"} {
			h := fresh(t)
			args := []string{command, "--release", d, "--answers", answersPath}
			if command == "reconfigure" {
				installHost(t, h, d)
				args = []string{command, "--answers", answersPath}
			}
			giveAnswers(h, answer)
			writes := len(h.writes)
			out, err := runHost(h, "", args...)
			if err == nil || !strings.Contains(err.Error(), "scan_allow_cidrs") || strings.Contains(out+err.Error(), "DO_NOT_ECHO") || len(h.writes) != writes {
				t.Fatal(command, err, out, h.writes[writes:])
			}
		}
	}
	h := namedHost(t)
	writes := len(h.writes)
	f := fakeEntry{fileState: fileState{mode: 0o640, owner: rootOwner, links: 1}, data: []byte(clearInventory)}
	h.opened = map[string]fakeEntry{scanSettingsPath: f}
	if _, err := applyAnswers(h, inventoryAnswer); err == nil || !strings.Contains(err.Error(), "root-owned private") || len(h.writes) != writes {
		t.Fatal("unsafe open record accepted", err)
	}
	delete(h.opened, scanSettingsPath)
	editConfig(t, h, noPublicURL, noPublicURL+`, "scan_allow_cidrs": [], "SCAN_ALLOW_CIDRS": []`)
	if _, err := applyAnswers(h, inventoryAnswer); err == nil || !strings.Contains(err.Error(), "twice") || len(h.writes) != writes {
		t.Fatal("ambiguous configuration accepted", err)
	}
}

func TestInventoryChangeInterruptedOrRestartFailed(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	writes := len(h.writes)
	_, err := applyAnswers(h, inventoryAnswer)
	require(t, err)
	steps := h.writes[writes:]
	if !slices.Equal(steps, []string{"write " + namesPath, "write " + configPath, "write " + scanSettingsPath, "restart " + units[0], "write " + namesPath}) {
		t.Fatal(steps)
	}
	for i := range steps {
		for _, after := range []bool{false, true} {
			h := namedHost(t)
			h.fail, h.after, h.dies = len(h.writes)+i+1, after, true
			if _, err := applyAnswers(h, inventoryAnswer); err == nil {
				t.Fatal("expected interruption", i, after)
			}
			h.fail, h.dies = 0, false
			_, err := applyAnswers(h, inventoryAnswer)
			require(t, err)
			checkScan(t, h, "192.0.2.1", "2001:db8:1::/64")
			if recordedNames(t, h).Pending != nil || !bytes.Equal(h.restartedWith, h.files[configPath].data) {
				t.Fatal("unfinished after retry", i, after)
			}
		}
	}
	h = namedHost(t)
	h.fail = len(h.writes) + 4
	if _, err := applyAnswers(h, inventoryAnswer); err == nil || !strings.Contains(err.Error(), "restore the previous settings") || recordedNames(t, h).Pending != nil {
		t.Fatal("restart failure trapped the journal", err)
	}
	h.fail = 0
	_, err = applyAnswers(h, clearInventory)
	require(t, err)
	checkScan(t, h)
}

func TestPendingInventoryRequiresSameAnswersAndNoLaterEdit(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	h.fail, h.after, h.dies = len(h.writes)+1, true, true
	if _, err := applyAnswers(h, inventoryAnswer); err == nil {
		t.Fatal("expected interruption")
	}
	h.fail, h.dies = 0, false
	writes := len(h.writes)
	for _, other := range []string{clearInventory, `{"public_url":""}`} {
		if _, err := applyAnswers(h, other); err == nil || !strings.Contains(err.Error(), "do not name the target") || len(h.writes) != writes {
			t.Fatal(err, h.writes[writes:])
		}
	}
	editConfig(t, h, noPublicURL, noPublicURL+`, "scan_allow_cidrs": ["192.0.2.10"]`)
	if _, err := applyAnswers(h, inventoryAnswer); err == nil || !strings.Contains(err.Error(), "--adopt") || len(h.writes) != writes {
		t.Fatal(err, h.writes[writes:])
	}
	_, err := runHost(h, "", "reconfigure", "--adopt")
	require(t, err)
	checkScan(t, h, "192.0.2.10")
}

func TestInventoryRetryCannotFinishOmittedSettings(t *testing.T) {
	t.Parallel()
	const scan = `{"scan_allow_cidrs":["192.0.2.10"]}`
	for name, tc := range map[string]struct {
		original, retry string
	}{
		"device only":      {`{"device_allow_cidrs":["192.0.2.20"]}`, clearInventory},
		"repository only":  {`{"update_repository":"owner/name"}`, clearInventory},
		"scan and device":  {`{"scan_allow_cidrs":["192.0.2.10"],"device_allow_cidrs":["192.0.2.20"]}`, scan},
		"scan and updates": {`{"scan_allow_cidrs":["192.0.2.10"],"update_repository":"owner/name"}`, scan},
		"scan and URL":     {`{"scan_allow_cidrs":["192.0.2.10"],"public_url":"https://127.0.0.1:8443"}`, scan},
		"scan and hosts":   {`{"scan_allow_cidrs":["192.0.2.10"],"allowed_hosts":["127.0.0.1","console.example.net"]}`, scan},
	} {
		t.Run(name, func(t *testing.T) {
			// A crash can leave only the journal or both the journal and
			// the amended configuration. Neither state implies consent.
			for _, step := range []int{1, 2} {
				h := namedHost(t)
				h.fail, h.after, h.dies = len(h.writes)+step, true, true
				if _, err := applyAnswers(h, tc.original); err == nil || recordedNames(t, h).Pending == nil {
					t.Fatal("expected interruption", step, err)
				}
				h.fail, h.dies = 0, false
				writes := len(h.writes)
				if _, err := applyAnswers(h, tc.retry); err == nil || !strings.Contains(err.Error(), "do not name the target") || len(h.writes) != writes {
					t.Fatal("partial retry accepted", step, err, h.writes[writes:])
				}
				_, err := applyAnswers(h, tc.original)
				require(t, err)
				if recordedNames(t, h).Pending != nil || !bytes.Equal(h.restartedWith, h.files[configPath].data) {
					t.Fatal("original answers failed to finish", step)
				}
				_, err = runHost(h, "", "status")
				require(t, err)
			}
		})
	}
}

func TestInventoryRejectsZones(t *testing.T) {
	t.Parallel()
	entries := []string{"fd01::1%test-only"}
	if _, err := normalizedScan(entries); err == nil || strings.Contains(err.Error(), "test-only") || strings.Contains(showScan(entries), "test-only") {
		t.Fatal("expected a refusal without displaying the zone")
	}
}

func TestInventoryWithExplicitlyAdoptedAddress(t *testing.T) {
	t.Parallel()
	const answer = `{"public_url":"https://127.0.0.1:8443","scan_allow_cidrs":["192.0.2.10"]}`
	for _, step := range []int{0, 1, 2} {
		h := namedHost(t)
		editConfig(t, h, noPublicURL, `"public_url": "https://127.0.0.1:8443"`)
		if step > 0 {
			h.fail, h.after, h.dies = len(h.writes)+step, true, true
			if _, err := applyAnswers(h, answer); err == nil || recordedNames(t, h).Pending == nil {
				t.Fatal("expected interruption", step)
			}
			h.fail, h.dies = 0, false
			if _, err := applyAnswers(h, `{"scan_allow_cidrs":["192.0.2.10"]}`); err == nil {
				t.Fatal("unrelated inventory change adopted address", step)
			}
		}
		_, err := applyAnswers(h, answer)
		require(t, err)
		if recordedNames(t, h).PublicURL != "https://127.0.0.1:8443" {
			t.Fatal("address adoption lost", step)
		}
		checkScan(t, h, "192.0.2.10")
	}
}

func TestInventoryAnswersNeverAdoptUnrelatedManualEdits(t *testing.T) {
	t.Parallel()
	h := namedHost(t)
	const rawURL = `"public_url": "https://127.0.0.1:8443/"`
	const devices = `"device_allow_cidrs": [ "192.0.2.55" ]`
	editConfig(t, h, noPublicURL, rawURL, noDevices, devices)
	recordedBefore := recordedSettings(t, h)
	before := len(h.writes)
	_, err := applyAnswers(h, clearInventory)
	require(t, err)
	if len(h.writes) != before {
		t.Fatal("no-op scan answers triggered a change", h.writes[before:])
	}
	h.fail, h.after, h.dies = before+2, true, true
	if _, err := applyAnswers(h, inventoryAnswer); err == nil || recordedNames(t, h).Pending == nil {
		t.Fatal("expected interruption after the configuration write", err)
	}
	h.fail, h.dies = 0, false
	_, err = applyAnswers(h, inventoryAnswer)
	require(t, err)
	checkScan(t, h, "192.0.2.1", "2001:db8:1::/64")
	if !strings.Contains(configText(h), rawURL) || !strings.Contains(configText(h), devices) ||
		recordedNames(t, h).PublicURL != "" || !recordedSettings(t, h).equal(recordedBefore) {
		t.Fatal("scan answers changed or adopted other configuration", h.writes[before:])
	}
}
