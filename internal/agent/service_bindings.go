package agent

import (
	"bufio"
	"encoding/json/v2"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The Windows payload keeps the certificate changes of HTTP.sys applications
// in service-bindings.jsonl (State.ps1, Set-WorkerRoleEvent). An uninstall
// keeps the file, but nothing settles an open change any more.

const serviceBindingJournal = "service-bindings.jsonl"

func unreadableServiceBindings() string {
	return "\n\nThe record of HTTP.sys application changes cannot be read, so whether one is unfinished is unknown." + checkBeforeUninstall()
}

var httpSysAppID = regexp.MustCompile(`^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
var httpSysAddress = regexp.MustCompile(`^[a-z0-9.:-]{1,253}$`)

type serviceChange struct{ id, endpoint, written string }

// openServiceChanges returns the unfinished changes, sorted by endpoint. An
// error means the record could not be read, which never shows that none is open.
func openServiceChanges(r io.Reader, intents map[string]bool) ([]serviceChange, error) {
	limited := &io.LimitedReader{R: r, N: (4 << 20) + 1}
	lines := bufio.NewReaderSize(limited, 4*4096+5)
	invalid := errors.New("the service binding journal cannot be read")
	open := map[string]serviceChange{}
	for first := true; ; first = false {
		raw, err := journalLine(lines, first)
		if err == io.EOF {
			break
		}
		var row ldapsEvent
		var binding struct {
			Kind   string `json:"kind"`
			Params struct {
				Address string `json:"address"`
				Port    string `json:"port"`
				AppID   string `json:"app_id"`
			} `json:"params"`
		}
		if err != nil || utf8.RuneCount(raw) > 4096 || json.Unmarshal(raw, &row) != nil ||
			json.Unmarshal(row["binding"], &binding, json.RejectUnknownMembers(true)) != nil ||
			!ldapsOperationID.MatchString(row.text("id")) || binding.Kind != "http_sys_app" ||
			!httpSysAddress.MatchString(binding.Params.Address) || !httpSysAppID.MatchString(binding.Params.AppID) {
			return nil, invalid
		}
		port, err := strconv.ParseUint(binding.Params.Port, 10, 16)
		if err != nil || port == 0 || strconv.FormatUint(port, 10) != binding.Params.Port {
			return nil, invalid
		}
		id := row.text("id")
		key := binding.Params.Address + "|" + binding.Params.Port + "|" + binding.Params.AppID
		switch row.text("phase") {
		case "bind_intent":
			previous, written := row.text("previous"), row.text("written")
			if len(row) != 6 || previous != "" && !ldapsSetupFingerprint.MatchString(previous) || previous == written ||
				!ldapsSetupFingerprint.MatchString(written) || !ldapsSetupFingerprint.MatchString(row.text("scope")) {
				return nil, invalid
			}
			open[key] = serviceChange{id, net.JoinHostPort(binding.Params.Address, binding.Params.Port), written}
			intents[id] = true
		case "bind_effect", "bind_unapplied", "bind_cleared":
			if len(row) != 3 || open[key].id != id {
				return nil, invalid
			}
			delete(open, key)
		default:
			return nil, invalid
		}
	}
	if limited.N == 0 {
		return nil, invalid
	}
	changes := make([]serviceChange, 0, len(open))
	for _, change := range open {
		changes = append(changes, change)
	}
	slices.SortFunc(changes, func(a, b serviceChange) int { return strings.Compare(a.endpoint, b.endpoint) })
	return changes, nil
}

// serviceBindingNotice is the paragraph the uninstall confirmation adds while
// a change of an HTTP.sys application is open, or its record cannot be read.
func serviceBindingNotice(state string) string {
	f, err := os.Open(filepath.Join(state, serviceBindingJournal))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	var changes []serviceChange
	intents := make(map[string]bool)
	if err == nil {
		changes, err = openServiceChanges(f, intents)
		_ = f.Close()
	}
	if err != nil || !recordedSetupIntents(state, intents) {
		return unreadableServiceBindings()
	}
	if len(changes) == 0 {
		return ""
	}
	text := "\n\nA certificate change of an HTTP.sys application is unfinished at " + changes[0].endpoint +
		" (new certificate SHA-256 " + changes[0].written + ")"
	if more := len(changes) - 1; more > 0 {
		text += ", and " + strconv.Itoa(more) + " more"
	}
	return text + ". Uninstalling keeps the record, but the agent no longer settles it. Compare netsh http show sslcert with the intended registrations before uninstalling."
}
